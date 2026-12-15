"""Static security and safety scanner for QNX 8.0 C/C++ projects.

QNX Guard is a host tool: it runs on a developer workstation
(Windows, macOS or Linux) and analyses source code that targets
QNX SDP 8.0. It does not run on QNX itself.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

SOURCE_SUFFIXES = {".c", ".h", ".cpp", ".cc", ".cxx", ".hpp", ".hh"}
SKIP_DIRS = {".git", "__pycache__", "node_modules", "build", "install"}

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
SEVERITY_DEDUCTION = {"critical": 15, "high": 8, "medium": 4, "low": 1}

# function -> (severity, explanation, fix)
DANGEROUS_FUNCTIONS = {
    "gets": ("critical", "gets() cannot limit input length and always risks a buffer overflow.",
             "Use fgets(buf, sizeof buf, stdin) and check the return value."),
    "strcpy": ("high", "strcpy() copies without bounds checking and can overflow the destination buffer.",
               "Use strlcpy(dst, src, sizeof dst) or snprintf and verify the length."),
    "strcat": ("high", "strcat() appends without bounds checking and can overflow the destination buffer.",
               "Use strlcat(dst, src, sizeof dst) and check the returned length."),
    "sprintf": ("high", "sprintf() writes without a size limit and can overflow the destination buffer.",
                "Use snprintf(buf, sizeof buf, ...) and check for truncation."),
    "vsprintf": ("high", "vsprintf() writes without a size limit and can overflow the destination buffer.",
                 "Use vsnprintf(buf, sizeof buf, ...) and check for truncation."),
    "scanf": ("medium", "scanf() with %s and no field width can overflow the destination buffer.",
              "Use a field width such as %63s, or read a line with fgets and parse it."),
    "system": ("critical", "system() runs a shell command; untrusted input here means command injection, "
                           "and a shell has no place in a safety critical QNX service.",
               "Call the program directly with posix_spawn() and a fixed argument list."),
    "popen": ("high", "popen() runs a shell command and inherits the command injection risk of system().",
              "Use posix_spawn() with pipes you create yourself."),
    "alloca": ("medium", "alloca() allocates unchecked stack memory; a large size crashes the thread, "
                         "which is especially costly in a fixed stack QNX thread.",
               "Use a fixed size buffer or malloc() with a checked size."),
    "mktemp": ("high", "mktemp() creates predictable temporary file names and races other processes.",
               "Use mkstemp() so the file is created atomically."),
    "rand": ("low", "rand() is predictable and must never feed tokens, nonces or session ids.",
             "Use a CSPRNG such as getentropy() or arc4random_buf()."),
    "strtok": ("low", "strtok() keeps hidden global state and is not thread safe; QNX services are usually multithreaded.",
               "Use strtok_r() with caller supplied state."),
}

# QNX / POSIX calls whose return value must be checked.
CHECKED_CALLS = {
    "ChannelCreate": "If ChannelCreate() fails there is no channel, and every later MsgReceive() is meaningless.",
    "ConnectAttach": "If ConnectAttach() fails the connection id is invalid and MsgSend() will fail or misbehave.",
    "MsgSend": "An unchecked MsgSend() hides a dead server, a timeout or a rejected message.",
    "MsgReceive": "An unchecked MsgReceive() can process an uninitialised message buffer.",
    "MsgReply": "An unchecked MsgReply() leaves the client blocked or silently without its reply.",
    "MsgError": "An unchecked MsgError() can leave the client waiting for a reply that never comes.",
    "mmap": "An unchecked mmap() may return MAP_FAILED; dereferencing it crashes the process.",
    "munmap": "An unchecked munmap() can leave a shared memory mapping alive longer than intended.",
    "pthread_create": "An unchecked pthread_create() means a worker thread may simply not exist.",
    "pthread_mutex_lock": "An unchecked lock failure means shared state is being touched without protection.",
    "shm_open": "An unchecked shm_open() gives an invalid fd that poisons every later shared memory call.",
    "open": "An unchecked open() gives fd -1, and later reads and writes fail silently.",
    "malloc": "An unchecked malloc() may return NULL; writing through it crashes the process.",
    "calloc": "An unchecked calloc() may return NULL; writing through it crashes the process.",
    "realloc": "An unchecked realloc() may return NULL and leak the original block.",
}

CREDENTIAL_RE = re.compile(
    r"(?i)\b(password|passwd|pwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token)\b"
    r"\s*(?:\[\s*\])?\s*=\s*\"([^\"]{3,})\""
)
CHECK_HINTS = ("=", "if", "while", "return", "!=", "==", "<", ">", "&&", "||", "?")


@dataclass
class Finding:
    rule: str
    severity: str
    path: str
    line: int
    code: str
    explanation: str
    fix: str


@dataclass
class ScanResult:
    root: str
    files_scanned: int = 0
    lines_scanned: int = 0
    findings: list = field(default_factory=list)

    @property
    def score(self) -> int:
        deduction = sum(SEVERITY_DEDUCTION[f.severity] for f in self.findings)
        return max(0, 100 - deduction)

    @property
    def grade(self) -> str:
        s = self.score
        return "A" if s >= 90 else "B" if s >= 75 else "C" if s >= 60 else "D" if s >= 40 else "F"

    def counts(self) -> dict:
        out = {k: 0 for k in SEVERITY_ORDER}
        for f in self.findings:
            out[f.severity] += 1
        return out


def _strip_comments_and_strings(line: str) -> str:
    line = re.sub(r"//.*$", "", line)
    return re.sub(r'"(?:\\.|[^"\\])*"', '""', line)


def scan_text(text: str, path: str = "<memory>") -> list:
    findings = []
    lines = text.splitlines()
    for number, raw in enumerate(lines, start=1):
        stripped = raw.strip()
        if not stripped or stripped.startswith(("*", "/*", "#")):
            continue
        code = _strip_comments_and_strings(raw)

        for func, (severity, why, fix) in DANGEROUS_FUNCTIONS.items():
            if re.search(rf"\b{func}\s*\(", code):
                findings.append(Finding(f"dangerous-{func}", severity, path, number,
                                        stripped, why, fix))

        for func, why in CHECKED_CALLS.items():
            match = re.search(rf"\b{func}\s*\(", code)
            if match:
                before = code[:match.start()]
                if not any(hint in before for hint in CHECK_HINTS):
                    findings.append(Finding(
                        f"unchecked-{func}", "medium", path, number, stripped, why,
                        f"Store the return value of {func}() and check it before continuing; "
                        "log errno and fail safely on error."))

        cred = CREDENTIAL_RE.search(raw)
        if cred and cred.group(2).lower() not in {"changeme", "example", "placeholder", "xxx"}:
            findings.append(Finding(
                "hardcoded-credential", "critical", path, number, stripped,
                "A credential is compiled into the binary. Anyone with the image can extract it, "
                "and rotating it means shipping new firmware.",
                "Load credentials from a protected config file or a secure element at runtime; "
                "never commit them to source."))

        if re.search(r"\bMsgSend\s*\(", code) and "timer" not in text.lower() and "timeout" not in text.lower():
            findings.append(Finding(
                "ipc-no-timeout", "low", path, number, stripped,
                "This file uses MsgSend() with no sign of a timeout (TimerTimeout). "
                "A hung server can block this thread forever, which breaks real time guarantees.",
                "Arm a TimerTimeout() before MsgSend() so the call fails in bounded time."))

        if "PROT_EXEC" in code and "PROT_WRITE" in code:
            findings.append(Finding(
                "writable-executable-memory", "high", path, number, stripped,
                "Memory that is both writable and executable (W+X) lets injected data run as code.",
                "Map data PROT_READ|PROT_WRITE and code PROT_READ|PROT_EXEC, never both write and execute."))

        if re.search(r"\bConnectAttach\s*\([^)]*,\s*0\s*\)", code):
            findings.append(Finding(
                "ipc-attach-no-flags", "low", path, number, stripped,
                "ConnectAttach() with flags 0 attaches without _NTO_COF_CLOEXEC; "
                "the connection leaks into child processes created with posix_spawn().",
                "Pass _NTO_COF_CLOEXEC unless the connection must be inherited."))

        if re.search(r"\bChannelCreate\s*\(\s*0\s*\)", code):
            findings.append(Finding(
                "ipc-channel-no-flags", "low", path, number, stripped,
                "ChannelCreate(0) creates a channel with default flags; "
                "consider _NTO_CHF_DISCONNECT and _NTO_CHF_UNBLOCK so dead clients do not wedge the server.",
                "Pass explicit channel flags such as _NTO_CHF_DISCONNECT | _NTO_CHF_UNBLOCK."))

        if re.search(r"\bprintf\s*\((?!\s*\"\")[^,)]*\)\s*;", code):
            findings.append(Finding(
                "format-string", "medium", path, number, stripped,
                "printf() called with a single variable argument is a format string risk "
                "if that variable is ever attacker controlled.",
                'Use fputs(msg, stdout) or printf("%s", msg).'))

    findings.sort(key=lambda f: (SEVERITY_ORDER[f.severity], f.path, f.line))
    # One timeout hint per file is enough.
    seen_timeout = False
    deduped = []
    for f in findings:
        if f.rule == "ipc-no-timeout":
            if seen_timeout:
                continue
            seen_timeout = True
        deduped.append(f)
    return deduped


def iter_source_files(root: Path):
    if root.is_file():
        yield root
        return
    for path in sorted(root.rglob("*")):
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if path.is_file() and path.suffix.lower() in SOURCE_SUFFIXES:
            yield path


def scan_path(root) -> ScanResult:
    root = Path(root)
    result = ScanResult(root=str(root))
    for path in iter_source_files(root):
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        result.files_scanned += 1
        result.lines_scanned += len(text.splitlines())
        try:
            shown = str(path.relative_to(root)) if root.is_dir() else path.name
        except ValueError:
            shown = str(path)
        result.findings.extend(scan_text(text, shown))
    result.findings.sort(key=lambda f: (SEVERITY_ORDER[f.severity], f.path, f.line))
    return result
