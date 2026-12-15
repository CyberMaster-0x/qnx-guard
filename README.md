# QNX Guard

**A static security and safety checker for QNX 8.0 C/C++ projects.**

QNX Guard is a **host tool** for QNX SDP 8.0 development. It runs on a
developer workstation (Windows, macOS or Linux) and scans the C/C++ source
code you are building for QNX 8.0 targets, before that code ever reaches a
car, a robot or a medical device. No QNX hardware, no QEMU image and no
target board are needed to run it. It supports QNX 8.0 development; it does
not run on QNX itself.

Built for the QNX Global Hackathon 2026, Developer Tooling & Host Tools
category.

## Why this exists

QNX powers safety critical systems where a buffer overflow or a thread
blocked forever is not a cosmetic bug. Generic C linters know about
`strcpy`. They do not know that an unchecked `MsgSend()` can hide a dead
server, that `ChannelCreate(0)` leaves a server unable to notice dead
clients, or that a `MsgSend()` with no `TimerTimeout()` can wedge a real
time thread indefinitely. QNX Guard checks the QNX specific failure modes
as well as the classic C ones, and explains every finding in plain language
with a concrete fix.

## What it checks

- **Dangerous functions**: `gets`, `strcpy`, `strcat`, `sprintf`,
  `vsprintf`, unbounded `scanf`, `system`, `popen`, `alloca`, `mktemp`,
  predictable `rand`, thread unsafe `strtok`.
- **Unchecked QNX/POSIX return values**: `ChannelCreate`, `ConnectAttach`,
  `MsgSend`, `MsgReceive`, `MsgReply`, `MsgError`, `mmap`, `munmap`,
  `pthread_create`, `pthread_mutex_lock`, `shm_open`, `open`, `malloc`,
  `calloc`, `realloc`.
- **Hardcoded credentials**: passwords, secrets and API keys compiled into
  the binary.
- **Unsafe QNX IPC patterns**: `MsgSend()` with no sign of a timeout,
  `ChannelCreate(0)` with default flags, `ConnectAttach()` without
  `_NTO_COF_CLOEXEC`.
- **Writable and executable memory** (`PROT_WRITE | PROT_EXEC`).
- **Format string risks** such as `printf(user_input)`.

Every finding carries a severity (critical, high, medium, low), the file
and line, why it matters on QNX, and how to fix it. A scan also produces a
**safety score from 0 to 100 with a grade from A to F**, so a team can
track code health over time and gate CI on it.

## Requirements

- Python 3.10 or newer. No third party packages.
- A QNX SDP 8.0 project to scan (any C/C++ source tree works).

## Quick start

```sh
git clone <this-repo>
cd qnx-guard

# Scan the deliberately vulnerable example
python3 -m qnx_guard scan examples/vulnerable_app

# Scan the safe rewrite of the same server
python3 -m qnx_guard scan examples/safe_app

# Full report as Markdown or HTML
python3 -m qnx_guard report examples/vulnerable_app --format html --output report.html
python3 -m qnx_guard report path/to/your/qnx/project --format markdown
```

On Windows, use `python` instead of `python3` if that is how Python is
installed.

Example output:

```text
QNX Guard scan of examples/vulnerable_app
Files scanned: 1 (58 lines)
Safety score: 4/100 (grade F)
Findings: 15 (critical 3, high 3, medium 6, low 3)
  [CRITICAL] sensor_server.c:45  dangerous-gets  gets(input);
  [CRITICAL] sensor_server.c:46  dangerous-system  system(input);
  [MEDIUM  ] sensor_server.c:48  unchecked-MsgSend  MsgSend(coid, &msg, sizeof(msg), NULL, 0);
  ...
```

The safe rewrite of the same server scores **100/100, grade A**.

## CI usage

Fail a build when serious findings appear, or when the score drops:

```sh
python3 -m qnx_guard scan src --fail-on high
python3 -m qnx_guard scan src --min-score 80
```

Exit codes: `0` clean or below threshold, `1` gate tripped, `2` bad path.

## Demo

```sh
bash demo.sh
```

This scans the vulnerable example, writes `report.html`, scans the safe
rewrite, and shows the CI gate blocking the vulnerable code.

## Tests

```sh
python3 -m unittest discover -s tests -v
```

20 tests cover the dangerous function rules, unchecked call detection,
credential detection, IPC patterns, the two example projects, both report
formats and the CLI exit codes. They also run under pytest if you prefer it.

## Project layout

```text
qnx_guard/
  scanner.py   rules engine: findings, severities, safety score
  report.py    Markdown and HTML report rendering
  cli.py       scan and report subcommands, CI gates
examples/
  vulnerable_app/  deliberately unsafe QNX sensor server (scores 4/100)
  safe_app/        the same server written safely (scores 100/100)
tests/             unittest suite
demo.sh            one command demo
```

## How it relates to QNX 8.0

The rules are written for code targeting QNX SDP 8.0: Neutrino IPC
(`ChannelCreate`, `ConnectAttach`, `MsgSend`, `MsgReceive`, `MsgReply`),
QNX channel and connection flags (`_NTO_CHF_DISCONNECT`, `_NTO_CHF_UNBLOCK`,
`_NTO_COF_CLOEXEC`), `TimerTimeout` bounded blocking, POSIX shared memory
and pthreads as used on QNX. Because it is a host tool, it fits the normal
QNX workflow where you cross compile on a workstation and deploy to a
target: QNX Guard runs in that same workstation and CI step, next to the
cross compiler, and catches the defects that are cheapest to fix before
deployment.

## Limitations, honestly

QNX Guard is a fast lexical scanner, not a compiler. It does not do data
flow analysis, so it can miss bugs that need type or alias information, and
a determined macro can hide a call from it. It is a first line of defence
and a teaching tool, meant to sit alongside the QNX compiler warnings and a
full static analyser, not replace them.

## Roadmap

- SARIF output for GitHub code scanning and other CI dashboards.
- Config file for project specific rules and severity overrides.
- More QNX rules: priority inversion risks, interrupt handler restrictions,
  pulse handling, resource manager path validation.
- Optional integration with the QNX SDP build so `make` runs the scan.

## Licence

MIT. See [LICENSE](LICENSE).
