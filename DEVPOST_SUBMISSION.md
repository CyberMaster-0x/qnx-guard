# Devpost submission draft: QNX Guard

Category: **Developer Tooling & Host Tools**

## Project name

QNX Guard

## Tagline

A static security and safety checker that catches QNX specific bugs in your
C/C++ code before they reach the target.

## Inspiration

QNX runs in cars, robots and medical devices, where a buffer overflow or a
thread blocked forever is a safety problem, not a cosmetic bug. I come from
a cybersecurity background, and I noticed that generic C linters know about
`strcpy` but know nothing about QNX. They will not tell you that an
unchecked `MsgSend()` hides a dead server, that `ChannelCreate(0)` leaves a
server unable to notice dead clients, or that a `MsgSend()` with no
`TimerTimeout()` can wedge a real time thread indefinitely. New QNX
developers, especially students coming through QNX Everywhere, have no
lightweight tool that teaches these failure modes at the moment they write
the code. QNX Guard is that tool.

## What it does

QNX Guard is a **host tool** for QNX SDP 8.0 development. It runs on a
developer workstation (Windows, macOS or Linux), needs no QNX hardware, and
scans C/C++ source code that targets QNX 8.0. It does not run on QNX itself.

It checks for:

- Dangerous functions: `gets`, `strcpy`, `strcat`, `sprintf`, unbounded
  `scanf`, `system`, `popen`, `alloca`, `mktemp`, predictable `rand`,
  thread unsafe `strtok`.
- Unchecked return values on QNX and POSIX calls: `ChannelCreate`,
  `ConnectAttach`, `MsgSend`, `MsgReceive`, `MsgReply`, `MsgError`, `mmap`,
  `pthread_create`, `shm_open`, `malloc` and more.
- Hardcoded credentials compiled into the binary.
- Unsafe QNX IPC patterns: `MsgSend()` with no timeout, `ChannelCreate(0)`
  default flags, `ConnectAttach()` without `_NTO_COF_CLOEXEC`.
- Writable and executable memory, and format string risks.

Every finding has a severity, the file and line, a plain language
explanation of why it matters on QNX, and a concrete fix. Each scan
produces a safety score from 0 to 100 with a grade from A to F, a Markdown
or HTML report, and CI gates (`--fail-on high`, `--min-score 80`) so a team
can block unsafe code from merging.

The repo ships two versions of the same QNX style sensor server: a
deliberately vulnerable one that scores 4/100 with 15 findings, and a safe
rewrite that scores 100/100. Running `bash demo.sh` shows both scans, the
HTML report and the CI gate in under a minute.

## How I built it

Python 3.10+, standard library only, so it installs anywhere with zero
dependencies. The scanner is a rules engine over source lines with comment
and string stripping to avoid false positives from mentions in comments.
Findings carry severity weights that feed the safety score. Reports render
to Markdown for pull requests and HTML for sharing. The CLI has `scan` and
`report` subcommands with CI friendly exit codes. Twenty unit tests cover
the rules, the example projects, both report formats and the CLI. The
example servers are written against the QNX Neutrino IPC API
(`ChannelCreate`, `ConnectAttach`, `MsgSend`, `MsgReceive`, `TimerTimeout`)
so the findings map to real QNX code patterns.

## Challenges I ran into

The hard part was precision. A naive scanner flags `strcpy` mentioned in a
comment, flags `printf("server running\n")` as a format string risk, and
flags every checked `MsgSend` inside an `if`. I had to strip comments and
string literals before matching, recognise when a call's return value is
assigned or tested, and deduplicate file level hints like the missing
timeout warning. Getting the safe example to a genuine 100/100 without
weakening the rules was the real test, and it caught several of my own
scanner bugs along the way.

## Accomplishments that I'm proud of

- A working tool with QNX specific rules that generic linters do not have,
  not just a rebranded C checker.
- Explanations written for learners: every finding says why it matters on a
  real time system and exactly how to fix it.
- A vulnerable example and a safe rewrite of the same server, so the demo
  teaches the fix, not just the fault.
- Zero dependencies, 20 passing tests, CI gates, and two report formats.

## What I learned

How much of QNX safety lives in the IPC details: channel flags, connection
flags, bounded blocking with `TimerTimeout`, and checking every return
value because a silent failure in a message passing system surfaces far
from its cause. I also learned that a scanner's value is mostly in its
false positive rate. A tool that cries wolf gets uninstalled, so precision
work mattered more than adding more rules.

## What's next for QNX Guard

- SARIF output for GitHub code scanning and other CI dashboards.
- A config file for project specific rules and severity overrides.
- More QNX rules: priority inversion risks, interrupt handler restrictions,
  pulse handling, resource manager path validation.
- Integration with the QNX SDP build so `make` runs the scan automatically.
- Eventually, data flow aware checks on top of the lexical engine.

## Built with

Python, QNX SDP 8.0 (target platform for the scanned code), Neutrino IPC
APIs in the examples, unittest, Markdown, HTML.

## Try it

```sh
python3 -m qnx_guard scan examples/vulnerable_app   # scores 4/100
python3 -m qnx_guard scan examples/safe_app         # scores 100/100
bash demo.sh                                        # full demo
python3 -m unittest discover -s tests -v            # 20 tests
```

Host tool: Python 3.10+ on Windows, macOS or Linux. No QNX hardware or
target board required. QNX Guard supports QNX 8.0 development; it does not
run on QNX itself.
