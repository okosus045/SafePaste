# SafePaste

**Preview 0.1.0** — [Download the complete source tree (ZIP)](SafePaste-0.1.0-source.zip). Extract the archive before running the instructions below. The package includes tests and all nested files.


A local desktop preflight for command text. Before pasting a command into Bash, PowerShell or CMD, review possible delete/format/system changes, network transfers, interpreter execution, network-to-shell pipes, credential literals, encoded inputs, invisible Unicode controls and multi-line hazards.

[Русский README](README.ru.md)

## Run

Python 3.10+ and optional Tkinter for the native desktop GUI. No other dependencies.

```sh
python -m safepaste --gui
python -m safepaste --file example.txt
python -m safepaste --file example.txt --json
python -m safepaste --stdin --json
```

Open `launch.pyw` on Windows with Python/Tk installed. Paste explicitly or open a local UTF-8 text file, then click Review (Ctrl+Enter). The results show line number, severity, category and explanation. Copy the redacted JSON report explicitly; no command snippets are included. Input is never written to disk by the program.

CLI exit codes: 0 no warnings; 1 at least one warning; 2 input error. A zero is not approval to run. Use selected files or stdin instead of putting sensitive text in command-line arguments. Maximum input 256 KiB; up to 500 warnings shown plus omitted count.

## Safety boundary

This is a lexical heuristic rather than a shell parser, sandbox, malware scanner or safe/unsafe verdict. Quoted examples and comments may be flagged. Encodings, obfuscated commands, aliases, variables, scripts loaded indirectly, shell syntax and multi-stage execution can evade patterns. Never trust unreviewed commands based on a clean result. No shell is called, evaluated or connected to; no child process launches, network requests, clipboard monitoring, automatic command edits, history storage, or automatic execution. Normal GUI editing, an explicit Paste/Copy button and file selection are the only data interactions. Default reports omit all command content and file names but line numbers/categories may still convey context; review before sharing. Not a secure memory-erasure tool.

## Tests

```sh
python -m unittest discover -s tests -v
```

Synthetic input only: no shell commands are executed in tests. Tests cover each rule, multi-line handling, redaction by omission, bounds, and CLI exit behavior. Native GUI requires an available desktop display; no visual verification in headless Linux.

MIT license.
