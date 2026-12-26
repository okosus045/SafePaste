# SafePaste 0.2.0
[Русский](README.ru.md)
Native Rust static command-text warning tool. It never invokes a shell, runs input, monitors the clipboard, or uploads data. Findings contain only line, category, severity and generic explanation. No finding does not establish safety. Limits: 256 KiB UTF-8 input, 500 retained warnings.
- Native desktop: `cargo run --release -- --gui`
- File: `cargo run --no-default-features -- --file local.txt --json`
- Stdin: `cargo run --no-default-features -- --stdin --json`
- Tests: `cargo test --locked`
Exit 0 no warnings, 1 warnings, 2 invalid input. MIT.

**Native 0.2.0 migration**: the prior Python 0.1.0 implementation remains available for rollback. The new build does not use Python at runtime. Windows runtime and visual GUI testing remain unverified.

[Native 0.2.0 source archive](SafePaste-0.2.0-native-source.zip)
