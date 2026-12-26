# Contributing

Thank you for looking. The most useful contributions are reviews of the specs in `spec/`, new
test vectors that catch something the current ones miss, and reports of anything where the code
does not do what a spec says.

**Security problems go through private reporting, not a public issue.** See
[SECURITY.md](SECURITY.md).

## Running everything

| Suite | Needs | Command |
|---|---|---|
| Rust | Rust 1.96+ | `cd rust && cargo test --release --locked` |
| Swift | macOS with Xcode 16+ | `cd swift && swift test` (add `rust/build-apple.sh --macos` first for the Olm suites) |
| Kotlin | JDK 17+ | `cd kotlin && ./gradlew test` (add `rust/build-host.sh` first for the Olm suites) |
| TypeScript | Node 22.18+, no `npm install` | `cd ts && npm test && npm run vectors:check` |

Every suite reads the files in `vectors/`. A change that makes one suite disagree with the others
is a finding, not a test to relax.

## Changing things

- **The code** in `swift/`, `kotlin/`, `ts/src/` and `rust/` is the apps' code. A fix lands in the
  apps and here together; please say what you checked.
- **Vectors** are never edited by hand. Regenerate them with the generators named in
  [vectors/README.md](vectors/README.md).
- **The specs** are written from the code. If the code and a spec disagree, the code wins and the
  spec is fixed. Please say which code you checked.
- **Pull requests:** keep them small. By contributing you agree that your contribution is licensed
  under Apache-2.0.
