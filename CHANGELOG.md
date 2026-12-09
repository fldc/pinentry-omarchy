# Changelog

## 0.1.2

- Restore terminal fallback to `/usr/bin/pinentry-curses` for headless sessions or missing/unreachable Wayland displays (including missing `XDG_RUNTIME_DIR`).
- Fix QML focus handling on scrim clicks in confirm/message and repeat modes, null request guards, numeric theme token validation, Assuan mnemonic labels, and mismatch clearing on edit.
- Harden native C ABI null-pointer checks, `verify_peer` credential checks, `Secret::insert` bounds checks, `AltModifier` filtering, window focus-loss handler deduplication, and `LD_PRELOAD` cleanup for child processes.
- Defer `DirectOutput` non-blocking stdout setup until Assuan serve mode, support `--timeout=N`/`-oN` and space-separated `OPTION` syntax, reject unimplemented `SETNOTOK`/`SETREPEATOK`, retry `WouldBlock` on stdin reads, and remove build-host path embedding from binaries.
- Respect `CFLAGS`/`LDFLAGS` and `nproc` in `bin/build`, and expand Rust, offscreen Qt, startup, and pseudo-terminal fallback tests.

## 0.1.1

- Update signal-hook from 0.3.18 to 0.4.6, retaining the existing signal handling API and cancellation behavior.
- Add GitHub Actions CI for Rust formatting, Clippy, regression tests, release/native builds, and offscreen Qt checks.
- Run CI on master pushes, version tags, pull requests, and manual dispatch, using an Arch Linux container and a commit-pinned checkout action with read-only permissions.

## 0.1.0

- Initial Omarchy-themed pinentry for rbw with native locked-memory password fields, authenticated socket transport, and process hardening.
- Add desktop, offscreen Qt, and isolated rbw integration tests.
- Limit passwords to one Assuan data line to avoid truncation by rbw 1.15.
