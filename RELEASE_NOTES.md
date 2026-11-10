InfiShark 0.3.3 improves BLE inspection and session reliability.

- Read and subscribe with `--format ascii`, `hex`, `hex-spaced`, `bits`, or `auto`. The shell shows hex with readable text previews by default.
- Send literal ASCII with `ble gatt write --format ascii`, without adding a newline or decoding escapes.
- Pair without reconnecting using `ble gatt pair`, and inspect link security with `ble gatt status`.
- Show connectability in BLE scan tables, preserve subscriptions between commands, and report link loss.
- Keep cached tables and listeners tied to their device session, and preserve other event streams while commands wait.
- Verify firmware downloads before replacing cached files, report uncertain CTF and flash outcomes, and clean up adapter and HID sessions after errors.
- Verify CLI update archives from GitHub or R2 before replacing the executable.

This release includes Linux x86-64/ARM64, macOS Intel/Apple Silicon and Windows x86-64 packages, with checksums and source provenance.
