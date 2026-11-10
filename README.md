# infishark

The Rust SDK and command-line tool for the BLEShark Nano. Control the Nano's
radio features from your computer over serial.

`core/` contains the `infishark` SDK. `cli/` contains the CLI built on it.

## Install

Install the CLI from a published release. Rust is not required.

**Linux and macOS**

```sh
curl -fsSL https://cdn.infishark.com/install.sh | sh
```

**Windows (PowerShell)**

```powershell
irm https://cdn.infishark.com/install.ps1 | iex
```

The binary installs to `~/.local/bin` on Linux/macOS or
`%USERPROFILE%\.infishark\bin` on Windows.

## CLI quickstart

Run `infishark` to open the interactive shell, then try:

```text
ports
device info
wifi scan
ble scan
ble gatt connect 0
ble gatt enum
ble gatt read 0 --format ascii
```

Use `help` or `<command> --help` for commands and options. Use `--port` to select
a Nano when several are connected. `exit` leaves the shell.

## SDK quickstart

Add the SDK to your Rust project:

```sh
cargo add infishark --git https://git.infishark.com/infishark/infishark
```

```rust
use infishark::{BleScanOpts, Device};

fn main() -> infishark::Result<()> {
    let mut dev = Device::open(None, 12_000)?; // Auto-detect the port.
    for d in dev.ble_scan(&BleScanOpts::default())? {
        println!("{}  {} dBm", d.address, d.rssi);
    }
    Ok(())
}
```

Runnable examples are in [core/examples](core/examples).

## Documentation

See the [documentation](https://docs.infishark.com) and
[SDK guide](https://docs.infishark.com/docs/sdk). Report bugs or suggest changes
through this repository's issues and pull requests.

## License

GPL-3.0-only. You may use, modify, and redistribute this freely, but any work built on it must also be open-source under the GPL. The BLEShark Nano firmware itself is a separate, closed-source product. For commercial (closed-source) licensing, contact `support@infishark.com`.
