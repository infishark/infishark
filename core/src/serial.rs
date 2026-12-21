use std::time::Duration;

use crate::error::{Context, Result};
use serialport::{SerialPort, SerialPortType};

use crate::transport::Transport;

pub const ESPRESSIF_VID: u16 = 0x303A;
const BAUD: u32 = 921_600;

pub fn open_device(
    port: Option<&str>,
    timeout_ms: u64,
) -> Result<(String, Transport<Box<dyn SerialPort>>)> {
    let path = match port {
        Some(p) => p.to_string(),
        None => auto_select()?,
    };
    let stream =
        open_port(&path, timeout_ms).with_context(|| format!("opening serial port {path}"))?;
    Ok((path, Transport::new_unbuffered(stream)))
}

/// Device-info JSON if a Nano answers on this path.
pub fn probe_device_info(path: &str, timeout_ms: u64) -> Option<serde_json::Value> {
    let stream = open_port(path, timeout_ms).ok()?;
    probe_stream(stream, |stream| {
        let _ = stream.clear(serialport::ClearBuffer::Output);
    })
}

fn open_port(path: &str, timeout_ms: u64) -> serialport::Result<Box<dyn SerialPort>> {
    serialport::new(path, port_baud(path))
        .timeout(Duration::from_millis(timeout_ms))
        .open()
}

fn port_baud(path: &str) -> u32 {
    // macOS sets baud with IOSSIOSPEED. Pseudo-terminals reject that ioctl with
    // ENOTTY, and serialport documents baud 0 for those devices. USB nodes keep
    // the Nano rate.
    #[cfg(target_os = "macos")]
    if is_macos_pty(path) {
        return 0;
    }
    let _ = path;
    BAUD
}

#[cfg(any(test, target_os = "macos"))]
fn is_macos_pty(path: &str) -> bool {
    // Slave ptys are `/dev/ttys000`. USB dial-in nodes are `/dev/tty.usbmodem…`.
    path.strip_prefix("/dev/ttys")
        .is_some_and(|rest| !rest.is_empty() && rest.chars().all(|c| c.is_ascii_hexdigit()))
        || path
            .strip_prefix("/dev/ptys")
            .is_some_and(|rest| !rest.is_empty() && rest.chars().all(|c| c.is_ascii_hexdigit()))
}

fn probe_stream<S: std::io::Read + std::io::Write>(
    stream: S,
    discard_unsent: impl FnOnce(&mut S),
) -> Option<serde_json::Value> {
    let mut transport = Transport::new_unbuffered(stream);
    let result = transport.transact(crate::protocol::CMD_DEVICE_INFO, b"");
    if result.is_err() {
        // A USB endpoint occupied by WebUSB may accept the probe into the host
        // queue without consuming it. Closing that TTY can wait forever for
        // the queued bytes, even after the response read has timed out.
        discard_unsent(transport.stream_mut());
    }
    let resp = result.ok()?;
    if !resp.is_ok() || resp.body.is_empty() {
        return None;
    }
    serde_json::from_slice(&resp.body).ok()
}

// No custom USB id on this chip. Espressif's vendor id is shared, so confirm
// with device-info.
pub fn auto_port() -> Result<String> {
    auto_select()
}

/// Espressif USB-CDC nodes, even if they do not answer device-info (bricked /
/// setup).
pub fn espressif_ports() -> Result<Vec<String>> {
    let ports = serialport::available_ports().context("listing serial ports")?;
    let mut espressif: Vec<String> = ports
        .into_iter()
        .filter_map(|p| match p.port_type {
            SerialPortType::UsbPort(usb) if usb.vid == ESPRESSIF_VID => Some(p.port_name),
            _ => None,
        })
        .collect();
    espressif.sort();
    Ok(prefer_cu_over_tty(espressif))
}

fn auto_select() -> Result<String> {
    let espressif = espressif_ports()?;
    // one device can still answer on more than one node
    let mut devices: Vec<(String, String)> = Vec::new();
    for path in &espressif {
        let Some(info) = probe_device_info(path, 800) else {
            continue;
        };
        let Some(serial) = info.get("serial").and_then(|v| v.as_str()) else {
            continue;
        };
        if devices.iter().any(|(_, s)| s == serial) {
            continue;
        }
        devices.push((path.clone(), serial.to_string()));
    }
    match devices.len() {
        1 => Ok(devices.remove(0).0),
        0 if espressif.is_empty() => bail!("no BLEShark Nano found; pass --port"),
        0 => bail!(
            "no BLEShark Nano found; Espressif port(s) present but not responding: {}. pass --port",
            espressif.join(", ")
        ),
        _ => bail!(
            "multiple BLEShark Nano devices found ({}); pass --port to choose",
            devices
                .iter()
                .map(|(p, _)| p.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ),
    }
}

/// BSD & macOS expose each USB serial endpoint as both a callout (`cu`) and a
/// dial-in (`tty`). Opening either talks to the same device; keeping both makes
/// one Nano look like two. `cu` is the best choice as no cf<->lr processing, it
/// waits for a real hardware connection, etc
pub fn prefer_cu_over_tty(paths: Vec<String>) -> Vec<String> {
    let callout_names: std::collections::BTreeSet<String> = paths
        .iter()
        .filter_map(|p| p.strip_prefix("/dev/cu.").map(str::to_string))
        .collect();

    paths
        .into_iter()
        .filter(|p| {
            p.strip_prefix("/dev/tty.")
                .map(|name| !callout_names.contains(name))
                .unwrap_or(true)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::prefer_cu_over_tty;

    #[test]
    fn unanswered_probe_discards_its_queued_request_before_closing() {
        use std::cell::Cell;
        use std::io::{Read, Write};
        struct BusyEndpoint<'a> {
            pending: bool,
            closed_with_pending: &'a Cell<bool>,
        }
        impl Read for BusyEndpoint<'_> {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::ErrorKind::TimedOut.into())
            }
        }
        impl Write for BusyEndpoint<'_> {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.pending = true;
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                panic!("an unresponsive serial endpoint must not be drained");
            }
        }
        impl Drop for BusyEndpoint<'_> {
            fn drop(&mut self) {
                self.closed_with_pending.set(self.pending);
            }
        }
        let closed_with_pending = Cell::new(false);
        let result = super::probe_stream(
            BusyEndpoint {
                pending: false,
                closed_with_pending: &closed_with_pending,
            },
            |stream| {
                stream.pending = false;
            },
        );
        assert!(result.is_none());
        assert!(
            !closed_with_pending.get(),
            "closing with queued USB output can block indefinitely"
        );
    }

    #[test]
    fn macos_pty_names_are_distinct_from_usb_tty_nodes() {
        assert!(super::is_macos_pty("/dev/ttys000"));
        assert!(super::is_macos_pty("/dev/ttys00a"));
        assert!(super::is_macos_pty("/dev/ptys000"));
        assert!(!super::is_macos_pty("/dev/tty.usbmodem13377"));
        assert!(!super::is_macos_pty("/dev/cu.usbmodem13377"));
        assert!(!super::is_macos_pty("/dev/ttyUSB0"));
        assert!(!super::is_macos_pty("/dev/ttys"));
    }

    #[cfg(unix)]
    #[test]
    fn reopening_a_pty_slave_by_name_succeeds() {
        use serialport::SerialPort;
        let (_master, slave) = serialport::TTYPort::pair().unwrap();
        let name = slave.name().expect("pty slave name");
        drop(slave);
        let (path, _transport) = super::open_device(Some(&name), 200).expect("reopen pty slave");
        assert_eq!(path, name);
    }

    #[test]
    fn macos_cu_port_wins_over_matching_tty_port() {
        let ports = vec![
            "/dev/cu.usbmodem13377".to_string(),
            "/dev/tty.usbmodem13377".to_string(),
        ];
        assert_eq!(prefer_cu_over_tty(ports), vec!["/dev/cu.usbmodem13377"]);
    }

    #[test]
    fn keeps_tty_port_when_no_matching_cu_port_exists() {
        let ports = vec!["/dev/ttyUSB0".to_string()];
        assert_eq!(prefer_cu_over_tty(ports), vec!["/dev/ttyUSB0"]);
    }

    #[test]
    fn keeps_unrelated_ports() {
        let ports = vec![
            "/dev/cu.usbmodem13377".to_string(),
            "/dev/tty.usbmodem99999".to_string(),
        ];
        assert_eq!(
            prefer_cu_over_tty(ports),
            vec!["/dev/cu.usbmodem13377", "/dev/tty.usbmodem99999"]
        );
    }
}
