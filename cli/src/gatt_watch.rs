//! Notification polling with a read-only check for lost GATT links.

use std::time::{Duration, Instant};

use infishark::{Device, Error, GattNotification, Result, protocol};

const POLL_TIMEOUT: Duration = Duration::from_millis(200);
const PROBE_TIMEOUT: Duration = Duration::from_secs(1);
const PROBE_INTERVAL: Duration = Duration::from_secs(2);
const DISCONNECTED: &str = "GATT disconnected; subscriptions ended; reconnect and subscribe again";

pub(crate) struct GattWatch {
    next_probe: Instant,
    interval: Duration,
    monitor_link: bool,
}

impl GattWatch {
    pub(crate) fn new() -> Self {
        Self {
            next_probe: Instant::now() + PROBE_INTERVAL,
            interval: PROBE_INTERVAL,
            monitor_link: true,
        }
    }

    /// A quiet subscription is healthy. Only an explicit disconnected reply
    /// ends it; older firmware can continue streaming without link monitoring.
    pub(crate) fn poll(&mut self, dev: &mut Device) -> Result<Option<GattNotification>> {
        dev.set_read_timeout(POLL_TIMEOUT)?;
        if self.monitor_link && Instant::now() >= self.next_probe {
            let result = self.probe(dev);
            self.next_probe = Instant::now() + self.interval;
            result?;
        }
        dev.poll_notification()
    }

    fn probe(&mut self, dev: &mut Device) -> Result<()> {
        dev.set_read_timeout(PROBE_TIMEOUT)?;
        // Avoid the SDK's BUSY retry/backoff while this poll owns the port.
        // The transport retains notifications received before the response.
        let response = dev.transact(protocol::CMD_BLE_GATT_LINK, b"");
        dev.set_read_timeout(POLL_TIMEOUT)?;
        let response = match response {
            Ok(response) => response,
            Err(Error::Timeout) => return Ok(()),
            Err(error) => return Err(error),
        };
        match response.error {
            protocol::ERR_UNKNOWN_COMMAND => {
                self.monitor_link = false;
                return Ok(());
            }
            protocol::ERR_BUSY => return Ok(()),
            _ => {}
        }
        let body: serde_json::Value = serde_json::from_slice(&response.body)?;
        if body.get("reason").and_then(|v| v.as_str()) == Some("not connected")
            || body.get("connected").and_then(|v| v.as_bool()) == Some(false)
        {
            return Err(Error::msg(DISCONNECTED));
        }
        if !response.is_ok() {
            return Err(Error::Device {
                code: response.error,
                message: response.json().into_owned(),
            });
        }
        Ok(())
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use serialport::SerialPort;
    use std::io::{Read, Write};

    fn device() -> (Device, serialport::TTYPort) {
        let (mut master, slave) = serialport::TTYPort::pair().unwrap();
        master.set_timeout(Duration::from_secs(5)).unwrap();
        let port = slave.name().unwrap();
        drop(slave);
        (Device::open(Some(&port), 200).unwrap(), master)
    }

    fn due_watch(interval: Duration) -> GattWatch {
        GattWatch {
            next_probe: Instant::now(),
            interval,
            monitor_link: true,
        }
    }

    fn frame(kind: u8, seq: u16, body: &[u8]) -> Vec<u8> {
        let mut frame = vec![0xB5, 0x5A, 0xC1, 1, kind];
        frame.extend_from_slice(&seq.to_le_bytes());
        frame.extend_from_slice(&(body.len() as u16).to_le_bytes());
        frame.extend_from_slice(body);
        let mut crc = 0xffffu16;
        for byte in &frame[3..] {
            crc ^= u16::from(*byte) << 8;
            for _ in 0..8 {
                crc = if crc & 0x8000 != 0 {
                    (crc << 1) ^ 0x1021
                } else {
                    crc << 1
                };
            }
        }
        frame.extend_from_slice(&crc.to_le_bytes());
        frame
    }

    fn read_probe(master: &mut serialport::TTYPort) -> u16 {
        let mut header = [0; 9];
        master.read_exact(&mut header).unwrap();
        assert_eq!(&header[..5], &[0xB5, 0x5A, 0xC1, 1, protocol::PKT_COMMAND]);
        let len = u16::from_le_bytes([header[7], header[8]]) as usize;
        let mut payload_crc = vec![0; len + 2];
        master.read_exact(&mut payload_crc).unwrap();
        assert_eq!(
            &payload_crc[..len],
            &protocol::CMD_BLE_GATT_LINK.to_le_bytes()
        );
        u16::from_le_bytes([header[5], header[6]])
    }

    fn reply(master: &mut serialport::TTYPort, seq: u16, error: u8, json: &str) {
        let mut body = protocol::CMD_BLE_GATT_LINK.to_le_bytes().to_vec();
        body.extend_from_slice(&[error, protocol::RESP_JSON]);
        body.extend_from_slice(json.as_bytes());
        master
            .write_all(&frame(protocol::PKT_RESPONSE, seq, &body))
            .unwrap();
    }

    fn notify(master: &mut serialport::TTYPort) {
        let mut body = protocol::EVT_BLE_NOTIFY.to_le_bytes().to_vec();
        body.push(protocol::RESP_JSON);
        body.extend_from_slice(br#"{"char":"2a19","handle":12,"is_notify":true,"hex":"4f4b"}"#);
        master
            .write_all(&frame(protocol::PKT_EVENT, 0, &body))
            .unwrap();
    }

    #[test]
    fn quiet_connected_subscription_survives_repeated_checks() {
        let (mut dev, mut master) = device();
        let peer = std::thread::spawn(move || {
            for _ in 0..2 {
                let seq = read_probe(&mut master);
                reply(
                    &mut master,
                    seq,
                    protocol::ERR_OK,
                    r#"{"addr":"00:11:22:33:44:55"}"#,
                );
            }
            master
        });
        let mut watch = due_watch(Duration::ZERO);
        assert!(watch.poll(&mut dev).unwrap().is_none());
        assert!(watch.poll(&mut dev).unwrap().is_none());
        let _master = peer.join().unwrap();
    }

    #[test]
    fn confirmed_disconnect_ends_the_subscription_with_recovery_guidance() {
        let (mut dev, mut master) = device();
        let peer = std::thread::spawn(move || {
            let seq = read_probe(&mut master);
            reply(
                &mut master,
                seq,
                protocol::ERR_INTERNAL,
                r#"{"error":"link failed","reason":"not connected","code":0}"#,
            );
            master
        });
        let error = due_watch(PROBE_INTERVAL).poll(&mut dev).unwrap_err();
        assert_eq!(error.to_string(), DISCONNECTED);
        let _master = peer.join().unwrap();
    }

    #[test]
    fn notifications_interleaved_with_a_link_probe_are_preserved() {
        let (mut dev, mut master) = device();
        let peer = std::thread::spawn(move || {
            let seq = read_probe(&mut master);
            notify(&mut master);
            reply(&mut master, seq, protocol::ERR_OK, r#"{"connected":true}"#);
            master
        });
        let note = due_watch(PROBE_INTERVAL).poll(&mut dev).unwrap().unwrap();
        assert_eq!(note.handle, 12);
        assert_eq!(note.hex, "4f4b");
        let _master = peer.join().unwrap();
    }

    #[test]
    fn unsupported_link_monitoring_still_receives_notifications_without_more_probes() {
        let (mut dev, mut master) = device();
        let peer = std::thread::spawn(move || {
            let seq = read_probe(&mut master);
            reply(
                &mut master,
                seq,
                protocol::ERR_UNKNOWN_COMMAND,
                r#"{"error":"unknown cmd"}"#,
            );
            notify(&mut master);
            master
        });
        let mut watch = due_watch(Duration::ZERO);
        assert_eq!(watch.poll(&mut dev).unwrap().unwrap().hex, "4f4b");
        let mut master = peer.join().unwrap();
        notify(&mut master);
        assert_eq!(watch.poll(&mut dev).unwrap().unwrap().hex, "4f4b");
        master.set_timeout(Duration::from_millis(30)).unwrap();
        assert_eq!(
            master.read(&mut [0; 1]).unwrap_err().kind(),
            std::io::ErrorKind::TimedOut
        );
    }

    #[test]
    fn probe_timeout_is_inconclusive_and_does_not_stop_later_notifications() {
        let (mut dev, mut master) = device();
        let peer = std::thread::spawn(move || {
            read_probe(&mut master);
            master
        });
        let mut watch = due_watch(PROBE_INTERVAL);
        assert!(watch.poll(&mut dev).unwrap().is_none());
        let mut master = peer.join().unwrap();
        notify(&mut master);
        assert_eq!(watch.poll(&mut dev).unwrap().unwrap().hex, "4f4b");
    }

    #[test]
    fn busy_probe_is_inconclusive_and_is_not_retried() {
        let (mut dev, mut master) = device();
        let peer = std::thread::spawn(move || {
            let seq = read_probe(&mut master);
            reply(&mut master, seq, protocol::ERR_BUSY, r#"{"error":"busy"}"#);
            master
        });
        let mut watch = due_watch(PROBE_INTERVAL);
        assert!(watch.poll(&mut dev).unwrap().is_none());
        let mut master = peer.join().unwrap();
        master.set_timeout(Duration::from_millis(30)).unwrap();
        assert_eq!(
            master.read(&mut [0; 1]).unwrap_err().kind(),
            std::io::ErrorKind::TimedOut
        );
        notify(&mut master);
        assert_eq!(watch.poll(&mut dev).unwrap().unwrap().hex, "4f4b");
    }

    #[test]
    fn serial_link_errors_propagate() {
        let (mut dev, master) = device();
        drop(master);
        assert!(matches!(
            GattWatch::new().poll(&mut dev),
            Err(Error::Closed | Error::Io(_) | Error::Serial(_))
        ));
    }
}
