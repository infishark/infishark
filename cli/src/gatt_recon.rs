//! Inspect connection parameters of the open GATT link.

use anyhow::Result;
use crate::ui;

struct Link {
    addr: String,
    addr_type: u8,
    rssi: i32,
    /// 1.25 ms units.
    interval: u16,
    latency: u16,
    /// 10 ms units.
    timeout: u16,
    mtu: u16,
    encrypted: bool,
    bonded: bool,
    key_size: u8,
}

pub(crate) fn run(cli: &crate::Cli, dev: &mut infishark::Device) -> Result<()> {
    let spinner = ui::Spinner::start("reading link");
    let link = dev.gatt_link();
    spinner.stop();
    let link = parse_link(&link?);
    if cli.json {
        println!("{}", serde_json::to_string_pretty(&link_json(&link))?);
    } else {
        println!("{}", ui::tty_text(&link.addr));
        println!("{}", link_flags(&link));
        println!(
            "interval {}   latency {}   timeout {}   mtu {}",
            interval_text(link.interval), link.latency, timeout_text(link.timeout), link.mtu
        );
    }
    Ok(())
}

fn parse_link(v: &serde_json::Value) -> Link {
    Link {
        addr: v
            .get("addr")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_ascii_lowercase(),
        addr_type: u_field(v, "addr_type", u8::MAX as u64) as u8,
        rssi: v.get("rssi").and_then(|x| x.as_i64()).unwrap_or(0) as i32,
        interval: u_field(v, "interval", u16::MAX as u64) as u16,
        latency: u_field(v, "latency", u16::MAX as u64) as u16,
        timeout: u_field(v, "timeout", u16::MAX as u64) as u16,
        mtu: u_field(v, "mtu", u16::MAX as u64) as u16,
        encrypted: v
            .get("encrypted")
            .and_then(|x| x.as_bool())
            .unwrap_or(false),
        bonded: v.get("bonded").and_then(|x| x.as_bool()).unwrap_or(false),
        key_size: u_field(v, "key_size", u8::MAX as u64) as u8,
    }
}

fn u_field(v: &serde_json::Value, key: &str, max: u64) -> u64 {
    v.get(key).and_then(|x| x.as_u64()).unwrap_or(0).min(max)
}

fn link_flags(link: &Link) -> String {
    let mut parts = Vec::new();
    parts.push(if link.encrypted { "encrypted" } else { "open" });
    if link.bonded {
        parts.push("bonded");
    }
    let mut line = format!("{}, rssi {} dBm", parts.join(", "), link.rssi);
    if link.encrypted && link.key_size > 0 {
        line.push_str(&format!(", key {}", link.key_size));
    }
    line
}

fn interval_text(units: u16) -> String {
    format!("{} ms", trim_number(f64::from(units) * 1.25))
}

fn timeout_text(units: u16) -> String {
    let ms = u32::from(units) * 10;
    if ms >= 10_000 {
        format!("{} s", trim_number(f64::from(ms) / 1000.0))
    } else {
        format!("{ms} ms")
    }
}

fn trim_number(n: f64) -> String {
    format!("{n:.2}")
        .trim_end_matches('0')
        .trim_end_matches('.')
        .to_string()
}

fn link_json(l: &Link) -> serde_json::Value {
    serde_json::json!({
        "addr": l.addr,
        "addr_type": l.addr_type,
        "rssi": l.rssi,
        "interval": l.interval,
        "interval_ms": f64::from(l.interval) * 1.25,
        "latency": l.latency,
        "timeout": l.timeout,
        "timeout_ms": u32::from(l.timeout) * 10,
        "mtu": l.mtu,
        "encrypted": l.encrypted,
        "bonded": l.bonded,
        "key_size": l.key_size,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Synthetic stand-in. Not a device from a scan.
    const FIXTURE_ADDR: &str = "aa:bb:cc:00:00:01";


    #[test]
    fn link_json_keeps_the_fixture_address() {
        let v = serde_json::json!({
            "addr": "AA:BB:CC:00:00:01",
            "addr_type": 1,
            "rssi": -62,
            "interval": 9,
            "latency": 0,
            "timeout": 72,
            "mtu": 128,
            "encrypted": true,
            "bonded": true,
            "key_size": 16
        });
        let link = parse_link(&v);
        assert_eq!(link.addr, FIXTURE_ADDR);
        assert_eq!(interval_text(link.interval), "11.25 ms");
        assert_eq!(timeout_text(link.timeout), "720 ms");
        assert_eq!(link_flags(&link), "encrypted, bonded, rssi -62 dBm, key 16");
    }
}
