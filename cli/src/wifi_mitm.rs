//! wifi mitm: router session, DNS holds, and optional captive HTTP.

use std::collections::HashMap;
use std::fs::File;
use std::io::{BufWriter, IsTerminal, Write};
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use anyhow::{Result, bail};
use infishark::protocol;
use infishark::wifi_mitm::{
    WifiDnsMode, WifiHttpMode, WifiMitmAction, WifiMitmOpts, WifiUpstream, append_ndjson,
    append_pcap,
};
use infishark::{Device, SavedNetwork, WifiScanOpts, pcap};

use crate::ui;

pub struct Opts {
    pub ssid: String,
    pub pass: String,
    pub steer: bool,
    pub pass_from_upstream: bool,
    pub hidden: bool,
    pub max_clients: u8,
    pub upstream: WifiUpstream,
    pub dns: Option<WifiDnsMode>,
    pub dns_server: Option<Ipv4Addr>,
    pub dns_log: bool,
    pub intercept: bool,
    pub intercept_ms: Option<u32>,
    pub http: WifiHttpMode,
    pub host_timeout_ms: u32,
    pub block: Vec<[u8; 6]>,
    pub rewrite: Vec<(String, Ipv4Addr)>,
    pub watch: Vec<(Ipv4Addr, u16, &'static str, &'static str)>,
    pub watch_bytes: u8,
    pub capture: Option<String>,
    pub verbose: bool,
    pub pcap_path: Option<String>,
}

enum UpChoice {
    Saved(SavedNetwork),
    Island,
}

pub struct Session {
    pub ssid: String,
    pub pass: String,
    pub upstream: WifiUpstream,
    pub steer: bool,
    pub pass_from_upstream: bool,
}

/// Fill in a SoftAP name, its WPA2 passphrase, and an upstream.
/// A missing name is typed, not scanned, unless the prompt is left blank.
pub fn resolve(
    dev: &mut Device,
    ssid: Option<String>,
    pass: Option<String>,
    upstream_index: Option<u8>,
    upstream_ssid: Option<String>,
    upstream_pass: Option<String>,
    upstream_none: bool,
    channel: Option<u8>,
    steer: bool,
    json: bool,
) -> Result<Session> {
    if channel.is_some() && !upstream_none {
        bail!("--channel is only used with --upstream-none");
    }
    let channel = channel.unwrap_or(1);
    let upstream_given = upstream_none || upstream_index.is_some() || upstream_ssid.is_some();
    if json && (ssid.is_none() || !upstream_given) {
        bail!("wifi mitm --json needs a SoftAP name and an upstream");
    }

    let mut ssid = match ssid {
        Some(s) => s,
        None => prompt_ap_name(dev)?,
    };
    let upstream = if upstream_none {
        WifiUpstream::None { channel }
    } else if let Some(index) = upstream_index {
        WifiUpstream::Saved(index)
    } else if let Some(name) = upstream_ssid {
        let pass = match upstream_pass {
            Some(p) => p,
            None => ui::prompt_password(&name)?,
        };
        WifiUpstream::Explicit { ssid: name, pass }
    } else {
        pick_upstream(dev, channel)?
    };
    let pass_given = pass.is_some();
    let mut pass = pass.unwrap_or_default();
    if ssid.is_empty() || ssid.len() > 32 {
        bail!("SoftAP name must be 1 to 32 characters");
    }
    let (steer, pass_from_upstream) =
        apply_steer(dev, &mut ssid, &mut pass, &upstream, steer, json)?;
    if !pass_given
        && !pass_from_upstream
        && pass.is_empty()
        && !json
        && std::io::stdin().is_terminal()
    {
        pass = ui::prompt_password(&ssid)?;
    }
    if !pass.is_empty() && !(8..=63).contains(&pass.len()) {
        bail!("SoftAP password must be empty or 8 to 63 characters");
    }
    Ok(Session {
        ssid,
        pass,
        upstream,
        steer,
        pass_from_upstream,
    })
}

fn prompt_ap_name(dev: &mut Device) -> Result<String> {
    let typed = ui::prompt_line("SoftAP name (blank scans): ")?;
    if typed.is_empty() {
        scan_ap_name(dev)
    } else {
        Ok(typed)
    }
}

fn apply_steer(
    dev: &mut Device,
    ssid: &mut String,
    pass: &mut String,
    upstream: &WifiUpstream,
    steer_flag: bool,
    json: bool,
) -> Result<(bool, bool)> {
    if matches!(upstream, WifiUpstream::None { .. }) {
        if steer_flag {
            bail!("--steer needs an upstream network");
        }
        return Ok((false, false));
    }
    let up_name = upstream_name(dev, upstream)?;
    if !names_match_for_deauth(ssid, &up_name) {
        if steer_flag {
            bail!("--steer needs the SoftAP name to match the upstream");
        }
        return Ok((false, false));
    }
    let interactive = !json && std::io::stdin().is_terminal();
    let want = if steer_flag {
        true
    } else if !interactive {
        false
    } else {
        ask(
            &format!(
                "Deauth {} and send its clients here?",
                ui::tty_text(&up_name)
            ),
            false,
        )?
    };
    if !want {
        return Ok((false, false));
    }
    let from_saved = pass.is_empty() && matches!(upstream, WifiUpstream::Saved(_));
    if pass.is_empty() {
        if let WifiUpstream::Explicit { pass: up, .. } = upstream {
            if !up.is_empty() {
                *pass = up.clone();
            }
        }
    } else if let WifiUpstream::Explicit { pass: up, .. } = upstream {
        if !up.is_empty() && up != pass {
            crate::log::warn(
                "SoftAP password does not match the upstream password; clients may not rejoin",
            );
        }
    } else if !pass.is_empty() {
        crate::log::warn("clients rejoin only if this password is the one saved on the upstream");
    }
    Ok((true, from_saved))
}

fn upstream_name(dev: &mut Device, upstream: &WifiUpstream) -> Result<String> {
    match upstream {
        WifiUpstream::None { .. } => Ok(String::new()),
        WifiUpstream::Explicit { ssid, .. } => Ok(ssid.clone()),
        WifiUpstream::Saved(index) => {
            let saved = dev.wifi_saved_list()?;
            Ok(saved
                .iter()
                .find(|n| n.index == *index)
                .map(|n| n.ssid.clone())
                .unwrap_or_default())
        }
    }
}

fn names_match_for_deauth(ssid: &str, upstream_ssid: &str) -> bool {
    !upstream_ssid.is_empty() && ssid == upstream_ssid
}

fn ask(prompt: &str, default_yes: bool) -> Result<bool> {
    let hint = if default_yes { "[Y/n]" } else { "[y/N]" };
    let line = ui::prompt_line(&format!("{prompt} {hint} "))?;
    Ok(match line.trim() {
        "" => default_yes,
        "y" | "Y" | "yes" => true,
        _ => false,
    })
}

fn scan_ap_name(dev: &mut Device) -> Result<String> {
    let sp = ui::Spinner::start("scanning networks");
    let nets = dev.wifi_scan(&WifiScanOpts {
        active: true,
        ..WifiScanOpts::default()
    });
    sp.stop();
    let mut nets = nets?;
    nets.retain(|n| !n.ssid.is_empty());
    Ok(ui::pick_network(&mut nets)?.ssid)
}

fn pick_upstream(dev: &mut Device, channel: u8) -> Result<WifiUpstream> {
    let saved = dev.wifi_saved_list()?;
    let mut choices: Vec<UpChoice> = saved.into_iter().map(UpChoice::Saved).collect();
    choices.push(UpChoice::Island);
    let pick = ui::pick_from_list(&choices, "select upstream [n]: ", |c| match c {
        UpChoice::Saved(n) => format!("slot {}  {}", n.index, ui::tty_text(&n.ssid)),
        UpChoice::Island => "no upstream".into(),
    })?;
    match pick {
        UpChoice::Saved(n) => Ok(WifiUpstream::Saved(n.index)),
        UpChoice::Island => Ok(WifiUpstream::None { channel }),
    }
}

pub fn run(mut dev: Device, opts: Opts) -> Result<()> {
    let mut spec = WifiMitmOpts::new(opts.ssid, opts.upstream);
    spec.pass = opts.pass;
    spec.steer = opts.steer;
    spec.pass_from_upstream = opts.pass_from_upstream;
    spec.hidden = opts.hidden;
    spec.max_clients = opts.max_clients;
    spec.block = opts.block;
    spec.http = opts.http;
    spec.host_timeout_ms = opts.host_timeout_ms;
    spec.dns_log = opts.dns_log;
    spec.intercept_dns = opts.intercept;
    spec.dns_server = opts.dns_server;
    if let Some(mode) = opts.dns {
        spec.dns = mode;
    } else if spec.http == WifiHttpMode::Portal {
        spec.dns = WifiDnsMode::Captive;
    }
    if opts.intercept {
        spec.intercept_timeout_ms = opts.intercept_ms.unwrap_or(500);
    }

    spec.capture_flows = true;
    spec.diagnostics = opts.verbose;
    let stamp = local_stamp();

    dev.set_read_timeout(Duration::from_millis(300))?;
    crate::signals::install_sigint();
    crate::signals::RUNNING.store(true, std::sync::atomic::Ordering::SeqCst);
    if opts.verbose {
        crate::log::info("starting Wi-Fi MITM (diagnostics enabled)");
    }
    let sp = (!opts.verbose).then(|| ui::Spinner::start("associating"));
    let started = dev.wifi_mitm_start(&spec, |v| {
        if opts.verbose && v.get("type").and_then(|t| t.as_str()) == Some("phase") {
            eprintln!("{v}");
        }
    });
    if let Some(sp) = sp {
        sp.stop();
    }
    let ident = match started {
        Ok(v) => v,
        Err(e) => {
            let _ = dev.stop_current_task();
            return Err(e.into());
        }
    };
    if let Err(e) = (|| -> Result<()> {
        for (name, addr) in &opts.rewrite {
            dev.wifi_mitm_control(&serde_json::json!({
                "op": "rewrite", "name": name, "a": addr.to_string()
            }))?;
        }
        for (ip, port, proto, dir) in &opts.watch {
            dev.wifi_mitm_control(&serde_json::json!({
                "op": "watch",
                "ip": ip.to_string(),
                "port": port,
                "proto": proto,
                "dir": dir,
                "bytes": opts.watch_bytes,
            }))?;
        }
        Ok(())
    })() {
        let _ = dev.stop_current_task();
        return Err(e);
    }
    let (pcap_path, pcap_writer) = match opts.pcap_path.as_deref() {
        Some(path) => open_pcap(path).map(|w| (path.to_string(), w)),
        None => reserve_pcap(&stamp),
    }
    .inspect_err(|_| {
        let _ = dev.stop_current_task();
    })?;
    let mut pcap_out = Some(pcap_writer);
    let mut capture = match opts.capture.as_ref() {
        Some(path) => match open_private(path) {
            Ok(file) => Some(BufWriter::new(file)),
            Err(e) => {
                let _ = dev.stop_current_task();
                return Err(e);
            }
        },
        None => None,
    };

    eprintln!("{ident}");
    let end = (|| -> Result<()> {
        while crate::signals::RUNNING.load(std::sync::atomic::Ordering::SeqCst) {
            match dev.next_event() {
                Ok((protocol::EVT_WIFI_MITM, payload)) => {
                    let event: serde_json::Value = serde_json::from_slice(&payload)?;
                    if let Some(writer) = capture.as_mut() {
                        append_ndjson(writer, &event)?;
                    }
                    if let Some(writer) = pcap_out.as_mut() {
                        append_pcap(writer, &event)?;
                    }
                    if event.get("held").and_then(|value| value.as_bool()) == Some(true) {
                        if let Some(id) = event.get("id").and_then(|value| value.as_u64()) {
                            dev.wifi_mitm_action(id as u16, WifiMitmAction::Allow)?;
                        }
                    }
                    if event.get("type").and_then(|value| value.as_str()) != Some("flow") {
                        eprintln!("{event}");
                    }
                }
                Ok(_) | Err(infishark::Error::Timeout) => {}
                Err(infishark::Error::Interrupted) => return Ok(()),
                Err(error) => return Err(error.into()),
            }
        }
        Ok(())
    })();
    let _ = dev.stop_current_task();
    if let Some(writer) = pcap_out.as_mut() {
        let _ = writer.flush();
    }
    if let Some(writer) = capture.as_mut() {
        let _ = writer.flush();
    }
    eprintln!("saved to {}", ui::tty_text(&pcap_path));
    end
}

fn tighten_private(file: &File, path: &str) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = file.metadata()?.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            file.set_permissions(std::fs::Permissions::from_mode(0o600))
                .map_err(|_| {
                    anyhow::anyhow!(
                        "{path}: mode is {mode:04o}, expected 0600, and it could not be changed"
                    )
                })?;
        }
    }
    let _ = path;
    Ok(())
}

fn open_private(path: &str) -> Result<File> {
    let file = ui::create_secure(path).map_err(|e| {
        let denied = e.chain().any(|c| {
            matches!(
                c.downcast_ref::<std::io::Error>().map(|io| io.kind()),
                Some(std::io::ErrorKind::PermissionDenied)
            )
        });
        if denied {
            anyhow::anyhow!("{path}: permission denied; the current directory is not writable")
        } else {
            e
        }
    })?;
    tighten_private(&file, path)?;
    Ok(file)
}

fn format_stamp(year: i32, month: i32, day: i32, hour: i32, min: i32, sec: i32) -> String {
    format!("{year:04}-{month:02}-{day:02}T{hour:02}{min:02}{sec:02}")
}

fn local_stamp() -> String {
    #[cfg(unix)]
    {
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as libc::time_t)
            .unwrap_or(0);
        let mut tm = std::mem::MaybeUninit::<libc::tm>::uninit();
        if !unsafe { libc::localtime_r(&secs, tm.as_mut_ptr()) }.is_null() {
            let tm = unsafe { tm.assume_init() };
            return format_stamp(
                tm.tm_year + 1900,
                tm.tm_mon + 1,
                tm.tm_mday,
                tm.tm_hour,
                tm.tm_min,
                tm.tm_sec,
            );
        }
    }
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let (year, month, day, hour, min, sec) = utc_parts(secs);
    format_stamp(year, month, day, hour, min, sec)
}

fn utc_parts(secs: u64) -> (i32, i32, i32, i32, i32, i32) {
    let ss = (secs % 60) as i32;
    let mm = ((secs / 60) % 60) as i32;
    let hh = ((secs / 3600) % 24) as i32;
    let z = (secs / 86400) as i64 + 719468;
    let era = z.div_euclid(146097);
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as i32;
    let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as i32;
    let y = (if m <= 2 { y + 1 } else { y }) as i32;
    (y, m, d, hh, mm, ss)
}

fn reserve_pcap(stamp: &str) -> Result<(String, BufWriter<File>)> {
    for n in 1..1000 {
        let path = if n == 1 {
            format!("{stamp}.pcap")
        } else {
            format!("{stamp}-{n}.pcap")
        };
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        match options.open(&path) {
            Ok(file) => return Ok((path, pcap_writer(file)?)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(anyhow::anyhow!("creating PCAP: {e}")),
        }
    }
    bail!("too many PCAP files for this timestamp")
}

fn open_pcap(path: &str) -> Result<BufWriter<File>> {
    pcap_writer(open_private(path)?)
}

fn pcap_writer(file: File) -> Result<BufWriter<File>> {
    let mut w = BufWriter::new(file);
    pcap::write_global_header(&mut w, pcap::LINKTYPE_RAW)?;
    w.flush()?;
    Ok(w)
}

pub fn parse_block(text: &str) -> Result<[u8; 6]> {
    let parts: Vec<&str> = text.split(|c| c == ':' || c == '-').collect();
    if parts.len() != 6 {
        bail!("block address must be six octets");
    }
    let mut mac = [0u8; 6];
    for (i, p) in parts.iter().enumerate() {
        mac[i] = u8::from_str_radix(p, 16).map_err(|_| anyhow::anyhow!("bad MAC {text}"))?;
    }
    Ok(mac)
}

pub fn parse_rewrite(text: &str) -> Result<(String, Ipv4Addr)> {
    let (name, addr) = text
        .split_once('=')
        .ok_or_else(|| anyhow::anyhow!("rewrite must be name=a.b.c.d"))?;
    Ok((name.to_string(), addr.parse()?))
}

fn static_word(word: &str) -> Result<(&'static str, Option<&'static str>)> {
    Ok(match word {
        "tcp" => ("tcp", None),
        "udp" => ("udp", None),
        "in" => ("tcp", Some("in")),
        "out" => ("tcp", Some("out")),
        "both" => ("tcp", Some("both")),
        _ => bail!("watch must be ip:port[/tcp|udp][/in|out|both]"),
    })
}

pub fn parse_watch(text: &str) -> Result<(Ipv4Addr, u16, &'static str, &'static str)> {
    let mut bits = text.split('/');
    let hostport = bits
        .next()
        .ok_or_else(|| anyhow::anyhow!("watch must be ip:port[/tcp|udp][/in|out|both]"))?;
    let mut proto = "tcp";
    let mut dir = "both";
    if let Some(word) = bits.next() {
        let (p, d) = static_word(word)?;
        proto = p;
        if let Some(d) = d {
            dir = d;
        }
    }
    if let Some(word) = bits.next() {
        dir = match word {
            "in" => "in",
            "out" => "out",
            "both" => "both",
            _ => bail!("watch direction must be in, out, or both"),
        };
    }
    let (ip, port) = hostport
        .rsplit_once(':')
        .ok_or_else(|| anyhow::anyhow!("watch must be ip:port[/tcp|udp][/in|out|both]"))?;
    Ok((ip.parse()?, port.parse()?, proto, dir))
}

#[cfg(test)]
mod diagnostic_tests {
    #[test]
    fn concurrent_pcap_reservations_preserve_existing_captures() {
        use rand::RngCore;
        use std::sync::{Arc, Barrier};
        let mut random = [0; 16];
        rand::rngs::OsRng.fill_bytes(&mut random);
        let dir = std::env::temp_dir().join(format!(
            "infishark-pcap-{}",
            infishark::hex::encode_lower(&random)
        ));
        std::fs::create_dir(&dir).unwrap();
        let stamp = super::format_stamp(1999, 12, 31, 23, 59, 59);
        assert_eq!(stamp, "1999-12-31T235959");
        let prefix = dir.join(stamp).to_str().unwrap().to_string();
        let existing = format!("{prefix}.pcap");
        std::fs::write(&existing, b"retained capture").unwrap();
        let start = Arc::new(Barrier::new(2));
        let workers: Vec<_> = (0..2)
            .map(|_| {
                let start = Arc::clone(&start);
                let prefix = prefix.clone();
                std::thread::spawn(move || {
                    start.wait();
                    let (path, writer) = super::reserve_pcap(&prefix).unwrap();
                    drop(writer);
                    path
                })
            })
            .collect();
        let mut paths: Vec<_> = workers.into_iter().map(|w| w.join().unwrap()).collect();
        paths.sort();
        assert_eq!(
            paths,
            [format!("{prefix}-2.pcap"), format!("{prefix}-3.pcap")]
        );
        assert_eq!(std::fs::read(existing).unwrap(), b"retained capture");
        for path in paths {
            assert_eq!(std::fs::metadata(&path).unwrap().len(), 24);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                assert_eq!(
                    std::fs::metadata(path).unwrap().permissions().mode() & 0o777,
                    0o600
                );
            }
        }
        std::fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn utc_parts_reads_the_unix_epoch() {
        assert_eq!(super::utc_parts(0), (1970, 1, 1, 0, 0, 0));
        assert_eq!(super::utc_parts(1_609_459_200), (2021, 1, 1, 0, 0, 0));
    }
}
