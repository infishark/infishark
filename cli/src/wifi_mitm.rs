//! wifi mitm: router session, DNS holds, and optional captive HTTP.

use std::io::IsTerminal;
use std::net::Ipv4Addr;
use std::time::Duration;

use anyhow::{Result, bail};
use infishark::protocol;
use infishark::wifi_mitm::{WifiDnsMode, WifiHttpMode, WifiMitmAction, WifiMitmOpts, WifiUpstream};
use infishark::{Device, SavedNetwork, WifiScanOpts};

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
    dev.set_read_timeout(Duration::from_millis(300))?;
    crate::signals::install_sigint();
    crate::signals::RUNNING.store(true, std::sync::atomic::Ordering::SeqCst);
    let result = (|| -> Result<()> {
        let identity = dev.wifi_mitm_start(&spec, |event| eprintln!("{event}"))?;
        eprintln!("{identity}");
        while crate::signals::RUNNING.load(std::sync::atomic::Ordering::SeqCst) {
            match dev.next_event() {
                Ok((protocol::EVT_WIFI_MITM, payload)) => {
                    let event: serde_json::Value = serde_json::from_slice(&payload)?;
                    eprintln!("{event}");
                    if event.get("held").and_then(|value| value.as_bool()) == Some(true) {
                        if let Some(id) = event.get("id").and_then(|value| value.as_u64()) {
                            dev.wifi_mitm_action(id as u16, WifiMitmAction::Allow)?;
                        }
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
    result
}
