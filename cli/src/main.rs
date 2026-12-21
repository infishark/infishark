mod adapter;
mod bridge;
mod crack;
mod ctf;
mod ctf_account;
mod ctf_http;
mod deauth;
mod flash;
mod fwota;
mod gatt_assigned;
mod gatt_format;
mod gatt_names;
mod gatt_recon;
mod gatt_watch;
mod handshake;
mod hid;
mod hidraw;
mod log;
mod manage;
mod monitor;
mod portal;
mod ports;
mod privs;
mod recon;
mod session;
mod shell;
mod signals;
mod target;
mod tx;
mod ui;
mod updater;
mod vendors;
mod wifi_analysis;
mod wifi_mitm;

use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, Result, bail};
use clap::{Args, Parser, Subcommand};
use serde::Serialize;

use gatt_format::{ValueFormat, WriteFormat};

use infishark::client::Device;
use infishark::ir::IrCapture;
use infishark::ir_file::IrRemote;
use infishark::json::insert_opt;
use infishark::model::{
    AdapterConfig, AdapterTarget, BleScanOpts, GattConnectOpts, PortalOpts, WifiScanOpts,
};
use infishark::{hex, pcap};

#[derive(Debug, Parser)]
#[command(
    name = "infishark",
    version,
    about = "Command-line tools for interacting with InfiShark devices"
)]
struct Cli {
    #[arg(long, global = true)]
    port: Option<String>,

    #[arg(long, global = true)]
    json: bool,

    /// Show the compact wordmark banner instead of the large shark.
    #[arg(long, global = true)]
    no_banner: bool,

    #[arg(long, global = true, default_value_t = 2000)]
    timeout_ms: u64,

    #[command(subcommand)]
    command: Option<Command>,
}

impl Cli {
    fn open(&self, timeout: u64) -> Result<Device> {
        let mut dev = Device::open(self.port.as_deref(), timeout)?;
        session::bind(Some(dev.port()));
        warn_firmware(&mut dev)?;
        Ok(dev)
    }
}

fn warn_firmware(dev: &mut Device) -> Result<()> {
    if session::tables().identity_checked() {
        return Ok(());
    }
    let port = dev.port().to_string();
    warn_firmware_with(&port, || dev.firmware_identity())
}

fn warn_firmware_with(
    port: &str,
    identity: impl FnOnce() -> infishark::Result<infishark::fw::DeviceFw>,
) -> Result<()> {
    match identity() {
        Ok(id) => {
            let mut state = session::tables();
            state.bind(port);
            state.observe_identity(&id);
            drop(state);
            if id.mode == "ctf" {
                return Ok(());
            }
            if let Some(w) = id.warning() {
                log::warn(w);
                log::info("update with `infishark device update` or `infishark flash latest`");
            }
        }
        Err(infishark::Error::Interrupted) => return Err(signals::cancelled()),
        Err(_) => {}
    }
    Ok(())
}

#[derive(Debug, Args)]
struct DbOpts {
    #[arg(long, global = true)]
    oui_db: Option<String>,

    #[arg(long, global = true)]
    company_db: Option<String>,
}

#[derive(Debug, Subcommand)]
#[allow(clippy::large_enum_variant)]
enum Command {
    /// List connected serial ports; Espressif/Nano devices are probed and
    /// identified.
    Ports {
        /// Include low-level system serial ports such as Linux /dev/ttyS*.
        #[arg(long)]
        all: bool,
    },
    /// Device info, status, and USB firmware update.
    Device {
        #[command(subcommand)]
        action: DeviceCmd,
    },
    /// Wi-Fi tools.
    Wifi {
        /// Local OUI (vendor) database override.
        #[arg(long, global = true)]
        oui_db: Option<String>,
        #[command(subcommand)]
        action: WifiCmd,
    },
    /// BLE tools.
    Ble {
        #[command(flatten)]
        db: DbOpts,
        #[command(subcommand)]
        action: BleCmd,
    },
    /// IR tools.
    Ir {
        #[command(subcommand)]
        action: IrCmd,
    },
    /// On-device file store.
    Files {
        #[command(subcommand)]
        action: FilesCmd,
    },
    /// Management tools - OUI & company databases
    Manage {
        #[command(flatten)]
        db: DbOpts,
        #[command(subcommand)]
        action: manage::ManageCmd,
    },
    /// Update the infishark CLI binary to the latest published release.
    Update {
        /// Check available releases without replacing the CLI.
        #[arg(long)]
        check: bool,
    },
    /// Flash Nano firmware over USB.
    Flash {
        #[command(subcommand)]
        action: Option<FlashCmd>,
    },
    /// Hardware CTF.
    Ctf {
        #[command(subcommand)]
        action: CtfCmd,
    },
}

#[derive(Debug, Clone, Args)]
struct CtfApiOpts {
    /// CTF API base (default https://ctf.infishark.com).
    #[arg(long)]
    url: Option<String>,
    /// Override the saved account token (or INFISHARK_CTF_TOKEN / CTF_TOKEN).
    #[arg(long)]
    token: Option<String>,
    /// Legacy shared-token player id; ignored for account-token identity.
    #[arg(long)]
    user: Option<String>,
}

#[derive(Debug, Subcommand)]
enum DeviceCmd {
    /// Identity: serial, firmware, MAC, flash.
    Info,
    /// Live status: uptime, heap, battery, mesh.
    Status,
    /// Flash latest firmware (same as `flash latest`).
    Update {
        #[command(flatten)]
        ch: FlashChannel,
    },
}

#[derive(Debug, Args)]
struct FlashChannel {
    /// Use the beta channel.
    #[arg(long)]
    beta: bool,
    /// Skip the confirm prompt.
    #[arg(long, short = 'y')]
    yes: bool,
}

#[derive(Debug, Subcommand)]
enum FlashCmd {
    /// List firmware channels and latest tags.
    Versions,
    /// Install latest firmware.
    Latest {
        #[command(flatten)]
        ch: FlashChannel,
    },
    /// Install BLEShark Setup.
    Setup {
        /// Setup tag (default: latest).
        tag: Option<String>,
        /// Skip the confirm prompt.
        #[arg(long, short = 'y')]
        yes: bool,
        /// Keep on-device files and settings (skip full flash erase).
        #[arg(long)]
        keep_storage: bool,
    },
    /// Install a specific tag.
    Install {
        tag: String,
        #[command(flatten)]
        ch: FlashChannel,
    },
    /// Write a local .bin at the selected offset (defaults to the app
    /// partition).
    Write {
        /// Path to the application image.
        bin: PathBuf,
        /// App-partition offset (hex like 0x10000 or decimal). Defaults to
        /// 0x10000.
        #[arg(long)]
        offset: Option<String>,
        /// Skip the confirm prompt.
        #[arg(long, short = 'y')]
        yes: bool,
    },
    /// Restore stock firmware (same as `flash latest`).
    Restore {
        #[command(flatten)]
        ch: FlashChannel,
    },
}

#[derive(Debug, Subcommand)]
enum CtfCmd {
    /// Register, verify, log in, or manage your CTF account and tokens.
    Account {
        #[command(subcommand)]
        action: crate::ctf_account::Command,
        /// CTF API base; saved tokens are bound to this exact endpoint.
        #[arg(long, global = true)]
        url: Option<String>,
    },
    /// Show your account's issued and solved challenges.
    Stats {
        #[command(flatten)]
        api: CtfApiOpts,
    },
    /// List challenges from the CTF server.
    Challenges {
        #[command(flatten)]
        api: CtfApiOpts,
    },
    /// Download and verify a box, flash it, and load a RAM flag.
    Start {
        /// Challenge slug, or a .bin path with --local.
        target: String,
        /// Optional local .bin override; required with --local.
        bin: Option<PathBuf>,
        /// Skip the CTF server; generate a local flag and wait at flag>.
        #[arg(long)]
        local: bool,
        /// Skip the confirm prompt.
        #[arg(long, short = 'y')]
        yes: bool,
        #[command(flatten)]
        api: CtfApiOpts,
    },
    /// Read a challenge hint, with more detail at each level.
    Hint {
        /// Challenge slug.
        slug: String,
        /// Hint level (starts at 1).
        #[arg(default_value_t = 1, value_parser = clap::value_parser!(u32).range(1..))]
        level: u32,
        #[command(flatten)]
        api: CtfApiOpts,
    },
    /// Restart the box like the left+right button chord; keep its loaded flag.
    Reset,
    /// Reload the connected CTF challenge (auto-detected from firmware).
    Load {
        /// Optional assertion: must match the connected firmware's challenge.
        slug: Option<String>,
        #[command(flatten)]
        api: CtfApiOpts,
    },
    /// Submit a flag{...} string.
    Submit {
        /// Challenge slug.
        challenge: String,
        /// The flag string (flag{...}, not a hex dump).
        flag: String,
        #[command(flatten)]
        api: CtfApiOpts,
    },
}

#[derive(Debug, Subcommand)]
enum IrCmd {
    /// Blast the TV-B-Gone power-off sweep.
    Tvbgone,
    /// Transmit a code, a `.ir` button, or a cached capture with --capture.
    Tx {
        /// Protocol name, or path to a `.ir` file.
        #[arg(required_unless_present = "capture", conflicts_with = "capture")]
        target: Option<String>,
        /// Hex data (protocol mode), or button name/# (file mode).
        arg: Option<String>,
        /// Capture index from the last `ir rx` session (1-based #).
        #[arg(long, conflicts_with_all = ["target", "arg", "bits"])]
        capture: Option<usize>,
        /// Bit count (protocol mode; 0 = the protocol's default).
        #[arg(long, default_value_t = 0)]
        bits: u16,
        /// Repeat count for decoded codes (0 = the protocol's minimum).
        #[arg(long, default_value_t = 0)]
        repeats: u16,
    },
    /// Transmit raw carrier timings.
    Raw {
        /// Carrier frequency, kHz.
        #[arg(long, default_value_t = 38)]
        khz: u16,
        /// Mark/space durations in microseconds, comma-separated.
        #[arg(long, value_delimiter = ',')]
        timings: Vec<u16>,
    },
    /// Listen for IR and print captures (Ctrl-C to stop).
    Rx {
        /// Exit after the first capture.
        #[arg(long)]
        once: bool,
        /// Include raw timings in the live table (default: summary only).
        #[arg(long, short = 'v')]
        verbose: bool,
        /// Write the session to a `.ir` file on stop.
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Install a `.ir` file into an on-device remote slot (1-5).
    Push {
        /// Path to a `.ir` file.
        file: PathBuf,
        /// Remote slot to overwrite (1-5).
        #[arg(long, short)]
        slot: u8,
    },
    /// Show detail for a capture from the last `ir rx` session (1-based #).
    Show {
        /// Capture index from the last session table; omit to re-list.
        index: Option<usize>,
    },
    /// Save captures from the last `ir rx` session to a local `.ir` file.
    Save {
        /// Destination file.
        file: PathBuf,
        /// Capture indexes (1-based, comma/space-separated); omit to save all.
        #[arg(value_delimiter = ',')]
        captures: Vec<usize>,
    },
}

#[derive(Debug, Subcommand)]
enum FilesCmd {
    /// List device files and storage usage, largest first.
    Ls,
    /// Copy a file off the device (to `--out`, else stdout).
    Pull {
        /// Device path, alias, or row # from the last `files ls`.
        file: String,
        /// Destination file; omit to write raw bytes to stdout.
        #[arg(long, short)]
        out: Option<PathBuf>,
    },
    /// Upload a local file to a writable device path or alias.
    Push {
        /// Local source file.
        src: PathBuf,
        /// Device destination path or alias (e.g. `remote1`, `ducky`).
        #[arg(long, short)]
        dest: String,
    },
    /// Delete a file (only files the device marks deletable).
    Rm {
        /// Device path, alias, or row # from the last `files ls`.
        file: String,
    },
}

#[derive(Debug, Subcommand)]
#[allow(clippy::large_enum_variant)]
enum WifiCmd {
    /// Scan for Wi-Fi networks and print them (also retained for `wifi list`).
    Scan {
        /// Active scan (probe-request bursts) instead of passive listen-only.
        #[arg(long)]
        active: bool,
        /// Per-channel dwell time in ms (0 = driver default ~300).
        #[arg(long)]
        dwell: Option<u32>,
        /// Restrict to a single channel (1-14); 0/omitted = all.
        #[arg(long, value_parser = clap::value_parser!(u8).range(0..=14))]
        channel: Option<u8>,
        /// Exclude hidden-SSID APs (default includes them).
        #[arg(long)]
        no_hidden: bool,
        /// Only report this SSID.
        #[arg(long)]
        ssid: Option<String>,
        /// Only report this BSSID (AA:BB:CC:DD:EE:FF).
        #[arg(long)]
        bssid: Option<String>,
        /// Extra columns (ciphers, bandwidth, secondary, country, risk flags).
        #[arg(long, short = 'v')]
        verbose: bool,
    },
    /// Print the last Wi-Fi scan results.
    List {
        /// Extra columns (ciphers, bandwidth, secondary, country, risk flags).
        #[arg(long, short = 'v')]
        verbose: bool,
    },
    /// Show full detail for one AP from the last scan (#, SSID, or BSSID).
    Show {
        /// Scan table row #, SSID, or BSSID.
        target: String,
    },
    /// Lock an AP's channel and watch clients, probes, and airtime. The tables
    /// refresh while it listens.
    Recon {
        /// Scan table row #, SSID, or BSSID (omit to pick interactively).
        target: Option<String>,
        /// Target AP by SSID (strongest BSSID if several).
        #[arg(long)]
        ssid: Option<String>,
        /// Target AP by BSSID.
        #[arg(long, conflicts_with = "ssid")]
        bssid: Option<String>,
        /// Stop after this many seconds. Default is until Ctrl-C.
        #[arg(long, short = 't', default_value_t = 0)]
        seconds: u64,
    },
    /// Manage the networks saved on the device (used by Connect, the adapter,
    /// OTA updates, and more).
    Saved {
        #[command(subcommand)]
        action: SavedCmd,
    },
    /// Run the device as a USB Wi-Fi adapter (Linux-only for now, root): it
    /// joins a saved network and tunnels host traffic over SLIP.
    Adapter {
        /// Saved-network slot to join (omit to pick interactively; see `wifi
        /// saved list`).
        index: Option<u8>,
        /// Join these credentials directly instead of a saved slot (not
        /// persisted to the device).
        #[arg(long, conflicts_with = "index")]
        ssid: Option<String>,
        /// Password for --ssid (prompted if omitted; blank = open).
        #[arg(long, requires = "ssid")]
        pass: Option<String>,
        /// Associate with a per-association random MAC.
        #[arg(long)]
        randomize_mac: bool,
        /// DHCP hostname the target LAN sees.
        #[arg(long)]
        hostname: Option<String>,
        /// tun interface name.
        #[arg(long, default_value = "ishark0")]
        ifname: String,
        /// Tunnel MTU.
        #[arg(long, default_value_t = 1400)]
        mtu: u32,
        /// TCP MSS clamp on the tunnel (avoids PMTUD blackholes through the
        /// NAT).
        #[arg(long, default_value_t = 1360)]
        mss: u32,
        /// Route ALL host traffic through the tunnel (saves/restores the
        /// default route).
        #[arg(long)]
        route_all: bool,
        /// Start with the device's OLED status screen off (max throughput).
        /// Toggle live with 'd'.
        #[arg(long)]
        no_oled: bool,
    },
    /// Stream a live pcap of 802.11 frames (pipe to Wireshark, or --out a
    /// file).
    Monitor {
        /// Channel to capture on (1-14). Default is 1. Ignored when
        /// associating (--ssid / --index); the AP's channel is used.
        #[arg(long, default_value_t = 1, value_parser = clap::value_parser!(u8).range(1..=14))]
        channel: u8,
        /// Join this SSID before enabling promisc (stay associated).
        #[arg(long, conflicts_with = "index")]
        ssid: Option<String>,
        /// Password for --ssid (omit or empty = open).
        #[arg(long, requires = "ssid")]
        pass: Option<String>,
        /// Join a saved-network slot before promisc (see `wifi saved list`).
        #[arg(long, conflicts_with = "ssid")]
        index: Option<u8>,
        /// Named filter preset: all, eapol, deauth, probe-req, beacons,
        /// no-beacons. Combine with address, RSSI, PHY, length, byte-match,
        /// or dedup refinements; frame types/subtypes and EtherType stay fixed.
        #[arg(long)]
        filter: Option<String>,
        /// Raw: frame types to forward (mgmt,data,ctrl).
        #[arg(long, value_delimiter = ',')]
        r#type: Vec<String>,
        /// Raw: mgmt subtypes (names or 0-15) to forward, or drop with --block.
        #[arg(long, value_delimiter = ',')]
        subtype: Vec<String>,
        /// Raw: ctrl subtypes (bar,ba,ps-poll,rts,cts,ack,cf-end or 0-15).
        #[arg(long, value_delimiter = ',')]
        ctrl_subtype: Vec<String>,
        /// Raw: data subtypes (data,null,qos-data,qos-null or 0-15).
        #[arg(long, value_delimiter = ',')]
        data_subtype: Vec<String>,
        /// Raw: invert the subtype masks (forward all but the listed subtypes).
        #[arg(long)]
        block: bool,
        /// Raw: data-frame EtherType gate (eapol,arp,ipv4,ipv6 or a hex value).
        #[arg(long)]
        ethertype: Option<String>,
        /// Raw: only frames carrying this MAC in addr1/addr2/addr3.
        /// A row # from the last `wifi scan` uses that AP's BSSID.
        #[arg(long, visible_alias = "addr")]
        bssid: Option<String>,
        /// Raw: drop frames weaker than this RSSI (dBm).
        #[arg(long, allow_hyphen_values = true)]
        min_rssi: Option<i8>,
        /// Raw: drop frames stronger than this RSSI (dBm).
        #[arg(long, allow_hyphen_values = true)]
        max_rssi: Option<i8>,
        /// Raw: match PHY (legacy,ht,vht,he or 0-3); the C3 radio only reports
        /// legacy/ht.
        #[arg(long)]
        phy: Option<String>,
        /// Raw: drop frames shorter than this many bytes.
        #[arg(long)]
        min_len: Option<u16>,
        /// Raw: drop frames longer than this many bytes.
        #[arg(long)]
        max_len: Option<u16>,
        /// Raw: drop retransmitted duplicates (same addr2+seq within ~500 ms).
        #[arg(long)]
        dedup: bool,
        /// Raw: only Protected (encrypted) frames.
        #[arg(long, conflicts_with = "unencrypted")]
        encrypted: bool,
        /// Raw: only cleartext frames.
        #[arg(long)]
        unencrypted: bool,
        /// Raw: custom byte predicate OFFSET:HEX[/HEXMASK] (repeatable, <=8).
        #[arg(long = "match", value_name = "OFF:HEX[/MASK]")]
        r#match: Vec<String>,
        /// Raw: sugar for a 3-byte OUI in addr2 (hex or colon form).
        #[arg(long)]
        vendor: Option<String>,
        /// Raw: sugar for a source MAC in addr2.
        #[arg(long)]
        src: Option<String>,
        /// Raw: sugar for a destination MAC in addr1.
        #[arg(long)]
        dst: Option<String>,
        /// Write the pcap to a file instead of stdout.
        #[arg(long)]
        out: Option<String>,
    },
    /// Inject an 802.11 frame (named template or --hex), optionally as a burst.
    Tx {
        /// Named template. Omit when using --hex.
        #[arg(value_enum, value_name = "TEMPLATE", required_unless_present = "hex")]
        template: Option<tx::Template>,
        /// Full MAC frame as hex, no FCS (the radio appends it).
        #[arg(long, conflicts_with = "template")]
        hex: Option<String>,
        /// Channel (1-14). 0 = device current, or AP channel after a scan pick.
        /// Beacon: 0 = channel 6 when synthesizing.
        #[arg(long, default_value_t = 0, value_parser = clap::value_parser!(u8).range(0..=14))]
        channel: u8,
        /// TX attempts per target (0 = until Ctrl-C). Runs on-device.
        #[arg(long, default_value_t = 1)]
        count: u16,
        /// Gap between on-device TX attempts in ms (not 802.11 Duration/ID).
        #[arg(long, default_value_t = 0)]
        interval_ms: u16,
        /// AP MAC (alias of --bssid), or a row # from the last `wifi scan`.
        /// If omitted for AP-required templates, scan + pick. Beacon: omitted
        /// = local BSSID (no scan).
        #[arg(long)]
        ap: Option<String>,
        /// AP BSSID, a raw MAC needs --channel and a row # from the last
        /// `wifi scan` uses that AP's channel.
        #[arg(long)]
        bssid: Option<String>,
        /// Scan filter for AP-required templates. Beacon/probe-req: the
        /// advertised or probed SSID (no scan).
        #[arg(long)]
        ssid: Option<String>,
        /// Station MAC (default: broadcast on deauth/disassoc).
        #[arg(long)]
        sta: Option<String>,
        /// Receiver address (control templates).
        #[arg(long)]
        ra: Option<String>,
        /// Transmitter address (rts/bar/ps-poll; default AP when applicable).
        #[arg(long)]
        ta: Option<String>,
        /// 802.11 reason code (deauth/disassoc).
        #[arg(long, default_value_t = 7)]
        reason: u16,
        /// Duration/ID (rts/cts/bar).
        #[arg(long, default_value_t = 0)]
        duration: u16,
        /// Association id (ps-poll).
        #[arg(long, default_value_t = 1)]
        aid: u16,
        /// TID (qos-null, qos-data, bar).
        #[arg(long, default_value_t = 0)]
        tid: u8,
        /// Starting sequence number (bar).
        #[arg(long, default_value_t = 0)]
        ssn: u16,
        /// MSDU payload hex (data / qos-data).
        #[arg(long)]
        payload: Option<String>,
    },
    /// Deauth an AP's clients until Ctrl-C; picker or --ssid/--bssid.
    Deauth {
        /// Target AP by name; hits every BSSID advertising it.
        #[arg(long)]
        ssid: Option<String>,
        /// Target a single AP by BSSID (needs --channel), or a row # from the
        /// last `wifi scan`.
        #[arg(long, conflicts_with = "ssid")]
        bssid: Option<String>,
        /// Channel of a raw --bssid. Omitted when --bssid is a scan row #.
        #[arg(long, requires = "bssid", value_parser = clap::value_parser!(u8).range(1..=14))]
        channel: Option<u8>,
        /// Deauth one station (default: broadcast to all clients).
        #[arg(long)]
        client: Option<String>,
        /// 802.11 reason code.
        #[arg(long, default_value_t = 7)]
        reason: u16,
        /// Delay between deauth rounds in ms.
        #[arg(long, default_value_t = 0)]
        interval_ms: u64,
    },
    /// Capture a WPA handshake (PMKID + 4-way); picker or --ssid/--bssid.
    Handshake {
        /// Target AP by name; strongest BSSID if several.
        #[arg(long)]
        ssid: Option<String>,
        /// Target a single AP by BSSID (needs --channel), or a row # from the
        /// last `wifi scan`.
        #[arg(long, conflicts_with = "ssid")]
        bssid: Option<String>,
        /// Channel of a raw --bssid. Omitted when --bssid is a scan row #.
        #[arg(long, requires = "bssid", value_parser = clap::value_parser!(u8).range(1..=14))]
        channel: Option<u8>,
        /// Deauth one station (default: broadcast until a client is seen).
        #[arg(long)]
        client: Option<String>,
        /// 802.11 deauth reason code.
        #[arg(long, default_value_t = 7)]
        reason: u16,
        /// Solicit the clientless PMKID only; never deauth.
        #[arg(long)]
        pmkid_only: bool,
        /// Skip PMKID solicitation; force the 4-way by deauth only.
        #[arg(long, conflicts_with = "pmkid_only")]
        no_pmkid: bool,
        /// Sniff only: never transmit (no solicitation, no deauth).
        #[arg(long, conflicts_with_all = ["pmkid_only", "no_pmkid", "client"])]
        passive: bool,
        /// Keep collecting after the first crackable capture.
        #[arg(long)]
        continuous: bool,
        /// Deauth frames per burst (cold start uses at least 5).
        #[arg(long, default_value_t = 5)]
        deauth_count: u32,
        /// Delay between deauth bursts in ms (also floors the post-burst
        /// quiet).
        #[arg(long, default_value_t = 2000)]
        deauth_interval: u64,
        /// PMKID solicitation attempts.
        #[arg(long, default_value_t = 5)]
        solicit_count: u32,
        /// Delay between PMKID solicitations in ms.
        #[arg(long, default_value_t = 1000)]
        solicit_interval: u64,
        /// Seconds to hold on each AP (0 = until Ctrl-C).
        #[arg(long, default_value_t = 60)]
        timeout: u64,
        /// Extra seconds to hold after the last EAPOL frame before moving on.
        #[arg(long, default_value_t = 10)]
        grace: u64,
        /// Output base path; writes <out>.pcap (+ <out>.22000). Default
        /// hs_<target>.
        #[arg(long)]
        out: Option<String>,
        /// Write only the pcap; skip the .22000.
        #[arg(long)]
        pcap_only: bool,
        /// After capture, hand the .22000 to hashcat.
        #[arg(long)]
        crack: bool,
        /// Wordlist for --crack (default: bundled rockyou top-100k).
        #[arg(long, requires = "crack")]
        wordlist: Option<String>,
    },
    /// Run the captive portal (SoftAP + captive DNS). With --dir, stream
    /// HTML from the host; omit --dir to use the device's stored/sample page.
    Portal {
        /// Directory of pages (index.html at /). Host-streams bodies over USB.
        #[arg(long)]
        dir: Option<PathBuf>,
        /// Print request headers, arguments, and full event details.
        #[arg(long, short = 'v')]
        verbose: bool,
        /// SoftAP SSID (default: device settings, usually "Portal").
        #[arg(long)]
        ssid: Option<String>,
        /// WPA2-PSK passphrase (omit or empty = open network).
        #[arg(long)]
        pass: Option<String>,
        /// SoftAP channel 1-13 (default 1).
        #[arg(long, value_parser = clap::value_parser!(u8).range(1..=13))]
        channel: Option<u8>,
        /// Hide the SSID in beacons.
        #[arg(long)]
        hidden: bool,
        /// Max concurrent SoftAP stations (1-10, default 4).
        #[arg(long)]
        max_clients: Option<u8>,
        /// Spoof SoftAP BSSID (AA:BB:CC:DD:EE:FF).
        #[arg(long, conflicts_with = "random_mac")]
        mac: Option<String>,
        /// Random locally-administered SoftAP MAC.
        #[arg(long)]
        random_mac: bool,
        /// SoftAP / captive gateway IP (default 192.0.2.1).
        #[arg(long)]
        ip: Option<String>,
        /// SoftAP netmask (default 255.255.255.0).
        #[arg(long)]
        netmask: Option<String>,
        /// Beacon interval in ms (50-3000, default 100).
        #[arg(long)]
        beacon_ms: Option<u16>,
        /// Augment credential JSON with UA / RF fingerprint fields.
        #[arg(long)]
        detailed_capture: bool,
        /// Host body wait timeout in ms (host-content mode).
        #[arg(long)]
        host_timeout_ms: Option<u32>,
    },
    /// Route clients through the Nano and watch DNS, flows, or captive HTTP.
    /// With no name, ask for one. Leave that prompt blank to scan.
    Mitm {
        /// SoftAP name clients see. Omit to type one.
        ssid: Option<String>,
        /// SoftAP passphrase. WPA2 when set (8-63). Omit to be asked; blank is
        /// open.
        #[arg(long)]
        pass: Option<String>,
        /// Deauth the upstream so its clients rejoin this AP.
        /// The SoftAP name must already match that network.
        #[arg(long)]
        steer: bool,
        /// Hide the SSID.
        #[arg(long)]
        hidden: bool,
        /// Max associated clients (1-10).
        #[arg(long, default_value_t = 4)]
        max_clients: u8,
        /// Upstream saved-network slot.
        #[arg(long, conflicts_with_all = ["upstream_ssid", "upstream_none"])]
        upstream_index: Option<u8>,
        /// Upstream SSID, instead of a saved slot.
        #[arg(long, conflicts_with = "upstream_none")]
        upstream_ssid: Option<String>,
        /// Password for --upstream-ssid. Empty means open. Prompted if omitted.
        #[arg(long, requires = "upstream_ssid")]
        upstream_pass: Option<String>,
        /// No upstream. The access point is an island on --channel.
        #[arg(long)]
        upstream_none: bool,
        /// Channel 1-13. Only with --upstream-none.
        #[arg(long)]
        channel: Option<u8>,
        /// forward, captive, or static.
        #[arg(long)]
        dns: Option<String>,
        /// Resolver offered when --dns static.
        #[arg(long)]
        dns_server: Option<String>,
        /// Log DNS names.
        #[arg(long)]
        dns_log: bool,
        /// Hold DNS questions so a script can allow, drop, or replace them.
        /// This command auto-allows.
        #[arg(long)]
        intercept_dns: bool,
        /// Hold budget in ms. Default 500 when intercept is on.
        #[arg(long)]
        intercept_timeout_ms: Option<u32>,
        /// off or portal.
        #[arg(long, default_value = "off")]
        http: String,
        /// Captive HTTP wait, ms.
        #[arg(long, default_value_t = 15000)]
        host_timeout_ms: u32,
        /// Drop this client MAC. Repeat up to 10 times.
        #[arg(long)]
        block: Vec<String>,
        /// Rewrite name=a.b.c.d. Repeat up to 8 times. Forward DNS only.
        #[arg(long)]
        rewrite: Vec<String>,
        /// Watch ip:port or ip:port/in|out|both. Repeat up to 4 times.
        #[arg(long)]
        watch: Vec<String>,
        /// Bytes of each watched packet to keep (1-180).
        #[arg(long, default_value_t = 64)]
        watch_bytes: u8,
        /// Write events as JSON lines.
        #[arg(long)]
        capture: Option<String>,
        /// Print AP, DHCP, and routing diagnostics (new firmware needed for
        /// DHCP counters).
        #[arg(long, short = 'v')]
        verbose: bool,
        /// Override the pcap path. The default is `<datetime>.pcap` in the
        /// current directory. Not a monitor capture.
        #[arg(long)]
        pcap: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
enum SavedCmd {
    /// List the saved networks (SSIDs only; passwords never leave the device).
    List,
    /// Save a network: scan and pick interactively, or pass --ssid/--pass.
    Add {
        /// SSID to save. If omitted, scan and choose interactively.
        #[arg(long)]
        ssid: Option<String>,
        /// Password. If omitted, you are prompted (open network: leave blank).
        #[arg(long)]
        pass: Option<String>,
        /// Scan duration (ms) used when choosing interactively.
        #[arg(long, default_value_t = 4000)]
        scan_ms: u32,
    },
    /// Remove a saved network by its slot index (see `wifi saved list`).
    Rm {
        /// Slot index to remove.
        index: u8,
    },
}

/// Scan PHY mask (extended advertising). `Coded` == LE LR (long range).
#[derive(Debug, Clone, Copy, clap::ValueEnum)]
enum ScanPhy {
    #[value(name = "1m")]
    OneM,
    Coded,
    All,
}

impl ScanPhy {
    fn mask(self) -> u8 {
        match self {
            ScanPhy::OneM => 1,
            ScanPhy::Coded => 2,
            ScanPhy::All => 3,
        }
    }
}

#[derive(Debug, Subcommand)]
enum BleCmd {
    /// Scan for BLE devices and print them
    Scan {
        /// Scan duration in ms (0 = until the device is stopped).
        #[arg(long)]
        duration: Option<u32>,
        /// Which PHYs to scan: 1m (fast), coded (long range), or all (default).
        #[arg(long, value_enum)]
        phy: Option<ScanPhy>,
        /// Passive scan: listen only (no SCAN_REQ / scan-response names).
        /// Default is active so local names can appear.
        #[arg(long)]
        passive: bool,
        /// Scan interval in milliseconds (how often a listen window starts).
        #[arg(long)]
        interval: Option<u16>,
        /// Scan window in milliseconds (listen time per interval; <= interval).
        #[arg(long)]
        window: Option<u16>,
        /// Have the device suppress duplicate adverts (controller-side).
        #[arg(long)]
        dedup: bool,
    },
    /// Print the last BLE scan results.
    List,
    /// Saved/paired BLE devices (connect even when they are not advertising).
    Bonds {
        #[command(subcommand)]
        action: Option<BondsCmd>,
    },
    /// Show full detail for one device from the last scan (by list number).
    Show {
        /// Device number from `ble scan` / `ble list` (omit to re-list).
        index: Option<usize>,
    },
    /// GATT central: connect out to a peripheral and act on its attributes.
    Gatt {
        #[command(subcommand)]
        action: GattCmd,
    },
    /// Broadcast a custom advertising payload (peripheral).
    #[command(group(clap::ArgGroup::new("payload").required(true).multiple(true).args([
        "raw", "name", "mfg", "service_uuid", "ibeacon", "eddystone_url", "appearance",
    ])))]
    Adv {
        /// Complete raw AD payload as hex (exclusive with the structured
        /// fields).
        #[arg(long)]
        raw: Option<String>,
        /// Advertised device name.
        #[arg(long)]
        name: Option<String>,
        /// Manufacturer data as hex (e.g. 4c0010...).
        #[arg(long)]
        mfg: Option<String>,
        /// Advertise a service UUID.
        #[arg(long)]
        service_uuid: Option<String>,
        /// Make it connectable (default: non-connectable broadcast).
        #[arg(long)]
        connectable: bool,
        /// Advertising interval in ms.
        #[arg(long)]
        interval_ms: Option<u32>,
        /// TX power in dBm.
        #[arg(long)]
        tx: Option<i32>,
        /// iBeacon as UUID:major:minor (UUID = 32 hex chars).
        #[arg(long)]
        ibeacon: Option<String>,
        /// Eddystone URL, e.g. https://example.com.
        #[arg(long)]
        eddystone_url: Option<String>,
        /// PHY: 1m (default), 2m, or coded (long range; only BLE5 scanners see
        /// it)
        #[arg(long)]
        phy: Option<String>,
        /// Modify the advertiser MAC (AA:BB:CC:DD:EE:FF).
        #[arg(long)]
        mac: Option<String>,
        /// Use a random locally-administered MAC.
        #[arg(long)]
        random_mac: bool,
        /// Scan-response payload as hex (a second 31-byte channel).
        #[arg(long)]
        scan_resp: Option<String>,
        /// Auto-stop after N ms (0/omitted = until `ble stop`).
        #[arg(long)]
        duration_ms: Option<u32>,
        /// GAP appearance value.
        #[arg(long)]
        appearance: Option<u16>,
    },
    /// Run a connectable GATT server; central activity streams as NDJSON.
    Serve {
        /// SVCUUID/CHARUUID:props[=hexvalue] (props: r/w/n/i, e=encrypted);
        /// repeatable.
        #[arg(long = "char", required = true, value_name = "SVC/CHAR:props=hex")]
        chars: Vec<String>,
        /// Advertised device name.
        #[arg(long)]
        name: Option<String>,
        /// Spoof the advertiser MAC (AA:BB:CC:DD:EE:FF).
        #[arg(long)]
        mac: Option<String>,
        /// Use a random locally-administered MAC.
        #[arg(long)]
        random_mac: bool,
    },
    /// Stream stdin (one hex value per line) as notifications on a
    /// characteristic.
    Stream {
        /// Characteristic UUID (must exist in a running `ble serve`).
        #[arg(long = "char")]
        char: String,
        /// Delay between notifications in ms.
        #[arg(long, default_value_t = 0)]
        interval_ms: u64,
    },
    /// Update a served characteristic's value (+ optional notify).
    Set {
        /// Characteristic UUID.
        #[arg(long = "char")]
        char: String,
        /// New value as hex.
        #[arg(long)]
        value: String,
        /// Notify subscribers of the new value.
        #[arg(long)]
        notify: bool,
    },
    /// Emulate an HID device (keyboard/mouse/gamepad/consumer or a raw report
    /// map).
    Hid {
        #[command(subcommand)]
        action: HidCmd,
    },
    /// Dual-link GATT proxy: clone a peripheral, wait for a central, relay ATT.
    Mitm {
        /// Target address, or a row # from the last ble table (omit to scan
        /// and pick).
        address: Option<String>,
        /// Address type: 0=public, 1=random. Omit to use the type
        /// from that row (0 if the row has none).
        #[arg(long)]
        addr_type: Option<u8>,
        /// Advertised name (default: the target's GAP name).
        #[arg(long)]
        name: Option<String>,
        /// Advertiser MAC (default: the target's address).
        #[arg(long)]
        mac: Option<String>,
        /// Keep the Nano's own MAC instead of spoofing the target.
        #[arg(long)]
        no_spoof: bool,
        /// Skip pairing (default is bond + LE Secure Connections + passkey).
        #[arg(long)]
        no_pair: bool,
        /// Pairing IO capability for the target link.
        #[arg(long)]
        io_cap: Option<u8>,
        /// Passkey to supply if the target requests one.
        #[arg(long)]
        passkey: Option<u32>,
        /// BLE connection-attempt timeout in ms.
        #[arg(long)]
        connect_timeout_ms: Option<u32>,
        /// Write ATT traffic to a Bluetooth HCI pcap (Wireshark). Omit FILE for
        /// `ble-mitm-<unix>.pcap` in the current directory.
        #[arg(long, value_name = "FILE", num_args = 0..=1, default_missing_value = "AUTO")]
        pcap: Option<String>,
        /// Hold each ATT PDU until the SDK answers, or until
        /// --intercept-timeout-ms (default 40) auto-allows it.
        #[arg(long)]
        intercept: bool,
        /// Auto-allow timeout in ms when intercepting (default 40).
        #[arg(long)]
        intercept_timeout_ms: Option<u32>,
    },
    /// Stop the peripheral (advertiser or GATT server).
    Stop,
    /// Keep the device's BLE stack initialized across commands (on), or release
    /// it (off). Avoids rapid re-init during a scan/connect/write workflow.
    Keepalive {
        #[arg(value_enum)]
        state: OnOff,
    },
    /// Force a clean reset of the device's BLE stack
    Reset,
}

#[derive(Debug, Clone, Copy, clap::ValueEnum)]
enum OnOff {
    On,
    Off,
}

#[derive(Clone, Copy, Debug, clap::ValueEnum)]
enum HidPreset {
    Keyboard,
    Mouse,
    Gamepad,
    Consumer,
    Combo,
}

impl HidPreset {
    fn classes(self) -> Vec<hid::HidClass> {
        use hid::HidClass::*;
        match self {
            HidPreset::Keyboard => vec![Keyboard],
            HidPreset::Mouse => vec![Mouse],
            HidPreset::Gamepad => vec![Gamepad],
            HidPreset::Consumer => vec![Consumer],
            HidPreset::Combo => vec![Keyboard, Mouse],
        }
    }
}

#[derive(Debug, Subcommand)]
enum BondsCmd {
    /// List saved peers (default).
    List,
    /// Remove one peer, or --all.
    Forget {
        /// Address, or a row # from the last `ble bonds` / `ble scan` table.
        address: Option<String>,
        #[arg(long)]
        all: bool,
    },
}

#[derive(Debug, Subcommand)]
enum HidCmd {
    /// Advertise as an HID device, built from a preset or a raw report map.
    #[command(group(clap::ArgGroup::new("hid_source").required(true).args(["preset", "report_map"])))]
    Start {
        /// Device preset.
        #[arg(long, value_enum)]
        preset: Option<HidPreset>,
        /// Raw HID report descriptor as hex (needs at least one --report).
        #[arg(long, requires = "report")]
        report_map: Option<String>,
        /// Declare a report as ID:TYPE[:LEN] (type: input|output|feature);
        /// repeatable.
        #[arg(long = "report", value_name = "ID:TYPE:LEN")]
        report: Vec<String>,
        /// Advertised device name.
        #[arg(long)]
        name: Option<String>,
        /// GAP appearance (defaults to the preset's).
        #[arg(long)]
        appearance: Option<u16>,
        /// PnP identity as VID:PID:VER (decimal, or 0x-prefixed hex).
        #[arg(long)]
        pnp: Option<String>,
        /// Require a passkey for MITM-protected pairing (else just-works
        /// bonding).
        #[arg(long)]
        passkey: Option<u32>,
        /// Spoof the MAC (AA:BB:CC:DD:EE:FF).
        #[arg(long)]
        mac: Option<String>,
        /// Use a random locally-administered MAC.
        #[arg(long)]
        random_mac: bool,
        /// Stream connect/subscribe/output events as NDJSON instead of
        /// returning.
        #[arg(long)]
        watch: bool,
    },
    /// Send an input report (notify) or set a feature report by ID.
    Send {
        /// Report ID (as declared at start).
        #[arg(long)]
        id: u8,
        /// Report bytes as hex.
        #[arg(long)]
        hex: String,
        /// Report type: input (notify) or feature (set value).
        #[arg(long, default_value = "input")]
        r#type: String,
    },
    /// Type text over a running keyboard preset.
    Type {
        /// Text to type (\n = Enter, \t = Tab).
        text: String,
        /// Delay between keystrokes in ms.
        #[arg(long, default_value_t = 8)]
        delay_ms: u64,
    },
    /// Replay HID input reports recorded by `ble mitm --pcap`, in real time.
    ///
    /// The captured keystroke timeline is re-transmitted through the BLE
    /// keyboard with its original inter-report gaps (optionally scaled), so the
    /// paired host sees the session played back as it happened.
    Replay {
        /// HCI pcap to read (written by `ble mitm --pcap`).
        pcap: String,
        /// Playback speed multiplier (2 = twice as fast, 0 = as fast as
        /// possible).
        #[arg(long, default_value_t = 1.0)]
        speed: f64,
        /// ATT handle of the HID input report characteristic. Default: the
        /// handle with the most notifications in the capture.
        #[arg(long)]
        handle: Option<u16>,
        /// Report ID of the keyboard input report (preset keyboard = 1).
        #[arg(long, default_value_t = 1)]
        id: u8,
        /// Print the decoded keystroke timeline and exit; send nothing.
        #[arg(long)]
        decode: bool,
        /// Watch the session live in the terminal: keystrokes appear paced by
        /// the capture clock. Sends nothing over BLE.
        #[arg(long, conflicts_with = "decode")]
        view: bool,
        /// With --view: compress idle gaps longer than this many seconds of
        /// playback time (showing an [idle] marker instead).
        #[arg(long, requires = "view")]
        max_gap: Option<f64>,
        /// Attach to an already-running HID keyboard instead of starting one.
        #[arg(long)]
        no_start: bool,
    },
    /// Grab host HID inputs (keyboard, mouse, touchpad, gamepad, tablet,
    /// system) and drive the paired device over BLE. Selected inputs merge into
    /// one composite HID device; --clone instead clones one raw hidraw device
    /// wholesale.
    Bridge {
        /// Release hotkey; all keys held together ends the bridge.
        #[arg(long, default_value = "ctrl+esc")]
        release: String,
        /// evdev device to grab: a number from the list, a name substring, or a
        /// /dev/input/eventN path (repeatable). Default: pick interactively.
        #[arg(long = "device")]
        devices: Vec<String>,
        /// Grab every detected input device (skip the interactive picker).
        #[arg(long)]
        all: bool,
        /// Attach to an already-running HID device instead of starting one.
        #[arg(long)]
        no_start: bool,
        /// Clone one raw /dev/hidraw device wholesale (input-only) instead of
        /// the interpreted grab. Pass --device /dev/hidrawN or pick
        /// interactively.
        #[arg(long)]
        clone: bool,
    },
}

#[derive(Debug, Subcommand)]
enum GattCmd {
    /// Connect to a peripheral by address or table row (omit to scan and pick
    /// interactively).
    Connect {
        /// Target address, or a row # from the last `ble scan` / `ble bonds`
        /// table.
        address: Option<String>,
        /// Address type: 0=public, 1=random. Omit to use the type
        /// from that row.
        #[arg(long)]
        addr_type: Option<u8>,
        /// BLE connection-attempt timeout in ms (distinct from the global
        /// --timeout-ms).
        #[arg(long)]
        connect_timeout_ms: Option<u32>,
        /// Min connection interval (1.25 ms units).
        #[arg(long)]
        min_interval: Option<u16>,
        /// Max connection interval (1.25 ms units).
        #[arg(long)]
        max_interval: Option<u16>,
        /// Slave latency (skippable events).
        #[arg(long)]
        latency: Option<u16>,
        /// Supervision timeout (10 ms units).
        #[arg(long)]
        supervision_timeout: Option<u16>,
        /// Force Just Works pairing. A HID advertisement already pairs with
        /// a PIN; other peers pair when they refuse access until encrypted.
        #[arg(long)]
        secure: bool,
        /// Connect without pairing.
        #[arg(long, conflicts_with_all = ["secure", "mitm", "sc", "io_cap", "passkey"])]
        no_pair: bool,
        /// Persist keys (bond/trust across reconnects). On for --secure and
        /// --mitm.
        #[arg(long)]
        bond: bool,
        /// Require MITM protection. The method comes from --io-cap.
        /// Defaults to displaying a PIN; --passkey selects PIN input instead.
        #[arg(long)]
        mitm: bool,
        /// Request LE Secure Connections. Enabled whenever pairing is allowed.
        #[arg(long)]
        sc: bool,
        /// Pairing IO capability. 0 = Nano shows a PIN for the peer to type.
        /// 1 = both sides show the same number; nothing to type.
        /// 2 = peer shows a PIN; pass it with --passkey.
        /// 3 = Just Works, 4 = display+input. Defaults to 2 with --passkey,
        /// 0 with --mitm, and 3 for Just Works.
        #[arg(long, value_parser = clap::value_parser!(u8).range(0..=4))]
        io_cap: Option<u8>,
        /// Pairing PIN (000000..999999). Defaults to input from the peer;
        /// use --io-cap 0 to display a fixed PIN instead.
        #[arg(long, value_parser = clap::value_parser!(u32).range(0..=999999))]
        passkey: Option<u32>,
    },
    /// Show the current peer, encryption, authentication, and bond state.
    Status,
    /// Pair on the current GATT connection without reconnecting.
    Pair {
        /// Require authenticated (MITM-protected) pairing.
        #[arg(long)]
        mitm: bool,
        /// Request LE Secure Connections (enabled by default).
        #[arg(long, default_value_t = true)]
        sc: bool,
        /// Pairing IO capability: 0=display, 1=compare, 2=input, 3=none, 4=display+input.
        #[arg(long, value_parser = clap::value_parser!(u8).range(0..=4))]
        io_cap: Option<u8>,
        /// Pairing PIN (000000..999999). Defaults to input from the peer;
        /// use --io-cap 0 to display a fixed PIN instead.
        #[arg(long, value_parser = clap::value_parser!(u32).range(0..=999999))]
        passkey: Option<u32>,
        /// Pairing deadline in milliseconds (default: device pairing window).
        #[arg(long, value_parser = clap::value_parser!(u32).range(1..))]
        pair_timeout_ms: Option<u32>,
    },
    /// Discover characteristics and print them as a numbered table.
    Enum,
    /// Profile the open connection: link, identity, and live notifications.
    /// Refreshes until Ctrl-C.
    Recon {
        /// Stop after this many seconds. Default is until Ctrl-C.
        #[arg(long, short = 't', default_value_t = 0)]
        seconds: u64,
    },
    /// Read one characteristic, or every readable row with `all`.
    Read {
        /// UUID, a row # from the last `ble gatt enum`, or `all`.
        uuid: String,
        /// Value display: hex, hex-spaced, ascii, bits, or auto (hex + readable text).
        /// Defaults to auto in the shell, hex standalone. --json preserves hex.
        #[arg(long, value_enum)]
        format: Option<ValueFormat>,
    },
    /// Write a value to a characteristic by UUID or enum row. Use --format
    /// ascii for literal text; hex is the default.
    Write {
        /// Characteristic UUID, or a row # from the last `ble gatt enum`.
        uuid: String,
        /// Value as hex, or literal ASCII with --format ascii. Quote spaces.
        data: String,
        /// Input encoding. ASCII sends exact bytes without decoding escapes
        /// or appending a newline; non-ASCII text is rejected.
        #[arg(long, value_enum, default_value_t = WriteFormat::Hex)]
        format: WriteFormat,
        /// Write without a response.
        #[arg(long)]
        no_response: bool,
    },
    /// Subscribe and stream values until interrupted. In the shell, return
    /// immediately and keep listening. `all` subscribes every notify or
    /// indicate row. The shell defaults to hex with readable text previews;
    /// use --format hex for plain hex.
    Subscribe {
        /// UUID(s), row #s from the last `ble gatt enum`, or `all`.
        #[arg(required = true)]
        uuids: Vec<String>,
        /// Use indications. With `all`, only indicatable rows. An indicate-only
        /// row uses indications without this flag.
        #[arg(long)]
        indicate: bool,
        /// Value display: hex, hex-spaced, ascii, bits, or auto (hex + readable text).
        /// Defaults to auto in the shell, NDJSON standalone. --json preserves JSON.
        #[arg(long, value_enum)]
        format: Option<ValueFormat>,
    },
    /// Stop notifications/indications on a characteristic.
    Unsubscribe {
        /// Characteristic UUID, or a row # from the last `ble gatt enum`.
        uuid: String,
    },
    /// Disconnect the current GATT session.
    Disconnect,
}

fn main() -> ExitCode {
    // Windows gives the main thread a 1 MiB stack. Debug builds of this CLI
    // overflow that while clap parses the command tree, including `--version`.
    // Run on a larger stack so debug and release behave the same.
    const CLI_STACK: usize = 8 * 1024 * 1024;
    std::thread::Builder::new()
        .name("infishark".into())
        .stack_size(CLI_STACK)
        .spawn(cli_main)
        .expect("failed to start CLI thread")
        .join()
        .unwrap_or(ExitCode::FAILURE)
}

fn cli_main() -> ExitCode {
    let cli = Cli::parse();
    match run(&cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) if signals::is_cancel(&e) => {
            report_cancel(cli.json, &e);
            ExitCode::from(130)
        }
        Err(e) => {
            // Keep the failure path machine-parseable under --json; anyhow's
            // default would print plain text even there.
            if cli.json {
                eprintln!("{}", serde_json::json!({ "error": format!("{e:#}") }));
            } else {
                log::err(format!("{e:#}"));
            }
            ExitCode::FAILURE
        }
    }
}

fn report_cancel(json: bool, error: &anyhow::Error) {
    match ctf::operation_context(error).or_else(|| flash::operation_context(error)) {
        Some(context) if json => eprintln!("{}", serde_json::json!({"error": context})),
        Some(context) => log::warn(context),
        None => {
            let _ = writeln!(std::io::stderr());
        }
    }
}

fn run(cli: &Cli) -> Result<()> {
    match &cli.command {
        Some(command) => dispatch(cli, command),
        None => shell::run(cli),
    }
}

fn api_opts(api: &CtfApiOpts) -> crate::ctf::ApiOpts {
    crate::ctf::ApiOpts {
        url: api.url.clone(),
        token: api.token.clone(),
        user: api.user.clone(),
    }
}

fn dispatch(cli: &Cli, command: &Command) -> Result<()> {
    session::bind(cli.port.as_deref());
    let task = command_task(command);
    let operation = task.map(|(kind, _)| session::TaskOperation::start(kind));
    let result = match command {
        Command::Ports { all } => ports::run(*all, cli.json),
        Command::Device { action } => cmd_device(cli, action),
        Command::Wifi { oui_db, action } => cmd_wifi(cli, oui_db.as_deref(), action),
        Command::Ble { db, action } => cmd_ble(cli, db, action),
        Command::Ir { action } => cmd_ir(cli, action),
        Command::Files { action } => cmd_files(cli, action),
        Command::Manage { db, action } => manage::run(cli.json, db, action),
        Command::Update { check } => updater::run(*check),
        Command::Flash { action } => match action {
            None | Some(FlashCmd::Versions) => flash::catalog(cli.json, cli.port.as_deref()),
            Some(FlashCmd::Latest { ch }) => flash_install(cli, "latest", ch.beta, ch.yes),
            Some(FlashCmd::Setup {
                tag,
                yes,
                keep_storage,
            }) => flash::setup(flash::Setup {
                tag: tag.clone(),
                yes: *yes,
                json: cli.json,
                port: cli.port.clone(),
                keep_storage: *keep_storage,
            }),
            Some(FlashCmd::Install { tag, ch }) => flash_install(cli, tag.clone(), ch.beta, ch.yes),
            Some(FlashCmd::Write { bin, offset, yes }) => flash::write_local(flash::Write {
                bin: bin.clone(),
                offset: offset.clone(),
                yes: *yes,
                json: cli.json,
                port: cli.port.clone(),
            }),
            Some(FlashCmd::Restore { ch }) => flash_install(cli, "latest", ch.beta, ch.yes),
        },
        Command::Ctf { action } => match action {
            CtfCmd::Account { action, url } => {
                crate::ctf_account::run(action, url.as_deref(), cli.json)
            }
            CtfCmd::Stats { api } => crate::ctf_account::stats(cli.json, api_opts(api)),
            CtfCmd::Challenges { api } => crate::ctf::challenges(cli.json, api_opts(api)),
            CtfCmd::Reset => crate::ctf::reset(cli.json, cli.port.as_deref(), cli.timeout_ms),
            CtfCmd::Hint { slug, level, api } => {
                crate::ctf::hint(slug, *level, cli.json, api_opts(api))
            }
            CtfCmd::Start {
                target,
                bin,
                local,
                yes,
                api,
            } => crate::ctf::start(crate::ctf::Start {
                target: target.clone(),
                bin: bin.clone(),
                local: *local,
                yes: *yes,
                json: cli.json,
                port: cli.port.clone(),
                timeout_ms: cli.timeout_ms,
                api: api_opts(api),
            }),
            CtfCmd::Load { slug, api } => crate::ctf::load(crate::ctf::LoadOpts {
                slug: slug.clone(),
                json: cli.json,
                port: cli.port.clone(),
                timeout_ms: cli.timeout_ms,
                api: api_opts(api),
            }),
            CtfCmd::Submit {
                challenge,
                flag,
                api,
            } => crate::ctf::submit(crate::ctf::Submit {
                challenge: challenge.clone(),
                flag: flag.clone(),
                json: cli.json,
                api: api_opts(api),
            }),
        },
    };
    if result.is_ok() {
        if let Some(operation) = operation {
            operation.complete(task.unwrap().1);
        }
        if matches!(
            command,
            Command::Ble {
                action: BleCmd::Stop | BleCmd::Reset,
                ..
            }
        ) {
            session::tables().disconnected();
        }
    }
    result
}

fn command_task(command: &Command) -> Option<(session::RemoteTask, bool)> {
    use session::RemoteTask;
    match command {
        Command::Wifi {
            action: WifiCmd::List { .. } | WifiCmd::Show { .. },
            ..
        } => (!session::tables().wifi.is_loaded()).then_some((RemoteTask::Wifi, false)),
        Command::Wifi {
            action:
                WifiCmd::Saved {
                    action: SavedCmd::Add { ssid: None, .. },
                },
            ..
        } => Some((RemoteTask::Wifi, false)),
        Command::Wifi {
            action: WifiCmd::Saved { .. },
            ..
        } => None,
        Command::Wifi { .. } => Some((RemoteTask::Wifi, false)),
        Command::Ble { action, .. } => match action {
            BleCmd::Scan { .. } => Some((RemoteTask::BleScan, false)),
            BleCmd::List | BleCmd::Show { .. } => {
                (!session::tables().ble.is_loaded()).then_some((RemoteTask::BleScan, false))
            }
            BleCmd::Adv { .. } => Some((RemoteTask::Advertising, true)),
            BleCmd::Serve { .. } => Some((RemoteTask::Server, true)),
            BleCmd::Mitm { .. } | BleCmd::Stop | BleCmd::Reset => Some((RemoteTask::Gatt, false)),
            BleCmd::Hid {
                action: HidCmd::Start { .. },
            } => Some((RemoteTask::Hid, true)),
            BleCmd::Hid {
                action:
                    HidCmd::Replay {
                        decode: false,
                        view: false,
                        no_start: false,
                        ..
                    }
                    | HidCmd::Bridge {
                        no_start: false, ..
                    },
            } => Some((RemoteTask::Hid, true)),
            _ => None,
        },
        Command::Ir {
            action: IrCmd::Show { .. } | IrCmd::Save { .. } | IrCmd::Push { .. },
        } => None,
        Command::Ir { .. } => Some((RemoteTask::Ir, false)),
        Command::Device {
            action: DeviceCmd::Update { .. },
        }
        | Command::Flash {
            action:
                Some(
                    FlashCmd::Latest { .. }
                    | FlashCmd::Setup { .. }
                    | FlashCmd::Install { .. }
                    | FlashCmd::Write { .. }
                    | FlashCmd::Restore { .. },
                ),
        }
        | Command::Ctf {
            action: CtfCmd::Start { .. } | CtfCmd::Load { .. } | CtfCmd::Reset,
        } => Some((RemoteTask::Provisioning, true)),
        _ => None,
    }
}

fn flash_install(cli: &Cli, tag: impl Into<String>, beta: bool, yes: bool) -> Result<()> {
    flash::install(flash::Install {
        tag: tag.into(),
        kind: if beta { "beta" } else { "main" },
        yes,
        json: cli.json,
        port: cli.port.clone(),
        timeout_ms: cli.timeout_ms,
    })
}

fn cmd_device(cli: &Cli, action: &DeviceCmd) -> Result<()> {
    if let DeviceCmd::Update { ch } = action {
        return flash_install(cli, "latest", ch.beta, ch.yes);
    }
    let v = match action {
        DeviceCmd::Info => {
            let mut dev = Device::open(cli.port.as_deref(), cli.timeout_ms)?;
            let mut info = dev.device_info()?;
            warn_firmware_with(dev.port(), || infishark::fw::DeviceFw::from_info(&info))?;
            if let Some(obj) = info.as_object_mut() {
                obj.insert(
                    "recommended_firmware".into(),
                    infishark::RECOMMENDED_FIRMWARE.into(),
                );
            }
            info
        }
        DeviceCmd::Status => cli.open(cli.timeout_ms)?.system_status()?,
        DeviceCmd::Update { .. } => unreachable!(),
    };
    if cli.json {
        print_value(&v, true)
    } else {
        ui::value_detail(&v);
        Ok(())
    }
}

/// Stream monitor frames. Stop the device when the stream ends.
fn stream_wifi_monitor<W: Write>(dev: &mut Device, w: &mut W) -> Result<()> {
    signals::install_sigint();
    loop {
        if !signals::RUNNING.load(std::sync::atomic::Ordering::SeqCst) {
            break;
        }
        match dev.next_wifi_frame() {
            Ok(payload) => {
                if payload.len() >= 6
                    && (pcap::write_radiotap_record(w, payload[0] as i8, payload[1], &payload[6..])
                        .is_err()
                        || w.flush().is_err())
                {
                    break; // downstream (Wireshark / file) closed
                }
            }
            Err(_) => break, // serial error or interrupt
        }
    }
    let _ = dev.stop_current_task();
    Ok(())
}

fn print_ir_note(note: Option<String>, json: bool) {
    if let Some(n) = note {
        if json {
            eprintln!("{}", serde_json::json!({ "note": n }));
        } else {
            log::info(n);
        }
    }
}

fn cmd_files(cli: &Cli, action: &FilesCmd) -> Result<()> {
    let mut dev = cli.open(cli.timeout_ms)?;
    match action {
        FilesCmd::Ls => {
            let v = dev.file_list()?;
            let mut files: Vec<serde_json::Value> = v
                .get("files")
                .and_then(|f| f.as_array())
                .cloned()
                .unwrap_or_default();
            files.sort_by_key(|f| {
                std::cmp::Reverse(f.get("size").and_then(|x| x.as_u64()).unwrap_or(0))
            });
            session::tables().files.replace(files.clone());
            if cli.json {
                println!(
                    "{}",
                    serde_json::json!({ "spiffs": v.get("spiffs"), "files": files })
                );
                return Ok(());
            }
            let rows: Vec<ui::FileRow> = files
                .iter()
                .map(|f| ui::FileRow {
                    size: f.get("size").and_then(|x| x.as_u64()).unwrap_or(0),
                    path: f
                        .get("path")
                        .and_then(|x| x.as_str())
                        .unwrap_or("?")
                        .to_string(),
                    read: f.get("read").and_then(|x| x.as_bool()).unwrap_or(true),
                    write: f.get("write").and_then(|x| x.as_bool()).unwrap_or(false),
                    deletable: f
                        .get("deletable")
                        .and_then(|x| x.as_bool())
                        .unwrap_or(false),
                })
                .collect();
            ui::file_table(&rows);
            if let Some(s) = v.get("spiffs") {
                let used = s.get("used").and_then(|x| x.as_u64()).unwrap_or(0);
                let total = s.get("total").and_then(|x| x.as_u64()).unwrap_or(0);
                println!(
                    "Storage: {} / {} used",
                    ui::fmt_size(used),
                    ui::fmt_size(total)
                );
            }
            Ok(())
        }
        FilesCmd::Pull { file, out } => {
            let path = resolve_file_target(file)?;
            let bytes = dev.file_read(&path)?;
            match out {
                Some(dest) => {
                    std::fs::write(dest, &bytes)
                        .with_context(|| format!("write {}", dest.display()))?;
                    print_action(
                        serde_json::json!({ "path": path, "bytes": bytes.len() }),
                        format!("Pulled {} byte(s) to {}.", bytes.len(), dest.display()),
                        cli.json,
                    )
                }
                None => {
                    std::io::stdout().write_all(&bytes)?;
                    Ok(())
                }
            }
        }
        FilesCmd::Push { src, dest } => {
            let bytes = std::fs::read(src).with_context(|| format!("read {}", src.display()))?;
            let dest = canonical_cli_path(dest);
            // refuse a file that can't fit
            if let Some(free) = device_free_bytes(&dev.file_list()?, &dest) {
                if bytes.len() as u64 > free {
                    bail!(
                        "{} is {} bytes but only {free} free on device",
                        src.display(),
                        bytes.len()
                    );
                }
            }
            dev.file_write(&dest, &bytes)?;
            print_action(
                serde_json::json!({ "dest": dest, "bytes": bytes.len() }),
                format!("Pushed {} byte(s) to {dest}.", bytes.len()),
                cli.json,
            )
        }
        FilesCmd::Rm { file } => {
            let path = resolve_file_target(file)?;
            dev.file_delete(&path)?;
            print_action(
                serde_json::json!({ "deleted": path }),
                format!("Deleted {path}."),
                cli.json,
            )
        }
    }
}

// Resolve a `files` argument to a device path.
fn resolve_file_target(arg: &str) -> Result<String> {
    if let Ok(n) = arg.parse::<usize>() {
        let state = session::tables();
        let cache = state.files.rows();
        if !state.files.is_loaded() {
            bail!("no cached listing; run `files ls` first (or pass a path)");
        }
        return cache
            .get(n.wrapping_sub(1))
            .with_context(|| format!("file #{n} out of range (1..{})", cache.len()))?
            .get("path")
            .and_then(|p| p.as_str())
            .map(String::from)
            .context("cached entry has no path");
    }
    Ok(cached_path_for(arg).unwrap_or_else(|| canonical_cli_path(arg)))
}

fn canonical_cli_path(arg: &str) -> String {
    let p = arg.trim();
    if p.is_empty() || p.starts_with('/') {
        return p.to_string();
    }
    if matches!(
        p,
        "ducky" | "remote1" | "remote2" | "remote3" | "remote4" | "remote5"
    ) {
        return p.to_string();
    }
    format!("/{p}")
}

// Match a name against cached `files ls` paths (exact path or basename).
fn cached_path_for(arg: &str) -> Option<String> {
    let state = session::tables();
    let cache = state.files.rows();
    for f in cache.iter() {
        if let Some(p) = f.get("path").and_then(|x| x.as_str()) {
            if p == arg || p.rsplit('/').next() == Some(arg) {
                return Some(p.to_string());
            }
        }
    }
    None
}

// Bytes a push to `dest` may use
fn device_free_bytes(list: &serde_json::Value, dest: &str) -> Option<u64> {
    let spiffs = list.get("spiffs")?;
    let total = spiffs.get("total")?.as_u64()?;
    let used = spiffs.get("used")?.as_u64()?;
    let mut free = total.saturating_sub(used);
    if let Some(files) = list.get("files").and_then(|f| f.as_array()) {
        for f in files {
            let p = f.get("path").and_then(|x| x.as_str()).unwrap_or("");
            if p == dest || p.rsplit('/').next() == Some(dest) {
                free += f.get("size").and_then(|x| x.as_u64()).unwrap_or(0);
                break;
            }
        }
    }
    Some(free)
}

fn cmd_ir(cli: &Cli, action: &IrCmd) -> Result<()> {
    // Cache-only: no device open (same idea as `wifi list` / `ble show`).
    if let IrCmd::Show { index } = action {
        return cmd_ir_show(cli, *index);
    }
    if let IrCmd::Save { file, captures } = action {
        return cmd_ir_save(cli, file, captures);
    }
    let cached = match action {
        IrCmd::Tx {
            capture: Some(n), ..
        } => Some((*n, cached_ir_capture(*n)?)),
        _ => None,
    };

    let mut dev = cli.open(cli.timeout_ms)?;
    match action {
        IrCmd::Tvbgone => {
            let note = dev.ir_tvbgone()?;
            print_ir_note(note, cli.json);
            print_action(
                serde_json::json!({ "ok": true }),
                "IR TV-B-Gone sent.",
                cli.json,
            )
        }
        IrCmd::Tx {
            target,
            arg,
            bits,
            repeats,
            ..
        } => {
            if let Some((n, cap)) = cached {
                let note = dev.ir_tx_capture(&cap, *repeats)?;
                print_ir_note(note, cli.json);
                print_action(
                    ir_capture_json(n, &cap, false),
                    format!("Sent capture #{n}."),
                    cli.json,
                )
            } else {
                cmd_ir_tx(
                    cli,
                    &mut dev,
                    target.as_deref().context("IR protocol or file required")?,
                    arg.as_deref(),
                    *bits,
                    *repeats,
                )
            }
        }
        IrCmd::Raw { khz, timings } => {
            if timings.is_empty() {
                bail!("--timings is required");
            }
            let raw = infishark::ir::RawIr {
                khz: *khz,
                timings: timings.clone(),
            };
            let note = dev.ir_raw_tx(&raw)?;
            print_ir_note(note, cli.json);
            print_action(
                serde_json::json!({ "ok": true, "count": timings.len() }),
                format!("Sent {} raw timing(s).", timings.len()),
                cli.json,
            )
        }
        IrCmd::Rx { once, verbose, out } => {
            cmd_ir_rx(cli, &mut dev, *once, *verbose, out.as_deref())
        }
        IrCmd::Push { file, slot } => cmd_ir_push(cli, &mut dev, file, *slot),
        IrCmd::Show { .. } | IrCmd::Save { .. } => unreachable!("handled above"),
    }
}

// Max commands a device remote can store; extras stay in the source .ir.
const IR_REMOTE_MAX: usize = 32;

fn cmd_ir_push(cli: &Cli, dev: &mut Device, file: &Path, slot: u8) -> Result<()> {
    if !(1..=5).contains(&slot) {
        bail!("slot must be 1-5");
    }
    let remote = IrRemote::load_strict(file)?;
    let (csv, skipped) = remote.to_device_csv();
    let mut lines: Vec<&str> = csv.lines().collect();
    if lines.is_empty() {
        bail!(
            "no parsed buttons to install ({} raw skipped)",
            skipped.len()
        );
    }
    let overflow = lines.len().saturating_sub(IR_REMOTE_MAX);
    lines.truncate(IR_REMOTE_MAX);
    let installed = lines.len();
    let mut out = lines.join("\n");
    out.push('\n');

    let dest = format!("remote{slot}");
    dev.file_write(&dest, out.as_bytes())?;

    let mut notes = Vec::new();
    if overflow > 0 {
        notes.push(format!("{overflow} over the {IR_REMOTE_MAX}-command limit"));
    }
    if !skipped.is_empty() {
        notes.push(format!("{} raw", skipped.len()));
    }
    let tail = if notes.is_empty() {
        String::new()
    } else {
        format!(" ({} skipped)", notes.join(", "))
    };
    print_action(
        serde_json::json!({
            "slot": slot,
            "dest": dest,
            "installed": installed,
            "skipped_overflow": overflow,
            "skipped_raw": skipped.len(),
        }),
        format!("Installed {installed} button(s) into {dest}{tail}."),
        cli.json,
    )
}

fn is_ir_path(s: &str) -> bool {
    if s.rsplit_once('.')
        .is_some_and(|(_, e)| e.eq_ignore_ascii_case("ir"))
    {
        return true;
    }
    // A bare protocol name (no separator) never counts as a file path.
    s.contains(std::path::MAIN_SEPARATOR) && Path::new(s).is_file()
}

fn cmd_ir_tx(
    cli: &Cli,
    dev: &mut Device,
    target: &str,
    arg: Option<&str>,
    bits: u16,
    repeats: u16,
) -> Result<()> {
    if is_ir_path(target) {
        return cmd_ir_tx_file(cli, dev, target, arg, repeats);
    }
    let data = arg.context("hex data required (usage: ir tx <protocol> <hex>)")?;
    let proto = infishark::ir::Protocol::from_name(target)
        .with_context(|| format!("unknown IR protocol '{target}'"))?;
    let value = infishark::hex::parse_u64(data)?;
    let code = infishark::ir::IrCode {
        protocol: proto,
        data: value,
        bits,
    };
    let note = dev.ir_tx_capture(&IrCapture::Code(code), repeats)?;
    print_ir_note(note, cli.json);
    print_action(
        serde_json::json!({ "protocol": proto.name(), "data": format!("{value:X}") }),
        format!("Sent {} 0x{value:X}.", proto.name()),
        cli.json,
    )
}

fn cmd_ir_tx_file(
    cli: &Cli,
    dev: &mut Device,
    path: &str,
    button: Option<&str>,
    repeats: u16,
) -> Result<()> {
    let remote = IrRemote::load(path)?;
    let btn = match button {
        Some(k) => remote.find_button(k)?,
        None => pick_ir_button(&remote)?,
    };
    let note = dev.ir_tx_capture(&btn.capture, repeats)?;
    print_ir_note(note, cli.json);
    match &btn.capture {
        IrCapture::Code(code) => print_action(
            serde_json::json!({
                "file": path,
                "button": btn.name,
                "protocol": code.protocol.name(),
                "data": format!("{:X}", code.data),
            }),
            format!(
                "Sent '{}' ({} 0x{:X}).",
                btn.name,
                code.protocol.name(),
                code.data
            ),
            cli.json,
        ),
        IrCapture::Raw(raw) => print_action(
            serde_json::json!({
                "file": path,
                "button": btn.name,
                "khz": raw.khz,
                "count": raw.timings.len(),
            }),
            format!(
                "Sent '{}' (raw {} kHz, {} samples).",
                btn.name,
                raw.khz,
                raw.timings.len()
            ),
            cli.json,
        ),
    }
}

fn pick_ir_button(remote: &IrRemote) -> Result<&infishark::ir_file::IrButton> {
    if remote.buttons.is_empty() {
        bail!("remote has no buttons");
    }
    if remote.buttons.len() == 1 {
        return Ok(&remote.buttons[0]);
    }
    eprintln!("Buttons:");
    for (i, b) in remote.buttons.iter().enumerate() {
        let kind = match &b.capture {
            IrCapture::Code(c) => c.protocol.name(),
            IrCapture::Raw(_) => "raw",
        };
        eprintln!("  {:>3}  {:<16}  ({kind})", i + 1, b.name);
    }
    let line = ui::prompt_line("button # or name")?;
    let key = line.trim();
    if key.is_empty() {
        bail!("no button selected");
    }
    Ok(remote.find_button(key)?)
}

fn cmd_ir_show(cli: &Cli, index: Option<usize>) -> Result<()> {
    let caps = session::tables().ir.snapshot();
    if caps.is_empty() {
        if !cli.json {
            println!("no cached captures; run `ir rx` first");
        }
        return Ok(());
    }
    match index {
        None => {
            if cli.json {
                for (i, c) in caps.iter().enumerate() {
                    println!("{}", ir_capture_json(i + 1, c, true));
                }
            } else {
                ui::ir_header(false);
                for (i, c) in caps.iter().enumerate() {
                    ui::ir_row(i + 1, c, false);
                }
            }
        }
        Some(n) if n == 0 || n > caps.len() => {
            anyhow::bail!("capture #{n} out of range (1..{})", caps.len());
        }
        Some(n) => {
            let c = &caps[n - 1];
            if cli.json {
                println!("{}", ir_capture_json(n, c, true));
            } else {
                ui::ir_detail(c);
            }
        }
    }
    Ok(())
}

fn cached_ir_capture(n: usize) -> Result<IrCapture> {
    let state = session::tables();
    let caps = state.ir.rows();
    if caps.is_empty() {
        bail!("no cached captures; run `ir rx` first");
    }
    n.checked_sub(1)
        .and_then(|i| caps.get(i))
        .cloned()
        .with_context(|| format!("capture #{n} out of range (1..{})", caps.len()))
}

fn cmd_ir_save(cli: &Cli, path: &Path, indexes: &[usize]) -> Result<()> {
    let caps = session::tables().ir.snapshot();
    if caps.is_empty() {
        bail!("no cached captures; run `ir rx` first");
    }
    let mut remote = IrRemote::from_captures(&caps);
    if !indexes.is_empty() {
        let mut selected = Vec::new();
        let mut seen = Vec::new();
        for &n in indexes {
            let button = n
                .checked_sub(1)
                .and_then(|i| remote.buttons.get(i))
                .with_context(|| format!("capture #{n} out of range (1..{})", caps.len()))?;
            if !seen.contains(&n) {
                seen.push(n);
                selected.push(button.clone());
            }
        }
        remote.buttons = selected;
    }
    std::fs::write(path, remote.to_ir_string())
        .with_context(|| format!("write {}", path.display()))?;
    print_action(
        serde_json::json!({ "file": path.display().to_string(), "count": remote.buttons.len() }),
        format!(
            "Saved {} capture(s) to {}.",
            remote.buttons.len(),
            path.display()
        ),
        cli.json,
    )
}

fn ir_capture_json(n: usize, cap: &IrCapture, with_timings: bool) -> serde_json::Value {
    match cap {
        IrCapture::Code(c) => serde_json::json!({
            "n": n,
            "kind": "code",
            "protocol": c.protocol.name(),
            "data": format!("{:X}", c.data),
            "bits": c.bits,
        }),
        IrCapture::Raw(r) => {
            let mut v = serde_json::json!({
                "n": n,
                "kind": "raw",
                "khz": r.khz,
                "count": r.timings.len(),
            });
            if with_timings {
                v["timings"] = r
                    .timings
                    .iter()
                    .map(|t| serde_json::Value::from(*t))
                    .collect::<Vec<_>>()
                    .into();
            }
            v
        }
    }
}

fn cmd_ir_rx(
    cli: &Cli,
    dev: &mut Device,
    once: bool,
    verbose: bool,
    out: Option<&Path>,
) -> Result<()> {
    use std::time::Duration;

    signals::install_sigint();
    signals::RUNNING.store(true, std::sync::atomic::Ordering::SeqCst);
    let note = dev.ir_rx_start()?;
    print_ir_note(note, cli.json);
    dev.set_read_timeout(Duration::from_millis(300))?;
    if !cli.json {
        log::info("listening for IR (ctrl-c to stop)");
        ui::ir_header(verbose);
    }
    let mut caps: Vec<IrCapture> = Vec::new();
    let mut n_code = 0u32;
    let mut n_raw = 0u32;
    while signals::RUNNING.load(std::sync::atomic::Ordering::SeqCst) {
        match dev.next_ir_opt() {
            Ok(None) => continue,
            Ok(Some(cap)) => {
                caps.push(cap.clone());
                let n = caps.len();
                match &cap {
                    IrCapture::Code(_) => n_code += 1,
                    IrCapture::Raw(_) => n_raw += 1,
                }
                if cli.json {
                    println!("{}", ir_capture_json(n, &cap, true));
                } else {
                    ui::ir_row(n, &cap, verbose);
                }
                if once {
                    break;
                }
            }
            Err(infishark::Error::Interrupted) => break,
            // Transport/serial failure: stop listening, keep what we have.
            Err(e) => {
                if !cli.json {
                    log::warn(format!("IR stream ended ({e:#})"));
                }
                break;
            }
        }
    }
    let _ = dev.stop_current_task();
    // Retain for `ir show` even if the stream ended early.
    session::tables().ir.replace(caps.clone());
    if let Some(path) = out {
        let remote = IrRemote::from_captures(&caps);
        std::fs::write(path, remote.to_ir_string())
            .with_context(|| format!("write {}", path.display()))?;
        if !cli.json {
            eprintln!(
                "Wrote {} button(s) to {}.",
                remote.buttons.len(),
                path.display()
            );
        }
    }
    if !cli.json && !once {
        log::ok(format!(
            "stopped  {n_code} code, {n_raw} raw (`ir show <n>` for detail)"
        ));
    }
    Ok(())
}

fn cmd_wifi(cli: &Cli, oui_db: Option<&str>, action: &WifiCmd) -> Result<()> {
    vendors::set_oui(oui_db);
    if let WifiCmd::List { verbose } = action {
        let mut nets = session::tables().wifi.snapshot();
        if !session::tables().wifi.is_loaded() {
            let mut dev = cli.open(cli.timeout_ms.max(15_000))?;
            let sp = ui::Spinner::start("scanning networks");
            let scanned = dev.wifi_scan(&WifiScanOpts::default());
            sp.stop();
            nets = scanned?;
            enrich_wifi(oui_db, &mut nets);
            session::tables().wifi.replace(nets.clone());
        }
        return print_networks(&mut nets, cli.json, *verbose);
    }
    if let WifiCmd::Show { target } = action {
        let mut nets = session::tables().wifi.snapshot();
        if !session::tables().wifi.is_loaded() {
            let mut dev = cli.open(cli.timeout_ms.max(15_000))?;
            let sp = ui::Spinner::start("scanning networks");
            let scanned = dev.wifi_scan(&WifiScanOpts::default());
            sp.stop();
            nets = scanned?;
            enrich_wifi(oui_db, &mut nets);
            session::tables().wifi.replace(nets.clone());
        }
        let mut n = recon::resolve_from_cache(&nets, Some(target), None, None)?;
        vendors::fill_wifi(std::slice::from_mut(&mut n));
        if cli.json {
            return print_value(&serde_json::to_value(&n)?, true);
        }
        ui::network_detail(&mut n);
        return Ok(());
    }
    // TUN needs root; fail before opening the device or picking a network.
    if matches!(action, WifiCmd::Adapter { .. }) {
        privs::require_root("wifi adapter")?;
    }
    // A quiet channel is not an error. These waits are long on purpose.
    let timeout = match action {
        WifiCmd::Monitor { .. } => cli.timeout_ms.max(3_600_000),
        // A full scan sweeps every channel; wait for the device's SCAN_DONE.
        WifiCmd::Scan { .. } => cli.timeout_ms.max(15_000),
        // Recon dwells on one channel; size the ceiling to the dwell + margin.
        WifiCmd::Recon { seconds, .. } => {
            if *seconds == 0 {
                cli.timeout_ms.max(3_600_000)
            } else {
                cli.timeout_ms.max(seconds * 1000 + 10_000)
            }
        }
        // Interactive add scans first; size the read wait to the scan duration.
        WifiCmd::Saved {
            action:
                SavedCmd::Add {
                    ssid: None,
                    scan_ms,
                    ..
                },
        } => (*scan_ms as u64 + 5_000).max(cli.timeout_ms),
        // The adapter's STA association is async and can take ~20s.
        WifiCmd::Adapter { .. } => cli.timeout_ms.max(30_000),
        // Deauth runs until Ctrl-C; keep the read ceiling high like Monitor.
        WifiCmd::Deauth { .. } => cli.timeout_ms.max(3_600_000),
        // Named tx may scan; multi/continuous burst needs a long read ceiling.
        WifiCmd::Tx { count, .. } if *count != 1 => cli.timeout_ms.max(3_600_000),
        WifiCmd::Tx {
            template: Some(_),
            hex: None,
            ..
        } => cli.timeout_ms.max(15_000),
        // Handshake blocks on next_wifi_frame until crackable/timeout/Ctrl-C.
        WifiCmd::Handshake { .. } => cli.timeout_ms.max(3_600_000),
        // Host-streamed portal waits on phone GETs between serial timeouts.
        WifiCmd::Portal { .. } | WifiCmd::Mitm { .. } => cli.timeout_ms.max(3_600_000),
        _ => cli.timeout_ms,
    };
    let mut dev = cli.open(timeout)?;
    match action {
        WifiCmd::Scan {
            active,
            dwell,
            channel,
            no_hidden,
            ssid,
            bssid,
            verbose,
        } => {
            let opts = WifiScanOpts {
                active: *active,
                dwell_ms: *dwell,
                channel: *channel,
                hide_hidden: *no_hidden,
                ssid: ssid.clone(),
                bssid: bssid.clone(),
            };
            let sp = ui::Spinner::start("scanning networks");
            let nets = dev.wifi_scan(&opts);
            sp.stop();
            let mut nets = nets?;
            enrich_wifi(oui_db, &mut nets);
            session::tables().wifi.replace(nets.clone());
            print_networks(&mut nets, cli.json, *verbose)
        }
        WifiCmd::List { .. } | WifiCmd::Show { .. } => {
            unreachable!("served from cache before the device opens")
        }
        WifiCmd::Recon {
            target,
            ssid,
            bssid,
            seconds,
        } => {
            // Prefer last scan; otherwise scan. No target/ssid/bssid: interactive picker.
            let mut nets = session::tables().wifi.snapshot();
            let interactive = target.is_none() && ssid.is_none() && bssid.is_none();
            if nets.is_empty() {
                let opts = WifiScanOpts {
                    active: false,
                    dwell_ms: None,
                    channel: None,
                    hide_hidden: false,
                    ssid: ssid.clone(),
                    bssid: bssid.clone(),
                };
                let sp = ui::Spinner::start("scanning networks");
                let scanned = dev.wifi_scan(&opts);
                sp.stop();
                nets = scanned?;
                enrich_wifi(oui_db, &mut nets);
                session::tables().wifi.replace(nets.clone());
            }
            let net = if interactive {
                if cli.json {
                    bail!("pass a target, --ssid, or --bssid (no interactive picker under --json)");
                }
                ui::pick_network(&mut nets)?
            } else {
                recon::resolve_from_cache(
                    &nets,
                    target.as_deref(),
                    ssid.as_deref(),
                    bssid.as_deref(),
                )?
            };
            let oui = vendors::oui();
            recon::run(&mut dev, &net, *seconds, oui.as_deref(), cli.json)
        }
        WifiCmd::Saved { action } => cmd_wifi_saved(&mut dev, cli, oui_db, action),
        WifiCmd::Adapter {
            index,
            ssid,
            pass,
            randomize_mac,
            hostname,
            ifname,
            mtu,
            mss,
            route_all,
            no_oled,
        } => {
            warn_if_mesh_active(&mut dev);
            let target = match ssid {
                Some(ssid) => {
                    let pass = match pass {
                        Some(p) => p.clone(),
                        None => ui::prompt_password(ssid)?,
                    };
                    AdapterTarget::Explicit {
                        ssid: ssid.clone(),
                        pass,
                    }
                }
                None => {
                    let index = match index {
                        Some(i) => *i,
                        None => pick_saved_index(&mut dev)?,
                    };
                    AdapterTarget::Saved(index)
                }
            };
            adapter::run(
                dev,
                target,
                AdapterConfig {
                    randomize_mac: *randomize_mac,
                    hostname: hostname.clone(),
                },
                adapter::AdapterOpts {
                    ifname: ifname.clone(),
                    mtu: *mtu,
                    mss: *mss,
                    route_all: *route_all,
                    no_oled: *no_oled,
                },
            )
        }
        WifiCmd::Monitor {
            channel,
            ssid,
            pass,
            index,
            filter,
            r#type,
            subtype,
            ctrl_subtype,
            data_subtype,
            block,
            ethertype,
            bssid,
            min_rssi,
            max_rssi,
            phy,
            min_len,
            max_len,
            dedup,
            encrypted,
            unencrypted,
            r#match,
            vendor,
            src,
            dst,
            out,
        } => {
            let bssid_from_row = match bssid.as_deref() {
                Some(b) if ui::is_row_index(b) => Some(recon::wifi_scan_row(b)?.bssid),
                _ => None,
            };
            let bssid_ref = bssid_from_row.as_deref().or(bssid.as_deref());
            let mf = monitor::build_monitor_filter(&monitor::MonitorArgs {
                filter: filter.as_deref(),
                types: r#type,
                subtype,
                ctrl_subtype,
                data_subtype,
                block: *block,
                ethertype: ethertype.as_deref(),
                bssid: bssid_ref,
                min_rssi: *min_rssi,
                max_rssi: *max_rssi,
                phy: phy.as_deref(),
                min_len: *min_len,
                max_len: *max_len,
                dedup: *dedup,
                encrypted: *encrypted,
                unencrypted: *unencrypted,
                matches: r#match,
                vendor: vendor.as_deref(),
                src: src.as_deref(),
                dst: dst.as_deref(),
            })?;
            // Associate can take ~20s; stretch the open timeout for this path.
            if ssid.is_some() || index.is_some() {
                dev.set_read_timeout(std::time::Duration::from_millis(cli.timeout_ms.max(30_000)))?;
            }
            let started = if let Some(i) = index {
                dev.wifi_monitor_start_saved(*channel, &mf, *i)
            } else if let Some(s) = ssid {
                let p = pass.as_deref().unwrap_or("");
                dev.wifi_monitor_start(*channel, &mf, Some((s.as_str(), p)))
            } else {
                dev.wifi_monitor_start(*channel, &mf, None)
            };
            if let Err(e) = started {
                let _ = dev.stop_current_task();
                return Err(e.into());
            }
            let mut w: Box<dyn Write> = match out {
                Some(f) => Box::new(std::io::BufWriter::new(ui::create_secure(f)?)),
                None => Box::new(std::io::stdout().lock()),
            };
            pcap::write_global_header(&mut w, pcap::LINKTYPE_IEEE802_11_RADIOTAP)?;
            w.flush()?;
            stream_wifi_monitor(&mut dev, &mut w)
        }
        WifiCmd::Tx {
            template,
            hex,
            channel,
            count,
            interval_ms,
            ap,
            bssid,
            ssid,
            sta,
            ra,
            ta,
            reason,
            duration,
            aid,
            tid,
            ssn,
            payload,
        } => {
            let v = tx::run(
                &mut dev,
                &tx::Opts {
                    template: *template,
                    hex: hex.clone(),
                    channel: *channel,
                    count: *count,
                    interval_ms: *interval_ms,
                    ap: ap.clone(),
                    bssid: bssid.clone(),
                    ssid: ssid.clone(),
                    sta: sta.clone(),
                    ra: ra.clone(),
                    ta: ta.clone(),
                    reason: *reason,
                    duration: *duration,
                    aid: *aid,
                    tid: *tid,
                    ssn: *ssn,
                    payload: payload.clone(),
                },
                oui_db,
                cli.json,
            )?;
            let ok = v.get("tx_ok").and_then(|x| x.as_u64()).unwrap_or(0);
            let fail = v.get("tx_fail").and_then(|x| x.as_u64()).unwrap_or(0);
            let total = v.get("total").and_then(|x| x.as_u64());
            let stopped = v.get("stopped").and_then(|x| x.as_bool()).unwrap_or(false);
            let msg = if stopped {
                match total {
                    Some(0) | None => format!("Stopped: sent {ok}, fail {fail}."),
                    Some(t) => format!("Stopped: sent {ok}, fail {fail} (of {t})."),
                }
            } else {
                match total {
                    Some(0) | None => format!("Transmitted {ok} frame(s) (fail {fail})."),
                    Some(t) => format!("Transmitted {ok}/{t} frame(s) (fail {fail})."),
                }
            };
            print_action(v, msg, cli.json)
        }
        WifiCmd::Deauth {
            ssid,
            bssid,
            channel,
            client,
            reason,
            interval_ms,
        } => deauth::run(
            &mut dev,
            &deauth::DeauthOpts {
                ssid: ssid.clone(),
                bssid: bssid.clone(),
                channel: *channel,
                client: client.clone(),
                reason: *reason,
                interval_ms: *interval_ms,
                interactive: !cli.json,
            },
            oui_db,
        ),
        WifiCmd::Handshake {
            ssid,
            bssid,
            channel,
            client,
            reason,
            pmkid_only,
            no_pmkid,
            passive,
            continuous,
            deauth_count,
            deauth_interval,
            solicit_count,
            solicit_interval,
            timeout,
            grace,
            out,
            pcap_only,
            crack,
            wordlist,
        } => handshake::run(
            &mut dev,
            &handshake::HandshakeOpts {
                ssid: ssid.clone(),
                bssid: bssid.clone(),
                channel: *channel,
                client: client.clone(),
                reason: *reason,
                pmkid_only: *pmkid_only,
                no_pmkid: *no_pmkid,
                passive: *passive,
                continuous: *continuous,
                deauth_count: *deauth_count,
                deauth_interval_ms: *deauth_interval,
                solicit_count: *solicit_count,
                solicit_interval_ms: *solicit_interval,
                timeout_s: *timeout,
                grace_s: *grace,
                out: out.clone(),
                pcap_only: *pcap_only,
                crack: *crack,
                wordlist: wordlist.clone(),
                interactive: !cli.json,
            },
            oui_db,
        ),
        WifiCmd::Mitm {
            ssid,
            pass,
            steer,
            hidden,
            max_clients,
            upstream_index,
            upstream_ssid,
            upstream_pass,
            upstream_none,
            channel,
            dns,
            dns_server,
            dns_log,
            intercept_dns,
            intercept_timeout_ms,
            http,
            host_timeout_ms,
            block,
            rewrite,
            watch,
            watch_bytes,
            capture,
            verbose,
            pcap,
        } => {
            use infishark::wifi_mitm::{WifiDnsMode, WifiHttpMode};
            let session = wifi_mitm::resolve(
                &mut dev,
                ssid.clone(),
                pass.clone(),
                *upstream_index,
                upstream_ssid.clone(),
                upstream_pass.clone(),
                *upstream_none,
                *channel,
                *steer,
                cli.json,
            )?;
            let dns = match dns.as_deref() {
                None => None,
                Some("forward") => Some(WifiDnsMode::Forward),
                Some("captive") => Some(WifiDnsMode::Captive),
                Some("static") => Some(WifiDnsMode::Static),
                Some(other) => bail!("unknown --dns {other}"),
            };
            let http = match http.as_str() {
                "off" => WifiHttpMode::Off,
                "portal" => WifiHttpMode::Portal,
                other => bail!("unknown --http {other}"),
            };
            wifi_mitm::run(
                dev,
                wifi_mitm::Opts {
                    ssid: session.ssid,
                    pass: session.pass,
                    steer: session.steer,
                    pass_from_upstream: session.pass_from_upstream,
                    hidden: *hidden,
                    max_clients: *max_clients,
                    upstream: session.upstream,
                    dns,
                    dns_server: dns_server
                        .as_deref()
                        .map(|s| s.parse())
                        .transpose()
                        .map_err(|_| anyhow::anyhow!("bad --dns-server"))?,
                    dns_log: *dns_log,
                    intercept: *intercept_dns,
                    intercept_ms: *intercept_timeout_ms,
                    http,
                    host_timeout_ms: *host_timeout_ms,
                    block: block
                        .iter()
                        .map(|m| wifi_mitm::parse_block(m))
                        .collect::<Result<Vec<_>>>()?,
                    rewrite: rewrite
                        .iter()
                        .map(|r| wifi_mitm::parse_rewrite(r))
                        .collect::<Result<Vec<_>>>()?,
                    watch: watch
                        .iter()
                        .map(|w| wifi_mitm::parse_watch(w))
                        .collect::<Result<Vec<_>>>()?,
                    watch_bytes: *watch_bytes,
                    capture: capture.clone(),
                    verbose: *verbose,
                    pcap_path: pcap.clone(),
                },
            )
        }
        WifiCmd::Portal {
            dir,
            verbose,
            ssid,
            pass,
            channel,
            hidden,
            max_clients,
            mac,
            random_mac,
            ip,
            netmask,
            beacon_ms,
            detailed_capture,
            host_timeout_ms,
        } => {
            let opts = PortalOpts {
                host_content: dir.is_some(),
                ssid: ssid.clone(),
                pass: pass.clone(),
                channel: *channel,
                hidden: *hidden,
                max_clients: *max_clients,
                mac: mac.clone(),
                random_mac: *random_mac,
                ip: ip.clone(),
                netmask: netmask.clone(),
                beacon_ms: *beacon_ms,
                detailed_capture: detailed_capture.then_some(true),
                host_timeout_ms: *host_timeout_ms,
            };
            portal::run(dev, dir.clone(), opts, *verbose)
        }
    }
}

fn cmd_wifi_saved(
    dev: &mut Device,
    cli: &Cli,
    oui_db: Option<&str>,
    action: &SavedCmd,
) -> Result<()> {
    match action {
        SavedCmd::List => {
            let nets = dev.wifi_saved_list()?;
            if cli.json {
                print_items("networks", &nets, true)
            } else {
                ui::saved_networks(&nets);
                Ok(())
            }
        }
        SavedCmd::Add { ssid, pass, .. } => {
            cmd_wifi_add(dev, cli, oui_db, ssid.clone(), pass.clone())
        }
        SavedCmd::Rm { index } => {
            let count = dev.wifi_saved_delete(*index)?;
            print_action(
                serde_json::json!({ "ok": true, "count": count }),
                format!("Removed slot {index}; {count} saved network(s) remain."),
                cli.json,
            )
        }
    }
}

fn cmd_wifi_add(
    dev: &mut Device,
    cli: &Cli,
    oui_db: Option<&str>,
    ssid: Option<String>,
    pass: Option<String>,
) -> Result<()> {
    if cli.json && (ssid.is_none() || pass.is_none()) {
        bail!("wifi saved add under --json needs --ssid and --pass");
    }
    let ssid = match ssid {
        Some(s) => s,
        None => pick_ssid_interactively(dev, oui_db)?,
    };
    // Prompt is echoed (personal-machine tool); pass --pass to avoid it in scripts.
    let pass = match pass {
        Some(p) => p,
        None => ui::prompt_password(&ssid)?,
    };
    let count = dev.wifi_saved_add(&ssid, &pass)?;
    print_action(
        serde_json::json!({ "ok": true, "ssid": ssid, "count": count }),
        format!("Saved {ssid:?}; {count} network(s) now on the device."),
        cli.json,
    )
}

/// Scan, then pick via the shared Wi-Fi table (`ui::pick_network`)
fn pick_ssid_interactively(dev: &mut Device, oui_db: Option<&str>) -> Result<String> {
    let opts = WifiScanOpts {
        active: true,
        hide_hidden: true,
        ..Default::default()
    };
    let sp = ui::Spinner::start("scanning networks");
    let nets = dev.wifi_scan(&opts);
    sp.stop();
    let mut nets = nets?;
    nets.retain(|n| !n.ssid.is_empty());
    if nets.is_empty() {
        anyhow::bail!("no networks found (use --ssid for a hidden network)");
    }
    enrich_wifi(oui_db, &mut nets);
    Ok(ui::pick_network(&mut nets)?.ssid)
}

fn pick_saved_index(dev: &mut Device) -> Result<u8> {
    let saved = dev.wifi_saved_list()?;
    if saved.is_empty() {
        anyhow::bail!("no saved networks on the device; add one with `infishark wifi saved add`");
    }
    let pick = ui::pick_from_list(&saved, "Pick a saved network number: ", |n| {
        format!("[slot {}] {}", n.index, n.ssid)
    })?;
    Ok(pick.index)
}

fn publish_ble_rows(devs: &[infishark::model::BleDevice]) {
    session::tables()
        .ble_rows
        .replace(ui::ble_in_display_order(devs));
}

/// Scan cache and the active row table, both in the order `ble scan` prints.
fn publish_ble_scan(devs: &[infishark::model::BleDevice]) {
    let ordered = ui::ble_in_display_order(devs);
    let mut state = session::tables();
    state.ble.replace(ordered.clone());
    state.ble_rows.replace(ordered);
}

/// Row number or MAC. `type_known` is set when the type came from the table
/// or from `--addr-type`. An address we have not seen defaults to public.
fn resolve_ble_arg(token: &str, explicit_type: Option<u8>) -> Result<ui::ResolvedBle> {
    let rows = session::tables().ble_rows.snapshot();
    ui::resolve_ble_target(&rows, token, explicit_type)
}

fn gatt_table() -> Vec<ui::GattRow> {
    session::tables().gatt.snapshot()
}

fn gatt_select(tokens: &[String], op: ui::GattOp) -> Result<ui::GattSelection> {
    ui::select_gatt(&gatt_table(), tokens, op)
}

fn gatt_subscribe_selection(uuids: &[String], indicate: bool) -> Result<ui::GattSelection> {
    gatt_select(uuids, ui::GattOp::Subscribe { indicate })
}

fn watch_pair(cli: &Cli, v: &serde_json::Value) {
    if cli.json {
        let _ = writeln!(std::io::stdout(), "{v}");
    } else {
        print_pair_event(v);
    }
}

fn report_selection_misses(cli: &Cli, sel: &ui::GattSelection) {
    for r in &sel.rejected {
        report_gatt_miss(cli, &ui::gatt_rejection_line(r), r.row, &r.name);
    }
}

fn report_gatt_miss(cli: &Cli, line: &str, row: Option<usize>, name: &str) {
    if cli.json {
        let _ = writeln!(
            std::io::stderr(),
            "{}",
            serde_json::json!({ "n": row, "name": name, "error": line })
        );
    } else {
        log::err(line);
    }
}

fn report_target_err(cli: &Cli, t: &ui::GattTarget, err: &str) {
    if cli.json {
        let _ = writeln!(
            std::io::stderr(),
            "{}",
            serde_json::json!({
                "n": t.row,
                "name": t.name,
                "uuid": t.uuid,
                "handle": t.handle,
                "error": err,
            })
        );
    } else {
        log::err(format!("{}  {err}", ui::gatt_target_label(t)));
    }
}

fn apply_gatt_read(
    cli: &Cli,
    dev: &mut Device,
    sel: &ui::GattSelection,
    format: ValueFormat,
) -> Result<()> {
    report_selection_misses(cli, sel);
    if !sel.bulk {
        let Some(t) = sel.targets.first() else {
            bail!("no characteristic could be read");
        };
        let bytes = dev
            .gatt_read_at_with(&t.uuid, t.handle, |v| watch_pair(cli, v))
            .map_err(|error| gatt_access_error(cli, error))?;
        let hex_s = hex::encode(&bytes);
        if cli.json {
            return print_value(&serde_json::json!({ "hex": hex_s }), true);
        }
        println!("{}", format.render(&bytes));
        return Ok(());
    }
    let mut values = Vec::new();
    let mut ok = 0usize;
    for t in &sel.targets {
        match dev.gatt_read_at_with(&t.uuid, t.handle, |v| watch_pair(cli, v)) {
            Ok(bytes) => {
                ok += 1;
                let hex_s = hex::encode(&bytes);
                if !cli.json {
                    println!("{}  {}", ui::gatt_target_label(t), format.render(&bytes));
                }
                values.push(serde_json::json!({
                    "n": t.row,
                    "name": t.name,
                    "uuid": t.uuid,
                    "handle": t.handle,
                    "hex": hex_s,
                }));
            }
            Err(e) => {
                let msg = gatt_access_error(cli, e).to_string();
                report_target_err(cli, t, &msg);
                values.push(serde_json::json!({
                    "n": t.row,
                    "name": t.name,
                    "uuid": t.uuid,
                    "handle": t.handle,
                    "error": msg,
                }));
            }
        }
    }
    if ok == 0 {
        if cli.json {
            let _ = print_value(
                &serde_json::json!({ "count": values.len(), "values": values }),
                true,
            );
        }
        bail!("no characteristic could be read");
    }
    if cli.json {
        print_value(
            &serde_json::json!({ "count": values.len(), "values": values }),
            true,
        )?;
    }
    Ok(())
}

fn apply_gatt_subscribe(
    cli: &Cli,
    dev: &mut Device,
    sel: &ui::GattSelection,
) -> Result<Vec<ui::GattTarget>> {
    report_selection_misses(cli, sel);
    let mut subscribed = Vec::new();
    for t in &sel.targets {
        match dev.gatt_subscribe_at(&t.uuid, t.handle, t.indicate) {
            Ok(()) => {
                subscribed.push(t.clone());
                if sel.bulk && !cli.json {
                    let mode = if t.indicate { "indicate" } else { "notify" };
                    log::info(format!("{}  {mode}", ui::gatt_target_label(t)));
                }
            }
            Err(e) => {
                if !sel.bulk {
                    return Err(e.into());
                }
                report_target_err(cli, t, &e.to_string());
            }
        }
    }
    if subscribed.is_empty() {
        bail!("subscribe failed");
    }
    Ok(subscribed)
}

fn log_ble_connecting(address: &str, addr_type: u8) {
    match ble_cached_name(address) {
        Some(n) => log::info(format!(
            "connecting to {n} ({address}, addr-type {addr_type})"
        )),
        None => log::info(format!("connecting to {address} (addr-type {addr_type})")),
    }
}

fn ble_cached(address: &str) -> Option<infishark::model::BleDevice> {
    let hit = |devs: &[infishark::model::BleDevice]| {
        devs.iter()
            .find(|d| d.address.eq_ignore_ascii_case(address))
            .cloned()
    };
    {
        let state = session::tables();
        hit(state.ble_rows.rows()).or_else(|| hit(state.ble.rows()))
    }
}

fn ble_cached_name(address: &str) -> Option<String> {
    let hit = |devs: &[infishark::model::BleDevice]| {
        devs.iter()
            .find(|d| d.address.eq_ignore_ascii_case(address))
            .and_then(|d| d.name.clone())
            .filter(|s| !s.is_empty())
    };
    {
        let state = session::tables();
        hit(state.ble_rows.rows()).or_else(|| hit(state.ble.rows()))
    }
}

fn cmd_bonds(cli: &Cli, action: Option<&BondsCmd>) -> Result<()> {
    let mut dev = cli.open(cli.timeout_ms.max(8_000))?;
    match action {
        None | Some(BondsCmd::List) => {
            let mut devices = dev.ble_bonds()?;
            for d in &mut devices {
                d.paired = true;
            }
            publish_ble_rows(&devices);
            let mut devices = session::tables().ble_rows.snapshot();
            if cli.json {
                println!("{}", serde_json::to_string(&devices)?);
            } else if devices.is_empty() {
                log::info("no saved BLE devices");
            } else {
                ui::ble_table(&mut devices);
            }
            Ok(())
        }
        Some(BondsCmd::Forget { address, all }) => {
            if *all {
                dev.ble_bond_forget(None)?;
            } else {
                let addr = address
                    .clone()
                    .ok_or_else(|| anyhow::anyhow!("pass an address, a row number, or --all"))?;
                let resolved = resolve_ble_arg(&addr, None)?;
                dev.ble_bond_forget(Some(&resolved.address))?;
            }
            print_ok(cli.json)
        }
    }
}

fn pick_ble_target(dev: &mut Device, db: &DbOpts) -> Result<(String, u8, bool)> {
    let mut devices = match dev.ble_bonds() {
        Ok(v) => v,
        Err(e) => {
            log::warn(format!("saved BLE devices unavailable ({e})"));
            Vec::new()
        }
    };
    for d in &mut devices {
        d.paired = true;
    }
    let opts = BleScanOpts {
        duration_ms: Some(5000),
        ..Default::default()
    };
    let sp = ui::Spinner::start("scanning BLE");
    let nearby = dev.ble_scan(&opts);
    sp.stop();
    match nearby {
        Ok(mut scan) => {
            enrich_ble(db, &mut scan);
            for d in scan {
                if let Some(ex) = devices
                    .iter_mut()
                    .find(|b| b.address.eq_ignore_ascii_case(&d.address))
                {
                    let paired = true;
                    ex.merge_from(&d);
                    ex.paired = paired;
                } else {
                    devices.push(d);
                }
            }
        }
        Err(e @ infishark::Error::Interrupted) => return Err(e.into()),
        Err(e) => {
            if devices.is_empty() {
                return Err(e.into());
            }
            log::warn(format!("scan failed ({e}); showing saved devices only"));
        }
    }
    publish_ble_rows(&devices);
    let pick = ui::pick_ble_device(&mut devices)?;
    let known = pick.addr_type.is_some();
    Ok((pick.address.clone(), pick.addr_type.unwrap_or(0), known))
}

fn cmd_ble(cli: &Cli, db: &DbOpts, action: &BleCmd) -> Result<()> {
    vendors::set_oui(db.oui_db.as_deref());
    vendors::set_company(db.company_db.as_deref());
    match action {
        BleCmd::Scan {
            duration,
            phy,
            passive,
            interval,
            window,
            dedup,
        } => {
            let opts = BleScanOpts {
                duration_ms: *duration,
                passive: *passive,
                interval: *interval,
                window: *window,
                dedup: *dedup,
                scan_phy: phy.map(|p| p.mask()),
            };
            // duration 0 scans until stopped, so the read wait stays long.
            let dur = duration.unwrap_or(10_000);
            let timeout = if dur == 0 {
                cli.timeout_ms.max(30_000)
            } else {
                (dur as u64 + 5_000).max(8_000)
            };
            let mut dev = cli.open(timeout)?;
            let sp = ui::Spinner::start("scanning BLE");
            let devices = dev.ble_scan(&opts);
            sp.stop();
            let mut devices = devices?;
            enrich_ble(db, &mut devices);
            print_devices(&mut devices, cli.json)
        }
        BleCmd::Bonds { action } => cmd_bonds(cli, action.as_ref()),
        BleCmd::List => {
            let mut devices = session::tables().ble.snapshot();
            if !session::tables().ble.is_loaded() {
                let opts = BleScanOpts {
                    duration_ms: Some(10_000),
                    ..Default::default()
                };
                let mut dev = cli.open(cli.timeout_ms.max(15_000))?;
                let sp = ui::Spinner::start("scanning BLE");
                let scanned = dev.ble_scan(&opts);
                sp.stop();
                devices = scanned?;
                enrich_ble(db, &mut devices);
            }
            print_devices(&mut devices, cli.json)
        }
        BleCmd::Show { index } => {
            let mut devices = session::tables().ble.snapshot();
            if !session::tables().ble.is_loaded() {
                let opts = BleScanOpts {
                    duration_ms: Some(10_000),
                    ..Default::default()
                };
                let mut dev = cli.open(cli.timeout_ms.max(15_000))?;
                let sp = ui::Spinner::start("scanning BLE");
                let scanned = dev.ble_scan(&opts);
                sp.stop();
                devices = scanned?;
                enrich_ble(db, &mut devices);
                publish_ble_scan(&devices);
                devices = session::tables().ble.snapshot();
            }
            match index {
                Some(i) => {
                    let mut d = match ui::resolve_ble_token(&devices, &i.to_string())? {
                        ui::BleToken::Row(d) => d,
                        ui::BleToken::Address(_) => {
                            bail!("no device #{i}; run 'ble scan' or 'ble bonds' first")
                        }
                    };
                    vendors::fill_ble(std::slice::from_mut(&mut d));
                    if cli.json {
                        print_value(&serde_json::to_value(&d)?, true)
                    } else {
                        ui::ble_detail(&mut d);
                        Ok(())
                    }
                }
                None => print_devices(&mut devices, cli.json),
            }
        }
        BleCmd::Gatt { action } => cmd_gatt(cli, db, action),
        BleCmd::Adv {
            raw,
            name,
            mfg,
            service_uuid,
            connectable,
            interval_ms,
            tx,
            ibeacon,
            eddystone_url,
            phy,
            mac,
            random_mac,
            scan_resp,
            duration_ms,
            appearance,
        } => {
            let spec = build_adv_spec(AdvArgs {
                raw,
                name,
                mfg,
                service_uuid,
                connectable: *connectable,
                interval_ms,
                tx,
                ibeacon,
                eddystone_url,
                phy,
                mac,
                random_mac: *random_mac,
                scan_resp,
                duration_ms,
                appearance,
            })?;
            let mut dev = cli.open(cli.timeout_ms)?;
            dev.ble_adv(&spec)?;
            if matches!(phy.as_deref(), Some("coded") | Some("2m")) {
                log::info(
                    "extended-PHY advertising is invisible to normal scanners; only `ble scan --phy coded` (or 2m) sees it",
                );
            }
            print_action(
                serde_json::json!({ "ok": true }),
                "advertising (`ble stop` to stop)",
                cli.json,
            )
        }
        BleCmd::Serve {
            chars,
            name,
            mac,
            random_mac,
        } => {
            let spec = build_serve_spec(chars, name, mac, *random_mac)?;
            let mut dev = cli.open(cli.timeout_ms.max(3_600_000))?;
            dev.ble_serve(&spec)?;
            log::info(
                "serving; central activity streams below (ndjson). ctrl-c detaches; `ble stop` stops the device",
            );
            stream_ndjson(|| dev.next_ble_event().map_err(Into::into))
        }
        BleCmd::Set {
            char,
            value,
            notify,
        } => {
            let spec = char_set_spec(char, value, *notify);
            let mut dev = cli.open(cli.timeout_ms)?;
            dev.ble_char_set(&spec)?;
            print_ok(cli.json)
        }
        BleCmd::Stream { char, interval_ms } => {
            let mut dev = cli.open(cli.timeout_ms)?;
            log::info(format!(
                "streaming stdin to notify {char} (one hex value per line, ctrl-d to end)"
            ));
            loop {
                let Some(line) = ui::read_stdin_line()? else {
                    break;
                };
                let hex = line.trim();
                if hex.is_empty() {
                    continue;
                }
                dev.ble_char_set(&char_set_spec(char, hex, true))?;
                if *interval_ms > 0
                    && !signals::sleep_while_running(std::time::Duration::from_millis(*interval_ms))
                {
                    return Err(signals::cancelled());
                }
            }
            print_ok(cli.json)
        }
        BleCmd::Hid { action } => cmd_hid(cli, action),
        BleCmd::Mitm {
            address,
            addr_type,
            name,
            mac,
            no_spoof,
            no_pair,
            io_cap,
            passkey,
            connect_timeout_ms,
            pcap,
            intercept,
            intercept_timeout_ms,
        } => cmd_mitm(
            cli,
            db,
            address,
            *addr_type,
            name,
            mac,
            *no_spoof,
            *no_pair,
            *io_cap,
            *passkey,
            *connect_timeout_ms,
            pcap.as_deref(),
            *intercept,
            *intercept_timeout_ms,
        ),
        BleCmd::Stop => {
            let mut dev = cli.open(cli.timeout_ms)?;
            dev.stop_current_task()?;
            print_ok(cli.json)
        }
        BleCmd::Keepalive { state } => {
            let mut dev = cli.open(cli.timeout_ms)?;
            dev.ble_keepalive(matches!(state, OnOff::On))?;
            print_ok(cli.json)
        }
        BleCmd::Reset => {
            let mut dev = cli.open(cli.timeout_ms)?;
            dev.ble_reset()?;
            print_ok(cli.json)
        }
    }
}

fn type_hid_text(
    text: &str,
    delay_ms: u64,
    mut send: impl FnMut(&serde_json::Value) -> Result<()>,
    mut sleep: impl FnMut(std::time::Duration) -> bool,
) -> Result<()> {
    let delay = std::time::Duration::from_millis(delay_ms);
    for c in text.chars() {
        let (modifier, usage) =
            hid::ascii_to_hid(c).ok_or_else(|| anyhow::anyhow!("cannot type character {c:?}"))?;
        if let Err(error) = send(&hid::hid_key_report(1, modifier, usage)) {
            let _ = send(&hid::hid_key_report(1, 0, 0));
            return Err(error);
        }
        let running = sleep(delay);
        let released = send(&hid::hid_key_report(1, 0, 0));
        if !running {
            return Err(signals::cancelled());
        }
        released?;
        if !sleep(delay) {
            return Err(signals::cancelled());
        }
    }
    Ok(())
}

fn cmd_hid(cli: &Cli, action: &HidCmd) -> Result<()> {
    match action {
        HidCmd::Start {
            preset,
            report_map,
            report,
            name,
            appearance,
            pnp,
            passkey,
            mac,
            random_mac,
            watch,
        } => {
            let spec = build_hid_spec(
                *preset,
                report_map,
                report,
                name,
                *appearance,
                pnp,
                *passkey,
                mac,
                *random_mac,
            )?;
            // Bringing up the peripheral can take longer than the default read timeout, so
            // widen it here.
            let timeout = if *watch {
                cli.timeout_ms.max(3_600_000)
            } else {
                cli.timeout_ms.max(8_000)
            };
            let mut dev = cli.open(timeout)?;
            let ident = dev.ble_hid_start(&spec)?;
            if *watch {
                eprintln!("{}", hid_summary(&ident));
                log::info("events stream below (ndjson). ctrl-c detaches");
                stream_ndjson(|| dev.next_ble_event().map_err(Into::into))
            } else {
                let summary = hid_summary(&ident);
                print_action(ident, summary, cli.json)
            }
        }
        HidCmd::Send { id, hex, r#type } => {
            let spec = serde_json::json!({ "id": id, "type": r#type, "hex": hex });
            let mut dev = cli.open(cli.timeout_ms)?;
            dev.ble_hid_send(&spec)?;
            print_ok(cli.json)
        }
        HidCmd::Type { text, delay_ms } => {
            let mut dev = cli.open(cli.timeout_ms)?;
            let text = text.replace("\\n", "\n").replace("\\t", "\t");
            type_hid_text(
                &text,
                *delay_ms,
                |report| dev.ble_hid_send(report).map_err(Into::into),
                signals::sleep_while_running,
            )?;
            print_ok(cli.json)
        }
        HidCmd::Replay {
            pcap: pcap_path,
            speed,
            handle,
            id,
            decode,
            view,
            max_gap,
            no_start,
        } => {
            let (handle, timeline) = hid_timeline_from_pcap(pcap_path, *handle)?;
            if *decode {
                print_hid_timeline(&timeline);
                return Ok(());
            }
            if *view {
                view_hid_timeline(&timeline, *speed, *max_gap)?;
                return Ok(());
            }
            replay_hid_timeline(&timeline, handle, *speed, *id, *no_start, cli)?;
            print_ok(cli.json)
        }
        HidCmd::Bridge {
            release,
            devices,
            all,
            no_start,
            clone,
        } => {
            // /dev/input grab needs root; fail before opening the Nano.
            if !*clone {
                privs::require_root("ble hid bridge")?;
            }
            let dev = cli.open(cli.timeout_ms.max(15_000))?;
            if *clone {
                return hidraw::run(
                    dev,
                    hidraw::CloneOpts {
                        device: devices.first().cloned(),
                        no_start: *no_start,
                    },
                );
            }
            // The composite HID device depends on which inputs are selected, so
            // the bridge builds and starts it after device selection.
            bridge::run(
                dev,
                bridge::BridgeOpts {
                    release: release.clone(),
                    devices: devices.clone(),
                    all: *all,
                    no_start: *no_start,
                },
            )
        }
    }
}

/// ATT opcode for Handle Value Notification (HID input reports arrive as
/// these).
const ATT_OP_NOTIFY: u8 = 0x1b;

/// Extract one handle's HID input-report timeline from a MITM HCI pcap:
/// `(seconds since capture start, report value)` in capture order.
#[allow(clippy::type_complexity)]
fn hid_timeline_from_pcap(path: &str, handle: Option<u16>) -> Result<(u16, Vec<(f64, Vec<u8>)>)> {
    let file = std::fs::File::open(path).with_context(|| format!("cannot open pcap {path:?}"))?;
    let records =
        pcap::read_hci_att_pcap(file).with_context(|| format!("cannot parse pcap {path:?}"))?;

    // Notifications on each handle; default to the chattiest one, which is the
    // input-report characteristic in a keyboard capture.
    let mut counts: std::collections::BTreeMap<u16, usize> = std::collections::BTreeMap::new();
    for r in &records {
        if r.host_to_controller && r.pdu.first() == Some(&ATT_OP_NOTIFY) && r.pdu.len() >= 3 {
            let h = u16::from_le_bytes([r.pdu[1], r.pdu[2]]);
            *counts.entry(h).or_default() += 1;
        }
    }
    let handle = match handle {
        Some(h) => h,
        None => *counts
            .iter()
            .max_by_key(|(_, c)| **c)
            .map(|(h, _)| h)
            .ok_or_else(|| anyhow::anyhow!("no ATT notifications in {path:?}"))?,
    };

    let mut timeline: Vec<(f64, Vec<u8>)> = Vec::new();
    for r in &records {
        if !r.host_to_controller || r.pdu.first() != Some(&ATT_OP_NOTIFY) || r.pdu.len() < 3 {
            continue;
        }
        let h = u16::from_le_bytes([r.pdu[1], r.pdu[2]]);
        if h != handle {
            continue;
        }
        timeline.push((r.ts_us as f64 / 1e6, r.pdu[3..].to_vec()));
    }
    if timeline.is_empty() {
        bail!("handle 0x{handle:04x} has no notifications in {path:?}");
    }
    let t0 = timeline[0].0;
    for (t, _) in &mut timeline {
        *t -= t0;
    }
    Ok((handle, timeline))
}

/// Newly-pressed usages in one report: `(usage, modifier byte)`.
fn new_presses(prev: &mut [u8; 6], rep: &[u8]) -> Vec<(u8, u8)> {
    // Captured reports may be 7 bytes (modifier + 6 keys) or 8 bytes
    // (modifier + reserved + 6 keys); normalize to modifier + 6 keys.
    let (modifier, keys): (u8, &[u8]) = match rep.len() {
        7 => (rep[0], &rep[1..7]),
        len if len >= 8 => (rep[0], &rep[2..8]),
        _ => (rep.first().copied().unwrap_or(0), &[]),
    };
    let mut out = Vec::new();
    for k in keys.iter().copied().filter(|k| *k != 0) {
        if !prev.contains(&k) {
            out.push((k, modifier));
        }
    }
    *prev = if keys.len() == 6 {
        keys.try_into().expect("6 keys")
    } else {
        [0; 6]
    };
    out
}

/// Print label for a non-printing usage (shift picks shifted glyphs for
/// chords).
fn key_label(k: u8, shift: bool) -> String {
    match k {
        0x2a => "<BS>".into(),
        0x29 => "<ESC>".into(),
        0x39 => "<CAPS>".into(),
        0x4c => "<DEL>".into(),
        0x4f => "<RIGHT>".into(),
        0x50 => "<LEFT>".into(),
        0x51 => "<DOWN>".into(),
        0x52 => "<UP>".into(),
        _ => match hid::hid_usage_to_ascii(k, shift) {
            Some('\n') => "\\n".into(),
            Some('\t') => "\\t".into(),
            Some(c) => c.to_string(),
            None => format!("<{k:02x}>"),
        },
    }
}

/// Print a keystroke timeline: one line per newly-pressed key, then the net
/// typed text (backspaces applied).
fn print_hid_timeline(timeline: &[(f64, Vec<u8>)]) {
    const BS: u8 = 0x2a;
    let mut prev: [u8; 6] = [0; 6];
    let mut text = String::new();
    for (t, rep) in timeline {
        for (k, modifier) in new_presses(&mut prev, rep) {
            let shift = modifier & 0x22 != 0;
            println!("{t:9.3}s  {}", key_label(k, shift));
            if k == BS {
                text.pop();
            } else if let Some(c) = hid::hid_usage_to_ascii(k, shift) {
                text.push(c);
            }
        }
    }
    println!("\ntyped: {text:?}");
}

/// Play a captured keystroke timeline in the terminal, paced by the capture
/// clock: characters appear as they were typed, backspaces erase. Nothing is
/// sent over BLE.
fn view_hid_timeline(timeline: &[(f64, Vec<u8>)], speed: f64, max_gap: Option<f64>) -> Result<()> {
    let duration = timeline.last().map(|(t, _)| *t).unwrap_or(0.0);
    let n = timeline.len();
    let pace = if speed > 0.0 {
        format!("{speed}x speed")
    } else {
        "as fast as possible".into()
    };
    eprintln!("Playing back {n} reports over {duration:.1}s of capture at {pace}. Ctrl-C stops.");
    let dim = if std::io::stdout().is_terminal() {
        "\x1b[2m"
    } else {
        ""
    };
    let reset = if dim.is_empty() { "" } else { "\x1b[0m" };

    let speed = if speed > 0.0 { speed } else { f64::INFINITY };
    let mut prev: [u8; 6] = [0; 6];
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    let mut last_t = 0.0f64;
    for (t, rep) in timeline {
        // Pace incrementally so idle compression stays simple.
        let mut wait = (t - last_t) / speed;
        last_t = *t;
        if let Some(mg) = max_gap {
            if wait > mg {
                writeln!(out, "{dim}[idle {wait:.1}s]{reset}")?;
                wait = mg;
            }
        }
        if wait.is_finite()
            && wait > 0.0
            && !signals::sleep_while_running(std::time::Duration::from_secs_f64(wait))
        {
            return Err(signals::cancelled());
        }
        for (k, modifier) in new_presses(&mut prev, rep) {
            let shift = modifier & 0x22 != 0;
            match hid::hid_usage_to_ascii(k, shift) {
                Some('\n') => writeln!(out)?,
                Some(c) => {
                    if modifier & !(0x02 | 0x20) != 0 {
                        // Ctrl/Alt/GUI chord, e.g. Ctrl+T: show it, don't inject it.
                        let chord = if modifier & 0x11 != 0 {
                            "ctrl+"
                        } else if modifier & 0x44 != 0 {
                            "alt+"
                        } else {
                            "gui+"
                        };
                        write!(out, "{dim}[{chord}{}]{reset}", c)?;
                    } else {
                        write!(out, "{c}")?;
                    }
                }
                None if k == 0x2a => write!(out, "\u{8}\u{20}\u{8}")?, // erase
                None => write!(out, "{dim}{}{reset}", key_label(k, shift))?,
            }
        }
        out.flush()?;
    }
    writeln!(out)?;
    Ok(())
}

/// Re-transmit a captured HID report timeline over the BLE keyboard.
fn replay_hid_timeline(
    timeline: &[(f64, Vec<u8>)],
    handle: u16,
    speed: f64,
    id: u8,
    no_start: bool,
    cli: &Cli,
) -> Result<()> {
    let duration = timeline.last().map(|(t, _)| *t).unwrap_or(0.0);
    let n = timeline.len();
    if speed > 0.0 {
        eprintln!(
            "Replaying {n} reports from handle 0x{handle:04x} over {duration:.1}s at {speed}x speed."
        );
    } else {
        eprintln!("Replaying {n} reports from handle 0x{handle:04x} as fast as possible.");
    }

    let timeout = cli.timeout_ms.max(8_000);
    let mut dev = cli.open(timeout)?;
    if !no_start {
        let spec = build_hid_spec(
            Some(HidPreset::Keyboard),
            &None,
            &[],
            &None,
            None,
            &None,
            None,
            &None,
            false,
        )?;
        dev.ble_hid_start(&spec)?;
        // A notify is only delivered once a central has bonded, connected, and
        // subscribed, so hold until the first subscribe event arrives.
        eprintln!("Waiting for a host to connect and subscribe (Ctrl-C to abort)…");
        loop {
            if !signals::RUNNING.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(signals::cancelled());
            }
            match dev.next_ble_event() {
                Ok(ev) if ev.get("event").and_then(|x| x.as_str()) == Some("subscribe") => break,
                Ok(_) => {}
                Err(infishark::Error::Interrupted) => return Err(signals::cancelled()),
                Err(e) => return Err(e.into()),
            }
        }
    }

    let speed = if speed > 0.0 { speed } else { f64::INFINITY };
    let start = std::time::Instant::now();
    for (t, rep) in timeline {
        let target = std::time::Duration::from_secs_f64(t / speed);
        if start.elapsed() < target && !signals::sleep_while_running(target - start.elapsed()) {
            return Err(signals::cancelled());
        }
        let mut bytes = rep.clone();
        if bytes.len() == 7 {
            bytes.insert(1, 0); // 6KRO w/o reserved byte → boot-keyboard layout
        }
        dev.ble_hid_send(&hid::input_report(id, &bytes))?;
    }
    // Clear anything left held by the last report.
    dev.ble_hid_send(&hid::input_report(id, &[0u8; 8]))?;
    eprintln!("Replay complete.");
    Ok(())
}

fn hid_summary(ident: &serde_json::Value) -> String {
    let g = |k: &str| ident.get(k).and_then(|v| v.as_str()).unwrap_or("?");
    let appearance = ident
        .get("appearance")
        .and_then(|v| v.as_u64())
        .unwrap_or(0) as u16;
    format!(
        "Advertising HID {} {:?} @ {} ({} pairing). Run `infishark ble hid type`/`send`, or `ble stop`.",
        hid::appearance_label(appearance),
        g("name"),
        g("mac"),
        g("pairing"),
    )
}

type JsonMap = serde_json::Map<String, serde_json::Value>;

/// Insert the shared spoof-MAC fields used by every peripheral spec.
fn insert_mac(m: &mut JsonMap, mac: &Option<String>, random_mac: bool) {
    insert_opt(m, "mac", mac.as_deref());
    infishark::json::insert_flag(m, "random_mac", random_mac, true.into());
}

/// Assemble the HID device spec JSON from a preset or a raw report map.
#[allow(clippy::too_many_arguments)]
fn build_hid_spec(
    preset: Option<HidPreset>,
    report_map: &Option<String>,
    report: &[String],
    name: &Option<String>,
    appearance: Option<u16>,
    pnp: &Option<String>,
    passkey: Option<u32>,
    mac: &Option<String>,
    random_mac: bool,
) -> Result<serde_json::Value> {
    let mut s = JsonMap::new();
    let mut appear = appearance;
    let (raw_map, reports): (String, Vec<serde_json::Value>) = if let Some(p) = preset {
        let (map, reps, ap) = hid::composite(&p.classes());
        appear.get_or_insert(ap);
        (map, reps)
    } else {
        // clap's required ArgGroup guarantees one of preset/report_map is set.
        let map = report_map
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("no report source"))?;
        let reps = report
            .iter()
            .map(parse_report_decl)
            .collect::<Result<Vec<_>>>()?;
        (map.clone(), reps)
    };
    s.insert(
        "report_map".into(),
        serde_json::json!(raw_map.replace([' ', '\n'], "")),
    );
    s.insert("reports".into(), serde_json::json!(reports));
    insert_opt(&mut s, "name", name.as_deref());
    insert_opt(&mut s, "appearance", appear);
    if let Some(p) = pnp {
        let f: Vec<&str> = p.split(':').collect();
        if f.len() != 3 {
            anyhow::bail!("--pnp must be VID:PID:VER");
        }
        s.insert(
            "pnp".into(),
            serde_json::json!({
                "vid": parse_u16(f[0])?, "pid": parse_u16(f[1])?, "ver": parse_u16(f[2])?
            }),
        );
    }
    insert_opt(&mut s, "passkey", passkey);
    insert_mac(&mut s, mac, random_mac);
    Ok(serde_json::Value::Object(s))
}

fn parse_report_decl(d: &String) -> Result<serde_json::Value> {
    let f: Vec<&str> = d.split(':').collect();
    if f.len() < 2 {
        anyhow::bail!("bad --report '{d}': expected ID:TYPE[:LEN]");
    }
    let id: u8 = f[0]
        .parse()
        .map_err(|_| anyhow::anyhow!("bad report id '{}'", f[0]))?;
    if !matches!(f[1], "input" | "output" | "feature") {
        anyhow::bail!("bad report type '{}': input|output|feature", f[1]);
    }
    Ok(serde_json::json!({ "id": id, "type": f[1] }))
}

fn parse_u16(s: &str) -> Result<u16> {
    let v = if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u16::from_str_radix(h, 16)
    } else {
        s.parse()
    };
    v.map_err(|_| anyhow::anyhow!("bad number '{s}'"))
}

/// CLI-flag bundle for the advertiser spec (keeps the builder arg list sane).
struct AdvArgs<'a> {
    raw: &'a Option<String>,
    name: &'a Option<String>,
    mfg: &'a Option<String>,
    service_uuid: &'a Option<String>,
    connectable: bool,
    interval_ms: &'a Option<u32>,
    tx: &'a Option<i32>,
    ibeacon: &'a Option<String>,
    eddystone_url: &'a Option<String>,
    phy: &'a Option<String>,
    mac: &'a Option<String>,
    random_mac: bool,
    scan_resp: &'a Option<String>,
    duration_ms: &'a Option<u32>,
    appearance: &'a Option<u16>,
}

/// Assemble the advertiser spec JSON from CLI flags.
fn build_adv_spec(a: AdvArgs) -> Result<serde_json::Value> {
    let mut s = JsonMap::new();
    insert_opt(&mut s, "raw", a.raw.as_deref());
    insert_opt(&mut s, "name", a.name.as_deref());
    insert_opt(&mut s, "mfg", a.mfg.as_deref());
    insert_opt(&mut s, "service_uuid", a.service_uuid.as_deref());
    if a.connectable {
        s.insert("connectable".into(), true.into());
    }
    insert_opt(&mut s, "interval_ms", *a.interval_ms);
    insert_opt(&mut s, "tx", *a.tx);
    if let Some(ib) = a.ibeacon {
        let p: Vec<&str> = ib.split(':').collect();
        if p.len() != 3 {
            anyhow::bail!("--ibeacon must be UUID:major:minor");
        }
        let major: u16 = p[1]
            .parse()
            .map_err(|_| anyhow::anyhow!("bad ibeacon major"))?;
        let minor: u16 = p[2]
            .parse()
            .map_err(|_| anyhow::anyhow!("bad ibeacon minor"))?;
        s.insert(
            "ibeacon".into(),
            serde_json::json!({ "uuid": p[0].replace('-', ""), "major": major, "minor": minor }),
        );
    }
    insert_opt(&mut s, "eddystone_url", a.eddystone_url.as_deref());
    insert_opt(&mut s, "phy", a.phy.as_deref());
    insert_mac(&mut s, a.mac, a.random_mac);
    insert_opt(&mut s, "scan_resp", a.scan_resp.as_deref());
    insert_opt(&mut s, "duration_ms", *a.duration_ms);
    insert_opt(&mut s, "appearance", *a.appearance);
    Ok(serde_json::Value::Object(s))
}

/// Assemble the GATT-server spec JSON from repeated `--char
/// SVC/CHAR:props=hex`.
fn build_serve_spec(
    chars: &[String],
    name: &Option<String>,
    mac: &Option<String>,
    random_mac: bool,
) -> Result<serde_json::Value> {
    let mut order: Vec<String> = Vec::new();
    let mut by_svc: std::collections::HashMap<String, Vec<serde_json::Value>> =
        std::collections::HashMap::new();
    for c in chars {
        let (path, rest) = c
            .split_once(':')
            .ok_or_else(|| anyhow::anyhow!("bad --char '{c}': expected SVC/CHAR:props[=hex]"))?;
        let (svc, chr) = path
            .split_once('/')
            .ok_or_else(|| anyhow::anyhow!("bad --char '{c}': expected SVC/CHAR"))?;
        let (props, value) = match rest.split_once('=') {
            Some((p, v)) => (p, Some(v)),
            None => (rest, None),
        };
        let mut cobj = serde_json::Map::new();
        cobj.insert("uuid".into(), serde_json::json!(chr));
        cobj.insert("props".into(), serde_json::json!(props));
        if let Some(v) = value {
            cobj.insert("value".into(), serde_json::json!(v));
        }
        if hex::reserved_sig_service(svc) {
            anyhow::bail!(
                "service UUID {svc} is a Bluetooth SIG reserved service (0x18xx); use a custom UUID such as 1234"
            );
        }
        if !by_svc.contains_key(svc) {
            order.push(svc.to_string());
        }
        by_svc
            .entry(svc.to_string())
            .or_default()
            .push(serde_json::Value::Object(cobj));
    }
    let services: Vec<serde_json::Value> = order
        .iter()
        .map(|svc| serde_json::json!({ "uuid": svc, "chars": by_svc[svc] }))
        .collect();
    let mut spec = JsonMap::new();
    spec.insert("services".into(), serde_json::json!(services));
    let mut adv = JsonMap::new();
    insert_opt(&mut adv, "name", name.as_deref());
    insert_mac(&mut adv, mac, random_mac);
    if !adv.is_empty() {
        spec.insert("adv".into(), serde_json::Value::Object(adv));
    }
    Ok(serde_json::Value::Object(spec))
}

fn warn_if_mesh_active(dev: &mut Device) {
    if let Ok(v) = dev.mesh_status() {
        if v.get("enabled").and_then(|e| e.as_bool()).unwrap_or(false) {
            log::info(
                "mesh is active; it is suspended for this connection and may reduce link stability",
            );
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn cmd_mitm(
    cli: &Cli,
    db: &DbOpts,
    address: &Option<String>,
    addr_type: Option<u8>,
    name: &Option<String>,
    mac: &Option<String>,
    no_spoof: bool,
    no_pair: bool,
    io_cap: Option<u8>,
    passkey: Option<u32>,
    connect_timeout_ms: Option<u32>,
    pcap_arg: Option<&str>,
    intercept: bool,
    intercept_timeout_ms: Option<u32>,
) -> Result<()> {
    let timeout = cli
        .timeout_ms
        .max(connect_timeout_ms.unwrap_or(0) as u64 + 120_000);
    let mut dev = cli.open(timeout)?;
    let (address, addr_type) = match address {
        Some(a) => {
            let r = resolve_ble_arg(a, addr_type)?;
            (r.address, r.addr_type)
        }
        None => {
            let (a, t, _) = pick_ble_target(&mut dev, db)?;
            (a, t)
        }
    };
    let mut spec = serde_json::Map::new();
    spec.insert("address".into(), address.clone().into());
    infishark::json::insert_flag(&mut spec, "addr_type", addr_type != 0, addr_type.into());
    insert_opt(&mut spec, "name", name.as_deref());
    if no_spoof {
        spec.insert("spoof".into(), false.into());
    } else if let Some(m) = mac {
        spec.insert("mac".into(), m.clone().into());
    } else {
        spec.insert("mac".into(), address.clone().into());
    }
    if no_pair {
        spec.insert("bond".into(), false.into());
        spec.insert("mitm".into(), false.into());
        spec.insert("sc".into(), false.into());
    }
    insert_opt(&mut spec, "io_cap", io_cap);
    insert_opt(&mut spec, "passkey", passkey);
    insert_opt(&mut spec, "timeout_ms", connect_timeout_ms);
    if intercept {
        spec.insert("intercept".into(), true.into());
        insert_opt(&mut spec, "intercept_timeout_ms", intercept_timeout_ms);
    }
    warn_if_mesh_active(&mut dev);
    if !cli.json {
        log_ble_connecting(&address, addr_type);
    }
    let ident = match dev.ble_mitm_start(&serde_json::Value::Object(spec), |v| {
        if cli.json {
            let _ = writeln!(std::io::stdout(), "{}", v);
        } else {
            print_mitm_event(&v);
        }
    }) {
        Ok(v) => v,
        Err(e) => {
            let _ = dev.stop_current_task();
            return Err(e.into());
        }
    };
    if cli.json {
        println!("{}", serde_json::to_string(&ident)?);
    } else {
        let n = ident.get("name").and_then(|x| x.as_str()).unwrap_or("");
        let m = ident.get("mac").and_then(|x| x.as_str()).unwrap_or("?");
        let chars = ident.get("chars").and_then(|x| x.as_u64()).unwrap_or(0);
        log::ok(format!("cloned {n} {m}  {chars} chars  peer={address}"));
        log::info("waiting for a central (ctrl-c stops)");
    }

    let pcap_path = pcap_arg.map(|s| {
        if s.is_empty() || s == "AUTO" {
            let t = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            format!("ble-mitm-{t}.pcap")
        } else {
            s.to_string()
        }
    });
    let mut pcap_out: Option<Box<dyn std::io::Write>> = match pcap_path.as_deref() {
        Some("-") => Some(Box::new(std::io::stdout())),
        Some(path) => {
            let mut f = std::io::BufWriter::new(ui::create_secure(path)?);
            pcap::write_global_header(&mut f, pcap::LINKTYPE_BLUETOOTH_HCI_H4_WITH_PHDR)?;
            f.flush()?;
            if !cli.json {
                log::info(format!("writing ATT pcap to {path}"));
            }
            Some(Box::new(f))
        }
        None => None,
    };
    if pcap_path.as_deref() == Some("-") {
        if let Some(w) = pcap_out.as_mut() {
            pcap::write_global_header(w, pcap::LINKTYPE_BLUETOOTH_HCI_H4_WITH_PHDR)?;
            w.flush()?;
        }
    }
    let mut pcap_n: u64 = 0;

    crate::signals::install_sigint();
    crate::signals::RUNNING.store(true, std::sync::atomic::Ordering::SeqCst);
    dev.set_read_timeout(std::time::Duration::from_millis(300))?;
    loop {
        if !crate::signals::RUNNING.load(std::sync::atomic::Ordering::SeqCst) {
            break;
        }
        match dev.next_event() {
            Ok((id, payload)) if id == infishark::protocol::EVT_BLE_MITM => {
                let v: serde_json::Value =
                    serde_json::from_slice(&payload).unwrap_or_else(|_| serde_json::json!({}));
                if let (Some(w), Some(frame)) = (pcap_out.as_mut(), pcap::mitm_event_to_hci(&v)) {
                    pcap::write_record(w, &frame)?;
                    w.flush()?;
                    pcap_n += 1;
                }
                if cli.json {
                    if pcap_path.as_deref() != Some("-") {
                        println!("{}", serde_json::to_string(&v)?);
                    }
                } else {
                    print_mitm_event(&v);
                }
            }
            Ok(_) => {}
            Err(infishark::Error::Timeout) => continue,
            Err(infishark::Error::Interrupted) => break,
            Err(e) => {
                let _ = dev.stop_current_task();
                return Err(e.into());
            }
        }
    }
    let _ = dev.stop_current_task();
    if !cli.json {
        if let Some(path) = pcap_path.as_deref() {
            if path != "-" {
                log::ok(format!("wrote {pcap_n} ATT PDUs to {path}"));
            }
        }
        log::ok("mitm stopped");
    }
    Ok(())
}

fn pair_event_message(v: &serde_json::Value) -> Option<String> {
    let step = v.get("step").and_then(|x| x.as_str()).unwrap_or("");
    if step == "passkey" {
        return v.get("pin").and_then(|x| x.as_u64()).map(|pin| {
            if v.get("compare").and_then(|x| x.as_bool()).unwrap_or(false) {
                format!("Pairing PIN: {pin:06}; verify it matches the peer device's display")
            } else {
                format!("Pairing PIN: {pin:06}; follow the peer device's pairing prompt")
            }
        });
    }
    let msg = match step {
        "need" => "peer requested additional link security",
        "pair" => "pairing in progress; waiting for the peer...",
        "bonded" => "existing security state found; checking the link...",
        other => other,
    };
    (!msg.is_empty()).then(|| msg.to_string())
}

fn print_pair_event(v: &serde_json::Value) {
    if let Some(message) = pair_event_message(v) {
        log::info(message);
    }
}

fn print_mitm_event(v: &serde_json::Value) {
    let op = v.get("op").and_then(|x| x.as_str()).unwrap_or("?");
    if op == "status" {
        let step = v.get("step").and_then(|x| x.as_str()).unwrap_or("?");
        let heap = v.get("heap").and_then(|x| x.as_u64());
        let heap_s = heap.map(|h| format!("  heap={h}")).unwrap_or_default();
        if matches!(step, "passkey" | "bonded" | "pair") {
            print_pair_event(v);
            return;
        }
        let msg = match step {
            "connect" => "connecting to peripheral...",
            "connected" => "connected to peripheral",
            "snapshot" => "reading GATT table...",
            "gatts" => "building local GATT server...",
            "reconnect" => "reconnecting to peripheral...",
            "advertise" => "advertising as the clone...",
            "ready" => "ready; waiting for a central",
            other => other,
        };
        log::info(format!("{msg}{heap_s}"));
        return;
    }
    let dir = v.get("dir").and_then(|x| x.as_str()).unwrap_or("?");
    let chr = v.get("char").and_then(|x| x.as_str()).unwrap_or("");
    let hex = v.get("hex").and_then(|x| x.as_str()).unwrap_or("");
    let addr = v.get("addr").and_then(|x| x.as_str()).unwrap_or("");
    let id = v.get("id").and_then(|x| x.as_u64());
    let id_s = id.map(|n| format!("  id={n}")).unwrap_or_default();
    if !chr.is_empty() {
        eprintln!("{dir:<6} {op:<12} {chr}  {hex}{id_s}");
    } else if !addr.is_empty() {
        if let Some(r) = v.get("reason").and_then(|x| x.as_i64()) {
            eprintln!("{dir:<6} {op:<12} {addr}  reason={r}");
        } else {
            eprintln!("{dir:<6} {op:<12} {addr}");
        }
    } else {
        eprintln!("{dir:<6} {op}");
    }
}

fn pairing_auth_requested(mitm: bool, io_cap: Option<u8>, passkey: Option<u32>) -> bool {
    mitm || passkey.is_some() || matches!(io_cap, Some(0 | 1 | 2 | 4))
}

fn pairing_io_cap(io_cap: Option<u8>, passkey: Option<u32>, mitm: bool) -> u8 {
    io_cap.unwrap_or(if passkey.is_some() {
        2
    } else if mitm {
        0
    } else {
        3
    })
}

fn security_flag(link: &serde_json::Value, key: &str) -> &'static str {
    match link.get(key).and_then(|v| v.as_bool()) {
        Some(true) => "true",
        Some(false) => "false",
        None => "unknown",
    }
}

fn gatt_link_summary(link: &serde_json::Value) -> String {
    let address = link
        .get("addr")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown peer");
    format!(
        "connected to {}; encrypted={}, authenticated={}, bonded={}",
        address.escape_debug(),
        security_flag(link, "encrypted"),
        security_flag(link, "authenticated"),
        security_flag(link, "bonded"),
    )
}

fn verify_gatt_security(
    link: &serde_json::Value,
    encrypted: bool,
    authenticated: bool,
) -> Result<()> {
    let security = session::Security::from_link(link);
    if encrypted && security.encrypted != Some(true) {
        bail!(
            "connected, but encryption was not confirmed; run `ble gatt status` and `ble gatt pair`"
        );
    }
    if authenticated {
        match security.authenticated {
            Some(true) => {}
            Some(false) => bail!(
                "connected and encrypted, but MITM authentication was not established; check the pairing method and peer bond"
            ),
            None => bail!(
                "connected, but this firmware does not report authentication; update Nano firmware before relying on --mitm"
            ),
        }
    }
    Ok(())
}

fn print_gatt_link(cli: &Cli, link: &serde_json::Value) -> Result<()> {
    if cli.json {
        return print_value(link, true);
    }
    log::ok(gatt_link_summary(link));
    if link.get("encrypted").and_then(|v| v.as_bool()) == Some(false) {
        log::info(
            "protected attributes may require `ble gatt pair`; requirements differ by characteristic",
        );
    } else if link.get("authenticated").and_then(|v| v.as_bool()) == Some(false) {
        log::info(
            "encrypted without MITM authentication; some attributes may require authenticated pairing",
        );
    }
    Ok(())
}

fn report_gatt_connected(cli: &Cli, dev: &mut Device, required: bool, mitm: bool) -> Result<()> {
    if cli.json && !required {
        return print_ok(true);
    }
    match dev.gatt_link() {
        Ok(link) => {
            session::tables().observe_link(&link);
            verify_gatt_security(&link, required, mitm)?;
            if cli.json {
                print_ok(true)
            } else {
                print_gatt_link(cli, &link)
            }
        }
        Err(infishark::Error::Device {
            code: infishark::protocol::ERR_UNKNOWN_COMMAND,
            ..
        }) => {
            if required {
                bail!(
                    "connected, but firmware cannot report link security; update Nano firmware to verify pairing"
                );
            }
            print_action(
                serde_json::json!({"ok": true}),
                "connected; firmware did not report link security",
                cli.json,
            )
        }
        Err(error) => {
            Err(error).context("connection completed, but current link state could not be read")
        }
    }
}

fn gatt_access_error(cli: &Cli, error: infishark::Error) -> anyhow::Error {
    if !cli.json {
        if let infishark::Error::Device { message, .. } = &error {
            if let Ok(detail) = serde_json::from_str::<serde_json::Value>(message) {
                let hint = match detail.get("code").and_then(|v| v.as_u64()) {
                    Some(261) => Some(
                        "peer requires authenticated pairing; run `ble gatt pair --mitm` and check the peer's pairing method",
                    ),
                    Some(271) => Some(
                        "peer requires encryption; run `ble gatt pair` on the current connection",
                    ),
                    Some(264) => {
                        Some("peer denied authorization; pairing alone may not grant access")
                    }
                    _ => None,
                };
                if let Some(hint) = hint {
                    return anyhow::anyhow!("{error}; {hint}");
                }
            }
        }
    }
    error.into()
}

fn gatt_timeout(cli: &Cli, action: &GattCmd) -> u64 {
    // connect/enum can take a few seconds (cold discovery); later ATT ops use
    // the on-device cache and should be fast.
    let base = cli.timeout_ms.max(12_000);
    match action {
        GattCmd::Connect {
            connect_timeout_ms, ..
        } => {
            let link = connect_timeout_ms.unwrap_or(12_000) as u64;
            // Auto-pair can still end in a 90s PIN after a short Just Works try.
            base.max(2 * (link + 4_000) + 110_000)
        }
        GattCmd::Pair {
            pair_timeout_ms, ..
        } => base.max(pair_timeout_ms.unwrap_or(90_000) as u64 + 20_000),
        GattCmd::Read { .. } | GattCmd::Write { .. } => base.max(110_000),
        GattCmd::Enum => base.max(30_000),
        // A pairing read during the profile can still take the PIN window.
        // The dwell itself polls at 200 ms.
        GattCmd::Recon { .. } => base.max(110_000),
        // A subscription streams indefinitely; wait a long time between values
        // (Ctrl-C ends it). The shell does not use this path.
        GattCmd::Subscribe { .. } => 3_600_000,
        _ => base,
    }
}

fn cmd_gatt(cli: &Cli, db: &DbOpts, action: &GattCmd) -> Result<()> {
    let mut dev = cli.open(gatt_timeout(cli, action))?;
    gatt_on(cli, db, action, &mut dev)
}

fn gatt_on(cli: &Cli, db: &DbOpts, action: &GattCmd, mut dev: &mut Device) -> Result<()> {
    match action {
        GattCmd::Connect {
            address,
            addr_type,
            connect_timeout_ms,
            min_interval,
            max_interval,
            latency,
            supervision_timeout,
            secure,
            no_pair,
            bond,
            mitm,
            sc,
            io_cap,
            passkey,
        } => {
            let resolved = match address {
                Some(a) => resolve_ble_arg(a, *addr_type)?,
                None => {
                    let (address, addr_type, type_known) = pick_ble_target(&mut dev, db)?;
                    ui::ResolvedBle {
                        address,
                        addr_type,
                        type_known,
                    }
                }
            };
            let address = resolved.address;
            let addr_type = resolved.addr_type;
            {
                let rows = session::tables().ble_rows.snapshot();
                let scan = session::tables().ble.snapshot();
                ui::refuse_unconnectable(&rows, &scan, &address)?;
            }
            let mut operation = Some(session::GattOperation::connect(&address));
            let hid = ble_cached(&address).is_some_and(|d| ui::ble_prefers_passkey(&d));
            use session::PairingPolicy;
            let mode = if *no_pair {
                PairingPolicy::Off
            } else if pairing_auth_requested(*mitm, *io_cap, *passkey) {
                PairingPolicy::Passkey
            } else if *secure || io_cap.is_some() {
                PairingPolicy::JustWorks
            } else if hid {
                PairingPolicy::Passkey
            } else {
                PairingPolicy::Auto
            };
            let hid_notice = hid && mode == PairingPolicy::Passkey && !*mitm && !*secure;
            let forced = mode.forced();
            let opts = GattConnectOpts {
                addr_type,
                timeout_ms: *connect_timeout_ms,
                min_interval: *min_interval,
                max_interval: *max_interval,
                latency: *latency,
                supervision_timeout: *supervision_timeout,
                secure: false,
                pair: forced,
                bond: if mode != PairingPolicy::Off {
                    true
                } else {
                    *bond
                },
                mitm: mode == PairingPolicy::Passkey,
                sc: if mode != PairingPolicy::Off {
                    true
                } else {
                    *sc
                },
                io_cap: match mode {
                    PairingPolicy::Passkey => Some(pairing_io_cap(*io_cap, *passkey, true)),
                    PairingPolicy::JustWorks => Some(pairing_io_cap(*io_cap, *passkey, false)),
                    _ => *io_cap,
                },
                passkey: *passkey,
                pair_mode: Some(mode.wire_name().to_string()),
            };
            warn_if_mesh_active(&mut dev);
            if hid_notice && !cli.json {
                log::info("HID peripheral; pairing (--no-pair to skip)");
            }
            let json = cli.json;
            let saw_pair = std::cell::Cell::new(false);
            // Known type, and no pairing wait: one retry. Otherwise one try
            // per address type so a PIN is not started twice.
            let tries = if resolved.type_known && mode == PairingPolicy::Off {
                2
            } else {
                1
            };
            let connect = |dev: &mut Device, opts: &GattConnectOpts| {
                if !json {
                    log_ble_connecting(&address, opts.addr_type);
                }
                let mut sp = (!json).then(|| ui::Spinner::start("connecting"));
                let result = dev.gatt_connect_tries(&address, opts, tries, |v| {
                    if let Some(spinner) = sp.take() {
                        spinner.stop();
                    }
                    saw_pair.set(true);
                    if json {
                        let _ = writeln!(std::io::stdout(), "{v}");
                    } else {
                        print_pair_event(v);
                    }
                });
                if let Some(spinner) = sp.take() {
                    spinner.stop();
                }
                result
            };
            let remember = |dev: &mut Device, used_type: u8| {
                let name = ble_cached_name(&address);
                let _ = dev.ble_bond_remember(&address, used_type, name.as_deref());
            };
            match connect(&mut dev, &opts) {
                Err(e @ infishark::Error::Interrupted) => {
                    let _ = dev.stop_current_task();
                    return Err(e.into());
                }
                Ok(()) => {
                    operation.take().unwrap().acknowledged();
                    remember(&mut dev, addr_type);
                    if forced && !saw_pair.get() && !cli.json {
                        log::warn(
                            "connected, but this firmware did not start pairing; flash the Nano to use --secure",
                        );
                    }
                    report_gatt_connected(cli, dev, forced, opts.mitm)
                }
                Err(e)
                    if !resolved.type_known
                        && matches!(addr_type, 0 | 1)
                        && !bad_ble_address(&e)
                        && !is_pairing_failure(&e) =>
                {
                    let alt = if addr_type == 0 { 1 } else { 0 };
                    let mut flipped = opts.clone();
                    flipped.addr_type = alt;
                    match connect(&mut dev, &flipped) {
                        Err(e2 @ infishark::Error::Interrupted) => {
                            let _ = dev.stop_current_task();
                            return Err(e2.into());
                        }
                        Ok(()) => {
                            operation.take().unwrap().acknowledged();
                            remember(&mut dev, alt);
                            if forced && !saw_pair.get() && !cli.json {
                                log::warn(
                                    "connected, but this firmware did not start pairing; flash the Nano to use --secure",
                                );
                            }
                            report_gatt_connected(cli, dev, forced, opts.mitm)
                        }
                        Err(_) => {
                            if !cli.json {
                                log::warn(format!(
                                    "{address} did not connect as addr-type {addr_type} or {alt}"
                                ));
                            }
                            Err(e.into())
                        }
                    }
                }
                Err(e) => Err(e.into()),
            }
        }
        GattCmd::Status => {
            let link = dev.gatt_link()?;
            session::tables().observe_link(&link);
            print_gatt_link(cli, &link)
        }
        GattCmd::Pair {
            mitm,
            sc,
            io_cap,
            passkey,
            pair_timeout_ms,
        } => {
            let opts = infishark::GattPairOpts {
                bond: true,
                mitm: pairing_auth_requested(*mitm, *io_cap, *passkey),
                sc: *sc,
                io_cap: Some(pairing_io_cap(
                    *io_cap,
                    *passkey,
                    pairing_auth_requested(*mitm, *io_cap, *passkey),
                )),
                passkey: *passkey,
                timeout_ms: *pair_timeout_ms,
            };
            if !cli.json {
                log::info("securing the current GATT connection...");
            }
            let operation = session::GattOperation::pair();
            dev.gatt_pair_with(&opts, |v| watch_pair(cli, v)).map_err(|error| {
                if !cli.json && matches!(&error, infishark::Error::Device { code: infishark::protocol::ERR_UNKNOWN_COMMAND, .. }) {
                    anyhow::anyhow!("pairing on the current link requires updated Nano firmware; this device does not support `ble gatt pair`")
                } else { error.into() }
            })?;
            operation.acknowledged();
            let link = dev.gatt_link()?;
            session::tables().observe_link(&link);
            verify_gatt_security(&link, true, opts.mitm)?;
            print_gatt_link(cli, &link)
        }
        GattCmd::Enum => {
            let sp = ui::Spinner::start("discovering services");
            let services = dev.gatt_enum();
            sp.stop();
            let services = services?;
            session::tables().gatt.replace(ui::gatt_rows(&services));
            if cli.json {
                print_value(&gatt_names::named_services(&services)?, true)
            } else {
                ui::gatt_services(&services);
                Ok(())
            }
        }
        GattCmd::Recon { seconds } => gatt_recon::run(cli, dev, *seconds),
        GattCmd::Read { uuid, format } => {
            let sel = gatt_select(std::slice::from_ref(uuid), ui::GattOp::Read)?;
            apply_gatt_read(cli, dev, &sel, format.unwrap_or_default())
        }
        GattCmd::Write {
            uuid,
            data,
            format,
            no_response,
        } => {
            let sel = gatt_select(std::slice::from_ref(uuid), ui::GattOp::Write)?;
            let Some(t) = sel.targets.first() else {
                bail!("not writable");
            };
            let bytes = format.parse(data)?;
            dev.gatt_write_at_with(&t.uuid, t.handle, &bytes, !no_response, |v| {
                watch_pair(cli, v)
            })
            .map_err(|error| gatt_access_error(cli, error))?;
            print_ok(cli.json)
        }
        GattCmd::Subscribe {
            uuids,
            indicate,
            format,
        } => {
            let sel = gatt_select(
                uuids,
                ui::GattOp::Subscribe {
                    indicate: *indicate,
                },
            )?;
            apply_gatt_subscribe(cli, dev, &sel)?;
            let mut watch = gatt_watch::GattWatch::new();
            stream_gatt_notifications(
                &mut std::io::stdout(),
                || {
                    signals::ensure_running()?;
                    watch.poll(dev).map_err(Into::into)
                },
                *format,
                cli.json,
            )
        }
        GattCmd::Unsubscribe { uuid } => {
            let sel = gatt_select(std::slice::from_ref(uuid), ui::GattOp::Unsubscribe)?;
            let Some(t) = sel.targets.first() else {
                bail!("pass a row number or a characteristic UUID");
            };
            dev.gatt_unsubscribe_at(&t.uuid, t.handle)?;
            print_ok(cli.json)
        }
        GattCmd::Disconnect => {
            let operation = session::GattOperation::disconnect();
            dev.gatt_disconnect()?;
            operation.acknowledged();
            print_ok(cli.json)
        }
    }
}

pub(crate) fn enrich_wifi(oui_db: Option<&str>, nets: &mut [infishark::model::Network]) {
    vendors::set_oui(oui_db);
    vendors::fill_wifi(nets);
}

fn enrich_ble(db: &DbOpts, devices: &mut [infishark::model::BleDevice]) {
    vendors::set_oui(db.oui_db.as_deref());
    vendors::set_company(db.company_db.as_deref());
    vendors::fill_ble(devices);
}

fn print_networks(
    nets: &mut [infishark::model::Network],
    as_json: bool,
    verbose: bool,
) -> Result<()> {
    vendors::fill_wifi(nets);
    if as_json {
        // Host-only enrichment (posture/flags/summary) stays off the device wire;
        // attach it here for machine consumers of `--json`.
        let summary = wifi_analysis::scan_summary(nets);
        let mut order: Vec<usize> = (0..nets.len()).collect();
        order.sort_by_key(|&i| std::cmp::Reverse(nets[i].rssi));
        let enriched: Vec<serde_json::Value> = order
            .iter()
            .map(|&i| {
                let n = &nets[i];
                let mut v = serde_json::to_value(n).unwrap_or_else(|_| serde_json::json!({}));
                if let Some(obj) = v.as_object_mut() {
                    obj.insert("posture".into(), wifi_analysis::posture(n).as_str().into());
                    let flags = wifi_analysis::risk_flags(n);
                    if !flags.is_empty() {
                        obj.insert("flags".into(), flags.into());
                    }
                }
                v
            })
            .collect();
        let mut body = serde_json::json!({
            "count": nets.len(),
            "networks": enriched,
            "summary": {
                "total": summary.total,
                "open": summary.open,
                "wep": summary.wep,
                "wpa2": summary.wpa2,
                "wpa3": summary.wpa3,
                "enterprise": summary.enterprise,
                "wps": summary.wps,
                "hidden": summary.hidden,
                "by_channel": summary.by_channel,
            },
        });
        if verbose {
            if let Some(obj) = body.as_object_mut() {
                obj.insert(
                    "hidden_correlations".into(),
                    wifi_analysis::hidden_correlations(nets, 8)
                        .iter()
                        .map(|h| {
                            serde_json::json!({
                                "hidden_bssid": h.hidden_bssid,
                                "named_ssid": h.named_ssid,
                                "named_bssid": h.named_bssid,
                                "rssi_delta": h.rssi_delta,
                                "same_channel": h.same_channel,
                            })
                        })
                        .collect(),
                );
            }
        }
        print_value(&body, true)
    } else {
        ui::network_table(nets, verbose);
        Ok(())
    }
}

fn is_pairing_failure(err: &impl std::fmt::Display) -> bool {
    let msg = err.to_string();
    msg.contains("pairing") || msg.contains("pair ")
}

fn bad_ble_address(e: &infishark::Error) -> bool {
    matches!(e, infishark::Error::Device { message, .. } if message.contains("bad address"))
}

fn print_devices(devs: &mut [infishark::model::BleDevice], as_json: bool) -> Result<()> {
    vendors::fill_ble(devs);
    publish_ble_scan(devs);
    let mut devs = session::tables().ble.snapshot();
    if as_json {
        print_items("devices", &devs, true)
    } else {
        ui::ble_table(&mut devs);
        Ok(())
    }
}

fn print_items<T: Serialize>(key: &str, items: &[T], as_json: bool) -> Result<()> {
    let body = serde_json::json!({ "count": items.len(), key: items });
    print_value(&body, as_json)
}

fn char_set_spec(char: &str, value: &str, notify: bool) -> serde_json::Value {
    serde_json::json!({ "char": char, "value": value, "notify": notify })
}

/// Keep the legacy foreground NDJSON stream unless a human format was requested.
fn stream_gatt_notifications(
    out: &mut impl Write,
    mut next: impl FnMut() -> Result<Option<infishark::GattNotification>>,
    format: Option<ValueFormat>,
    json: bool,
) -> Result<()> {
    loop {
        let Some(note) = next()? else {
            continue;
        };
        let line = if json || format.is_none() {
            serde_json::to_string(&note)?
        } else {
            shell::notify_line(&note, format.unwrap_or_default())
        };
        writeln!(out, "{line}")?;
        out.flush()?;
    }
}

/// Write each item from `next` as one line of NDJSON to stdout, flushed for
/// live pipes, until it errors (connection drop / interrupt).
fn stream_ndjson<T: Serialize>(mut next: impl FnMut() -> Result<T>) -> Result<()> {
    let mut out = std::io::stdout();
    loop {
        let ev = next()?;
        writeln!(out, "{}", serde_json::to_string(&ev)?)?;
        out.flush()?;
    }
}

/// Print a JSON value: compact with `--json`, pretty-printed for humans.
fn print_value(v: &serde_json::Value, as_json: bool) -> Result<()> {
    if as_json {
        println!("{v}");
    } else {
        println!("{}", serde_json::to_string_pretty(v)?);
    }
    Ok(())
}

/// Print the outcome of an action: the JSON object under `--json`, otherwise a
/// human sentence. Keeps success output uniform across every mutating command.
fn print_action(v: serde_json::Value, human: impl std::fmt::Display, as_json: bool) -> Result<()> {
    if as_json {
        println!("{v}");
    } else {
        log::ok(human);
    }
    Ok(())
}

fn print_ok(as_json: bool) -> Result<()> {
    print_action(serde_json::json!({ "ok": true }), "ok", as_json)
}

#[cfg(test)]
mod qol_tests {
    use super::*;
    use infishark::ir::{IrCode, Protocol, RawIr};

    #[test]
    fn interrupted_typing_attempts_key_release_before_returning() {
        let mut reports = Vec::new();
        let result = type_hid_text(
            "ab",
            1,
            |report| {
                reports.push(report.clone());
                if reports.len() == 1 {
                    Err(infishark::Error::Interrupted.into())
                } else {
                    Ok(())
                }
            },
            |_| panic!("a failed key press must not wait"),
        );
        assert!(signals::is_cancel(&result.unwrap_err()));
        assert_eq!(
            reports,
            [hid::hid_key_report(1, 0, 4), hid::hid_key_report(1, 0, 0)]
        );
    }

    #[test]
    fn cancelled_typing_releases_the_pressed_key() {
        let mut reports = Vec::new();
        let result = type_hid_text(
            "ab",
            1,
            |report| {
                reports.push(report.clone());
                Ok(())
            },
            |_| false,
        );
        assert!(signals::is_cancel(&result.unwrap_err()));
        assert_eq!(
            reports,
            [hid::hid_key_report(1, 0, 4), hid::hid_key_report(1, 0, 0)]
        );
    }

    #[test]
    fn ir_capture_tx_keeps_legacy_forms_and_rejects_conflicting_sources() {
        let cli =
            Cli::try_parse_from(["infishark", "ir", "tx", "--capture", "3", "--repeats", "2"])
                .unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Ir {
                action: IrCmd::Tx {
                    target: None,
                    arg: None,
                    capture: Some(3),
                    repeats: 2,
                    ..
                }
            })
        ));
        for args in [
            vec!["infishark", "ir", "tx", "nec", "20DF10EF"],
            vec!["infishark", "ir", "tx", "remote.ir", "Power"],
        ] {
            assert!(Cli::try_parse_from(args).is_ok());
        }
        for args in [
            vec!["infishark", "ir", "tx"],
            vec!["infishark", "ir", "tx", "nec", "--capture", "3"],
            vec!["infishark", "ir", "tx", "--capture", "3", "--bits", "32"],
        ] {
            assert!(Cli::try_parse_from(args).is_err());
        }
    }

    #[test]
    fn cached_ir_save_and_capture_validation_work_without_a_device() {
        let _scope = session::test_scope();
        let captures = vec![
            IrCapture::Code(IrCode {
                protocol: Protocol::Nec,
                data: 0x20DF10EF,
                bits: 32,
            }),
            IrCapture::Raw(RawIr {
                khz: 38,
                timings: vec![9000, 4500, 560, 1690],
            }),
        ];
        session::tables().ir.replace(captures.clone());
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("infishark-ir-save-{}-{stamp}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("selected.ir");
        let cli = Cli::try_parse_from([
            "infishark",
            "--port",
            "/no-nano-for-cached-ir-test",
            "--json",
            "ir",
            "save",
            path.to_str().unwrap(),
            "2,1",
            "2",
        ])
        .unwrap();
        let Some(Command::Ir { action }) = &cli.command else {
            panic!("expected IR command");
        };
        cmd_ir(&cli, action).unwrap();
        let saved = IrRemote::load_strict(&path).unwrap();
        assert_eq!(saved.buttons.len(), 2);
        assert_eq!(saved.buttons[0].name, "Capture_2");
        assert_eq!(saved.buttons[0].capture, captures[1]);
        assert_eq!(saved.buttons[1].name, "Capture_1");
        assert_eq!(saved.buttons[1].capture, captures[0]);
        assert_eq!(cached_ir_capture(2).unwrap(), captures[1]);

        let original = std::fs::read(&path).unwrap();
        assert!(cmd_ir_save(&cli, &path, &[1, 3]).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), original);
        let invalid_tx = Cli::try_parse_from([
            "infishark",
            "--port",
            "/no-nano-for-cached-ir-test",
            "ir",
            "tx",
            "--capture",
            "0",
        ])
        .unwrap();
        let Some(Command::Ir { action }) = &invalid_tx.command else {
            panic!("expected IR command");
        };
        assert!(
            cmd_ir(&invalid_tx, action)
                .unwrap_err()
                .to_string()
                .contains("capture #0 out of range")
        );

        let all = dir.join("all.ir");
        cmd_ir_save(&cli, &all, &[]).unwrap();
        let saved = IrRemote::load_strict(&all).unwrap();
        assert_eq!(saved.buttons[0].capture, captures[0]);
        assert_eq!(saved.buttons[1].capture, captures[1]);
        session::tables().ir.invalidate();
        assert!(
            cached_ir_capture(1)
                .unwrap_err()
                .to_string()
                .contains("run `ir rx` first")
        );
        assert!(cmd_ir_save(&cli, &all, &[]).is_err());
        std::fs::remove_file(path).unwrap();
        std::fs::remove_file(all).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn portal_verbose_is_opt_in() {
        let cli = Cli::try_parse_from(["infishark", "wifi", "portal"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Wifi {
                action: WifiCmd::Portal { verbose: false, .. },
                ..
            })
        ));
        for flag in ["--verbose", "-v"] {
            let cli = Cli::try_parse_from(["infishark", "wifi", "portal", flag]).unwrap();
            assert!(matches!(
                cli.command,
                Some(Command::Wifi {
                    action: WifiCmd::Portal { verbose: true, .. },
                    ..
                })
            ));
        }
    }
}

#[cfg(test)]
mod gatt_write_tests {
    use super::*;

    fn write_bytes(args: &[&str]) -> Result<Vec<u8>> {
        let cli = Cli::try_parse_from(std::iter::once("infishark").chain(args.iter().copied()))?;
        let Some(Command::Ble {
            action:
                BleCmd::Gatt {
                    action: GattCmd::Write { data, format, .. },
                },
            ..
        }) = cli.command
        else {
            panic!("expected GATT write");
        };
        format.parse(&data)
    }

    #[test]
    fn ascii_write_preserves_exact_text_bytes() {
        for text in [
            "help",
            "status",
            "  status \t ",
            r"help\n",
            "4142",
            "\"help\"",
            "",
        ] {
            assert_eq!(
                write_bytes(&["ble", "gatt", "write", "5", text, "--format", "ascii"]).unwrap(),
                text.as_bytes()
            );
        }
    }

    #[test]
    fn ascii_write_preserves_shell_quoted_spaces_and_backslashes() {
        for (line, expected) in [
            (r#"ble gatt write 5 "set mode" --format ascii"#, "set mode"),
            (r#"ble gatt write 5 'help\n' --format ascii"#, r"help\n"),
        ] {
            let args = shlex::split(line).unwrap();
            let args: Vec<&str> = args.iter().map(String::as_str).collect();
            assert_eq!(write_bytes(&args).unwrap(), expected.as_bytes());
        }
    }

    #[test]
    fn write_keeps_hex_default_and_existing_separator_support() {
        assert_eq!(
            write_bytes(&["ble", "gatt", "write", "5", "4142"]).unwrap(),
            b"AB"
        );
        assert_eq!(
            write_bytes(&[
                "ble",
                "gatt",
                "write",
                "5",
                " 68:65-6c70 ",
                "--format",
                "hex",
                "--no-response",
            ])
            .unwrap(),
            b"help"
        );
        for text in ["help", "status", "ABC"] {
            let error = write_bytes(&["ble", "gatt", "write", "5", text]).unwrap_err();
            assert!(error.to_string().contains("hex"));
            assert!(error.to_string().contains("--format ascii"));
        }
    }

    #[test]
    fn write_rejects_non_ascii_and_display_only_formats() {
        for text in ["caf\u{e9}", "\u{1f988}", "help\u{2003}"] {
            let error =
                write_bytes(&["ble", "gatt", "write", "5", text, "--format", "ascii"]).unwrap_err();
            assert!(error.to_string().contains("non-ASCII"));
        }
        for format in ["auto", "hex-spaced", "bits"] {
            assert!(
                Cli::try_parse_from([
                    "infishark",
                    "ble",
                    "gatt",
                    "write",
                    "5",
                    "4142",
                    "--format",
                    format,
                ])
                .is_err()
            );
        }
    }
}

#[cfg(test)]
mod gatt_format_tests {
    use super::*;

    #[test]
    fn format_flags_parse_for_reads_and_subscriptions_without_changing_defaults() {
        for action in ["read", "subscribe"] {
            for (name, expected) in [
                ("hex", ValueFormat::Hex),
                ("hex-spaced", ValueFormat::HexSpaced),
                ("ascii", ValueFormat::Ascii),
                ("bits", ValueFormat::Bits),
                ("auto", ValueFormat::Auto),
            ] {
                let cli = Cli::try_parse_from([
                    "infishark",
                    "ble",
                    "gatt",
                    action,
                    "6",
                    "--format",
                    name,
                ])
                .unwrap();
                let Some(Command::Ble {
                    action: BleCmd::Gatt { action },
                    ..
                }) = cli.command
                else {
                    panic!("expected GATT command");
                };
                let format = match action {
                    GattCmd::Read { format, .. } | GattCmd::Subscribe { format, .. } => format,
                    _ => panic!("expected read or subscribe"),
                };
                assert_eq!(format, Some(expected));
            }
            let cli = Cli::try_parse_from(["infishark", "ble", "gatt", action, "all"]).unwrap();
            assert!(matches!(
                cli.command,
                Some(Command::Ble {
                    action: BleCmd::Gatt {
                        action: GattCmd::Read { format: None, .. }
                            | GattCmd::Subscribe { format: None, .. }
                    },
                    ..
                })
            ));
            assert!(
                Cli::try_parse_from([
                    "infishark",
                    "ble",
                    "gatt",
                    action,
                    "6",
                    "--format",
                    "binary"
                ])
                .is_err()
            );
            let help = Cli::try_parse_from(["infishark", "ble", "gatt", action, "-h"]).unwrap_err();
            assert_eq!(help.kind(), clap::error::ErrorKind::DisplayHelp);
        }
    }

    #[test]
    fn foreground_subscription_survives_quiet_polls_and_prints_the_next_value() {
        let note = infishark::GattNotification {
            characteristic: "2a19".into(),
            handle: 12,
            is_notify: true,
            hex: "4f4b".into(),
        };
        let mut output = Vec::new();
        let mut polls = 0;
        let error = stream_gatt_notifications(
            &mut output,
            || {
                polls += 1;
                match polls {
                    1 | 2 | 4 => Ok(None),
                    3 => Ok(Some(note.clone())),
                    _ => bail!("subscription ended"),
                }
            },
            None,
            true,
        )
        .unwrap_err();
        assert_eq!(polls, 5);
        assert_eq!(error.to_string(), "subscription ended");
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&output).unwrap(),
            serde_json::json!(note)
        );
    }

    #[test]
    fn foreground_notifications_keep_legacy_json_and_flush_each_formatted_value() {
        #[derive(Default)]
        struct Output {
            bytes: Vec<u8>,
            flushes: usize,
        }
        impl Write for Output {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.bytes.extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                self.flushes += 1;
                Ok(())
            }
        }
        let notes = vec![
            infishark::GattNotification {
                characteristic: "00002a4d-0000-1000-8000-00805f9b34fb".into(),
                handle: 24,
                is_notify: true,
                hex: "4869".into(),
            },
            infishark::GattNotification {
                characteristic: "00002a4d-0000-1000-8000-00805f9b34fb".into(),
                handle: 24,
                is_notify: false,
                hex: "00ff".into(),
            },
        ];
        for (format, json) in [
            (None, false),
            (Some(ValueFormat::Ascii), true),
            (Some(ValueFormat::Auto), false),
        ] {
            let mut events = notes.clone().into_iter();
            let mut output = Output::default();
            let err = stream_gatt_notifications(
                &mut output,
                || {
                    events
                        .next()
                        .map(Some)
                        .ok_or_else(|| anyhow::anyhow!("disconnected"))
                },
                format,
                json,
            )
            .unwrap_err();
            assert_eq!(err.to_string(), "disconnected");
            assert_eq!(output.flushes, 2);
            let text = String::from_utf8(output.bytes).unwrap();
            if json || format.is_none() {
                let values: Vec<serde_json::Value> = text
                    .lines()
                    .map(|s| serde_json::from_str(s).unwrap())
                    .collect();
                assert_eq!(
                    values,
                    notes
                        .iter()
                        .map(|n| serde_json::json!(n))
                        .collect::<Vec<_>>()
                );
            } else {
                assert_eq!(
                    text,
                    "[notify] 0x0018  0x2a4d  48 69  \"Hi\"\n[indicate] 0x0018  0x2a4d  00 FF\n"
                );
            }
        }
    }
}

#[cfg(test)]
mod pairing_ux_tests {
    use super::*;

    #[test]
    fn a_failed_firmware_probe_does_not_suppress_a_later_device_check() {
        let _scope = session::test_scope();
        session::bind(Some("unresponsive-nano"));
        warn_firmware_with("unresponsive-nano", || Err(infishark::Error::Timeout)).unwrap();
        assert!(!session::tables().identity_checked());
        let identity = infishark::DeviceFw {
            serial: "nano-a".into(),
            version: "1.2.0".into(),
            mode: "ctf".into(),
            efuse: [0; 6],
            signature: None,
        };
        warn_firmware_with("unresponsive-nano", || Ok(identity.clone())).unwrap();
        assert!(session::tables().identity_checked());
        session::bind(Some("second-nano"));
        assert!(!session::tables().identity_checked());
        warn_firmware_with("second-nano", || Ok(identity)).unwrap();
        assert!(session::tables().identity_checked());
    }

    #[test]
    fn status_and_pair_parse_with_separate_pairing_deadline() {
        let cli = Cli::try_parse_from(["infishark", "ble", "gatt", "status"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Ble {
                action: BleCmd::Gatt {
                    action: GattCmd::Status
                },
                ..
            })
        ));
        let cli = Cli::try_parse_from([
            "infishark",
            "--timeout-ms",
            "1000",
            "ble",
            "gatt",
            "pair",
            "--mitm",
            "--sc",
            "--passkey",
            "000042",
            "--pair-timeout-ms",
            "5000",
        ])
        .unwrap();
        assert_eq!(cli.timeout_ms, 1000);
        assert!(matches!(
            cli.command,
            Some(Command::Ble {
                action: BleCmd::Gatt {
                    action: GattCmd::Pair {
                        mitm: true,
                        sc: true,
                        passkey: Some(42),
                        pair_timeout_ms: Some(5000),
                        ..
                    }
                },
                ..
            })
        ));
        assert!(Cli::try_parse_from(["infishark", "ble", "gatt", "pair", "0"]).is_err());
        for flag in ["--secure", "--mitm", "--sc"] {
            assert!(
                Cli::try_parse_from([
                    "infishark",
                    "ble",
                    "gatt",
                    "connect",
                    "0",
                    "--no-pair",
                    flag
                ])
                .is_err()
            );
        }
        for (flag, invalid) in [
            ("--io-cap", "5"),
            ("--passkey", "1000000"),
            ("--pair-timeout-ms", "0"),
        ] {
            assert!(
                Cli::try_parse_from(["infishark", "ble", "gatt", "pair", flag, invalid]).is_err()
            );
        }
    }

    #[test]
    fn pin_input_and_display_have_distinct_defaults() {
        assert_eq!(pairing_io_cap(None, Some(0), true), 2);
        assert_eq!(pairing_io_cap(None, None, true), 0);
        assert_eq!(pairing_io_cap(None, None, false), 3);
        assert_eq!(pairing_io_cap(Some(0), Some(42), true), 0);
        assert!(pairing_auth_requested(false, None, Some(0)));
        assert!(pairing_auth_requested(false, Some(2), None));
        assert!(!pairing_auth_requested(false, Some(3), None));
    }

    #[test]
    fn encryption_or_a_stored_bond_does_not_prove_mitm_authentication() {
        let weak = serde_json::json!({"addr":"peer", "encrypted":true, "bonded":true, "authenticated":false});
        assert!(verify_gatt_security(&weak, true, true).is_err());
        assert!(verify_gatt_security(&weak, true, false).is_ok());
        let legacy = serde_json::json!({"addr":"peer", "encrypted":true, "bonded":true});
        assert!(
            verify_gatt_security(&legacy, true, true)
                .unwrap_err()
                .to_string()
                .contains("does not report authentication")
        );
        assert!(gatt_link_summary(&legacy).contains("authenticated=unknown"));
        let strong = serde_json::json!({"encrypted":true, "authenticated":true});
        assert!(verify_gatt_security(&strong, true, true).is_ok());
    }

    #[test]
    fn att_errors_distinguish_authentication_encryption_and_authorization() {
        let cli = Cli::try_parse_from(["infishark", "ble", "gatt", "status"]).unwrap();
        for (code, hint) in [
            (261, "authenticated pairing"),
            (271, "requires encryption"),
            (264, "denied authorization"),
        ] {
            let error = infishark::Error::Device {
                code: 8,
                message: serde_json::json!({"error":"read failed", "code":code}).to_string(),
            };
            assert!(gatt_access_error(&cli, error).to_string().contains(hint));
        }
        let cli = Cli::try_parse_from(["infishark", "--json", "ble", "gatt", "status"]).unwrap();
        let error = infishark::Error::Device {
            code: 8,
            message: "{\"code\":261}".into(),
        };
        let original = error.to_string();
        assert_eq!(gatt_access_error(&cli, error).to_string(), original);
    }

    #[test]
    fn pairing_prompts_describe_peer_actions_without_assuming_a_keyboard() {
        for compare in [true, false] {
            let message = pair_event_message(&serde_json::json!({
                "step": "passkey", "pin": 42, "compare": compare,
            }))
            .unwrap();
            assert!(!message.contains("keyboard"), "{message}");
            assert!(message.contains("000042"));
            assert!(message.contains("peer"));
        }
        let message = pair_event_message(&serde_json::json!({"step": "bonded"})).unwrap();
        assert!(!message.contains("no PIN"), "{message}");
        assert!(message.contains("checking"), "{message}");
    }
}
