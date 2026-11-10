//! run the device as a USB Wi-Fi adapter. The device joins a saved network and
//! NAPTs the host's IP traffic over a SLIP tunnel on the USB serial link.
//! Currently, it is only implemented for Linux. Other OSes are planned.

use anyhow::Result;
use infishark::{AdapterConfig, AdapterTarget, Device};

pub struct AdapterOpts {
    pub ifname: String,
    pub mtu: u32,
    pub mss: u32,
    pub route_all: bool,
    pub no_oled: bool,
}

pub fn run(
    dev: Device,
    target: AdapterTarget,
    config: AdapterConfig,
    opts: AdapterOpts,
) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        crate::privs::require_root("wifi adapter")?;
        linux::run(dev, target, config, opts)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (dev, target, config, opts);
        anyhow::bail!("`wifi adapter` supports Linux only for now (needs a tun device)")
    }
}

// SLIP framing - check https://www.rfc-editor.org/info/rfc1055/
const SLIP_END: u8 = 0xC0;
const SLIP_ESC: u8 = 0xDB;
const SLIP_ESC_END: u8 = 0xDC;
const SLIP_ESC_ESC: u8 = 0xDD;

// Device control opcodes on the SLIP channel (stop, OLED toggle).
const CTRL_MAGIC: u8 = 0xB5;
const CTRL_STOP: u8 = 0x00;
const CTRL_OLED: u8 = 0x01;

fn slip_encode(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 2);
    out.push(SLIP_END);
    for &b in payload {
        match b {
            SLIP_END => out.extend_from_slice(&[SLIP_ESC, SLIP_ESC_END]),
            SLIP_ESC => out.extend_from_slice(&[SLIP_ESC, SLIP_ESC_ESC]),
            _ => out.push(b),
        }
    }
    out.push(SLIP_END);
    out
}

/// Incremental SLIP decoder: bytes arrive split across serial reads, so state
/// (partial frame + pending escape) persists between feeds.
struct SlipDecoder {
    buf: Vec<u8>,
    esc: bool,
}

impl SlipDecoder {
    fn new() -> Self {
        Self {
            buf: Vec::with_capacity(2048),
            esc: false,
        }
    }

    /// Feed raw bytes; call `on_frame` for each completed (un-escaped) frame.
    fn feed(&mut self, data: &[u8], mut on_frame: impl FnMut(&[u8])) {
        for &b in data {
            if self.esc {
                self.esc = false;
                match b {
                    SLIP_ESC_END => self.buf.push(SLIP_END),
                    SLIP_ESC_ESC => self.buf.push(SLIP_ESC),
                    other => self.buf.push(other), // invalid escape sequence; keep the byte
                }
                continue;
            }
            match b {
                SLIP_END => {
                    if !self.buf.is_empty() {
                        on_frame(&self.buf);
                        self.buf.clear();
                    }
                }
                SLIP_ESC => self.esc = true,
                _ => self.buf.push(b),
            }
            if self.buf.len() > 4096 {
                self.buf.clear(); // runaway guard: never seen for MTU 1400
                self.esc = false;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode_all(chunks: &[&[u8]]) -> Vec<Vec<u8>> {
        let mut dec = SlipDecoder::new();
        let mut frames = Vec::new();
        for c in chunks {
            dec.feed(c, |f| frames.push(f.to_vec()));
        }
        frames
    }

    #[test]
    fn encode_escapes_end_and_esc() {
        // END and ESC in the payload must be escaped; framed by END delimiters.
        assert_eq!(
            slip_encode(&[0x01, SLIP_END, SLIP_ESC, 0x02]),
            vec![
                SLIP_END,
                0x01,
                SLIP_ESC,
                SLIP_ESC_END,
                SLIP_ESC,
                SLIP_ESC_ESC,
                0x02,
                SLIP_END
            ]
        );
    }

    #[test]
    fn roundtrip_recovers_the_payload() {
        let pkt: Vec<u8> = (0u16..600).map(|i| (i & 0xff) as u8).collect(); // spans 0xC0/0xDB
        let frames = decode_all(&[&slip_encode(&pkt)]);
        assert_eq!(frames, vec![pkt]);
    }

    #[test]
    fn decoder_reassembles_a_frame_split_across_reads() {
        let wire = slip_encode(&[0x45, 0x00, SLIP_END, SLIP_ESC, 0x99]);
        let (a, b) = wire.split_at(3);
        assert_eq!(
            decode_all(&[a, b]),
            vec![vec![0x45, 0x00, SLIP_END, SLIP_ESC, 0x99]]
        );
    }

    #[test]
    fn decoder_yields_two_back_to_back_frames_and_skips_empties() {
        let mut wire = slip_encode(&[0xB5, 0x00]); // control frame
        wire.push(SLIP_END); // stray delimiter -> no empty frame emitted
        wire.extend(slip_encode(&[0x45, 0x11]));
        assert_eq!(
            decode_all(&[&wire]),
            vec![vec![0xB5, 0x00], vec![0x45, 0x11]]
        );
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use std::io::{Read, Write};
    use std::os::fd::AsRawFd;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread::JoinHandle;
    use std::time::Duration;

    use anyhow::{Context, Result, bail};
    use infishark::Device;
    use serialport::SerialPort;

    use crate::signals::{RUNNING, install_sigint};

    use super::{
        AdapterConfig, AdapterOpts, AdapterTarget, CTRL_MAGIC, CTRL_OLED, CTRL_STOP, SlipDecoder,
        slip_encode,
    };

    // Host end of the /30; the device's slip netif is 192.168.7.1.
    const HOST_CIDR: &str = "192.168.7.2/30";
    const DEVICE_GW: &str = "192.168.7.1";

    struct OnDrop<F: FnMut()>(F);

    impl<F: FnMut()> Drop for OnDrop<F> {
        fn drop(&mut self) {
            (self.0)();
        }
    }

    struct Pumps {
        running: Arc<AtomicBool>,
        workers: Vec<JoinHandle<Result<()>>>,
    }

    impl Pumps {
        fn new() -> Self {
            Self {
                running: Arc::new(AtomicBool::new(true)),
                workers: Vec::new(),
            }
        }

        fn finish(&mut self) -> Result<()> {
            self.running.store(false, Ordering::SeqCst);
            let mut first_error = None;
            for worker in self.workers.drain(..) {
                let result = worker
                    .join()
                    .unwrap_or_else(|_| Err(anyhow::anyhow!("adapter worker panicked")));
                if let Err(error) = result {
                    first_error.get_or_insert(error);
                }
            }
            first_error.map_or(Ok(()), Err)
        }
    }

    impl Drop for Pumps {
        fn drop(&mut self) {
            let _ = self.finish();
        }
    }

    fn spawn_worker(
        running: Arc<AtomicBool>,
        work: impl FnOnce(&AtomicBool) -> Result<()> + Send + 'static,
    ) -> JoinHandle<Result<()>> {
        std::thread::spawn(move || {
            let stopped = Arc::clone(&running);
            let _stop_peers = OnDrop(move || stopped.store(false, Ordering::SeqCst));
            work(&running)
        })
    }

    struct NetworkCleanup<F: FnMut(&str, &[&str]) -> Result<()>> {
        run: F,
        ifname: String,
        mss: u32,
        mss_added: bool,
        saved_default: Option<String>,
        route_changed: bool,
    }

    impl<F: FnMut(&str, &[&str]) -> Result<()>> Drop for NetworkCleanup<F> {
        fn drop(&mut self) {
            if self.route_changed {
                if let Some(line) = &self.saved_default {
                    let mut args = vec!["route", "replace"];
                    args.extend(line.split_whitespace());
                    let _ = (self.run)("ip", &args);
                } else {
                    let _ = (self.run)("ip", &["route", "del", "default", "dev", &self.ifname]);
                }
            }
            if self.mss_added {
                let _ = (self.run)(
                    "iptables",
                    &mss_clamp_args("-D", &self.ifname, &self.mss.to_string()),
                );
            }
        }
    }

    fn configure_network<F: FnMut(&str, &[&str]) -> Result<()>>(
        ifname: &str,
        opts: &AdapterOpts,
        saved_default: Option<String>,
        run: F,
    ) -> Result<NetworkCleanup<F>> {
        let mut cleanup = NetworkCleanup {
            run,
            ifname: ifname.into(),
            mss: opts.mss,
            mss_added: false,
            saved_default,
            route_changed: false,
        };
        (cleanup.run)("ip", &["addr", "add", HOST_CIDR, "dev", ifname])?;
        (cleanup.run)(
            "ip",
            &["link", "set", ifname, "mtu", &opts.mtu.to_string(), "up"],
        )?;
        (cleanup.run)(
            "iptables",
            &mss_clamp_args("-A", ifname, &opts.mss.to_string()),
        )?;
        cleanup.mss_added = true;
        if opts.route_all {
            // Arm rollback before changing the route, including a command that
            // changes it but fails to report success.
            cleanup.route_changed = true;
            (cleanup.run)(
                "ip",
                &[
                    "route", "replace", "default", "via", DEVICE_GW, "dev", ifname,
                ],
            )?;
        }
        Ok(cleanup)
    }

    pub fn run(
        mut dev: Device,
        target: AdapterTarget,
        config: AdapterConfig,
        opts: AdapterOpts,
    ) -> Result<()> {
        crate::log::info(format!(
            "starting adapter on {target} (BLE goes down while active)"
        ));
        let sp = crate::ui::Spinner::start("associating");
        let up = dev.wifi_adapter_start(target, &config);
        sp.stop();
        let up = up?;
        if let Some(ip) = up.get("sta_ip").and_then(|v| v.as_str()) {
            crate::log::ok(format!("associated (STA {ip}), tunnel is live"));
        }
        let port = dev.into_port();
        pump(port, opts)
    }

    fn pump(port: Box<dyn SerialPort>, opts: AdapterOpts) -> Result<()> {
        let writer = Arc::new(Mutex::new(port));
        let stop_writer = Arc::clone(&writer);
        // The firmware already switched to SLIP. Even a failed host setup must
        // send STOP before releasing the port.
        let _stop_device = OnDrop(move || {
            if let Ok(mut port) = stop_writer.lock() {
                let _ = port.write_all(&slip_encode(&[CTRL_MAGIC, CTRL_STOP]));
            }
        });
        writer
            .lock()
            .map_err(|_| anyhow::anyhow!("serial writer lock poisoned"))?
            .set_timeout(Duration::from_millis(250))?;
        // Keep one descriptor here until network rollback has finished; worker
        // exit must not remove the non-persistent interface before that.
        let (tun, ifname) = open_tun(&opts.ifname)?;
        let tun_read = tun.try_clone().context("cloning tun reader")?;
        let tun_write = tun.try_clone().context("cloning tun writer")?;
        let saved_default = if opts.route_all {
            current_default()?
        } else {
            None
        };
        let _network = configure_network(&ifname, &opts, saved_default, run_cmd)?;
        if opts.route_all {
            crate::log::info(format!(
                "routing all traffic through {ifname} (if DNS was on the old LAN, set a public resolver)"
            ));
        } else {
            crate::log::info(format!("interface {ifname} is up"));
            crate::log::info(format!(
                "route with: sudo ip route add <dest> via {DEVICE_GW} dev {ifname}"
            ));
            crate::log::info("or re-run with --route-all");
        }

        install_sigint();

        let reader = writer
            .lock()
            .map_err(|_| anyhow::anyhow!("serial writer lock poisoned"))?
            .try_clone()
            .context("cloning serial port")?;
        // Declared after network setup so Drop joins workers before undoing
        // routes/MSS or releasing the TUN file descriptors.
        let mut pumps = Pumps::new();
        pumps.workers.push(spawn_tun_to_serial(
            tun_read,
            Arc::clone(&writer),
            Arc::clone(&pumps.running),
        ));
        pumps.workers.push(spawn_serial_to_tun(
            reader,
            tun_write,
            Arc::clone(&pumps.running),
        ));

        let saved_tty = enable_raw_stdin();
        let _restore_tty = OnDrop(|| restore_stdin(&saved_tty));
        let mut oled_on = !opts.no_oled;
        if opts.no_oled {
            send_oled(&writer, false);
        }
        if saved_tty.is_some() {
            crate::log::info("adapter running ([d] toggles the device screen, ctrl-c stops)");
        } else {
            crate::log::info("adapter running (ctrl-c stops)");
        }

        while RUNNING.load(Ordering::SeqCst) && pumps.running.load(Ordering::SeqCst) {
            if saved_tty.is_some() && stdin_ready(150) {
                let mut b = [0u8; 1];
                let nr = unsafe { libc::read(0, b.as_mut_ptr() as *mut libc::c_void, 1) };
                if nr == 1 && (b[0] == b'd' || b[0] == b'D') {
                    oled_on = !oled_on;
                    send_oled(&writer, oled_on);
                    crate::log::info(format!(
                        "device screen {}",
                        if oled_on { "on" } else { "off" }
                    ));
                }
            } else if saved_tty.is_none() {
                std::thread::sleep(Duration::from_millis(150));
            }
        }
        crate::log::info("stopping adapter");
        pumps.finish()
    }

    fn spawn_tun_to_serial(
        mut tun: std::fs::File,
        writer: Arc<Mutex<Box<dyn SerialPort>>>,
        running: Arc<AtomicBool>,
    ) -> JoinHandle<Result<()>> {
        use std::os::fd::AsRawFd;
        let fd = tun.as_raw_fd();
        spawn_worker(running, move |running| {
            let mut buf = [0u8; 2048];
            let mut pfd = libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            };
            while running.load(Ordering::SeqCst) {
                let rc = unsafe { libc::poll(&mut pfd, 1, 100) };
                if rc < 0 {
                    let err = std::io::Error::last_os_error();
                    if err.kind() == std::io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(err).context("polling adapter TUN");
                }
                if rc == 0 {
                    continue;
                }
                match tun.read(&mut buf) {
                    Ok(0) => bail!("adapter TUN closed"),
                    Ok(n) => {
                        let frame = slip_encode(&buf[..n]);
                        let mut w = writer
                            .lock()
                            .map_err(|_| anyhow::anyhow!("serial writer lock poisoned"))?;
                        // Serial writes are unbuffered. flush/tcdrain can block
                        // outside the timeout and prevent cleanup from joining.
                        w.write_all(&frame)
                            .context("writing adapter serial frame")?;
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(error) => return Err(error).context("reading adapter TUN"),
                }
            }
            Ok(())
        })
    }

    fn spawn_serial_to_tun(
        mut reader: Box<dyn SerialPort>,
        mut tun: std::fs::File,
        running: Arc<AtomicBool>,
    ) -> JoinHandle<Result<()>> {
        spawn_worker(running, move |running| {
            let mut dec = SlipDecoder::new();
            let mut buf = [0u8; 2048];
            while running.load(Ordering::SeqCst) {
                match reader.read(&mut buf) {
                    Ok(0) => bail!("adapter serial connection closed"),
                    Ok(n) => {
                        let mut error = None;
                        dec.feed(&buf[..n], |pkt| {
                            if error.is_none() {
                                error = tun.write_all(pkt).err();
                            }
                        });
                        if let Some(error) = error {
                            return Err(error).context("writing adapter TUN");
                        }
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::TimedOut => continue,
                    Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(error) => return Err(error).context("reading adapter serial frames"),
                }
            }
            Ok(())
        })
    }

    const IFF_TUN: libc::c_short = 0x0001;
    const IFF_NO_PI: libc::c_short = 0x1000;
    const IFF_TUN_EXCL: libc::c_short = 0x8000u16 as libc::c_short;
    const TUNSETIFF: libc::c_ulong = 0x400454ca; // _IOW('T', 202, int)

    #[repr(C)]
    struct IfReq {
        name: [libc::c_char; libc::IFNAMSIZ],
        flags: libc::c_short,
        _pad: [u8; 22],
    }

    /// Create a tun interface. Non-persistent, so closing the fd (at exit) also
    /// removes the interface and its addresses/routes.
    fn open_tun(name: &str) -> Result<(std::fs::File, String)> {
        open_tun_with(
            name,
            || {
                std::fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open("/dev/net/tun")
            },
            |file, req| {
                if unsafe { libc::ioctl(file.as_raw_fd(), TUNSETIFF, req) } < 0 {
                    Err(std::io::Error::last_os_error())
                } else {
                    Ok(())
                }
            },
        )
    }

    fn open_tun_with(
        name: &str,
        open: impl FnOnce() -> std::io::Result<std::fs::File>,
        attach: impl FnOnce(&std::fs::File, &mut IfReq) -> std::io::Result<()>,
    ) -> Result<(std::fs::File, String)> {
        if name.len() >= libc::IFNAMSIZ {
            bail!("interface name '{name}' too long");
        }
        let file = open().context("opening /dev/net/tun (needs root / CAP_NET_ADMIN)")?;
        let mut req: IfReq = unsafe { std::mem::zeroed() };
        for (dst, &b) in req.name.iter_mut().zip(name.as_bytes()) {
            *dst = b as libc::c_char;
        }
        // Atomically refuse an existing named interface; a prior existence
        // check alone could race another process creating it.
        req.flags = IFF_TUN | IFF_NO_PI | IFF_TUN_EXCL;
        attach(&file, &mut req).with_context(|| {
            format!("creating new TUN interface {name}; existing interfaces are not reused")
        })?;
        let actual: String = req
            .name
            .iter()
            .take_while(|&&c| c != 0)
            .map(|&c| c as u8 as char)
            .collect();
        Ok((file, actual))
    }

    fn send_oled(writer: &Arc<Mutex<Box<dyn SerialPort>>>, on: bool) {
        if let Ok(mut w) = writer.lock() {
            let _ = w.write_all(&slip_encode(&[CTRL_MAGIC, CTRL_OLED, on as u8]));
        }
    }

    // One key at a time, no echo. Ctrl-C stays a signal.
    fn enable_raw_stdin() -> Option<libc::termios> {
        unsafe {
            let mut orig: libc::termios = std::mem::zeroed();
            if libc::tcgetattr(0, &mut orig) != 0 {
                return None;
            }
            let mut raw = orig;
            raw.c_lflag &= !(libc::ICANON | libc::ECHO);
            libc::tcsetattr(0, libc::TCSANOW, &raw);
            Some(orig)
        }
    }

    fn restore_stdin(saved: &Option<libc::termios>) {
        if let Some(orig) = saved {
            unsafe {
                libc::tcsetattr(0, libc::TCSANOW, orig);
            }
        }
    }

    fn stdin_ready(timeout_ms: i32) -> bool {
        let mut pfd = libc::pollfd {
            fd: 0,
            events: libc::POLLIN,
            revents: 0,
        };
        unsafe { libc::poll(&mut pfd, 1, timeout_ms) > 0 && (pfd.revents & libc::POLLIN) != 0 }
    }

    // Clamp TCP MSS so large packets are not dropped in the tunnel.
    fn mss_clamp_args<'a>(op: &'a str, ifname: &'a str, mss: &'a str) -> [&'a str; 15] {
        [
            "-t",
            "mangle",
            op,
            "POSTROUTING",
            "-o",
            ifname,
            "-p",
            "tcp",
            "--tcp-flags",
            "SYN,RST",
            "SYN",
            "-j",
            "TCPMSS",
            "--set-mss",
            mss,
        ]
    }

    fn current_default() -> Result<Option<String>> {
        let out = std::process::Command::new(crate::privs::tool_path("ip"))
            .args(["route", "show", "default"])
            .output()
            .context("reading the default route before starting the adapter")?;
        if !out.status.success() {
            bail!("could not read the default route ({})", out.status);
        }
        Ok(String::from_utf8_lossy(&out.stdout)
            .lines()
            .next()
            .map(|l| l.trim().to_string())
            .filter(|l| !l.is_empty()))
    }

    fn run_cmd(prog: &str, args: &[&str]) -> Result<()> {
        eprintln!("+ {prog} {}", args.join(" "));
        let status = std::process::Command::new(crate::privs::tool_path(prog))
            .args(args)
            .status()
            .with_context(|| format!("running `{prog}` (is it installed / are you root?)"))?;
        if !status.success() {
            bail!("`{prog} {}` failed ({status})", args.join(" "));
        }
        Ok(())
    }

    #[cfg(test)]
    mod cleanup_tests {
        use super::*;
        use std::cell::RefCell;
        use std::rc::Rc;
        use std::sync::atomic::AtomicUsize;

        fn opts() -> AdapterOpts {
            AdapterOpts {
                ifname: "fake-tun".into(),
                mtu: 1400,
                mss: 1360,
                route_all: true,
                no_oled: false,
            }
        }

        #[test]
        fn existing_tun_is_rejected_without_attaching_or_reconfiguring_it() {
            let mut reused = false;
            let result = open_tun_with(
                "existing-tun",
                || std::fs::File::open(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml")),
                |_, request| {
                    // Model TUNSETIFF's exclusive-create contract at the
                    // ioctl boundary without opening a real TUN device.
                    if request.flags & IFF_TUN_EXCL != 0 {
                        return Err(std::io::Error::from_raw_os_error(libc::EEXIST));
                    }
                    reused = true;
                    Ok(())
                },
            );
            assert!(!reused);
            assert!(
                result
                    .unwrap_err()
                    .to_string()
                    .contains("existing interfaces are not reused")
            );
        }

        #[test]
        fn partial_network_setup_rolls_back_only_acquired_resources() {
            for fail_at in 1..=4 {
                let calls = Rc::new(RefCell::new(Vec::new()));
                let log = Rc::clone(&calls);
                let result = configure_network(
                    "fake-tun",
                    &opts(),
                    Some("default via 10.0.0.1 dev eth0".into()),
                    move |prog, args| {
                        let mut calls = log.borrow_mut();
                        calls.push(format!("{prog} {}", args.join(" ")));
                        if calls.len() == fail_at {
                            bail!("setup {fail_at} failed");
                        }
                        // Failed cleanup must not replace the setup failure,
                        // and must not prevent the next cleanup action.
                        if calls.len() > fail_at {
                            bail!("rollback failed");
                        }
                        Ok(())
                    },
                );
                assert_eq!(
                    result.err().unwrap().to_string(),
                    format!("setup {fail_at} failed")
                );
                let calls = calls.borrow();
                if fail_at < 4 {
                    assert_eq!(calls.len(), fail_at);
                } else {
                    assert_eq!(calls.len(), 6);
                    assert_eq!(calls[4], "ip route replace default via 10.0.0.1 dev eth0");
                    assert!(calls[5].contains("iptables -t mangle -D POSTROUTING -o fake-tun"));
                }
            }
        }

        #[test]
        fn later_failure_restores_terminal_then_route_and_mss() {
            let calls = Rc::new(RefCell::new(Vec::new()));
            let log = Rc::clone(&calls);
            let result: Result<()> = (|| {
                let _network = configure_network(
                    "fake-tun",
                    &opts(),
                    Some("default via 10.0.0.1 dev eth0".into()),
                    move |prog, args| {
                        log.borrow_mut().push(format!("{prog} {}", args.join(" ")));
                        Ok(())
                    },
                )?;
                let _terminal = OnDrop(|| calls.borrow_mut().push("terminal restored".into()));
                bail!("session failed");
            })();
            assert_eq!(result.unwrap_err().to_string(), "session failed");
            let calls = calls.borrow();
            assert_eq!(calls[4], "terminal restored");
            assert_eq!(calls[5], "ip route replace default via 10.0.0.1 dev eth0");
            assert!(calls[6].contains("iptables -t mangle -D POSTROUTING -o fake-tun"));
        }

        #[test]
        fn teardown_removes_the_adapter_default_when_no_route_existed_before() {
            let calls = Rc::new(RefCell::new(Vec::new()));
            let log = Rc::clone(&calls);
            let network = configure_network("fake-tun", &opts(), None, move |prog, args| {
                log.borrow_mut().push(format!("{prog} {}", args.join(" ")));
                Ok(())
            })
            .unwrap();
            drop(network);
            let calls = calls.borrow();
            assert_eq!(calls[4], "ip route del default dev fake-tun");
            assert!(calls[5].contains("iptables -t mangle -D POSTROUTING -o fake-tun"));
        }

        #[test]
        fn worker_failure_stops_and_joins_its_peer_and_preserves_the_error() {
            let mut pumps = Pumps::new();
            let peer_exited = Arc::new(AtomicBool::new(false));
            let exited = Arc::clone(&peer_exited);
            pumps
                .workers
                .push(spawn_worker(Arc::clone(&pumps.running), |_| {
                    bail!("serial failed")
                }));
            pumps
                .workers
                .push(spawn_worker(Arc::clone(&pumps.running), move |running| {
                    while running.load(Ordering::SeqCst) {
                        std::thread::yield_now();
                    }
                    exited.store(true, Ordering::SeqCst);
                    Ok(())
                }));
            let error = pumps.finish().unwrap_err();
            assert_eq!(error.to_string(), "serial failed");
            assert!(peer_exited.load(Ordering::SeqCst));
            assert!(pumps.workers.is_empty());
            assert!(!pumps.running.load(Ordering::SeqCst));
        }

        #[test]
        fn cancellation_unwind_joins_workers_before_a_new_session_can_start() {
            let exited = Arc::new(AtomicUsize::new(0));
            let mut old_token = None;
            let result: Result<()> = (|| {
                let mut pumps = Pumps::new();
                old_token = Some(Arc::clone(&pumps.running));
                for _ in 0..2 {
                    let exited = Arc::clone(&exited);
                    pumps
                        .workers
                        .push(spawn_worker(Arc::clone(&pumps.running), move |running| {
                            while running.load(Ordering::SeqCst) {
                                std::thread::yield_now();
                            }
                            exited.fetch_add(1, Ordering::SeqCst);
                            Ok(())
                        }));
                }
                Err(crate::signals::cancelled())
            })();
            assert!(crate::signals::is_cancel(&result.unwrap_err()));
            assert_eq!(exited.load(Ordering::SeqCst), 2);
            let new_session = Pumps::new();
            assert!(new_session.running.load(Ordering::SeqCst));
            assert!(!old_token.unwrap().load(Ordering::SeqCst));
        }
    }
}
