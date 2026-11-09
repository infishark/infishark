//! Interactive reedline shell over the command tree; one device per session.
//! `ble gatt subscribe` keeps that device open and prints notifications above
//! the prompt.

use std::borrow::Cow;
use std::io::{IsTerminal, Write};
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use anyhow::{Result, anyhow};
use clap::{Arg, Command, CommandFactory, Parser};
use console::style;
use infishark::Device;
use infishark::model::GattNotification;
use reedline::{Color, Prompt, PromptEditMode, PromptHistorySearch, Reedline, Signal};

use crate::gatt_format::ValueFormat;
use crate::ports::{DeviceIdent, PortEntry};
use crate::signals::{RUNNING, install_sigint};
use crate::{BleCmd, Cli, Command as CliCommand, DbOpts, GattCmd, dispatch, ports};

const LISTEN_MS: u64 = 200;

const SHARK: &str = include_str!("art/shark.txt");
const WORDMARK: &str = include_str!("art/wordmark.txt");
const MARGIN: &str = "   ";

pub fn run(base: &Cli) -> Result<()> {
    if !std::io::stdin().is_terminal() {
        anyhow::bail!("the interactive shell needs a terminal; run `infishark <command>` directly");
    }
    let mut sh = Shell::new();
    install_sigint();
    sh.banner(utf8_locale() && !base.no_banner);
    let account = crate::ctf_account::startup_status();
    println!("{MARGIN}{}\n", style(account.message()).dim());
    if account.is_pending() {
        sh.account_status = Some(account);
    }
    sh.repl()
}

fn utf8_locale() -> bool {
    ["LC_ALL", "LC_CTYPE", "LANG"].iter().any(|k| {
        std::env::var(k)
            .map(|v| v.to_ascii_uppercase().replace('-', "").contains("UTF8"))
            .unwrap_or(false)
    })
}

fn fmt_uptime(secs: u64) -> String {
    let (h, m) = (secs / 3600, (secs % 3600) / 60);
    if h > 0 {
        format!("{h}h{m:02}m")
    } else {
        format!("{m}m")
    }
}

fn port_exists(name: &str) -> bool {
    serialport::available_ports()
        .map(|ps| ps.iter().any(|p| p.port_name == name))
        .unwrap_or(false)
}

struct Listen {
    dev: Arc<Mutex<Device>>,
    port: String,
    generation: u64,
    control: Arc<ListenerControl>,
    thread: Option<JoinHandle<std::result::Result<(), String>>>,
    views: Arc<Mutex<NotificationViews>>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum ReadOwner {
    Listener,
    Command,
    Stopping,
    Finished,
}

struct ListenerControl(AtomicU8);

impl ListenerControl {
    fn new() -> Self {
        Self(AtomicU8::new(ReadOwner::Listener as u8))
    }
    fn owner(&self) -> ReadOwner {
        match self.0.load(Ordering::Acquire) {
            0 => ReadOwner::Listener,
            1 => ReadOwner::Command,
            2 => ReadOwner::Stopping,
            _ => ReadOwner::Finished,
        }
    }
    fn command(self: &Arc<Self>) -> Result<CommandLease> {
        self.0
            .compare_exchange(
                ReadOwner::Listener as u8,
                ReadOwner::Command as u8,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .map_err(|_| anyhow!("notification listener is stopping or already leased"))?;
        Ok(CommandLease(Arc::clone(self)))
    }
    fn stop(&self) {
        self.0.store(ReadOwner::Stopping as u8, Ordering::Release);
    }
}

struct CommandLease(Arc<ListenerControl>);

impl Drop for CommandLease {
    fn drop(&mut self) {
        // A command finishing after stop must never restart the worker.
        let _ = self.0.0.compare_exchange(
            ReadOwner::Command as u8,
            ReadOwner::Listener as u8,
            Ordering::AcqRel,
            Ordering::Acquire,
        );
    }
}

struct FinishedReader(Arc<ListenerControl>);

impl Drop for FinishedReader {
    fn drop(&mut self) {
        self.0.0.store(ReadOwner::Finished as u8, Ordering::Release);
    }
}

struct Shell {
    #[cfg(test)]
    _test_scope: Option<std::sync::MutexGuard<'static, ()>>,
    devices: Vec<PortEntry>,
    selected: Option<String>,
    listen: Option<Listen>,
    account_status: Option<crate::ctf_account::StartupCheck>,
    // Queued by the listen thread. The shell owns the prompt and prints these.
    notes_tx: SyncSender<String>,
    notes_rx: Receiver<String>,
}

impl Shell {
    fn new() -> Self {
        let (notes_tx, notes_rx) = sync_channel(64);
        let mut sh = Shell {
            #[cfg(test)]
            _test_scope: None,
            devices: vec![],
            selected: None,
            listen: None,
            account_status: None,
            notes_tx,
            notes_rx,
        };
        sh.refresh();
        sh.selected = sh.devices.first().map(|d| d.name.clone());
        sh
    }

    fn refresh(&mut self) {
        self.devices = ports::list(false)
            .unwrap_or_default()
            .into_iter()
            .filter(|p| p.device.is_some())
            .collect();
    }

    fn index_of(&self, port: &str) -> Option<usize> {
        self.devices.iter().position(|d| d.name == port)
    }

    fn label(&self) -> String {
        let port = self
            .listen
            .as_ref()
            .map(|listen| listen.port.as_str())
            .or(self.selected.as_deref());
        let base = match port {
            None => "infishark".to_string(),
            Some(p) => match self.index_of(p) {
                Some(i) => format!("nano{i}"),
                None => "nano".to_string(),
            },
        };
        let task = if self.listen.is_some() {
            Some("gatt")
        } else {
            crate::session::tables().task_label(self.selected.as_deref())
        };
        match task {
            Some(task) => format!("{base} ({task})"),
            None => base,
        }
    }

    fn banner(&self, big: bool) {
        let art = if big { SHARK } else { WORDMARK };
        println!();
        for line in art.lines() {
            println!("{MARGIN}{}", style(line).white());
        }
        println!();
        let n = self.devices.len();
        println!(
            "{MARGIN}{} {}   {}",
            style("infishark").white().bold(),
            style(format!("v{}", env!("CARGO_PKG_VERSION"))).dim(),
            style(format!(
                "{n} device{} connected",
                if n == 1 { "" } else { "s" }
            ))
            .dim(),
        );
        println!();
        for (i, d) in self.devices.iter().enumerate() {
            let id = d.device.as_ref().unwrap();
            let head = format!("nano{i}  {}  {}", id.serial, d.name);
            if self.selected.as_deref() == Some(d.name.as_str()) {
                println!("{MARGIN}{}", style(head).white().bold());
            } else {
                println!("{MARGIN}{}", style(head).white());
            }
            if let Some(stats) = stats(&d.name, id) {
                println!("{MARGIN}{}", style(stats).dim());
            }
            if infishark::fw::is_outdated(&id.version) {
                println!(
                    "{MARGIN}{}",
                    style(format!(
                        "firmware {} is outdated (need {}); infishark device update",
                        id.version,
                        infishark::RECOMMENDED_FIRMWARE
                    ))
                    .yellow()
                );
            }
        }
        if self.devices.is_empty() {
            println!("{MARGIN}{}", style("no Nano connected").dim());
        }
        println!();
        println!(
            "{MARGIN}{}   {}",
            style("https://docs.infishark.com").dim(),
            style("help for commands, !cmd runs a shell command, exit or :q quits").dim()
        );
        println!();
    }

    fn repl(&mut self) -> Result<()> {
        let mut editor = Reedline::create();
        loop {
            self.flush_notes();
            // Reedline repaints the prompt, which would hide a line printed
            // while it owns the screen. Wait here until a key arrives.
            if self.listen.is_some() || self.account_status.is_some() {
                self.idle_until_key()?;
            }
            let prompt = NanoPrompt(self.label());
            match editor.read_line(&prompt) {
                Ok(Signal::Success(line)) => {
                    let line = line.trim();
                    if line.is_empty() {
                        continue;
                    }
                    if is_quit(line) {
                        self.stop_listen();
                        break;
                    }
                    if let Some(cmd) = host_command(line) {
                        self.host(cmd);
                        continue;
                    }
                    if !self.builtin(line) {
                        self.exec(line);
                    }
                }
                Ok(Signal::CtrlC) => continue,
                Ok(Signal::CtrlD) => {
                    self.stop_listen();
                    break;
                }
                Err(e) => {
                    self.stop_listen();
                    crate::log::err(format!("input: {e}"));
                    break;
                }
            }
        }
        Ok(())
    }

    // Handle shell-only verbs; returns true when the line was one.
    fn builtin(&mut self, line: &str) -> bool {
        let mut toks = line.split_whitespace();
        match toks.next().unwrap_or("") {
            "help" | "?" | "--help" | "-h" => {
                let rest: Vec<String> = toks.map(str::to_string).collect();
                if rest.is_empty() {
                    self.help();
                } else {
                    let root = Cli::command();
                    match resolve(&root, &rest) {
                        Some(cmd) => render_help(cmd, &rest),
                        None => crate::log::err("no such command"),
                    }
                }
            }
            "clear" => {
                let _ = console::Term::stdout().clear_screen();
            }
            "select" => self.select(toks.next()),
            _ => return false,
        }
        true
    }

    fn select(&mut self, arg: Option<&str>) {
        if arg.is_some() && arg == self.selected.as_deref() {
            return;
        }
        // Keep displayed device numbers stable while the listener owns a port;
        // probing that busy port would remove it from discovery results.
        if self.listen.is_none() {
            self.refresh();
        }
        let Some(arg) = arg else {
            for (i, d) in self.devices.iter().enumerate() {
                let mark = if self.selected.as_deref() == Some(d.name.as_str()) {
                    "*"
                } else {
                    " "
                };
                println!("{mark} nano{i}  {}", d.name);
            }
            return;
        };
        let idx = arg
            .parse::<usize>()
            .ok()
            .or_else(|| arg.strip_prefix("nano")?.parse().ok());
        if let Some(i) = idx.filter(|&i| i < self.devices.len()) {
            let port = self.devices[i].name.clone();
            if self.selected.as_deref() != Some(&port) {
                self.stop_listen_for("switching devices");
                self.selected = Some(port);
                crate::session::bind(self.selected.as_deref());
            }
        } else if self.index_of(arg).is_some() || port_exists(arg) {
            self.stop_listen_for("switching devices");
            self.selected = Some(arg.to_string());
            crate::session::bind(self.selected.as_deref());
        } else {
            crate::log::err(format!("no such device '{arg}' (try 'ports' or 'select')"));
        }
    }

    fn exec(&mut self, line: &str) {
        self.flush_notes();
        let Some(toks) = shlex::split(line) else {
            crate::log::err("unbalanced quotes");
            return;
        };
        let is_help = toks.iter().any(|t| matches!(t.as_str(), "--help" | "-h"));
        if !is_help && has_shell_operators(line) {
            self.stop_listen_for("running a CLI pipeline or redirection");
            self.account_status = None;
            self.run_external(line);
            return;
        }

        let root = Cli::command();

        if is_help {
            let path: Vec<String> = toks
                .iter()
                .take_while(|t| !matches!(t.as_str(), "--help" | "-h"))
                .filter(|t| !t.starts_with('-'))
                .cloned()
                .collect();
            match resolve(&root, &path) {
                Some(cmd) => render_help(cmd, &path),
                None => crate::log::err("no such command"),
            }
            return;
        }
        // A bare group (e.g. `ble`) lists its subcommands rather than running.
        if let Some(cmd) = resolve(&root, &toks) {
            if cmd.get_subcommands().next().is_some() {
                render_help(cmd, &toks);
                return;
            }
        }

        let path = command_path(&root, &toks);
        let mut argv = vec!["infishark".to_string()];
        argv.extend(toks);
        match Cli::try_parse_from(argv) {
            Ok(mut cli) => {
                apply_interactive_format(&mut cli);
                if cli.port.is_none() {
                    cli.port = self.selected.clone();
                }
                if self
                    .listen
                    .as_ref()
                    .is_some_and(|listen| cli.port.as_deref() != Some(listen.port.as_str()))
                {
                    self.stop_listen_for("switching devices");
                }
                crate::session::bind(cli.port.as_deref());
                if let Some(command) = &cli.command {
                    if matches!(
                        command,
                        CliCommand::Ctf {
                            action: crate::CtfCmd::Account { .. }
                        }
                    ) {
                        // Login/logout may replace or remove the saved session.
                        // A startup probe must not print a stale account afterward.
                        self.account_status = None;
                    }
                    RUNNING.store(true, Ordering::SeqCst);
                    let result = match command {
                        CliCommand::Ble {
                            db,
                            action: BleCmd::Gatt { action },
                        } => self.gatt_cmd(&cli, db, action),
                        CliCommand::Ir {
                            action: crate::IrCmd::Save { .. } | crate::IrCmd::Show { .. },
                        } => dispatch(&cli, command),
                        CliCommand::Wifi {
                            action: crate::WifiCmd::List { .. } | crate::WifiCmd::Show { .. },
                            ..
                        } if crate::session::tables().wifi.is_loaded() => dispatch(&cli, command),
                        CliCommand::Ble {
                            action: BleCmd::Show { .. } | BleCmd::List,
                            ..
                        } if crate::session::tables().ble.is_loaded() => dispatch(&cli, command),
                        _ => {
                            self.stop_listen_for("running another device command");
                            dispatch(&cli, command)
                        }
                    };
                    if self.selected.is_none() {
                        self.selected = crate::session::tables().port().map(str::to_string);
                    }
                    match result {
                        Ok(()) => {}
                        Err(e) if crate::signals::is_cancel(&e) => {
                            crate::report_cancel(cli.json, &e);
                        }
                        Err(e) => crate::log::err(format!("{e:#}")),
                    }
                }
            }
            Err(e) => {
                // Missing subcommand/argument shows our help, not clap's usage.
                let missing = matches!(
                    e.kind(),
                    clap::error::ErrorKind::MissingRequiredArgument
                        | clap::error::ErrorKind::MissingSubcommand
                );
                if let Some(cmd) = resolve(&root, &path).filter(|_| missing) {
                    render_help(cmd, &path);
                } else {
                    print!("{}", e.to_string().replace("infishark ", ""));
                }
            }
        }
    }

    fn run_external(&self, line: &str) {
        let Ok(exe) = std::env::current_exe() else {
            crate::log::err("cannot locate the infishark binary");
            return;
        };
        let port = match &self.selected {
            Some(p) if !line.contains("--port") => {
                format!("--port {} ", sh_quote(p))
            }
            _ => String::new(),
        };
        let cmd = format!("{} {port}{line}", sh_quote(&exe.display().to_string()));
        RUNNING.store(true, Ordering::SeqCst);
        if let Err(e) = std::process::Command::new(crate::privs::tool_path("sh"))
            .arg("-c")
            .arg(cmd)
            .status()
        {
            crate::log::err(format!("failed to run: {e}"));
        }
    }

    fn host(&mut self, cmd: &str) {
        self.account_status = None;
        run_host(cmd);
    }

    fn help(&self) {
        render_help(&Cli::command(), &[]);
        println!("{}", style("shell").bold());
        help_row("select", Some("switch active device (N | port)".into()), 6);
        help_row("clear", Some("clear the screen".into()), 6);
        help_row("!cmd", Some("run a shell command".into()), 6);
        help_row("exit", Some("leave the shell (quit, :q)".into()), 6);
    }

    fn gatt_cmd(&mut self, cli: &Cli, db: &DbOpts, action: &GattCmd) -> Result<()> {
        crate::session::bind(cli.port.as_deref());
        if self
            .listen
            .as_ref()
            .is_some_and(|listen| listen.generation != crate::session::tables().generation)
        {
            self.stop_listen_for("the GATT connection changed");
        }
        if let (Some(listen), Some(port)) = (&self.listen, cli.port.as_deref()) {
            if listen.port != port {
                self.stop_listen_for("switching devices");
            }
        }
        match action {
            GattCmd::Connect { .. } if self.listen.is_some() => {
                self.stop_listen_for("starting a new GATT connection");
                crate::cmd_gatt(cli, db, action)
            }
            GattCmd::Subscribe {
                uuids,
                indicate,
                format,
            } => self.start_listen(cli, uuids, *indicate, format.unwrap_or_default()),
            GattCmd::Disconnect if self.listen.is_some() => {
                let r = self.run_gatt(cli, db, action);
                self.stop_listen();
                r
            }
            _ if self.listen.is_some() => {
                let result = self.run_gatt(cli, db, action);
                if result.is_ok()
                    && self
                        .listen
                        .as_ref()
                        .unwrap()
                        .views
                        .lock()
                        .unwrap()
                        .0
                        .is_empty()
                {
                    self.stop_listen();
                }
                result
            }
            _ => crate::cmd_gatt(cli, db, action),
        }
    }

    fn start_listen(
        &mut self,
        cli: &Cli,
        uuids: &[String],
        indicate: bool,
        format: ValueFormat,
    ) -> Result<()> {
        let sel = crate::gatt_subscribe_selection(uuids, indicate)?;
        if sel.targets.is_empty() {
            crate::report_selection_misses(cli, &sel);
            anyhow::bail!("subscribe failed");
        }
        let fresh = self.listen.is_none();
        self.ensure_listen(cli)?;
        let views = Arc::clone(&self.listen.as_ref().unwrap().views);
        let subscribed = self.run_on_dev(cli.timeout_ms.max(12_000), |dev| {
            let subscribed = crate::apply_gatt_subscribe(cli, dev, &sel)?;
            let mut views = views
                .lock()
                .map_err(|_| anyhow!("notification views lock poisoned"))?;
            for target in subscribed {
                views.set(target, format, cli.json);
            }
            Ok(())
        });
        match subscribed {
            Ok(()) => {
                if cli.json {
                    crate::print_ok(true)
                } else {
                    let preview = if format == ValueFormat::Auto {
                        "; hex + readable text"
                    } else {
                        ""
                    };
                    crate::log::info(format!("listening (format: {}{preview})", format.name()));
                    Ok(())
                }
            }
            Err(e) => {
                if fresh {
                    self.stop_listen();
                }
                Err(e)
            }
        }
    }

    fn ensure_listen(&mut self, cli: &Cli) -> Result<()> {
        if self.listen.is_some() {
            return Ok(());
        }
        let mut dev = cli.open(cli.timeout_ms.max(12_000))?;
        let port = dev.port().to_string();
        self.selected = Some(port.clone());
        let generation = crate::session::tables().generation;
        dev.set_read_timeout(Duration::from_millis(LISTEN_MS))?;
        let dev = Arc::new(Mutex::new(dev));
        let control = Arc::new(ListenerControl::new());
        let d2 = Arc::clone(&dev);
        let c2 = Arc::clone(&control);
        let tx = self.notes_tx.clone();
        let views = Arc::new(Mutex::new(NotificationViews::default()));
        let v2 = Arc::clone(&views);
        let thread = std::thread::spawn(move || listen_loop(d2, c2, generation, tx, v2));
        self.listen = Some(Listen {
            dev,
            port,
            generation,
            control,
            thread: Some(thread),
            views,
        });
        Ok(())
    }

    fn run_gatt(&mut self, cli: &Cli, db: &DbOpts, action: &GattCmd) -> Result<()> {
        let removed = if let GattCmd::Unsubscribe { uuid } = action {
            crate::gatt_select(std::slice::from_ref(uuid), crate::ui::GattOp::Unsubscribe)?.targets
        } else {
            Vec::new()
        };
        let views = Arc::clone(&self.listen.as_ref().unwrap().views);
        self.run_on_dev(crate::gatt_timeout(cli, action), |dev| {
            crate::gatt_on(cli, db, action, dev)?;
            let mut views = views
                .lock()
                .map_err(|_| anyhow!("notification views lock poisoned"))?;
            if matches!(action, GattCmd::Connect { .. } | GattCmd::Disconnect) {
                views.0.clear();
            }
            for target in removed {
                views.remove(&target);
            }
            Ok(())
        })
    }

    fn run_on_dev(
        &mut self,
        timeout_ms: u64,
        f: impl FnOnce(&mut Device) -> Result<()>,
    ) -> Result<()> {
        let listen = self
            .listen
            .as_ref()
            .ok_or_else(|| anyhow!("not listening"))?;
        // Unlock the device before clearing pause, or the listener can steal the port.
        let _lease = listen.control.command()?;
        let mut dev = listen
            .dev
            .lock()
            .map_err(|_| anyhow!("device lock poisoned"))?;
        dev.set_read_timeout(Duration::from_millis(timeout_ms))?;
        let r = f(&mut dev);
        let _ = dev.set_read_timeout(Duration::from_millis(1));
        // Drain queued notifications until quiet so a stream cannot hold the prompt.
        for _ in 0..32 {
            if listen.generation != crate::session::tables().generation {
                break;
            }
            match dev.poll_notification() {
                Ok(Some(n)) => println!("{}", listen.views.lock().unwrap().line(&n)),
                Err(infishark::Error::Json(e)) => {
                    println!("notify: {e}");
                    break;
                }
                _ => break,
            }
        }
        let _ = dev.set_read_timeout(Duration::from_millis(LISTEN_MS));
        r
    }

    fn stop_listen(&mut self) {
        let Some(mut l) = self.listen.take() else {
            return;
        };
        l.control.stop();
        if let Some(t) = l.thread.take() {
            let _ = t.join();
        }
        // Print the old session's queued values before a new connection or
        // device can announce itself, so they cannot appear to come from it.
        while let Ok(line) = self.notes_rx.try_recv() {
            println!("{line}");
        }
    }

    fn stop_listen_for(&mut self, reason: &str) {
        if self.listen.is_some() {
            self.stop_listen();
            crate::log::warn(format!(
                "notification listening stopped: {reason}; use `ble gatt subscribe` to listen again"
            ));
        }
    }

    // Terminal errors live in the thread result, not the bounded notification
    // queue, so a busy stream cannot hide the fact that listening has ended.
    fn reap_listen(&mut self) -> Option<String> {
        if !self.listen.as_ref()?.thread.as_ref()?.is_finished() {
            return None;
        }
        let mut listen = self.listen.take().unwrap();
        let result = listen.thread.take().unwrap().join();
        let mut session = crate::session::tables();
        if session.generation == listen.generation {
            session.connection_changed();
            session.gatt_phase = crate::session::GattPhase::Uncertain;
            session.task = crate::session::TaskPhase::Uncertain(crate::session::RemoteTask::Gatt);
        }
        drop(session);
        match result {
            Ok(Ok(())) => None,
            Ok(Err(message)) => Some(message),
            Err(_) => Some(
                "notification listener stopped unexpectedly; reconnect and subscribe again".into(),
            ),
        }
    }

    fn flush_notes(&mut self) {
        while let Ok(line) = self.notes_rx.try_recv() {
            println!("{line}");
        }
        if let Some(line) = self.reap_listen() {
            while let Ok(note) = self.notes_rx.try_recv() {
                println!("{note}");
            }
            crate::log::warn(line);
        }
        if let Some(line) = self.account_update() {
            println!("{MARGIN}{}", style(line).dim());
        }
    }

    fn account_update(&mut self) -> Option<String> {
        let check = self.account_status.as_mut()?;
        let update = check.poll_update();
        if !check.is_pending() {
            self.account_status = None;
        }
        update
    }

    fn idle_until_key(&mut self) -> Result<()> {
        crossterm::terminal::enable_raw_mode()?;
        let mut label = self.label();
        paint_prompt(&label);
        loop {
            while let Ok(line) = self.notes_rx.try_recv() {
                paint_above(&label, &line);
            }
            if let Some(line) = self.reap_listen() {
                while let Ok(note) = self.notes_rx.try_recv() {
                    paint_above(&label, &note);
                }
                label = self.label();
                paint_above(&label, &format!("! {line}"));
            }
            if let Some(line) = self.account_update() {
                paint_above(&label, &style(line).dim().to_string());
            }
            if self.listen.is_none() && self.account_status.is_none() {
                erase_line();
                return Ok(());
            }
            #[cfg(unix)]
            let pending = stdin_pending(40);
            #[cfg(not(unix))]
            let pending =
                crossterm::event::poll(Duration::from_millis(40)).map_err(anyhow::Error::from);
            match pending {
                Ok(true) => {
                    erase_line();
                    // Leave raw mode on so reedline reads the key that woke us.
                    return Ok(());
                }
                Ok(false) => continue,
                Err(e) => {
                    let _ = crossterm::terminal::disable_raw_mode();
                    return Err(e);
                }
            }
        }
    }
}

fn apply_interactive_format(cli: &mut Cli) {
    if cli.json {
        return;
    }
    if let Some(CliCommand::Ble {
        action: BleCmd::Gatt { action },
        ..
    }) = &mut cli.command
    {
        match action {
            GattCmd::Read { format, .. } | GattCmd::Subscribe { format, .. } => {
                format.get_or_insert(ValueFormat::Auto);
            }
            _ => {}
        }
    }
}

fn subscription_uuid(uuid: &str) -> String {
    infishark::hex::bluetooth_uuid(uuid).unwrap_or_else(|_| uuid.to_ascii_lowercase())
}

#[derive(Default)]
struct NotificationViews(Vec<(crate::ui::GattTarget, ValueFormat, bool)>);

impl NotificationViews {
    fn set(&mut self, target: crate::ui::GattTarget, format: ValueFormat, json: bool) {
        self.remove(&target);
        self.0.push((target, format, json));
    }

    fn remove(&mut self, target: &crate::ui::GattTarget) {
        self.0.retain(|(t, _, _)| match (t.handle, target.handle) {
            (Some(a), Some(b)) => a != b,
            _ => subscription_uuid(&t.uuid) != subscription_uuid(&target.uuid),
        });
    }

    fn line(&self, n: &GattNotification) -> String {
        let by_handle = self
            .0
            .iter()
            .find(|(t, _, _)| n.handle != 0 && t.handle == Some(n.handle));
        let view = by_handle.or_else(|| {
            let mut matches = self.0.iter().filter(|(t, _, _)| {
                (n.handle == 0 || t.handle.is_none())
                    && subscription_uuid(&t.uuid) == subscription_uuid(&n.characteristic)
            });
            let first = matches.next();
            // A UUID cannot identify one of multiple Report characteristics.
            if matches.next().is_some() {
                None
            } else {
                first
            }
        });
        match view {
            Some((_, _, true)) => serde_json::json!(n).to_string(),
            Some((_, format, false)) => notify_line(n, *format),
            None => notify_line(n, ValueFormat::Hex),
        }
    }
}

pub(crate) fn notify_line(n: &GattNotification, format: ValueFormat) -> String {
    let kind = if n.is_notify { "notify" } else { "indicate" };
    let id = brief_uuid(&n.characteristic);
    let value = format.render_hex(&n.hex);
    // Handle distinguishes two characteristics that share a UUID (HID Report).
    if n.handle == 0 {
        format!("[{kind}] {id}  {value}")
    } else {
        format!("[{kind}] {:#06x}  {id}  {value}", n.handle)
    }
}

fn brief_uuid(uuid: &str) -> String {
    let u = uuid.trim().to_ascii_lowercase();
    if let Some(body) = u.strip_suffix("-0000-1000-8000-00805f9b34fb") {
        if let Some(short) = body.strip_prefix("0000") {
            if short.len() == 4 && short.bytes().all(|b| b.is_ascii_hexdigit()) {
                return format!("0x{short}");
            }
        }
    }
    u
}

fn listen_loop(
    dev: Arc<Mutex<Device>>,
    control: Arc<ListenerControl>,
    generation: u64,
    tx: SyncSender<String>,
    views: Arc<Mutex<NotificationViews>>,
) -> std::result::Result<(), String> {
    let _finished = FinishedReader(Arc::clone(&control));
    let mut watch = crate::gatt_watch::GattWatch::new();
    while matches!(control.owner(), ReadOwner::Listener | ReadOwner::Command) {
        if control.owner() == ReadOwner::Command {
            std::thread::sleep(Duration::from_millis(2));
            continue;
        }
        let line = {
            let mut d = dev
                .lock()
                .map_err(|_| "notification listener stopped: device lock poisoned".to_string())?;
            // Recheck after the lock so a command is not stuck behind another read.
            if control.owner() != ReadOwner::Listener {
                None
            } else {
                if crate::session::tables().generation != generation {
                    return Err(
                        "GATT connection changed; subscriptions ended; subscribe again".into(),
                    );
                }
                let subscribed = !views.lock().unwrap().0.is_empty();
                match if subscribed {
                    watch.poll(&mut d)
                } else {
                    d.poll_notification()
                } {
                    Ok(Some(n)) => Some(views.lock().unwrap().line(&n)),
                    Ok(None) => None,
                    Err(infishark::Error::Timeout) | Err(infishark::Error::Interrupted) => None,
                    Err(infishark::Error::Json(e)) => Some(format!("notify: {e}")),
                    Err(e) => {
                        return Err(format!("notification listener stopped: {e}"));
                    }
                }
            }
        };
        if let Some(line) = line {
            // A full queue drops the line. A blocking send would stall quit.
            let _ = tx.try_send(line);
        }
    }
    Ok(())
}

// Operators inside a quoted or escaped value are payload bytes, not a request
// to start another process (which would need to take over the serial port).
fn has_shell_operators(line: &str) -> bool {
    let mut quote = None;
    let mut escaped = false;
    for c in line.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        if c == '\\' && quote != Some('\'') {
            escaped = true;
        } else if Some(c) == quote {
            quote = None;
        } else if quote.is_none() {
            match c {
                '\'' | '"' => quote = Some(c),
                '|' | '>' | '<' => return true,
                _ => {}
            }
        }
    }
    false
}

#[cfg(unix)]
fn stdin_pending(timeout_ms: i32) -> Result<bool> {
    let mut fd = libc::pollfd {
        fd: libc::STDIN_FILENO,
        events: libc::POLLIN,
        revents: 0,
    };
    loop {
        let rc = unsafe { libc::poll(&mut fd, 1, timeout_ms) };
        if rc >= 0 {
            return Ok(rc > 0);
        }
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        return Err(err.into());
    }
}

fn paint_prompt(label: &str) {
    let mut out = std::io::stdout();
    let head = style(label).white();
    let ind = style("> ").dim();
    let _ = write!(out, "\r\x1b[2K{head}{ind}");
    let _ = out.flush();
}

fn paint_above(label: &str, line: &str) {
    let mut out = std::io::stdout();
    let _ = write!(out, "\r\x1b[2K{line}\r\n");
    let _ = out.flush();
    paint_prompt(label);
}

fn erase_line() {
    let mut out = std::io::stdout();
    let _ = write!(out, "\r\x1b[2K");
    let _ = out.flush();
}

fn stats(port: &str, id: &DeviceIdent) -> Option<String> {
    let s = Device::open(Some(port), 2000).ok()?.system_status().ok()?;
    let field = |k: &str| s.get(k).and_then(|v| v.as_u64());
    let mut parts = vec![format!("fw {}", id.version)];
    if let Some(b) = field("battery_pct") {
        parts.push(format!("batt {b}%"));
    }
    if let Some(h) = field("heap_free") {
        parts.push(format!("heap {}KB", h / 1024));
    }
    if let Some(u) = field("uptime_s") {
        parts.push(format!("up {}", fmt_uptime(u)));
    }
    if let Some(m) = s
        .get("mesh")
        .and_then(|m| m.get("enabled"))
        .and_then(|v| v.as_bool())
    {
        parts.push(format!("mesh {}", if m { "on" } else { "off" }));
    }
    Some(parts.join("  "))
}

fn resolve<'a>(root: &'a Command, path: &[String]) -> Option<&'a Command> {
    let mut cur = root;
    for name in path {
        cur = cur.find_subcommand(name)?;
    }
    Some(cur)
}

// Leading tokens that form a valid command path.
fn command_path(root: &Command, toks: &[String]) -> Vec<String> {
    let mut cur = root;
    let mut path = Vec::new();
    for t in toks {
        match cur.find_subcommand(t) {
            Some(sub) => {
                path.push(t.clone());
                cur = sub;
            }
            None => break,
        }
    }
    path
}

// One consistent help renderer for the whole tree: subcommands for a group,
// non-global options for a leaf.
fn render_help(cmd: &Command, path: &[String]) {
    if !path.is_empty() {
        if let Some(about) = cmd.get_about() {
            println!("{}\n", style(about.to_string()).white());
        }
    }
    let subs: Vec<&Command> = cmd
        .get_subcommands()
        .filter(|s| s.get_name() != "help")
        .collect();
    let kind = if subs.is_empty() {
        "options"
    } else {
        "commands"
    };
    if path.is_empty() {
        println!("{}", style(kind).bold());
    } else {
        println!(
            "{} {}",
            style(path.join(" ")).white().bold(),
            style(kind).bold()
        );
    }
    if subs.is_empty() {
        let args: Vec<&Arg> = cmd
            .get_arguments()
            .filter(|a| !a.is_global_set() && a.get_id() != "help")
            .collect();
        if args.is_empty() {
            println!("  {}", style("(no options)").dim());
            return;
        }
        let w = args.iter().map(|a| arg_label(a).len()).max().unwrap_or(8);
        for a in args {
            help_row(&arg_label(a), Some(arg_help(a)), w);
        }
    } else {
        let w = subs.iter().map(|s| s.get_name().len()).max().unwrap_or(8);
        for s in subs {
            help_row(s.get_name(), s.get_about().map(|a| a.to_string()), w);
        }
    }
}

fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn is_quit(line: &str) -> bool {
    matches!(line, "exit" | "quit" | ":q" | ":q!")
}

/// A leading `!` runs the rest in the host shell; `Some("")` means a bare `!`.
fn host_command(line: &str) -> Option<&str> {
    line.strip_prefix('!').map(str::trim_start)
}

enum CdPlan {
    NotCd,
    Home,
    Path(String),
    RunShell,
}

fn cd_plan(cmd: &str) -> CdPlan {
    let Some(toks) = shlex::split(cmd) else {
        return CdPlan::RunShell;
    };
    if toks.first().map(String::as_str) != Some("cd") {
        return CdPlan::NotCd;
    }
    match toks.len() {
        1 => CdPlan::Home,
        2 => {
            let path = &toks[1];
            // `~user` is the shell's job. `~` and `~/...` stick via set_current_dir.
            if path.starts_with('~') && path != "~" && !path.starts_with("~/") {
                CdPlan::RunShell
            } else {
                CdPlan::Path(path.clone())
            }
        }
        _ => CdPlan::RunShell,
    }
}

fn home_dir() -> Option<std::path::PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(std::path::PathBuf::from)
}

fn expand_cd_path(raw: &str) -> Result<std::path::PathBuf, &'static str> {
    if raw == "~" {
        return home_dir().ok_or("home directory is not set");
    }
    if let Some(rest) = raw.strip_prefix("~/") {
        let home = home_dir().ok_or("home directory is not set")?;
        return Ok(home.join(rest));
    }
    Ok(std::path::PathBuf::from(raw))
}

fn apply_cd(path: Option<&str>) {
    let dest = match path {
        None => match home_dir() {
            Some(p) => p,
            None => {
                eprintln!("cd: home directory is not set");
                return;
            }
        },
        Some(raw) => match expand_cd_path(raw) {
            Ok(p) => p,
            Err(e) => {
                eprintln!("cd: {e}");
                return;
            }
        },
    };
    if let Err(e) = std::env::set_current_dir(&dest) {
        eprintln!("cd: {}: {e}", dest.display());
    }
}

fn run_host(cmd: &str) {
    if cmd.is_empty() {
        eprintln!("usage: !<command>");
        return;
    }
    match cd_plan(cmd) {
        CdPlan::Home => apply_cd(None),
        CdPlan::Path(path) => apply_cd(Some(&path)),
        CdPlan::NotCd | CdPlan::RunShell => spawn_sh(cmd),
    }
}

fn spawn_sh(cmd: &str) {
    RUNNING.store(true, Ordering::SeqCst);
    let result = std::process::Command::new(crate::privs::tool_path("sh"))
        .arg("-c")
        .arg(cmd)
        .status();
    // Reset RUNNING after child Ctrl-C so the next command does not stop
    // immediately.
    RUNNING.store(true, Ordering::SeqCst);
    if let Err(e) = result {
        eprintln!("failed to run: {e}");
    }
}

fn arg_label(a: &Arg) -> String {
    match a.get_long() {
        Some(l) => format!("--{l}"),
        None => format!("<{}>", a.get_id()),
    }
}

fn arg_help(a: &Arg) -> String {
    let mut s = a.get_help().map(|h| h.to_string()).unwrap_or_default();
    let vals: Vec<String> = a
        .get_possible_values()
        .into_iter()
        .filter(|v| !v.is_hide_set())
        .map(|v| v.get_name().to_string())
        .collect();
    if !vals.is_empty() {
        let list = vals.join(", ");
        if s.is_empty() {
            s = format!("[{list}]");
        } else {
            s = format!("{s} [{list}]");
        }
    }
    s
}

fn help_row(name: &str, about: Option<String>, w: usize) {
    println!(
        "  {}  {}",
        style(format!("{name:<w$}")).white().bold(),
        style(about.unwrap_or_default()).dim()
    );
}

struct NanoPrompt(String);

impl Prompt for NanoPrompt {
    fn render_prompt_left(&self) -> Cow<'_, str> {
        Cow::Owned(self.0.clone())
    }
    fn render_prompt_right(&self) -> Cow<'_, str> {
        Cow::Borrowed("")
    }
    fn render_prompt_indicator(&self, _: PromptEditMode) -> Cow<'_, str> {
        Cow::Borrowed("> ")
    }
    fn render_prompt_multiline_indicator(&self) -> Cow<'_, str> {
        Cow::Borrowed("... ")
    }
    fn render_prompt_history_search_indicator(&self, _: PromptHistorySearch) -> Cow<'_, str> {
        Cow::Borrowed("(search) ")
    }
    fn get_prompt_color(&self) -> Color {
        Color::White
    }
    fn get_indicator_color(&self) -> Color {
        Color::Grey
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    fn listening_shell() -> (Shell, serialport::TTYPort) {
        use serialport::SerialPort;
        let scope = crate::session::test_scope();
        let (master, slave) = serialport::TTYPort::pair().unwrap();
        let port = slave.name().unwrap();
        drop(slave);
        let dev = Device::open(Some(&port), LISTEN_MS).unwrap();
        crate::session::bind(Some(&port));
        let generation = crate::session::tables().generation;
        let (notes_tx, notes_rx) = sync_channel(64);
        let dev = Arc::new(Mutex::new(dev));
        let control = Arc::new(ListenerControl::new());
        let views = Arc::new(Mutex::new(NotificationViews::default()));
        views.lock().unwrap().set(
            crate::ui::GattTarget {
                uuid: "2a19".into(),
                handle: Some(12),
                name: "Battery".into(),
                row: None,
                indicate: false,
            },
            ValueFormat::Auto,
            false,
        );
        let (d, c, tx, v) = (
            dev.clone(),
            control.clone(),
            notes_tx.clone(),
            views.clone(),
        );
        let thread = std::thread::spawn(move || listen_loop(d, c, generation, tx, v));
        (
            Shell {
                _test_scope: Some(scope),
                devices: vec![],
                selected: Some(port.clone()),
                listen: Some(Listen {
                    dev,
                    port,
                    generation,
                    control,
                    thread: Some(thread),
                    views,
                }),
                account_status: None,
                notes_tx,
                notes_rx,
            },
            master,
        )
    }

    #[cfg(unix)]
    fn test_frame(kind: u8, seq: u16, body: &[u8]) -> Vec<u8> {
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

    #[cfg(unix)]
    fn send_notification(master: &mut serialport::TTYPort) {
        let mut body = infishark::protocol::EVT_BLE_NOTIFY.to_le_bytes().to_vec();
        body.push(infishark::protocol::RESP_JSON);
        body.extend_from_slice(br#"{"char":"2a19","handle":12,"is_notify":true,"hex":"4f4b"}"#);
        master
            .write_all(&test_frame(infishark::protocol::PKT_EVENT, 0, &body))
            .unwrap();
    }

    #[test]
    #[cfg(unix)]
    fn cached_ble_details_keep_receiving_subscribed_notifications() {
        let (mut sh, mut master) = listening_shell();
        let previous = std::mem::replace(
            &mut crate::session::tables().ble,
            crate::session::Table::Ready(vec![
                serde_json::from_value(
                    serde_json::json!({"address":"02:10:01:10:09:18", "name":"NORDIC", "rssi":-50}),
                )
                .unwrap(),
            ]),
        );
        sh.exec("ble show 0");
        crate::session::tables().ble = previous;
        let kept = sh.listen.is_some();
        if kept {
            send_notification(&mut master);
        }
        let note = sh.notes_rx.recv_timeout(Duration::from_secs(1));
        sh.stop_listen();
        assert!(kept, "ble show silently stopped the subscription listener");
        assert!(note.unwrap().ends_with("4F 4B  \"OK\""));
    }

    #[test]
    #[cfg(unix)]
    fn an_empty_successful_scan_is_cached_and_does_not_restart_the_device() {
        let (mut sh, mut master) = listening_shell();
        crate::session::tables().ble.replace(Vec::new());
        sh.exec("ble list");
        send_notification(&mut master);
        let note = sh.notes_rx.recv_timeout(Duration::from_secs(1));
        assert!(sh.listen.is_some());
        sh.stop_listen();
        assert!(note.unwrap().ends_with("4F 4B  \"OK\""));
    }

    #[test]
    #[cfg(unix)]
    fn an_explicit_other_port_cannot_read_the_selected_nanos_cached_rows() {
        let (mut sh, _master) = listening_shell();
        crate::session::tables().ble.replace(Vec::new());
        crate::session::tables()
            .files
            .replace(vec![serde_json::json!({"path":"old-file"})]);
        sh.exec("--port /no-nano-for-session-scope-test ble list");
        assert!(sh.listen.is_none());
        assert!(!crate::session::tables().ble.is_loaded());
        assert!(!crate::session::tables().files.is_loaded());
    }

    #[test]
    #[cfg(unix)]
    fn stopping_a_leased_listener_cannot_return_serial_ownership_to_it() {
        let (mut sh, _master) = listening_shell();
        let control = Arc::clone(&sh.listen.as_ref().unwrap().control);
        let lease = control.command().unwrap();
        control.stop();
        drop(lease);
        assert!(control.command().is_err());
        sh.stop_listen();
        assert!(sh.listen.is_none());
    }

    #[test]
    #[cfg(unix)]
    fn host_commands_keep_receiving_subscribed_notifications() {
        let (mut sh, mut master) = listening_shell();
        sh.host(":");
        send_notification(&mut master);
        let note = sh.notes_rx.recv_timeout(Duration::from_secs(1));
        let active = sh.listen.is_some() && sh.label().contains("(gatt)");
        sh.stop_listen();
        assert!(active);
        assert!(note.unwrap().ends_with("4F 4B  \"OK\""));
    }

    #[test]
    #[cfg(unix)]
    fn selecting_the_current_device_keeps_its_listener_and_number() {
        let (mut sh, mut master) = listening_shell();
        let port = sh.selected.clone().unwrap();
        sh.devices.push(PortEntry {
            name: port.clone(),
            kind: "USB".into(),
            vid: None,
            pid: None,
            serial_number: None,
            manufacturer: None,
            product: None,
            device: None,
        });
        for token in ["0", "nano0", port.as_str()] {
            sh.select(Some(token));
            assert!(sh.listen.is_some());
            assert_eq!(sh.selected.as_deref(), Some(port.as_str()));
            assert_eq!(sh.label(), "nano0 (gatt)");
        }
        send_notification(&mut master);
        let note = sh.notes_rx.recv_timeout(Duration::from_secs(1));
        sh.stop_listen();
        assert!(note.unwrap().ends_with("4F 4B  \"OK\""));
    }

    #[test]
    #[cfg(unix)]
    fn listener_errors_survive_a_full_queue_and_clear_the_prompt() {
        let (mut sh, master) = listening_shell();
        for _ in 0..64 {
            sh.notes_tx.try_send("queued notification".into()).unwrap();
        }
        drop(master);
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while !sh
            .listen
            .as_ref()
            .unwrap()
            .thread
            .as_ref()
            .unwrap()
            .is_finished()
        {
            assert!(
                std::time::Instant::now() < deadline,
                "closed serial port left listener alive"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        let message = sh.reap_listen().expect("listener error was lost");
        assert!(message.contains("notification listener stopped"));
        assert!(sh.listen.is_none());
        assert!(!sh.label().contains("(gatt)"));
        assert_eq!(
            sh.reap_listen(),
            None,
            "failure should only be reported once"
        );
    }

    #[test]
    #[cfg(unix)]
    fn ble_disconnect_is_reported_and_clears_the_listening_prompt() {
        use serialport::SerialPort;
        use std::io::Read;
        let (mut sh, mut master) = listening_shell();
        master.set_timeout(Duration::from_secs(4)).unwrap();
        let peer = std::thread::spawn(move || {
            let mut header = [0; 9];
            master.read_exact(&mut header).unwrap();
            let len = u16::from_le_bytes([header[7], header[8]]) as usize;
            let mut request = vec![0; len + 2];
            master.read_exact(&mut request).unwrap();
            assert_eq!(
                &request[..2],
                &infishark::protocol::CMD_BLE_GATT_LINK.to_le_bytes()
            );
            let mut response = request[..2].to_vec();
            response.extend_from_slice(&[
                infishark::protocol::ERR_INTERNAL,
                infishark::protocol::RESP_JSON,
            ]);
            response
                .extend_from_slice(br#"{"error":"link failed","reason":"not connected","code":0}"#);
            master
                .write_all(&test_frame(
                    infishark::protocol::PKT_RESPONSE,
                    u16::from_le_bytes([header[5], header[6]]),
                    &response,
                ))
                .unwrap();
            master
        });
        let _master = peer.join().unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(1);
        while !sh
            .listen
            .as_ref()
            .unwrap()
            .thread
            .as_ref()
            .unwrap()
            .is_finished()
        {
            assert!(
                std::time::Instant::now() < deadline,
                "BLE disconnect left listener alive"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        let message = sh.reap_listen().expect("BLE disconnect was silent");
        assert!(
            message.contains("GATT disconnected; subscriptions ended"),
            "{message}"
        );
        assert!(sh.listen.is_none());
        assert!(!sh.label().contains("(gatt)"));
    }

    #[test]
    fn quoted_payload_operators_do_not_start_a_cli_pipeline() {
        for line in [
            r#"ble gatt write 5 "a|b>c<d" --format ascii"#,
            r#"ble gatt write 5 'a|b>c<d' --format ascii"#,
            r"ble gatt write 5 a\|b --format ascii",
        ] {
            assert!(!has_shell_operators(line), "{line}");
        }
        for line in [
            "ble gatt read 5 | xxd -r -p",
            "ble gatt read 5 > value.hex",
            r#"ble gatt write 5 "a|b" --format ascii > result.txt"#,
        ] {
            assert!(has_shell_operators(line), "{line}");
        }
    }

    fn command_format(cli: &Cli) -> Option<ValueFormat> {
        match &cli.command {
            Some(CliCommand::Ble {
                action:
                    BleCmd::Gatt {
                        action: GattCmd::Read { format, .. } | GattCmd::Subscribe { format, .. },
                    },
                ..
            }) => *format,
            _ => panic!("expected a value-producing GATT command"),
        }
    }

    #[test]
    fn interactive_reads_and_subscriptions_preview_text_by_default() {
        for action in ["read", "subscribe"] {
            let mut cli =
                Cli::try_parse_from(["infishark", "ble", "gatt", action, "2a19"]).unwrap();
            assert_eq!(command_format(&cli), None);
            apply_interactive_format(&mut cli);
            let format = command_format(&cli).unwrap();
            assert_eq!(format.render(b"Hi"), "48 69  \"Hi\"");
            assert_eq!(format.render(&[0, 0xff]), "00 FF");
            if action == "subscribe" {
                let mut views = NotificationViews::default();
                views.set(
                    crate::ui::GattTarget {
                        uuid: "2a19".into(),
                        handle: Some(12),
                        name: "Battery".into(),
                        row: None,
                        indicate: false,
                    },
                    format,
                    cli.json,
                );
                assert!(
                    views
                        .line(&GattNotification {
                            characteristic: "2a19".into(),
                            handle: 12,
                            is_notify: true,
                            hex: "4869".into(),
                        })
                        .ends_with("  48 69  \"Hi\"")
                );
            }
        }
    }

    #[test]
    fn interactive_defaults_preserve_explicit_views_and_json_options() {
        for action in ["read", "subscribe"] {
            for format in ["hex", "hex-spaced", "ascii", "bits", "auto"] {
                let mut cli = Cli::try_parse_from([
                    "infishark",
                    "ble",
                    "gatt",
                    action,
                    "2a19",
                    "--format",
                    format,
                ])
                .unwrap();
                let explicit = command_format(&cli);
                apply_interactive_format(&mut cli);
                assert_eq!(command_format(&cli), explicit);
            }
            for extra in [vec![], vec!["--format", "ascii"]] {
                let mut args = vec!["infishark", "--json", "ble", "gatt", action, "2a19"];
                args.extend(extra);
                let mut cli = Cli::try_parse_from(args).unwrap();
                let original = command_format(&cli);
                apply_interactive_format(&mut cli);
                assert_eq!(command_format(&cli), original);
                assert!(cli.json);
            }
        }
    }

    #[test]
    fn sig_uuid_is_shown_short() {
        assert_eq!(brief_uuid("00002A19-0000-1000-8000-00805F9B34FB"), "0x2a19");
        assert_eq!(
            brief_uuid("deadbeef-1234-5678-9abc-000000000000"),
            "deadbeef-1234-5678-9abc-000000000000"
        );
    }

    #[test]
    fn notify_line_shows_the_handle_beside_a_shared_uuid() {
        let n = GattNotification {
            characteristic: "00002a4d-0000-1000-8000-00805f9b34fb".into(),
            handle: 24,
            is_notify: true,
            hex: "a1".into(),
        };
        assert_eq!(
            notify_line(&n, ValueFormat::Hex),
            "[notify] 0x0018  0x2a4d  a1"
        );
    }
    #[test]
    fn subscription_views_distinguish_handles_update_and_remove_independently() {
        let target = |handle| crate::ui::GattTarget {
            uuid: "2a4d".into(),
            handle: Some(handle),
            name: "Report".into(),
            row: None,
            indicate: false,
        };
        let mut views = NotificationViews::default();
        views.set(target(24), ValueFormat::Ascii, false);
        views.set(target(50), ValueFormat::Bits, false);
        let mut n = GattNotification {
            characteristic: "00002A4D-0000-1000-8000-00805F9B34FB".into(),
            handle: 24,
            is_notify: true,
            hex: "41".into(),
        };
        assert!(views.line(&n).ends_with("  \"A\""));
        n.handle = 50;
        assert!(views.line(&n).ends_with("  01000001"));
        n.handle = 0;
        assert!(views.line(&n).ends_with("  41")); // ambiguous UUID: retain hex
        views.set(target(24), ValueFormat::Auto, false);
        n.handle = 24;
        assert!(views.line(&n).ends_with("  41  \"A\""));
        views.remove(&target(24));
        assert!(views.line(&n).ends_with("  41"));
        n.handle = 50;
        assert!(views.line(&n).ends_with("  01000001"));
        views.set(target(50), ValueFormat::Ascii, true);
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&views.line(&n)).unwrap(),
            serde_json::json!(n)
        );
    }

    #[test]
    fn uuid_only_subscription_matches_short_and_canonical_uuid_notifications() {
        let mut views = NotificationViews::default();
        views.set(
            crate::ui::GattTarget {
                uuid: "2a19".into(),
                handle: None,
                name: "Battery".into(),
                row: None,
                indicate: false,
            },
            ValueFormat::Auto,
            false,
        );
        let n = GattNotification {
            characteristic: "00002a19-0000-1000-8000-00805f9b34fb".into(),
            handle: 12,
            is_notify: false,
            hex: "4f4b".into(),
        };
        assert!(views.line(&n).ends_with("  4F 4B  \"OK\""));
    }

    #[test]
    fn account_status_does_not_change_device_or_peripheral_prompts() {
        let _scope = crate::session::test_scope();
        crate::session::bind(Some("/dev/fake-nano"));
        let (notes_tx, notes_rx) = sync_channel(1);
        let port = "/dev/fake-nano".to_string();
        let mut sh = Shell {
            _test_scope: None,
            devices: vec![PortEntry {
                name: port.clone(),
                kind: "USB".into(),
                vid: None,
                pid: None,
                serial_number: None,
                manufacturer: None,
                product: None,
                device: None,
            }],
            selected: Some(port),
            listen: None,
            account_status: None,
            notes_tx,
            notes_rx,
        };
        assert_eq!(sh.label(), "nano0");
        crate::session::tables().task =
            crate::session::TaskPhase::Active(crate::session::RemoteTask::Advertising);
        assert_eq!(sh.label(), "nano0 (adv)");
        let prompt = NanoPrompt(sh.label());
        assert_eq!(prompt.render_prompt_left(), "nano0 (adv)");
        assert_eq!(
            prompt.render_prompt_indicator(PromptEditMode::Default),
            "> "
        );
        sh.selected = None;
        crate::session::tables().task = crate::session::TaskPhase::Idle;
        assert_eq!(sh.label(), "infishark");
    }

    #[test]
    fn quit_lines() {
        assert!(is_quit("exit"));
        assert!(is_quit("quit"));
        assert!(is_quit(":q"));
        assert!(is_quit(":q!"));
        assert!(!is_quit(":wq"));
        assert!(!is_quit("q"));
        assert!(!is_quit("exit now"));
    }

    #[test]
    fn bang_strips_once() {
        assert_eq!(host_command("ls"), None);
        assert_eq!(host_command("!ls"), Some("ls"));
        assert_eq!(host_command("! ls -la"), Some("ls -la"));
        assert_eq!(host_command("!"), Some(""));
        assert_eq!(host_command("!   "), Some(""));
        assert_eq!(host_command("wifi !scan"), None);
    }

    #[test]
    fn cd_plan_cases() {
        assert!(matches!(cd_plan("ls"), CdPlan::NotCd));
        assert!(matches!(cd_plan("cd"), CdPlan::Home));
        assert!(matches!(cd_plan("cd /tmp"), CdPlan::Path(p) if p == "/tmp"));
        assert!(matches!(cd_plan("cd \"a b\""), CdPlan::Path(p) if p == "a b"));
        assert!(matches!(cd_plan("cd foo && ls"), CdPlan::RunShell));
        assert!(matches!(cd_plan("cd ~/x"), CdPlan::Path(p) if p == "~/x"));
        assert!(matches!(cd_plan("cd ~root"), CdPlan::RunShell));
        assert!(matches!(cd_plan("cd \"unclosed"), CdPlan::RunShell));
    }
}
