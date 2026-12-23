mod acme;
mod backup;
mod apply;
mod confgen;
mod ddns;
mod devices;
mod diag;
mod qr;
mod renumber;
mod syslog;
mod dot;
mod tables;
mod totp;
mod traffic;
mod usage;
mod updates;
mod dnsq;
mod console;
mod countries;
mod firmware;
mod dnswatch;
mod gwmon;
mod history;
mod logs;
mod model;
mod notify;
mod packages;
mod pfsense;
mod schedules;
mod sqm;
mod pd;
mod power;
mod swap;
mod sysinfo;
mod tailscale;
mod web;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use model::Config;
use std::path::{Path, PathBuf};

#[derive(Parser)]
#[command(name = "vsfw", version = env!("VSFW_VERSION"), about = "Firewall and router manager for Debian")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Convert a pfSense config.xml into a vsfw config (report on stderr).
    Import {
        xml: PathBuf,
        /// Map a pfSense network card to a Linux device, e.g. --map vtnet0=ens19. Repeatable.
        #[arg(long = "map", value_name = "PF=LINUX")]
        maps: Vec<String>,
        /// Write the config here instead of stdout.
        #[arg(short, long)]
        out: Option<PathBuf>,
    },
    /// Generate the system files for a config into a directory (nothing is applied).
    Generate {
        #[arg(short, long, default_value = "/etc/vsfw/config.toml")]
        config: PathBuf,
        #[arg(short, long)]
        out: PathBuf,
    },
    /// Set a user's password, read from stdin. Creates the user if needed.
    /// Console menu for recovery: interfaces, addresses, passwords, restore, apply. Needs root.
    /// The start-up screen (vsfw-splash@.service): the banner and a "Starting" line,
    /// until the boot is finished.
    Splash,
    Console {
        #[arg(short, long, default_value = "/etc/vsfw/config.toml")]
        config: PathBuf,
        #[arg(long, default_value = "/var/lib/vsfw")]
        state: PathBuf,
        #[arg(long, default_value = apply::DEFAULT_DIR)]
        apply_dir: PathBuf,
    },
    /// Set a user's password (asked twice without echo on a terminal, else one line from stdin).
    Passwd {
        #[arg(short, long, default_value = "/etc/vsfw/config.toml")]
        config: PathBuf,
        user: String,
        /// Where the configuration history is kept.
        #[arg(long, default_value = "/var/lib/vsfw")]
        state: PathBuf,
    },
    /// Install staged files and activate them; rolls back unless confirmed in time. Needs root.
    Apply {
        /// The configuration to generate the system files from.
        #[arg(short, long, default_value = "/etc/vsfw/config.toml")]
        config: PathBuf,
        #[arg(long, default_value = apply::DEFAULT_DIR)]
        dir: PathBuf,
        #[arg(long, default_value_t = 120)]
        confirm_secs: u64,
    },
    /// Keep the change waiting for confirmation. Needs root.
    Confirm {
        #[arg(long, default_value = apply::DEFAULT_DIR)]
        dir: PathBuf,
    },
    /// Undo the change waiting for confirmation. Needs root.
    Rollback {
        #[arg(long, default_value = apply::DEFAULT_DIR)]
        dir: PathBuf,
    },
    /// Keep the upstream DNS servers current (the vsfw-dnswatch service). Needs root.
    DnsWatch {
        #[arg(long, default_value = dnswatch::POLICY)]
        policy: PathBuf,
        /// Run once and exit.
        #[arg(long)]
        once: bool,
    },
    /// Print the last entries of a log (firewall, dhcp, ddns, upnp, network, services, auth, system). Needs root.
    Logs {
        source: String,
        #[arg(long, default_value_t = 200)]
        lines: usize,
        /// Only entries containing this text (case ignored).
        #[arg(long, default_value = "")]
        filter: String,
    },
    /// Keep the Dynamic DNS records current (the vsfw-ddns service). Needs root.
    Ddns {
        #[arg(long, default_value = "/etc/vsfw/generated/ddns.json")]
        policy: PathBuf,
        /// Check and update once, then exit (fails when a record was not updated).
        #[arg(long)]
        once: bool,
    },
    /// Send logs to remote syslog servers (the vsfw-syslog service). Needs root.
    SyslogForward {
        #[arg(long, default_value = syslog::POLICY)]
        policy: PathBuf,
    },
    /// Forward DNS over TLS for the DNS forwarder (vsfw-dot).
    Dot {
        #[arg(long, default_value = dot::LISTEN)]
        listen: String,
        /// Servers, each "address" or "address#certificate name".
        #[arg(required = true)]
        servers: Vec<String>,
    },
    /// Download URL table and GeoIP alias lists when due and load them (vsfw-tables). Needs root.
    Tables {
        #[arg(long, default_value = tables::POLICY)]
        policy: PathBuf,
        /// Download every list now.
        #[arg(long)]
        refresh: bool,
    },
    /// Turn scheduled firewall rules on or off for the current time (vsfw-schedules). Needs root.
    Schedules {
        #[arg(long, default_value = schedules::POLICY)]
        policy: PathBuf,
    },
    /// Send notifications for journal events (the vsfw-notify service).
    Notify {
        #[arg(long, default_value = notify::POLICY)]
        policy: PathBuf,
    },
    /// Optional packages (System > Packages): install NAME, remove NAME, start-install NAME,
    /// start-remove NAME (in the vsfw-packages unit), log. Needs root.
    Packages {
        action: String,
        name: Option<String>,
    },
    /// Diagnostics > Throughput: `server --device DEV --secs N` waits for one iperf3 test on a
    /// LAN interface, with port 5201 open there meanwhile. Needs root.
    Throughput {
        action: String,
        #[arg(long)]
        device: String,
        #[arg(long, default_value_t = 120)]
        secs: u64,
        #[arg(short, long, default_value = "/etc/vsfw/config.toml")]
        config: PathBuf,
    },
    /// Firewall > Traffic Shaper: `counters` prints the priority rules' and limits'
    /// counters as JSON. Needs root.
    Qos { action: String },
    /// Set up CAKE queueing on the WAN links (the vsfw-sqm service), or remove it. Needs root.
    Sqm {
        #[arg(long, default_value = sqm::POLICY)]
        policy: PathBuf,
        #[arg(long)]
        stop: bool,
    },
    /// Updates: Debian packages, and vsfw from its GitHub releases. Actions: check (package lists and the
    /// latest release), install [--security] [--reboot] (a newer release too, unless --security), start
    /// (install in the background), log, reboot. Needs root.
    Updates {
        action: String,
        #[arg(long)]
        security: bool,
        #[arg(long)]
        reboot: bool,
        #[arg(long, default_value = "/var/lib/vsfw/apply")]
        apply_dir: PathBuf,
    },
    /// Power: entries (the boot loader's entries, JSON), reboot, poweroff, reboot-entry ID,
    /// reboot-firmware. Needs root.
    Power { action: String, id: Option<String> },
    /// One delegated /64 per network (vsfw-pd.service): run, or release (give every
    /// prefix back). Needs root.
    Pd { action: String },
    /// Compressed swap in memory (zram): start, stop (vsfw-swap.service). Needs root.
    Swap { action: String },
    /// Tailscale: install, start-install, configure (vsfw-tailscale service), login [--key-stdin], logout, status, install-log. Needs root.
    Tailscale {
        action: String,
        #[arg(long, default_value = tailscale::POLICY)]
        policy: PathBuf,
        /// login: read an auth key from standard input. Without it, a sign-in by link starts.
        #[arg(long)]
        key_stdin: bool,
    },
    /// Full backups. Needs root. Actions: run (make one and copy it to the destinations;
    /// the vsfw-backup service), create (make one, no copies), restore (--file F or --name N,
    /// the passphrase on standard input), copy --dest D --name N, test --dest D, ssh-key,
    /// known-hosts, install-smb, verify (--file or --name; decrypt and list, change nothing).
    Backup {
        action: String,
        #[arg(short, long, default_value = "/etc/vsfw/config.toml")]
        config: PathBuf,
        #[arg(long, default_value = "/var/lib/vsfw")]
        state: PathBuf,
        /// A destination's name.
        #[arg(long)]
        dest: Option<String>,
        /// A backup file to restore.
        #[arg(long)]
        file: Option<PathBuf>,
        /// A backup on the firewall (/var/lib/vsfw/backups), by name.
        #[arg(long)]
        name: Option<String>,
        /// Who restores (recorded in the history).
        #[arg(long, default_value = "root")]
        user: String,
    },
    /// Per-client usage: "watch" (the vsfw-usage service) or "collect" (once, and print
    /// the last hour). Needs root.
    Usage {
        action: String,
        #[arg(long, default_value = usage::USAGE_FILE)]
        file: PathBuf,
        /// The configuration (the local networks, for the device history).
        #[arg(short, long, default_value = "/etc/vsfw/config.toml")]
        config: PathBuf,
    },
    /// Monitor the WAN gateways (the vsfw-gwmon service).
    Gwmon {
        #[arg(long, default_value = gwmon::POLICY)]
        policy: PathBuf,
    },
    /// Start, stop or restart one of the firewall's services. Needs root.
    Service { action: String, unit: String },
    /// Capture packets; prints a pcap file as base64. Needs root.
    Capture {
        #[arg(long)]
        device: String,
        #[arg(long, default_value_t = 100)]
        count: u32,
        #[arg(long, default_value_t = 10)]
        seconds: u64,
        #[arg(long, default_value = "")]
        filter: String,
    },
    /// The connection state table: list, or flush (reset). Needs root.
    States {
        /// list | flush
        action: String,
        #[arg(long, default_value = "")]
        filter: String,
        #[arg(long, default_value_t = 2000)]
        limit: usize,
    },
    /// Run the web UI.
    Serve {
        #[arg(short, long, default_value = "/etc/vsfw/config.toml")]
        config: PathBuf,
        #[arg(long, default_value = "/var/lib/vsfw")]
        state: PathBuf,
        /// Address to listen on; default is all addresses on the configured web UI port.
        #[arg(long)]
        listen: Option<String>,
        /// Development only: plain HTTP, and only on a loopback address.
        #[arg(long)]
        dev_http: bool,
        /// Where live apply keeps its state.
        #[arg(long, default_value = apply::DEFAULT_DIR)]
        apply_dir: PathBuf,
    },
}

/// Where the installed vsfw program lives (used in generated service units).
pub const VSFW_BIN: &str = "/usr/sbin/vsfw";

fn main() -> Result<()> {
    match Cli::parse().cmd {
        Cmd::Import { xml, maps, out } => cmd_import(&xml, maps, out),
        Cmd::Generate { config, out } => cmd_generate(&config, &out),
        Cmd::Splash => console::splash(),
        Cmd::Console { config, state, apply_dir } => console::run_menu(&config, &state, &apply_dir),
        Cmd::Passwd { config, user, state } => cmd_passwd(&config, &user, &state),
        Cmd::Apply { config, dir, confirm_secs } => apply::apply_config(&config, &dir, confirm_secs),
        Cmd::Confirm { dir } => apply::confirm(&dir),
        Cmd::DnsWatch { policy, once } => {
            if once { dnswatch::sync(&policy) } else { dnswatch::watch(&policy, 15) }
        }
        Cmd::Rollback { dir } => apply::rollback(&dir),
        Cmd::Gwmon { policy } => gwmon::run(&policy),
        Cmd::Usage { action, file, config } => match action.as_str() {
            "watch" => usage::watch(&file, &config),
            "collect" => usage::collect_once(&file),
            a => anyhow::bail!("unknown usage action '{a}' (watch, collect)"),
        },
        Cmd::Backup { action, config, state, dest, file, name, user } => cmd_backup(&action, &config, &state, dest.as_deref(), file.as_deref(), name.as_deref(), &user),
        Cmd::Tailscale { action, policy, key_stdin } => match action.as_str() {
            "install" => tailscale::install(),
            "start-install" => tailscale::start_install(),
            "configure" => tailscale::configure(&policy),
            "login" => tailscale::login(key_stdin, &policy),
            "logout" => tailscale::logout(),
            "status" => {
                print!("{}", tailscale::status_json());
                Ok(())
            }
            "install-log" => {
                print!("{}", updates::unit_run_log(tailscale::INSTALL_UNIT, 400));
                Ok(())
            }
            _ => anyhow::bail!("unknown action '{action}' (install, start-install, configure, login, logout, status or install-log)"),
        },
        Cmd::Updates { action, security, reboot, apply_dir } => match action.as_str() {
            "check" => updates::check(),
            // The release only (no package lists): started by the web pages when due.
            "check-release" => updates::check_release().map(|_| ()),
            "install" => updates::install(security, reboot, &apply_dir),
            // The newest vsfw release only, without Debian's updates.
            "install-vsfw" => updates::install_vsfw(&apply_dir),
            "start" => updates::start_now("install"),
            "start-vsfw" => updates::start_now("install-vsfw"),
            // The latest "Install now" run, for the web interface (the journal needs root).
            "log" => {
                print!("{}", updates::last_run_log(400));
                Ok(())
            }
            "reboot" => {
                std::process::Command::new("systemctl").arg("reboot").status()?;
                Ok(())
            }
            _ => anyhow::bail!("unknown action '{action}' (check, check-release, install, install-vsfw, start, start-vsfw, log or reboot)"),
        },
        Cmd::Power { action, id } => power::run(&action, id.as_deref()),
        Cmd::Pd { action } => match action.as_str() {
            "run" => pd::run(),
            "release" => pd::release(),
            _ => anyhow::bail!("unknown action '{action}' (run or release)"),
        },
        Cmd::Swap { action } => match action.as_str() {
            "start" => swap::start(),
            "stop" => swap::stop(),
            _ => anyhow::bail!("unknown action '{action}' (start or stop)"),
        },
        Cmd::Packages { action, name } => {
            let name = name.unwrap_or_default();
            match action.as_str() {
                "install" | "remove" => packages::change(&action, &name),
                "start-install" => packages::start("install", &name),
                "start-remove" => packages::start("remove", &name),
                "log" => {
                    print!("{}", updates::unit_run_log(packages::UNIT, 400));
                    Ok(())
                }
                _ => anyhow::bail!("unknown action '{action}' (install, remove, start-install, start-remove or log)"),
            }
        }
        Cmd::Throughput { action, device, secs, config } => match action.as_str() {
            "server" => diag::throughput_server(&config, &device, secs),
            _ => anyhow::bail!("unknown action '{action}' (server)"),
        },
        Cmd::Qos { action } => match action.as_str() {
            "counters" => sqm::counters(),
            _ => anyhow::bail!("unknown action '{action}' (counters)"),
        },
        Cmd::Sqm { policy, stop } => {
            if stop { sqm::stop() } else { sqm::start(&policy) }
        }
        Cmd::SyslogForward { policy } => syslog::run(&policy),
        Cmd::Notify { policy } => notify::run(&policy),
        Cmd::Schedules { policy } => schedules::run(&policy),
        Cmd::Tables { policy, refresh } => tables::run(&policy, refresh),
        Cmd::Dot { listen, servers } => dot::run(&listen, &servers),
        Cmd::Ddns { policy, once } => ddns::run(&policy, once),
        Cmd::Service { action, unit } => diag::service(&action, &unit),
        Cmd::Capture { device, count, seconds, filter } => diag::capture(&device, count, seconds, &filter),
        Cmd::States { action, filter, limit } => match action.as_str() {
            "list" => diag::states_list(&filter, limit),
            "flush" => diag::states_flush(),
            _ => anyhow::bail!("unknown action '{action}' (list or flush)"),
        },
        Cmd::Logs { source, lines, filter } => {
            print!("{}", logs::read(&source, lines, &filter)?);
            Ok(())
        }
        Cmd::Serve { config, state, listen, dev_http, apply_dir } => {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()?;
            rt.block_on(web::serve(config, state, listen, dev_http, apply_dir))
        }
    }
}

fn cmd_import(xml: &Path, maps: Vec<String>, out: Option<PathBuf>) -> Result<()> {
    let text = std::fs::read_to_string(xml).with_context(|| format!("reading {}", xml.display()))?;
    let mut nic_map = vec![];
    for m in maps {
        let (a, b) = m.split_once('=').with_context(|| format!("--map {m}: expected PF=LINUX, e.g. vtnet0=ens19"))?;
        nic_map.push((a.to_string(), b.to_string()));
    }
    if nic_map.is_empty() {
        for n in pfsense::nics(&text)? {
            eprintln!("note: pfSense card {} ({}) isn't mapped; use --map {}=<linux device>", n.name, n.used_by.join(", "), n.name);
        }
    }
    let (cfg, notes) = pfsense::import(&text, &pfsense::ImportOptions { nic_map })?;
    for n in &notes {
        eprintln!("[{:?}] {}: {}", n.level, n.area, n.msg);
    }
    let problems = model::validate(&cfg);
    for p in &problems {
        eprintln!("[Invalid] {p}");
    }
    match out {
        Some(p) => {
            cfg.save(&p)?;
            eprintln!("Wrote {}", p.display());
        }
        None => print!("{}", cfg.to_toml()?),
    }
    Ok(())
}

fn cmd_generate(config: &Path, out: &Path) -> Result<()> {
    let cfg = Config::load(config)?;
    let files = match confgen::generate(&cfg) {
        Ok(f) => f,
        Err(errs) => {
            for e in errs {
                eprintln!("error: {e}");
            }
            bail!("config is invalid; nothing generated");
        }
    };
    for f in files {
        let dest = out.join(f.path.trim_start_matches('/'));
        write_file(&dest, &f.content, f.mode)?;
        println!("{}", dest.display());
    }
    Ok(())
}

fn cmd_passwd(config: &Path, user: &str, state: &Path) -> Result<()> {
    let mut cfg = if config.exists() { Config::load(config)? } else { Config::default() };
    use std::io::IsTerminal;
    // On a terminal: asked twice without echo. Otherwise one line from stdin, for scripts.
    let line = if std::io::stdin().is_terminal() {
        let a = console::secret("New password: ").unwrap_or_default();
        let b = console::secret("Repeat the password: ").unwrap_or_default();
        if a != b {
            bail!("the passwords do not match");
        }
        a
    } else {
        let mut l = String::new();
        std::io::stdin().read_line(&mut l)?;
        l
    };
    let pw = line.trim_end_matches(['\n', '\r']);
    if pw.len() < 8 {
        bail!("password must be at least 8 characters");
    }
    let hash = bcrypt::hash(pw, 10)?;
    match cfg.users.iter_mut().find(|u| u.name == user) {
        Some(u) => u.bcrypt_hash = hash,
        None => cfg.users.push(model::User { name: user.into(), bcrypt_hash: hash, ..Default::default() }),
    }
    cfg.save(config)?;
    if let Err(e) = history::record(state, &cfg.to_toml().unwrap_or_default(), "console", &format!("Password of {user} set")) {
        eprintln!("Recording the change in the history failed: {e:#}");
    }
    eprintln!("Password set for '{user}'.");
    // The web interface keeps the configuration in memory: without a restart it would
    // not know the new password, and its next save would undo it.
    let restarted = console::is_root()
        && std::process::Command::new("systemctl").args(["try-restart", "vsfw.service"]).status().is_ok_and(|s| s.success());
    if restarted {
        eprintln!("The web interface was restarted to use it.");
    } else {
        eprintln!("Restart the web interface to use it: sudo systemctl restart vsfw");
    }
    Ok(())
}

fn cmd_backup(action: &str, config: &Path, state: &Path, dest: Option<&str>, file: Option<&Path>, name: Option<&str>, user: &str) -> Result<()> {
    // Through sudo (the web interface), only the firewall's own files: a restore writes there.
    if std::env::var_os("SUDO_USER").is_some() && (config != Path::new("/etc/vsfw/config.toml") || state != Path::new("/var/lib/vsfw")) {
        anyhow::bail!("--config and --state cannot be changed through sudo");
    }
    let load = || model::Config::load(config);
    let find_dest = |c: &model::Config| -> Result<model::BackupDest> {
        let d = dest.context("--dest is required")?;
        c.backup.destinations.iter().find(|x| x.name == d).cloned().with_context(|| format!("no destination named '{d}'"))
    };
    match action {
        "run" => backup::run(config, dest),
        "create" => {
            println!("{}", backup::create(&load()?)?.display());
            Ok(())
        }
        "restore" => {
            let path = match (file, name) {
                (Some(f), _) => f.to_path_buf(),
                (None, Some(n)) => backup::local_path(n).with_context(|| format!("no backup named {n}"))?,
                _ => anyhow::bail!("--file or --name is required"),
            };
            let data = std::fs::read(&path).with_context(|| format!("reading {}", path.display()))?;
            let mut pass = String::new();
            std::io::Read::read_to_string(&mut std::io::Read::take(std::io::stdin(), 4096), &mut pass)?;
            for line in backup::restore(&data, pass.trim_end_matches(['\r', '\n']), config, state, user)? {
                println!("{line}");
            }
            Ok(())
        }
        "copy" => {
            let c = load()?;
            let d = find_dest(&c)?;
            let n = name.context("--name is required")?;
            let p = backup::local_path(n).with_context(|| format!("no backup named {n}"))?;
            let note = backup::copy_to(&c, &d, &p)?;
            println!("Copied to {}{note}.", d.name);
            Ok(())
        }
        "test" => {
            let c = load()?;
            println!("{}", backup::test(&c, &find_dest(&c)?)?);
            Ok(())
        }
        "ssh-key" => {
            println!("{}", backup::ssh_public_key()?);
            Ok(())
        }
        "known-hosts" => {
            print!("{}", backup::known_hosts());
            Ok(())
        }
        "install-smb" => backup::install_smb(),
        "verify" => {
            let path = match (file, name) {
                (Some(f), _) => f.to_path_buf(),
                (None, Some(n)) => backup::local_path(n).with_context(|| format!("no backup named {n}"))?,
                _ => anyhow::bail!("--file or --name is required"),
            };
            let data = std::fs::read(&path).with_context(|| format!("reading {}", path.display()))?;
            let mut pass = String::new();
            std::io::Read::read_to_string(&mut std::io::Read::take(std::io::stdin(), 4096), &mut pass)?;
            let (m, tmp) = backup::unpack(&data, pass.trim_end_matches(['\r', '\n']))?;
            let _ = std::fs::remove_dir_all(tmp);
            println!("Backup of {} made {} UTC by vsfw {}. Holds:", m.hostname, backup::stamp(m.created), m.vsfw);
            for f in m.files {
                println!("  /{f}");
            }
            Ok(())
        }
        _ => anyhow::bail!("unknown action '{action}'"),
    }
}

pub fn write_file(path: &Path, content: &str, mode: u32) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    if let Some(d) = path.parent() {
        std::fs::create_dir_all(d)?;
    }
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(mode)
        .open(path)
        .with_context(|| format!("writing {}", path.display()))?;
    f.write_all(content.as_bytes())?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
    Ok(())
}
