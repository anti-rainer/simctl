//! `simctl` — Ultra-lightweight Rust Axum eSIM (SGP.22), SMS, Wi-Fi & VoLTE/VoWiFi
//! management panel tailored for 24MB-RAM ZTE U10S pocket hotspots.

mod api;
mod at;
mod calls;
mod carrier;
mod config;
mod country;
mod demo;
mod device_state;
mod e911;
mod egress;
mod euicc;
mod http_client;
mod ims;
mod lan;
mod notify;
mod proxy;
mod sms;
mod subscription;
mod system;
mod wifi;

use config::{AppState, Config};
use std::net::SocketAddr;
use tokio::net::TcpListener;

/// Workaround for ZTE U10S custom Linux 3.4.110-rt140 kernel:
/// Syscall 384 (SYS_getrandom on Linux 3.17+) returns 0 instead of -ENOSYS,
/// causing Rust std / getrandom loops to spin forever at 100% CPU.
/// When linked with `-C link-arg=--wrap=syscall`, convert `0` on non-empty
/// getrandom into `-1` + `ENOSYS` so callers fall back cleanly to `/dev/urandom`.
#[cfg(all(
    target_os = "linux",
    target_arch = "arm",
    feature = "u10s-wrap-syscall"
))]
mod u10s_syscall_fix {
    extern "C" {
        fn __real_syscall(
            num: libc::c_long,
            a1: libc::c_long,
            a2: libc::c_long,
            a3: libc::c_long,
            a4: libc::c_long,
            a5: libc::c_long,
            a6: libc::c_long,
        ) -> libc::c_long;
    }

    #[no_mangle]
    pub unsafe extern "C" fn __wrap_syscall(
        num: libc::c_long,
        a1: libc::c_long,
        a2: libc::c_long,
        a3: libc::c_long,
        a4: libc::c_long,
        a5: libc::c_long,
        a6: libc::c_long,
    ) -> libc::c_long {
        if num == 384 {
            // Probe with a real 1-byte buffer if caller passed len=0 (as getrandom v0.2 does
            // during its feature-detection probe) so Linux 3.4's bogus 0 return is caught!
            if a2 == 0 {
                let mut probe = 0u8;
                let pr = __real_syscall(
                    384,
                    &mut probe as *mut u8 as libc::c_long,
                    1,
                    1, // GRND_NONBLOCK
                    0,
                    0,
                    0,
                );
                if pr <= 0 {
                    *libc::__errno_location() = libc::ENOSYS;
                    return -1;
                }
                return 0;
            }
            let r = __real_syscall(num, a1, a2, a3, a4, a5, a6);
            if r == 0 && a2 > 0 {
                *libc::__errno_location() = libc::ENOSYS;
                return -1;
            }
            return r;
        }
        __real_syscall(num, a1, a2, a3, a4, a5, a6)
    }
}

fn parse_args() -> (Config, bool) {
    let mut cfg = Config::default();
    let mut daemon = false;
    let args: Vec<String> = std::env::args().collect();
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" => {
                println!(
                    "simctl v{}\n\
                     Usage: simctl [options]\n\
                       --listen <addr:port>   Bind address (default: 0.0.0.0:8088, LAN only)\n\
                       --at <dev>             AT rpmsg/serial device for simctl (default: /dev/rpm2)\n\
                       --ims-at <dev>         AT device for u10s-ims engine (default: /dev/rpm1)\n\
                       --ims-bin <path>       Path to u10s-ims binary (default: /zfota/u10s-ims)\n\
                       --daemon               Fork to background (POSIX)\n\
                       --demo                 Run with interactive mock hardware state\n\
                       --state-dir <dir>      Override writable state directory (default: /mnt/userdata)\n",
                    env!("CARGO_PKG_VERSION")
                );
                std::process::exit(0);
            }
            "--listen" if i + 1 < args.len() => {
                i += 1;
                cfg.listen = args[i].clone();
            }
            "--at" if i + 1 < args.len() => {
                i += 1;
                cfg.at_dev = args[i].clone();
            }
            "--ims-at" if i + 1 < args.len() => {
                i += 1;
                cfg.ims_at_dev = args[i].clone();
            }
            "--ims-bin" if i + 1 < args.len() => {
                i += 1;
                cfg.ims_bin = args[i].clone();
            }
            "--daemon" => {
                daemon = true;
            }
            "--demo" => {
                cfg.demo = true;
            }
            "--state-dir" if i + 1 < args.len() => {
                i += 1;
                apply_state_dir(&mut cfg, &args[i]);
            }
            _ => {}
        }
        i += 1;
    }
    if cfg.demo {
        // Keep local demo self-contained: never touch device paths on the host.
        apply_state_dir(&mut cfg, "/tmp/simctl-demo");
    }
    (cfg, daemon)
}

fn apply_state_dir(cfg: &mut Config, base: &str) {
    let base = base.trim_end_matches('/');
    cfg.ims_status_path = format!("{base}/vowifi_status.json");
    cfg.ims_log_path = format!("{base}/u10s-ims.log");
    cfg.ims_sms_log_path = format!("{base}/vowifi_sms.log");
    cfg.ims_outbox_path = format!("{base}/u10s-ims.outbox");
    cfg.ims_config_path = format!("{base}/simctl_ims.json");
    cfg.call_log_path = format!("{base}/simctl_calls.log");
    cfg.calls_state_path = format!("{base}/simctl_calls_state.json");
    cfg.notify_config_path = format!("{base}/simctl_notify.json");
    cfg.device_state_path = format!("{base}/simctl_device.json");
    cfg.proxy_config_path = format!("{base}/simctl_proxy.json");
    cfg.sms_state_path = format!("{base}/simctl_sms_state.json");
    cfg.repeater_config_path = format!("{base}/simctl_repeater.json");
    cfg.sent_sms_log_path = format!("{base}/simctl_sent.log");
    let _ = std::fs::create_dir_all(base);
}

#[cfg(unix)]
fn daemonize() {
    unsafe {
        let pid = libc::fork();
        if pid > 0 {
            libc::_exit(0);
        }
        if pid == 0 {
            libc::setsid();
            libc::signal(libc::SIGHUP, libc::SIG_IGN);
            let devnull = libc::open(c"/dev/null".as_ptr(), libc::O_RDONLY);
            if devnull >= 0 {
                libc::dup2(devnull, 0);
                if devnull > 2 {
                    libc::close(devnull);
                }
            }
        }
    }
}

// Parse CLI flags first, then start a single-threaded Tokio runtime for 24MB RAM ZTE U10S.
fn main() {
    let (cfg, daemon) = parse_args();
    #[cfg(unix)]
    if daemon {
        daemonize();
    }
    #[cfg(not(unix))]
    let _ = daemon;

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("failed to build tokio current_thread runtime");
    rt.block_on(run_server(cfg));
}

async fn run_server(cfg: Config) {
    let listen = cfg.listen.clone();
    let demo = cfg.demo;
    let at_dev = cfg.at_dev.clone();

    let state = AppState::new(cfg);
    notify::spawn_runtime(state.cfg.clone());
    if !demo {
        proxy::reconcile_local(&state.local_proxy, &proxy::load_config(&state.cfg)).await;
        let cfg_rep = state.cfg.clone();
        tokio::spawn(async move {
            let rcfg = wifi::load_repeater_config(&cfg_rep);
            if !rcfg.enabled || rcfg.ssid.trim().is_empty() {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_secs(4)).await;
            for attempt in 1..=6 {
                if wifi::get_repeater_status(&cfg_rep).connected {
                    return;
                }
                let cfg_try = cfg_rep.clone();
                let result = tokio::task::spawn_blocking(move || {
                    let current = wifi::load_repeater_config(&cfg_try);
                    if !current.enabled || current.ssid.trim().is_empty() {
                        return Ok(wifi::get_repeater_status(&cfg_try));
                    }
                    wifi::connect_repeater(&cfg_try, &current)
                })
                .await;
                match result {
                    Ok(Ok(st)) if st.connected => {
                        eprintln!("[simctl repeater] auto-connect succeeded: {}", st.ip);
                        return;
                    }
                    Ok(Ok(_)) => eprintln!(
                        "[simctl repeater] auto-connect attempt {} not connected yet",
                        attempt
                    ),
                    Ok(Err(e)) => eprintln!(
                        "[simctl repeater] auto-connect attempt {} failed: {}",
                        attempt, e
                    ),
                    Err(e) => eprintln!("[simctl repeater] auto-connect task error: {}", e),
                }
                tokio::time::sleep(std::time::Duration::from_secs(6)).await;
            }
        });

        // AP watchdog: boot-time STA association and channel switches can kill
        // hostapd; keep the hotspot process alive and on the STA channel.
        let cfg_ap = state.cfg.clone();
        let _ = std::thread::Builder::new()
            .name("ap-watch".into())
            .stack_size(256 * 1024)
            .spawn(move || {
                std::thread::sleep(std::time::Duration::from_secs(2));
                loop {
                    wifi::ensure_ap_running(&cfg_ap);
                    wifi::ensure_ipv6_passthrough(&cfg_ap);
                    std::thread::sleep(std::time::Duration::from_secs(10));
                }
            });

        // IMS supervisor: bring the daemon back if it exits while its mode is enabled.
        let cfg_ims = state.cfg.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(tokio::time::Duration::from_secs(10)).await;
                let cfg_try = cfg_ims.clone();
                let _ = tokio::task::spawn_blocking(move || ims::ensure_running(&cfg_try)).await;
            }
        });

        // Re-apply persisted flight/data state after the modem AT channel is up.
        let cfg_dev = state.cfg.clone();
        let at_dev_state = state.at.clone();
        tokio::spawn(async move {
            tokio::time::sleep(tokio::time::Duration::from_secs(7)).await;
            let cfg_apply = cfg_dev.clone();
            let at_apply = at_dev_state.clone();
            let _ = tokio::task::spawn_blocking(move || {
                if let Err(e) = device_state::apply_at_startup(&at_apply, &cfg_apply) {
                    eprintln!("[simctl device] apply persisted mode failed: {}", e);
                }
            })
            .await;
        });

        // Carrier repository refresh: resolve the SIM's carrier profile at boot
        // and apply it to a running engine when the selected profile changes.
        let cfg_carrier = state.cfg.clone();
        let at_carrier = state.at.clone();
        tokio::spawn(async move {
            tokio::time::sleep(tokio::time::Duration::from_secs(12)).await;
            let cfg_id = cfg_carrier.clone();
            let at_id = at_carrier.clone();
            let identity =
                match tokio::task::spawn_blocking(move || carrier::read_identity(&at_id, &cfg_id))
                    .await
                {
                    Ok(identity) => identity,
                    Err(_) => return,
                };
            if identity.imsi.len() < 5 {
                return;
            }
            let before = carrier::load_resolution(&cfg_carrier);
            match carrier::refresh(&cfg_carrier, &identity).await {
                Ok(res) => {
                    let changed = before
                        .as_ref()
                        .map(|b| {
                            b.profile_id != res.profile_id
                                || b.epdg != res.epdg
                                || b.mnc != res.mnc
                                || b.apn != res.apn
                                || b.imsi_override != res.imsi_override
                        })
                        .unwrap_or(true);
                    eprintln!(
                        "[simctl carrier] {} {} via {} -> {}",
                        res.plmn, res.profile_id, res.fetched_via, res.epdg
                    );
                    if changed {
                        let cfg_apply = cfg_carrier.clone();
                        let _ = tokio::task::spawn_blocking(move || {
                            let ic = ims::load_config(&cfg_apply);
                            if ic.mode != "off" && ims::read_status(&cfg_apply).running {
                                let _ = ims::apply_and_restart(&cfg_apply, &ic);
                            }
                        })
                        .await;
                    }
                }
                Err(e) => eprintln!("[simctl carrier] refresh failed: {}", e),
            }
        });
    }
    let app = api::router(state);

    let listener = TcpListener::bind(&listen)
        .await
        .unwrap_or_else(|e| panic!("Failed to bind {}: {}", listen, e));

    eprintln!(
        "[simctl] listening on http://{} (mode={}, at={}, LAN only)",
        listen,
        if demo { "demo" } else { "u10s" },
        at_dev
    );

    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await
    .expect("server error");
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}
