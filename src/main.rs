//! `simctl` — Ultra-lightweight Rust Axum eSIM (SGP.22), SMS, Wi-Fi & VoLTE/VoWiFi
//! management panel tailored for 24MB-RAM ZTE U10S pocket hotspots.

mod api;
mod at;
mod config;
mod demo;
mod euicc;
mod ims;
mod notify;
mod sms;
mod system;
mod wifi;

use config::{AppState, Config};
use tokio::net::TcpListener;

/// Workaround for ZTE U10S custom Linux 3.4.110-rt140 kernel:
/// Syscall 384 (SYS_getrandom on Linux 3.17+) returns 0 instead of -ENOSYS,
/// causing Rust std / getrandom loops to spin forever at 100% CPU.
/// When linked with `-C link-arg=--wrap=syscall`, convert `0` on non-empty
/// getrandom into `-1` + `ENOSYS` so callers fall back cleanly to `/dev/urandom`.
#[cfg(all(target_os = "linux", target_arch = "arm", feature = "u10s-wrap-syscall"))]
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
                       --listen <addr:port>   Bind address (default: 0.0.0.0:9090)\n\
                       --at <dev>             AT rpmsg/serial device for simctl (default: /dev/rpm2)\n\
                       --ims-at <dev>         AT device for u10s-ims engine (default: /dev/rpm1)\n\
                       --ims-bin <path>       Path to u10s-ims binary (default: /zfota/u10s-ims)\n\
                       --daemon               Fork to background (POSIX)\n\
                       --demo                 Run with interactive mock hardware state\n",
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
            _ => {}
        }
        i += 1;
    }
    (cfg, daemon)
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
    notify::spawn_sms_watcher(state.cfg.clone());
    if !demo {
        let cfg_rep = state.cfg.clone();
        tokio::spawn(async move {
            let rcfg = wifi::load_repeater_config(&cfg_rep);
            if rcfg.enabled && !rcfg.ssid.trim().is_empty() {
                tokio::time::sleep(std::time::Duration::from_secs(4)).await;
                let _ = tokio::task::spawn_blocking(move || {
                    if let Err(e) = wifi::connect_repeater(&cfg_rep, &rcfg) {
                        eprintln!("[simctl repeater] auto-connect failed: {}", e);
                    }
                })
                .await;
            }
        });
    }
    let app = api::router(state);

    let listener = TcpListener::bind(&listen)
        .await
        .unwrap_or_else(|e| panic!("Failed to bind {}: {}", listen, e));

    eprintln!(
        "[simctl] listening on http://{} (mode={}, at={})",
        listen,
        if demo { "demo" } else { "u10s" },
        at_dev
    );

    axum::serve(listener, app)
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
