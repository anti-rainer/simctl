//! `simctl` — Ultra-lightweight Rust Axum eSIM (SGP.22), SMS, Wi-Fi & VoLTE/VoWiFi
//! management panel tailored for 24MB-RAM ZTE U10S pocket hotspots.

mod api;
mod at;
mod config;
mod demo;
mod euicc;
mod ims;
mod sms;
mod system;
mod wifi;

use config::{AppState, Config};
use tokio::net::TcpListener;

fn parse_args() -> Config {
    let mut cfg = Config::default();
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
            "--demo" => {
                cfg.demo = true;
            }
            _ => {}
        }
        i += 1;
    }
    cfg
}

// Parse CLI flags first, then start a single-threaded Tokio runtime for 24MB RAM ZTE U10S.
fn main() {
    let cfg = parse_args();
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
