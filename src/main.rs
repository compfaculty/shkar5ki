use std::process;

use clap::Parser;
use tokio::signal;
use tracing::error;

use shkar5ki::config::{print_usage, Cli, Config};
use shkar5ki::listener::bind_listener;
use shkar5ki::logging;
use shkar5ki::metrics::Metrics;
use shkar5ki::server::Server;

/// Entry point: parse CLI, bind listener, run accept loop until SIGINT/SIGTERM.
#[tokio::main]
async fn main() {
    let cli = match Cli::try_parse() {
        Ok(c) => c,
        Err(e) => {
            if e.kind() == clap::error::ErrorKind::DisplayHelp {
                print_usage();
            } else {
                e.print().expect("stderr");
            }
            process::exit(e.exit_code());
        }
    };

    let config = match Config::from_cli(cli) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{e}");
            process::exit(1);
        }
    };

    logging::init(config.quiet);

    let listener = match bind_listener(&config.listen_ip, config.port).await {
        Ok(l) => l,
        Err(e) => {
            error!(error = %e, "server_setup failed");
            process::exit(1);
        }
    };

    let metrics = Metrics::new();
    let server = Server::new(listener, config, metrics);

    // broadcast channel lets the signal task notify the accept loop without awaiting it.
    let (shutdown_tx, shutdown_rx) = tokio::sync::broadcast::channel(1);

    tokio::spawn(async move {
        let mut sigterm =
            signal::unix::signal(signal::unix::SignalKind::terminate()).expect("register SIGTERM");
        tokio::select! {
            _ = signal::ctrl_c() => {}
            _ = sigterm.recv() => {}
        }
        let _ = shutdown_tx.send(());
    });

    if let Err(e) = server.run(shutdown_rx).await {
        error!(error = %e, "server error");
        process::exit(1);
    }
}
