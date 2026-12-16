//! Binary entry point: read configuration, serve, shut down cleanly.

use std::process::ExitCode;

use bridge_selfhost::{router, runtime, Config};

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt().with_writer(std::io::stderr).init();
    let config = match Config::from_env() {
        Ok(config) => config,
        Err(error) => {
            eprintln!("configuration error: {error}");
            return ExitCode::from(2);
        }
    };
    match serve(&config).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}

async fn serve(config: &Config) -> Result<(), Box<dyn std::error::Error>> {
    let bridge = runtime::build(config)?;
    tokio::spawn(runtime::expire_periodically(bridge.clone()));
    let listener = tokio::net::TcpListener::bind(config.listen).await?;
    tracing::info!(listen = %config.listen, "bridge ready");
    // Serve the plain router: nothing here asks for the peer address.
    axum::serve(listener, router(bridge))
        .with_graceful_shutdown(runtime::shutdown_signal())
        .await?;
    Ok(())
}
