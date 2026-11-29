//! Binary entrypoint for the `leptoskit`-powered Monosecret Cloud Audit Receiver.

use std::net::SocketAddr;
use std::process::ExitCode;

use leptoskit_axum::GracefulShutdown;
use leptoskit_axum::Readiness;
use leptoskit_axum::serve_listener_with;
use leptoskit_axum::tokio;
use leptoskit_db::Db;
use leptoskit_db::PoolOptions;
use monosecret_audit_receiver::AppState;
use monosecret_audit_receiver::MIGRATIONS;
use monosecret_audit_receiver::ReceiverConfig;
use monosecret_audit_receiver::build_router;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> ExitCode {
	tracing_subscriber::fmt()
		.with_env_filter(
			EnvFilter::try_from_default_env()
				.unwrap_or_else(|_| EnvFilter::new("monosecret_audit_receiver=info,info")),
		)
		.init();

	if let Err(err) = run().await {
		tracing::error!(error = %err, "audit receiver exited with error");
		return ExitCode::FAILURE;
	}
	ExitCode::SUCCESS
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
	let config = ReceiverConfig::from_env()?;
	let database_url = std::env::var("DATABASE_URL")
		.ok()
		.filter(|v| !v.trim().is_empty())
		.unwrap_or_else(|| "sqlite://monosecret-audit.db".to_string());
	let listen_addr: SocketAddr = std::env::var("LISTEN_ADDR")
		.ok()
		.filter(|v| !v.trim().is_empty())
		.unwrap_or_else(|| "127.0.0.1:8787".to_string())
		.parse()?;

	let readiness = Readiness::new();
	let migrations = readiness.check("migrations");

	let db = Db::connect_with(&database_url, PoolOptions { max_connections: 8 }).await?;
	let applied = db.migrate(MIGRATIONS).await?;
	if !applied.is_empty() {
		tracing::info!(?applied, "applied database migrations");
	}
	migrations.pass();

	let app = build_router(AppState::new(db, config), &readiness);
	let listener = tokio::net::TcpListener::bind(listen_addr).await?;
	tracing::info!(address = %listen_addr, "listening for Monosecret audit events");

	let shutdown = GracefulShutdown::new().readiness(&readiness);
	serve_listener_with(listener, app, shutdown).await?;
	Ok(())
}
