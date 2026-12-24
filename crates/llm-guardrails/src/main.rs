use agentgateway_guardrails_shared::{
    config::PolicyFile,
    evaluator::Evaluator,
    observability::{Telemetry, init_tracing, shutdown_signal},
};
use agentgateway_llm_guardrails::{
    ext_proc::ExtProcService, proto::external_processor_server::ExternalProcessorServer,
};
use arc_swap::ArcSwap;
use axum::{Router, routing::get};
use clap::Parser;
use std::{path::PathBuf, sync::Arc};
use tokio::net::TcpListener;
use tonic::transport::Server;
use tracing::info;

#[derive(Parser, Debug)]
#[command(version, about)]
struct Args {
    /// YAML policy configuration.
    #[arg(
        long,
        env = "GUARDRAILS_CONFIG",
        default_value = "config/policies.yaml"
    )]
    config: PathBuf,
    /// gRPC ExtProc listen address.
    #[arg(long, env = "GUARDRAILS_GRPC_ADDR", default_value = "0.0.0.0:9000")]
    grpc_addr: String,
    /// HTTP health endpoint listen address.
    #[arg(long, env = "GUARDRAILS_HEALTH_ADDR", default_value = "0.0.0.0:9001")]
    health_addr: String,
    /// Maximum active ExtProc streams per instance. Excess streams fail fast.
    #[arg(
        long,
        env = "GUARDRAILS_MAX_CONCURRENT_EXCHANGES",
        default_value_t = 64
    )]
    max_concurrent_exchanges: usize,
    /// Maximum concurrent calls to decision model APIs per instance.
    #[arg(
        long,
        env = "GUARDRAILS_MAX_CONCURRENT_DECISIONS",
        default_value_t = 16
    )]
    max_concurrent_decisions: usize,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let (telemetry, providers) = Telemetry::init();
    init_tracing(&providers);
    let args = Args::parse();
    anyhow::ensure!(
        args.max_concurrent_exchanges > 0,
        "max concurrent exchanges must be greater than zero"
    );
    anyhow::ensure!(
        args.max_concurrent_decisions > 0,
        "max concurrent decisions must be greater than zero"
    );
    let initial = PolicyFile::load(&args.config)?;
    let config = Arc::new(ArcSwap::from_pointee(initial));
    let evaluator = Evaluator::with_limits(telemetry, args.max_concurrent_decisions)?;
    let grpc_addr = args.grpc_addr.parse()?;
    let grpc = Server::builder()
        .add_service(ExternalProcessorServer::new(ExtProcService::new(
            config.clone(),
            evaluator,
            args.max_concurrent_exchanges,
        )))
        .serve_with_shutdown(grpc_addr, shutdown_signal());

    let health_listener = TcpListener::bind(&args.health_addr).await?;
    let health = axum::serve(
        health_listener,
        Router::new().route("/healthz", get(|| async { "ok" })),
    )
    .with_graceful_shutdown(shutdown_signal());

    PolicyFile::watch(args.config, config);
    info!(grpc = %args.grpc_addr, health = %args.health_addr, "agentgateway guardrails started");
    let serve_result = tokio::try_join!(
        async {
            grpc.await?;
            Ok::<_, anyhow::Error>(())
        },
        async {
            health.await?;
            Ok::<_, anyhow::Error>(())
        }
    );
    providers.shutdown();
    serve_result?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_line_accepts_concurrency_overrides() {
        let args = Args::try_parse_from([
            "agentgateway-guardrails",
            "--max-concurrent-exchanges",
            "12",
            "--max-concurrent-decisions",
            "3",
        ])
        .unwrap();
        assert_eq!(args.max_concurrent_exchanges, 12);
        assert_eq!(args.max_concurrent_decisions, 3);
    }
}
