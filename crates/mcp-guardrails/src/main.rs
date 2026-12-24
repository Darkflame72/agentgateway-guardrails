use agentgateway_guardrails_shared::{
    config::PolicyFile,
    evaluator::Evaluator,
    observability::{Telemetry, init_tracing, shutdown_signal},
};
use agentgateway_mcp_guardrails::{
    proto::ext_mcp_server::ExtMcpServer, service::McpGuardrailsService,
};
use arc_swap::ArcSwap;
use clap::Parser;
use std::{path::PathBuf, sync::Arc};
use tonic::transport::Server;

#[derive(Parser)]
#[command(version, about = "agentgateway MCP Decision API guardrails")]
struct Args {
    #[arg(
        long,
        env = "GUARDRAILS_CONFIG",
        default_value = "config/policies.yaml"
    )]
    config: PathBuf,
    #[arg(long, env = "GUARDRAILS_MCP_ADDR", default_value = "0.0.0.0:9002")]
    listen_addr: String,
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
    let initial = PolicyFile::load(&args.config)?;
    let config = Arc::new(ArcSwap::from_pointee(initial));
    PolicyFile::watch(args.config, config.clone());
    let evaluator = Evaluator::with_limits(telemetry, args.max_concurrent_decisions)?;
    let addr = args.listen_addr.parse()?;
    Server::builder()
        .add_service(ExtMcpServer::new(McpGuardrailsService::new(
            config, evaluator,
        )))
        .serve_with_shutdown(addr, shutdown_signal())
        .await?;
    providers.shutdown();
    Ok(())
}
