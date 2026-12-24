# Getting started

## Run locally

Install Nix with flakes enabled, then enter the project development shell:

```sh
nix develop
just check
prek init
nix fmt
```

The shell provides the pinned Rust toolchain, `just`, `prek`, Python, and `uv`.
`prek init` installs the Git hook shim and keeps the repository's configured
hooks.

Set the decision provider API key and start the LLM ExtProc adapter:

```sh
export OPENAI_API_KEY=...
cargo run -p agentgateway-llm-guardrails -- --config config/policies.yaml
```

It listens on `0.0.0.0:9000` for ExtProc and `0.0.0.0:9001` for HTTP health.
Start the MCP adapter separately when using agentgateway's native
`mcpGuardrails` integration:

```sh
cargo run -p agentgateway-mcp-guardrails -- --config config/policies.yaml
```

The MCP `ExtMcp` endpoint listens on `0.0.0.0:9002`.

## Container

Build both static musl executables into a minimal Distroless image:

```sh
docker build --platform linux/amd64 -t agentgateway-guardrails:local .
docker run --rm -p 9000:9000 -p 9001:9001 \
  -e OPENAI_API_KEY="$OPENAI_API_KEY" agentgateway-guardrails:local
docker run --rm --entrypoint /usr/local/bin/agentgateway-mcp-guardrails \
  -p 9002:9002 -e OPENAI_API_KEY="$OPENAI_API_KEY" agentgateway-guardrails:local
```

The image runs as UID 65532 and includes no shell. See
[Operations](operations.md) for runtime and agentgateway integration details.
