# agentgateway guardrails

A Rust workspace with separate agentgateway adapters for LLM HTTP traffic and
MCP calls, plus shared policy configuration, Decision API evaluation, and
OpenTelemetry. Its unique policy engine evaluates custom semantic rules through
OpenAI Decisions or Microsoft Foundry System One. agentgateway remains
responsible for content regex masking, provider-native prompt guards, tool
availability and routing, and selecting which MCP methods invoke a policy.

## Run

```sh
export OPENAI_API_KEY=...
cargo run -p agentgateway-llm-guardrails -- --config config/policies.yaml
```

Run the MCP adapter as a separate process when using agentgateway's native
`mcpGuardrails` hook:

```sh
cargo run -p agentgateway-mcp-guardrails -- --config config/policies.yaml
```

The LLM ExtProc adapter listens on `0.0.0.0:9000`; its HTTP health endpoint is
`0.0.0.0:9001`. The MCP `ExtMcp` adapter listens on `0.0.0.0:9002`. Override
these with `GUARDRAILS_GRPC_ADDR`, `GUARDRAILS_HEALTH_ADDR`, and
`GUARDRAILS_MCP_ADDR`. Both binaries read `GUARDRAILS_CONFIG` and reload valid
policy updates every two seconds.

The shared evaluator supports OpenAI Decisions and Microsoft Foundry System
One only. It sends typed policy-violation questions rather than chat-completion
prompts. `allow_threshold` and `deny_threshold` set the probability bands
(defaults `0.2` and `0.8`); uncertain scores are denied. Provider errors,
missing answers, malformed probabilities, and timeouts fail closed.

## Workspace crates

- `agentgateway-guardrails-shared`: policy loading, Decision API evaluation,
  request/response context handling, and telemetry.
- `agentgateway-llm-guardrails`: Envoy ExtProc gRPC adapter for buffered HTTP
  request and response bodies. Response checks receive the paired request body
  as context. It does not mutate traffic.
- `agentgateway-mcp-guardrails`: agentgateway `ExtMcp` adapter. It passes the
  MCP method, backend names, params, gateway-provided metadata, and filtered
  headers to the shared semantic evaluator, then returns pass or a reasoned
  authorization error.

Use agentgateway's `promptGuard` for regex masking/rejection and its provider
guardrail integrations. Use agentgateway's `mcpGuardrails.processors.methods`
to choose MCP methods and phases. This service evaluates custom semantic rules
for the selected traffic.

## Policy example

See [`config/policies.yaml`](config/policies.yaml). A policy applies to
`request`, `response`, or both:

```yaml
model:
  provider: openai_decisions
  endpoint: https://api.openai.com/v1/decisions
  model: gpt-6-luna
  api_key_env: OPENAI_API_KEY

policies:
  - id: response-relevance
    phases: [response]
    llm:
      instruction: >-
        Check whether the response answers the user's request and respects its
        stated constraints. Use the request and response context supplied.
```

For LLM HTTP traffic, the response body is evaluated with its paired request
body. For MCP request checks, the context includes the method, target backend,
params, gateway metadata, and allowed request headers. MCP response checks
receive the method, target backend, response, and gateway metadata. agentgateway
controls MCP method selection, so policy methods are not duplicated here.

The evaluator sends request bodies and MCP context to the configured decision
provider; it does not send HTTP headers for ExtProc. Configure agentgateway's
own prompt guard to mask sensitive data before traffic reaches this service.
LLM bodies that are not valid UTF-8 pass through unchanged, including binary
image, audio, video, and other opaque payloads. Text-based Decision API checks
are skipped for those bodies and a bypass is recorded in telemetry and logs;
the configured body size limit still applies. UTF-8 JSON that references media
is evaluated as text and its referenced media is not decoded or inspected.

## Container image

The Dockerfile builds both static musl binaries into a Distroless image that
runs as UID 65532. GitHub Actions builds and publishes `linux/amd64` images to
`ghcr.io/darkflame72/agentgateway-guardrails` on pushes to `main` and `v*`
tags; pull requests build without publishing. The `main` image is tagged
`latest` and with its commit SHA, while version tags also receive their
version tag. For a release, push a tag such as `v1.0.0`.

```sh
docker build --platform linux/amd64 -t agentgateway-guardrails:local .
docker run --rm -p 9000:9000 -p 9001:9001 \
  -e OPENAI_API_KEY="$OPENAI_API_KEY" agentgateway-guardrails:local
```

Run the LLM adapter on port 9000 (health on 9001) and the MCP adapter on port
9002. Configure agentgateway to connect to the relevant service and select MCP
calls and phases through its `methods` map.

## OpenTelemetry

Both adapters use the shared telemetry implementation and export traces,
metrics, and tracing events over OTLP HTTP protobuf. Configure an OTLP
Collector with `OTEL_EXPORTER_OTLP_ENDPOINT` and
`OTEL_EXPORTER_OTLP_PROTOCOL=http/protobuf`. `OTEL_SERVICE_NAME` can distinguish
the LLM and MCP deployments. Telemetry records each evaluation and decision
request; every policy rejection is logged with its policy ID and reason, while
request and response content is omitted from logs and metrics.

## Kubernetes with Helm

The Helm chart deploys the LLM ExtProc and MCP ExtMcp adapters as separate
Deployments and ClusterIP Services. Configure an existing Kubernetes Secret for
the model API key; do not put credentials in `values.yaml`:

```sh
kubectl create secret generic guardrails-model \\
  --from-literal=OPENAI_API_KEY="$OPENAI_API_KEY"
helm upgrade --install guardrails ./charts/agentgateway-guardrails \\
  --set credentials.existingSecret=guardrails-model \\
  --set telemetry.endpoint=http://otel-collector.observability.svc:4318
```

Override `policies.content` with the policy YAML for your environment. The
chart defaults to the repository's sample policies, configures separate OTel
service names for the adapters, and mounts the policy file from a ConfigMap. It
also bundles the Grafana dashboard from
[the chart's dashboard file](charts/agentgateway-guardrails/files/guardrails-dashboard.json)
as a labeled ConfigMap for Grafana sidecar discovery
(`grafanaDashboard.enabled` and `grafanaDashboard.labels`). This is the single
canonical dashboard definition. Set `llm.enabled` or `mcp.enabled` to `false` to
deploy only one adapter. See [chart values](charts/agentgateway-guardrails/values.yaml).

On a release tagged `v1.2.3`, CI publishes the chart to GHCR as
`oci://ghcr.io/darkflame72/charts/agentgateway-guardrails:1.2.3`; install it
with:

```sh
helm upgrade --install guardrails \\
  oci://ghcr.io/darkflame72/charts/agentgateway-guardrails \\
  --version 1.2.3 \\
  --set credentials.existingSecret=guardrails-model
```

Every push to `main` publishes an immutable beta chart version suffixed with
the commit SHA (for example, `0.1.0-beta.abc1234`) and points to the matching
`sha-abc1234` image. Release tags publish stable chart versions. Pull requests
lint and render the chart without publishing it.

For development setup, lint, tests, and docs commands, see the
[developer documentation](docs/index.md).
