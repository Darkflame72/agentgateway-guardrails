# Operations

## Agentgateway integration

Configure the LLM ExtProc target with buffered request and response bodies and
fail-closed behavior. The body buffer limit must be at least
`limits.max_body_bytes`. Bodies that are not valid UTF-8 pass through unchanged
without text-based Decision API evaluation. This supports opaque image, audio,
video, and other binary payloads while recording an evaluation bypass. The body
size limit still applies. UTF-8 JSON that references media is evaluated as
text; the media itself is not decoded or inspected.

For MCP, configure agentgateway's `mcpGuardrails` remote processor to connect to
the `ExtMcp` adapter on port 9002. Set the processor's `methods` map to select
MCP methods and phases. The gateway supplies method, backend, params, filtered
headers, and configured metadata; tool access and backend selection remain
gateway responsibilities.

## Concurrency and scaling

`GUARDRAILS_MAX_CONCURRENT_EXCHANGES` limits active ExtProc streams per LLM
adapter instance (default 64). Excess streams receive gRPC
`RESOURCE_EXHAUSTED`. `GUARDRAILS_MAX_CONCURRENT_DECISIONS` limits concurrent
Decision API calls per instance (default 16); waiting for a slot is bounded by
the model timeout. Limits are per instance, so replicas increase total
concurrency, subject to provider quotas.

## Rejections and telemetry

Each evaluated policy emits a structured `info` (allow) or `warn` (deny) event
with `policy_id`, `phase`, numeric `probability`, and `reason`. Evaluation errors
emit an `error` event with phase and error details. Events are emitted inside the
active evaluation span, so the OpenTelemetry tracing bridge correlates them with
the trace context automatically when available. These structured attributes are
suitable for SIEM ingestion; use `service.name`, trace/span IDs, phase, policy ID,
decision, and probability for filtering and correlation. MCP denials also return
policy IDs and reasons through agentgateway's authorization error. Malformed MCP
params are logged and rejected as invalid requests. Logs omit request bodies and
model response content.

Both adapters export traces, metrics, and logs over OTLP HTTP protobuf. Set
`OTEL_EXPORTER_OTLP_ENDPOINT` and
`OTEL_EXPORTER_OTLP_PROTOCOL=http/protobuf`. Use separate `OTEL_SERVICE_NAME`
values for the adapters. Traces cover evaluation and Decision API calls;
metrics cover evaluations, final outcomes, categorized evaluation failures, body
sizes, policy decisions, and Decision API request counts and durations.

## Health and shutdown

The LLM adapter serves `GET /healthz` on port 9001 for readiness and liveness
probes. The MCP adapter exposes gRPC on port 9002. Both handle Ctrl-C and
SIGTERM for graceful shutdown.
