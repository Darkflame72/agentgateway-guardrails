# Decision policies

Policy files are read from YAML and reloaded every two seconds. Invalid updates
are rejected while the last valid configuration remains active. The canonical
example is [`config/policies.yaml`](../config/policies.yaml) at the repository root.

Each policy has an `id`, one or more `phases` (`request`, `response`, or both),
an optional `target` (`llm`, `mcp`, or `all`, default `all`), and an `llm`
instruction with optional thresholds and criteria. Use `target: llm` for
HTTP ExtProc policies and `target: mcp` for MCP policies. A policy
instruction should express organization-specific rules that need semantic
judgment through a Decision API. Use agentgateway `promptGuard` for regex
masking/rejection and provider-native safety guardrails.

The LLM ExtProc adapter evaluates buffered HTTP bodies. A response evaluation
includes the paired request body as context. It does not forward HTTP headers or
mutate request bodies.

Bodies that are not valid UTF-8 pass through byte-for-byte without text policy
evaluation, so binary image, audio, video, and other opaque content can flow
through. These bypasses are logged and counted separately from policy allows;
`limits.max_body_bytes` still applies. UTF-8 JSON containing media references
is evaluated as text, but the referenced media is not decoded or inspected.

The separate MCP adapter implements agentgateway's `ExtMcp` service. It
evaluates gateway-selected MCP requests and responses through the same policy
engine. Request context contains the MCP method, service names, params,
gateway-evaluated metadata, and headers that agentgateway chose to forward.
Response context contains the MCP method, service names, result, and metadata.
Choose methods and request/response phases in agentgateway's
`mcpGuardrails.processors.methods` map; the service does not keep a second
method allowlist. The adapter generates its Rust protocol types from a local
copy of agentgateway's ExtMcp proto because the upstream `protos` crate is
internal to its workspace and is not published for reuse. The source link and
sync note are in `crates/mcp-guardrails/proto/ext_mcp.proto`.

Both adapters use the same `model` configuration. For OpenAI Decisions, set
`model.provider` to `openai_decisions`, provide the full `/v1/decisions` URL,
and name the API key environment variable. For Microsoft Foundry System One,
set `microsoft_foundry_decisions`, use the Foundry resource endpoint, and name
its API key environment variable.

Answers are batched into one decision API call per HTTP body or MCP check.
Content is allowed only at or below `allow_threshold`; higher scores, including
the uncertain band below `deny_threshold`, are denied. API errors, missing
answers, invalid probabilities, and timeouts fail closed.

Decision providers receive body/context content. Configure agentgateway's own
prompt guard when sensitive data must be masked before evaluation. HTTP request
headers are not sent by the ExtProc adapter; MCP headers are limited to the set
already filtered by agentgateway.

Policy rejections are emitted as logs containing the policy ID, phase, and
reason. Content and model responses are excluded from telemetry.
