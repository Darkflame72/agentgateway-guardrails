# agentgateway guardrails

A Rust workspace with LLM ExtProc and MCP ExtMcp adapters, a shared Decision
API evaluator, and OpenTelemetry. It handles custom semantic policies while
agentgateway owns regex prompt guards, provider-native guardrails, tool access,
and MCP method selection.

## Capabilities

- Evaluate LLM request and response content with paired request context.
- Evaluate agentgateway MCP requests with the method, backend, params, filtered
  headers, and gateway metadata.
- Call OpenAI Decisions or Microsoft Foundry System One APIs with thresholds
  and fail-closed behavior.
- Record policy rejection reasons and export traces, metrics, and logs over
  OTLP HTTP protobuf.
- Scale each adapter horizontally while bounding Decision API concurrency per
  instance.

Start with [Getting started](getting-started.md), then configure
[policies](policies.md) and review [operations](operations.md).
