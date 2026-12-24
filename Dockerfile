FROM rust:1.100.1-trixie@sha256:d8efef4176c256ac3b3a94cb964ce570e37906df5a818b4e8a0993a886b5932f AS builder

RUN apt-get update \
    && apt-get install -y --no-install-recommends cmake musl-tools perl \
    && rm -rf /var/lib/apt/lists/*

RUN rustup target add x86_64-unknown-linux-musl

ENV CC_x86_64_unknown_linux_musl=musl-gcc \
    CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=musl-gcc

WORKDIR /src
COPY . .
RUN cargo build --locked --release --target x86_64-unknown-linux-musl \
    --package agentgateway-llm-guardrails \
    --package agentgateway-mcp-guardrails

FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5

WORKDIR /app
COPY --from=builder /src/target/x86_64-unknown-linux-musl/release/agentgateway-llm-guardrails /usr/local/bin/agentgateway-llm-guardrails
COPY --from=builder /src/target/x86_64-unknown-linux-musl/release/agentgateway-mcp-guardrails /usr/local/bin/agentgateway-mcp-guardrails
COPY --from=builder /src/config/policies.yaml /app/policies.yaml

EXPOSE 9000 9001 9002
ENTRYPOINT ["/usr/local/bin/agentgateway-llm-guardrails"]
CMD ["--config", "/app/policies.yaml"]
