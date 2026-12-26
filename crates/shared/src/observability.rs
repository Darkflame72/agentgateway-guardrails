use opentelemetry::trace::TracerProvider;
use opentelemetry::{
    KeyValue, global,
    metrics::{Counter, Histogram, MeterProvider},
    propagation::TextMapCompositePropagator,
};
use opentelemetry_appender_tracing::layer::OpenTelemetryTracingBridge;
use opentelemetry_otlp::{LogExporter, MetricExporter, SpanExporter};
use opentelemetry_sdk::{
    Resource, logs::SdkLoggerProvider, metrics::SdkMeterProvider,
    propagation::TraceContextPropagator, trace::SdkTracerProvider,
};
use std::time::Duration;
use tracing_subscriber::prelude::*;

#[derive(Clone)]
pub struct Telemetry {
    evaluations: Counter<u64>,
    request_outcomes: Counter<u64>,
    evaluation_failures: Counter<u64>,
    evaluation_duration: Histogram<f64>,
    body_size: Histogram<f64>,
    policy_decisions: Counter<u64>,
    decision_requests: Counter<u64>,
    decision_duration: Histogram<f64>,
}

pub struct TelemetryProviders {
    pub tracer: SdkTracerProvider,
    pub meter: SdkMeterProvider,
    pub logger: SdkLoggerProvider,
}

impl Telemetry {
    pub fn noop() -> Self {
        Self::from_meter(global::meter("agentgateway-guardrails"))
    }

    pub fn init() -> (Self, TelemetryProviders) {
        let resource = Resource::builder()
            .with_service_name(
                std::env::var("OTEL_SERVICE_NAME")
                    .unwrap_or_else(|_| "agentgateway-guardrails".into()),
            )
            .build();

        let tracer = if signal_enabled("traces") {
            match SpanExporter::builder().with_http().build() {
                Ok(exporter) => SdkTracerProvider::builder()
                    .with_resource(resource.clone())
                    .with_batch_exporter(exporter)
                    .build(),
                Err(error) => {
                    eprintln!(
                        "could not initialize OTLP trace exporter; traces will not be exported: {error}"
                    );
                    SdkTracerProvider::builder()
                        .with_resource(resource.clone())
                        .build()
                }
            }
        } else {
            SdkTracerProvider::builder()
                .with_resource(resource.clone())
                .build()
        };

        let meter = if signal_enabled("metrics") {
            match MetricExporter::builder().with_http().build() {
                Ok(exporter) => SdkMeterProvider::builder()
                    .with_resource(resource.clone())
                    .with_periodic_exporter(exporter)
                    .build(),
                Err(error) => {
                    eprintln!(
                        "could not initialize OTLP metric exporter; metrics will not be exported: {error}"
                    );
                    SdkMeterProvider::builder()
                        .with_resource(resource.clone())
                        .build()
                }
            }
        } else {
            SdkMeterProvider::builder()
                .with_resource(resource.clone())
                .build()
        };

        let logger = if signal_enabled("logs") {
            match LogExporter::builder().with_http().build() {
                Ok(exporter) => SdkLoggerProvider::builder()
                    .with_resource(resource)
                    .with_batch_exporter(exporter)
                    .build(),
                Err(error) => {
                    eprintln!(
                        "could not initialize OTLP log exporter; logs will remain on stdout: {error}"
                    );
                    SdkLoggerProvider::builder().with_resource(resource).build()
                }
            }
        } else {
            SdkLoggerProvider::builder().with_resource(resource).build()
        };

        global::set_tracer_provider(tracer.clone());
        global::set_meter_provider(meter.clone());
        global::set_text_map_propagator(TextMapCompositePropagator::new(vec![Box::new(
            TraceContextPropagator::new(),
        )]));

        let telemetry = Self::from_meter(meter.meter("agentgateway-guardrails"));
        (
            telemetry,
            TelemetryProviders {
                tracer,
                meter,
                logger,
            },
        )
    }

    fn from_meter(instruments: opentelemetry::metrics::Meter) -> Self {
        Self {
            evaluations: instruments
                .u64_counter("agentgateway.guardrail.evaluations")
                .with_description("Completed request and response body evaluations")
                .build(),
            request_outcomes: instruments
                .u64_counter("agentgateway.guardrail.request.outcomes")
                .with_description("Final allow, deny, bypass, or error outcomes per evaluated body")
                .build(),
            evaluation_failures: instruments
                .u64_counter("agentgateway.guardrail.evaluation.failures")
                .with_description("Evaluation failures by bounded failure category")
                .build(),
            evaluation_duration: instruments
                .f64_histogram("agentgateway.guardrail.evaluation.duration")
                .with_unit("s")
                .with_description("Time spent evaluating one buffered HTTP body")
                .build(),
            body_size: instruments
                .f64_histogram("agentgateway.guardrail.body.size")
                .with_unit("By")
                .with_description("Size of buffered HTTP bodies inspected")
                .build(),
            policy_decisions: instruments
                .u64_counter("agentgateway.guardrail.policy.decisions")
                .with_description("Individual policy allow and deny decisions")
                .build(),
            decision_requests: instruments
                .u64_counter("agentgateway.guardrail.decision_api.requests")
                .with_description("Requests made to native decision APIs")
                .build(),
            decision_duration: instruments
                .f64_histogram("agentgateway.guardrail.decision_api.duration")
                .with_unit("s")
                .with_description("Native decision API request duration")
                .build(),
        }
    }

    pub fn record_evaluation(
        &self,
        phase: &str,
        outcome: &str,
        elapsed: Duration,
        body_bytes: usize,
    ) {
        let attributes = [
            KeyValue::new("phase", phase.to_owned()),
            KeyValue::new("outcome", outcome.to_owned()),
        ];
        self.evaluations.add(1, &attributes);
        self.request_outcomes.add(1, &attributes);
        self.evaluation_duration
            .record(elapsed.as_secs_f64(), &attributes);
        self.body_size.record(
            body_bytes as f64,
            &[KeyValue::new("phase", phase.to_owned())],
        );
    }

    pub fn record_evaluation_failure(&self, phase: &str, category: &str) {
        self.evaluation_failures.add(
            1,
            &[
                KeyValue::new("phase", phase.to_owned()),
                KeyValue::new("category", category.to_owned()),
            ],
        );
    }

    pub fn record_policy_decision(&self, decision: &str, phase: &str) {
        self.policy_decisions.add(
            1,
            &[
                KeyValue::new("decision", decision.to_owned()),
                KeyValue::new("phase", phase.to_owned()),
            ],
        );
    }

    pub fn record_decision_request(&self, provider: &str, outcome: &str, elapsed: Duration) {
        let attributes = [
            KeyValue::new("provider", provider.to_owned()),
            KeyValue::new("outcome", outcome.to_owned()),
        ];
        self.decision_requests.add(1, &attributes);
        self.decision_duration
            .record(elapsed.as_secs_f64(), &attributes);
    }
}

impl TelemetryProviders {
    pub fn shutdown(&self) {
        if let Err(error) = self.tracer.shutdown() {
            eprintln!("OpenTelemetry trace shutdown failed: {error}");
        }
        if let Err(error) = self.meter.shutdown() {
            eprintln!("OpenTelemetry metrics shutdown failed: {error}");
        }
        if let Err(error) = self.logger.shutdown() {
            eprintln!("OpenTelemetry logs shutdown failed: {error}");
        }
    }
}

pub fn init_tracing(providers: &TelemetryProviders) {
    let filter =
        tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into());
    tracing_subscriber::registry()
        .with(filter)
        .with(tracing_subscriber::fmt::layer())
        .with(
            tracing_opentelemetry::layer()
                .with_tracer(providers.tracer.tracer("agentgateway-guardrails")),
        )
        .with(OpenTelemetryTracingBridge::new(&providers.logger))
        .init();
}

pub async fn shutdown_signal() {
    let ctrl_c = async {
        tokio::signal::ctrl_c()
            .await
            .expect("install Ctrl-C handler");
    };
    #[cfg(unix)]
    let terminate = async {
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("install terminate handler")
            .recv()
            .await;
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! { _ = ctrl_c => {}, _ = terminate => {} }
}

fn signal_enabled(signal: &str) -> bool {
    if std::env::var("OTEL_SDK_DISABLED").is_ok_and(|value| value.eq_ignore_ascii_case("true")) {
        return false;
    }
    if std::env::var("OTEL_EXPORTER_OTLP_PROTOCOL")
        .is_ok_and(|protocol| protocol != "http/protobuf")
    {
        eprintln!(
            "OTLP protocol is not http/protobuf; this build supports OTLP HTTP protobuf, so {signal} export is disabled"
        );
        return false;
    }
    let signal_exporter = format!("OTEL_{}_EXPORTER", signal.to_ascii_uppercase());
    if let Ok(exporter) = std::env::var(signal_exporter) {
        if exporter.eq_ignore_ascii_case("none") {
            return false;
        }
        if exporter.eq_ignore_ascii_case("otlp") {
            return true;
        }
        return false;
    }
    let signal_endpoint = format!(
        "OTEL_EXPORTER_OTLP_{}_ENDPOINT",
        signal.to_ascii_uppercase()
    );
    std::env::var(signal_endpoint).is_ok() || std::env::var("OTEL_EXPORTER_OTLP_ENDPOINT").is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn noop_telemetry_accepts_all_measurements() {
        let telemetry = Telemetry::noop();
        telemetry.record_evaluation("request", "allow", Duration::from_millis(3), 42);
        telemetry.record_policy_decision("deny", "response");
        telemetry.record_decision_request("openai_decisions", "success", Duration::from_millis(5));
    }
}
