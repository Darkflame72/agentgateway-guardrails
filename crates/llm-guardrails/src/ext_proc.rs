use crate::proto::{self, external_processor_server::ExternalProcessor};
use agentgateway_guardrails_shared::{
    config::{Phase, PolicyFile},
    evaluator::Evaluator,
};
use arc_swap::ArcSwap;
use opentelemetry::{global, propagation::Extractor};
use std::{pin::Pin, sync::Arc};
use tokio::{
    sync::{Semaphore, mpsc},
    task::JoinHandle,
};
use tokio_stream::{Stream, StreamExt, wrappers::ReceiverStream};
use tonic::{Request, Response, Status, Streaming};
use tracing::{Instrument, error, info_span, warn};
use tracing_opentelemetry::OpenTelemetrySpanExt;

#[derive(Clone)]
pub struct ExtProcService {
    config: Arc<ArcSwap<PolicyFile>>,
    evaluator: Evaluator,
    exchange_limit: Arc<Semaphore>,
}

impl ExtProcService {
    pub fn new(
        config: Arc<ArcSwap<PolicyFile>>,
        evaluator: Evaluator,
        max_concurrent_exchanges: usize,
    ) -> Self {
        Self {
            config,
            evaluator,
            exchange_limit: Arc::new(Semaphore::new(max_concurrent_exchanges)),
        }
    }
}

struct AbortOnDrop(JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[tonic::async_trait]
impl ExternalProcessor for ExtProcService {
    type ProcessStream =
        Pin<Box<dyn Stream<Item = Result<proto::ProcessingResponse, Status>> + Send + 'static>>;

    async fn process(
        &self,
        request: Request<Streaming<proto::ProcessingRequest>>,
    ) -> Result<Response<Self::ProcessStream>, Status> {
        let exchange_permit = self
            .exchange_limit
            .clone()
            .try_acquire_owned()
            .map_err(|_| {
                Status::resource_exhausted("guardrail instance is at its concurrent exchange limit")
            })?;
        let parent = global::get_text_map_propagator(|propagator| {
            propagator.extract(&GrpcMetadataExtractor(request.metadata()))
        });
        let exchange_span = info_span!("agentgateway.ext_proc.exchange", otel.kind = "server");
        if let Err(error) = exchange_span.set_parent(parent) {
            warn!(%error, "could not attach incoming trace context");
        }
        let mut inbound = request.into_inner();
        let (tx, rx) = mpsc::channel(8);
        let config = self.config.clone();
        let evaluator = self.evaluator.clone();
        let task: JoinHandle<()> = tokio::spawn(async move {
            let _exchange_permit = exchange_permit;
            let mut request_context = None;
            while let Some(item) = inbound.next().await {
                let message = match item {
                    Ok(message) => message,
                    Err(error) => { warn!(%error, "ExtProc request stream ended with an error"); break; }
                };
                let config_snapshot = config.load_full();
                let result = handle_message(
                    message,
                    &config_snapshot,
                    &evaluator,
                    &mut request_context,
                )
                .await;
                match result {
                    Ok(Some(response)) => if tx.send(Ok(response)).await.is_err() { break; },
                    Ok(None) => {}
                    Err(error) => {
                        error!(%error, "guardrail evaluation failed; terminating ExtProc stream closed");
                        let _ = tx.send(Err(Status::internal("guardrail evaluation failed"))).await;
                        break;
                    }
                }
            }
        }.instrument(exchange_span));
        // Keep the task handle owned by the returned stream so cancellation of the
        // downstream stream also cancels the request-processing task.
        let stream = async_stream::stream! {
            let _task = AbortOnDrop(task);
            let mut rx = ReceiverStream::new(rx);
            while let Some(item) = rx.next().await { yield item; }
        };
        Ok(Response::new(Box::pin(stream)))
    }
}

struct GrpcMetadataExtractor<'a>(&'a tonic::metadata::MetadataMap);

impl Extractor for GrpcMetadataExtractor<'_> {
    fn get(&self, key: &str) -> Option<&str> {
        self.0.get(key).and_then(|value| value.to_str().ok())
    }

    fn keys(&self) -> Vec<&str> {
        vec!["traceparent", "tracestate"]
    }
}

async fn handle_message(
    message: proto::ProcessingRequest,
    config: &PolicyFile,
    evaluator: &Evaluator,
    request_context: &mut Option<Vec<u8>>,
) -> anyhow::Result<Option<proto::ProcessingResponse>> {
    use proto::HeadersResponse;
    use proto::processing_request::Request as Input;
    use proto::processing_response::Response as Output;

    let response = match message.request {
        Some(Input::RequestHeaders(_)) => {
            let mut headers = HeadersResponse::default();
            headers.response = Some(continue_response());
            Some(processing_response(Output::RequestHeaders(headers)))
        }
        Some(Input::ResponseHeaders(_)) => {
            let mut headers = HeadersResponse::default();
            headers.response = Some(continue_response());
            Some(processing_response(Output::ResponseHeaders(headers)))
        }
        Some(Input::RequestBody(body)) => {
            if !body.end_of_stream {
                anyhow::bail!(
                    "request body was not buffered; configure ExtProc requestBodyMode: buffered"
                );
            }
            let (response, evaluated_body) =
                evaluate_body(evaluator, config, Phase::Request, body.body, None).await?;
            *request_context = evaluated_body;
            Some(response)
        }
        Some(Input::ResponseBody(body)) => {
            if !body.end_of_stream {
                anyhow::bail!(
                    "response body was not buffered; configure ExtProc responseBodyMode: buffered"
                );
            }
            let (response, _) = evaluate_body(
                evaluator,
                config,
                Phase::Response,
                body.body,
                request_context.as_deref(),
            )
            .await?;
            Some(response)
        }
        Some(Input::RequestTrailers(_)) => Some(processing_response(Output::RequestTrailers(
            proto::TrailersResponse::default(),
        ))),
        Some(Input::ResponseTrailers(_)) => Some(processing_response(Output::ResponseTrailers(
            proto::TrailersResponse::default(),
        ))),
        None => None,
        Some(_) => anyhow::bail!("unsupported ExtProc request type"),
    };
    Ok(response)
}

async fn evaluate_body(
    evaluator: &Evaluator,
    config: &PolicyFile,
    phase: Phase,
    body: Vec<u8>,
    request_context: Option<&[u8]>,
) -> anyhow::Result<(proto::ProcessingResponse, Option<Vec<u8>>)> {
    use envoy_types::pb::envoy::r#type::v3::HttpStatus;
    use proto::processing_response::Response as Output;
    use proto::{BodyMutation, BodyResponse, CommonResponse, ImmediateResponse};
    if body.len() > config.limits.max_body_bytes {
        anyhow::bail!(
            "body exceeds configured limit of {} bytes",
            config.limits.max_body_bytes
        );
    }
    let evaluated = evaluator
        .evaluate_with_context(config, phase, &body, request_context)
        .await?;
    for result in &evaluated.matched {
        tracing::info!(policy_id = %result.policy_id, decision = ?result.decision, ?phase, "guardrail policy result");
    }
    let request_context = (phase == Phase::Request && std::str::from_utf8(&evaluated.body).is_ok())
        .then(|| evaluated.body.clone());
    if !evaluated.allowed {
        warn!(?phase, "guardrail denied traffic");
        let mut status = HttpStatus::default();
        status.code = 403;
        let mut immediate = ImmediateResponse::default();
        immediate.status = Some(status);
        immediate.body = b"request blocked by policy".to_vec();
        immediate.details = "agentgateway-guardrails-denied".into();
        return Ok((
            processing_response(Output::ImmediateResponse(immediate)),
            None,
        ));
    }
    let body_mutation = if evaluated.body != body {
        let mut mutation = BodyMutation::default();
        mutation.mutation = Some(proto::body_mutation::Mutation::Body(evaluated.body));
        Some(mutation)
    } else {
        None
    };
    let mut common = CommonResponse::default();
    common.body_mutation = body_mutation;
    let mut body_response = BodyResponse::default();
    body_response.response = Some(common);
    let output = match phase {
        Phase::Request => Output::RequestBody(body_response),
        Phase::Response => Output::ResponseBody(body_response),
    };
    Ok((processing_response(output), request_context))
}

fn continue_response() -> proto::CommonResponse {
    proto::CommonResponse::default()
}

fn processing_response(
    response: proto::processing_response::Response,
) -> proto::ProcessingResponse {
    let mut processing_response = proto::ProcessingResponse::default();
    processing_response.response = Some(response);
    processing_response
}

#[cfg(test)]
mod tests {
    use super::*;
    use agentgateway_guardrails_shared::config::{Limits, Policy};
    use proto::{HttpBody, ProcessingRequest, processing_request::Request as Input};

    async fn test_handle_message(
        message: ProcessingRequest,
        config: &PolicyFile,
        evaluator: &Evaluator,
    ) -> anyhow::Result<Option<proto::ProcessingResponse>> {
        handle_message(message, config, evaluator, &mut None).await
    }

    fn config() -> PolicyFile {
        let mut config = PolicyFile {
            version: 1,
            policies: vec![Policy {
                id: "test".into(),
                description: String::new(),
                phases: vec![Phase::Request],
                target: agentgateway_guardrails_shared::config::PolicyTarget::All,
                llm: None,
            }],
            model: None,
            limits: Limits::default(),
        };
        config.validate().unwrap();
        config
    }

    fn request_body(body: &[u8], end_of_stream: bool) -> ProcessingRequest {
        let mut http_body = HttpBody::default();
        http_body.body = body.to_vec();
        http_body.end_of_stream = end_of_stream;
        let mut request = ProcessingRequest::default();
        request.request = Some(Input::RequestBody(http_body));
        request
    }

    #[tokio::test]
    async fn empty_processing_request_produces_no_response() {
        let request = ProcessingRequest::default();
        let response = test_handle_message(request, &config(), &Evaluator::new().unwrap())
            .await
            .unwrap();
        assert!(response.is_none());
    }

    #[tokio::test]
    async fn request_headers_receive_continue_response() {
        let mut request = ProcessingRequest::default();
        request.request = Some(Input::RequestHeaders(proto::HttpHeaders::default()));
        let response = test_handle_message(request, &config(), &Evaluator::new().unwrap())
            .await
            .unwrap()
            .unwrap();

        assert!(matches!(
            response.response,
            Some(proto::processing_response::Response::RequestHeaders(_))
        ));
    }

    #[tokio::test]
    async fn request_body_is_passed_without_mutation() {
        let request = request_body(b"request content", true);
        let response = test_handle_message(request, &config(), &Evaluator::new().unwrap())
            .await
            .unwrap()
            .unwrap();
        let Some(proto::processing_response::Response::RequestBody(body)) = response.response
        else {
            panic!("expected request body response");
        };
        assert!(
            body.response
                .is_some_and(|common| common.body_mutation.is_none())
        );
    }

    #[tokio::test]
    async fn stores_the_request_body_as_exchange_context() {
        let body = br#"{"messages":[{"role":"user","content":"check this request"}]}"#;
        let request = request_body(body, true);
        let config = config();
        let mut request_context = None;
        handle_message(
            request,
            &config,
            &Evaluator::new().unwrap(),
            &mut request_context,
        )
        .await
        .unwrap();
        assert_eq!(request_context.unwrap(), body);
    }

    #[tokio::test]
    async fn rejects_unbuffered_request_body() {
        let request = request_body(b"partial", false);

        let error = test_handle_message(request, &config(), &Evaluator::new().unwrap())
            .await
            .unwrap_err();
        assert!(error.to_string().contains("was not buffered"));
    }
}
