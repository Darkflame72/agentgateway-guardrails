use agentgateway_guardrails_shared::{
    config::{Phase, PolicyFile, PolicyTarget},
    evaluator::Evaluator,
};
use prost_types::{Struct, Value as ProtoValue, value::Kind};
use serde_json::{Value, json};
use std::sync::Arc;
use tonic::{Request, Response, Status};

use crate::proto::{
    AuthorizationError, McpRequest, McpRequestResult, McpResponse, McpResponseResult, Pass,
    authorization_error::Code, ext_mcp_server::ExtMcp, mcp_request_result, mcp_response_result,
};

#[derive(Clone)]
pub struct McpGuardrailsService {
    config: Arc<arc_swap::ArcSwap<PolicyFile>>,
    evaluator: Evaluator,
}

impl McpGuardrailsService {
    pub fn new(config: Arc<arc_swap::ArcSwap<PolicyFile>>, evaluator: Evaluator) -> Self {
        Self { config, evaluator }
    }
}

#[tonic::async_trait]
impl ExtMcp for McpGuardrailsService {
    async fn check_request(
        &self,
        request: Request<McpRequest>,
    ) -> Result<Response<McpRequestResult>, Status> {
        let request = request.into_inner();
        let config = self.config.load_full();
        if request
            .mcp_request
            .as_ref()
            .is_some_and(|body| body.len() > config.limits.max_body_bytes)
        {
            let reason = format!(
                "MCP request exceeds max_body_bytes ({})",
                config.limits.max_body_bytes
            );
            tracing::warn!(method = %request.method, reason = %reason, "MCP request rejected");
            return Ok(Response::new(McpRequestResult {
                result: Some(mcp_request_result::Result::Error(resource_exhausted(
                    reason,
                ))),
                header_mutation: None,
                metadata: None,
            }));
        }
        let params = match request.mcp_request.as_deref() {
            Some(bytes) => match serde_json::from_slice(bytes) {
                Ok(params) => params,
                Err(error) => {
                    tracing::warn!(method = %request.method, reason = %error, "MCP request rejected: invalid params");
                    return Ok(Response::new(McpRequestResult {
                        result: Some(mcp_request_result::Result::Error(AuthorizationError {
                            code: Code::Invalid as i32,
                            reason: format!("invalid MCP request params: {error}"),
                            mcp_error: None,
                        })),
                        header_mutation: None,
                        metadata: None,
                    }));
                }
            },
            None => Value::Null,
        };
        let context = request_context(
            &request.method,
            request.service_names,
            request.metadata_context.as_ref(),
            params,
            request.headers.iter().map(|header| {
                json!({"name": header.key, "value": String::from_utf8_lossy(&header.value)})
            }),
        );
        let bytes =
            serde_json::to_vec(&context).map_err(|error| Status::internal(error.to_string()))?;
        let result = self
            .evaluator
            .evaluate_for_target(&config, Phase::Request, &bytes, None, PolicyTarget::Mcp)
            .await
            .map_err(|error| {
                Status::internal(format!("MCP request policy evaluation failed: {error}"))
            })?;
        let outcome = if result.allowed {
            mcp_request_result::Result::Pass(Pass {})
        } else {
            mcp_request_result::Result::Error(authorization_error(&result.matched))
        };
        Ok(Response::new(McpRequestResult {
            result: Some(outcome),
            header_mutation: None,
            metadata: None,
        }))
    }

    async fn check_response(
        &self,
        request: Request<McpResponse>,
    ) -> Result<Response<McpResponseResult>, Status> {
        let response = request.into_inner();
        let config = self.config.load_full();
        if response.mcp_response.len() > config.limits.max_body_bytes {
            let reason = format!(
                "MCP response exceeds max_body_bytes ({})",
                config.limits.max_body_bytes
            );
            tracing::warn!(method = %response.method, reason = %reason, "MCP response rejected");
            return Ok(Response::new(McpResponseResult {
                result: Some(mcp_response_result::Result::Error(resource_exhausted(
                    reason,
                ))),
            }));
        }
        let result = match serde_json::from_slice(&response.mcp_response) {
            Ok(result) => result,
            Err(error) => {
                tracing::warn!(method = %response.method, reason = %error, "MCP response rejected: invalid JSON");
                return Err(Status::invalid_argument(format!(
                    "invalid MCP response JSON: {error}"
                )));
            }
        };
        let context = request_context(
            &response.method,
            response.service_names,
            response.metadata_context.as_ref(),
            result,
            std::iter::empty::<Value>(),
        );
        let bytes =
            serde_json::to_vec(&context).map_err(|error| Status::internal(error.to_string()))?;
        let evaluation = self
            .evaluator
            .evaluate_for_target(&config, Phase::Response, &bytes, None, PolicyTarget::Mcp)
            .await
            .map_err(|error| {
                Status::internal(format!("MCP response policy evaluation failed: {error}"))
            })?;
        let outcome = if evaluation.allowed {
            mcp_response_result::Result::Pass(Pass {})
        } else {
            mcp_response_result::Result::Error(authorization_error(&evaluation.matched))
        };
        Ok(Response::new(McpResponseResult {
            result: Some(outcome),
        }))
    }
}

fn authorization_error(
    results: &[agentgateway_guardrails_shared::evaluator::PolicyResult],
) -> AuthorizationError {
    let reason = results
        .iter()
        .map(|result| format!("{}: {}", result.policy_id, result.reason))
        .collect::<Vec<_>>()
        .join("; ");
    tracing::warn!(policy_reason = %reason, "MCP request rejected by guardrails");
    AuthorizationError {
        code: Code::PermissionDenied as i32,
        reason,
        mcp_error: None,
    }
}

fn resource_exhausted(reason: String) -> AuthorizationError {
    AuthorizationError {
        code: Code::ResourceExhausted as i32,
        reason,
        mcp_error: None,
    }
}

fn request_context<'a>(
    method: &str,
    service_names: Vec<String>,
    metadata: Option<&Struct>,
    payload: Value,
    headers: impl Iterator<Item = Value> + 'a,
) -> Value {
    json!({
        "method": method,
        "service_names": service_names,
        "metadata_context": metadata.map(struct_to_json).unwrap_or(Value::Null),
        "payload": payload,
        "headers": headers.collect::<Vec<_>>(),
    })
}

fn struct_to_json(value: &Struct) -> Value {
    Value::Object(
        value
            .fields
            .iter()
            .map(|(key, value)| (key.clone(), proto_value_to_json(value)))
            .collect(),
    )
}

fn proto_value_to_json(value: &ProtoValue) -> Value {
    match value.kind.as_ref() {
        Some(Kind::NullValue(_)) | None => Value::Null,
        Some(Kind::NumberValue(number)) => serde_json::Number::from_f64(*number)
            .map(Value::Number)
            .unwrap_or(Value::Null),
        Some(Kind::StringValue(string)) => Value::String(string.clone()),
        Some(Kind::BoolValue(boolean)) => Value::Bool(*boolean),
        Some(Kind::StructValue(value)) => struct_to_json(value),
        Some(Kind::ListValue(values)) => {
            Value::Array(values.values.iter().map(proto_value_to_json).collect())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::{authorization_error::Code, mcp_request_result, mcp_response_result};
    use agentgateway_guardrails_shared::{config::Limits, observability::Telemetry};
    use arc_swap::ArcSwap;

    fn service() -> McpGuardrailsService {
        let mut config = PolicyFile {
            version: 1,
            policies: Vec::new(),
            model: None,
            limits: Limits::default(),
        };
        config.validate().unwrap();
        McpGuardrailsService::new(
            Arc::new(ArcSwap::from_pointee(config)),
            Evaluator::with_telemetry(Telemetry::noop()).unwrap(),
        )
    }

    #[tokio::test]
    async fn passes_valid_mcp_requests_to_the_upstream() {
        let request = McpRequest {
            service_names: vec!["weather".into()],
            method: "tools/call".into(),
            metadata_context: None,
            mcp_request: Some(br#"{"name":"forecast","arguments":{"city":"London"}}"#.to_vec()),
            headers: Vec::new(),
        };
        let response = service()
            .check_request(Request::new(request))
            .await
            .unwrap()
            .into_inner();
        assert!(matches!(
            response.result,
            Some(mcp_request_result::Result::Pass(_))
        ));
    }

    #[tokio::test]
    async fn rejects_invalid_mcp_params_with_invalid_request_code() {
        let request = McpRequest {
            method: "tools/call".into(),
            mcp_request: Some(b"not json".to_vec()),
            ..Default::default()
        };
        let response = service()
            .check_request(Request::new(request))
            .await
            .unwrap()
            .into_inner();
        let Some(mcp_request_result::Result::Error(error)) = response.result else {
            panic!("expected invalid MCP request error");
        };
        assert_eq!(error.code, Code::Invalid as i32);
        assert!(error.reason.contains("invalid MCP request params"));
    }

    #[tokio::test]
    async fn rejects_oversized_mcp_request_with_resource_exhausted() {
        let service = service();
        let mut config = (**service.config.load()).clone();
        config.limits.max_body_bytes = 1;
        service.config.store(Arc::new(config));
        let response = service
            .check_request(Request::new(McpRequest {
                method: "tools/call".into(),
                mcp_request: Some(br#"{}"#.to_vec()),
                ..Default::default()
            }))
            .await
            .unwrap()
            .into_inner();
        let Some(mcp_request_result::Result::Error(error)) = response.result else {
            panic!("expected resource exhausted error");
        };
        assert_eq!(error.code, Code::ResourceExhausted as i32);
        assert!(error.reason.contains("max_body_bytes"));
    }

    #[tokio::test]
    async fn rejects_oversized_mcp_response_with_resource_exhausted() {
        let service = service();
        let mut config = (**service.config.load()).clone();
        config.limits.max_body_bytes = 1;
        service.config.store(Arc::new(config));
        let response = service
            .check_response(Request::new(McpResponse {
                method: "tools/call".into(),
                mcp_response: br#"{}"#.to_vec(),
                ..Default::default()
            }))
            .await
            .unwrap()
            .into_inner();
        let Some(mcp_response_result::Result::Error(error)) = response.result else {
            panic!("expected resource exhausted error");
        };
        assert_eq!(error.code, Code::ResourceExhausted as i32);
        assert!(error.reason.contains("max_body_bytes"));
    }

    #[test]
    fn converts_gateway_metadata_context_to_json() {
        let metadata = Struct {
            fields: [(
                "tenant".into(),
                ProtoValue {
                    kind: Some(Kind::StringValue("north".into())),
                },
            )]
            .into(),
        };
        let context = request_context(
            "tools/call",
            vec!["weather".into()],
            Some(&metadata),
            json!({"arguments":{"city":"London"}}),
            [json!({"name":"x-tenant","value":"north"})].into_iter(),
        );
        assert_eq!(context["method"], "tools/call");
        assert_eq!(context["service_names"][0], "weather");
        assert_eq!(context["metadata_context"]["tenant"], "north");
        assert_eq!(context["payload"]["arguments"]["city"], "London");
        assert_eq!(context["headers"][0]["name"], "x-tenant");
    }
}
