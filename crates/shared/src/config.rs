use anyhow::{Context, Result, bail};
use arc_swap::ArcSwap;
use serde::Deserialize;
use std::{
    fs,
    path::{Path, PathBuf},
    sync::Arc,
    time::SystemTime,
};

#[derive(Clone, Debug, Deserialize)]
pub struct PolicyFile {
    #[serde(default = "default_version")]
    pub version: u32,
    #[serde(default)]
    pub policies: Vec<Policy>,
    pub model: Option<ModelConfig>,
    #[serde(default)]
    pub limits: Limits,
}

fn default_version() -> u32 {
    1
}

#[derive(Clone, Debug, Deserialize)]
pub struct Policy {
    pub id: String,
    #[serde(default)]
    pub description: String,
    pub phases: Vec<Phase>,
    #[serde(default)]
    pub target: PolicyTarget,
    /// Evaluated against the body and, on responses, the paired request body.
    pub llm: Option<LlmCheck>,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PolicyTarget {
    #[default]
    All,
    Llm,
    Mcp,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Phase {
    Request,
    Response,
}

impl Phase {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Request => "request",
            Self::Response => "response",
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
pub struct LlmCheck {
    pub instruction: String,
    #[serde(default = "default_allow_threshold")]
    pub allow_threshold: f64,
    #[serde(default = "default_deny_threshold")]
    pub deny_threshold: f64,
    #[serde(default)]
    pub violation_criteria: Option<String>,
    #[serde(default)]
    pub compliance_criteria: Option<String>,
}

fn default_allow_threshold() -> f64 {
    0.2
}
fn default_deny_threshold() -> f64 {
    0.8
}

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ModelProvider {
    /// OpenAI's typed Decisions API (`POST /v1/decisions`).
    #[default]
    OpenaiDecisions,
    /// Microsoft Foundry's System One API.
    MicrosoftFoundryDecisions,
}

impl ModelProvider {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::OpenaiDecisions => "openai_decisions",
            Self::MicrosoftFoundryDecisions => "microsoft_foundry_decisions",
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
pub struct ModelConfig {
    #[serde(default)]
    pub provider: ModelProvider,
    /// OpenAI Decisions accepts the full `/v1/decisions` URL. Microsoft
    /// Foundry accepts its resource endpoint; the System One path is appended.
    pub endpoint: String,
    pub model: String,
    #[serde(default = "default_api_key_env")]
    pub api_key_env: String,
    #[serde(default = "default_timeout")]
    pub timeout_seconds: u64,
}

fn default_api_key_env() -> String {
    "OPENAI_API_KEY".into()
}
fn default_timeout() -> u64 {
    8
}

#[derive(Clone, Debug, Deserialize)]
pub struct Limits {
    #[serde(default = "default_body_limit")]
    pub max_body_bytes: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_body_bytes: default_body_limit(),
        }
    }
}
fn default_body_limit() -> usize {
    2 * 1024 * 1024
}

impl PolicyFile {
    pub fn load(path: &Path) -> Result<Self> {
        let source = fs::read_to_string(path)
            .with_context(|| format!("read policy file {}", path.display()))?;
        let mut file: Self = serde_yaml_ng::from_str(&source)
            .with_context(|| format!("parse policy file {}", path.display()))?;
        file.validate()?;
        Ok(file)
    }

    pub fn validate(&mut self) -> Result<()> {
        if self.version != 1 {
            bail!("unsupported policy version {}; expected 1", self.version);
        }
        if self.limits.max_body_bytes == 0 {
            bail!("limits.max_body_bytes must be greater than zero");
        }
        let mut ids = std::collections::HashSet::new();
        for policy in &mut self.policies {
            if policy.id.trim().is_empty() {
                bail!("policy id cannot be empty");
            }
            if !ids.insert(policy.id.clone()) {
                bail!("duplicate policy id: {}", policy.id);
            }
            if policy.phases.is_empty() {
                bail!("policy {} must specify at least one phase", policy.id);
            }
        }
        if let Some(model) = &self.model {
            if model.endpoint.trim().is_empty() || model.model.trim().is_empty() {
                bail!("model.endpoint and model.model must not be empty");
            }
            if model.timeout_seconds == 0 {
                bail!("model.timeout_seconds must be greater than zero");
            }
        }
        for policy in &self.policies {
            if policy.llm.is_some() && self.model.is_none() {
                bail!("policy {} uses llm but no model is configured", policy.id);
            }
            for check in policy.llm.iter() {
                if check.instruction.trim().is_empty() {
                    bail!("policy {} has an empty LLM instruction", policy.id);
                }
                if !check.allow_threshold.is_finite()
                    || !check.deny_threshold.is_finite()
                    || !(0.0..=1.0).contains(&check.allow_threshold)
                    || !(0.0..=1.0).contains(&check.deny_threshold)
                    || check.allow_threshold >= check.deny_threshold
                {
                    bail!(
                        "policy {} llm thresholds must satisfy 0 <= allow_threshold < deny_threshold <= 1",
                        policy.id
                    );
                }
            }
        }
        Ok(())
    }

    pub fn watch(path: PathBuf, target: Arc<ArcSwap<Self>>) {
        tokio::spawn(async move {
            let mut observed = modified(&path);
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(2));
            loop {
                interval.tick().await;
                let now = modified(&path);
                if now.is_some() && now != observed {
                    match Self::load(&path) {
                        Ok(next) => {
                            target.store(Arc::new(next));
                            observed = now;
                            tracing::info!(path = %path.display(), "reloaded guardrail policies");
                        }
                        Err(error) => {
                            tracing::warn!(%error, path = %path.display(), "policy reload rejected; retaining previous config");
                            observed = now;
                        }
                    }
                }
            }
        });
    }
}

fn modified(path: &Path) -> Option<SystemTime> {
    path.metadata().ok()?.modified().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sample_policy_file_is_valid() {
        let mut policies: PolicyFile =
            serde_yaml_ng::from_str(include_str!("../../../config/policies.yaml")).unwrap();
        policies.validate().unwrap();
        assert_eq!(policies.policies.len(), 3);
    }

    fn validate_yaml(yaml: &str) -> anyhow::Result<PolicyFile> {
        let mut file: PolicyFile = serde_yaml_ng::from_str(yaml)?;
        file.validate()?;
        Ok(file)
    }

    #[test]
    fn fills_defaults_for_minimal_policy() {
        let file = validate_yaml("policies:\n  - id: basic\n    phases: [request]\n").unwrap();
        let policy = &file.policies[0];
        assert_eq!(file.version, 1);
        assert_eq!(file.limits.max_body_bytes, 2 * 1024 * 1024);
        assert_eq!(policy.description, "");
        assert_eq!(Phase::Response.as_str(), "response");
    }

    #[test]
    fn rejects_duplicate_ids_and_empty_phases() {
        let duplicate =
            "policies:\n  - {id: same, phases: [request]}\n  - {id: same, phases: [response]}\n";
        assert!(
            validate_yaml(duplicate)
                .unwrap_err()
                .to_string()
                .contains("duplicate policy id")
        );
        let empty = "policies:\n  - {id: empty, phases: []}\n";
        assert!(
            validate_yaml(empty)
                .unwrap_err()
                .to_string()
                .contains("at least one phase")
        );
    }

    #[test]
    fn rejects_invalid_model_configuration() {
        let missing_model =
            "policies:\n  - id: llm\n    phases: [request]\n    llm: {instruction: check}\n";
        assert!(
            validate_yaml(missing_model)
                .unwrap_err()
                .to_string()
                .contains("no model")
        );

        let invalid_thresholds = "model: {endpoint: http://localhost, model: demo}\npolicies:\n  - id: llm\n    phases: [request]\n    llm: {instruction: check, allow_threshold: 0.8, deny_threshold: 0.2}\n";
        assert!(
            validate_yaml(invalid_thresholds)
                .unwrap_err()
                .to_string()
                .contains("thresholds")
        );

        let zero_timeout = "model: {endpoint: http://localhost, model: demo, timeout_seconds: 0}\n";
        assert!(
            validate_yaml(zero_timeout)
                .unwrap_err()
                .to_string()
                .contains("timeout_seconds")
        );
    }
}
