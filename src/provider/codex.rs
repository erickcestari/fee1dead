//! Codex CLI adapter: `codex exec --json` and `codex exec fork --json`.
//! Supports optional Daybreak access, per-stage reasoning effort, and session forks.

use std::ops::ControlFlow;
use std::path::PathBuf;

use anyhow::{Result, bail, ensure};
use async_trait::async_trait;
use serde_json::Value;
use tokio::process::Command;

use super::error::limit_error;
use super::final_output::{clear_final_output, read_final_output, with_final_output_instruction};
use super::stream::{StreamObserver, run_streaming};
use super::usage::tokens;
use super::{AgentRequest, AgentResult, AgentRunner, Usage};
use crate::config::CodexConfig;

pub struct CodexRunner {
    name: String,
    cfg: CodexConfig,
}

impl CodexRunner {
    pub fn new(name: String, cfg: CodexConfig) -> Self {
        Self { name, cfg }
    }
}

/// The `codex` argv and the directory to run it in.
fn build_invocation(
    req: &AgentRequest,
    cfg: &CodexConfig,
    model: Option<&str>,
) -> Result<(Vec<String>, PathBuf)> {
    let cwd = match &req.resume {
        Some(r) => r.project_dir.clone(),
        None => req.working_dir.clone(),
    };
    if req.resume.is_some() && !cfg.bypass_sandbox {
        ensure!(
            req.output_dir == cwd,
            "Codex session forks cannot write their answer file when its directory differs from the forked project directory with the sandbox enabled; set run.fork_hunters = false or configure bypass_sandbox = true only inside an appropriate container boundary"
        );
    }

    let mut args = vec!["exec".to_string()];
    if req.resume.is_some() {
        args.push("fork".to_string());
    }
    args.push("--json".to_string());
    args.push("--skip-git-repo-check".to_string());
    if cfg.bypass_sandbox {
        args.push("--dangerously-bypass-approvals-and-sandbox".to_string());
    }
    if req.resume.is_none() {
        args.extend(["--cd".to_string(), cwd.to_string_lossy().into_owned()]);
        if !req.output_dir.starts_with(&cwd) && !cfg.bypass_sandbox {
            args.extend([
                "--add-dir".to_string(),
                req.output_dir.to_string_lossy().into_owned(),
            ]);
        }
    }
    if let Some(model) = model {
        args.extend(["--model".to_string(), model.to_string()]);
    }
    if let Some(program) = cfg.cyber_access_program {
        args.extend([
            "--cyber-access-program".to_string(),
            program.as_str().to_string(),
        ]);
    }
    args.extend([
        "-c".to_string(),
        format!("model_reasoning_effort=\"{}\"", req.effort.as_str()),
    ]);
    args.extend(cfg.extra_args.iter().cloned());

    let prompt = with_final_output_instruction(&req.prompt, &req.output_dir);
    args.push("--".to_string());
    if let Some(r) = &req.resume {
        args.push(r.session_id.clone());
    }
    args.push(prompt);
    Ok((args, cwd))
}

#[derive(Debug, Default)]
struct CodexStream {
    session_id: Option<String>,
    /// Last assistant message text, used as fallback when no answer file is written.
    text: String,
    /// Message of the last error / turn.failed event.
    error: Option<String>,
}

impl StreamObserver for CodexStream {
    fn observe(&mut self, line: &str) -> ControlFlow<()> {
        let Ok(event) = serde_json::from_str::<Value>(line) else {
            return ControlFlow::Continue(());
        };
        match event["type"].as_str() {
            Some("thread.started") => {
                if let Some(id) = event["thread_id"].as_str() {
                    self.session_id = Some(id.to_owned());
                }
            }
            Some("item.completed") => {
                let item = &event["item"];
                if item["type"].as_str() == Some("agent_message")
                    && let Some(text) = item["text"].as_str()
                {
                    if !self.text.is_empty() {
                        self.text.push('\n');
                    }
                    self.text.push_str(text);
                }
            }
            Some("turn.failed") => {
                self.error = Some(error_message(&event["error"]));
            }
            Some("error") => {
                let msg = event["message"]
                    .as_str()
                    .map(str::to_owned)
                    .unwrap_or_else(|| error_message(&event["error"]));
                self.error = Some(msg);
            }
            _ => {}
        }
        ControlFlow::Continue(())
    }

    fn session_id(&self) -> Option<&str> {
        self.session_id.as_deref()
    }
}

/// One turn's token usage from Codex's `turn.completed` JSONL event.
pub(super) fn usage(event: &Value) -> Option<Usage> {
    if event["type"] != "turn.completed" || event["usage"].is_null() {
        return None;
    }
    Some(Usage {
        // Codex's JSONL usage event has token counts but no reported price.
        total_cost_usd: None,
        input_tokens: tokens(event, "/usage/input_tokens"),
        output_tokens: tokens(event, "/usage/output_tokens"),
        cache_read_input_tokens: tokens(event, "/usage/cached_input_tokens"),
        cache_creation_input_tokens: 0,
    })
}

fn error_message(error: &Value) -> String {
    if let Some(msg) = error["message"].as_str() {
        return msg.to_string();
    }
    match error {
        Value::Null => "unknown error".to_string(),
        Value::String(s) => s.clone(),
        _ => error.to_string(),
    }
}

#[async_trait]
impl AgentRunner for CodexRunner {
    fn name(&self) -> &str {
        &self.name
    }

    async fn run(&self, req: AgentRequest) -> Result<AgentResult> {
        let model = req.model.as_deref().or(self.cfg.model.as_deref());
        let (args, cwd) = build_invocation(&req, &self.cfg, model)?;
        clear_final_output(&req).await?;

        let mut cmd = Command::new("codex");
        cmd.args(&args).current_dir(&cwd);

        let mut stream = CodexStream::default();
        let exit = run_streaming(cmd, &req, &mut stream).await?;

        if let Some(msg) = stream.error {
            if let Some(err) = limit_error(&msg) {
                return Err(err.into());
            }
            bail!("codex reported an error: {msg}");
        }
        if exit.code != 0 {
            let detail = exit.stderr.trim();
            if let Some(err) = limit_error(detail) {
                return Err(err.into());
            }
            bail!("codex exited with code {}: stderr=[{detail}]", exit.code);
        }
        let stdout = read_final_output(&req, &stream.text).await;
        Ok(AgentResult {
            stdout,
            session_id: stream.session_id,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::CyberAccessProgram;
    use crate::provider::{Effort, ProviderError, ResumeSession};
    use std::time::Duration;

    fn req() -> AgentRequest {
        AgentRequest::new(
            "find bugs".into(),
            PathBuf::from("/work/scratch/t1"),
            Duration::from_secs(1),
            Effort::Xhigh,
        )
    }

    fn arg_after<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
        args.iter()
            .position(|a| a == flag)
            .map(|i| args[i + 1].as_str())
    }

    #[test]
    fn invocation_sets_model_effort_and_explicit_optional_flags() {
        let mut request = req();
        request.output_dir = PathBuf::from("/work/scratch/output/t1");
        request.extra_dirs = vec![PathBuf::from("/work/reference")];
        let config = CodexConfig {
            cyber_access_program: Some(CyberAccessProgram::DaybreakBlue),
            extra_args: vec!["--extra-flag".into()],
            ..CodexConfig::default()
        };
        let (args, cwd) = build_invocation(&request, &config, Some("model-id")).unwrap();
        assert_eq!(args[0], "exec");
        assert!(args.contains(&"--json".to_string()));
        assert!(args.contains(&"--skip-git-repo-check".to_string()));
        assert!(!args.contains(&"--dangerously-bypass-approvals-and-sandbox".to_string()));
        assert_eq!(arg_after(&args, "--cd"), Some("/work/scratch/t1"));
        assert_eq!(
            arg_after(&args, "--add-dir"),
            Some("/work/scratch/output/t1")
        );
        assert!(!args.iter().any(|arg| arg == "/work/reference"));
        assert_eq!(arg_after(&args, "--model"), Some("model-id"));
        assert!(args.contains(&"--extra-flag".to_string()));
        assert_eq!(
            arg_after(&args, "--cyber-access-program"),
            Some("daybreak_blue")
        );
        assert_eq!(
            arg_after(&args, "-c"),
            Some("model_reasoning_effort=\"xhigh\"")
        );
        assert_eq!(cwd, PathBuf::from("/work/scratch/t1"));
        assert_eq!(args[args.len() - 2], "--");
        assert!(args.last().unwrap().starts_with("find bugs"));
    }

    #[test]
    fn resume_forks_in_the_original_project_dir() {
        let request = AgentRequest {
            resume: Some(ResumeSession {
                session_id: "thread-123".into(),
                project_dir: PathBuf::from("/work/target"),
            }),
            output_dir: PathBuf::from("/work/target"),
            ..req()
        };
        let (args, cwd) = build_invocation(&request, &CodexConfig::default(), None).unwrap();
        assert_eq!(args[0], "exec");
        assert_eq!(args[1], "fork");
        assert!(!args.contains(&"--cd".to_string()));
        assert!(!args.contains(&"--add-dir".to_string()));
        assert_eq!(cwd, PathBuf::from("/work/target"));
        assert_eq!(args[args.len() - 3], "--");
        assert_eq!(args[args.len() - 2], "thread-123");
        assert!(args.last().unwrap().starts_with("find bugs"));
    }

    #[test]
    fn sandboxed_fork_refuses_answer_output_outside_project_dir() {
        let request = AgentRequest {
            resume: Some(ResumeSession {
                session_id: "thread-123".into(),
                project_dir: PathBuf::from("/work/target"),
            }),
            ..req()
        };
        let error = build_invocation(&request, &CodexConfig::default(), None).unwrap_err();
        assert!(error.to_string().contains("cannot write their answer file"));
    }

    #[test]
    fn bypassed_fork_can_use_scratch_output_without_add_dir() {
        let request = AgentRequest {
            resume: Some(ResumeSession {
                session_id: "thread-123".into(),
                project_dir: PathBuf::from("/work/target"),
            }),
            ..req()
        };
        let config = CodexConfig {
            bypass_sandbox: true,
            ..CodexConfig::default()
        };
        let (args, _) = build_invocation(&request, &config, None).unwrap();
        assert!(args.contains(&"--dangerously-bypass-approvals-and-sandbox".to_string()));
        assert!(!args.contains(&"--add-dir".to_string()));
    }

    #[test]
    fn stream_tracks_session_text_usage_and_classifiable_errors() {
        let mut stream = CodexStream::default();
        for line in [
            r#"{"type":"thread.started","thread_id":"thread-123"}"#,
            "non-json notice",
            r#"{"type":"item.completed","item":{"type":"reasoning","text":"thinking"}}"#,
            r#"{"type":"item.completed","item":{"type":"agent_message","text":"done"}}"#,
        ] {
            assert!(stream.observe(line).is_continue());
        }
        assert_eq!(stream.session_id(), Some("thread-123"));
        assert_eq!(stream.text, "done");
        assert!(stream.error.is_none());

        let turn: Value = serde_json::from_str(
            r#"{"type":"turn.completed","usage":{"input_tokens":1000,"cached_input_tokens":800,"output_tokens":50}}"#,
        )
        .unwrap();
        assert_eq!(
            usage(&turn),
            Some(Usage {
                total_cost_usd: None,
                input_tokens: 1000,
                output_tokens: 50,
                cache_read_input_tokens: 800,
                cache_creation_input_tokens: 0,
            })
        );

        assert!(
            stream
                .observe(r#"{"type":"turn.failed","error":{"message":"rate limit exceeded"}}"#)
                .is_continue()
        );
        assert!(matches!(
            limit_error(stream.error.as_deref().unwrap()),
            Some(ProviderError::RateLimited(_))
        ));
    }
}
