//! Per-run TOML configuration, validated once at load: the operator-input
//! trust boundary, so code below it can assume a well-formed config.

mod provider;
mod report;
mod stage;

use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use serde::Deserialize;

pub use provider::{
    ClaudeCodeConfig, CodexConfig, CyberAccessProgram, ExecConfig, ExecOutput, OpenCodeConfig,
    ProviderConfig,
};
pub use report::ReportConfig;
pub use stage::{Stage, StagesConfig};

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub run: RunConfig,
    #[serde(default)]
    pub target: TargetConfig,
    #[serde(default)]
    pub reference: ReferenceConfig,
    pub provider: ProviderSelection,
    /// Keyed by the name `provider.default` refers to.
    pub providers: BTreeMap<String, ProviderConfig>,
    pub firewall: FirewallConfig,
    pub report: ReportConfig,
    pub stages: StagesConfig,
    #[serde(default)]
    pub feedback: FeedbackConfig,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunConfig {
    pub target_dir: PathBuf,
    pub scratch_root: PathBuf,
    pub out_dir: PathBuf,
    /// Max agents (hunters, or review batches) running at once.
    #[serde(default = "default_concurrency")]
    pub concurrency: usize,
    #[serde(default = "default_timeout_secs")]
    pub agent_timeout_secs: u64,
    /// Fork each hunter, and the critic, from recon's session so it inherits
    /// recon's context as a cached prefix instead of reading `recon.json`.
    #[serde(default = "enabled")]
    pub fork_hunters: bool,
    /// Have hunters write and run proof-of-concept code. Off by default: the
    /// PoC loop is the most token-hungry part of hunting.
    #[serde(default)]
    pub require_poc: bool,
    /// Delay between hunter launches, so forked hunters replaying recon's
    /// session do not hit the API as one rate-limited burst.
    #[serde(default = "default_hunter_stagger_ms")]
    pub hunter_stagger_ms: u64,
    /// The operator's skills, one `<name>/SKILL.md` each. Unset, or empty,
    /// means agents use none.
    #[serde(default)]
    pub skills_dir: Option<PathBuf>,
    /// Lead-less hunts recon appends, one per module no task scopes. Off by
    /// default: each costs a hunter.
    #[serde(default)]
    pub wildcard_tasks: usize,
}

impl RunConfig {
    pub fn agent_timeout(&self) -> Duration {
        Duration::from_secs(self.agent_timeout_secs)
    }
}

fn default_concurrency() -> usize {
    50
}

fn default_timeout_secs() -> u64 {
    1800
}

fn default_hunter_stagger_ms() -> u64 {
    750
}

fn enabled() -> bool {
    true
}

/// Where the target comes from and how its environment is readied. Without
/// `repo`, the target is expected mounted at `run.target_dir`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TargetConfig {
    /// Cloned into `run.target_dir`; the git host must be in `[firewall].allow`.
    pub repo: Option<String>,
    /// Branch, tag, or commit; defaults to the repo's default branch.
    #[serde(rename = "ref")]
    pub git_ref: Option<String>,
    /// A bash script the container runs as root before the firewall comes up,
    /// in the checked-out target, to install toolchains or build it. A failure
    /// stops the run, since agents would otherwise hunt a half-built target.
    pub setup: Option<String>,
    /// Shell commands run once in the target before any stage, e.g. to warm a
    /// package cache while the network is reachable. A failure only warns.
    pub prepare: Vec<String>,
    /// The project's name, which keys its cross-run memory. Defaults to the
    /// basename of `repo`, else of `run.target_dir`; set it for a mounted
    /// target, whose dir name is the same for every project.
    pub name: Option<String>,
}

/// A spec or known-good implementation cloned into `dir` and given to the
/// code-reading agents as ground truth. Disabled while `repo` is unset.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ReferenceConfig {
    pub repo: Option<String>,
    #[serde(rename = "ref")]
    pub git_ref: Option<String>,
    pub dir: PathBuf,
}

impl Default for ReferenceConfig {
    fn default() -> Self {
        Self {
            repo: None,
            git_ref: None,
            dir: PathBuf::from("/work/reference"),
        }
    }
}

impl ReferenceConfig {
    /// The clone directory iff a reference repo is configured.
    pub fn active_dir(&self) -> Option<&Path> {
        self.repo.as_ref().map(|_| self.dir.as_path())
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderSelection {
    pub default: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FirewallConfig {
    /// Hosts allowed for egress; read by `docker/init-firewall.sh`.
    pub allow: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct FeedbackConfig {
    /// Cap on persisted seeds, so the cross-run memory stays bounded.
    pub max_seeds: usize,
    /// Cap on persisted ruled-out claims, likewise.
    pub max_ruled_out: usize,
}

impl Default for FeedbackConfig {
    fn default() -> Self {
        Self {
            max_seeds: 200,
            max_ruled_out: 300,
        }
    }
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading config {}", path.display()))?;
        let cfg: Config =
            toml::from_str(&text).with_context(|| format!("parsing config {}", path.display()))?;
        cfg.validate()?;
        Ok(cfg)
    }

    fn validate(&self) -> Result<()> {
        ensure!(self.run.concurrency >= 1, "run.concurrency must be >= 1");
        ensure!(
            self.providers.contains_key(&self.provider.default),
            "provider.default = \"{}\" is not defined under [providers]",
            self.provider.default
        );
        for (name, provider) in &self.providers {
            provider.validate(name)?;
        }
        if let ProviderConfig::Codex(codex) = self.default_provider() {
            ensure!(
                !self.run.fork_hunters || codex.bypass_sandbox,
                "Codex with run.fork_hunters = true requires providers.{}.bypass_sandbox = true because a sandboxed fork cannot write the separate answer directory; alternatively set run.fork_hunters = false to keep sandboxing (salvage forks can still fail fast). Use bypass_sandbox = true only inside an appropriate external Docker security boundary",
                self.provider.default
            );
        }
        ensure!(
            !self.firewall.allow.is_empty(),
            "firewall.allow must list at least one host (default-deny egress)"
        );
        ensure!(
            !self.stages.enabled.is_empty(),
            "stages.enabled must list at least one stage"
        );
        ensure!(
            self.feedback.max_seeds >= 1,
            "feedback.max_seeds must be >= 1"
        );
        ensure!(
            self.feedback.max_ruled_out >= 1,
            "feedback.max_ruled_out must be >= 1"
        );
        let project = self.project();
        ensure!(
            is_dir_name(&project),
            "the project name {project:?} is not a plain directory name; set [target].name"
        );
        for (stage, model) in &self.stages.models {
            ensure!(
                stage.runs_agent(),
                "stages.models.{stage}: only stages that run an agent take a model ({})",
                agent_stage_names()
            );
            ensure!(!model.trim().is_empty(), "stages.models.{stage} is empty");
            if matches!(self.default_provider(), ProviderConfig::OpenCode(_)) {
                ensure!(
                    provider::is_provider_qualified_model(model),
                    "stages.models.{stage} = {model:?} is not an opencode model id; \
                     use the \"provider/model\" form"
                );
            }
        }
        self.report.validate()
    }

    /// The name the project's cross-run memory is kept under: `[target].name`,
    /// else the clone URL's basename, else the target dir's.
    pub fn project(&self) -> String {
        if let Some(name) = &self.target.name {
            return name.clone();
        }
        let from_url = self.target.repo.as_deref().and_then(|repo| {
            let trimmed = repo.trim_end_matches('/');
            let trimmed = trimmed.strip_suffix(".git").unwrap_or(trimmed);
            trimmed.rsplit('/').next().filter(|name| !name.is_empty())
        });
        match from_url {
            Some(name) => name.to_string(),
            None => self.run.target_dir.file_name().map_or_else(
                || "target".to_string(),
                |n| n.to_string_lossy().into_owned(),
            ),
        }
    }

    pub fn default_provider(&self) -> &ProviderConfig {
        &self.providers[&self.provider.default]
    }

    /// The model a stage's agents run on; `None` means the provider's `model`.
    /// The skip-reported judge answers yes/no over two short texts, so on
    /// claude-code it defaults to Haiku.
    pub fn stage_model(&self, stage: Stage) -> Option<String> {
        debug_assert!(stage.runs_agent(), "{stage} runs no agent");
        if let Some(model) = self.stages.models.get(&stage) {
            return Some(model.clone());
        }
        match (stage, self.default_provider()) {
            (Stage::SkipReported, ProviderConfig::ClaudeCode(_)) => {
                Some("claude-haiku-4-5".to_string())
            }
            _ => None,
        }
    }
}

/// One normal path component, so it names a dir under `out_dir` and no other.
fn is_dir_name(name: &str) -> bool {
    let mut components = Path::new(name).components();
    matches!(components.next(), Some(Component::Normal(_))) && components.next().is_none()
}

fn agent_stage_names() -> String {
    Stage::ALL
        .iter()
        .filter(|s| s.runs_agent())
        .map(|s| s.name())
        .collect::<Vec<_>>()
        .join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    const VALID: &str = r#"
[run]
target_dir = "/work/target"
scratch_root = "/work/scratch"
out_dir = "/work/out"
concurrency = 8

[provider]
default = "claude-code"

[providers.claude-code]
type = "claude-code"
model = "claude-opus-5"
extra_args = ["--dangerously-skip-permissions"]

[providers.opencode]
type = "opencode"
model = "anthropic/claude-opus-5"

[providers.codex]
type = "codex"
model = "configured-model"

[firewall]
allow = ["api.anthropic.com"]

[report]
sink = "sqlite"
path = "/work/out/findings.db"

[stages]
enabled = ["recon", "hunt", "validate", "report"]
"#;

    fn load(toml: &str) -> Result<Config> {
        let mut f = tempfile::NamedTempFile::new().unwrap();
        f.write_all(toml.as_bytes()).unwrap();
        Config::load(f.path())
    }

    /// The full error chain, so serde's cause under the load context shows.
    fn load_err(toml: &str) -> String {
        format!("{:#}", load(toml).unwrap_err())
    }

    #[test]
    fn parses_valid_config_and_applies_defaults() {
        let cfg = load(VALID).unwrap();
        assert_eq!(cfg.run.concurrency, 8);
        assert!(matches!(
            cfg.default_provider(),
            ProviderConfig::ClaudeCode(_)
        ));
        assert!(matches!(cfg.providers["codex"], ProviderConfig::Codex(_)));
        assert!(matches!(cfg.report, ReportConfig::Sqlite { .. }));
        assert_eq!(
            cfg.stages.enabled,
            [Stage::Recon, Stage::Hunt, Stage::Validate, Stage::Report]
        );
        assert_eq!(cfg.run.agent_timeout_secs, 1800);
        assert!(cfg.run.fork_hunters);
        assert!(!cfg.run.require_poc);
        assert!(cfg.run.skills_dir.is_none());
        assert_eq!(cfg.run.hunter_stagger_ms, 750);
        assert_eq!(cfg.feedback.max_seeds, 200);
        assert_eq!(cfg.feedback.max_ruled_out, 300);
        assert_eq!(cfg.run.wildcard_tasks, 0);
        assert!(cfg.target.prepare.is_empty());
        assert!(cfg.target.setup.is_none());
        assert!(cfg.reference.active_dir().is_none());
    }

    #[test]
    fn rejects_unknown_keys_instead_of_ignoring_them() {
        let bad = VALID.replace("concurrency = 8", "concurrency = 8\nmax_turns = 60");
        assert!(load_err(&bad).contains("max_turns"));
    }

    #[test]
    fn a_misconfigured_alternative_provider_fails_before_it_is_selected() {
        let bad = VALID.replace("\"anthropic/claude-opus-5\"", "\"kimi-k3\"");
        assert!(load_err(&bad).contains("providers.opencode.model"));
    }

    #[test]
    fn codex_is_a_builtin_provider_with_per_stage_model_overrides() {
        let configured = VALID
            .replace("default = \"claude-code\"", "default = \"codex\"")
            .replace("concurrency = 8", "concurrency = 8\nfork_hunters = false")
            .replace("enabled = [\"recon\", \"hunt\", \"validate\", \"report\"]", "enabled = [\"recon\", \"hunt\", \"validate\", \"report\"]\n\n[stages.models]\nhunt = \"stage-model\"");
        let cfg = load(&configured).unwrap();
        assert!(matches!(cfg.default_provider(), ProviderConfig::Codex(_)));
        assert_eq!(cfg.stage_model(Stage::Hunt).as_deref(), Some("stage-model"));
        assert_eq!(cfg.stage_model(Stage::Recon), None);
    }

    #[test]
    fn codex_sandbox_and_fork_choices_are_validated_at_config_load() {
        let codex = VALID.replace("default = \"claude-code\"", "default = \"codex\"");
        let error = load_err(&codex);
        assert!(error.contains("run.fork_hunters"), "got: {error}");
        assert!(error.contains("bypass_sandbox"), "got: {error}");

        let sandboxed_without_forks =
            codex.replace("concurrency = 8", "concurrency = 8\nfork_hunters = false");
        assert!(load(&sandboxed_without_forks).is_ok());

        let forks_with_explicit_bypass = codex.replace(
            "model = \"configured-model\"",
            "model = \"configured-model\"\nbypass_sandbox = true",
        );
        assert!(load(&forks_with_explicit_bypass).is_ok());
    }

    #[test]
    fn rejects_unknown_cyber_access_program_at_config_load() {
        let bad = VALID.replace(
            "type = \"codex\"\nmodel = \"configured-model\"",
            "type = \"codex\"\ncyber_access_program = \"not-a-program\"",
        );
        let error = load_err(&bad);
        assert!(error.contains("not-a-program"), "got: {error}");
    }

    #[test]
    fn rejects_unknown_default_provider() {
        let bad = VALID.replace("default = \"claude-code\"", "default = \"ghost\"");
        assert!(load_err(&bad).contains("not defined"));
    }

    #[test]
    fn rejects_empty_firewall_allowlist() {
        let bad = VALID.replace("allow = [\"api.anthropic.com\"]", "allow = []");
        assert!(load_err(&bad).contains("default-deny"));
    }

    #[test]
    fn rejects_zero_concurrency() {
        let bad = VALID.replace("concurrency = 8", "concurrency = 0");
        assert!(load_err(&bad).contains("concurrency"));
    }

    #[test]
    fn rejects_unknown_and_empty_stage_lists() {
        let bad = VALID.replace("\"report\"]", "\"report\", \"teleport\"]");
        assert!(load_err(&bad).contains("teleport"));
        let bad = VALID.replace(
            "enabled = [\"recon\", \"hunt\", \"validate\", \"report\"]",
            "enabled = []",
        );
        assert!(load_err(&bad).contains("at least one stage"));
    }

    #[test]
    fn report_sink_fields_are_checked_at_load() {
        let bad = VALID.replace(
            "sink = \"sqlite\"\npath = \"/work/out/findings.db\"",
            "sink = \"github\"\nrepo = \"not-a-slug\"",
        );
        assert!(load_err(&bad).contains("owner/repo"));
    }

    #[test]
    fn reference_parses_with_a_default_dir() {
        let cfg = load(&format!(
            "{VALID}\n[reference]\nrepo = \"https://github.com/lightning/bolts.git\"\nref = \"master\"\n"
        ))
        .unwrap();
        assert_eq!(cfg.reference.git_ref.as_deref(), Some("master"));
        assert_eq!(
            cfg.reference.active_dir(),
            Some(Path::new("/work/reference"))
        );
        let cfg = load(&format!(
            "{VALID}\n[reference]\nrepo = \"https://x/y.git\"\ndir = \"/work/spec\"\n"
        ))
        .unwrap();
        assert_eq!(cfg.reference.active_dir(), Some(Path::new("/work/spec")));
    }

    #[test]
    fn target_prepare_and_setup_parse() {
        let cfg = load(&format!(
            "{VALID}\n[target]\nprepare = [\"go mod download\"]\nsetup = '''\napt-get install -y jq\ngo build ./...\n'''\n"
        ))
        .unwrap();
        assert_eq!(cfg.target.prepare, vec!["go mod download"]);
        assert_eq!(
            cfg.target.setup.as_deref(),
            Some("apt-get install -y jq\ngo build ./...\n")
        );
    }

    #[test]
    fn the_project_is_named_by_target_name_then_repo_then_target_dir() {
        let project =
            |target: &str| load(&format!("{VALID}\n[target]\n{target}\n")).map(|c| c.project());
        assert_eq!(load(VALID).unwrap().project(), "target");
        assert_eq!(
            project("repo = \"https://github.com/lightningnetwork/lnd.git/\"").unwrap(),
            "lnd"
        );
        assert_eq!(
            project("repo = \"https://github.com/o/lnd\"").unwrap(),
            "lnd"
        );
        assert_eq!(project("repo = \"\"").unwrap(), "target");
        assert_eq!(
            project("repo = \"https://github.com/o/lnd.git\"\nname = \"lnd-taproot\"").unwrap(),
            "lnd-taproot"
        );
    }

    #[test]
    fn rejects_a_project_name_that_is_not_one_dir() {
        for name in ["", ".", "..", "a/b", "/abs"] {
            let bad = format!("{VALID}\n[target]\nname = {name:?}\n");
            assert!(load_err(&bad).contains("[target].name"), "{name:?}");
        }
        let bad = format!("{VALID}\n[target]\nrepo = \"https://x/..\"\n");
        assert!(load_err(&bad).contains("[target].name"));
    }

    #[test]
    fn stage_models_override_the_provider_model_per_stage() {
        let cfg = load(VALID).unwrap();
        assert_eq!(cfg.stage_model(Stage::Hunt), None);
        assert_eq!(
            cfg.stage_model(Stage::SkipReported).as_deref(),
            Some("claude-haiku-4-5")
        );

        let cfg = load(&format!(
            "{VALID}\n[stages.models]\nvalidate = \"claude-sonnet-5\"\nskip-reported = \"x\"\n"
        ))
        .unwrap();
        assert_eq!(
            cfg.stage_model(Stage::Validate).as_deref(),
            Some("claude-sonnet-5")
        );
        assert_eq!(cfg.stage_model(Stage::SkipReported).as_deref(), Some("x"));
    }

    #[test]
    fn stage_models_are_checked_at_load() {
        let bad = format!("{VALID}\n[stages.models]\nreport = \"claude-opus-5\"\n");
        assert!(load_err(&bad).contains("stages.models.report"));

        let opencode = VALID.replace("default = \"claude-code\"", "default = \"opencode\"");
        let bad = format!("{opencode}\n[stages.models]\nhunt = \"kimi-k3\"\n");
        assert!(load_err(&bad).contains("provider/model"));
        // opencode keeps its own model for the judge.
        let cfg = load(&opencode).unwrap();
        assert_eq!(cfg.stage_model(Stage::SkipReported), None);
    }
}
