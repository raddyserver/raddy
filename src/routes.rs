use std::{collections::BTreeMap, path::PathBuf};

use anyhow::{Context, Result, bail};
use http::{HeaderName, HeaderValue, Method, uri::PathAndQuery};
use serde::{Deserialize, Serialize};

use crate::config::{ProxySettings, RespondConfig, validate_http_upstreams};

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct RequestMatcher {
    pub paths: Vec<String>,
    pub methods: Vec<String>,
    pub headers: BTreeMap<String, Vec<String>>,
    pub query: Option<BTreeMap<String, Vec<String>>>,
    pub path_regexp: Option<RegexpMatcher>,
    pub header_regexp: BTreeMap<String, RegexpMatcher>,
    pub expression: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remote_ip: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remote_ip_file: Vec<PathBuf>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub client_ip: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub client_ip_file: Vec<PathBuf>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RegexpMatcher {
    #[serde(default)]
    pub name: String,
    pub pattern: String,
}

impl RegexpMatcher {
    pub(crate) fn compile(&self) -> Result<regex::Regex> {
        if !self.name.is_empty()
            && !self
                .name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        {
            bail!("invalid regexp name: {:?}", self.name);
        }
        Ok(regex::RegexBuilder::new(&normalize_regexp(&self.pattern))
            .size_limit(2 * 1024 * 1024)
            .build()?)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ClassStart {
    None,
    Open,
    Negated,
}

fn normalize_regexp(pattern: &str) -> String {
    let mut normalized = String::with_capacity(pattern.len());
    let mut chars = pattern.chars().peekable();
    let mut class_depth: usize = 0;
    let mut class_start = ClassStart::None;
    let mut extended = false;
    let mut flag_stack: Vec<bool> = Vec::new();
    while let Some(ch) = chars.next() {
        let in_class = class_depth > 0;
        if !in_class && extended && ch == '#' {
            normalized.push(ch);
            for comment_ch in chars.by_ref() {
                normalized.push(comment_ch);
                if comment_ch == '\n' {
                    break;
                }
            }
            continue;
        }
        match ch {
            '\\' => {
                class_start = ClassStart::None;
                let replacement = match chars.next() {
                    Some('Q') => {
                        normalized.push_str(r"\Q");
                        while let Some(lit) = chars.next() {
                            normalized.push(lit);
                            if lit == '\\' && chars.peek() == Some(&'E') {
                                normalized.push(chars.next().expect("peeked E"));
                                break;
                            }
                        }
                        continue;
                    }
                    Some('d') => (false, "0-9"),
                    Some('w') => (false, "0-9A-Za-z_"),
                    Some('s') => (false, r"\t\n\x0c\r\x20"),
                    Some('D') => (true, "0-9"),
                    Some('W') => (true, "0-9A-Za-z_"),
                    Some('S') => (true, r"\t\n\x0c\r\x20"),
                    Some(ch) => {
                        normalized.push('\\');
                        normalized.push(ch);
                        continue;
                    }
                    None => {
                        normalized.push('\\');
                        break;
                    }
                };
                if replacement.0 {
                    normalized.push_str("[^");
                    normalized.push_str(replacement.1);
                    normalized.push(']');
                } else {
                    if !in_class {
                        normalized.push('[');
                    }
                    normalized.push_str(replacement.1);
                    if !in_class {
                        normalized.push(']');
                    }
                }
            }
            '(' if !in_class => {
                normalized.push('(');
                if chars.peek() == Some(&'?') {
                    let mut lookahead = chars.clone();
                    lookahead.next(); // '?'
                    let mut flag_buf = String::new();
                    let mut neg = false;
                    let mut new_ext = extended;
                    let mut valid_flags = true;
                    let mut terminator = None;
                    for next in lookahead {
                        match next {
                            'i' | 'm' | 's' | 'U' | 'u' | 'R' => flag_buf.push(next),
                            'x' => {
                                new_ext = !neg;
                                flag_buf.push(next);
                            }
                            '-' if !neg => {
                                neg = true;
                                flag_buf.push(next);
                            }
                            ')' | ':' => {
                                terminator = Some(next);
                                break;
                            }
                            _ => {
                                valid_flags = false;
                                break;
                            }
                        }
                    }
                    if valid_flags
                        && !flag_buf.is_empty()
                        && let Some(term) = terminator
                    {
                        chars.next(); // consume '?'
                        normalized.push('?');
                        for _ in 0..flag_buf.len() {
                            if let Some(c) = chars.next() {
                                normalized.push(c);
                            }
                        }
                        if let Some(c) = chars.next() {
                            normalized.push(c);
                        }
                        if term == ':' {
                            flag_stack.push(extended);
                        }
                        extended = new_ext;
                    } else {
                        flag_stack.push(extended);
                    }
                } else {
                    flag_stack.push(extended);
                }
            }
            ')' if !in_class => {
                if let Some(previous) = flag_stack.pop() {
                    extended = previous;
                }
                normalized.push(')');
            }
            '[' if !in_class => {
                class_depth = 1;
                class_start = ClassStart::Open;
                normalized.push(ch);
            }
            '^' if in_class && class_start == ClassStart::Open => {
                class_start = ClassStart::Negated;
                normalized.push(ch);
            }
            '[' if in_class && matches!(chars.peek(), Some(':' | '[')) => {
                class_depth += 1;
                class_start = ClassStart::None;
                normalized.push(ch);
            }
            ']' if in_class && class_start != ClassStart::None => {
                class_start = ClassStart::None;
                normalized.push(ch);
            }
            ']' if in_class => {
                class_depth -= 1;
                normalized.push(ch);
            }
            _ => {
                if in_class {
                    class_start = ClassStart::None;
                }
                normalized.push(ch);
            }
        }
    }
    normalized
}

impl RequestMatcher {
    pub fn is_empty(&self) -> bool {
        self.paths.is_empty()
            && self.methods.is_empty()
            && self.headers.is_empty()
            && self.query.is_none()
            && self.path_regexp.is_none()
            && self.header_regexp.is_empty()
            && self.expression.is_none()
            && self.remote_ip.is_empty()
            && self.remote_ip_file.is_empty()
            && self.client_ip.is_empty()
            && self.client_ip_file.is_empty()
    }

    pub fn compile_remote_ip(&self) -> Result<Option<crate::ip_set::IpSet>> {
        if self.remote_ip.is_empty() && self.remote_ip_file.is_empty() {
            return Ok(None);
        }
        Ok(Some(
            crate::ip_set::IpSet::from_cidrs(&self.remote_ip, &self.remote_ip_file)
                .context("invalid remote_ip matcher")?,
        ))
    }

    pub fn compile_client_ip(&self) -> Result<Option<crate::ip_set::IpSet>> {
        if self.client_ip.is_empty() && self.client_ip_file.is_empty() {
            return Ok(None);
        }
        Ok(Some(
            crate::ip_set::IpSet::from_cidrs(&self.client_ip, &self.client_ip_file)
                .context("invalid client_ip matcher")?,
        ))
    }

    pub fn validate(&self) -> Result<()> {
        for path in &self.paths {
            validate_match_path(path)?;
        }
        for method in &self.methods {
            Method::from_bytes(method.as_bytes())?;
        }
        for (name, values) in &self.headers {
            HeaderName::from_bytes(name.as_bytes())?;
            for value in values {
                HeaderValue::from_str(value)?;
            }
        }
        if let Some(query) = &self.query
            && query.values().any(Vec::is_empty)
        {
            bail!("query matcher requires at least one value per parameter");
        }
        if let Some(regexp) = &self.path_regexp {
            regexp.compile()?;
        }
        if let Some(expression) = &self.expression {
            crate::expression::Expression::new(expression)?;
        }
        for (header, regexp) in &self.header_regexp {
            HeaderName::from_bytes(header.as_bytes())?;
            regexp.compile()?;
        }
        self.compile_remote_ip()?;
        self.compile_client_ip()?;
        Ok(())
    }
}

pub(crate) fn validate_match_path(path: &str) -> Result<()> {
    if !path.starts_with(['/', '*'])
        || path.contains(['#', '{', '}'])
        || path.chars().any(char::is_control)
    {
        bail!("invalid path matcher: {path:?}");
    }
    if path.contains('%') {
        let mut remaining = path.as_bytes();
        while let Some(index) = remaining.iter().position(|byte| *byte == b'%') {
            remaining = &remaining[index + 1..];
            if let Some(tail) = remaining.strip_prefix(b"*") {
                remaining = tail;
            } else if remaining
                .get(..2)
                .is_some_and(|digits| digits.iter().all(u8::is_ascii_hexdigit))
            {
                remaining = &remaining[2..];
            } else {
                bail!("invalid escape in path matcher: {path:?}");
            }
        }
        compile_path_glob(&path.to_lowercase().replace("%*", "*"))?;
    } else if path.contains(['*', '?', '[', '\\']) && !simple_path_pattern(path) {
        compile_path_glob(&path.to_lowercase())?;
    }
    Ok(())
}

pub(crate) fn simple_path_pattern(pattern: &str) -> bool {
    if pattern.contains(['?', '[', '\\']) {
        return false;
    }
    match pattern.bytes().filter(|byte| *byte == b'*').count() {
        1 => pattern.starts_with('*') || pattern.ends_with('*'),
        2 => pattern.starts_with('*') && pattern.ends_with('*'),
        _ => false,
    }
}

pub(crate) fn compile_path_glob(pattern: &str) -> Result<Vec<glob::Pattern>> {
    pattern
        .split('/')
        .map(|part| {
            let mut literal = String::with_capacity(part.len());
            let mut chars = part.chars().peekable();
            let mut in_class = false;
            while let Some(ch) = chars.next() {
                match ch {
                    '\\' if !in_class => {
                        let Some(escaped) = chars.next() else {
                            bail!("incomplete escape in path pattern")
                        };
                        literal.push_str(&glob::Pattern::escape(&escaped.to_string()));
                    }
                    '[' if !in_class => {
                        literal.push('[');
                        in_class = true;
                        if chars.next_if_eq(&'^').is_some() || chars.next_if_eq(&'!').is_some() {
                            literal.push('!');
                        }
                        if chars.next_if_eq(&']').is_some() {
                            literal.push(']');
                        }
                    }
                    ']' if in_class => {
                        in_class = false;
                        literal.push(ch);
                    }
                    '*' if !in_class => {
                        while chars.next_if_eq(&'*').is_some() {}
                        literal.push('*');
                    }
                    _ => literal.push(ch),
                }
            }
            Ok(glob::Pattern::new(&literal)?)
        })
        .collect()
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ErrorRoute {
    pub statuses: Vec<u16>,
    pub routes: Vec<HttpRoute>,
}

impl ErrorRoute {
    pub(crate) fn matches(&self, status: u16) -> bool {
        self.statuses.is_empty()
            || self
                .statuses
                .iter()
                .any(|code| *code == status || *code == status / 100)
    }

    pub(crate) fn validate(&self) -> Result<()> {
        if self
            .statuses
            .iter()
            .any(|status| !matches!(status, 1..=5 | 100..=599))
        {
            bail!("handle_errors expects HTTP status codes or classes");
        }
        validate_routes(&self.routes, 0)
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct HttpRoute {
    #[serde(default)]
    pub matcher: RequestMatcher,
    #[serde(flatten)]
    pub action: HttpAction,
}

fn default_rate_limit_key() -> String {
    "{client_ip}".to_owned()
}

fn is_zero_f64(value: &f64) -> bool {
    *value == 0.0
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RateLimitZoneConfig {
    pub name: String,
    #[serde(default = "default_rate_limit_key")]
    pub key: String,
    pub events: u32,
    pub window_secs: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv4_prefix: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv6_prefix: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matcher: Option<RequestMatcher>,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct RateLimitConfig {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub zones: Vec<RateLimitZoneConfig>,
    #[serde(default, skip_serializing_if = "is_zero_f64")]
    pub jitter: f64,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub log_key: bool,
}

const MAX_RATE_LIMIT_WINDOW_SECS: u64 = 86_400 * 366;

impl<'de> Deserialize<'de> for RateLimitConfig {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct LegacyWire {
            requests: u32,
            window_secs: u64,
            #[serde(default)]
            jitter: f64,
            #[serde(default)]
            log_key: bool,
        }

        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct ZonesWire {
            zones: Vec<RateLimitZoneConfig>,
            #[serde(default)]
            jitter: f64,
            #[serde(default)]
            log_key: bool,
        }

        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Wire {
            Legacy(LegacyWire),
            Zones(ZonesWire),
        }
        match Wire::deserialize(deserializer)? {
            Wire::Legacy(legacy) => {
                let mut cfg = Self::simple(legacy.requests, legacy.window_secs);
                cfg.jitter = legacy.jitter;
                cfg.log_key = legacy.log_key;
                Ok(cfg)
            }
            Wire::Zones(z) => Ok(Self {
                zones: z.zones,
                jitter: z.jitter,
                log_key: z.log_key,
            }),
        }
    }
}

impl RateLimitConfig {
    pub fn simple(requests: u32, window_secs: u64) -> Self {
        Self {
            zones: vec![RateLimitZoneConfig {
                name: "default".to_owned(),
                key: default_rate_limit_key(),
                events: requests,
                window_secs,
                ipv4_prefix: None,
                ipv6_prefix: None,
                matcher: None,
            }],
            jitter: 0.0,
            log_key: false,
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self.zones.is_empty() {
            bail!("rate_limit requires at least one zone");
        }
        if !self.jitter.is_finite() || !(0.0..=1.0).contains(&self.jitter) {
            bail!("rate_limit jitter must be between 0.0 and 1.0");
        }
        let mut names = std::collections::BTreeSet::new();
        for zone in &self.zones {
            if zone.name.is_empty() {
                bail!("rate_limit zone name must not be empty");
            }
            if !names.insert(zone.name.as_str()) {
                bail!("duplicate rate_limit zone {:?}", zone.name);
            }
            if zone.events == 0 {
                bail!("rate_limit events must be at least 1");
            }
            if zone.window_secs == 0 || zone.window_secs > MAX_RATE_LIMIT_WINDOW_SECS {
                bail!("rate_limit window_secs must be between 1 and {MAX_RATE_LIMIT_WINDOW_SECS}");
            }
            if let Some(prefix) = zone.ipv4_prefix
                && !(1..=32).contains(&prefix)
            {
                bail!("rate_limit ipv4_prefix must be in 1..=32");
            }
            if let Some(prefix) = zone.ipv6_prefix
                && !(1..=128).contains(&prefix)
            {
                bail!("rate_limit ipv6_prefix must be in 1..=128");
            }
            validate_rate_limit_key(&zone.key)?;
            if let Some(matcher) = &zone.matcher {
                matcher.validate()?;
            }
        }
        Ok(())
    }
}

fn validate_rate_limit_key(key: &str) -> Result<()> {
    let trimmed = key.trim();
    if trimmed.is_empty() || trimmed == "static" {
        return Ok(());
    }
    if trimmed.contains("{upstream_hostport}")
        || trimmed.contains("{http.reverse_proxy.upstream.hostport}")
    {
        bail!("upstream placeholders are not available in rate_limit key {key:?}");
    }
    let normalized = trimmed
        .replace("{remote_ip}", "{remote_host}")
        .replace("{http.request.remote.ip}", "{http.request.remote.host}");
    crate::config::validate_proxy_header_placeholders(&normalized)
        .with_context(|| format!("invalid rate_limit key {key:?}"))
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum HttpAction {
    Waf(crate::waf::WafConfig),
    RateLimit(RateLimitConfig),
    Handle {
        routes: Vec<HttpRoute>,
        strip_prefix: Option<String>,
    },
    Route {
        routes: Vec<HttpRoute>,
    },
    Rewrite {
        to: String,
    },
    Error {
        status: u16,
        message: String,
    },
    Header {
        operations: Vec<ResponseHeader>,
        #[serde(default)]
        defer: bool,
        #[serde(default)]
        condition: Option<ResponseCondition>,
    },
    TryFiles {
        root: PathBuf,
        paths: Vec<String>,
        status: Option<u16>,
        #[serde(default)]
        policy: TryFilesPolicy,
    },
    Respond {
        response: RespondConfig,
    },
    S3Decoy(crate::s3_decoy::S3DecoyConfig),
    ReverseProxy {
        upstreams: Vec<String>,
        #[serde(default)]
        proxy: ProxySettings,
    },
    FileServer {
        root: PathBuf,
        #[serde(default)]
        index: Vec<String>,
    },
    AccessLog {
        enabled: bool,
    },
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TryFilesPolicy {
    #[default]
    FirstExist,
    FirstExistFallback,
    SmallestSize,
    LargestSize,
    MostRecentlyModified,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ResponseHeader {
    pub name: String,
    pub value: Option<String>,
    #[serde(default)]
    pub replacement: Option<String>,
}

impl ResponseHeader {
    pub(crate) fn parse_op(&self) -> (bool, Option<char>, &str) {
        let (explicit_defer, rest) = match self.name.strip_prefix('>') {
            Some(rest) => (true, rest),
            None => (false, self.name.as_str()),
        };
        match rest.as_bytes().first() {
            Some(b'+') => (explicit_defer, Some('+'), &rest[1..]),
            Some(b'-') => (explicit_defer, Some('-'), &rest[1..]),
            Some(b'?') => (explicit_defer, Some('?'), &rest[1..]),
            _ => (explicit_defer, None, rest),
        }
    }

    pub(crate) fn validate(&self) -> Result<()> {
        let (_explicit_defer, op, field) = self.parse_op();
        if field.is_empty() || field.starts_with(['+', '-', '?', '>']) {
            bail!("invalid header operator in {:?}", self.name);
        }
        if op == Some('-') && field.contains('*') {
            let glob = field.trim_start_matches('*').trim_end_matches('*');
            if glob.contains('*') {
                bail!(
                    "wildcard header deletion supports only '*', 'prefix*', '*suffix', or '*contains*'"
                );
            }
            if !glob.is_empty() {
                HeaderName::from_bytes(glob.as_bytes())?;
            }
            if self.value.is_some() || self.replacement.is_some() {
                bail!("header deletion takes no value");
            }
            return Ok(());
        }
        if let Some(replacement) = &self.replacement {
            if op.is_some() {
                bail!("regexp header replacement expects an unmodified field name or '>'");
            }
            if field != "*" {
                crate::config::ProxyHeader {
                    name: field.to_owned(),
                    value: Some(String::new()),
                }
                .validate_literal(false)?;
            }
            HeaderValue::from_str(replacement)?;
            let pattern = self
                .value
                .as_deref()
                .ok_or_else(|| anyhow::anyhow!("missing header regexp"))?;
            RegexpMatcher {
                name: String::new(),
                pattern: pattern.to_owned(),
            }
            .compile()?;
            return Ok(());
        }
        let proxy_name = match op {
            Some('+') => format!("+{field}"),
            Some('-') => format!("-{field}"),
            _ => field.to_owned(),
        };
        crate::config::ProxyHeader {
            name: proxy_name,
            value: self.value.clone(),
        }
        .validate_literal(false)?;
        Ok(())
    }
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct ResponseCondition {
    pub statuses: Vec<u16>,
    pub headers: BTreeMap<String, Vec<String>>,
}

impl ResponseCondition {
    fn validate(&self) -> Result<()> {
        if self
            .statuses
            .iter()
            .any(|status| !matches!(status, 1..=5 | 100..=599))
        {
            bail!("invalid response match status");
        }
        RequestMatcher {
            headers: self.headers.clone(),
            ..Default::default()
        }
        .validate()
    }
}

pub(crate) fn validate_routes(routes: &[HttpRoute], depth: usize) -> Result<()> {
    if depth > 32 {
        bail!("HTTP route nesting exceeds 32 blocks");
    }
    for route in routes {
        route.matcher.validate()?;
        match &route.action {
            HttpAction::Waf(cfg) => cfg.validate(None)?,
            HttpAction::RateLimit(cfg) => cfg.validate()?,
            HttpAction::Handle {
                routes,
                strip_prefix,
            } => {
                if let Some(prefix) = strip_prefix
                    && !prefix.is_empty()
                    && !prefix.starts_with('/')
                {
                    bail!("handle_path strip prefix must begin with '/'");
                }
                validate_routes(routes, depth + 1)?;
            }
            HttpAction::Route { routes } => validate_routes(routes, depth + 1)?,
            HttpAction::Rewrite { to } => validate_target(to, false)?,
            HttpAction::Error { status, .. } if !(400..=599).contains(status) => {
                bail!("error expects status 400..=599")
            }
            HttpAction::Error { .. } => {}
            HttpAction::Header {
                operations,
                condition,
                ..
            } => {
                for operation in operations {
                    operation.validate()?;
                }
                if let Some(condition) = condition {
                    condition.validate()?;
                }
            }
            HttpAction::TryFiles {
                root,
                paths,
                status,
                policy,
            } => {
                if root.as_os_str().is_empty() {
                    bail!("root path must not be empty");
                }
                if paths.is_empty()
                    || !matches!(
                        policy,
                        TryFilesPolicy::FirstExist | TryFilesPolicy::FirstExistFallback
                    ) && status.is_some()
                    || status.is_some_and(|status| !(400..=599).contains(&status))
                {
                    bail!(
                        "try_files requires at least one path and an optional =4xx or =5xx fallback"
                    );
                }
                for path in paths {
                    validate_target(path, true)?;
                }
            }
            HttpAction::ReverseProxy { upstreams, proxy } => {
                if upstreams.is_empty() {
                    bail!("reverse_proxy requires at least one upstream");
                }
                validate_http_upstreams(upstreams)?;
                proxy.validate()?;
            }
            HttpAction::Respond { response } => {
                if response.path.is_some() {
                    bail!("put the path matcher on the HTTP route, not its nested respond action");
                }
                response.validate()?;
            }
            HttpAction::S3Decoy(cfg) => cfg.validate()?,
            HttpAction::FileServer { root, index } => {
                if root.as_os_str().is_empty() {
                    bail!("root path must not be empty");
                }
                validate_index_files(index)?;
            }
            HttpAction::AccessLog { .. } => {}
        }
    }
    Ok(())
}

pub(crate) fn validate_index_files(index: &[String]) -> Result<()> {
    for entry in index {
        if entry.is_empty() || entry == "." || entry == ".." || entry.contains(['/', '\\', '\0']) {
            bail!(
                "index filename {entry:?} must be a bare filename without path separators or traversal"
            );
        }
    }
    Ok(())
}

fn is_valid_re_placeholder_body(body: &str) -> bool {
    let parts: Vec<&str> = body.split('.').collect();
    if parts.is_empty() || parts.len() > 2 {
        return false;
    }
    parts.iter().all(|part| {
        !part.is_empty()
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    })
}

fn replace_target_placeholders(target: &str) -> Result<String> {
    let mut out = String::with_capacity(target.len());
    let mut rest = target;
    while let Some(start) = rest.find('{') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        let Some(end) = after.find('}') else {
            bail!("unterminated placeholder in {target:?}");
        };
        let name = &after[..end];
        if name.contains('{') {
            bail!("unterminated placeholder in {target:?}");
        }
        let replacement = match name {
            "path"
            | "http.request.uri.path"
            | "http.request.uri.path.escaped"
            | "uri"
            | "http.request.uri" => "/path",
            "query" | "http.request.uri.query" => "query",
            "method" | "http.request.method" => "GET",
            "host" | "http.request.host" => "example.com",
            "scheme" | "http.request.scheme" => "https",
            "remote_host"
            | "http.request.remote.host"
            | "remote_ip"
            | "http.request.remote.ip"
            | "client_ip"
            | "http.vars.client_ip" => "127.0.0.1",
            "request_id" | "http.request.uuid" => "00000000000000000000000000000000",
            "err.status_code" | "http.error.status_code" => "500",
            "err.status_text" | "http.error.status_text" | "err.message" | "http.error.message" => {
                "error"
            }
            _ if name.starts_with("header.") || name.starts_with("http.request.header.") => {
                let hdr = name
                    .strip_prefix("header.")
                    .or_else(|| name.strip_prefix("http.request.header."))
                    .expect("header prefix");
                if hdr.is_empty() || HeaderName::from_bytes(hdr.as_bytes()).is_err() {
                    bail!("invalid header placeholder {{{name}}} in {target:?}");
                }
                "value"
            }
            _ if name.starts_with("re.") || name.starts_with("http.regexp.") => {
                let body = name
                    .strip_prefix("re.")
                    .or_else(|| name.strip_prefix("http.regexp."))
                    .expect("regexp prefix");
                if !is_valid_re_placeholder_body(body) {
                    bail!("invalid regexp capture placeholder in {target:?}");
                }
                "capture"
            }
            _ => bail!(
                "expected an origin path, with optional query and supported placeholders: {target:?}"
            ),
        };
        out.push_str(replacement);
        rest = &after[end + 1..];
    }
    if rest.contains('}') {
        bail!("unmatched '}}' in {target:?}");
    }
    out.push_str(rest);
    Ok(out)
}

fn sanitize_glob_for_uri(file_part: &str) -> String {
    let mut sanitized = String::with_capacity(file_part.len());
    let mut chars = file_part.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '\\' => {
                let _ = chars.next();
                sanitized.push('x');
            }
            '[' => {
                if matches!(chars.peek(), Some('!' | '^')) {
                    chars.next();
                }
                if chars.peek() == Some(&']') {
                    chars.next();
                }
                for c in chars.by_ref() {
                    if c == ']' {
                        break;
                    }
                }
                sanitized.push('x');
            }
            _ => sanitized.push(ch),
        }
    }
    sanitized
}

fn validate_target(target: &str, file: bool) -> Result<()> {
    if target.is_empty() || target.chars().any(char::is_control) {
        bail!(
            "expected an origin path, with optional query and supported placeholders: {target:?}"
        );
    }
    let template = replace_target_placeholders(target)?;
    if template.starts_with("//") || template.contains(['{', '}', '#']) {
        bail!(
            "expected an origin path, with optional query and supported placeholders: {target:?}"
        );
    }
    if file {
        let (file_part, query_part) = template
            .split_once('?')
            .map_or((template.as_str(), None), |(f, q)| (f, Some(q)));
        if file_part.is_empty() {
            bail!(
                "expected an origin path, with optional query and supported placeholders: {target:?}"
            );
        }
        if file_part.contains(['*', '?', '[', '\\']) {
            compile_path_glob(file_part)
                .with_context(|| format!("invalid glob pattern in try_files target {target:?}"))?;
        }
        let sanitized_file = sanitize_glob_for_uri(file_part);
        let uri_candidate = match (sanitized_file.starts_with('/'), query_part) {
            (true, Some(q)) => format!("{sanitized_file}?{q}"),
            (true, None) => sanitized_file,
            (false, Some(q)) => format!("/{sanitized_file}?{q}"),
            (false, None) => format!("/{sanitized_file}"),
        };
        if uri_candidate.contains(['[', ']', '\\'])
            || uri_candidate.parse::<PathAndQuery>().is_err()
        {
            bail!(
                "expected an origin path, with optional query and supported placeholders: {target:?}"
            );
        }
    } else if !(template.starts_with('/') || template.starts_with('?'))
        || template.contains(['[', ']', '\\'])
        || template.parse::<PathAndQuery>().is_err()
    {
        bail!(
            "expected an origin path, with optional query and supported placeholders: {target:?}"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn regexp_name_requires_all_characters_valid() {
        assert!(
            RegexpMatcher {
                name: "item_1".to_owned(),
                pattern: r"^\d+$".to_owned(),
            }
            .compile()
            .is_ok()
        );
        for invalid in ["foo.bar", "a{b}", "a b", "a/b"] {
            assert!(
                RegexpMatcher {
                    name: invalid.to_owned(),
                    pattern: r"^\d+$".to_owned(),
                }
                .compile()
                .is_err(),
                "{invalid}"
            );
        }
    }

    #[test]
    fn normalize_regexp_handles_extended_mode_and_negated_classes() {
        let re = RegexpMatcher {
            name: String::new(),
            pattern: r"(?x) ^ /a \s+ b $".to_owned(),
        }
        .compile()
        .unwrap();
        assert!(re.is_match("/a   b"));

        let posix = RegexpMatcher {
            name: String::new(),
            pattern: r"^[[:digit:]\d]+$".to_owned(),
        }
        .compile()
        .unwrap();
        assert!(posix.is_match("123"));

        let non_digit = RegexpMatcher {
            name: String::new(),
            pattern: r"^\D+$".to_owned(),
        }
        .compile()
        .unwrap();
        assert!(non_digit.is_match("abc"));
        assert!(!non_digit.is_match("5"));
        assert!(non_digit.is_match("٠١٢"));

        // Leading literal ']' right after '[' or '[^' stays inside the class
        assert_eq!(normalize_regexp(r"[]\d]"), "[]0-9]");
        assert_eq!(normalize_regexp(r"[^]\d]"), "[^]0-9]");
        let bracket_re = RegexpMatcher {
            name: String::new(),
            pattern: r"^[]\d]+$".to_owned(),
        }
        .compile()
        .unwrap();
        assert!(bracket_re.is_match("]7"));

        // (?x) comments containing '[' must not corrupt class_depth, and scoped (?x:...) restores
        let commented = RegexpMatcher {
            name: String::new(),
            pattern: "(?x) # comment [with bracket and \\d\n ^/a \\s+ \\d+$".to_owned(),
        }
        .compile()
        .unwrap();
        assert!(commented.is_match("/a  42"));

        let scoped = RegexpMatcher {
            name: String::new(),
            pattern: "(?x: # [ignore\n \\d+)#\\d+".to_owned(),
        }
        .compile()
        .unwrap();
        assert!(scoped.is_match("12#34"));
    }

    #[test]
    fn simple_path_pattern_rejects_glob_metacharacters() {
        assert!(simple_path_pattern("/api/*"));
        assert!(simple_path_pattern("*.js"));
        assert!(simple_path_pattern("*mid*"));
        assert!(!simple_path_pattern("/v?/*"));
        assert!(!simple_path_pattern("/v[12]/*"));
        assert!(validate_match_path("/api/[unclosed*").is_err());
        assert!(validate_match_path("/v[12]/*").is_ok());
    }

    #[test]
    fn response_header_validates_compound_operators_and_regex_patterns() {
        let deferred_add = ResponseHeader {
            name: ">+X-Trace".to_owned(),
            value: Some("1".to_owned()),
            replacement: None,
        };
        assert_eq!(deferred_add.parse_op(), (true, Some('+'), "X-Trace"));
        deferred_add.validate().unwrap();

        let deferred_del = ResponseHeader {
            name: ">-X-Temp*".to_owned(),
            value: None,
            replacement: None,
        };
        assert_eq!(deferred_del.parse_op(), (true, Some('-'), "X-Temp*"));
        deferred_del.validate().unwrap();

        let deferred_default = ResponseHeader {
            name: ">?X-Default".to_owned(),
            value: Some("ok".to_owned()),
            replacement: None,
        };
        assert_eq!(deferred_default.parse_op(), (true, Some('?'), "X-Default"));
        deferred_default.validate().unwrap();

        for invalid in [
            ResponseHeader {
                name: "?-X-Foo".to_owned(),
                value: None,
                replacement: None,
            },
            ResponseHeader {
                name: "?+X-Foo".to_owned(),
                value: Some("1".to_owned()),
                replacement: None,
            },
            ResponseHeader {
                name: "++X-Foo".to_owned(),
                value: Some("1".to_owned()),
                replacement: None,
            },
            ResponseHeader {
                name: "--X-Foo".to_owned(),
                value: None,
                replacement: None,
            },
            ResponseHeader {
                name: ">>X-Foo".to_owned(),
                value: Some("1".to_owned()),
                replacement: None,
            },
            ResponseHeader {
                name: "-x*y".to_owned(),
                value: None,
                replacement: None,
            },
        ] {
            assert!(invalid.validate().is_err(), "{invalid:?}");
        }

        ResponseHeader {
            name: "X-Result".to_owned(),
            value: Some("café\nbar".to_owned()),
            replacement: Some("ok".to_owned()),
        }
        .validate()
        .unwrap();
    }

    #[test]
    fn validate_target_allows_error_placeholders() {
        validate_target("/{err.status_code}.html", false).unwrap();
        validate_target("/{http.error.status_code}.html", false).unwrap();
        validate_target("/{err.status_code}.html", true).unwrap();
        validate_target("/err?msg={err.status_text}", false).unwrap();
        validate_target("/items/{re.id.1}", false).unwrap();
        validate_target("/items/{http.regexp.id.slug}", false).unwrap();
        for full_placeholder in [
            "{http.request.uri}",
            "/p?u={http.request.uri}",
            "{http.request.uri.path}",
            "{http.request.uri.path.escaped}",
            "/p?q={http.request.uri.query}",
            "/{http.request.method}/{method}",
            "/{http.request.host}/{host}",
            "/{http.request.scheme}/{scheme}",
            "/{http.request.remote.host}/{remote_host}",
            "/{http.vars.client_ip}/{client_ip}",
            "/{header.X-Tenant}/{http.request.header.Accept-Language}",
        ] {
            validate_target(full_placeholder, false).unwrap();
            validate_target(full_placeholder, true).unwrap();
        }
        // try_files allows glob character classes [...] and \ escapes, while rewrite does not.
        for glob_candidate in [
            "/assets/app.[0-9a-f]*.js",
            "pages/[!_]*",
            "pages/[^_]*",
            r"/files/literal\[1\].txt",
            "{http.request.uri.path}/index.[hH]tml",
        ] {
            validate_target(glob_candidate, true).unwrap();
            assert!(
                validate_target(glob_candidate, false).is_err(),
                "{glob_candidate}"
            );
        }
        assert!(validate_target("/assets/[unclosed.js", true).is_err());
        assert!(validate_target(r"/assets/trailing\", true).is_err());
        assert!(validate_target("/bad/{header.}", false).is_err());
        assert!(validate_target("/bad/{http.request.header.bad name}", false).is_err());
        assert!(validate_target("/{unknown}.html", false).is_err());
        assert!(validate_target("/items/{re.}", false).is_err());
        assert!(validate_target("/items/{re.bad name}", false).is_err());
        assert!(validate_target("/items/{re.a.}", false).is_err());
    }

    #[test]
    fn normalize_regexp_preserves_quoted_literal_regions() {
        assert_eq!(normalize_regexp(r"\Q\d\w\s\E\d"), r"\Q\d\w\s\E[0-9]");
    }

    #[test]
    fn file_server_action_validates_root_and_index_files() {
        let ok = HttpRoute {
            matcher: RequestMatcher::default(),
            action: HttpAction::FileServer {
                root: PathBuf::from("/var/www"),
                index: vec!["index.html".to_owned()],
            },
        };
        validate_routes(&[ok], 0).unwrap();

        for bad_action in [
            HttpAction::FileServer {
                root: PathBuf::new(),
                index: vec![],
            },
            HttpAction::TryFiles {
                root: PathBuf::new(),
                paths: vec!["index.html".to_owned()],
                status: Some(404),
                policy: TryFilesPolicy::FirstExist,
            },
            HttpAction::FileServer {
                root: PathBuf::from("/var/www"),
                index: vec!["../secret".to_owned()],
            },
            HttpAction::FileServer {
                root: PathBuf::from("/var/www"),
                index: vec!["sub/index.html".to_owned()],
            },
            HttpAction::FileServer {
                root: PathBuf::from("/var/www"),
                index: vec!["".to_owned()],
            },
        ] {
            let route = HttpRoute {
                matcher: RequestMatcher::default(),
                action: bad_action,
            };
            assert!(validate_routes(&[route], 0).is_err());
        }
    }

    #[test]
    fn request_matcher_ip_filters_validate_compile_and_round_trip() {
        let empty = RequestMatcher::default();
        assert!(empty.is_empty());
        assert!(empty.compile_remote_ip().unwrap().is_none());
        assert!(empty.compile_client_ip().unwrap().is_none());
        let json = serde_json::to_string(&empty).unwrap();
        assert!(!json.contains("remote_ip"));
        assert!(!json.contains("client_ip"));

        let dir = std::env::temp_dir().join(format!(
            "raddy-routes-ip-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let empty_file = dir.join("empty.txt");
        std::fs::write(&empty_file, "# empty list\n").unwrap();

        let matcher = RequestMatcher {
            remote_ip: vec!["185.0.0.0/16".to_owned()],
            client_ip_file: vec![empty_file.clone()],
            ..RequestMatcher::default()
        };
        assert!(!matcher.is_empty());
        matcher.validate().unwrap();
        let remote = matcher.compile_remote_ip().unwrap().unwrap();
        assert!(remote.contains("185.0.1.2".parse().unwrap()));
        // Empty file still produces Some(empty_set) so it matches 0 IPs rather than all IPs.
        let client = matcher.compile_client_ip().unwrap().unwrap();
        assert!(client.is_empty());
        assert!(!client.contains("185.0.1.2".parse().unwrap()));

        let round_trip: RequestMatcher =
            serde_json::from_str(&serde_json::to_string(&matcher).unwrap()).unwrap();
        assert_eq!(round_trip.remote_ip, vec!["185.0.0.0/16"]);
        assert_eq!(round_trip.client_ip_file, vec![empty_file]);

        let invalid = RequestMatcher {
            client_ip: vec!["not-a-cidr".to_owned()],
            ..RequestMatcher::default()
        };
        assert!(invalid.validate().is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rate_limit_action_validates_and_round_trips_through_json() {
        let route = HttpRoute {
            matcher: RequestMatcher {
                paths: vec!["/api/*".to_owned()],
                ..RequestMatcher::default()
            },
            action: HttpAction::RateLimit(RateLimitConfig::simple(100, 60)),
        };
        validate_routes(std::slice::from_ref(&route), 0).unwrap();

        let json = serde_json::to_string(&route).unwrap();
        assert!(json.contains("\"type\":\"rate_limit\""), "{json}");
        let decoded: HttpRoute = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded.matcher.paths, vec!["/api/*"]);
        match decoded.action {
            HttpAction::RateLimit(cfg) => {
                assert_eq!(cfg.zones.len(), 1);
                assert_eq!(cfg.zones[0].events, 100);
                assert_eq!(cfg.zones[0].window_secs, 60);
            }
            other => panic!("unexpected action: {other:?}"),
        }

        // Backwards-compatible legacy JSON deserialization (`requests` + `window_secs`).
        let legacy: HttpRoute = serde_json::from_str(
            r#"{"matcher":{"paths":["/v1/*"]},"type":"rate_limit","requests":50,"window_secs":10}"#,
        )
        .unwrap();
        validate_routes(std::slice::from_ref(&legacy), 0).unwrap();
        match legacy.action {
            HttpAction::RateLimit(cfg) => {
                assert_eq!(cfg.zones.len(), 1);
                assert_eq!(cfg.zones[0].events, 50);
                assert_eq!(cfg.zones[0].window_secs, 10);
                assert_eq!(cfg.zones[0].key, "{client_ip}");
            }
            other => panic!("unexpected action: {other:?}"),
        }

        // Legacy JSON supports optional jitter & log_key and rejects unknown fields.
        let legacy_extra: HttpRoute = serde_json::from_str(
            r#"{"matcher":{},"type":"rate_limit","requests":10,"window_secs":5,"jitter":0.2,"log_key":true}"#,
        )
        .unwrap();
        match legacy_extra.action {
            HttpAction::RateLimit(cfg) => {
                assert!((cfg.jitter - 0.2).abs() < 1e-9);
                assert!(cfg.log_key);
            }
            other => panic!("unexpected action: {other:?}"),
        }
        assert!(
            serde_json::from_str::<HttpRoute>(
                r#"{"matcher":{},"type":"rate_limit","requests":10,"window_secs":5,"typo":1}"#
            )
            .is_err()
        );
        assert!(
            serde_json::from_str::<HttpRoute>(
                r#"{"matcher":{},"type":"rate_limit","zones":[],"typo":1}"#
            )
            .is_err()
        );

        for bad in [
            RateLimitConfig::simple(0, 60),
            RateLimitConfig::simple(10, 0),
            RateLimitConfig::simple(10, u64::MAX),
            RateLimitConfig {
                zones: vec![RateLimitZoneConfig {
                    name: "up".to_owned(),
                    key: "{upstream_hostport}".to_owned(),
                    events: 10,
                    window_secs: 1,
                    ipv4_prefix: None,
                    ipv6_prefix: None,
                    matcher: None,
                }],
                jitter: 0.0,
                log_key: false,
            },
            RateLimitConfig {
                zones: Vec::new(),
                jitter: 0.0,
                log_key: false,
            },
            RateLimitConfig {
                zones: vec![RateLimitZoneConfig {
                    name: "z".to_owned(),
                    key: "{client_ip}".to_owned(),
                    events: 10,
                    window_secs: 1,
                    ipv4_prefix: Some(33),
                    ipv6_prefix: None,
                    matcher: None,
                }],
                jitter: 0.0,
                log_key: false,
            },
            RateLimitConfig {
                zones: vec![RateLimitZoneConfig {
                    name: "z".to_owned(),
                    key: "{client_ip}".to_owned(),
                    events: 10,
                    window_secs: 1,
                    ipv4_prefix: None,
                    ipv6_prefix: Some(0),
                    matcher: None,
                }],
                jitter: 0.0,
                log_key: false,
            },
            RateLimitConfig {
                zones: vec![RateLimitZoneConfig {
                    name: "z".to_owned(),
                    key: "{client_ip}".to_owned(),
                    events: 10,
                    window_secs: 1,
                    ipv4_prefix: None,
                    ipv6_prefix: None,
                    matcher: None,
                }],
                jitter: 1.5,
                log_key: false,
            },
        ] {
            let route = HttpRoute {
                matcher: RequestMatcher::default(),
                action: HttpAction::RateLimit(bad),
            };
            assert!(validate_routes(&[route], 0).is_err());
        }
    }
}
