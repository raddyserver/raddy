use std::{
    borrow::Cow,
    collections::HashMap,
    sync::Arc,
    time::{Duration, Instant, SystemTime},
};

use percent_encoding::{AsciiSet, CONTROLS, utf8_percent_encode};
use reqwest::{
    Method, StatusCode,
    header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, HeaderValue, RETRY_AFTER},
};
use serde::{Deserialize, Deserializer, Serialize};
use thiserror::Error;
use tokio::sync::{Mutex, OnceCell};

pub const DEFAULT_API_BASE: &str = "https://cloud.hostup.se/api/v2";

const ZONE_PAGE_LIMIT: u32 = 1000;
const MAX_ZONE_PAGES: usize = 100;
const MAX_API_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
const MIN_TTL: u32 = 60;
const MAX_TTL: u32 = 86_400;
const DEFAULT_TTL: u32 = 60;
const MAX_RETRY_AFTER: Duration = Duration::from_secs(60);
const MAX_BACKOFF: Duration = Duration::from_secs(15);
const NEGATIVE_ZONE_TTL: Duration = Duration::from_secs(300);
const MAX_ZONE_CACHE: usize = 1024;
const MAX_NEGATIVE_ZONES: usize = 1024;
const MAX_ZONE_LOCKS: usize = 1024;

/// Characters percent-encoded when interpolating HostUp IDs into URL path segments.
const PATH_SEGMENT_ENCODE_SET: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'#')
    .add(b'%')
    .add(b'/')
    .add(b'?')
    .add(b'\\')
    .add(b'^')
    .add(b'`')
    .add(b'{')
    .add(b'}');

#[derive(Debug, Error)]
pub enum HostupError {
    #[error("HostUp API token is missing (set HOSTUP_API_KEY or hostup.api_token)")]
    MissingToken,
    #[error("invalid HostUp API token")]
    InvalidToken,
    #[error("invalid HostUp API base URL: {0}")]
    InvalidApiBase(String),
    #[error("no HostUp DNS zone found for DNS name {0}")]
    ZoneNotFound(String),
    #[error("HostUp API returned HTTP {status}: {detail}")]
    Api { status: StatusCode, detail: String },
    #[error("HostUp API returned an invalid response: {0}")]
    InvalidResponse(String),
    #[error("HTTP request to HostUp failed: {0}")]
    Transport(#[from] reqwest::Error),
    #[error("JSON serialization failed: {0}")]
    Json(#[from] serde_json::Error),
}

pub type Result<T> = std::result::Result<T, HostupError>;

#[derive(Clone)]
pub struct HostupConfig {
    pub api_token: String,
    pub api_base: String,
    pub timeout: Duration,
    pub retries: usize,
}

impl std::fmt::Debug for HostupConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("HostupConfig")
            .field(
                "api_token",
                &if self.api_token.is_empty() {
                    "<empty>"
                } else {
                    "<redacted>"
                },
            )
            .field("api_base", &self.api_base)
            .field("timeout", &self.timeout)
            .field("retries", &self.retries)
            .finish()
    }
}

impl HostupConfig {
    pub fn new(api_token: impl Into<String>) -> Self {
        Self {
            api_token: api_token.into(),
            api_base: DEFAULT_API_BASE.to_owned(),
            timeout: Duration::from_secs(30),
            retries: 3,
        }
    }

    pub fn validate(&self) -> Result<()> {
        let token = self.api_token.trim();
        if token.is_empty() {
            return Err(HostupError::MissingToken);
        }
        if !valid_hostup_token(token) {
            return Err(HostupError::InvalidToken);
        }
        let base = self.api_base.trim();
        let parsed =
            url::Url::parse(base).map_err(|_| HostupError::InvalidApiBase(base.to_owned()))?;
        if !matches!(parsed.scheme(), "http" | "https")
            || parsed.host_str().is_none()
            || parsed.query().is_some()
            || parsed.fragment().is_some()
            || !parsed.username().is_empty()
            || parsed.password().is_some()
        {
            return Err(HostupError::InvalidApiBase(base.to_owned()));
        }
        Ok(())
    }
}

pub fn valid_hostup_token(token: &str) -> bool {
    !token.is_empty()
        && token.len() <= 512
        && token.bytes().all(|byte| (0x21..=0x7e).contains(&byte))
        && HeaderValue::from_str(&format!("Bearer {token}")).is_ok()
}

fn deserialize_id<'de, D>(deserializer: D) -> std::result::Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum IdValue {
        String(String),
        Uint(u64),
        Int(i64),
    }

    match IdValue::deserialize(deserializer)? {
        IdValue::String(s) => Ok(s),
        IdValue::Uint(n) => Ok(n.to_string()),
        IdValue::Int(n) => Ok(n.to_string()),
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct HostupZone {
    #[serde(deserialize_with = "deserialize_id")]
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub status: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct HostupRecord {
    #[serde(default, deserialize_with = "deserialize_id")]
    pub id: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub name: String,
    #[serde(default)]
    pub value: String,
    #[serde(default)]
    pub ttl: u32,
}

#[derive(Debug, Deserialize)]
struct ZonesResponse {
    #[serde(default)]
    data: Vec<HostupZone>,
    #[serde(default, rename = "hasMore")]
    has_more: bool,
    #[serde(default, rename = "nextCursor")]
    next_cursor: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RecordsResponse {
    #[serde(default)]
    #[allow(dead_code)]
    zone: Option<serde_json::Value>,
    #[serde(default)]
    records: Vec<HostupRecord>,
}

#[derive(Debug, Serialize)]
struct CreateRecordRequest<'a> {
    #[serde(rename = "type")]
    kind: &'a str,
    name: &'a str,
    value: &'a str,
    ttl: u32,
}

#[derive(Debug, Deserialize)]
struct ProblemDetails {
    #[serde(default)]
    status: Option<u16>,
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    detail: Option<String>,
    #[serde(default)]
    message: Option<String>,
}

enum RawError {
    Api { status: StatusCode, detail: String },
    Other(HostupError),
}

impl From<RawError> for HostupError {
    fn from(error: RawError) -> Self {
        match error {
            RawError::Api { status, detail } => Self::Api { status, detail },
            RawError::Other(err) => err,
        }
    }
}

pub struct HostupClient {
    config: HostupConfig,
    auth_header: HeaderValue,
    client: reqwest::Client,
    zones: Mutex<HashMap<String, Arc<OnceCell<HostupZone>>>>,
    missing_zones: Mutex<HashMap<String, Instant>>,
    zone_locks: Mutex<HashMap<String, Arc<Mutex<()>>>>,
}

impl std::fmt::Debug for HostupClient {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("HostupClient")
            .field("config", &self.config)
            .finish()
    }
}

impl HostupClient {
    pub fn new(config: HostupConfig) -> Result<Self> {
        config.validate()?;
        let token = config.api_token.trim();
        let auth_header = HeaderValue::from_str(&format!("Bearer {token}"))
            .map_err(|_| HostupError::InvalidToken)?;
        let client = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(10))
            .timeout(config.timeout.max(Duration::from_secs(1)))
            .pool_idle_timeout(Duration::from_secs(90))
            .pool_max_idle_per_host(32)
            .tcp_keepalive(Duration::from_secs(60))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(concat!("raddy/", env!("CARGO_PKG_VERSION")))
            .build()?;
        Ok(Self {
            config,
            auth_header,
            client,
            zones: Mutex::new(HashMap::new()),
            missing_zones: Mutex::new(HashMap::new()),
            zone_locks: Mutex::new(HashMap::new()),
        })
    }

    pub fn from_env() -> Result<Self> {
        let api_token = std::env::var("HOSTUP_API_KEY").map_err(|_| HostupError::MissingToken)?;
        let mut config = HostupConfig::new(api_token);
        if let Some(base) = std::env::var("RADDY_HOSTUP_API_BASE")
            .ok()
            .filter(|v| !v.trim().is_empty())
        {
            config.api_base = base;
        }
        Self::new(config)
    }

    pub async fn find_zone_for_name(&self, name: &str) -> Result<HostupZone> {
        let normalized = normalize_name(name);
        let labels: Vec<&str> = normalized
            .split('.')
            .filter(|label| !label.is_empty())
            .collect();
        if labels.len() < 2 {
            return Err(HostupError::ZoneNotFound(normalized));
        }
        for start in 0..labels.len().saturating_sub(1) {
            let candidate = labels[start..].join(".");
            match self.lookup_zone(&candidate).await {
                Ok(Some(zone)) => return Ok(zone),
                Ok(None) => continue,
                Err(error) => return Err(error),
            }
        }
        Err(HostupError::ZoneNotFound(normalized))
    }

    pub async fn list_records(&self, zone_id: &str) -> Result<Vec<HostupRecord>> {
        let encoded_id = encode_path_segment(zone_id)?;
        let path = format!("/dns-zones/{encoded_id}/records");
        let bytes = self
            .send_request(Method::GET, &path, None, None::<&()>)
            .await
            .map_err(HostupError::from)?;
        let parsed: RecordsResponse = serde_json::from_slice(&bytes)
            .map_err(|err| HostupError::InvalidResponse(format!("records JSON: {err}")))?;
        Ok(parsed.records)
    }

    /// Idempotently ensures a TXT record `(fqdn, value)` exists in its HostUp DNS zone.
    ///
    /// Preserves any other distinct TXT values on the same `_acme-challenge` name so
    /// combined wildcard + apex orders (`*.example.com` + `example.com`) coexist safely.
    pub async fn ensure_txt_record(&self, fqdn: &str, value: &str, ttl: u32) -> Result<()> {
        let zone = self.find_zone_for_name(fqdn).await?;
        let zone_lock = self.zone_lock(&zone.id).await;
        let _guard = zone_lock.lock().await;

        let target_fqdn = normalize_name(fqdn);
        let records = self.list_records(&zone.id).await?;
        if records
            .iter()
            .any(|rec| txt_record_matches(rec, &target_fqdn, &zone.name, value))
        {
            return Ok(());
        }

        let rel_name = relative_record_name(&target_fqdn, &zone.name);
        let payload = CreateRecordRequest {
            kind: "TXT",
            name: &rel_name,
            value,
            ttl: clamp_ttl(ttl),
        };
        let encoded_id = encode_path_segment(&zone.id)?;
        let path = format!("/dns-zones/{encoded_id}/records");
        match self
            .send_request(Method::POST, &path, None, Some(&payload))
            .await
        {
            Ok(_) => Ok(()),
            Err(RawError::Api {
                status: StatusCode::CONFLICT,
                detail,
            }) => {
                // Re-check in case a retry or concurrent writer already created the exact record.
                let refreshed = self.list_records(&zone.id).await?;
                if refreshed
                    .iter()
                    .any(|rec| txt_record_matches(rec, &target_fqdn, &zone.name, value))
                {
                    return Ok(());
                }
                Err(HostupError::Api {
                    status: StatusCode::CONFLICT,
                    detail,
                })
            }
            Err(err) => Err(err.into()),
        }
    }

    /// Idempotently deletes all TXT records matching `(fqdn, value)` from its HostUp DNS zone.
    ///
    /// Ignores HTTP 404 responses on DELETE for safe retryable cleanup.
    pub async fn delete_txt_record(&self, fqdn: &str, value: &str) -> Result<()> {
        let zone = self.find_zone_for_name(fqdn).await?;
        let zone_lock = self.zone_lock(&zone.id).await;
        let _guard = zone_lock.lock().await;

        let target_fqdn = normalize_name(fqdn);
        let records = self.list_records(&zone.id).await?;
        let encoded_zone = encode_path_segment(&zone.id)?;

        for rec in records.into_iter().filter(|rec| {
            !rec.id.is_empty() && txt_record_matches(rec, &target_fqdn, &zone.name, value)
        }) {
            let encoded_rec = encode_path_segment(&rec.id)?;
            let path = format!("/dns-zones/{encoded_zone}/records/{encoded_rec}");
            match self
                .send_request(Method::DELETE, &path, None, None::<&()>)
                .await
            {
                Ok(_) => {}
                Err(RawError::Api {
                    status: StatusCode::NOT_FOUND,
                    ..
                }) => {}
                Err(err) => return Err(err.into()),
            }
        }
        Ok(())
    }

    async fn zone_lock(&self, zone_id: &str) -> Arc<Mutex<()>> {
        let mut locks = self.zone_locks.lock().await;
        if let Some(lock) = locks.get(zone_id) {
            return lock.clone();
        }
        if locks.len() >= MAX_ZONE_LOCKS {
            // Only evict idle locks; never clear active locks or mutual exclusion breaks.
            locks.retain(|_, lock| Arc::strong_count(lock) > 1);
        }
        locks
            .entry(zone_id.to_owned())
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone()
    }

    async fn lookup_zone(&self, candidate: &str) -> Result<Option<HostupZone>> {
        let candidate = normalize_name(candidate);
        {
            let mut missing = self.missing_zones.lock().await;
            if let Some(&expires) = missing.get(&candidate) {
                if Instant::now() < expires {
                    return Ok(None);
                }
                missing.remove(&candidate);
            }
        }

        let cell = {
            let mut zones = self.zones.lock().await;
            if !zones.contains_key(&candidate) && zones.len() >= MAX_ZONE_CACHE {
                zones.retain(|_, existing| existing.get().is_some());
                if zones.len() >= MAX_ZONE_CACHE {
                    zones.clear();
                }
            }
            zones
                .entry(candidate.clone())
                .or_insert_with(|| Arc::new(OnceCell::new()))
                .clone()
        };

        enum LookupOutcome {
            NotFound,
            Error(HostupError),
        }

        let result = cell
            .get_or_try_init(|| async {
                match self.fetch_zone_by_name(&candidate).await {
                    Ok(Some(zone)) => Ok(zone),
                    Ok(None) => Err(LookupOutcome::NotFound),
                    Err(err) => Err(LookupOutcome::Error(err)),
                }
            })
            .await
            .cloned();

        match result {
            Ok(zone) => {
                self.missing_zones.lock().await.remove(&candidate);
                Ok(Some(zone))
            }
            Err(outcome) => {
                let evicted = {
                    let mut zones = self.zones.lock().await;
                    if zones.get(&candidate).is_some_and(|existing| {
                        Arc::ptr_eq(existing, &cell)
                            && existing.get().is_none()
                            && Arc::strong_count(&cell) == 2
                    }) {
                        zones.remove(&candidate);
                        true
                    } else {
                        false
                    }
                };
                match outcome {
                    LookupOutcome::NotFound => {
                        if evicted {
                            let now = Instant::now();
                            let mut missing = self.missing_zones.lock().await;
                            if missing.len() >= MAX_NEGATIVE_ZONES {
                                missing.retain(|_, &mut expires| now < expires);
                                if missing.len() >= MAX_NEGATIVE_ZONES {
                                    missing.clear();
                                }
                            }
                            missing.insert(candidate, now + NEGATIVE_ZONE_TTL);
                        }
                        Ok(None)
                    }
                    LookupOutcome::Error(err) => Err(err),
                }
            }
        }
    }

    async fn fetch_zone_by_name(&self, candidate: &str) -> Result<Option<HostupZone>> {
        let mut cursor: Option<String> = None;
        let mut fallback_match: Option<HostupZone> = None;

        for _ in 0..MAX_ZONE_PAGES {
            let mut query = vec![
                ("limit", ZONE_PAGE_LIMIT.to_string()),
                ("name", candidate.to_owned()),
            ];
            if let Some(ref c) = cursor {
                query.push(("cursor", c.clone()));
            }
            let bytes = self
                .send_request(Method::GET, "/dns-zones", Some(&query), None::<&()>)
                .await
                .map_err(HostupError::from)?;
            let page: ZonesResponse = serde_json::from_slice(&bytes)
                .map_err(|err| HostupError::InvalidResponse(format!("zones JSON: {err}")))?;

            for zone in page.data {
                if normalize_name(&zone.name) != candidate {
                    continue;
                }
                if zone.id.trim().is_empty() {
                    return Err(HostupError::InvalidResponse(
                        "HostUp zone has an empty id".to_owned(),
                    ));
                }
                if zone.status.is_empty() || zone.status.eq_ignore_ascii_case("active") {
                    return Ok(Some(zone));
                }
                if !zone.status.eq_ignore_ascii_case("deleted")
                    && !zone.status.eq_ignore_ascii_case("disabled")
                    && fallback_match.is_none()
                {
                    fallback_match = Some(zone);
                }
            }

            if !page.has_more {
                break;
            }
            match page.next_cursor.filter(|c| !c.is_empty()) {
                Some(next) if cursor.as_deref() != Some(next.as_str()) => cursor = Some(next),
                _ => break,
            }
        }

        Ok(fallback_match)
    }

    async fn send_request<B: Serialize>(
        &self,
        method: Method,
        path: &str,
        query: Option<&[(&str, String)]>,
        body: Option<&B>,
    ) -> std::result::Result<Vec<u8>, RawError> {
        let body_bytes = body
            .map(serde_json::to_vec)
            .transpose()
            .map_err(|err| RawError::Other(HostupError::Json(err)))?;
        let url = format!(
            "{}/{}",
            self.config.api_base.trim().trim_end_matches('/'),
            path.trim_start_matches('/')
        );
        let idempotent = is_idempotent_method(&method);
        let mut last_transport_error = None;

        for attempt in 0..=self.config.retries {
            let mut request = self
                .client
                .request(method.clone(), &url)
                .header(AUTHORIZATION, self.auth_header.clone())
                .header(ACCEPT, "application/json");
            if let Some(query) = query {
                request = request.query(query);
            }
            if let Some(bytes) = &body_bytes {
                request = request
                    .header(CONTENT_TYPE, "application/json")
                    .body(bytes.clone());
            }

            match request.send().await {
                Ok(response) => {
                    let status = response.status();
                    if attempt < self.config.retries
                        && (status == StatusCode::TOO_MANY_REQUESTS || status.is_server_error())
                    {
                        let delay = response
                            .headers()
                            .get(RETRY_AFTER)
                            .and_then(|value| value.to_str().ok())
                            .and_then(parse_retry_after)
                            .filter(|d| !d.is_zero())
                            .map(|d| d.min(MAX_RETRY_AFTER))
                            .unwrap_or_else(|| jittered_backoff(attempt));
                        drop(response);
                        tokio::time::sleep(delay).await;
                        continue;
                    }
                    let bytes = match read_bounded_body(response, MAX_API_RESPONSE_BYTES).await {
                        Ok(bytes) => bytes,
                        Err(ReadBodyError::TooLarge) => {
                            return Err(RawError::Other(HostupError::InvalidResponse(format!(
                                "HTTP {status}: response body exceeded {MAX_API_RESPONSE_BYTES} bytes"
                            ))));
                        }
                        Err(ReadBodyError::Transport(error)) => {
                            if attempt < self.config.retries
                                && idempotent
                                && (error.is_timeout()
                                    || error.is_body()
                                    || error.is_decode()
                                    || error.is_request())
                            {
                                last_transport_error = Some(error);
                                tokio::time::sleep(jittered_backoff(attempt)).await;
                                continue;
                            }
                            return Err(RawError::Other(HostupError::Transport(error)));
                        }
                    };
                    if !status.is_success() {
                        return Err(RawError::Api {
                            status,
                            detail: format_problem_details(status, &bytes),
                        });
                    }
                    return Ok(bytes);
                }
                Err(error) => {
                    if attempt >= self.config.retries
                        || (!error.is_timeout() && !error.is_connect() && !error.is_request())
                    {
                        return Err(RawError::Other(HostupError::Transport(error)));
                    }
                    last_transport_error = Some(error);
                    tokio::time::sleep(jittered_backoff(attempt)).await;
                }
            }
        }

        Err(RawError::Other(HostupError::Transport(
            last_transport_error.expect("retry loop always executes"),
        )))
    }
}

enum ReadBodyError {
    TooLarge,
    Transport(reqwest::Error),
}

async fn read_bounded_body(
    mut response: reqwest::Response,
    max_bytes: usize,
) -> std::result::Result<Vec<u8>, ReadBodyError> {
    if response
        .content_length()
        .is_some_and(|len| len > max_bytes as u64)
    {
        return Err(ReadBodyError::TooLarge);
    }
    let initial_cap = response
        .content_length()
        .and_then(|len| usize::try_from(len).ok())
        .map(|len| len.min(64 * 1024))
        .unwrap_or(0);
    let mut buf = Vec::with_capacity(initial_cap);
    while let Some(chunk) = response.chunk().await.map_err(ReadBodyError::Transport)? {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(ReadBodyError::TooLarge);
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

fn format_problem_details(status: StatusCode, body: &[u8]) -> String {
    if let Ok(problem) = serde_json::from_slice::<ProblemDetails>(body) {
        let mut parts = Vec::new();
        if let Some(code) = problem
            .code
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            parts.push(format!("[{code}]"));
        }
        if let Some(title) = problem
            .title
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            parts.push(title.to_owned());
        }
        if let Some(detail) = problem
            .detail
            .as_deref()
            .or(problem.message.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if parts.is_empty() {
                parts.push(detail.to_owned());
            } else {
                parts.push(format!("— {detail}"));
            }
        }
        if !parts.is_empty() {
            if let Some(problem_status) = problem.status
                && problem_status != status.as_u16()
            {
                parts.push(format!("(problem status {problem_status})"));
            }
            return parts.join(" ");
        }
    }

    let raw = String::from_utf8_lossy(body);
    let trimmed = raw.trim();
    if !trimmed.is_empty() {
        let snippet: String = trimmed.chars().take(256).collect();
        return snippet;
    }
    status
        .canonical_reason()
        .unwrap_or("unspecified API error")
        .to_owned()
}

fn encode_path_segment(segment: &str) -> Result<String> {
    let trimmed = segment.trim();
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        return Err(HostupError::InvalidResponse(format!(
            "invalid HostUp identifier segment {segment:?}"
        )));
    }
    Ok(utf8_percent_encode(segment, PATH_SEGMENT_ENCODE_SET).to_string())
}

fn normalize_name(name: &str) -> String {
    name.trim().trim_end_matches('.').to_ascii_lowercase()
}

pub fn relative_record_name(fqdn: &str, zone: &str) -> String {
    let fqdn = normalize_name(fqdn);
    let zone = normalize_name(zone);
    if fqdn == zone || fqdn.is_empty() || fqdn == "@" {
        return "@".to_owned();
    }
    if let Some(prefix) = fqdn.strip_suffix(&format!(".{zone}")) {
        if prefix.is_empty() {
            "@".to_owned()
        } else {
            prefix.to_owned()
        }
    } else {
        fqdn
    }
}

fn absolute_record_name(name: &str, zone: &str) -> String {
    let name = normalize_name(name);
    let zone = normalize_name(zone);
    if name.is_empty() || name == "@" || name == zone {
        return zone;
    }
    if name.ends_with(&format!(".{zone}")) {
        name
    } else {
        format!("{name}.{zone}")
    }
}

pub fn clamp_ttl(ttl: u32) -> u32 {
    if ttl == 0 {
        DEFAULT_TTL
    } else {
        ttl.clamp(MIN_TTL, MAX_TTL)
    }
}

fn normalize_txt_value(raw: &str) -> Cow<'_, str> {
    if raw.starts_with('"')
        && let Ok(decoded) = crate::cloudflare::decode_txt(raw)
    {
        return Cow::Owned(decoded);
    }
    Cow::Borrowed(raw)
}

fn txt_record_matches(record: &HostupRecord, target_fqdn: &str, zone: &str, value: &str) -> bool {
    if !record.kind.eq_ignore_ascii_case("TXT") {
        return false;
    }
    if absolute_record_name(&record.name, zone) != target_fqdn {
        return false;
    }
    normalize_txt_value(&record.value) == value
}

fn is_idempotent_method(method: &Method) -> bool {
    matches!(
        *method,
        Method::GET | Method::HEAD | Method::PUT | Method::DELETE | Method::OPTIONS
    )
}

fn parse_retry_after(value: &str) -> Option<Duration> {
    let trimmed = value.trim();
    if let Ok(seconds) = trimmed.parse::<u64>() {
        return (seconds > 0).then(|| Duration::from_secs(seconds));
    }
    let timestamp = httpdate::parse_http_date(trimmed).ok()?;
    timestamp
        .duration_since(SystemTime::now())
        .ok()
        .filter(|d| !d.is_zero())
}

fn jittered_backoff(attempt: usize) -> Duration {
    use ring::rand::{SecureRandom, SystemRandom};

    let base_ms = (100_u64 << attempt.min(7)).min(MAX_BACKOFF.as_millis() as u64);
    let mut bytes = [0_u8; 2];
    let jitter_ratio = if SystemRandom::new().fill(&mut bytes).is_ok() {
        u64::from(u16::from_ne_bytes(bytes))
    } else {
        0
    };
    let jitter_ms = (base_ms / 2) * jitter_ratio / u64::from(u16::MAX);
    Duration::from_millis((base_ms + jitter_ms).min(MAX_BACKOFF.as_millis() as u64))
}

#[cfg(test)]
mod tests {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    use http_body_util::{BodyExt, Full};
    use hyper::{
        Request, Response, StatusCode, body::Bytes, body::Incoming, server::conn::http1,
        service::service_fn,
    };
    use hyper_util::rt::TokioIo;
    use tokio::{net::TcpListener, sync::Mutex};

    use super::*;

    type MockHandler = Arc<
        dyn Fn(
                Method,
                String,
                Option<String>,
                Option<String>,
                Bytes,
            ) -> (StatusCode, Vec<(&'static str, String)>, String)
            + Send
            + Sync,
    >;

    async fn spawn_mock_hostup(handler: MockHandler) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let handler = handler.clone();
                tokio::spawn(async move {
                    let io = TokioIo::new(stream);
                    let service = service_fn(move |req: Request<Incoming>| {
                        let handler = handler.clone();
                        async move {
                            let method = req.method().clone();
                            let path = req.uri().path().to_owned();
                            let query = req.uri().query().map(str::to_owned);
                            let auth = req
                                .headers()
                                .get(AUTHORIZATION)
                                .and_then(|v| v.to_str().ok())
                                .map(str::to_owned);
                            let body = req.into_body().collect().await.unwrap().to_bytes();
                            let (status, headers, resp_body) =
                                handler(method, path, query, auth, body);
                            let mut builder = Response::builder()
                                .status(status)
                                .header("content-type", "application/json");
                            for (k, v) in headers {
                                builder = builder.header(k, v);
                            }
                            Ok::<_, hyper::Error>(
                                builder.body(Full::new(Bytes::from(resp_body))).unwrap(),
                            )
                        }
                    });
                    let _ = http1::Builder::new().serve_connection(io, service).await;
                });
            }
        });
        format!("http://{addr}/api/v2")
    }

    fn query_param<'a>(query: Option<&'a str>, key: &str) -> Option<&'a str> {
        query?.split('&').find_map(|pair| {
            let (k, v) = pair.split_once('=')?;
            (k == key).then_some(v)
        })
    }

    #[test]
    fn debug_redacts_api_token() {
        let cfg = HostupConfig::new("hu_super_secret_token_value");
        let rendered = format!("{cfg:?}");
        assert!(!rendered.contains("hu_super_secret_token_value"));
        assert!(rendered.contains("<redacted>"));

        let empty = HostupConfig::new("");
        let rendered_empty = format!("{empty:?}");
        assert!(rendered_empty.contains("<empty>"));
    }

    #[test]
    fn relative_name_and_ttl_clamping() {
        assert_eq!(
            relative_record_name("_acme-challenge.example.com", "example.com"),
            "_acme-challenge"
        );
        assert_eq!(
            relative_record_name("_acme-challenge.a.b.example.com.", "EXAMPLE.COM."),
            "_acme-challenge.a.b"
        );
        assert_eq!(relative_record_name("example.com", "example.com"), "@");
        assert_eq!(relative_record_name("@", "example.com"), "@");

        assert_eq!(clamp_ttl(0), 60);
        assert_eq!(clamp_ttl(1), 60);
        assert_eq!(clamp_ttl(59), 60);
        assert_eq!(clamp_ttl(60), 60);
        assert_eq!(clamp_ttl(300), 300);
        assert_eq!(clamp_ttl(86_400), 86_400);
        assert_eq!(clamp_ttl(999_999), 86_400);
    }

    #[test]
    fn config_validation_rejects_bad_tokens_and_base() {
        assert!(matches!(
            HostupConfig::new("").validate(),
            Err(HostupError::MissingToken)
        ));
        assert!(matches!(
            HostupConfig::new("token with\r\nnewline").validate(),
            Err(HostupError::InvalidToken)
        ));
        for bad_base in [
            "",
            "ftp://example.com",
            "https://",
            "https://bad host/v2",
            "https://cloud.hostup.se/api/v2?debug=1",
            "https://cloud.hostup.se/api/v2#frag",
            "https://user:pass@cloud.hostup.se/api/v2",
            "https://user@cloud.hostup.se/api/v2",
        ] {
            let mut cfg = HostupConfig::new("valid-token-123");
            cfg.api_base = bad_base.to_owned();
            assert!(
                matches!(cfg.validate(), Err(HostupError::InvalidApiBase(_))),
                "expected InvalidApiBase for {bad_base:?}"
            );
        }
        assert!(HostupConfig::new("valid-token-123").validate().is_ok());
    }

    #[tokio::test]
    async fn zone_cursor_pagination_and_longest_suffix_walk() {
        let requests = Arc::new(Mutex::new(Vec::<String>::new()));
        let reqs_clone = requests.clone();

        let base = spawn_mock_hostup(Arc::new(move |method, path, query, auth, _| {
            assert_eq!(auth.as_deref(), Some("Bearer hu-test-token"));
            assert_eq!(method, Method::GET);
            assert_eq!(path, "/api/v2/dns-zones");
            let name = query_param(query.as_deref(), "name")
                .unwrap_or("")
                .to_owned();
            let cursor = query_param(query.as_deref(), "cursor").map(str::to_owned);
            let limit = query_param(query.as_deref(), "limit").unwrap_or("");
            assert_eq!(limit, "1000");

            reqs_clone
                .try_lock()
                .unwrap()
                .push(format!("{name}:{cursor:?}"));

            if name == "b.example.com" && cursor.is_none() {
                // Page 1 has unrelated zone; cursor points to page 2 where b.example.com lives.
                return (
                    StatusCode::OK,
                    vec![],
                    r#"{"data":[{"id":"z-other","name":"other.example.com","status":"active"}],"hasMore":true,"nextCursor":"cur-2"}"#.to_owned(),
                );
            }
            if name == "b.example.com" && cursor.as_deref() == Some("cur-2") {
                return (
                    StatusCode::OK,
                    vec![],
                    r#"{"data":[{"id":"z-sub","name":"b.example.com","status":"active"}],"hasMore":false,"nextCursor":null}"#.to_owned(),
                );
            }
            if name == "example.com" {
                return (
                    StatusCode::OK,
                    vec![],
                    r#"{"data":[{"id":"z-root","name":"example.com","status":"active"}],"hasMore":false,"nextCursor":null}"#.to_owned(),
                );
            }
            (
                StatusCode::OK,
                vec![],
                r#"{"data":[],"hasMore":false,"nextCursor":null}"#.to_owned(),
            )
        }))
        .await;

        let mut cfg = HostupConfig::new("hu-test-token");
        cfg.api_base = base;
        let client = HostupClient::new(cfg).unwrap();

        let zone = client
            .find_zone_for_name("_acme-challenge.a.b.example.com")
            .await
            .unwrap();
        assert_eq!(zone.id, "z-sub");
        assert_eq!(zone.name, "b.example.com");

        // Second lookup hits both negative cache (for prefixes) and positive cache (for b.example.com).
        let count_after_first = requests.lock().await.len();
        let zone2 = client
            .find_zone_for_name("_acme-challenge.a.b.example.com")
            .await
            .unwrap();
        assert_eq!(zone2.id, "z-sub");
        assert_eq!(requests.lock().await.len(), count_after_first);
    }

    #[tokio::test]
    async fn idempotent_ensure_multi_txt_wildcard_and_404_delete() {
        #[derive(Clone)]
        struct State {
            records: Vec<HostupRecord>,
            next_id: u64,
            post_calls: usize,
            delete_calls: usize,
            force_next_delete_404: bool,
        }

        let state = Arc::new(std::sync::Mutex::new(State {
            records: Vec::new(),
            next_id: 1,
            post_calls: 0,
            delete_calls: 0,
            force_next_delete_404: false,
        }));
        let state_clone = state.clone();

        let base = spawn_mock_hostup(Arc::new(move |method, path, query, _, body| {
            let mut st = state_clone.lock().unwrap();
            if method == Method::GET && path == "/api/v2/dns-zones" {
                let name = query_param(query.as_deref(), "name").unwrap_or("");
                if name == "example.com" {
                    return (
                        StatusCode::OK,
                        vec![],
                        r#"{"data":[{"id":42,"name":"example.com","status":"active"}],"hasMore":false}"#.to_owned(),
                    );
                }
                return (
                    StatusCode::OK,
                    vec![],
                    r#"{"data":[],"hasMore":false}"#.to_owned(),
                );
            }
            if method == Method::GET && path == "/api/v2/dns-zones/42/records" {
                let payload = serde_json::json!({
                    "zone": {"id": "42", "name": "example.com"},
                    "records": st.records,
                });
                return (StatusCode::OK, vec![], payload.to_string());
            }
            if method == Method::POST && path == "/api/v2/dns-zones/42/records" {
                st.post_calls += 1;
                let req: serde_json::Value = serde_json::from_slice(&body).unwrap();
                assert_eq!(req["type"], "TXT");
                assert_eq!(req["name"], "_acme-challenge");
                assert_eq!(req["ttl"], 60); // clamped from 10 to 60
                let id = st.next_id.to_string();
                st.next_id += 1;
                let value = req["value"].as_str().unwrap().to_owned();
                st.records.push(HostupRecord {
                    id: id.clone(),
                    kind: "TXT".to_owned(),
                    name: "_acme-challenge.example.com".to_owned(),
                    value,
                    ttl: 60,
                });
                return (
                    StatusCode::CREATED,
                    vec![],
                    serde_json::json!({"id": id}).to_string(),
                );
            }
            if method == Method::DELETE && path.starts_with("/api/v2/dns-zones/42/records/") {
                st.delete_calls += 1;
                let rec_id = path.rsplit('/').next().unwrap();
                if st.force_next_delete_404 {
                    st.force_next_delete_404 = false;
                    st.records.retain(|r| r.id != rec_id);
                    return (
                        StatusCode::NOT_FOUND,
                        vec![],
                        r#"{"status":404,"code":"RECORD_NOT_FOUND","title":"Not Found","detail":"record already removed"}"#.to_owned(),
                    );
                }
                st.records.retain(|r| r.id != rec_id);
                return (StatusCode::NO_CONTENT, vec![], String::new());
            }
            (StatusCode::NOT_FOUND, vec![], "{}".to_owned())
        }))
        .await;

        let mut cfg = HostupConfig::new("hu-token-123");
        cfg.api_base = base;
        let client = Arc::new(HostupClient::new(cfg).unwrap());

        // Concurrent wildcard + apex TXT creation on the same _acme-challenge.example.com name.
        let (r1, r2) = tokio::join!(
            client.ensure_txt_record("_acme-challenge.example.com", "token-apex", 10),
            client.ensure_txt_record("_acme-challenge.example.com", "token-wild", 10),
        );
        r1.unwrap();
        r2.unwrap();
        assert_eq!(state.lock().unwrap().records.len(), 2);
        assert_eq!(state.lock().unwrap().post_calls, 2);

        // Idempotent re-ensure does not create a duplicate POST.
        client
            .ensure_txt_record("_acme-challenge.example.com", "token-apex", 60)
            .await
            .unwrap();
        assert_eq!(state.lock().unwrap().records.len(), 2);
        assert_eq!(state.lock().unwrap().post_calls, 2);

        // Delete only token-apex, preserving token-wild.
        client
            .delete_txt_record("_acme-challenge.example.com", "token-apex")
            .await
            .unwrap();
        {
            let st = state.lock().unwrap();
            assert_eq!(st.records.len(), 1);
            assert_eq!(st.records[0].value, "token-wild");
        }

        // Delete token-wild with simulated 404 -> treated as idempotent success.
        state.lock().unwrap().force_next_delete_404 = true;
        client
            .delete_txt_record("_acme-challenge.example.com", "token-wild")
            .await
            .unwrap();
        assert!(state.lock().unwrap().records.is_empty());
    }

    #[tokio::test]
    async fn retries_on_429_retry_after_and_5xx_and_formats_rfc7807() {
        let attempts = Arc::new(AtomicUsize::new(0));
        let attempts_clone = attempts.clone();

        let base = spawn_mock_hostup(Arc::new(move |_, path, _, _, _| {
            if path == "/api/v2/dns-zones/bad/records" {
                return (
                    StatusCode::FORBIDDEN,
                    vec![],
                    r#"{"status":403,"code":"INSUFFICIENT_SCOPE","title":"Forbidden","detail":"token lacks dns:write"}"#.to_owned(),
                );
            }
            let n = attempts_clone.fetch_add(1, Ordering::SeqCst);
            match n {
                0 => (
                    StatusCode::TOO_MANY_REQUESTS,
                    vec![("retry-after", "0".to_owned())],
                    r#"{"status":429,"title":"Too Many Requests"}"#.to_owned(),
                ),
                1 => (
                    StatusCode::SERVICE_UNAVAILABLE,
                    vec![],
                    r#"{"status":503,"title":"Service Unavailable"}"#.to_owned(),
                ),
                _ => (
                    StatusCode::OK,
                    vec![],
                    r#"{"data":[{"id":"z1","name":"example.com","status":"active"}],"hasMore":false}"#.to_owned(),
                ),
            }
        }))
        .await;

        let mut cfg = HostupConfig::new("hu-retry-token");
        cfg.api_base = base;
        cfg.retries = 3;
        let client = HostupClient::new(cfg).unwrap();

        let zone = client.find_zone_for_name("example.com").await.unwrap();
        assert_eq!(zone.id, "z1");
        assert_eq!(attempts.load(Ordering::SeqCst), 3);

        // RFC 7807 Problem Details formatting on non-retried 403.
        let err = client.list_records("bad").await.unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("403"), "got: {msg}");
        assert!(msg.contains("INSUFFICIENT_SCOPE"), "got: {msg}");
        assert!(msg.contains("Forbidden"), "got: {msg}");
        assert!(msg.contains("token lacks dns:write"), "got: {msg}");
    }

    #[test]
    fn parse_retry_after_handles_delta_and_http_date() {
        assert_eq!(parse_retry_after("5"), Some(Duration::from_secs(5)));
        assert_eq!(parse_retry_after("0"), None);
        let future = SystemTime::now() + Duration::from_secs(10);
        let http_date = httpdate::fmt_http_date(future);
        let parsed = parse_retry_after(&http_date).unwrap();
        assert!(parsed >= Duration::from_secs(5) && parsed <= Duration::from_secs(12));
    }

    #[tokio::test]
    async fn bounded_response_no_redirects_and_zone_lock_preserves_active_locks() {
        let base = spawn_mock_hostup(Arc::new(move |_, path, _, _, _| {
            if path == "/api/v2/dns-zones/big/records" {
                return (
                    StatusCode::OK,
                    vec![("content-length", (MAX_API_RESPONSE_BYTES + 1).to_string())],
                    String::new(),
                );
            }
            if path == "/api/v2/dns-zones/redir/records" {
                return (
                    StatusCode::FOUND,
                    vec![("location", "http://127.0.0.1:1/steal-token".to_owned())],
                    r#"{"status":302,"title":"Found"}"#.to_owned(),
                );
            }
            (StatusCode::NOT_FOUND, vec![], "{}".to_owned())
        }))
        .await;

        let mut cfg = HostupConfig::new("hu-hardening-token");
        cfg.api_base = base;
        cfg.retries = 0;
        let client = HostupClient::new(cfg).unwrap();

        // 1) Oversized Content-Length rejected cleanly (raw HTTP response so Hyper does not rewrite Content-Length).
        {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let raw_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let raw_addr = raw_listener.local_addr().unwrap();
            let raw_server = tokio::spawn(async move {
                if let Ok((mut sock, _)) = raw_listener.accept().await {
                    let mut buf = [0u8; 1024];
                    let _ = sock.read(&mut buf).await;
                    let header = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        MAX_API_RESPONSE_BYTES + 1
                    );
                    let _ = sock.write_all(header.as_bytes()).await;
                }
            });
            let mut raw_cfg = HostupConfig::new("hu-hardening-token");
            raw_cfg.api_base = format!("http://{raw_addr}/api/v2");
            raw_cfg.retries = 0;
            let err = HostupClient::new(raw_cfg)
                .unwrap()
                .list_records("big")
                .await
                .unwrap_err();
            assert!(
                matches!(err, HostupError::InvalidResponse(ref m) if m.contains("exceeded")),
                "{err}"
            );
            raw_server.abort();
        }

        // 1b) Streaming chunked body exceeding bound is rejected by read_bounded_body.
        {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let raw_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let raw_addr = raw_listener.local_addr().unwrap();
            let raw_server = tokio::spawn(async move {
                if let Ok((mut sock, _)) = raw_listener.accept().await {
                    let mut buf = [0u8; 1024];
                    let _ = sock.read(&mut buf).await;
                    let body = "y".repeat(128);
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{body}\r\n0\r\n\r\n",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                }
            });
            let resp = reqwest::Client::new()
                .get(format!("http://{raw_addr}/chunked"))
                .send()
                .await
                .unwrap();
            assert!(matches!(
                read_bounded_body(resp, 64).await,
                Err(ReadBodyError::TooLarge)
            ));
            raw_server.abort();
        }

        // 2) Redirects are not followed.
        let err = client.list_records("redir").await.unwrap_err();
        assert!(
            matches!(err, HostupError::Api { status, .. } if status == StatusCode::FOUND),
            "{err}"
        );

        // 3) zone_lock never clears active locks even above MAX_ZONE_LOCKS.
        let mut active_locks = Vec::with_capacity(MAX_ZONE_LOCKS);
        for i in 0..MAX_ZONE_LOCKS {
            active_locks.push(client.zone_lock(&format!("zone-{i}")).await);
        }
        let extra = client.zone_lock("zone-extra").await;
        let same_first = client.zone_lock("zone-0").await;
        assert!(
            Arc::ptr_eq(&active_locks[0], &same_first),
            "active zone lock must never be evicted/cleared"
        );
        drop(extra);
        drop(same_first);
        drop(active_locks);
        // Idle locks are now evicted on the next insertion.
        let _ = client.zone_lock("zone-after-idle").await;
        assert!(client.zone_locks.lock().await.len() <= 2);
    }

    #[test]
    fn encode_path_segment_rejects_dot_segments() {
        assert!(encode_path_segment(".").is_err());
        assert!(encode_path_segment("..").is_err());
        assert!(encode_path_segment(" .. ").is_err());
        assert!(encode_path_segment("").is_err());
        assert!(encode_path_segment("   ").is_err());
        assert_eq!(encode_path_segment("zone-42").unwrap(), "zone-42");
    }
}
