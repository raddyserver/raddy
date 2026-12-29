use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
    time::{Duration, Instant, SystemTime},
};

use futures_util::{StreamExt, TryStreamExt, stream};
use percent_encoding::{AsciiSet, CONTROLS, utf8_percent_encode};
use reqwest::{Method, StatusCode, header::AUTHORIZATION};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use thiserror::Error;
use tokio::sync::{Mutex, OnceCell};

const DEFAULT_API_BASE: &str = "https://api.cloudflare.com/client/v4";
const PAGE_SIZE: u32 = 100;
const MAX_PAGES: u32 = 1000;
const MAX_API_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
const CONCURRENT_RECORD_REQUESTS: usize = 8;
const MAX_RETRY_AFTER: Duration = Duration::from_secs(60);
const MAX_BACKOFF: Duration = Duration::from_secs(15);
const NEGATIVE_ZONE_TTL: Duration = Duration::from_secs(300);
const MAX_ZONE_CACHE: usize = 1024;
const MAX_NEGATIVE_ZONES: usize = 1024;
const CF_ERR_RECORD_ALREADY_EXISTS: i64 = 81058;
const CF_ERR_RECORD_NOT_FOUND: i64 = 81044;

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
pub enum CloudflareError {
    #[error("invalid Cloudflare API token; expected a scoped API token, not a global API key")]
    InvalidToken,
    #[error("Cloudflare API token is missing (set CF_API_TOKEN or cloudflare.api_token)")]
    MissingToken,
    #[error("invalid Cloudflare API base URL: {0}")]
    InvalidApiBase(String),
    #[error("expected one Cloudflare zone for {zone}, found {count}")]
    ZoneNotUnique { zone: String, count: usize },
    #[error("no Cloudflare zone found for DNS name {0}")]
    ZoneNotFound(String),
    #[error("found more than one {kind} record named {name}; refusing an ambiguous update")]
    AmbiguousRecord { kind: String, name: String },
    #[error("Cloudflare API returned HTTP {status}: {messages}")]
    Api {
        status: StatusCode,
        messages: String,
    },
    #[error("Cloudflare API returned an invalid response: {0}")]
    InvalidResponse(String),
    #[error("malformed TXT record content: {0}")]
    MalformedTxt(String),
    #[error("HTTP request to Cloudflare failed: {0}")]
    Transport(#[from] reqwest::Error),
    #[error("JSON serialization failed: {0}")]
    Json(#[from] serde_json::Error),
}

pub type Result<T> = std::result::Result<T, CloudflareError>;

#[derive(Clone)]
pub struct CloudflareConfig {
    pub api_token: String,
    pub zone_token: Option<String>,
    pub api_base: String,
    pub timeout: Duration,
    pub retries: usize,
}

impl std::fmt::Debug for CloudflareConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CloudflareConfig")
            .field(
                "api_token",
                &if self.api_token.is_empty() {
                    "<empty>"
                } else {
                    "<redacted>"
                },
            )
            .field(
                "zone_token",
                &self
                    .zone_token
                    .as_deref()
                    .filter(|token| !token.is_empty())
                    .map(|_| "<redacted>"),
            )
            .field("api_base", &self.api_base)
            .field("timeout", &self.timeout)
            .field("retries", &self.retries)
            .finish()
    }
}

impl CloudflareConfig {
    pub fn new(api_token: impl Into<String>) -> Self {
        Self {
            api_token: api_token.into(),
            zone_token: None,
            api_base: DEFAULT_API_BASE.to_owned(),
            timeout: Duration::from_secs(30),
            retries: 3,
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self.api_token.is_empty() {
            return Err(CloudflareError::MissingToken);
        }
        if !valid_cloudflare_token(&self.api_token) {
            return Err(CloudflareError::InvalidToken);
        }
        if let Some(token) = &self.zone_token
            && !token.is_empty()
            && !valid_cloudflare_token(token)
        {
            return Err(CloudflareError::InvalidToken);
        }
        let base = self.api_base.trim();
        let parsed =
            url::Url::parse(base).map_err(|_| CloudflareError::InvalidApiBase(base.to_owned()))?;
        if !matches!(parsed.scheme(), "http" | "https")
            || parsed.host_str().is_none()
            || parsed.query().is_some()
            || parsed.fragment().is_some()
            || !parsed.username().is_empty()
            || parsed.password().is_some()
        {
            return Err(CloudflareError::InvalidApiBase(base.to_owned()));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq)]
pub struct DnsRecord {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub id: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub content: String,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub ttl: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxied: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<serde_json::Value>,
}

impl DnsRecord {
    pub fn new(
        kind: impl Into<String>,
        name: impl Into<String>,
        content: impl Into<String>,
    ) -> Self {
        Self {
            kind: kind.into().to_ascii_uppercase(),
            name: name.into(),
            content: content.into(),
            ttl: 1,
            ..Self::default()
        }
    }

    pub fn txt(name: impl Into<String>, value: impl Into<String>) -> Self {
        Self::new("TXT", name, value)
    }
}

fn is_zero(value: &u32) -> bool {
    *value == 0
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Zone {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub status: String,
}

#[derive(Debug, Deserialize)]
struct ApiError {
    code: i64,
    message: String,
}

#[derive(Debug, Deserialize)]
struct ResultInfo {
    #[serde(default)]
    per_page: u32,
    #[serde(default)]
    total_count: u64,
}

#[derive(Debug, Deserialize)]
struct Envelope<T> {
    result: Option<T>,
    #[serde(default)]
    errors: Vec<ApiError>,
    #[serde(default)]
    success: bool,
    result_info: Option<ResultInfo>,
}

struct ApiResult<T> {
    result: T,
    info: Option<ResultInfo>,
}

enum RequestError {
    Api {
        status: StatusCode,
        codes: Vec<i64>,
        messages: String,
    },
    Other(CloudflareError),
}

impl From<RequestError> for CloudflareError {
    fn from(error: RequestError) -> Self {
        match error {
            RequestError::Api {
                status, messages, ..
            } => Self::Api { status, messages },
            RequestError::Other(error) => error,
        }
    }
}

pub struct Cloudflare {
    config: CloudflareConfig,
    client: reqwest::Client,
    zones: Mutex<HashMap<String, Arc<OnceCell<Zone>>>>,
    missing_zones: Mutex<HashMap<String, Instant>>,
}

impl Cloudflare {
    pub fn new(config: CloudflareConfig) -> Result<Self> {
        config.validate()?;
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
            client,
            zones: Mutex::new(HashMap::new()),
            missing_zones: Mutex::new(HashMap::new()),
        })
    }

    pub fn from_env() -> Result<Self> {
        let api_token = std::env::var("CF_API_TOKEN").map_err(|_| CloudflareError::MissingToken)?;
        let mut config = CloudflareConfig::new(api_token);
        config.zone_token = std::env::var("CF_ZONE_TOKEN")
            .ok()
            .filter(|v| !v.is_empty());
        if let Some(base) = std::env::var("RADDY_CLOUDFLARE_API_BASE")
            .ok()
            .filter(|v| !v.is_empty())
        {
            config.api_base = base;
        }
        Self::new(config)
    }

    pub async fn list_zones(&self) -> Result<Vec<Zone>> {
        let mut zones = Vec::new();
        let mut page = 1;
        loop {
            let response: ApiResult<Vec<Zone>> = self
                .request::<_, ()>(
                    Method::GET,
                    "/zones",
                    Some(&[
                        ("page", page.to_string()),
                        ("per_page", PAGE_SIZE.to_string()),
                    ]),
                    None,
                    true,
                )
                .await?;
            let count = response.result.len();
            zones.extend(response.result);
            if last_page(response.info.as_ref(), page, count) {
                break;
            }
            if page >= MAX_PAGES {
                return Err(CloudflareError::InvalidResponse(format!(
                    "zone listing exceeded {MAX_PAGES} pages"
                )));
            }
            page += 1;
        }
        Ok(zones)
    }

    pub async fn get_records(&self, zone: &str) -> Result<Vec<DnsRecord>> {
        let zone = normalize_zone(zone);
        let zone_info = self.zone(&zone).await?;
        let path = zone_records_path(&zone_info.id)?;
        let mut records = Vec::new();
        let mut page = 1;
        loop {
            let response: ApiResult<Vec<DnsRecord>> = self
                .request::<_, ()>(
                    Method::GET,
                    &path,
                    Some(&[
                        ("page", page.to_string()),
                        ("per_page", PAGE_SIZE.to_string()),
                    ]),
                    None,
                    false,
                )
                .await?;
            let count = response.result.len();
            records.extend(
                response
                    .result
                    .into_iter()
                    .map(|record| relative_record(record, &zone)),
            );
            if last_page(response.info.as_ref(), page, count) {
                break;
            }
            if page >= MAX_PAGES {
                return Err(CloudflareError::InvalidResponse(format!(
                    "DNS record listing exceeded {MAX_PAGES} pages"
                )));
            }
            page += 1;
        }
        Ok(records)
    }

    async fn create_record_idempotent(
        &self,
        zone_info: &Zone,
        zone: &str,
        path: &str,
        record: DnsRecord,
    ) -> Result<DnsRecord> {
        let payload = api_record(record.clone(), zone);
        match self
            .send_request::<DnsRecord, _>(Method::POST, path, None, Some(payload), false)
            .await
        {
            Ok(created) => Ok(relative_record(created.result, zone)),
            Err(RequestError::Api {
                codes,
                status,
                messages,
            }) => {
                if codes.contains(&CF_ERR_RECORD_ALREADY_EXISTS) {
                    let existing = self.find_records(zone_info, &record, true).await?;
                    if let Some(found) = existing.into_iter().next() {
                        return Ok(relative_record(found, zone));
                    }
                }
                Err(CloudflareError::Api { status, messages })
            }
            Err(RequestError::Other(error)) => Err(error),
        }
    }

    pub async fn append_records(
        &self,
        zone: &str,
        records: Vec<DnsRecord>,
    ) -> Result<Vec<DnsRecord>> {
        let zone = normalize_zone(zone);
        let zone_info = self.zone(&zone).await?;
        let path = zone_records_path(&zone_info.id)?;
        stream::iter(records.into_iter().map(|record| {
            let path = &path;
            let zone = &zone;
            let zone_info = &zone_info;
            async move {
                self.create_record_idempotent(zone_info, zone, path, record)
                    .await
            }
        }))
        .buffer_unordered(CONCURRENT_RECORD_REQUESTS)
        .try_collect()
        .await
    }

    pub async fn set_records(&self, zone: &str, records: Vec<DnsRecord>) -> Result<Vec<DnsRecord>> {
        let zone = normalize_zone(zone);
        let zone_info = self.zone(&zone).await?;
        let path = zone_records_path(&zone_info.id)?;
        stream::iter(records.into_iter().map(|record| {
            let path = &path;
            let zone = &zone;
            let zone_info = &zone_info;
            async move {
                let matches = self.find_records(zone_info, &record, false).await?;
                if matches.len() > 1 {
                    return Err(CloudflareError::AmbiguousRecord {
                        kind: record.kind,
                        name: record.name,
                    });
                }
                if let Some(existing) = matches.first() {
                    if existing.id.trim().is_empty() {
                        return Err(CloudflareError::InvalidResponse(
                            "existing DNS record missing id".to_owned(),
                        ));
                    }
                    let payload = api_record(record, zone);
                    let encoded_id = encode_path_segment(&existing.id)?;
                    let update_path = format!("{path}/{encoded_id}");
                    let result: ApiResult<DnsRecord> = self
                        .request(Method::PATCH, &update_path, None, Some(payload), false)
                        .await?;
                    Ok(relative_record(result.result, zone))
                } else {
                    self.create_record_idempotent(zone_info, zone, path, record)
                        .await
                }
            }
        }))
        .buffer_unordered(CONCURRENT_RECORD_REQUESTS)
        .try_collect()
        .await
    }

    pub async fn delete_records(
        &self,
        zone: &str,
        records: Vec<DnsRecord>,
    ) -> Result<Vec<DnsRecord>> {
        let zone = normalize_zone(zone);
        let zone_info = self.zone(&zone).await?;
        let base_path = zone_records_path(&zone_info.id)?;
        let matched: Vec<Vec<DnsRecord>> = stream::iter(records.into_iter().map(|record| {
            let zone_info = &zone_info;
            async move { self.find_records(zone_info, &record, true).await }
        }))
        .buffer_unordered(CONCURRENT_RECORD_REQUESTS)
        .try_collect()
        .await?;

        let mut seen = HashSet::new();
        let to_delete: Vec<DnsRecord> = matched
            .into_iter()
            .flatten()
            .filter(|existing| !existing.id.is_empty() && seen.insert(existing.id.clone()))
            .collect();

        let outcomes: Vec<Result<DnsRecord>> =
            stream::iter(to_delete.into_iter().map(|existing| {
                let zone = &zone;
                let base_path = &base_path;
                async move {
                    let encoded_id = encode_path_segment(&existing.id)?;
                    let path = format!("{base_path}/{encoded_id}");
                    match self
                        .send_request::<serde_json::Value, ()>(
                            Method::DELETE,
                            &path,
                            None,
                            None,
                            false,
                        )
                        .await
                    {
                        Ok(_) => Ok(relative_record(existing, zone)),
                        Err(RequestError::Api { status, codes, .. })
                            if status == StatusCode::NOT_FOUND
                                || codes.contains(&CF_ERR_RECORD_NOT_FOUND) =>
                        {
                            Ok(relative_record(existing, zone))
                        }
                        Err(error) => Err(error.into()),
                    }
                }
            }))
            .buffer_unordered(CONCURRENT_RECORD_REQUESTS)
            .collect()
            .await;

        let mut deleted = Vec::with_capacity(outcomes.len());
        let mut first_error = None;
        for outcome in outcomes {
            match outcome {
                Ok(record) => deleted.push(record),
                Err(error) => {
                    if first_error.is_none() {
                        first_error = Some(error);
                    }
                }
            }
        }
        if let Some(error) = first_error {
            return Err(error);
        }
        Ok(deleted)
    }

    pub async fn find_zone_for_name(&self, name: &str) -> Result<Zone> {
        let normalized = name.trim().trim_end_matches('.').to_ascii_lowercase();
        let labels: Vec<&str> = normalized
            .split('.')
            .filter(|label| !label.is_empty())
            .collect();
        for start in 0..labels.len().saturating_sub(1) {
            let candidate = labels[start..].join(".");
            match self.zone(&candidate).await {
                Ok(zone) => return Ok(zone),
                Err(CloudflareError::ZoneNotUnique { count: 0, .. }) => continue,
                Err(error) => return Err(error),
            }
        }
        Err(CloudflareError::ZoneNotFound(normalized))
    }

    async fn zone(&self, zone: &str) -> Result<Zone> {
        let zone = normalize_zone(zone);
        {
            let mut missing = self.missing_zones.lock().await;
            if let Some(&expires) = missing.get(&zone) {
                if Instant::now() < expires {
                    return Err(CloudflareError::ZoneNotUnique { zone, count: 0 });
                }
                missing.remove(&zone);
            }
        }
        let cell = {
            let mut zones = self.zones.lock().await;
            if !zones.contains_key(&zone) && zones.len() >= MAX_ZONE_CACHE {
                zones.retain(|_, existing| existing.get().is_some());
                if zones.len() >= MAX_ZONE_CACHE {
                    zones.clear();
                }
            }
            zones
                .entry(zone.clone())
                .or_insert_with(|| Arc::new(OnceCell::new()))
                .clone()
        };
        let result = cell
            .get_or_try_init(|| async {
                let query = [("name", zone.clone()), ("status", "active".to_owned())];
                let response: ApiResult<Vec<Zone>> = self
                    .request::<_, ()>(Method::GET, "/zones", Some(&query), None, true)
                    .await?;
                let active: Vec<Zone> = response
                    .result
                    .into_iter()
                    .filter(|candidate| {
                        candidate.status.is_empty()
                            || candidate.status.eq_ignore_ascii_case("active")
                    })
                    .collect();
                if active.len() != 1 {
                    return Err(CloudflareError::ZoneNotUnique {
                        zone: zone.clone(),
                        count: active.len(),
                    });
                }
                let found = active.into_iter().next().expect("length checked");
                if found.id.trim().is_empty() {
                    return Err(CloudflareError::InvalidResponse(format!(
                        "Cloudflare zone {zone} has an empty id"
                    )));
                }
                Ok(found)
            })
            .await
            .cloned();
        match &result {
            Ok(_) => {
                self.missing_zones.lock().await.remove(&zone);
            }
            Err(error) => {
                let mut zones = self.zones.lock().await;
                let evicted = if zones.get(&zone).is_some_and(|existing| {
                    Arc::ptr_eq(existing, &cell)
                        && existing.get().is_none()
                        && Arc::strong_count(&cell) == 2
                }) {
                    zones.remove(&zone);
                    true
                } else {
                    false
                };
                drop(zones);
                if evicted && matches!(error, CloudflareError::ZoneNotUnique { count: 0, .. }) {
                    let now = Instant::now();
                    let mut missing = self.missing_zones.lock().await;
                    if missing.len() >= MAX_NEGATIVE_ZONES {
                        missing.retain(|_, &mut expires| now < expires);
                        if missing.len() >= MAX_NEGATIVE_ZONES {
                            missing.clear();
                        }
                    }
                    missing.insert(zone, now + NEGATIVE_ZONE_TTL);
                }
            }
        }
        result
    }

    async fn find_records(
        &self,
        zone: &Zone,
        record: &DnsRecord,
        match_content: bool,
    ) -> Result<Vec<DnsRecord>> {
        let kind = record.kind.to_ascii_uppercase();
        let name = absolute_name(&record.name, &zone.name);
        let mut query = vec![("type", kind.clone()), ("name", name)];
        if match_content
            && !matches!(
                kind.as_str(),
                "TXT" | "SRV" | "HTTPS" | "SVCB" | "CNAME" | "NS" | "MX" | "AAAA"
            )
            && !record.content.is_empty()
        {
            query.push((
                "content.exact",
                api_record(record.clone(), &zone.name).content,
            ));
        }
        let path = zone_records_path(&zone.id)?;
        let mut records = Vec::new();
        let mut page = 1;
        loop {
            let mut page_query = query.clone();
            page_query.extend([
                ("page", page.to_string()),
                ("per_page", PAGE_SIZE.to_string()),
            ]);
            let response: ApiResult<Vec<DnsRecord>> = self
                .request(Method::GET, &path, Some(&page_query), None::<&()>, false)
                .await?;
            let done = last_page(response.info.as_ref(), page, response.result.len());
            for candidate in response.result {
                if match_content && !record.content.is_empty() {
                    let exact = if kind == "TXT" {
                        decode_txt(&candidate.content)
                            .is_ok_and(|decoded| decoded == record.content)
                    } else if matches!(kind.as_str(), "CNAME" | "NS" | "MX") {
                        candidate
                            .content
                            .trim_end_matches('.')
                            .eq_ignore_ascii_case(record.content.trim_end_matches('.'))
                    } else if matches!(kind.as_str(), "A" | "AAAA") {
                        match (
                            candidate.content.parse::<std::net::IpAddr>(),
                            record.content.parse::<std::net::IpAddr>(),
                        ) {
                            (Ok(a), Ok(b)) => a == b,
                            _ => candidate.content.eq_ignore_ascii_case(&record.content),
                        }
                    } else {
                        candidate.content == record.content
                    };
                    if !exact {
                        continue;
                    }
                }
                records.push(candidate);
            }
            if done {
                return Ok(records);
            }
            if page >= MAX_PAGES {
                return Err(CloudflareError::InvalidResponse(format!(
                    "DNS record search exceeded {MAX_PAGES} pages"
                )));
            }
            page += 1;
        }
    }

    async fn request<T: DeserializeOwned, B: Serialize>(
        &self,
        method: Method,
        path: &str,
        query: Option<&[(&str, String)]>,
        body: Option<B>,
        zone_auth: bool,
    ) -> Result<ApiResult<T>> {
        self.send_request(method, path, query, body, zone_auth)
            .await
            .map_err(Into::into)
    }

    async fn send_request<T: DeserializeOwned, B: Serialize>(
        &self,
        method: Method,
        path: &str,
        query: Option<&[(&str, String)]>,
        body: Option<B>,
        zone_auth: bool,
    ) -> std::result::Result<ApiResult<T>, RequestError> {
        let body = body
            .map(|value| serde_json::to_vec(&value))
            .transpose()
            .map_err(|error| RequestError::Other(CloudflareError::Json(error)))?;
        let token = if zone_auth {
            self.config
                .zone_token
                .as_deref()
                .filter(|token| !token.is_empty())
                .unwrap_or(&self.config.api_token)
        } else {
            &self.config.api_token
        };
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
                .header(AUTHORIZATION, format!("Bearer {token}"));
            if let Some(query) = query {
                request = request.query(query);
            }
            if let Some(body) = &body {
                request = request
                    .header(reqwest::header::CONTENT_TYPE, "application/json")
                    .body(body.clone());
            }

            match request.send().await {
                Ok(response) => {
                    let status = response.status();
                    if attempt < self.config.retries
                        && (status == StatusCode::TOO_MANY_REQUESTS || status.is_server_error())
                    {
                        let delay = response
                            .headers()
                            .get(reqwest::header::RETRY_AFTER)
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
                            return Err(RequestError::Other(CloudflareError::InvalidResponse(
                                format!(
                                    "HTTP {status}: response body exceeded {MAX_API_RESPONSE_BYTES} bytes"
                                ),
                            )));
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
                            return Err(RequestError::Other(CloudflareError::Transport(error)));
                        }
                    };
                    let envelope: Envelope<T> =
                        serde_json::from_slice(&bytes).map_err(|error| {
                            RequestError::Other(CloudflareError::InvalidResponse(format!(
                                "HTTP {status}: {error}"
                            )))
                        })?;
                    if !status.is_success() || !envelope.errors.is_empty() || !envelope.success {
                        let codes = envelope.errors.iter().map(|error| error.code).collect();
                        let messages = if envelope.errors.is_empty() {
                            "unspecified API error".to_owned()
                        } else {
                            envelope
                                .errors
                                .iter()
                                .map(|error| format!("{} ({})", error.message, error.code))
                                .collect::<Vec<_>>()
                                .join(", ")
                        };
                        return Err(RequestError::Api {
                            status,
                            codes,
                            messages,
                        });
                    }
                    return Ok(ApiResult {
                        result: envelope.result.ok_or_else(|| {
                            RequestError::Other(CloudflareError::InvalidResponse(
                                "missing result".to_owned(),
                            ))
                        })?,
                        info: envelope.result_info,
                    });
                }
                Err(error) => {
                    if attempt >= self.config.retries
                        || (!error.is_timeout() && !error.is_connect() && !error.is_request())
                    {
                        return Err(RequestError::Other(CloudflareError::Transport(error)));
                    }
                    last_transport_error = Some(error);
                    tokio::time::sleep(jittered_backoff(attempt)).await;
                }
            }
        }
        Err(RequestError::Other(CloudflareError::Transport(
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

fn encode_path_segment(segment: &str) -> Result<String> {
    let trimmed = segment.trim();
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        return Err(CloudflareError::InvalidResponse(format!(
            "invalid Cloudflare identifier segment {segment:?}"
        )));
    }
    Ok(utf8_percent_encode(segment, PATH_SEGMENT_ENCODE_SET).to_string())
}

fn zone_records_path(zone_id: &str) -> Result<String> {
    if zone_id.trim().is_empty() {
        return Err(CloudflareError::InvalidResponse(
            "Cloudflare zone has an empty id".to_owned(),
        ));
    }
    Ok(format!(
        "/zones/{}/dns_records",
        encode_path_segment(zone_id)?
    ))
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

pub fn valid_cloudflare_token(token: &str) -> bool {
    let legacy = (35..=50).contains(&token.len())
        && token
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-');
    let modern = token
        .strip_prefix("cfut_")
        .or_else(|| token.strip_prefix("cfat_"))
        .is_some_and(|suffix| {
            (32..=256).contains(&suffix.len())
                && suffix
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
        });
    legacy || modern
}

pub fn encode_txt(text: &str) -> String {
    if text.is_empty() {
        return "\"\"".to_owned();
    }
    let bytes = text.as_bytes();
    let mut output = String::with_capacity(bytes.len() + bytes.len() / 255 * 2 + 2);
    for (index, chunk) in bytes.chunks(255).enumerate() {
        if index > 0 {
            output.push(' ');
        }
        output.push('"');
        for &byte in chunk {
            match byte {
                b'"' => output.push_str("\\\""),
                b'\\' => output.push_str("\\\\"),
                0x20..=0x7e => output.push(char::from(byte)),
                _ => output.push_str(&format!("\\{byte:03}")),
            }
        }
        output.push('"');
    }
    output
}

pub fn decode_txt(content: &str) -> Result<String> {
    if !content.starts_with('"') {
        return Ok(content.to_owned());
    }
    let bytes = content.as_bytes();
    let mut output = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        while index < bytes.len() && matches!(bytes[index], b' ' | b'\t') {
            index += 1;
        }
        if index == bytes.len() {
            break;
        }
        if bytes[index] != b'"' {
            return Err(CloudflareError::MalformedTxt(format!(
                "unexpected byte at offset {index}"
            )));
        }
        index += 1;
        let mut closed = false;
        while index < bytes.len() {
            match bytes[index] {
                b'"' => {
                    index += 1;
                    closed = true;
                    break;
                }
                b'\\' => {
                    if index + 1 >= bytes.len() {
                        return Err(CloudflareError::MalformedTxt(
                            "trailing backslash".to_owned(),
                        ));
                    }
                    if bytes[index + 1].is_ascii_digit() {
                        if index + 3 >= bytes.len() {
                            return Err(CloudflareError::MalformedTxt(format!(
                                "incomplete decimal escape at offset {index}"
                            )));
                        }
                        let digits = &bytes[index + 1..index + 4];
                        if !digits.iter().all(u8::is_ascii_digit) {
                            return Err(CloudflareError::MalformedTxt(format!(
                                "invalid decimal escape at offset {index}"
                            )));
                        }
                        let value = u16::from(digits[0] - b'0') * 100
                            + u16::from(digits[1] - b'0') * 10
                            + u16::from(digits[2] - b'0');
                        if value > 255 {
                            return Err(CloudflareError::MalformedTxt(format!(
                                "decimal escape {value} is out of range"
                            )));
                        }
                        output.push(value as u8);
                        index += 4;
                    } else {
                        output.push(bytes[index + 1]);
                        index += 2;
                    }
                }
                byte => {
                    output.push(byte);
                    index += 1;
                }
            }
        }
        if !closed {
            return Err(CloudflareError::MalformedTxt(
                "unterminated quoted string".to_owned(),
            ));
        }
    }
    String::from_utf8(output)
        .map_err(|error| CloudflareError::MalformedTxt(format!("TXT value is not UTF-8: {error}")))
}

fn api_record(mut record: DnsRecord, zone: &str) -> DnsRecord {
    record.id.clear();
    record.kind = record.kind.to_ascii_uppercase();
    record.name = absolute_name(&record.name, zone);
    if record.kind == "TXT" {
        record.content = encode_txt(&record.content);
    } else if matches!(record.kind.as_str(), "CNAME" | "NS" | "MX") {
        record.content = record.content.trim_end_matches('.').to_ascii_lowercase();
    }
    record
}

fn relative_record(mut record: DnsRecord, zone: &str) -> DnsRecord {
    record.name = relative_name(&record.name, zone);
    if record.kind == "TXT"
        && let Ok(content) = decode_txt(&record.content)
    {
        record.content = content;
    }
    record
}

fn normalize_zone(zone: &str) -> String {
    zone.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn absolute_name(name: &str, zone: &str) -> String {
    let name = name.trim().trim_end_matches('.');
    let zone = normalize_zone(zone);
    if name.is_empty() || name == "@" || name.eq_ignore_ascii_case(&zone) {
        zone
    } else if name.to_ascii_lowercase().ends_with(&format!(".{zone}")) {
        name.to_owned()
    } else {
        format!("{name}.{zone}")
    }
}

fn relative_name(name: &str, zone: &str) -> String {
    let name = name.trim().trim_end_matches('.');
    let zone = normalize_zone(zone);
    if name.eq_ignore_ascii_case(&zone) {
        "@".to_owned()
    } else if name.len() > zone.len()
        && name.as_bytes()[name.len() - zone.len() - 1] == b'.'
        && name[name.len() - zone.len()..].eq_ignore_ascii_case(&zone)
    {
        name[..name.len() - zone.len() - 1].to_owned()
    } else {
        name.to_owned()
    }
}

fn last_page(info: Option<&ResultInfo>, page: u32, count: usize) -> bool {
    let Some(info) = info else {
        return true;
    };
    info.per_page == 0
        || count == 0
        || u64::from(page) * u64::from(info.per_page) >= info.total_count
}

#[cfg(test)]
mod tests {
    use std::{
        convert::Infallible,
        sync::atomic::{AtomicUsize, Ordering},
        time::Duration,
    };

    use http_body_util::BodyExt;
    use hyper::{body::Incoming, server::conn::http1, service::service_fn};
    use hyper_util::rt::TokioIo;
    use serde_json::{Value, json};
    use tokio::net::TcpListener;

    use super::*;

    type CapturedRequest = (String, String, Option<String>, String);

    struct MockCloudflare {
        base: String,
        requests: Arc<Mutex<Vec<CapturedRequest>>>,
        zone_requests: Arc<AtomicUsize>,
    }

    async fn mock_cloudflare() -> MockCloudflare {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let zone_requests = Arc::new(AtomicUsize::new(0));
        let task_requests = requests.clone();
        let task_zone_requests = zone_requests.clone();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let requests = task_requests.clone();
                let zone_requests = task_zone_requests.clone();
                tokio::spawn(async move {
                    let service = service_fn(move |request: hyper::Request<Incoming>| {
                        let requests = requests.clone();
                        let zone_requests = zone_requests.clone();
                        async move {
                            let (parts, body) = request.into_parts();
                            let path = parts.uri.path().to_owned();
                            let query = parts.uri.query().unwrap_or_default().to_owned();
                            let body = String::from_utf8(
                                body.collect().await.unwrap().to_bytes().to_vec(),
                            )
                            .unwrap();
                            let auth = parts
                                .headers
                                .get(AUTHORIZATION)
                                .and_then(|value| value.to_str().ok())
                                .unwrap_or_default()
                                .to_owned();
                            requests.lock().await.push((
                                parts.method.to_string(),
                                path.clone(),
                                Some(query.clone()),
                                auth,
                            ));
                            let result = match (parts.method.as_str(), path.as_str()) {
                                ("GET", "/zones") => {
                                    zone_requests.fetch_add(1, Ordering::Relaxed);
                                    if query.contains("name=missing.example") {
                                        json!([])
                                    } else {
                                        json!([{"id": "zone-id", "name": "example.com", "status": "active"}])
                                    }
                                }
                                ("GET", "/zones/zone-id/dns_records")
                                    if query.contains("page=") && !query.contains("type=") =>
                                {
                                    if query.contains("page=2") {
                                        json!([{"id":"third","type":"A","name":"third.example.com","content":"192.0.2.3","ttl":60}])
                                    } else {
                                        json!([
                                            {"id":"first","type":"A","name":"first.example.com","content":"192.0.2.1","ttl":60},
                                            {"id":"second","type":"A","name":"second.example.com","content":"192.0.2.2","ttl":60}
                                        ])
                                    }
                                }
                                ("GET", "/zones/zone-id/dns_records")
                                    if query.contains("type=TXT") =>
                                {
                                    json!([
                                        {"id":"old","type":"TXT","name":"_acme-challenge.example.com","content":"\"other\"","ttl":120},
                                        {"id":"wanted","type":"TXT","name":"_acme-challenge.example.com","content":"\"dns-challenge\"","ttl":120}
                                    ])
                                }
                                ("GET", "/zones/zone-id/dns_records")
                                    if query.contains("type=A") =>
                                {
                                    json!([{"id":"a-id","type":"A","name":"www.example.com","content":"192.0.2.1","ttl":60}])
                                }
                                ("POST", "/zones/zone-id/dns_records") => {
                                    serde_json::from_str::<Value>(&body).unwrap()
                                }
                                ("PATCH", "/zones/zone-id/dns_records/a-id") => {
                                    serde_json::from_str::<Value>(&body).unwrap()
                                }
                                ("DELETE", "/zones/zone-id/dns_records/wanted") => {
                                    json!({"id":"wanted"})
                                }
                                ("DELETE", "/zones/zone-id/dns_records/a-id") => {
                                    json!({"id":"a-id"})
                                }
                                ("GET", "/error") => {
                                    return Ok::<_, Infallible>(json_response(
                                        StatusCode::FORBIDDEN,
                                        json!({"success":false,"errors":[{"code":10000,"message":"authentication error"}]}),
                                    ));
                                }
                                _ => json!(null),
                            };
                            let info = if query.contains("page=") && !query.contains("type=") {
                                let page = if query.contains("page=2") { 2 } else { 1 };
                                json!({"page":page,"per_page":2,"count":2,"total_count":3})
                            } else {
                                Value::Null
                            };
                            Ok::<_, Infallible>(json_response(
                                StatusCode::OK,
                                json!({"success":true,"errors":[],"result":result,"result_info":info}),
                            ))
                        }
                    });
                    let _ = http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                });
            }
        });
        MockCloudflare {
            base: format!("http://{address}"),
            requests,
            zone_requests,
        }
    }

    fn json_response(
        status: StatusCode,
        value: Value,
    ) -> hyper::Response<http_body_util::Full<bytes::Bytes>> {
        hyper::Response::builder()
            .status(status)
            .header("content-type", "application/json")
            .body(http_body_util::Full::new(bytes::Bytes::from(
                value.to_string(),
            )))
            .unwrap()
    }

    fn client(mock: &MockCloudflare) -> Cloudflare {
        let mut config = CloudflareConfig::new("abcdefghijklmnopqrstuvwxyzABCDEFGHI");
        config.api_base = mock.base.clone();
        config.zone_token = Some("zone_abcdefghijklmnopqrstuvwxyzABCDE".to_owned());
        config.timeout = Duration::from_secs(5);
        config.retries = 0;
        Cloudflare::new(config).unwrap()
    }

    #[test]
    fn token_validation_matches_plugin_formats() {
        assert!(valid_cloudflare_token(
            "abcdefghijklmnopqrstuvwxyzABCDEFGHI"
        ));
        assert!(valid_cloudflare_token(&format!("cfut_{}", "a".repeat(32))));
        assert!(valid_cloudflare_token(&format!(
            "cfat_{}",
            "A_9-".repeat(64)
        )));
        assert!(!valid_cloudflare_token("cfut_short"));
        assert!(!valid_cloudflare_token("global@example.com"));
        assert!(!valid_cloudflare_token("{env.CF_API_TOKEN}"));
    }

    #[test]
    fn txt_encoding_matches_rfc1035_presentation() {
        assert_eq!(encode_txt(""), "\"\"");
        assert_eq!(encode_txt("a\"b\\c"), "\"a\\\"b\\\\c\"");
        assert_eq!(encode_txt("a\nб"), "\"a\\010\\208\\177\"");
        let long = "a".repeat(511);
        assert_eq!(
            encode_txt(&long),
            format!("\"{}\" \"{}\" \"a\"", "a".repeat(255), "a".repeat(255))
        );
        for value in ["", "simple", "quote \" slash \\", &long] {
            assert_eq!(decode_txt(&encode_txt(value)).unwrap(), value);
        }
        assert_eq!(decode_txt("unquoted\\255").unwrap(), "unquoted\\255");
        assert!(decode_txt("\"unterminated").is_err());
        assert!(decode_txt("\"\\999\"").is_err());
    }

    #[test]
    fn dns_names_handle_roots_subdomains_and_foreign_domains() {
        assert_eq!(absolute_name("@", "example.com"), "example.com");
        assert_eq!(absolute_name("www", "Example.COM."), "www.example.com");
        assert_eq!(
            absolute_name("www.example.com.", "example.com"),
            "www.example.com"
        );
        assert_eq!(relative_name("www.example.com", "example.com"), "www");
        assert_eq!(relative_name("example.com.", "example.com"), "@");
        assert_eq!(
            relative_name("notexample.com", "example.com"),
            "notexample.com"
        );
    }

    #[tokio::test]
    async fn lists_pages_and_reuses_cached_zones() {
        let mock = mock_cloudflare().await;
        let client = client(&mock);
        let zones = client.list_zones().await.unwrap();
        assert_eq!(zones[0].name, "example.com");
        assert_eq!(mock.zone_requests.load(Ordering::Relaxed), 2);
        mock.zone_requests.store(0, Ordering::Relaxed);
        client.get_records("example.com.").await.unwrap();
        client.get_records("EXAMPLE.COM").await.unwrap();
        assert_eq!(mock.zone_requests.load(Ordering::Relaxed), 1);
        assert!(mock.requests.lock().await.iter().any(|(_, _, query, _)| {
            query
                .as_deref()
                .is_some_and(|query| query.contains("per_page=100"))
        }));
        assert!(
            mock.requests
                .lock()
                .await
                .iter()
                .all(|(_, path, _, auth)| if path == "/zones" {
                    auth == "Bearer zone_abcdefghijklmnopqrstuvwxyzABCDE"
                } else {
                    auth == "Bearer abcdefghijklmnopqrstuvwxyzABCDEFGHI"
                })
        );
    }

    #[tokio::test]
    async fn append_encodes_txt_and_deletes_only_matching_content() {
        let mock = mock_cloudflare().await;
        let client = client(&mock);
        let created = client
            .append_records(
                "example.com",
                vec![DnsRecord::txt("_acme-challenge", "dns-challenge")],
            )
            .await
            .unwrap();
        assert_eq!(created[0].content, "dns-challenge");
        assert_eq!(created[0].name, "_acme-challenge");
        let requests = mock.requests.lock().await;
        assert!(
            !requests
                .iter()
                .any(|(_, _, _, auth)| auth.contains("dns-challenge"))
        );
        drop(requests);
        let deleted = client
            .delete_records(
                "example.com",
                vec![DnsRecord::txt("_acme-challenge", "dns-challenge")],
            )
            .await
            .unwrap();
        assert_eq!(deleted.len(), 1);
        assert_eq!(deleted[0].id, "wanted");
    }

    #[tokio::test]
    async fn set_updates_without_deleting_existing_records() {
        let mock = mock_cloudflare().await;
        let client = client(&mock);
        let updated = client
            .set_records("example.com", vec![DnsRecord::new("A", "www", "192.0.2.2")])
            .await
            .unwrap();
        assert_eq!(updated[0].name, "www");
        assert!(
            mock.requests
                .lock()
                .await
                .iter()
                .any(|(method, path, _, _)| method == "PATCH"
                    && path == "/zones/zone-id/dns_records/a-id")
        );
        assert!(
            !mock
                .requests
                .lock()
                .await
                .iter()
                .any(|(method, _, _, _)| method == "DELETE")
        );
    }

    #[tokio::test]
    async fn locates_a_zone_for_nested_names() {
        let mock = mock_cloudflare().await;
        let client = client(&mock);
        let zone = client.find_zone_for_name("a.b.example.com").await.unwrap();
        assert_eq!(zone.id, "zone-id");
    }

    #[test]
    fn config_debug_redacts_tokens() {
        let mut config = CloudflareConfig::new("secret_api_token_123456789012345678901234");
        config.zone_token = Some("secret_zone_token_12345678901234567890123".to_owned());
        let debug = format!("{config:?}");
        assert!(!debug.contains("secret_api_token"));
        assert!(!debug.contains("secret_zone_token"));
        assert!(debug.contains("<redacted>"));
    }

    #[test]
    fn parse_retry_after_supports_delta_and_http_date() {
        assert_eq!(parse_retry_after("42"), Some(Duration::from_secs(42)));
        assert_eq!(parse_retry_after("0"), None);
        let future = SystemTime::now() + Duration::from_secs(30);
        let date = httpdate::fmt_http_date(future);
        let parsed = parse_retry_after(&date).expect("HTTP-date should parse");
        assert!(parsed <= Duration::from_secs(31));
        assert!(parsed >= Duration::from_secs(25));
        let past = SystemTime::now() - Duration::from_secs(10);
        assert_eq!(parse_retry_after(&httpdate::fmt_http_date(past)), None);
        assert_eq!(parse_retry_after("not-a-date"), None);
    }

    #[tokio::test]
    async fn malformed_unrelated_txt_does_not_break_delete_records() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let deleted_ids = Arc::new(Mutex::new(Vec::<String>::new()));
        let task_deleted = deleted_ids.clone();
        let server = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let deleted_ids = task_deleted.clone();
                tokio::spawn(async move {
                    let service = service_fn(move |request: hyper::Request<Incoming>| {
                        let deleted_ids = deleted_ids.clone();
                        async move {
                            let path = request.uri().path().to_owned();
                            let method = request.method().as_str().to_owned();
                            let result = match (method.as_str(), path.as_str()) {
                                ("GET", "/zones") => {
                                    json!([
                                        {"id": "pending-id", "name": "example.com", "status": "pending"},
                                        {"id": "active-id", "name": "example.com", "status": "active"}
                                    ])
                                }
                                ("GET", "/zones/active-id/dns_records") => {
                                    let query = request.uri().query().unwrap_or_default();
                                    if query.contains("type=TXT") {
                                        json!([
                                            {"id": "broken-txt", "type": "TXT", "name": "_acme-challenge.example.com", "content": "\"unterminated"},
                                            {"id": "target-txt", "type": "TXT", "name": "_acme-challenge.example.com", "content": "\"expected-token\""}
                                        ])
                                    } else if query.contains("type=CNAME") {
                                        json!([
                                            {"id": "cname-1", "type": "CNAME", "name": "app.example.com", "content": "target.example.net"}
                                        ])
                                    } else if query.contains("type=AAAA") {
                                        json!([
                                            {"id": "aaaa-1", "type": "AAAA", "name": "v6.example.com", "content": "2001:db8::1"}
                                        ])
                                    } else {
                                        json!([])
                                    }
                                }
                                ("DELETE", p) if p.starts_with("/zones/active-id/dns_records/") => {
                                    let id = p.rsplit('/').next().unwrap().to_owned();
                                    deleted_ids.lock().await.push(id.clone());
                                    if id == "aaaa-1" {
                                        return Ok::<_, Infallible>(json_response(
                                            StatusCode::NOT_FOUND,
                                            json!({"success": false, "errors": [{"code": 81044, "message": "Record does not exist"}]}),
                                        ));
                                    }
                                    json!({"id": id})
                                }
                                _ => json!(null),
                            };
                            Ok::<_, Infallible>(json_response(
                                StatusCode::OK,
                                json!({"success": true, "errors": [], "result": result}),
                            ))
                        }
                    });
                    let _ = http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                });
            }
        });

        let mut config = CloudflareConfig::new("abcdefghijklmnopqrstuvwxyzABCDEFGHI");
        config.api_base = format!("http://{address}");
        config.retries = 0;
        let client = Cloudflare::new(config).unwrap();

        let deleted = client
            .delete_records(
                "example.com",
                vec![
                    DnsRecord::txt("_acme-challenge", "expected-token"),
                    DnsRecord::new("CNAME", "app", "TARGET.EXAMPLE.NET."),
                    DnsRecord::new("AAAA", "v6", "2001:0db8:0000:0000::1"),
                ],
            )
            .await
            .unwrap();
        assert_eq!(deleted.len(), 3);
        let ids = deleted_ids.lock().await;
        assert!(ids.contains(&"target-txt".to_owned()));
        assert!(ids.contains(&"cname-1".to_owned()));
        assert!(ids.contains(&"aaaa-1".to_owned()));
        assert!(!ids.contains(&"broken-txt".to_owned()));
        server.abort();
    }

    #[tokio::test]
    async fn append_retry_handles_81058_duplicate_and_negative_zone_cache_avoids_leak() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let post_attempts = Arc::new(AtomicUsize::new(0));
        let missing_zone_calls = Arc::new(AtomicUsize::new(0));
        let task_posts = post_attempts.clone();
        let task_missing = missing_zone_calls.clone();
        let server = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let post_attempts = task_posts.clone();
                let missing_zone_calls = task_missing.clone();
                tokio::spawn(async move {
                    let service = service_fn(move |request: hyper::Request<Incoming>| {
                        let post_attempts = post_attempts.clone();
                        let missing_zone_calls = missing_zone_calls.clone();
                        async move {
                            let path = request.uri().path().to_owned();
                            let query = request.uri().query().unwrap_or_default().to_owned();
                            let method = request.method().as_str().to_owned();
                            match (method.as_str(), path.as_str()) {
                                ("GET", "/zones") if query.contains("name=sub.example.com") => {
                                    missing_zone_calls.fetch_add(1, Ordering::Relaxed);
                                    Ok::<_, Infallible>(json_response(
                                        StatusCode::OK,
                                        json!({"success": true, "errors": [], "result": []}),
                                    ))
                                }
                                ("GET", "/zones") => Ok::<_, Infallible>(json_response(
                                    StatusCode::OK,
                                    json!({"success": true, "errors": [], "result": [{"id": "zone-1", "name": "example.com", "status": "active"}]}),
                                )),
                                ("POST", "/zones/zone-1/dns_records") => {
                                    let attempt = post_attempts.fetch_add(1, Ordering::Relaxed);
                                    if attempt == 0 {
                                        Ok::<_, Infallible>(json_response(
                                            StatusCode::BAD_GATEWAY,
                                            json!({"success": false, "errors": [{"code": 502, "message": "gateway error"}]}),
                                        ))
                                    } else {
                                        Ok::<_, Infallible>(json_response(
                                            StatusCode::BAD_REQUEST,
                                            json!({"success": false, "errors": [{"code": 81058, "message": "An identical record already exists."}]}),
                                        ))
                                    }
                                }
                                ("GET", "/zones/zone-1/dns_records") => {
                                    Ok::<_, Infallible>(json_response(
                                        StatusCode::OK,
                                        json!({"success": true, "errors": [], "result": [{"id": "created-1", "type": "TXT", "name": "_acme-challenge.example.com", "content": "\"tok123\"", "ttl": 60}]}),
                                    ))
                                }
                                _ => Ok::<_, Infallible>(json_response(
                                    StatusCode::NOT_FOUND,
                                    json!({"success": false, "errors": []}),
                                )),
                            }
                        }
                    });
                    let _ = http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                });
            }
        });

        let mut config = CloudflareConfig::new("abcdefghijklmnopqrstuvwxyzABCDEFGHI");
        config.api_base = format!("http://{address}");
        config.retries = 2;
        let client = Cloudflare::new(config).unwrap();

        let zone = client.find_zone_for_name("sub.example.com").await.unwrap();
        assert_eq!(zone.id, "zone-1");
        // Failed OnceCell for sub.example.com must not remain leaked in self.zones.
        assert!(!client.zones.lock().await.contains_key("sub.example.com"));
        // Second lookup uses negative cache for sub.example.com (no extra GET /zones).
        let _ = client.find_zone_for_name("sub.example.com").await.unwrap();
        assert_eq!(missing_zone_calls.load(Ordering::Relaxed), 1);

        let created = client
            .append_records(
                "example.com",
                vec![DnsRecord::txt("_acme-challenge", "tok123")],
            )
            .await
            .unwrap();
        assert_eq!(created.len(), 1);
        assert_eq!(created[0].id, "created-1");
        assert_eq!(created[0].content, "tok123");
        assert_eq!(post_attempts.load(Ordering::Relaxed), 2);
        server.abort();
    }

    #[tokio::test]
    async fn set_records_recovers_from_81058_and_delete_skips_empty_id_and_drains_all() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let post_attempts = Arc::new(AtomicUsize::new(0));
        let deleted_paths = Arc::new(Mutex::new(Vec::<String>::new()));
        let task_posts = post_attempts.clone();
        let task_deleted = deleted_paths.clone();
        let server = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let post_attempts = task_posts.clone();
                let deleted_paths = task_deleted.clone();
                tokio::spawn(async move {
                    let service = service_fn(move |request: hyper::Request<Incoming>| {
                        let post_attempts = post_attempts.clone();
                        let deleted_paths = deleted_paths.clone();
                        async move {
                            let path = request.uri().path().to_owned();
                            let query = request.uri().query().unwrap_or_default().to_owned();
                            let method = request.method().as_str().to_owned();
                            match (method.as_str(), path.as_str()) {
                                ("GET", "/zones") => Ok::<_, Infallible>(json_response(
                                    StatusCode::OK,
                                    json!({"success": true, "errors": [], "result": [{"id": "zone-2", "name": "example.com", "status": "active"}]}),
                                )),
                                ("GET", "/zones/zone-2/dns_records")
                                    if query.contains("type=A") =>
                                {
                                    if post_attempts.load(Ordering::Relaxed) == 0 {
                                        Ok::<_, Infallible>(json_response(
                                            StatusCode::OK,
                                            json!({"success": true, "errors": [], "result": []}),
                                        ))
                                    } else {
                                        Ok::<_, Infallible>(json_response(
                                            StatusCode::OK,
                                            json!({"success": true, "errors": [], "result": [{"id": "set-created", "type": "A", "name": "new.example.com", "content": "192.0.2.9", "ttl": 60}]}),
                                        ))
                                    }
                                }
                                ("POST", "/zones/zone-2/dns_records") => {
                                    let attempt = post_attempts.fetch_add(1, Ordering::Relaxed);
                                    if attempt == 0 {
                                        Ok::<_, Infallible>(json_response(
                                            StatusCode::BAD_GATEWAY,
                                            json!({"success": false, "errors": [{"code": 502, "message": "gateway"}]}),
                                        ))
                                    } else {
                                        Ok::<_, Infallible>(json_response(
                                            StatusCode::BAD_REQUEST,
                                            json!({"success": false, "errors": [{"code": 81058, "message": "An identical record already exists."}]}),
                                        ))
                                    }
                                }
                                ("GET", "/zones/zone-2/dns_records")
                                    if query.contains("type=TXT") =>
                                {
                                    Ok::<_, Infallible>(json_response(
                                        StatusCode::OK,
                                        json!({"success": true, "errors": [], "result": [
                                            {"id": "", "type": "TXT", "name": "_acme-challenge.example.com", "content": "\"v\""},
                                            {"id": "fail-id", "type": "TXT", "name": "_acme-challenge.example.com", "content": "\"v\""},
                                            {"id": "ok-id", "type": "TXT", "name": "_acme-challenge.example.com", "content": "\"v\""}
                                        ]}),
                                    ))
                                }
                                ("DELETE", p) => {
                                    deleted_paths.lock().await.push(p.to_owned());
                                    if p.ends_with("/fail-id") {
                                        Ok::<_, Infallible>(json_response(
                                            StatusCode::FORBIDDEN,
                                            json!({"success": false, "errors": [{"code": 10000, "message": "denied"}]}),
                                        ))
                                    } else {
                                        Ok::<_, Infallible>(json_response(
                                            StatusCode::OK,
                                            json!({"success": true, "errors": [], "result": {"id": "ok-id"}}),
                                        ))
                                    }
                                }
                                _ => Ok::<_, Infallible>(json_response(
                                    StatusCode::NOT_FOUND,
                                    json!({"success": false, "errors": []}),
                                )),
                            }
                        }
                    });
                    let _ = http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                });
            }
        });

        let mut config = CloudflareConfig::new("abcdefghijklmnopqrstuvwxyzABCDEFGHI");
        config.api_base = format!("http://{address}");
        config.retries = 2;
        let client = Cloudflare::new(config).unwrap();

        let created = client
            .set_records("example.com", vec![DnsRecord::new("A", "new", "192.0.2.9")])
            .await
            .unwrap();
        assert_eq!(created.len(), 1);
        assert_eq!(created[0].id, "set-created");

        let delete_err = client
            .delete_records("example.com", vec![DnsRecord::txt("_acme-challenge", "v")])
            .await;
        assert!(delete_err.is_err());
        let paths = deleted_paths.lock().await;
        assert!(paths.iter().any(|p| p.ends_with("/fail-id")));
        assert!(paths.iter().any(|p| p.ends_with("/ok-id")));
        assert!(!paths.iter().any(|p| p.ends_with("/dns_records/")));
        server.abort();
    }

    #[tokio::test]
    async fn pagination_mixed_zone_statuses_and_malformed_txt_coexistence_on_delete() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let deleted_ids = Arc::new(Mutex::new(Vec::<String>::new()));
        let pages_fetched = Arc::new(Mutex::new(Vec::<String>::new()));
        let task_deleted = deleted_ids.clone();
        let task_pages = pages_fetched.clone();

        let server = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let deleted_ids = task_deleted.clone();
                let pages_fetched = task_pages.clone();
                tokio::spawn(async move {
                    let service = service_fn(move |request: hyper::Request<Incoming>| {
                        let deleted_ids = deleted_ids.clone();
                        let pages_fetched = pages_fetched.clone();
                        async move {
                            let path = request.uri().path().to_owned();
                            let query = request.uri().query().unwrap_or_default().to_owned();
                            let method = request.method().as_str().to_owned();
                            let page_param = query.split('&').find_map(|p| p.strip_prefix("page="));
                            let (result, info) = match (method.as_str(), path.as_str()) {
                                ("GET", "/zones") if query.contains("name=multi.example.com") => (
                                    json!([
                                        {"id": "z-pending", "name": "multi.example.com", "status": "pending"},
                                        {"id": "z-moved", "name": "multi.example.com", "status": "moved"},
                                        {"id": "z-active", "name": "multi.example.com", "status": "active"}
                                    ]),
                                    Value::Null,
                                ),
                                ("GET", "/zones") if query.contains("name=dup.example.com") => (
                                    json!([
                                        {"id": "z-dup-1", "name": "dup.example.com", "status": "active"},
                                        {"id": "z-dup-2", "name": "dup.example.com", "status": "active"}
                                    ]),
                                    Value::Null,
                                ),
                                ("GET", "/zones") if page_param == Some("1") => (
                                    json!([
                                        {"id": "z1", "name": "one.example", "status": "pending"},
                                        {"id": "z2", "name": "two.example", "status": "moved"}
                                    ]),
                                    json!({"page": 1, "per_page": 2, "total_count": 4}),
                                ),
                                ("GET", "/zones") if page_param == Some("2") => (
                                    json!([
                                        {"id": "z3", "name": "three.example", "status": "active"},
                                        {"id": "z4", "name": "four.example", "status": "active"}
                                    ]),
                                    json!({"page": 2, "per_page": 2, "total_count": 4}),
                                ),
                                ("GET", "/zones/z-active/dns_records") => {
                                    pages_fetched.lock().await.push(query.clone());
                                    if page_param == Some("1") {
                                        (
                                            json!([
                                                {"id": "bad-unterm", "type": "TXT", "name": "_acme-challenge.multi.example.com", "content": "\"unterminated"},
                                                {"id": "bad-escape", "type": "TXT", "name": "_acme-challenge.multi.example.com", "content": "\"\\999\""},
                                                {"id": "keep-1", "type": "TXT", "name": "_acme-challenge.multi.example.com", "content": "\"keep-me-1\""}
                                            ]),
                                            json!({"page": 1, "per_page": 3, "total_count": 8}),
                                        )
                                    } else if page_param == Some("2") {
                                        (
                                            json!([
                                                {"id": "bad-slash", "type": "TXT", "name": "_acme-challenge.multi.example.com", "content": "\"trailing\\"},
                                                {"id": "match-chunked", "type": "TXT", "name": "_acme-challenge.multi.example.com", "content": "\"acme-\" \"token-42\""},
                                                {"id": "bad-utf8", "type": "TXT", "name": "_acme-challenge.multi.example.com", "content": "\"\\255\""}
                                            ]),
                                            json!({"page": 2, "per_page": 3, "total_count": 8}),
                                        )
                                    } else {
                                        (
                                            json!([
                                                {"id": "match-plain", "type": "TXT", "name": "_acme-challenge.multi.example.com", "content": "\"acme-token-42\""},
                                                {"id": "keep-2", "type": "TXT", "name": "_acme-challenge.multi.example.com", "content": "\"keep-me-2\""}
                                            ]),
                                            json!({"page": 3, "per_page": 3, "total_count": 8}),
                                        )
                                    }
                                }
                                ("DELETE", p) if p.starts_with("/zones/z-active/dns_records/") => {
                                    let id = p.rsplit('/').next().unwrap().to_owned();
                                    deleted_ids.lock().await.push(id.clone());
                                    (json!({"id": id}), Value::Null)
                                }
                                _ => (json!([]), Value::Null),
                            };
                            Ok::<_, Infallible>(json_response(
                                StatusCode::OK,
                                json!({"success": true, "errors": [], "result": result, "result_info": info}),
                            ))
                        }
                    });
                    let _ = http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                });
            }
        });

        let mut config = CloudflareConfig::new("abcdefghijklmnopqrstuvwxyzABCDEFGHI");
        config.api_base = format!("http://{address}");
        config.retries = 0;
        let client = Cloudflare::new(config).unwrap();

        // 1) Paginated list_zones fetches all pages across mixed statuses.
        let zones = client.list_zones().await.unwrap();
        assert_eq!(zones.len(), 4);
        assert_eq!(zones[0].status, "pending");
        assert_eq!(zones[3].name, "four.example");

        // 2) Duplicate active zones are rejected as ZoneNotUnique { count: 2 }.
        assert!(matches!(
            client.zone("dup.example.com").await,
            Err(CloudflareError::ZoneNotUnique { count: 2, .. })
        ));

        // 3) get_records paginates across all 3 pages and survives malformed TXT coexistence.
        let all = client.get_records("multi.example.com").await.unwrap();
        assert_eq!(all.len(), 8);
        assert_eq!(
            all.iter()
                .find(|r| r.id == "match-chunked")
                .unwrap()
                .content,
            "acme-token-42"
        );
        // Malformed TXT is preserved verbatim rather than failing get_records.
        assert_eq!(
            all.iter().find(|r| r.id == "bad-unterm").unwrap().content,
            "\"unterminated"
        );

        // 4) delete_records paginates all 3 pages, skips malformed/unrelated TXT, and deletes both matches.
        pages_fetched.lock().await.clear();
        let deleted = client
            .delete_records(
                "multi.example.com",
                vec![DnsRecord::txt("_acme-challenge", "acme-token-42")],
            )
            .await
            .unwrap();
        assert_eq!(pages_fetched.lock().await.len(), 3);
        let mut ids: Vec<String> = deleted.into_iter().map(|r| r.id).collect();
        ids.sort();
        assert_eq!(ids, vec!["match-chunked", "match-plain"]);
        let mut api_ids = deleted_ids.lock().await.clone();
        api_ids.sort();
        assert_eq!(api_ids, vec!["match-chunked", "match-plain"]);

        // 5) Adversarial decode_txt corpus must never panic.
        for sample in [
            "",
            "\"",
            "\"\"",
            "\"\\\"",
            "\"\\1",
            "\"\\12\"",
            "\"\\256\"",
            "\"\\999\"",
            "\"\\255\"",
            "\"ok\" junk",
            "\"a\"   \t  \"b\"",
            "plain text without quotes",
        ] {
            let _ = decode_txt(sample);
        }

        server.abort();
    }

    #[test]
    fn api_base_validation_rejects_malformed_query_fragment_and_userinfo() {
        let valid_token = "a".repeat(40);
        for bad_base in [
            "",
            "ftp://api.cloudflare.com/client/v4",
            "https://",
            "https://bad host/client/v4",
            "https://api.cloudflare.com/client/v4?debug=1",
            "https://api.cloudflare.com/client/v4#frag",
            "https://user:pass@api.cloudflare.com/client/v4",
            "https://user@api.cloudflare.com/client/v4",
        ] {
            let mut cfg = CloudflareConfig::new(valid_token.clone());
            cfg.api_base = bad_base.to_owned();
            assert!(
                matches!(cfg.validate(), Err(CloudflareError::InvalidApiBase(_))),
                "expected InvalidApiBase for {bad_base:?}"
            );
        }
        assert!(CloudflareConfig::new(valid_token).validate().is_ok());
    }

    #[tokio::test]
    async fn bounded_response_no_redirects_path_escaping_and_pagination_cap() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen_paths = Arc::new(Mutex::new(Vec::<String>::new()));
        let paths_bg = seen_paths.clone();
        let server = tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                let paths = paths_bg.clone();
                tokio::spawn(async move {
                    let service = service_fn(move |req: hyper::Request<Incoming>| {
                        let paths = paths.clone();
                        async move {
                            let path = req.uri().path().to_owned();
                            let query = req.uri().query().unwrap_or("").to_owned();
                            paths.lock().await.push(path.clone());
                            // 1) Oversized Content-Length rejected before buffering.
                            if path == "/oversized/zones" {
                                let resp = hyper::Response::builder()
                                    .status(200)
                                    .header(
                                        "content-length",
                                        (MAX_API_RESPONSE_BYTES + 1).to_string(),
                                    )
                                    .body(http_body_util::Full::new(bytes::Bytes::new()))
                                    .unwrap();
                                return Ok::<_, Infallible>(resp);
                            }
                            // 2) Redirect is NOT followed.
                            if path == "/redirect/zones" {
                                let resp = hyper::Response::builder()
                                    .status(302)
                                    .header("location", "http://127.0.0.1:1/steal-token")
                                    .body(http_body_util::Full::new(bytes::Bytes::from(
                                        r#"{"success":false,"errors":[{"code":302,"message":"redirected"}]}"#,
                                    )))
                                    .unwrap();
                                return Ok::<_, Infallible>(resp);
                            }
                            // 3) Empty zone id rejected.
                            if path == "/empty-id/zones" {
                                return Ok(hyper::Response::new(http_body_util::Full::new(
                                    bytes::Bytes::from(
                                        json!({"success": true, "errors": [], "result": [{"id": "", "name": "empty.test", "status": "active"}]}).to_string(),
                                    ),
                                )));
                            }
                            // 4) Special characters in zone/record ids are percent-encoded.
                            if path == "/escape/zones" {
                                return Ok(hyper::Response::new(http_body_util::Full::new(
                                    bytes::Bytes::from(
                                        json!({"success": true, "errors": [], "result": [{"id": "z/1?a", "name": "esc.test", "status": "active"}]}).to_string(),
                                    ),
                                )));
                            }
                            if path == "/escape/zones/z%2F1%3Fa/dns_records" {
                                return Ok(hyper::Response::new(http_body_util::Full::new(
                                    bytes::Bytes::from(
                                        json!({"success": true, "errors": [], "result": [{"id": "r/2#b", "type": "TXT", "name": "_acme-challenge.esc.test", "content": "\"tok\""}], "result_info": {"page": 1, "per_page": 100, "total_count": 1}}).to_string(),
                                    ),
                                )));
                            }
                            if path == "/escape/zones/z%2F1%3Fa/dns_records/r%2F2%23b" {
                                return Ok(hyper::Response::new(http_body_util::Full::new(
                                    bytes::Bytes::from(
                                        json!({"success": true, "errors": [], "result": {"id": "r/2#b"}}).to_string(),
                                    ),
                                )));
                            }
                            // 5) Infinite pagination capped at MAX_PAGES.
                            if path == "/infinite/zones" {
                                let _ = query;
                                return Ok(hyper::Response::new(http_body_util::Full::new(
                                    bytes::Bytes::from(
                                        json!({
                                            "success": true,
                                            "errors": [],
                                            "result": [{"id": "z1", "name": "inf.test", "status": "active"}],
                                            "result_info": {"page": 1, "per_page": 1, "total_count": u64::MAX}
                                        })
                                        .to_string(),
                                    ),
                                )));
                            }
                            Ok(hyper::Response::builder()
                                .status(404)
                                .body(http_body_util::Full::new(bytes::Bytes::from(
                                    r#"{"success":false,"errors":[{"code":404,"message":"not found"}]}"#,
                                )))
                                .unwrap())
                        }
                    });
                    let _ = http1::Builder::new()
                        .serve_connection(TokioIo::new(socket), service)
                        .await;
                });
            }
        });

        let make_client = |prefix: &str| {
            let mut cfg = CloudflareConfig::new("a".repeat(40));
            cfg.api_base = format!("http://{addr}/{prefix}");
            cfg.retries = 0;
            Cloudflare::new(cfg).unwrap()
        };

        // 1) Oversized Content-Length rejected before buffering (raw HTTP response so Hyper does not rewrite Content-Length).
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
            let mut cfg = CloudflareConfig::new("a".repeat(40));
            cfg.api_base = format!("http://{raw_addr}");
            cfg.retries = 0;
            let err = Cloudflare::new(cfg)
                .unwrap()
                .list_zones()
                .await
                .unwrap_err();
            assert!(
                matches!(err, CloudflareError::InvalidResponse(ref m) if m.contains("exceeded")),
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
                    let body = "x".repeat(128);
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

        // 2) Redirect not followed -> Api(302).
        let err = make_client("redirect").list_zones().await.unwrap_err();
        assert!(
            matches!(err, CloudflareError::Api { status, .. } if status == StatusCode::FOUND),
            "{err}"
        );

        // 3) Empty zone id rejected.
        let err = make_client("empty-id")
            .get_records("empty.test")
            .await
            .unwrap_err();
        assert!(
            matches!(err, CloudflareError::InvalidResponse(ref m) if m.contains("empty id")),
            "{err}"
        );

        // 4) Zone & record IDs percent-encoded in URL paths.
        let deleted = make_client("escape")
            .delete_records("esc.test", vec![DnsRecord::txt("_acme-challenge", "tok")])
            .await
            .unwrap();
        assert_eq!(deleted.len(), 1);
        assert!(
            seen_paths
                .lock()
                .await
                .iter()
                .any(|p| p == "/escape/zones/z%2F1%3Fa/dns_records/r%2F2%23b")
        );

        // 5) Infinite pagination capped cleanly at MAX_PAGES.
        let err = make_client("infinite").list_zones().await.unwrap_err();
        assert!(
            matches!(err, CloudflareError::InvalidResponse(ref m) if m.contains("exceeded 1000 pages")),
            "{err}"
        );

        server.abort();
    }

    #[test]
    fn encode_path_segment_rejects_dot_segments() {
        assert!(encode_path_segment(".").is_err());
        assert!(encode_path_segment("..").is_err());
        assert!(encode_path_segment(" .. ").is_err());
        assert!(encode_path_segment("").is_err());
        assert!(encode_path_segment("   ").is_err());
        assert_eq!(encode_path_segment("z/1?a").unwrap(), "z%2F1%3Fa");
        assert_eq!(encode_path_segment("abc123").unwrap(), "abc123");
    }

    #[tokio::test]
    async fn create_record_idempotent_handles_81058_on_initial_attempt() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let post_calls = Arc::new(AtomicUsize::new(0));
        let task_posts = post_calls.clone();
        let server = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let post_calls = task_posts.clone();
                tokio::spawn(async move {
                    let service = service_fn(move |request: hyper::Request<Incoming>| {
                        let post_calls = post_calls.clone();
                        async move {
                            let path = request.uri().path().to_owned();
                            let query = request.uri().query().unwrap_or_default().to_owned();
                            let method = request.method().as_str().to_owned();
                            match (method.as_str(), path.as_str()) {
                                ("GET", "/zones") => Ok::<_, Infallible>(json_response(
                                    StatusCode::OK,
                                    json!({"success": true, "errors": [], "result": [{"id": "zone-init", "name": "example.com", "status": "active"}]}),
                                )),
                                ("POST", "/zones/zone-init/dns_records") => {
                                    post_calls.fetch_add(1, Ordering::Relaxed);
                                    Ok::<_, Infallible>(json_response(
                                        StatusCode::BAD_REQUEST,
                                        json!({"success": false, "errors": [{"code": 81058, "message": "An identical record already exists."}]}),
                                    ))
                                }
                                ("GET", "/zones/zone-init/dns_records")
                                    if query.contains("type=TXT") =>
                                {
                                    Ok::<_, Infallible>(json_response(
                                        StatusCode::OK,
                                        json!({"success": true, "errors": [], "result": [
                                            {"id": "existing-txt-0", "type": "TXT", "name": "_acme-challenge.example.com", "content": "\"dup-tok\"", "ttl": 60}
                                        ]}),
                                    ))
                                }
                                ("GET", "/zones/zone-init/dns_records")
                                    if query.contains("type=A") =>
                                {
                                    if post_calls.load(Ordering::Relaxed) < 2 {
                                        Ok::<_, Infallible>(json_response(
                                            StatusCode::OK,
                                            json!({"success": true, "errors": [], "result": []}),
                                        ))
                                    } else {
                                        Ok::<_, Infallible>(json_response(
                                            StatusCode::OK,
                                            json!({"success": true, "errors": [], "result": [
                                                {"id": "existing-a-0", "type": "A", "name": "race.example.com", "content": "192.0.2.55", "ttl": 60}
                                            ]}),
                                        ))
                                    }
                                }
                                _ => Ok::<_, Infallible>(json_response(
                                    StatusCode::NOT_FOUND,
                                    json!({"success": false, "errors": []}),
                                )),
                            }
                        }
                    });
                    let _ = http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                });
            }
        });

        let mut config = CloudflareConfig::new("abcdefghijklmnopqrstuvwxyzABCDEFGHI");
        config.api_base = format!("http://{address}");
        config.retries = 0;
        let client = Cloudflare::new(config).unwrap();

        // Attempt 0 returning 81058 on append_records must succeed idempotently.
        let appended = client
            .append_records(
                "example.com",
                vec![DnsRecord::txt("_acme-challenge", "dup-tok")],
            )
            .await
            .unwrap();
        assert_eq!(appended.len(), 1);
        assert_eq!(appended[0].id, "existing-txt-0");
        assert_eq!(appended[0].content, "dup-tok");

        // Attempt 0 returning 81058 on set_records (concurrent create race) must also succeed.
        let set_res = client
            .set_records(
                "example.com",
                vec![DnsRecord::new("A", "race", "192.0.2.55")],
            )
            .await
            .unwrap();
        assert_eq!(set_res.len(), 1);
        assert_eq!(set_res[0].id, "existing-a-0");
        assert_eq!(post_calls.load(Ordering::Relaxed), 2);

        server.abort();
    }
}
