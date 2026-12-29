use std::{
    fmt::Write as _,
    sync::atomic::{AtomicU64, Ordering},
    time::SystemTime,
};

use base64::Engine as _;
use bytes::Bytes;
use http::{HeaderName, HeaderValue, Method, Request, Response, StatusCode, header};
use http_body_util::Full;
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};

static FALLBACK_ID_SEQ: AtomicU64 = AtomicU64::new(1);

fn default_region() -> String {
    "us-east-1".to_owned()
}

fn default_server_header() -> String {
    "AmazonS3".to_owned()
}

/// Configuration for the built-in deep S3 no-access decoy (`B15`).
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct S3DecoyConfig {
    pub enabled: bool,
    #[serde(default = "default_region")]
    pub region: String,
    #[serde(default = "default_server_header")]
    pub server_header: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bucket_domains: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub console_hosts: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cors_allow_origin: Option<String>,
}

impl Default for S3DecoyConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            region: default_region(),
            server_header: default_server_header(),
            bucket_domains: Vec::new(),
            console_hosts: Vec::new(),
            cors_allow_origin: None,
        }
    }
}

impl S3DecoyConfig {
    pub fn is_disabled(&self) -> bool {
        !self.enabled
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        if !self.enabled {
            return Ok(());
        }
        if self.region.trim().is_empty() {
            anyhow::bail!("s3_decoy.region must not be empty");
        }
        HeaderValue::from_str(self.region.trim())
            .map_err(|e| anyhow::anyhow!("invalid s3_decoy.region: {e}"))?;
        if self.server_header.trim().is_empty() {
            anyhow::bail!("s3_decoy.server_header must not be empty");
        }
        HeaderValue::from_str(self.server_header.trim())
            .map_err(|e| anyhow::anyhow!("invalid s3_decoy.server_header: {e}"))?;
        if let Some(origin) = &self.cors_allow_origin {
            let trimmed = origin.trim();
            if !trimmed.is_empty() {
                HeaderValue::from_str(trimmed)
                    .map_err(|e| anyhow::anyhow!("invalid s3_decoy.cors_allow_origin: {e}"))?;
            }
        }
        Ok(())
    }
}

/// HTTP response produced by [`handle_s3_decoy`], together with an ordered list of raw
/// `(HeaderName, HeaderValue)` pairs preserving exact header case and wire ordering.
#[derive(Debug)]
pub struct S3DecoyResponse {
    pub response: Response<Full<Bytes>>,
    pub ordered_headers: Vec<(String, String)>,
}

impl S3DecoyResponse {
    pub fn status(&self) -> StatusCode {
        self.response.status()
    }

    pub fn headers(&self) -> &http::HeaderMap {
        self.response.headers()
    }

    pub fn ordered_headers(&self) -> &[(String, String)] {
        &self.ordered_headers
    }

    pub fn into_response(self) -> Response<Full<Bytes>> {
        self.response
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum AuthInfo {
    SigV4 {
        access_key: String,
        date: String,
        region: String,
        service: String,
        signed_headers: String,
        signature: String,
        amz_date: Option<String>,
    },
    SigV2 {
        access_key: String,
        signature: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TargetInfo {
    host: String,
    bucket: Option<String>,
    is_console: bool,
}

/// Pure, stateless S3-compatible no-access decoy handler (`B15`).
///
/// Produces S3-consistent XML/HTML/JSON error responses and `x-amz-*` headers across
/// virtual-hosted buckets (`<bucket>.s3.<region>.*` / `bucket_domains`), `console_hosts`,
/// and path-style endpoints without storing or mutating any data.
pub fn handle_s3_decoy(req_head: &Request<()>, config: &S3DecoyConfig) -> S3DecoyResponse {
    let region = non_empty_or(&config.region, "us-east-1");
    let server_header = non_empty_or(&config.server_header, "AmazonS3");
    let request_id = generate_request_id();
    let host_id = generate_host_id();
    let date_header = httpdate::fmt_http_date(SystemTime::now());

    let target = classify_target(req_head, config);
    let method = req_head.method();
    let is_head = *method == Method::HEAD;

    // 1. CORS Preflight (`OPTIONS`)
    if *method == Method::OPTIONS {
        return handle_options(
            req_head,
            config,
            region,
            server_header,
            &request_id,
            &host_id,
            &date_header,
            target.bucket.as_deref(),
        );
    }

    // 2. Console host responses (`console_hosts`)
    if target.is_console {
        return handle_console_response(
            req_head,
            config,
            is_head,
            region,
            server_header,
            &request_id,
            &host_id,
            &date_header,
        );
    }

    // 3. Signed request detection (SigV4 header/query or SigV2 header/query)
    if let Some(auth) = extract_auth(req_head) {
        return handle_signed_request(
            req_head,
            config,
            &auth,
            is_head,
            region,
            server_header,
            &request_id,
            &host_id,
            &date_header,
            target.bucket.as_deref(),
        );
    }

    // 4. `HEAD` on bucket/object/root -> 403 Forbidden with empty body + x-amz-bucket-region
    if is_head {
        return build_decoy_response(
            StatusCode::FORBIDDEN,
            "application/xml",
            Bytes::new(),
            server_header,
            &request_id,
            &host_id,
            &date_header,
            Some(region),
            cors_origin_for_request(req_head, config),
        );
    }

    // 5. All other requests (`GET /` ListBuckets, `GET /{bucket}?location`, `GET /{bucket}/{key}`,
    //    `PUT`, `POST`, `DELETE`, etc.) -> 403 AccessDenied XML with zero storage.
    let xml = build_access_denied_xml(&request_id, &host_id);
    let bucket_region_hdr = target.bucket.as_deref().map(|_| region);
    build_decoy_response(
        StatusCode::FORBIDDEN,
        "application/xml",
        Bytes::from(xml),
        server_header,
        &request_id,
        &host_id,
        &date_header,
        bucket_region_hdr,
        cors_origin_for_request(req_head, config),
    )
}

#[allow(clippy::too_many_arguments)]
fn handle_options(
    req_head: &Request<()>,
    config: &S3DecoyConfig,
    region: &str,
    server_header: &str,
    request_id: &str,
    host_id: &str,
    date_header: &str,
    bucket: Option<&str>,
) -> S3DecoyResponse {
    let req_method = req_head
        .headers()
        .get("access-control-request-method")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let origin = req_head
        .headers()
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let Some(origin_val) = origin else {
        let xml = build_bad_request_xml(
            "Insufficient information. Origin request header needed.",
            request_id,
            host_id,
        );
        return build_decoy_response(
            StatusCode::BAD_REQUEST,
            "application/xml",
            Bytes::from(xml),
            server_header,
            request_id,
            host_id,
            date_header,
            bucket.map(|_| region),
            None,
        );
    };

    if req_method.is_none() {
        let xml = build_bad_request_xml(
            "Invalid Access-Control-Request-Method: null",
            request_id,
            host_id,
        );
        return build_decoy_response(
            StatusCode::BAD_REQUEST,
            "application/xml",
            Bytes::from(xml),
            server_header,
            request_id,
            host_id,
            date_header,
            bucket.map(|_| region),
            None,
        );
    }

    if let Some(allowed_origin) =
        match_cors_origin(config.cors_allow_origin.as_deref(), Some(origin_val))
    {
        let req_headers = req_head
            .headers()
            .get("access-control-request-headers")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("*");

        let mut extra = vec![
            ("Access-Control-Allow-Origin".to_owned(), allowed_origin),
            (
                "Access-Control-Allow-Methods".to_owned(),
                "GET, HEAD, PUT, POST, DELETE".to_owned(),
            ),
            (
                "Access-Control-Allow-Headers".to_owned(),
                req_headers.to_owned(),
            ),
            ("Access-Control-Max-Age".to_owned(), "3000".to_owned()),
            (
                "Vary".to_owned(),
                "Origin, Access-Control-Request-Headers, Access-Control-Request-Method".to_owned(),
            ),
        ];
        if let Some(b_region) = bucket.map(|_| region) {
            extra.push(("x-amz-bucket-region".to_owned(), b_region.to_owned()));
        }
        return build_decoy_response_with_extra(
            StatusCode::OK,
            "text/plain; charset=utf-8",
            Bytes::new(),
            server_header,
            request_id,
            host_id,
            date_header,
            &extra,
        );
    }

    let xml = build_access_denied_xml(request_id, host_id);
    build_decoy_response(
        StatusCode::FORBIDDEN,
        "application/xml",
        Bytes::from(xml),
        server_header,
        request_id,
        host_id,
        date_header,
        bucket.map(|_| region),
        cors_origin_for_request(req_head, config),
    )
}

#[allow(clippy::too_many_arguments)]
fn handle_console_response(
    req_head: &Request<()>,
    config: &S3DecoyConfig,
    is_head: bool,
    region: &str,
    server_header: &str,
    request_id: &str,
    host_id: &str,
    date_header: &str,
) -> S3DecoyResponse {
    let accept = req_head
        .headers()
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();

    let (content_type, body) = if accept.contains("application/json") {
        let json = serde_json::json!({
            "error": "AccessDenied",
            "code": "AccessDenied",
            "message": "User is not authorized to perform this action on S3 console resource.",
            "region": region,
            "requestId": request_id,
            "hostId": host_id,
        })
        .to_string();
        ("application/json", Bytes::from(json))
    } else if accept.contains("text/html") {
        let html = format!(
            "<!DOCTYPE html>\n\
             <html lang=\"en\">\n\
             <head><meta charset=\"utf-8\"><title>403 Forbidden - Amazon S3</title></head>\n\
             <body>\n\
             <h1>403 Forbidden</h1>\n\
             <p>Access Denied: You do not have permission to access this AWS S3 Console resource.</p>\n\
             <ul>\n\
             <li>Code: AccessDenied</li>\n\
             <li>RequestId: {}</li>\n\
             <li>HostId: {}</li>\n\
             </ul>\n\
             </body>\n\
             </html>\n",
            xml_escape(request_id),
            xml_escape(host_id),
        );
        ("text/html; charset=utf-8", Bytes::from(html))
    } else {
        (
            "application/xml",
            Bytes::from(build_access_denied_xml(request_id, host_id)),
        )
    };

    let final_body = if is_head { Bytes::new() } else { body };
    build_decoy_response(
        StatusCode::FORBIDDEN,
        content_type,
        final_body,
        server_header,
        request_id,
        host_id,
        date_header,
        Some(region),
        cors_origin_for_request(req_head, config),
    )
}

#[allow(clippy::too_many_arguments)]
fn handle_signed_request(
    req_head: &Request<()>,
    config: &S3DecoyConfig,
    auth: &AuthInfo,
    is_head: bool,
    region: &str,
    server_header: &str,
    request_id: &str,
    host_id: &str,
    date_header: &str,
    bucket: Option<&str>,
) -> S3DecoyResponse {
    let cors_origin = cors_origin_for_request(req_head, config);
    match auth {
        AuthInfo::SigV4 {
            access_key,
            date,
            region: req_region,
            service,
            signed_headers,
            signature,
            amz_date,
        } => {
            if !req_region.is_empty() && !req_region.eq_ignore_ascii_case(region) {
                let body = if is_head {
                    Bytes::new()
                } else {
                    Bytes::from(format!(
                        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
                         <Error>\
                         <Code>AuthorizationHeaderMalformed</Code>\
                         <Message>The authorization header is malformed; the region '{}' is wrong; expecting '{}'</Message>\
                         <Region>{}</Region>\
                         <RequestId>{}</RequestId>\
                         <HostId>{}</HostId>\
                         </Error>",
                        xml_escape(req_region),
                        xml_escape(region),
                        xml_escape(region),
                        xml_escape(request_id),
                        xml_escape(host_id),
                    ))
                };
                return build_decoy_response(
                    StatusCode::BAD_REQUEST,
                    "application/xml",
                    body,
                    server_header,
                    request_id,
                    host_id,
                    date_header,
                    Some(region),
                    cors_origin,
                );
            }

            let body = if is_head {
                Bytes::new()
            } else {
                let amz_dt = truncate_reflected(amz_date.as_deref().unwrap_or("19700101T000000Z"));
                let scope_region = truncate_reflected(if req_region.is_empty() {
                    region
                } else {
                    req_region
                });
                let scope_service =
                    truncate_reflected(if service.is_empty() { "s3" } else { service });
                let scope_date =
                    truncate_reflected(if date.is_empty() { "19700101" } else { date });
                let canonical_hash = placeholder_canonical_hash(req_head, signed_headers);
                let string_to_sign = format!(
                    "AWS4-HMAC-SHA256\n{amz_dt}\n{scope_date}/{scope_region}/{scope_service}/aws4_request\n{canonical_hash}"
                );
                let string_to_sign_bytes = to_spaced_hex(string_to_sign.as_bytes());
                Bytes::from(format!(
                    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
                     <Error>\
                     <Code>SignatureDoesNotMatch</Code>\
                     <Message>The request signature we calculated does not match the signature you provided. Check your key and signing method.</Message>\
                     <AWSAccessKeyId>{}</AWSAccessKeyId>\
                     <StringToSign>{}</StringToSign>\
                     <SignatureProvided>{}</SignatureProvided>\
                     <StringToSignBytes>{}</StringToSignBytes>\
                     <RequestId>{}</RequestId>\
                     <HostId>{}</HostId>\
                     </Error>",
                    xml_escape(truncate_reflected(access_key)),
                    xml_escape(&string_to_sign),
                    xml_escape(truncate_reflected(signature)),
                    string_to_sign_bytes,
                    xml_escape(request_id),
                    xml_escape(host_id),
                ))
            };
            build_decoy_response(
                StatusCode::FORBIDDEN,
                "application/xml",
                body,
                server_header,
                request_id,
                host_id,
                date_header,
                bucket.map(|_| region),
                cors_origin,
            )
        }
        AuthInfo::SigV2 {
            access_key,
            signature,
        } => {
            let body = if is_head {
                Bytes::new()
            } else {
                let string_to_sign = format!(
                    "{}\n\n\n{}\n{}",
                    req_head.method().as_str(),
                    date_header,
                    truncate_reflected(req_head.uri().path()),
                );
                let string_to_sign_bytes = to_spaced_hex(string_to_sign.as_bytes());
                Bytes::from(format!(
                    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
                     <Error>\
                     <Code>SignatureDoesNotMatch</Code>\
                     <Message>The request signature we calculated does not match the signature you provided. Check your key and signing method.</Message>\
                     <AWSAccessKeyId>{}</AWSAccessKeyId>\
                     <StringToSign>{}</StringToSign>\
                     <SignatureProvided>{}</SignatureProvided>\
                     <StringToSignBytes>{}</StringToSignBytes>\
                     <RequestId>{}</RequestId>\
                     <HostId>{}</HostId>\
                     </Error>",
                    xml_escape(truncate_reflected(access_key)),
                    xml_escape(&string_to_sign),
                    xml_escape(truncate_reflected(signature)),
                    string_to_sign_bytes,
                    xml_escape(request_id),
                    xml_escape(host_id),
                ))
            };
            build_decoy_response(
                StatusCode::FORBIDDEN,
                "application/xml",
                body,
                server_header,
                request_id,
                host_id,
                date_header,
                bucket.map(|_| region),
                cors_origin,
            )
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn build_decoy_response(
    status: StatusCode,
    content_type: &str,
    body: Bytes,
    server_header: &str,
    request_id: &str,
    host_id: &str,
    date_header: &str,
    bucket_region: Option<&str>,
    cors_allow_origin: Option<String>,
) -> S3DecoyResponse {
    let mut extra = Vec::new();
    if let Some(region) = bucket_region {
        extra.push(("x-amz-bucket-region".to_owned(), region.to_owned()));
    }
    if let Some(origin) = cors_allow_origin {
        extra.push(("Access-Control-Allow-Origin".to_owned(), origin));
        extra.push(("Vary".to_owned(), "Origin".to_owned()));
    }
    build_decoy_response_with_extra(
        status,
        content_type,
        body,
        server_header,
        request_id,
        host_id,
        date_header,
        &extra,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_decoy_response_with_extra(
    status: StatusCode,
    content_type: &str,
    body: Bytes,
    server_header: &str,
    request_id: &str,
    host_id: &str,
    date_header: &str,
    extra_headers: &[(String, String)],
) -> S3DecoyResponse {
    let mut ordered_headers = Vec::with_capacity(6 + extra_headers.len());
    ordered_headers.push(("x-amz-id-2".to_owned(), host_id.to_owned()));
    ordered_headers.push(("x-amz-request-id".to_owned(), request_id.to_owned()));
    ordered_headers.push(("Date".to_owned(), date_header.to_owned()));
    for (name, val) in extra_headers {
        ordered_headers.push((name.clone(), val.clone()));
    }
    ordered_headers.push(("Content-Type".to_owned(), content_type.to_owned()));
    ordered_headers.push(("Server".to_owned(), server_header.to_owned()));

    let mut builder = Response::builder().status(status);
    if let Some(headers) = builder.headers_mut() {
        for (name, val) in &ordered_headers {
            if let (Ok(hn), Ok(hv)) = (
                HeaderName::from_bytes(name.as_bytes()),
                HeaderValue::from_str(val),
            ) {
                headers.append(hn, hv);
            }
        }
    }
    let response = builder
        .body(Full::new(body))
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())));

    S3DecoyResponse {
        response,
        ordered_headers,
    }
}

fn build_access_denied_xml(request_id: &str, host_id: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <Error><Code>AccessDenied</Code><Message>Access Denied</Message><RequestId>{}</RequestId><HostId>{}</HostId></Error>",
        xml_escape(request_id),
        xml_escape(host_id),
    )
}

fn build_bad_request_xml(message: &str, request_id: &str, host_id: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <Error><Code>BadRequest</Code><Message>{}</Message><RequestId>{}</RequestId><HostId>{}</HostId></Error>",
        xml_escape(message),
        xml_escape(request_id),
        xml_escape(host_id),
    )
}

fn classify_target(req_head: &Request<()>, config: &S3DecoyConfig) -> TargetInfo {
    let host = extract_host(req_head);
    let is_console = !host.is_empty() && matches_console_host(&host, &config.console_hosts);

    let vhost_bucket = if !is_console && !host.is_empty() {
        detect_virtual_host_bucket(&host, &config.bucket_domains)
    } else {
        None
    };

    let bucket = vhost_bucket.or_else(|| {
        let trimmed = req_head.uri().path().trim_start_matches('/');
        if trimmed.is_empty() {
            None
        } else {
            let (b, _) = trimmed.split_once('/').unwrap_or((trimmed, ""));
            (!b.is_empty()).then(|| b.to_owned())
        }
    });

    TargetInfo {
        host,
        bucket,
        is_console,
    }
}

fn extract_host(req_head: &Request<()>) -> String {
    let raw = req_head
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .or_else(|| req_head.uri().authority().map(|a| a.as_str()))
        .unwrap_or("")
        .trim();
    strip_host_port(raw)
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

fn strip_host_port(host: &str) -> &str {
    if let Some(rest) = host.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            return &host[..=end + 1];
        }
        return host;
    }
    match host.rsplit_once(':') {
        Some((h, p)) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => h,
        _ => host,
    }
}

fn matches_console_host(host: &str, console_hosts: &[String]) -> bool {
    console_hosts.iter().any(|pattern| {
        let pat = strip_host_port(pattern.trim())
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if pat.is_empty() {
            return false;
        }
        if let Some(suffix) = pat.strip_prefix("*.") {
            host.ends_with(&format!(".{suffix}"))
        } else {
            host == pat
        }
    })
}

fn detect_virtual_host_bucket(host: &str, bucket_domains: &[String]) -> Option<String> {
    for raw_domain in bucket_domains {
        let domain = strip_host_port(raw_domain.trim())
            .trim_start_matches("*.")
            .trim_start_matches('.')
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if domain.is_empty() {
            continue;
        }
        if host == domain {
            return None;
        }
        if let Some(prefix) = host.strip_suffix(&format!(".{domain}"))
            && !prefix.is_empty()
        {
            return Some(prefix.to_owned());
        }
    }

    // Standard S3 virtual-hosted patterns:
    // - <bucket>.s3.<region>.amazonaws.com / <bucket>.s3.<region>.*
    // - <bucket>.s3.dualstack.<region>.*
    // - <bucket>.s3.amazonaws.com / <bucket>.s3-accelerate.amazonaws.com
    // - <bucket>.s3-<region>.amazonaws.com / <bucket>.s3-<region>.*
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() >= 3 {
        // Find `<bucket>.s3.<region>.*` or `<bucket>.s3.amazonaws.com`
        if labels[1] == "s3" && !labels[0].is_empty() {
            return Some(labels[0].to_owned());
        }
        if labels[1].starts_with("s3-") && labels[1].len() > 3 && !labels[0].is_empty() {
            return Some(labels[0].to_owned());
        }
        // Support multi-label bucket names like `my.bucket.s3.us-east-1.example.com`
        for idx in 1..labels.len().saturating_sub(1) {
            if (labels[idx] == "s3" || (labels[idx].starts_with("s3-") && labels[idx].len() > 3))
                && !labels[..idx].iter().any(|l| l.is_empty())
            {
                return Some(labels[..idx].join("."));
            }
        }
    }

    None
}

fn extract_auth(req_head: &Request<()>) -> Option<AuthInfo> {
    let amz_date = req_head
        .headers()
        .get("x-amz-date")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .or_else(|| query_param(req_head.uri().query(), "X-Amz-Date"));

    if let Some(auth_hdr) = req_head
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
    {
        if let Some(rest) = auth_hdr.strip_prefix("AWS4-HMAC-SHA256") {
            let mut credential = None;
            let mut signed_headers = String::new();
            let mut signature = String::new();
            for part in rest.split(',') {
                let kv = part.trim();
                if let Some((k, v)) = kv.split_once('=') {
                    let key = k.trim();
                    let val = v.trim();
                    if key.eq_ignore_ascii_case("Credential") {
                        credential = Some(val.to_owned());
                    } else if key.eq_ignore_ascii_case("SignedHeaders") {
                        signed_headers = val.to_owned();
                    } else if key.eq_ignore_ascii_case("Signature") {
                        signature = val.to_owned();
                    }
                }
            }
            let (access_key, date, region, service) =
                parse_sigv4_credential(credential.as_deref().unwrap_or(""));
            return Some(AuthInfo::SigV4 {
                access_key,
                date,
                region,
                service,
                signed_headers,
                signature,
                amz_date,
            });
        }

        if let Some(rest) = auth_hdr.strip_prefix("AWS ") {
            let (ak, sig) = rest.trim().split_once(':').unwrap_or((rest.trim(), ""));
            return Some(AuthInfo::SigV2 {
                access_key: ak.to_owned(),
                signature: sig.to_owned(),
            });
        }
    }

    // Check presigned SigV4 query parameters
    let q = req_head.uri().query();
    if let Some(sig) = query_param(q, "X-Amz-Signature") {
        let cred = query_param(q, "X-Amz-Credential").unwrap_or_default();
        let signed_headers = query_param(q, "X-Amz-SignedHeaders").unwrap_or_default();
        let (access_key, date, region, service) = parse_sigv4_credential(&cred);
        return Some(AuthInfo::SigV4 {
            access_key,
            date,
            region,
            service,
            signed_headers,
            signature: sig,
            amz_date,
        });
    }

    // Check presigned SigV2 query parameters
    if let (Some(ak), Some(sig)) = (
        query_param(q, "AWSAccessKeyId"),
        query_param(q, "Signature"),
    ) {
        return Some(AuthInfo::SigV2 {
            access_key: ak,
            signature: sig,
        });
    }

    None
}

fn parse_sigv4_credential(cred: &str) -> (String, String, String, String) {
    let mut parts = cred.split('/');
    let access_key = parts.next().unwrap_or("").to_owned();
    let date = parts.next().unwrap_or("").to_owned();
    let region = parts.next().unwrap_or("").to_owned();
    let service = parts.next().unwrap_or("s3").to_owned();
    (access_key, date, region, service)
}

fn query_param(query: Option<&str>, key: &str) -> Option<String> {
    let q = query?;
    for pair in q.split('&') {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        if k.eq_ignore_ascii_case(key) {
            return Some(percent_decode_lossy(v));
        }
    }
    None
}

fn percent_decode_lossy(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        if bytes[i] == b'+' {
            out.push(b' ');
        } else {
            out.push(bytes[i]);
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn cors_origin_for_request(req_head: &Request<()>, config: &S3DecoyConfig) -> Option<String> {
    let origin = req_head
        .headers()
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    match_cors_origin(config.cors_allow_origin.as_deref(), Some(origin))
}

fn match_cors_origin(configured: Option<&str>, req_origin: Option<&str>) -> Option<String> {
    let origin = req_origin.map(str::trim).filter(|s| !s.is_empty())?;
    let cfg = configured.map(str::trim).filter(|s| !s.is_empty())?;
    if cfg == "*" {
        return Some("*".to_owned());
    }
    if cfg.eq_ignore_ascii_case(origin) {
        Some(origin.to_owned())
    } else {
        None
    }
}

fn generate_request_id() -> String {
    let mut bytes = [0u8; 8];
    if SystemRandom::new().fill(&mut bytes).is_err() {
        let seq = FALLBACK_ID_SEQ.fetch_add(1, Ordering::Relaxed);
        bytes = seq.to_be_bytes();
    }
    let mut out = String::with_capacity(16);
    for b in bytes {
        let _ = write!(out, "{b:02X}");
    }
    out
}

fn generate_host_id() -> String {
    let mut bytes = [0u8; 64];
    if SystemRandom::new().fill(&mut bytes).is_err() {
        let seq = FALLBACK_ID_SEQ.fetch_add(1, Ordering::Relaxed);
        for (idx, chunk) in bytes.as_chunks_mut::<8>().0.iter_mut().enumerate() {
            chunk.copy_from_slice(&(seq.wrapping_add(idx as u64)).to_be_bytes());
        }
    }
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn placeholder_canonical_hash(req_head: &Request<()>, signed_headers: &str) -> String {
    let payload_hash = req_head
        .headers()
        .get("x-amz-content-sha256")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("UNSIGNED-PAYLOAD");
    let canonical = format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        req_head.method().as_str(),
        req_head.uri().path(),
        req_head.uri().query().unwrap_or(""),
        signed_headers,
        signed_headers,
        payload_hash
    );
    let digest = ring::digest::digest(&ring::digest::SHA256, canonical.as_bytes());
    let mut hex = String::with_capacity(64);
    for b in digest.as_ref() {
        let _ = write!(hex, "{b:02x}");
    }
    hex
}

fn to_spaced_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 3);
    for (i, b) in bytes.iter().enumerate() {
        if i > 0 {
            out.push(' ');
        }
        let _ = write!(out, "{b:02x}");
    }
    out
}

const MAX_REFLECTED_FIELD_BYTES: usize = 256;

fn truncate_reflected(s: &str) -> &str {
    if s.len() <= MAX_REFLECTED_FIELD_BYTES {
        return s;
    }
    let mut end = MAX_REFLECTED_FIELD_BYTES;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            // Strip XML 1.0 illegal control characters and non-characters.
            '\u{0000}'..='\u{0008}'
            | '\u{000B}'
            | '\u{000C}'
            | '\u{000E}'..='\u{001F}'
            | '\u{FFFE}'
            | '\u{FFFF}' => {}
            _ => out.push(ch),
        }
    }
    out
}

fn non_empty_or<'a>(s: &'a str, fallback: &'a str) -> &'a str {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        fallback
    } else {
        trimmed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::BodyExt as _;

    async fn read_body(res: S3DecoyResponse) -> (StatusCode, Vec<(String, String)>, String) {
        let status = res.status();
        let ordered = res.ordered_headers().to_vec();
        let bytes = res
            .into_response()
            .into_body()
            .collect()
            .await
            .expect("body collect")
            .to_bytes();
        let text = String::from_utf8_lossy(&bytes).into_owned();
        (status, ordered, text)
    }

    fn hdr<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
        headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    #[tokio::test]
    async fn list_buckets_returns_403_access_denied_xml_and_s3_headers() {
        let cfg = S3DecoyConfig {
            enabled: true,
            ..Default::default()
        };
        let req = Request::builder()
            .method(Method::GET)
            .uri("http://s3.us-east-1.amazonaws.com/")
            .header(header::HOST, "s3.us-east-1.amazonaws.com")
            .body(())
            .unwrap();

        let (status, headers, body) = read_body(handle_s3_decoy(&req, &cfg)).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(hdr(&headers, "Server"), Some("AmazonS3"));
        assert_eq!(hdr(&headers, "Content-Type"), Some("application/xml"));
        assert!(hdr(&headers, "Date").is_some());
        let req_id = hdr(&headers, "x-amz-request-id").expect("request id");
        assert_eq!(req_id.len(), 16);
        assert!(req_id.chars().all(|c| c.is_ascii_hexdigit()));
        let id2 = hdr(&headers, "x-amz-id-2").expect("host id");
        assert!(
            base64::engine::general_purpose::STANDARD
                .decode(id2)
                .is_ok()
        );

        assert!(body.contains("<Code>AccessDenied</Code>"));
        assert!(body.contains("<Message>Access Denied</Message>"));
        assert!(body.contains(&format!("<RequestId>{req_id}</RequestId>")));
        assert!(body.contains(&format!("<HostId>{id2}</HostId>")));
        assert!(hdr(&headers, "x-amz-bucket-region").is_none());
    }

    #[tokio::test]
    async fn sigv4_wrong_region_returns_400_authorization_header_malformed() {
        let cfg = S3DecoyConfig {
            enabled: true,
            region: "eu-central-1".to_owned(),
            ..Default::default()
        };
        let req = Request::builder()
            .method(Method::GET)
            .uri("https://my-bucket.s3.us-east-1.amazonaws.com/secret.bin")
            .header(header::HOST, "my-bucket.s3.us-east-1.amazonaws.com")
            .header(
                header::AUTHORIZATION,
                "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20261218/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-date, Signature=deadbeef",
            )
            .header("x-amz-date", "20261218T120000Z")
            .body(())
            .unwrap();

        let (status, headers, body) = read_body(handle_s3_decoy(&req, &cfg)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(hdr(&headers, "x-amz-bucket-region"), Some("eu-central-1"));
        assert!(body.contains("<Code>AuthorizationHeaderMalformed</Code>"));
        assert!(body.contains("<Region>eu-central-1</Region>"));
        assert!(body.contains("expecting 'eu-central-1'"));
    }

    #[tokio::test]
    async fn sigv4_matching_region_returns_403_signature_does_not_match() {
        let cfg = S3DecoyConfig {
            enabled: true,
            region: "us-east-1".to_owned(),
            ..Default::default()
        };
        let req = Request::builder()
            .method(Method::GET)
            .uri("https://s3.us-east-1.amazonaws.com/my-bucket/key.txt")
            .header(header::HOST, "s3.us-east-1.amazonaws.com")
            .header(
                header::AUTHORIZATION,
                "AWS4-HMAC-SHA256 Credential=AKIA1234567890ABCDEF/20261218/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-date, Signature=abcdef0123456789",
            )
            .header("x-amz-date", "20261218T120000Z")
            .body(())
            .unwrap();

        let (status, headers, body) = read_body(handle_s3_decoy(&req, &cfg)).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(hdr(&headers, "x-amz-bucket-region"), Some("us-east-1"));
        assert!(body.contains("<Code>SignatureDoesNotMatch</Code>"));
        assert!(body.contains("<AWSAccessKeyId>AKIA1234567890ABCDEF</AWSAccessKeyId>"));
        assert!(body.contains("<StringToSign>AWS4-HMAC-SHA256"));
        assert!(body.contains("<SignatureProvided>abcdef0123456789</SignatureProvided>"));
        assert!(body.contains("<RequestId>"));
        assert!(body.contains("<HostId>"));
    }

    #[tokio::test]
    async fn sigv4_presigned_query_params_and_sigv2_are_handled() {
        let cfg = S3DecoyConfig {
            enabled: true,
            region: "us-west-2".to_owned(),
            ..Default::default()
        };
        let presigned = Request::builder()
            .method(Method::GET)
            .uri("/bucket/obj?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIATEST%2F20261218%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Signature=1234")
            .header(header::HOST, "s3.us-west-2.amazonaws.com")
            .body(())
            .unwrap();
        let (status, _, body) = read_body(handle_s3_decoy(&presigned, &cfg)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(body.contains("<Code>AuthorizationHeaderMalformed</Code>"));

        let sigv2 = Request::builder()
            .method(Method::GET)
            .uri("/bucket/obj")
            .header(header::HOST, "s3.us-west-2.amazonaws.com")
            .header(header::AUTHORIZATION, "AWS AKIAV2KEY:sigv2value")
            .body(())
            .unwrap();
        let (status2, _, body2) = read_body(handle_s3_decoy(&sigv2, &cfg)).await;
        assert_eq!(status2, StatusCode::FORBIDDEN);
        assert!(body2.contains("<Code>SignatureDoesNotMatch</Code>"));
        assert!(body2.contains("<AWSAccessKeyId>AKIAV2KEY</AWSAccessKeyId>"));
        assert!(body2.contains("<SignatureProvided>sigv2value</SignatureProvided>"));
    }

    #[tokio::test]
    async fn head_bucket_and_object_return_403_empty_body_and_bucket_region() {
        let cfg = S3DecoyConfig {
            enabled: true,
            region: "ap-southeast-1".to_owned(),
            bucket_domains: vec!["assets.example.com".to_owned()],
            ..Default::default()
        };
        let req_path = Request::builder()
            .method(Method::HEAD)
            .uri("/private-bucket/object.tar.gz")
            .header(header::HOST, "s3.ap-southeast-1.amazonaws.com")
            .body(())
            .unwrap();
        let (status, headers, body) = read_body(handle_s3_decoy(&req_path, &cfg)).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(body.is_empty());
        assert_eq!(hdr(&headers, "x-amz-bucket-region"), Some("ap-southeast-1"));
        assert!(hdr(&headers, "x-amz-request-id").is_some());
        assert!(hdr(&headers, "x-amz-id-2").is_some());

        let req_vhost = Request::builder()
            .method(Method::HEAD)
            .uri("/")
            .header(header::HOST, "media.assets.example.com")
            .body(())
            .unwrap();
        let (status2, headers2, body2) = read_body(handle_s3_decoy(&req_vhost, &cfg)).await;
        assert_eq!(status2, StatusCode::FORBIDDEN);
        assert!(body2.is_empty());
        assert_eq!(
            hdr(&headers2, "x-amz-bucket-region"),
            Some("ap-southeast-1")
        );
    }

    #[tokio::test]
    async fn options_cors_preflight_respects_policy() {
        let cfg_deny = S3DecoyConfig {
            enabled: true,
            ..Default::default()
        };
        let req = Request::builder()
            .method(Method::OPTIONS)
            .uri("/my-bucket/item")
            .header(header::HOST, "s3.us-east-1.amazonaws.com")
            .header(header::ORIGIN, "https://app.example.com")
            .header("Access-Control-Request-Method", "PUT")
            .body(())
            .unwrap();
        let (status, _, body) = read_body(handle_s3_decoy(&req, &cfg_deny)).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(body.contains("<Code>AccessDenied</Code>"));

        let cfg_allow = S3DecoyConfig {
            enabled: true,
            cors_allow_origin: Some("https://app.example.com".to_owned()),
            ..Default::default()
        };
        let req_allow = Request::builder()
            .method(Method::OPTIONS)
            .uri("/my-bucket/item")
            .header(header::HOST, "s3.us-east-1.amazonaws.com")
            .header(header::ORIGIN, "https://app.example.com")
            .header("Access-Control-Request-Method", "PUT")
            .header("Access-Control-Request-Headers", "x-amz-acl")
            .body(())
            .unwrap();
        let (status2, headers2, body2) = read_body(handle_s3_decoy(&req_allow, &cfg_allow)).await;
        assert_eq!(status2, StatusCode::OK);
        assert!(body2.is_empty());
        assert_eq!(
            hdr(&headers2, "Access-Control-Allow-Origin"),
            Some("https://app.example.com")
        );
        assert_eq!(
            hdr(&headers2, "Access-Control-Allow-Headers"),
            Some("x-amz-acl")
        );
        assert!(hdr(&headers2, "Access-Control-Allow-Methods").is_some());
    }

    #[tokio::test]
    async fn bucket_location_and_mutating_methods_return_403_access_denied() {
        let cfg = S3DecoyConfig {
            enabled: true,
            ..Default::default()
        };
        for (method, uri) in [
            (Method::GET, "/my-bucket?location"),
            (Method::GET, "/my-bucket?acl"),
            (Method::PUT, "/my-bucket/new-object"),
            (Method::POST, "/my-bucket?uploads"),
            (Method::DELETE, "/my-bucket/existing-object"),
        ] {
            let req = Request::builder()
                .method(method)
                .uri(uri)
                .header(header::HOST, "s3.us-east-1.amazonaws.com")
                .body(())
                .unwrap();
            let (status, headers, body) = read_body(handle_s3_decoy(&req, &cfg)).await;
            assert_eq!(status, StatusCode::FORBIDDEN);
            assert!(body.contains("<Code>AccessDenied</Code>"));
            assert_eq!(hdr(&headers, "x-amz-bucket-region"), Some("us-east-1"));
        }
    }

    #[tokio::test]
    async fn console_hosts_return_consistent_403_across_accept_types() {
        let cfg = S3DecoyConfig {
            enabled: true,
            console_hosts: vec!["s3.console.aws.amazon.com".to_owned()],
            ..Default::default()
        };

        let req_html = Request::builder()
            .method(Method::GET)
            .uri("/s3/buckets")
            .header(header::HOST, "s3.console.aws.amazon.com:443")
            .header(header::ACCEPT, "text/html,application/xhtml+xml")
            .body(())
            .unwrap();
        let (status, headers, body) = read_body(handle_s3_decoy(&req_html, &cfg)).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(
            hdr(&headers, "Content-Type"),
            Some("text/html; charset=utf-8")
        );
        assert!(body.contains("403 Forbidden"));

        let req_json = Request::builder()
            .method(Method::POST)
            .uri("/s3/api/buckets")
            .header(header::HOST, "s3.console.aws.amazon.com")
            .header(header::ACCEPT, "application/json")
            .body(())
            .unwrap();
        let (status_j, headers_j, body_j) = read_body(handle_s3_decoy(&req_json, &cfg)).await;
        assert_eq!(status_j, StatusCode::FORBIDDEN);
        assert_eq!(hdr(&headers_j, "Content-Type"), Some("application/json"));
        let parsed: serde_json::Value = serde_json::from_str(&body_j).expect("valid json");
        assert_eq!(parsed["code"], "AccessDenied");
    }

    #[test]
    fn virtual_hosted_bucket_detection_covers_domains_and_s3_patterns() {
        let domains = vec!["s3.decoy.example.com".to_owned()];
        assert_eq!(
            detect_virtual_host_bucket("s3.decoy.example.com", &domains),
            None
        );
        assert_eq!(
            detect_virtual_host_bucket("backups.s3.decoy.example.com", &domains).as_deref(),
            Some("backups")
        );
        assert_eq!(
            detect_virtual_host_bucket("logs.s3.eu-west-1.example.net", &[]).as_deref(),
            Some("logs")
        );
        assert_eq!(
            detect_virtual_host_bucket("my.bucket.s3.us-east-1.amazonaws.com", &[]).as_deref(),
            Some("my.bucket")
        );
        assert_eq!(
            detect_virtual_host_bucket("s3.us-east-1.amazonaws.com", &[]),
            None
        );
    }

    #[test]
    fn header_order_is_preserved_in_s3_decoy_response() {
        let cfg = S3DecoyConfig {
            enabled: true,
            server_header: "CustomS3".to_owned(),
            ..Default::default()
        };
        let req = Request::builder()
            .method(Method::HEAD)
            .uri("/bkt/k")
            .header(header::HOST, "s3.us-east-1.amazonaws.com")
            .body(())
            .unwrap();
        let res = handle_s3_decoy(&req, &cfg);
        let names: Vec<&str> = res
            .ordered_headers()
            .iter()
            .map(|(k, _)| k.as_str())
            .collect();
        assert_eq!(
            names,
            vec![
                "x-amz-id-2",
                "x-amz-request-id",
                "Date",
                "x-amz-bucket-region",
                "Content-Type",
                "Server"
            ]
        );
        assert_eq!(
            res.ordered_headers().last().map(|(_, v)| v.as_str()),
            Some("CustomS3")
        );
    }

    #[tokio::test]
    async fn options_requires_both_origin_and_request_method_and_signed_responses_apply_cors() {
        let cfg_wildcard = S3DecoyConfig {
            enabled: true,
            region: "us-east-1".to_owned(),
            cors_allow_origin: Some("*".to_owned()),
            ..Default::default()
        };

        // 1. OPTIONS without Origin must NOT return 200 OK even when cors_allow_origin == "*".
        let no_origin = Request::builder()
            .method(Method::OPTIONS)
            .uri("/my-bucket/item")
            .header(header::HOST, "s3.us-east-1.amazonaws.com")
            .header("Access-Control-Request-Method", "GET")
            .body(())
            .unwrap();
        let (st_no_origin, hdrs_no_origin, body_no_origin) =
            read_body(handle_s3_decoy(&no_origin, &cfg_wildcard)).await;
        assert_eq!(st_no_origin, StatusCode::BAD_REQUEST);
        assert!(body_no_origin.contains("<Code>BadRequest</Code>"));
        assert!(hdr(&hdrs_no_origin, "Access-Control-Allow-Origin").is_none());

        // 2. OPTIONS with Origin but without Access-Control-Request-Method returns 400 BadRequest.
        let no_acrm = Request::builder()
            .method(Method::OPTIONS)
            .uri("/my-bucket/item")
            .header(header::HOST, "s3.us-east-1.amazonaws.com")
            .header(header::ORIGIN, "https://app.example.com")
            .body(())
            .unwrap();
        let (st_no_acrm, _, body_no_acrm) =
            read_body(handle_s3_decoy(&no_acrm, &cfg_wildcard)).await;
        assert_eq!(st_no_acrm, StatusCode::BAD_REQUEST);
        assert!(body_no_acrm.contains("<Code>BadRequest</Code>"));

        // 3. Signed SigV4 and presigned SigV4 requests carrying a matching Origin receive CORS headers.
        let cfg_exact = S3DecoyConfig {
            enabled: true,
            region: "us-east-1".to_owned(),
            cors_allow_origin: Some("https://app.example.com".to_owned()),
            ..Default::default()
        };
        let signed_req = Request::builder()
            .method(Method::GET)
            .uri("https://s3.us-east-1.amazonaws.com/my-bucket/key.txt")
            .header(header::HOST, "s3.us-east-1.amazonaws.com")
            .header(header::ORIGIN, "https://app.example.com")
            .header(
                header::AUTHORIZATION,
                "AWS4-HMAC-SHA256 Credential=AKIA1234567890ABCDEF/20261218/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-date, Signature=abcdef0123456789",
            )
            .header("x-amz-date", "20261218T120000Z")
            .body(())
            .unwrap();
        let (st_sig, hdrs_sig, body_sig) =
            read_body(handle_s3_decoy(&signed_req, &cfg_exact)).await;
        assert_eq!(st_sig, StatusCode::FORBIDDEN);
        assert!(body_sig.contains("<Code>SignatureDoesNotMatch</Code>"));
        assert_eq!(
            hdr(&hdrs_sig, "Access-Control-Allow-Origin"),
            Some("https://app.example.com")
        );
        assert_eq!(hdr(&hdrs_sig, "Vary"), Some("Origin"));

        let presigned_req = Request::builder()
            .method(Method::GET)
            .uri("/my-bucket/key.txt?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIATEST%2F20261218%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Signature=1234")
            .header(header::HOST, "s3.us-east-1.amazonaws.com")
            .header(header::ORIGIN, "https://app.example.com")
            .body(())
            .unwrap();
        let (st_pre, hdrs_pre, _) = read_body(handle_s3_decoy(&presigned_req, &cfg_wildcard)).await;
        assert_eq!(st_pre, StatusCode::FORBIDDEN);
        assert_eq!(hdr(&hdrs_pre, "Access-Control-Allow-Origin"), Some("*"));
    }
}
