use std::{
    collections::BTreeMap,
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    time::Duration,
};

use anyhow::{Result, anyhow};
use http::{HeaderName, HeaderValue};

use crate::config::{
    BlockingTelemetryConfig, CertificateFilePair, CloudflareSettings, Config, CoreDownDecoy,
    CoreHealthConfig, DnsChallengeProvider, H2Profile, HostupSettings, Http1Profile, ProxyHeader,
    ProxyPolicy, RespondConfig, ServerProfile, SiteConfig, StreamConfig, StreamHealthCheckType,
    StreamLbPolicy, StreamMode, StreamRouteConfig, TcpKeepaliveConfig, TlsAlpnMode,
    TlsCipherPreference, TlsMinVersion,
};

use crate::routes::{
    ErrorRoute, HttpAction, HttpRoute, RateLimitConfig, RateLimitZoneConfig, RegexpMatcher,
    RequestMatcher, ResponseCondition, ResponseHeader, TryFilesPolicy, validate_match_path,
};

use super::{
    directives::{self, Directive},
    lexer::Token,
};

struct Builder {
    config: Config,
    cloudflare_explicit: CloudflareExplicit,
    hostup_explicit: HostupExplicit,
    stream_settings: BTreeMap<(SocketAddr, StreamMode), StreamSettings>,
    implicit_layer4_binds: Vec<usize>,
    automatic_https: bool,
    default_bind: IpAddr,
    http_bind: Option<IpAddr>,
    https_bind: Option<IpAddr>,
    global_http_bind: Option<IpAddr>,
    global_https_bind: Option<IpAddr>,
    default_http_port: u16,
    default_https_port: u16,
    http_port_explicit: bool,
    https_port_explicit: bool,
    connect_timeout_secs: u64,
    idle_timeout_secs: u64,
    handshake_timeout_secs: u64,
    max_handshake_bytes: usize,
    directive_order: Vec<&'static str>,
}

const DEFAULT_DIRECTIVE_ORDER: [&str; 13] = [
    "waf",
    "rate_limit",
    "access_log",
    "header",
    "rewrite",
    "try_files",
    "handle",
    "route",
    "error",
    "s3_decoy",
    "respond",
    "reverse_proxy",
    "file_server",
];

impl Builder {
    fn new() -> Self {
        Self {
            config: Config::default(),
            cloudflare_explicit: CloudflareExplicit::default(),
            hostup_explicit: HostupExplicit::default(),
            stream_settings: BTreeMap::new(),
            implicit_layer4_binds: Vec::new(),
            automatic_https: true,
            default_bind: IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
            http_bind: None,
            https_bind: None,
            global_http_bind: None,
            global_https_bind: None,
            default_http_port: 80,
            default_https_port: 443,
            http_port_explicit: false,
            https_port_explicit: false,
            connect_timeout_secs: 10,
            idle_timeout_secs: 300,
            handshake_timeout_secs: 10,
            max_handshake_bytes: 16384,
            directive_order: DEFAULT_DIRECTIVE_ORDER.to_vec(),
        }
    }

    fn route_order(&self, action: &HttpAction) -> usize {
        let key = match action {
            HttpAction::Waf(_) => "waf",
            HttpAction::RateLimit(_) => "rate_limit",
            HttpAction::AccessLog { .. } => "access_log",
            HttpAction::Header { .. } => "header",
            HttpAction::Rewrite { .. } => "rewrite",
            HttpAction::TryFiles { .. } => "try_files",
            HttpAction::Handle { .. } => "handle",
            HttpAction::Route { .. } => "route",
            HttpAction::Error { .. } => "error",
            HttpAction::Respond { .. } => "respond",
            HttpAction::S3Decoy(_) => "s3_decoy",
            HttpAction::ReverseProxy { .. } => "reverse_proxy",
            HttpAction::FileServer { .. } => "file_server",
        };
        self.directive_order
            .iter()
            .position(|&entry| entry == key)
            .unwrap_or(self.directive_order.len())
    }

    fn global(&mut self, directive: &Directive) -> Result<()> {
        let args = strings(&directive.args);
        match directive.name.text.as_str() {
            "email" => {
                no_children(directive)?;
                one_arg(directive)?;
                self.config.email = Some(args[0].to_owned());
            }
            "acme_ca" => {
                no_children(directive)?;
                one_arg(directive)?;
                self.config.acme_ca = args[0].to_owned();
            }
            "data_dir" => {
                no_children(directive)?;
                one_arg(directive)?;
                self.config.data_dir = PathBuf::from(args[0]);
                self.config.data_dir_explicit = true;
            }
            "default_bind" => {
                no_children(directive)?;
                one_arg(directive)?;
                let ip = parse_ip(args[0], &directive.args[0])?;
                self.default_bind = ip;
                if self.global_http_bind.is_none() {
                    self.config.http_addr.set_ip(ip);
                }
                if self.global_https_bind.is_none() {
                    self.config.https_addr.set_ip(ip);
                }
                for &idx in &self.implicit_layer4_binds {
                    if let Some(st) = self.config.streams.get_mut(idx) {
                        let old_addr = st.listen;
                        st.listen.set_ip(ip);
                        if let Some(prev) =
                            self.stream_settings.remove(&(old_addr, st.mode.clone()))
                        {
                            self.stream_settings
                                .insert((st.listen, st.mode.clone()), prev);
                        }
                    }
                }
            }
            "http_port" | "https_port" => {
                no_children(directive)?;
                one_arg(directive)?;
                let port = parse_port(args[0], &directive.args[0])?;
                let https = directive.name.text == "https_port";
                self.set_port(port, https, &directive.args[0])?;
                if https {
                    self.default_https_port = port;
                } else {
                    self.default_http_port = port;
                }
            }
            "http_addr" | "https_addr" => {
                no_children(directive)?;
                one_arg(directive)?;
                let (explicit_ip, address) =
                    parse_listen(args[0], self.default_bind, &directive.args[0])?;
                let https = directive.name.text == "https_addr";
                self.set_port(address.port(), https, &directive.args[0])?;
                if https {
                    self.default_https_port = address.port();
                } else {
                    self.default_http_port = address.port();
                }
                let target = if https {
                    &mut self.config.https_addr
                } else {
                    &mut self.config.http_addr
                };
                target.set_ip(address.ip());
                if explicit_ip {
                    let bind = if https {
                        &mut self.global_https_bind
                    } else {
                        &mut self.global_http_bind
                    };
                    *bind = Some(address.ip());
                }
            }
            "tls_cipher_preference" => {
                no_children(directive)?;
                one_arg(directive)?;
                self.config.tls_cipher_preference = Some(match args[0] {
                    "auto" => TlsCipherPreference::Auto,
                    "client" => TlsCipherPreference::Client,
                    "aes128" => TlsCipherPreference::Aes128,
                    "chacha20" => TlsCipherPreference::Chacha20,
                    "nginx" => TlsCipherPreference::Nginx,
                    value => {
                        return Err(at(
                            &directive.args[0],
                            format!(
                                "unsupported TLS cipher preference {value:?}; expected auto, client, aes128, chacha20, or nginx"
                            ),
                        ));
                    }
                });
            }
            "profile" => {
                no_children(directive)?;
                one_arg(directive)?;
                self.config.profile = match args[0].to_ascii_lowercase().as_str() {
                    "default" => ServerProfile::Default,
                    "nginx-1.28-openssl-3" | "nginx" => ServerProfile::Nginx128Openssl3,
                    other => {
                        return Err(at(
                            &directive.args[0],
                            format!(
                                "unsupported profile {other:?}; expected default or nginx-1.28-openssl-3"
                            ),
                        ));
                    }
                };
            }
            "tls_ciphers" => {
                no_children(directive)?;
                if args.is_empty() {
                    return Err(at(
                        &directive.name,
                        "tls_ciphers expects at least one cipher suite name or colon-separated OpenSSL list",
                    ));
                }
                let mut parsed_tokens = Vec::new();
                for token in &directive.args {
                    for part in token.text.split(':') {
                        let part = part.trim();
                        if !part.is_empty() {
                            parsed_tokens.push(part.to_owned());
                        }
                    }
                }
                crate::config::resolve_tls_cipher_suites(&parsed_tokens)
                    .map_err(|err| at(&directive.name, err))?;
                self.config.tls_ciphers.extend(parsed_tokens);
            }
            "tls_prefer_server_ciphers" => {
                no_children(directive)?;
                one_arg(directive)?;
                self.config.tls_prefer_server_ciphers = Some(match args[0] {
                    "on" | "true" => true,
                    "off" | "false" => false,
                    other => {
                        return Err(at(
                            &directive.args[0],
                            format!(
                                "unsupported tls_prefer_server_ciphers {other:?}; expected on or off"
                            ),
                        ));
                    }
                });
            }
            "http1_profile" => {
                no_children(directive)?;
                one_arg(directive)?;
                self.config.http1_profile = Some(match args[0] {
                    "default" => Http1Profile::Default,
                    "nginx" => Http1Profile::Nginx,
                    other => {
                        return Err(at(
                            &directive.args[0],
                            format!(
                                "unsupported http1_profile {other:?}; expected default or nginx"
                            ),
                        ));
                    }
                });
            }
            "server_header" => {
                no_children(directive)?;
                one_arg(directive)?;
                let value = args[0];
                if value.eq_ignore_ascii_case("off") || value.is_empty() {
                    self.config.server_header = Some(String::new());
                } else {
                    HeaderValue::from_str(value).map_err(|_| {
                        at(
                            &directive.args[0],
                            format!("invalid server_header value {value:?}"),
                        )
                    })?;
                    self.config.server_header = Some(value.to_owned());
                }
            }
            "client_header_timeout" => {
                no_children(directive)?;
                let secs = duration_or_off_arg(directive)?;
                self.config.client_header_timeout_secs = Some(secs);
            }
            "keepalive_timeout" => {
                no_children(directive)?;
                let secs = duration_or_off_arg(directive)?;
                self.config.keepalive_timeout_secs = Some(secs);
            }
            "h2c_retry_stale_get" => {
                no_children(directive)?;
                one_arg(directive)?;
                self.config.h2c_retry_stale_get = match args[0] {
                    "on" | "true" => true,
                    "off" | "false" => false,
                    other => {
                        return Err(at(
                            &directive.args[0],
                            format!(
                                "unsupported h2c_retry_stale_get {other:?}; expected on or off"
                            ),
                        ));
                    }
                };
            }
            "upgrade_timeout" => {
                no_children(directive)?;
                let secs = duration_arg(directive)?;
                if secs == 0 {
                    return Err(at(&directive.args[0], "upgrade_timeout must be positive"));
                }
                self.config.upgrade_timeout_secs = secs;
            }
            "upgrade_drain_timeout" => {
                no_children(directive)?;
                let secs = duration_arg(directive)?;
                if secs == 0 {
                    return Err(at(
                        &directive.args[0],
                        "upgrade_drain_timeout must be positive",
                    ));
                }
                self.config.upgrade_drain_timeout_secs = secs;
            }
            "blocking_telemetry" => {
                self.config.blocking_telemetry = parse_blocking_telemetry(directive)?;
            }
            "xhttp_resumption" => {
                self.config.xhttp_resumption = parse_xhttp_resumption(directive)?;
            }
            "client_reports" => {
                self.config.client_reports = parse_client_reports(directive)?;
            }
            "packet_shaping" => {
                self.config.packet_shaping = parse_packet_shaping(directive)?;
            }
            "mesh" => {
                self.config.mesh = parse_mesh(directive)?;
            }
            "drr" => {
                self.config.drr = parse_drr(directive)?;
            }
            "probe_detector" => {
                self.config.probe_detector = parse_probe_detector(directive)?;
            }
            "auto_https" => {
                no_children(directive)?;
                one_arg(directive)?;
                match args[0] {
                    "off" => self.automatic_https = false,
                    "disable_redirects" => self.config.redirect_http = false,
                    option => {
                        return Err(at(
                            &directive.args[0],
                            format!("unsupported auto_https option {option:?}"),
                        ));
                    }
                }
            }
            "proxy_protocol_accept" => {
                no_children(directive)?;
                let [port, sources @ ..] = args.as_slice() else {
                    return Err(at(
                        &directive.name,
                        "proxy_protocol_accept expects a listener port and trusted IP addresses or CIDRs",
                    ));
                };
                use crate::config::ProxyAccept;
                let mixed = sources.first() == Some(&"from_trusted");
                let sources = &sources[usize::from(mixed)..];
                if sources.is_empty() {
                    return Err(at(
                        &directive.name,
                        "proxy_protocol_accept requires trusted sources",
                    ));
                }
                let port = parse_port(port, &directive.args[0])?;
                let policy = self
                    .config
                    .proxy_protocol_accept
                    .entry(port)
                    .or_insert_with(|| {
                        if mixed {
                            ProxyAccept::FromTrusted {
                                from_trusted: Vec::new(),
                            }
                        } else {
                            ProxyAccept::Required(Vec::new())
                        }
                    });
                let networks = match policy {
                    ProxyAccept::Required(networks) if !mixed => networks,
                    ProxyAccept::FromTrusted { from_trusted } if mixed => from_trusted,
                    _ => {
                        return Err(at(
                            &directive.name,
                            "conflicting PROXY protocol modes on one port",
                        ));
                    }
                };
                networks.extend(sources.iter().map(|source| (*source).to_owned()));
            }
            "max_connections" => {
                no_children(directive)?;
                one_arg(directive)?;
                self.config.max_connections = parse_number(args[0], &directive.args[0])?;
            }
            "max_connections_per_ip" => {
                no_children(directive)?;
                one_arg(directive)?;
                self.config.max_connections_per_ip = parse_number(args[0], &directive.args[0])?;
            }
            "metrics_addr" => {
                no_children(directive)?;
                one_arg(directive)?;
                if matches!(args[0], "off" | "none") {
                    self.config.metrics_addr = None;
                    self.config.metrics_addr_off = true;
                } else if args[0].starts_with("unix:") || args[0].starts_with("unix/") {
                    let parsed: crate::config::MetricsAddr = args[0]
                        .parse()
                        .map_err(|err| at(&directive.args[0], format!("{err}")))?;
                    #[cfg(unix)]
                    let parsed = match parsed {
                        crate::config::MetricsAddr::Unix(path) => {
                            let resolved = if path.is_absolute() {
                                path
                            } else if let Some(parent) = directive.args[0]
                                .source
                                .as_deref()
                                .and_then(|source| source.parent())
                                && !parent.as_os_str().is_empty()
                            {
                                parent.join(path)
                            } else {
                                path
                            };
                            crate::config::MetricsAddr::Unix(resolved)
                        }
                        other => other,
                    };
                    self.config.metrics_addr = Some(parsed);
                    self.config.metrics_addr_off = false;
                } else {
                    let (_, addr) = parse_listen(args[0], self.default_bind, &directive.args[0])?;
                    if addr.port() == 0 {
                        return Err(at(
                            &directive.args[0],
                            "metrics_addr port must be in 1..65535",
                        ));
                    }
                    self.config.metrics_addr = Some(crate::config::MetricsAddr::Tcp(addr));
                    self.config.metrics_addr_off = false;
                }
            }
            "access_log" => {
                no_children(directive)?;
                one_arg(directive)?;
                self.config.access_log = match args[0] {
                    "off" => crate::config::AccessLogMode::Off,
                    "stdout" => crate::config::AccessLogMode::Stdout,
                    "stderr" => crate::config::AccessLogMode::Stderr,
                    other => {
                        return Err(at(
                            &directive.args[0],
                            format!(
                                "unsupported access_log mode {other:?}; expected off, stdout, or stderr"
                            ),
                        ));
                    }
                };
            }
            "request_timeout" => {
                no_children(directive)?;
                self.config.request_timeout_secs = duration_arg(directive)?;
            }
            "max_header_size" => {
                no_children(directive)?;
                one_arg(directive)?;
                self.config.max_header_size = parse_number(args[0], &directive.args[0])?;
            }
            "max_request_line_size" => {
                no_children(directive)?;
                one_arg(directive)?;
                let limit = if args[0].eq_ignore_ascii_case("off") {
                    0
                } else {
                    usize::try_from(parse_size_bytes(args[0], &directive.args[0])?)
                        .map_err(|_| at(&directive.args[0], "max_request_line_size overflow"))?
                };
                self.config.max_request_line_size = Some(limit);
            }
            "large_client_header_buffers" => {
                no_children(directive)?;
                let size_token = match args.as_slice() {
                    [size] => {
                        let _ = size;
                        &directive.args[0]
                    }
                    [count, _size] => {
                        let n: usize = parse_number(count, &directive.args[0])?;
                        if n == 0 {
                            return Err(at(
                                &directive.args[0],
                                "large_client_header_buffers count must be positive",
                            ));
                        }
                        &directive.args[1]
                    }
                    _ => {
                        return Err(at(
                            &directive.name,
                            "large_client_header_buffers expects <size> or <count> <size>",
                        ));
                    }
                };
                let size = usize::try_from(parse_size_bytes(&size_token.text, size_token)?)
                    .map_err(|_| at(size_token, "large_client_header_buffers size overflow"))?;
                if size == 0 {
                    return Err(at(
                        size_token,
                        "large_client_header_buffers size must be positive",
                    ));
                }
                self.config.max_request_line_size = Some(size);
            }
            "static_cache_entries" => {
                no_children(directive)?;
                one_arg(directive)?;
                self.config.static_cache_entries = parse_number(args[0], &directive.args[0])?;
            }
            "static_cache_ttl" => {
                no_children(directive)?;
                self.config.static_cache_ttl_secs = duration_arg(directive)?;
            }
            "h2_keepalive_interval" => {
                no_children(directive)?;
                let secs = duration_or_off_arg(directive)?;
                self.config.h2_keepalive_interval_secs = (secs > 0).then_some(secs);
            }
            "h2_keepalive_timeout" => {
                no_children(directive)?;
                let secs = duration_arg(directive)?;
                if secs == 0 {
                    return Err(at(
                        &directive.args[0],
                        "h2_keepalive_timeout must be positive",
                    ));
                }
                self.config.h2_keepalive_timeout_secs = secs;
            }
            "log_level" => {
                no_children(directive)?;
                one_arg(directive)?;
                let filter = args[0].trim();
                if filter.is_empty() || tracing_subscriber::EnvFilter::try_new(filter).is_err() {
                    return Err(at(
                        &directive.args[0],
                        format!(
                            "unsupported log_level {:?}; expected error, warn, info, debug, trace, or a tracing EnvFilter expression (e.g. raddy=debug,hyper=warn)",
                            args[0]
                        ),
                    ));
                }
                self.config.log_level = Some(filter.to_owned());
            }
            "tls_min_version" => {
                no_children(directive)?;
                one_arg(directive)?;
                self.config.tls_min_version = match args[0].to_ascii_lowercase().as_str() {
                    "1.2" | "tls1.2" | "tls12" => TlsMinVersion::Tls12,
                    "1.3" | "tls1.3" | "tls13" => TlsMinVersion::Tls13,
                    other => {
                        return Err(at(
                            &directive.args[0],
                            format!("unsupported tls_min_version {other:?}; expected 1.2 or 1.3"),
                        ));
                    }
                };
            }
            "tls_session_tickets" => {
                no_children(directive)?;
                one_arg(directive)?;
                self.config.tls_session_tickets = match args[0] {
                    "on" | "true" => true,
                    "off" | "false" => false,
                    other => {
                        return Err(at(
                            &directive.args[0],
                            format!(
                                "unsupported tls_session_tickets {other:?}; expected on or off"
                            ),
                        ));
                    }
                };
            }
            "tls_alpn_mode" => {
                no_children(directive)?;
                one_arg(directive)?;
                self.config.tls_alpn_mode = Some(match args[0] {
                    "nginx" => TlsAlpnMode::Nginx,
                    "strict" => TlsAlpnMode::Strict,
                    "permissive" => TlsAlpnMode::Permissive,
                    other => {
                        return Err(at(
                            &directive.args[0],
                            format!(
                                "unsupported tls_alpn_mode {other:?}; expected strict, nginx, or permissive"
                            ),
                        ));
                    }
                });
            }
            "tcp_keepalive" => {
                no_children(directive)?;
                match args.as_slice() {
                    ["off"] => self.config.tcp_keepalive = TcpKeepaliveConfig::disabled(),
                    [idle] => {
                        let idle_secs = parse_duration_secs(idle, &directive.args[0])?;
                        if idle_secs == 0 {
                            return Err(at(
                                &directive.args[0],
                                "tcp_keepalive idle must be positive",
                            ));
                        }
                        self.config.tcp_keepalive = TcpKeepaliveConfig {
                            enabled: true,
                            idle_secs,
                            ..TcpKeepaliveConfig::default()
                        };
                    }
                    [idle, interval] => {
                        let idle_secs = parse_duration_secs(idle, &directive.args[0])?;
                        let interval_secs = parse_duration_secs(interval, &directive.args[1])?;
                        if idle_secs == 0 || interval_secs == 0 {
                            return Err(at(
                                &directive.name,
                                "tcp_keepalive idle and interval must be positive",
                            ));
                        }
                        self.config.tcp_keepalive = TcpKeepaliveConfig {
                            enabled: true,
                            idle_secs,
                            interval_secs,
                            ..TcpKeepaliveConfig::default()
                        };
                    }
                    [idle, interval, retries] => {
                        let idle_secs = parse_duration_secs(idle, &directive.args[0])?;
                        let interval_secs = parse_duration_secs(interval, &directive.args[1])?;
                        let retries: u32 = parse_number(retries, &directive.args[2])?;
                        if idle_secs == 0 || interval_secs == 0 || retries == 0 {
                            return Err(at(
                                &directive.name,
                                "tcp_keepalive idle, interval, and retries must be positive",
                            ));
                        }
                        self.config.tcp_keepalive = TcpKeepaliveConfig {
                            enabled: true,
                            idle_secs,
                            interval_secs,
                            retries,
                        };
                    }
                    _ => {
                        return Err(at(
                            &directive.name,
                            "tcp_keepalive expects off or <idle> [<interval> [<retries>]]",
                        ));
                    }
                }
            }
            "h2_profile" => {
                no_children(directive)?;
                one_arg(directive)?;
                self.config.h2_profile = Some(match args[0] {
                    "default" => H2Profile::Default,
                    "nginx" => H2Profile::Nginx,
                    other => {
                        return Err(at(
                            &directive.args[0],
                            format!("unsupported h2_profile {other:?}; expected default or nginx"),
                        ));
                    }
                });
            }
            "h2_max_concurrent_streams" => {
                no_children(directive)?;
                one_arg(directive)?;
                let max: u32 = parse_number(args[0], &directive.args[0])?;
                if !(1..=65_535).contains(&max) {
                    return Err(at(
                        &directive.args[0],
                        "h2_max_concurrent_streams must be between 1 and 65535",
                    ));
                }
                self.config.h2_max_concurrent_streams = Some(max);
            }
            "h2_initial_stream_window_size"
            | "h2_initial_connection_window_size"
            | "h2c_initial_stream_window_size"
            | "h2c_initial_connection_window_size" => {
                no_children(directive)?;
                one_arg(directive)?;
                let size: u32 = parse_size_bytes(args[0], &directive.args[0])?
                    .try_into()
                    .map_err(|_| at(&directive.args[0], "window size exceeds 2147483647 bytes"))?;
                if !(65_535..=2_147_483_647).contains(&size) {
                    return Err(at(
                        &directive.args[0],
                        format!(
                            "{} must be between 65535 and 2147483647 bytes",
                            directive.name.text
                        ),
                    ));
                }
                match directive.name.text.as_str() {
                    "h2_initial_stream_window_size" => {
                        self.config.h2_initial_stream_window_size = Some(size);
                    }
                    "h2_initial_connection_window_size" => {
                        self.config.h2_initial_connection_window_size = Some(size);
                    }
                    "h2c_initial_stream_window_size" => {
                        self.config.h2c_initial_stream_window_size = size;
                    }
                    "h2c_initial_connection_window_size" => {
                        self.config.h2c_initial_connection_window_size = size;
                    }
                    _ => unreachable!(),
                }
            }
            "h2_stream_window_limit" | "client_body_buffer_size" => {
                no_children(directive)?;
                one_arg(directive)?;
                let size: u32 = parse_size_bytes(args[0], &directive.args[0])?
                    .try_into()
                    .map_err(|_| {
                        at(
                            &directive.args[0],
                            "h2_stream_window_limit exceeds 134217728 bytes",
                        )
                    })?;
                if !(65_536..=134_217_728).contains(&size) {
                    return Err(at(
                        &directive.args[0],
                        format!(
                            "{} must be between 65536 and 134217728 bytes",
                            directive.name.text
                        ),
                    ));
                }
                self.config.h2_stream_window_limit = Some(size);
            }
            "upgrade_binary" => {
                no_children(directive)?;
                one_arg(directive)?;
                if args[0].is_empty() {
                    return Err(at(&directive.args[0], "upgrade_binary must not be empty"));
                }
                self.config.upgrade_binary = Some(resolve_source_path(&directive.args[0]));
            }
            "freebind" => {
                no_children(directive)?;
                one_arg(directive)?;
                self.config.freebind = parse_on_off(args[0], &directive.args[0])?;
            }
            "h2_max_frame_size" => {
                no_children(directive)?;
                one_arg(directive)?;
                let size: u32 = parse_number(args[0], &directive.args[0])?;
                if !(16_384..=16_777_215).contains(&size) {
                    return Err(at(
                        &directive.args[0],
                        "h2_max_frame_size must be between 16384 and 16777215 bytes",
                    ));
                }
                self.config.h2_max_frame_size = Some(size);
            }
            "trusted_proxies" => {
                no_children(directive)?;
                let entries = match args.as_slice() {
                    ["static", rest @ ..] => rest,
                    rest => rest,
                };
                if entries.is_empty() {
                    return Err(at(
                        &directive.name,
                        "trusted_proxies expects at least one IP, CIDR, cloudflare, or private_ranges",
                    ));
                }
                self.config
                    .trusted_proxies
                    .extend(entries.iter().map(|entry| (*entry).to_owned()));
            }
            "trusted_proxies_file" => {
                no_children(directive)?;
                one_arg(directive)?;
                self.config
                    .trusted_proxies_file
                    .push(resolve_source_path(&directive.args[0]));
            }
            "client_ip_headers" => {
                no_children(directive)?;
                if args.is_empty() {
                    return Err(at(
                        &directive.name,
                        "client_ip_headers expects at least one HTTP header name",
                    ));
                }
                for token in &directive.args {
                    HeaderName::from_bytes(token.text.as_bytes()).map_err(|_| {
                        at(
                            token,
                            format!("invalid client_ip_headers entry {:?}", token.text),
                        )
                    })?;
                    self.config.client_ip_headers.push(token.text.clone());
                }
            }
            "stream_connect_timeout" => {
                no_children(directive)?;
                self.connect_timeout_secs = duration_arg(directive)?;
            }
            "stream_idle_timeout" => {
                no_children(directive)?;
                self.idle_timeout_secs = duration_or_off_arg(directive)?;
            }
            "stream_handshake_timeout" => {
                no_children(directive)?;
                self.handshake_timeout_secs = duration_arg(directive)?;
            }
            "stream_max_handshake_bytes" => {
                no_children(directive)?;
                one_arg(directive)?;
                self.max_handshake_bytes = parse_number(args[0], &directive.args[0])?;
            }
            "dns" | "acme_dns" => {
                let provider = self.apply_dns_provider(directive)?;
                self.config.default_dns_provider = Some(provider);
            }
            "cloudflare" => {
                let settings = cloudflare(directive)?;
                merge_cloudflare(
                    &mut self.config.cloudflare,
                    &mut self.cloudflare_explicit,
                    settings,
                    &directive.name,
                )?;
                self.cloudflare_explicit.global_configured = true;
            }
            "hostup" => {
                let settings = hostup(directive)?;
                merge_hostup(
                    &mut self.config.hostup,
                    &mut self.hostup_explicit,
                    settings,
                    &directive.name,
                )?;
                self.hostup_explicit.global_configured = true;
            }
            "order" => {
                no_children(directive)?;
                let subject = match args.first().copied() {
                    Some("waf" | "coraza_waf") => "waf",
                    Some("rate_limit") => "rate_limit",
                    _ => {
                        return Err(at(
                            &directive.name,
                            "order supports only waf, coraza_waf, or rate_limit directives",
                        ));
                    }
                };
                match args.get(1..) {
                    Some(["first"]) => {
                        self.directive_order.retain(|&entry| entry != subject);
                        self.directive_order.insert(0, subject);
                    }
                    Some(["last"]) => {
                        self.directive_order.retain(|&entry| entry != subject);
                        self.directive_order.push(subject);
                    }
                    Some([rel @ ("before" | "after"), target]) if !target.is_empty() => {
                        let canonical_target = match *target {
                            "waf" | "coraza_waf" => "waf",
                            "rate_limit" => "rate_limit",
                            "access_log" => "access_log",
                            "header" => "header",
                            "rewrite" => "rewrite",
                            "try_files" => "try_files",
                            "handle" | "handle_path" => "handle",
                            "route" => "route",
                            "error" => "error",
                            "respond" => "respond",
                            "s3_decoy" => "s3_decoy",
                            "reverse_proxy" => "reverse_proxy",
                            "file_server" => "file_server",
                            other => {
                                return Err(at(
                                    &directive.args[2],
                                    format!("unsupported order target directive {other:?}"),
                                ));
                            }
                        };
                        if canonical_target != subject {
                            self.directive_order.retain(|&entry| entry != subject);
                            if let Some(pos) = self
                                .directive_order
                                .iter()
                                .position(|&entry| entry == canonical_target)
                            {
                                let insert_at = if *rel == "before" { pos } else { pos + 1 };
                                self.directive_order.insert(insert_at, subject);
                            }
                        }
                    }
                    _ => {
                        return Err(at(
                            &directive.name,
                            "order expects: order <directive> (first | last | before <other> | after <other>)",
                        ));
                    }
                }
            }
            "servers" => {
                if !args.is_empty() || !directive.has_block {
                    return Err(at(
                        &directive.name,
                        "servers requires a block and does not accept arguments",
                    ));
                }
                for option in &directive.children {
                    match option.name.text.as_str() {
                        "trusted_proxies" | "trusted_proxies_file" | "client_ip_headers" => {
                            self.global(option)?;
                        }
                        other => {
                            return Err(at(
                                &option.name,
                                format!(
                                    "unsupported servers option {other:?}; expected trusted_proxies, trusted_proxies_file, or client_ip_headers"
                                ),
                            ));
                        }
                    }
                }
            }
            "layer4" => {
                if !args.is_empty() || !directive.has_block {
                    return Err(at(
                        &directive.name,
                        "layer4 requires a block and does not accept arguments",
                    ));
                }
                for listener in &directive.children {
                    self.layer4_listener(listener)?;
                }
            }
            option => {
                return Err(at(
                    &directive.name,
                    format!("unsupported global option {option:?}"),
                ));
            }
        }
        Ok(())
    }

    fn site(&mut self, directive: &Directive) -> Result<()> {
        if !directive.has_block {
            return Err(at(&directive.name, "site block requires braces '{ ... }'"));
        }
        let mut parsed = Vec::new();
        for token in std::iter::once(&directive.name).chain(&directive.args) {
            for address in token.text.split(',').filter(|address| !address.is_empty()) {
                parsed.push(site_address(
                    address,
                    token,
                    self.automatic_https,
                    self.default_http_port,
                    self.default_https_port,
                )?);
            }
        }
        if parsed.is_empty() {
            return Err(at(&directive.name, "site block requires an address"));
        }
        #[derive(Clone, Debug, PartialEq, Eq)]
        enum SiteBind {
            Ip(IpAddr),
            Unix { path: PathBuf, mode: Option<u32> },
        }

        let mut bind: Option<SiteBind> = None;
        for child in directive
            .children
            .iter()
            .filter(|child| child.name.text == "bind")
        {
            no_children(child)?;
            one_arg(child)?;
            let arg_tok = &child.args[0];
            let parsed_bind = if let Some(res) = crate::config::parse_unix_bind_spec(&arg_tok.text)
            {
                let (mut path, mode) = res.map_err(|err| at(arg_tok, err))?;
                if !path.is_absolute()
                    && let Some(parent) = arg_tok.source.as_deref().and_then(|s| s.parent())
                    && !parent.as_os_str().is_empty()
                {
                    path = parent.join(path);
                }
                SiteBind::Unix { path, mode }
            } else {
                SiteBind::Ip(parse_ip(&arg_tok.text, arg_tok)?)
            };
            if bind
                .replace(parsed_bind.clone())
                .is_some_and(|previous| previous != parsed_bind)
            {
                return Err(at(&child.name, "conflicting bind addresses in site block"));
            }
        }
        type SiteGroupKey = (bool, bool, Option<u16>, Option<(PathBuf, Option<u32>)>);
        let mut groups = BTreeMap::<SiteGroupKey, Vec<String>>::new();
        for address in parsed {
            groups
                .entry((
                    address.tls,
                    address.explicit_http,
                    address.port,
                    address.unix_bind,
                ))
                .or_default()
                .push(address.host);
        }
        let block_has_non_http_addr = groups.keys().any(|&(_, exp_http, _, _)| !exp_http);
        for ((tls, explicit_http, port, addr_unix_bind), hosts) in groups {
            let mut site = SiteConfig {
                hosts,
                tls,
                ..SiteConfig::default()
            };
            let has_proxy = directive
                .children
                .iter()
                .any(|child| child.name.text == "reverse_proxy");
            let multiple_handlers = has_proxy
                && directive
                    .children
                    .iter()
                    .filter(|child| {
                        matches!(
                            child.name.text.as_str(),
                            "root" | "file_server" | "reverse_proxy"
                        )
                    })
                    .count()
                    > 1;
            if multiple_handlers || directive.children.iter().any(needs_http_routes) {
                for child in &directive.children {
                    if child.name.text == "tls" && explicit_http && block_has_non_http_addr {
                        continue;
                    }
                    if child.name.text == "tls"
                        || child.name.text == "proxy_protocol"
                        || child.name.text == "xhttp_resumption"
                        || (child.name.text == "s3_decoy"
                            && child.args.first().is_none_or(|t| {
                                matches!(t.text.as_str(), "on" | "off" | "true" | "false")
                            }))
                    {
                        self.site_directive(child, &mut site, &mut false, explicit_http)?;
                    }
                }
                let mut site_root = PathBuf::from(".");
                let mut site_root_set = false;
                for child in directive
                    .children
                    .iter()
                    .filter(|child| child.name.text == "root")
                {
                    route_root(child, &mut site_root, &mut site_root_set)?;
                }
                site.routes = self.http_routes(
                    &directive.children,
                    &BTreeMap::new(),
                    &site_root,
                    false,
                    true,
                )?;
                let matchers = collect_http_matchers(&directive.children, &BTreeMap::new())?;
                for handler in directive
                    .children
                    .iter()
                    .filter(|child| child.name.text == "handle_errors")
                {
                    if !handler.has_block {
                        return Err(at(&handler.name, "handle_errors requires a block"));
                    }
                    let route = ErrorRoute {
                        statuses: handler
                            .args
                            .iter()
                            .map(|status| {
                                if let Some(class) = status
                                    .text
                                    .strip_suffix("xx")
                                    .filter(|part| part.len() == 1)
                                {
                                    return parse_number(class, status);
                                }
                                if status.text.len() != 3 {
                                    return Err(at(
                                        status,
                                        "expected status code or class, e.g. 404 or 5xx",
                                    ));
                                }
                                parse_number(&status.text, status)
                            })
                            .collect::<Result<_>>()?,
                        routes: self.http_routes(
                            &handler.children,
                            &matchers,
                            &site_root,
                            false,
                            false,
                        )?,
                    };
                    route.validate().map_err(|error| at(&handler.name, error))?;
                    site.error_routes.push(route);
                }
            } else {
                let mut file_server = false;
                for child in &directive.children {
                    if child.name.text == "tls" && explicit_http && block_has_non_http_addr {
                        continue;
                    }
                    if child.name.text != "bind" {
                        self.site_directive(child, &mut site, &mut file_server, explicit_http)?;
                    }
                }
                if file_server {
                    site.root.get_or_insert_with(|| PathBuf::from("."));
                } else {
                    site.root = None;
                }
            }
            let (ip_bind, effective_unix_bind) = match (&bind, addr_unix_bind) {
                (Some(SiteBind::Ip(_)), Some(_)) => {
                    return Err(at(
                        &directive.name,
                        "cannot combine a Unix socket site address with a TCP bind address",
                    ));
                }
                (Some(SiteBind::Unix { path, mode }), Some((addr_path, addr_mode))) => {
                    if *path != addr_path
                        || (mode.is_some() && addr_mode.is_some() && *mode != addr_mode)
                    {
                        return Err(at(
                            &directive.name,
                            "conflicting bind addresses in site block",
                        ));
                    }
                    (None, Some((addr_path, mode.or(addr_mode))))
                }
                (Some(SiteBind::Unix { path, mode }), None) => (None, Some((path.clone(), *mode))),
                (None, Some(unix_spec)) => (None, Some(unix_spec)),
                (Some(SiteBind::Ip(ip)), None) => (Some(*ip), None),
                (None, None) => (None, None),
            };
            if let Some((unix_path, unix_mode)) = effective_unix_bind {
                site.unix_listen = Some(unix_path);
                site.unix_mode = unix_mode;
            } else {
                if site.proxy_protocol {
                    return Err(at(
                        &directive.name,
                        "site-level proxy_protocol is only supported on Unix socket sites (bind unix//...); use global proxy_protocol_accept for TCP listeners",
                    ));
                }
                if site.tls {
                    site.listen = Some(SocketAddr::new(
                        ip_bind
                            .or(self.global_https_bind)
                            .unwrap_or(self.default_bind),
                        port.unwrap_or(self.default_https_port),
                    ));
                } else {
                    self.set_port(
                        port.unwrap_or(self.default_http_port),
                        false,
                        &directive.name,
                    )?;
                    self.set_bind(false, ip_bind, &directive.name)?;
                }
            }
            self.config.sites.push(site);
        }
        Ok(())
    }

    fn stream_site(&mut self, directive: &Directive) -> Result<()> {
        if !directive.args.is_empty() {
            return Err(at(
                &directive.name,
                "tcp://, tls://, udp://, and quic:// accept one listener address, not multiple addresses",
            ));
        }
        let address = stream_address(&directive.name)?;
        let is_udp = address.mode.is_udp();
        let listen_ip = address.listen.unwrap_or(self.default_bind);
        let mut handled_routes = Vec::new();
        let mut default_route: Option<StreamRouteConfig> = None;
        let mut settings = StreamConfig {
            listen: SocketAddr::new(listen_ip, address.port_start),
            mode: address.mode.clone(),
            routes: Vec::new(),
            certificates: Vec::new(),
            tls_internal: false,
            tls_on_demand: false,
            tls_acme: false,
            dns_provider: None,
            tls_alpn: Vec::new(),
            connect_timeout_secs: self.connect_timeout_secs,
            idle_timeout_secs: if is_udp {
                crate::config::DEFAULT_UDP_IDLE_TIMEOUT_SECS
            } else {
                self.idle_timeout_secs
            },
            handshake_timeout_secs: self.handshake_timeout_secs,
            max_handshake_bytes: self.max_handshake_bytes,
            max_sessions: crate::config::DEFAULT_UDP_MAX_SESSIONS,
        };
        let mut specified = StreamSettings::default();
        let mut handshake_token: Option<&Token> = None;
        let mut tls_alpn_token: Option<&Token> = None;
        let mut block_tls_alpn: Vec<String> = Vec::new();
        for child in &directive.children {
            let args = strings(&child.args);
            match child.name.text.as_str() {
                "proxy" => {
                    if default_route.is_some() {
                        return Err(at(
                            &child.name,
                            "only one proxy is allowed per stream block",
                        ));
                    }
                    let parsed = layer4_upstreams_for(child, is_udp)?;
                    default_route = Some(StreamRouteConfig {
                        sni: address.sni.clone(),
                        upstreams: parsed.upstreams,
                        proxy_protocol: parsed.proxy_protocol,
                        lb_policy: parsed.lb_policy,
                        fail_duration_secs: parsed.fail_duration_secs,
                        max_fails: parsed.max_fails,
                        health_interval_secs: parsed.health_interval_secs,
                        health_timeout_secs: parsed.health_timeout_secs,
                        health_check_type: parsed.health_check_type,
                        health_tls_sni: parsed.health_tls_sni,
                        health_http_path: parsed.health_http_path,
                        health_rise: parsed.health_rise,
                        health_fall: parsed.health_fall,
                        health_expected_statuses: parsed.health_expected_statuses,
                        bridge_probe: parsed.bridge_probe,
                        ..StreamRouteConfig::default()
                    });
                }
                "handle" => {
                    handled_routes.push(stream_handle_route(child, address.sni.clone(), is_udp)?);
                }
                "bind" => {
                    no_children(child)?;
                    one_arg(child)?;
                    let ip = parse_ip(args[0], &child.args[0])?;
                    if address.listen.is_some_and(|configured| configured != ip) {
                        return Err(at(
                            &child.name,
                            "bind address conflicts with the IP in stream listener address",
                        ));
                    }
                    settings.listen.set_ip(ip);
                }
                "connect_timeout" => {
                    no_children(child)?;
                    if is_udp {
                        return Err(at(
                            &child.name,
                            "connect_timeout is not supported on UDP or QUIC streams",
                        ));
                    }
                    settings.connect_timeout_secs = duration_arg(child)?;
                    specified.connect_timeout = true;
                }
                "idle_timeout" => {
                    no_children(child)?;
                    settings.idle_timeout_secs = duration_or_off_arg(child)?;
                    if is_udp && settings.idle_timeout_secs == 0 {
                        return Err(at(
                            &child.args[0],
                            "idle_timeout cannot be 'off' or 0s on UDP and QUIC streams",
                        ));
                    }
                    specified.idle_timeout = true;
                }
                "max_sessions" => {
                    no_children(child)?;
                    one_arg(child)?;
                    if !is_udp {
                        return Err(at(
                            &child.name,
                            "max_sessions is only supported on UDP and QUIC streams",
                        ));
                    }
                    let count: usize = parse_number(args[0], &child.args[0])?;
                    if !(1..=crate::config::MAX_UDP_MAX_SESSIONS).contains(&count) {
                        return Err(at(
                            &child.args[0],
                            format!(
                                "max_sessions must be between 1 and {}",
                                crate::config::MAX_UDP_MAX_SESSIONS
                            ),
                        ));
                    }
                    settings.max_sessions = count;
                    specified.max_sessions = true;
                }
                "handshake_timeout" => {
                    no_children(child)?;
                    if is_udp {
                        return Err(at(
                            &child.name,
                            "handshake_timeout is not supported on UDP or QUIC streams",
                        ));
                    }
                    settings.handshake_timeout_secs = duration_arg(child)?;
                    specified.handshake_timeout = true;
                    handshake_token = Some(&child.name);
                }
                "max_handshake_bytes" => {
                    no_children(child)?;
                    one_arg(child)?;
                    if is_udp {
                        return Err(at(
                            &child.name,
                            "max_handshake_bytes is not supported on UDP or QUIC streams",
                        ));
                    }
                    settings.max_handshake_bytes = parse_number(args[0], &child.args[0])?;
                    specified.max_handshake_bytes = true;
                    handshake_token = Some(&child.name);
                }
                "tls" => {
                    if is_udp {
                        return Err(at(
                            &child.name,
                            "tls termination is not supported on UDP or QUIC streams",
                        ));
                    }
                    self.parse_stream_tls_directive(child, &mut settings, "stream")?;
                }
                "tls_alpn" => {
                    if is_udp {
                        return Err(at(
                            &child.name,
                            "tls_alpn is not supported on UDP or QUIC streams",
                        ));
                    }
                    parse_tls_alpn_args(child, &mut block_tls_alpn)?;
                    tls_alpn_token = Some(&child.name);
                }
                option => {
                    return Err(at(
                        &child.name,
                        format!("unsupported stream directive {option:?}"),
                    ));
                }
            }
        }
        if settings.mode == StreamMode::Tcp
            && let Some(tok) = handshake_token
        {
            return Err(at(
                tok,
                format!(
                    "unsupported stream directive {:?} on plain TCP stream",
                    tok.text
                ),
            ));
        }
        if settings.mode != StreamMode::TlsTerminate
            && let Some(tok) = tls_alpn_token
        {
            return Err(at(
                tok,
                "tls_alpn requires tls <cert_file> <key_file>, tls internal, or tls acme on a stream block",
            ));
        }
        let mut routes = handled_routes;
        if let Some(fallback) = default_route {
            routes.push(fallback);
        }
        if routes.is_empty() {
            return Err(at(&directive.name, "stream block requires proxy"));
        }
        if settings.mode == StreamMode::TlsTerminate {
            for route in &mut routes {
                if route.sni.is_none() {
                    route.sni = Some("*".to_owned());
                }
                if !block_tls_alpn.is_empty() {
                    route.tls_alpn = block_tls_alpn.clone();
                }
            }
        }
        settings.routes = routes;
        let bind_ip = settings.listen.ip();
        let expanded = crate::config::expand_stream_with_port_range(
            settings,
            bind_ip,
            address.port_start,
            address.port_end,
        )
        .map_err(|e| at(&directive.name, e))?;
        for mut port_settings in expanded {
            let port_num = port_settings.listen.port();
            if let Some(index) = self.config.streams.iter().position(|stream| {
                stream.listen == port_settings.listen && stream.mode == port_settings.mode
            }) {
                let stream = &mut self.config.streams[index];
                if port_settings.mode == StreamMode::Tcp {
                    return Err(at(
                        &directive.name,
                        format!("TCP port {port_num} is already configured; use one tcp:// block"),
                    ));
                }
                if port_settings.mode == StreamMode::Udp {
                    return Err(at(
                        &directive.name,
                        format!("UDP port {port_num} is already configured; use one udp:// block"),
                    ));
                }
                let key = (port_settings.listen, port_settings.mode.clone());
                let previous = self.stream_settings.entry(key).or_default();
                merge_stream_settings(
                    stream,
                    &port_settings,
                    previous,
                    &specified,
                    &directive.name,
                )?;
                let mut port_routes = std::mem::take(&mut port_settings.routes);
                if !port_settings.mode.is_udp() {
                    merge_stream_tls_options(stream, &port_settings, &mut port_routes);
                }
                let proto_label = if port_settings.mode == StreamMode::QuicPassthrough {
                    "QUIC"
                } else {
                    "TLS"
                };
                for route in &port_routes {
                    if !route.has_ip_filter()
                        && let Some(sni) = &route.sni
                    {
                        let normalized = sni.trim_end_matches('.').to_ascii_lowercase();
                        if stream.routes.iter().any(|existing| {
                            !existing.has_ip_filter()
                                && existing.sni.as_deref().is_some_and(|current| {
                                    current
                                        .trim_end_matches('.')
                                        .eq_ignore_ascii_case(&normalized)
                                })
                        }) {
                            return Err(at(
                                &directive.name,
                                format!(
                                    "duplicate {proto_label} SNI route {normalized} on port {port_num}; use one block per SNI"
                                ),
                            ));
                        }
                    }
                }
                stream.routes.extend(port_routes);
            } else {
                if matches!(
                    port_settings.mode,
                    StreamMode::TlsPassthrough
                        | StreamMode::TlsTerminate
                        | StreamMode::QuicPassthrough
                ) {
                    let key = (port_settings.listen, port_settings.mode.clone());
                    self.stream_settings.insert(key, specified);
                }
                self.config.streams.push(port_settings);
            }
        }
        Ok(())
    }

    fn http_routes(
        &mut self,
        directives: &[Directive],
        matchers: &BTreeMap<String, RequestMatcher>,
        inherited_root: &std::path::Path,
        ordered: bool,
        top: bool,
    ) -> Result<Vec<HttpRoute>> {
        let local_matchers = collect_http_matchers(directives, matchers)?;
        let matchers = &local_matchers;
        let mut root = inherited_root.to_owned();
        let mut root_set = false;
        if !ordered {
            for directive in directives.iter().filter(|d| d.name.text == "root") {
                route_root(directive, &mut root, &mut root_set)?;
            }
        }
        let mut routes = Vec::new();
        for directive in directives {
            let name = directive.name.text.as_str();
            if name.starts_with('@')
                || top
                    && (matches!(
                        name,
                        "tls" | "bind" | "proxy_protocol" | "handle_errors" | "xhttp_resumption"
                    ) || (name == "s3_decoy"
                        && directive.args.first().is_none_or(|t| {
                            matches!(t.text.as_str(), "on" | "off" | "true" | "false")
                        })))
            {
                continue;
            }
            if name == "root" {
                if ordered {
                    route_root(directive, &mut root, &mut root_set)?;
                }
                continue;
            }
            let (matcher, args) = take_matcher(directive, matchers)?;
            let action = match name {
                "handle" | "handle_path" | "route" => {
                    if !args.is_empty() || !directive.has_block {
                        return Err(at(
                            &directive.name,
                            "expected optional matcher followed by a block",
                        ));
                    }
                    let nested = self.http_routes(
                        &directive.children,
                        matchers,
                        &root,
                        name == "route",
                        false,
                    )?;
                    if name == "route" {
                        HttpAction::Route { routes: nested }
                    } else {
                        let strip_prefix = if name == "handle_path" {
                            let first = directive.args.first().map(|token| token.text.as_str());
                            match (first, matcher.paths.as_slice()) {
                                (Some(first), [path]) if first.starts_with('/') => Some(
                                    path.strip_suffix("/*")
                                        .or_else(|| path.strip_suffix('*'))
                                        .unwrap_or(path)
                                        .to_owned(),
                                ),
                                _ => {
                                    return Err(at(
                                        &directive.name,
                                        "handle_path requires an inline path matcher",
                                    ));
                                }
                            }
                        } else {
                            None
                        };
                        HttpAction::Handle {
                            routes: nested,
                            strip_prefix,
                        }
                    }
                }
                "rewrite" => {
                    no_children(directive)?;
                    let [target] = args else {
                        return Err(at(&directive.name, "rewrite expects one target"));
                    };
                    HttpAction::Rewrite {
                        to: target.text.clone(),
                    }
                }
                "waf" | "coraza_waf" => {
                    if !args.is_empty() || !directive.has_block {
                        return Err(at(
                            &directive.name,
                            format!(
                                "{} accepts an optional matcher followed by a block",
                                directive.name.text
                            ),
                        ));
                    }
                    let cfg = if name == "waf" {
                        parse_waf_block(directive)?
                    } else {
                        parse_coraza_waf_block(directive)?
                    };
                    HttpAction::Waf(cfg)
                }
                "rate_limit" => {
                    if directive.has_block {
                        if !args.is_empty() {
                            return Err(at(
                                &directive.name,
                                "rate_limit block accepts an optional matcher and no inline limit arguments",
                            ));
                        }
                        HttpAction::RateLimit(parse_rate_limit_block(directive)?)
                    } else {
                        let [requests_tok, window_tok] = args else {
                            return Err(at(
                                &directive.name,
                                "rate_limit expects [<matcher>] <requests> <window> or a block",
                            ));
                        };
                        let requests: u32 = parse_number(&requests_tok.text, requests_tok)?;
                        let duration = parse_duration(&window_tok.text)
                            .map_err(|message| at(window_tok, message))?;
                        if duration.subsec_nanos() != 0 {
                            return Err(at(
                                window_tok,
                                "rate_limit window requires a whole number of seconds",
                            ));
                        }
                        HttpAction::RateLimit(RateLimitConfig::simple(requests, duration.as_secs()))
                    }
                }
                "try_files" => {
                    let policy = match directive.children.as_slice() {
                        [] => TryFilesPolicy::FirstExist,
                        [child] if child.name.text == "policy" => {
                            no_children(child)?;
                            one_arg(child)?;
                            match child.args[0].text.as_str() {
                                "first_exist" => TryFilesPolicy::FirstExist,
                                "first_exist_fallback" => TryFilesPolicy::FirstExistFallback,
                                "smallest_size" => TryFilesPolicy::SmallestSize,
                                "largest_size" => TryFilesPolicy::LargestSize,
                                "most_recently_modified" => TryFilesPolicy::MostRecentlyModified,
                                _ => {
                                    return Err(at(&child.args[0], "unsupported try_files policy"));
                                }
                            }
                        }
                        _ => {
                            return Err(at(
                                &directive.name,
                                "try_files expects at most one policy option",
                            ));
                        }
                    };
                    let mut paths = args;
                    let mut status = None;
                    if let Some((last, rest)) = paths.split_last()
                        && let Some(code) = last.text.strip_prefix('=')
                    {
                        status = Some(parse_number(code, last)?);
                        paths = rest;
                    }
                    HttpAction::TryFiles {
                        root: root.clone(),
                        paths: paths.iter().map(|t| t.text.clone()).collect(),
                        status,
                        policy,
                    }
                }
                "header" => route_headers(directive, args)?,
                "error" => {
                    no_children(directive)?;
                    let (status, message) = match args {
                        [status]
                            if !status.quoted
                                && status.text.len() == 3
                                && status.text.bytes().all(|byte| byte.is_ascii_digit()) =>
                        {
                            (parse_number(&status.text, status)?, String::new())
                        }
                        [message] => (500, message.text.clone()),
                        [message, status] => {
                            (parse_number(&status.text, status)?, message.text.clone())
                        }
                        _ => {
                            return Err(at(
                                &directive.name,
                                "error expects a message, a status or both",
                            ));
                        }
                    };
                    HttpAction::Error { status, message }
                }
                "access_log" => {
                    no_children(directive)?;
                    if args.len() != 1 {
                        return Err(at(&directive.name, "access_log expects on or off"));
                    }
                    let enabled = match args[0].text.as_str() {
                        "on" => true,
                        "off" => false,
                        other => {
                            return Err(at(
                                &args[0],
                                format!(
                                    "unsupported access_log value {other:?}; expected on or off"
                                ),
                            ));
                        }
                    };
                    HttpAction::AccessLog { enabled }
                }
                "respond" => HttpAction::Respond {
                    response: respond_body(directive, None, args)?,
                },
                "s3_decoy" => {
                    let mut sub = directive.clone();
                    sub.args = args.to_vec();
                    let cfg = parse_s3_decoy(&sub)?;
                    if !cfg.enabled {
                        continue;
                    }
                    HttpAction::S3Decoy(cfg)
                }
                "reverse_proxy" | "file_server" => {
                    let mut handler = SiteConfig::default();
                    let mut directive = directive.clone();
                    directive.args = args.to_vec();
                    self.site_directive(&directive, &mut handler, &mut false, false)?;
                    if name == "reverse_proxy" {
                        HttpAction::ReverseProxy {
                            upstreams: handler.upstreams,
                            proxy: handler.proxy,
                        }
                    } else {
                        HttpAction::FileServer {
                            root: handler.root.unwrap_or_else(|| root.clone()),
                            index: handler.index,
                        }
                    }
                }
                _ => {
                    return Err(at(
                        &directive.name,
                        format!("unsupported HTTP route directive {name:?}"),
                    ));
                }
            };
            let route = HttpRoute { matcher, action };
            crate::routes::validate_routes(std::slice::from_ref(&route), 0)
                .map_err(|error| at(&directive.name, error))?;
            routes.push(route);
        }
        if !ordered {
            routes.sort_by(|a, b| {
                self.route_order(&a.action)
                    .cmp(&self.route_order(&b.action))
            });
            let mut start = 0;
            while start < routes.len() {
                let order = self.route_order(&routes[start].action);
                let end = start
                    + routes[start..]
                        .iter()
                        .take_while(|route| self.route_order(&route.action) == order)
                        .count();
                let group = &mut routes[start..end];
                group.sort_by_key(|route| matcher_order(&route.matcher).0 == 2);
                let single_slots: Vec<usize> = group
                    .iter()
                    .enumerate()
                    .filter_map(|(idx, route)| {
                        (matcher_order(&route.matcher).0 == 0).then_some(idx)
                    })
                    .collect();
                if single_slots.len() > 1 {
                    let mut single_order = single_slots.clone();
                    single_order.sort_by(|&a, &b| {
                        matcher_order(&group[b].matcher)
                            .1
                            .cmp(&matcher_order(&group[a].matcher).1)
                            .then_with(|| group[a].matcher.paths[0].cmp(&group[b].matcher.paths[0]))
                    });
                    let mut extracted: BTreeMap<usize, HttpRoute> = BTreeMap::new();
                    let snapshot: Vec<HttpRoute> =
                        single_order.iter().map(|&idx| group[idx].clone()).collect();
                    for (slot, route) in single_slots.into_iter().zip(snapshot) {
                        extracted.insert(slot, route);
                    }
                    for (slot, route) in extracted {
                        group[slot] = route;
                    }
                }
                // Ensure multi-path matchers (e.g. `@exact_two { path /api/a /api/b }`) are not
                // shadowed by an earlier, less-specific wildcard single-path route (e.g. `/api/*`).
                for j in 1..group.len() {
                    if group[j].matcher.paths.len() <= 1 {
                        continue;
                    }
                    let multi_spec = multi_path_specificity(&group[j].matcher);
                    if let Some(shadow_idx) = (0..j).find(|&i| {
                        group[i].matcher.paths.len() == 1
                            && wildcard_shadows_any(
                                &group[i].matcher.paths[0],
                                &group[j].matcher.paths,
                            )
                            && matcher_order(&group[i].matcher).1 < multi_spec
                    }) {
                        let route = group[j].clone();
                        group[shadow_idx..=j].rotate_right(1);
                        group[shadow_idx] = route;
                    }
                }
                start = end;
            }
        }
        Ok(routes)
    }

    fn site_directive(
        &mut self,
        directive: &Directive,
        site: &mut SiteConfig,
        file_server: &mut bool,
        explicit_http: bool,
    ) -> Result<()> {
        let args = strings(&directive.args);
        match directive.name.text.as_str() {
            "root" => {
                no_children(directive)?;
                let path_tok = match args.as_slice() {
                    [_] => &directive.args[0],
                    ["*", _] => &directive.args[1],
                    _ => {
                        return Err(at(
                            &directive.name,
                            "root expects a path; request matchers are not supported",
                        ));
                    }
                };
                set_root(site, resolve_root_path(path_tok), &directive.name)?;
            }
            "file_server" => {
                if !args.is_empty() && args != ["*"] {
                    return Err(at(
                        &directive.name,
                        "file_server supports no matcher or *, but not paths, browse or other matchers",
                    ));
                }
                *file_server = true;
                for child in &directive.children {
                    let child_args = strings(&child.args);
                    match child.name.text.as_str() {
                        "root" => {
                            one_arg(child)?;
                            set_root(site, resolve_root_path(&child.args[0]), &child.name)?;
                        }
                        "index" => {
                            if child_args.is_empty() || !child.children.is_empty() {
                                return Err(at(
                                    &child.name,
                                    "file_server index expects filenames and no block",
                                ));
                            }
                            site.index =
                                child_args.iter().map(|value| (*value).to_owned()).collect();
                        }
                        option => {
                            return Err(at(
                                &child.name,
                                format!("unsupported file_server option {option:?}"),
                            ));
                        }
                    }
                }
            }
            "reverse_proxy" => {
                let mut upstreams = Vec::new();
                let mut transport_seen = false;
                let mut transport_h2c = false;
                let mut transport_allow_https_h2 = false;
                let mut max_streams_seen = false;
                for upstream in args.iter().skip(usize::from(args.first() == Some(&"*"))) {
                    if upstream.starts_with('/') || upstream.starts_with('@') {
                        return Err(at(
                            &directive.name,
                            "reverse_proxy request matchers are not supported",
                        ));
                    }
                    upstreams.extend(http_upstreams(upstream, &directive.name)?);
                }
                for child in &directive.children {
                    let child_args = strings(&child.args);
                    match child.name.text.as_str() {
                        "to" | "upstream" => {
                            if child_args.is_empty() || child.has_block {
                                return Err(at(
                                    &child.name,
                                    "nested upstream options are not supported by HTTP reverse_proxy",
                                ));
                            }
                            for upstream in child_args {
                                upstreams.extend(http_upstreams(upstream, &child.name)?);
                            }
                        }
                        "transport" => {
                            if transport_seen {
                                return Err(at(
                                    &child.name,
                                    "duplicate transport block in reverse_proxy",
                                ));
                            }
                            transport_seen = true;
                            if child_args != ["http"]
                                || !child.has_block
                                || child.children.is_empty()
                            {
                                return Err(at(
                                    &child.name,
                                    "transport expects 'transport http { ... }' with versions or max_streams_per_conn",
                                ));
                            }
                            for opt in &child.children {
                                let opt_args = strings(&opt.args);
                                match opt.name.text.as_str() {
                                    "versions" => {
                                        no_children(opt)?;
                                        match opt_args.as_slice() {
                                            ["h2c"] => {
                                                transport_h2c = true;
                                            }
                                            ["h2c", "2"] | ["2", "h2c"] => {
                                                transport_h2c = true;
                                                transport_allow_https_h2 = true;
                                            }
                                            _ => {
                                                return Err(at(
                                                    &opt.name,
                                                    "transport http versions only supports h2c (or h2c 2)",
                                                ));
                                            }
                                        }
                                    }
                                    "max_streams_per_conn" => {
                                        if max_streams_seen {
                                            return Err(at(
                                                &opt.name,
                                                "duplicate max_streams_per_conn in reverse_proxy",
                                            ));
                                        }
                                        site.proxy.h2c_max_streams_per_conn =
                                            parse_max_streams_per_conn(opt)?;
                                        max_streams_seen = true;
                                    }
                                    "tls_insecure_skip_verify" => {
                                        no_children(opt)?;
                                        site.proxy.tls_insecure_skip_verify =
                                            parse_optional_bool_flag(opt)?;
                                    }
                                    "tls_trusted_ca_certs" => {
                                        no_children(opt)?;
                                        one_arg(opt)?;
                                        site.proxy.tls_trusted_ca_certs =
                                            Some(resolve_source_path(&opt.args[0]));
                                    }
                                    "tls_server_name" => {
                                        no_children(opt)?;
                                        one_arg(opt)?;
                                        site.proxy.tls_server_name = Some(opt_args[0].to_owned());
                                    }
                                    "h2c_retry_stale_get" => {
                                        no_children(opt)?;
                                        one_arg(opt)?;
                                        site.proxy.h2c_retry_stale_get =
                                            Some(parse_on_off(opt_args[0], &opt.args[0])?);
                                    }
                                    other => {
                                        return Err(at(
                                            &opt.name,
                                            format!("unsupported transport http option {other:?}"),
                                        ));
                                    }
                                }
                            }
                        }
                        "http1_pool" => {
                            no_children(child)?;
                            one_arg(child)?;
                            site.proxy.http1_pool = match child_args[0] {
                                "on" => true,
                                "off" => false,
                                _ => {
                                    return Err(at(&child.args[0], "http1_pool expects on or off"));
                                }
                            };
                        }
                        "max_streams_per_conn" => {
                            if max_streams_seen {
                                return Err(at(
                                    &child.name,
                                    "duplicate max_streams_per_conn in reverse_proxy",
                                ));
                            }
                            site.proxy.h2c_max_streams_per_conn =
                                parse_max_streams_per_conn(child)?;
                            max_streams_seen = true;
                        }
                        "tls_insecure_skip_verify" => {
                            no_children(child)?;
                            site.proxy.tls_insecure_skip_verify = parse_optional_bool_flag(child)?;
                        }
                        "tls_trusted_ca_certs" => {
                            no_children(child)?;
                            one_arg(child)?;
                            site.proxy.tls_trusted_ca_certs =
                                Some(resolve_source_path(&child.args[0]));
                        }
                        "tls_server_name" => {
                            no_children(child)?;
                            one_arg(child)?;
                            site.proxy.tls_server_name = Some(child_args[0].to_owned());
                        }
                        "h2c_retry_stale_get" => {
                            no_children(child)?;
                            one_arg(child)?;
                            site.proxy.h2c_retry_stale_get =
                                Some(parse_on_off(child_args[0], &child.args[0])?);
                        }
                        "lb_policy" => {
                            no_children(child)?;
                            one_arg(child)?;
                            site.proxy.lb_policy = match child_args[0] {
                                "round_robin" => ProxyPolicy::RoundRobin,
                                "first" => ProxyPolicy::First,
                                other => {
                                    return Err(at(
                                        &child.name,
                                        format!("unsupported HTTP load-balancing policy {other:?}"),
                                    ));
                                }
                            };
                        }
                        "lb_retries" => {
                            no_children(child)?;
                            one_arg(child)?;
                            site.proxy.lb_retries = parse_number(child_args[0], &child.args[0])?;
                        }
                        "connect_timeout" => {
                            no_children(child)?;
                            let timeout = duration_arg(child)?;
                            if site.proxy.connect_timeout_secs.replace(timeout).is_some() {
                                return Err(at(&child.name, "duplicate reverse_proxy timeout"));
                            }
                        }
                        "response_header_timeout" | "stream_idle_timeout" => {
                            no_children(child)?;
                            let timeout = duration_or_off_arg(child)?;
                            let slot = if child.name.text == "response_header_timeout" {
                                &mut site.proxy.response_header_timeout_secs
                            } else {
                                &mut site.proxy.stream_idle_timeout_secs
                            };
                            if slot.replace(timeout).is_some() {
                                return Err(at(&child.name, "duplicate reverse_proxy timeout"));
                            }
                        }
                        "flush_interval" => {
                            no_children(child)?;
                            one_arg(child)?;
                            match child_args[0] {
                                "-1" | "0" | "0s" => {}
                                _ => {
                                    return Err(at(
                                        &child.args[0],
                                        "flush_interval only supports -1 or 0 (Raddy always streams responses without buffering)",
                                    ));
                                }
                            }
                        }
                        "health_uri" => {
                            no_children(child)?;
                            one_arg(child)?;
                            site.proxy.health_uri = Some(child_args[0].to_owned());
                        }
                        "health_interval" => {
                            no_children(child)?;
                            site.proxy.health_interval_secs = Some(duration_arg(child)?);
                        }
                        "health_timeout" => {
                            no_children(child)?;
                            site.proxy.health_timeout_secs = Some(duration_arg(child)?);
                        }
                        "fail_duration" => {
                            no_children(child)?;
                            let secs = duration_or_off_arg(child)?;
                            if site.proxy.fail_duration_secs.replace(secs).is_some() {
                                return Err(at(&child.name, "duplicate fail_duration"));
                            }
                        }
                        "proxy_protocol" => {
                            set_proxy_protocol(child, &mut site.proxy.proxy_protocol)?
                        }
                        "core_health" => {
                            site.proxy.core_health = parse_core_health(child)?;
                        }
                        "header_up" | "header_down" => {
                            no_children(child)?;
                            let (name, value) = match child_args.as_slice() {
                                [name] => (*name, None),
                                [name, value] => (*name, Some((*value).to_owned())),
                                _ => {
                                    return Err(at(
                                        &child.name,
                                        "proxy header expects a name and an optional literal value",
                                    ));
                                }
                            };
                            let header = ProxyHeader {
                                name: name.to_owned(),
                                value,
                            };
                            let upstream = child.name.text == "header_up";
                            header
                                .validate(upstream)
                                .map_err(|error| at(&child.name, error))?;
                            if upstream {
                                site.proxy.header_up.push(header);
                            } else {
                                site.proxy.header_down.push(header);
                            }
                        }
                        option => {
                            return Err(at(
                                &child.name,
                                format!("unsupported reverse_proxy option {option:?}"),
                            ));
                        }
                    }
                }
                if transport_h2c {
                    for upstream in &mut upstreams {
                        *upstream = convert_upstream_to_h2c(
                            upstream,
                            transport_allow_https_h2,
                            &directive.name,
                        )?;
                    }
                }
                site.upstreams.extend(upstreams);
                if site.upstreams.is_empty() {
                    return Err(at(&directive.name, "reverse_proxy requires an upstream"));
                }
                site.proxy
                    .validate()
                    .map_err(|error| at(&directive.name, error))?;
            }
            "respond" => site.responses.push(respond(directive)?),
            "s3_decoy" => site.s3_decoy = parse_s3_decoy(directive)?,
            "xhttp_resumption" => {
                site.xhttp_resumption = Some(parse_xhttp_resumption(directive)?);
            }
            "header" => {
                if !args.is_empty() && !directive.children.is_empty() {
                    return Err(at(
                        &directive.name,
                        "header cannot mix arguments and a block",
                    ));
                }
                if directive.children.is_empty() {
                    response_header(site, &directive.name, &args)?;
                } else {
                    for child in &directive.children {
                        let values = std::iter::once(child.name.text.as_str())
                            .chain(strings(&child.args))
                            .collect::<Vec<_>>();
                        response_header(site, &child.name, &values)?;
                    }
                }
            }
            "access_log" => {
                no_children(directive)?;
                one_arg(directive)?;
                site.access_log = Some(match args[0] {
                    "on" => true,
                    "off" => false,
                    other => {
                        return Err(at(
                            &directive.args[0],
                            format!("unsupported access_log value {other:?}; expected on or off"),
                        ));
                    }
                });
            }
            "proxy_protocol" => {
                no_children(directive)?;
                site.proxy_protocol = match args.as_slice() {
                    [] | ["on" | "true" | "v1" | "v2"] => true,
                    ["off" | "false"] => false,
                    [other] => {
                        return Err(at(
                            &directive.args[0],
                            format!(
                                "unsupported proxy_protocol value {other:?}; expected on, off, v1, v2, or no argument"
                            ),
                        ));
                    }
                    _ => {
                        return Err(at(
                            &directive.name,
                            "proxy_protocol expects at most one argument (on, off, v1, or v2)",
                        ));
                    }
                };
            }
            "tls" => {
                let is_off = args.as_slice() == ["off"] && directive.children.is_empty();
                if !is_off && explicit_http {
                    return Err(at(
                        &directive.name,
                        "cannot configure tls on an explicit http:// site",
                    ));
                }
                let mut saw_acme_option = false;
                match args.as_slice() {
                    [] if !directive.children.is_empty() => {
                        site.tls = true;
                    }
                    ["off"] if directive.children.is_empty() => {
                        if site.tls_internal
                            || site.has_configured_certificates()
                            || site.dns_provider.is_some()
                        {
                            return Err(at(
                                &directive.name,
                                "tls off cannot be combined with other tls directives in the same site",
                            ));
                        }
                        site.tls = false;
                    }
                    ["internal"] => {
                        site.tls = true;
                        site.tls_internal = true;
                    }
                    ["force_automate"] if directive.children.is_empty() => {
                        site.tls = true;
                        saw_acme_option = true;
                    }
                    [email]
                        if directive.children.is_empty()
                            && email.contains('@')
                            && !email.contains('/')
                            && !email.contains('\\') =>
                    {
                        site.tls = true;
                        saw_acme_option = true;
                        set_email(&mut self.config, email, &directive.args[0])?;
                    }
                    [_certificate, _key] => {
                        site.tls = true;
                        let cert = resolve_source_path(&directive.args[0]);
                        let key = resolve_source_path(&directive.args[1]);
                        if site.certificate_file.is_none() && site.certificates.is_empty() {
                            site.certificate_file = Some(cert);
                            site.private_key_file = Some(key);
                        } else if site
                            .configured_certificates()
                            .into_iter()
                            .all(|(c, k)| c != cert.as_path() || k != key.as_path())
                        {
                            site.certificates.push(crate::config::CertificateFilePair {
                                certificate_file: cert,
                                private_key_file: key,
                            });
                        }
                    }
                    _ => {
                        return Err(at(
                            &directive.name,
                            "tls expects internal, an email, certificate and key, or a supported block",
                        ));
                    }
                }
                for child in &directive.children {
                    match child.name.text.as_str() {
                        "internal" => {
                            no_children(child)?;
                            if !child.args.is_empty() {
                                return Err(at(&child.name, "internal takes no arguments"));
                            }
                            site.tls_internal = true;
                        }
                        "issuer" => {
                            no_children(child)?;
                            one_arg(child)?;
                            match strings(&child.args)[0] {
                                "internal" => site.tls_internal = true,
                                other => {
                                    return Err(at(
                                        &child.args[0],
                                        format!(
                                            "unsupported tls issuer {other:?}; expected internal"
                                        ),
                                    ));
                                }
                            }
                        }
                        "on_demand" => {
                            no_children(child)?;
                            if !child.args.is_empty() {
                                return Err(at(&child.name, "on_demand takes no arguments"));
                            }
                            site.tls_on_demand = true;
                        }
                        "dns" => {
                            saw_acme_option = true;
                            let provider = self.apply_dns_provider(child)?;
                            if site
                                .dns_provider
                                .replace(provider)
                                .is_some_and(|prev| prev != provider)
                            {
                                return Err(at(
                                    &child.name,
                                    "conflicting DNS providers in one tls block",
                                ));
                            }
                        }
                        "email" => {
                            saw_acme_option = true;
                            no_children(child)?;
                            one_arg(child)?;
                            set_email(&mut self.config, strings(&child.args)[0], &child.args[0])?;
                        }
                        "ca" => {
                            saw_acme_option = true;
                            no_children(child)?;
                            one_arg(child)?;
                            let ca = strings(&child.args)[0];
                            if self.config.acme_ca != Config::default().acme_ca
                                && self.config.acme_ca != ca
                            {
                                return Err(at(&child.name, "all sites must use the same ACME CA"));
                            }
                            self.config.acme_ca = ca.to_owned();
                        }
                        "protocols"
                            if strings(&child.args) == ["tls1.2", "tls1.3"]
                                && child.children.is_empty() => {}
                        option => {
                            return Err(at(
                                &child.name,
                                format!("unsupported tls option {option:?}"),
                            ));
                        }
                    }
                }
                if site.tls_on_demand && !site.tls_internal {
                    return Err(at(&directive.name, "on_demand requires tls internal"));
                }
                if site.tls_internal
                    && (site.has_configured_certificates()
                        || site.dns_provider.is_some()
                        || saw_acme_option)
                {
                    return Err(at(
                        &directive.name,
                        "tls internal cannot be combined with ACME or static certificate files in the same site",
                    ));
                }
            }
            option => {
                return Err(at(
                    &directive.name,
                    format!("unsupported site directive {option:?}"),
                ));
            }
        }
        Ok(())
    }

    fn apply_dns_provider(&mut self, directive: &Directive) -> Result<DnsChallengeProvider> {
        let args = strings(&directive.args);
        match args.first().copied() {
            Some("cloudflare") => {
                let settings = cloudflare(directive)?;
                merge_cloudflare(
                    &mut self.config.cloudflare,
                    &mut self.cloudflare_explicit,
                    settings,
                    &directive.name,
                )?;
                Ok(DnsChallengeProvider::Cloudflare)
            }
            Some("hostup") => {
                let settings = hostup(directive)?;
                merge_hostup(
                    &mut self.config.hostup,
                    &mut self.hostup_explicit,
                    settings,
                    &directive.name,
                )?;
                Ok(DnsChallengeProvider::Hostup)
            }
            _ => Err(at(
                &directive.name,
                "unsupported DNS provider; expected cloudflare or hostup",
            )),
        }
    }

    fn set_bind(&mut self, https: bool, requested: Option<IpAddr>, token: &Token) -> Result<()> {
        let (address, previous, global) = if https {
            (
                &mut self.config.https_addr,
                &mut self.https_bind,
                self.global_https_bind,
            )
        } else {
            (
                &mut self.config.http_addr,
                &mut self.http_bind,
                self.global_http_bind,
            )
        };
        let ip = requested.or(global).unwrap_or(self.default_bind);
        if previous.or(global).is_some_and(|previous| previous != ip) {
            return Err(at(
                token,
                format!(
                    "conflicting bind addresses for the {} listener",
                    if https { "HTTPS" } else { "HTTP" }
                ),
            ));
        }
        *previous = Some(ip);
        address.set_ip(ip);
        Ok(())
    }

    fn set_port(&mut self, port: u16, https: bool, token: &Token) -> Result<()> {
        let (address, explicit) = if https {
            (&mut self.config.https_addr, &mut self.https_port_explicit)
        } else {
            (&mut self.config.http_addr, &mut self.http_port_explicit)
        };
        if *explicit && address.port() != port {
            return Err(at(
                token,
                format!(
                    "one Raddy listener cannot serve multiple {} ports",
                    if https { "HTTPS" } else { "HTTP" }
                ),
            ));
        }
        address.set_port(port);
        *explicit = true;
        Ok(())
    }

    fn layer4_listener(&mut self, directive: &Directive) -> Result<()> {
        if !directive.args.is_empty() {
            return Err(at(&directive.name, "layer4 listener takes one address"));
        }
        let (is_udp, explicit_ip, listen_ip, port_start, port_end) =
            parse_layer4_listen_range(&directive.name.text, self.default_bind, &directive.name)?;
        let mut stream = StreamConfig {
            listen: SocketAddr::new(listen_ip, port_start),
            mode: if is_udp {
                StreamMode::Udp
            } else {
                StreamMode::Tcp
            },
            routes: Vec::new(),
            certificates: Vec::new(),
            tls_internal: false,
            tls_on_demand: false,
            tls_acme: false,
            dns_provider: None,
            tls_alpn: Vec::new(),
            connect_timeout_secs: self.connect_timeout_secs,
            idle_timeout_secs: if is_udp {
                crate::config::DEFAULT_UDP_IDLE_TIMEOUT_SECS
            } else {
                self.idle_timeout_secs
            },
            handshake_timeout_secs: self.handshake_timeout_secs,
            max_handshake_bytes: self.max_handshake_bytes,
            max_sessions: crate::config::DEFAULT_UDP_MAX_SESSIONS,
        };
        let mut matchers: BTreeMap<String, Layer4Matcher> = BTreeMap::new();
        let mut specified = StreamSettings::default();
        let mut handshake_token: Option<&Token> = None;
        let mut tls_alpn_token: Option<&Token> = None;
        let mut route_tokens: Vec<&Token> = Vec::new();
        for child in &directive.children {
            let args = strings(&child.args);
            if child.name.text.starts_with('@') {
                if matchers.contains_key(&child.name.text) {
                    return Err(at(&child.name, "duplicate layer4 matcher"));
                }
                let parsed = layer4_matcher(child)?;
                matchers.insert(child.name.text.clone(), parsed);
                continue;
            }
            match child.name.text.as_str() {
                "route" => {
                    let (matcher, proxy) = match args.as_slice() {
                        [] if child.children.len() == 1 => (None, &child.children[0]),
                        [matcher] if child.children.len() == 1 && matcher.starts_with('@') => {
                            (Some(*matcher), &child.children[0])
                        }
                        _ => {
                            return Err(at(
                                &child.name,
                                "route expects an optional @matcher and a block containing proxy",
                            ));
                        }
                    };
                    let proxy_cfg = layer4_upstreams_for(proxy, is_udp)?;
                    if let Some(matcher_name) = matcher {
                        let parsed = matchers.get(matcher_name).ok_or_else(|| {
                            anyhow!(
                                "{}:{}: undefined layer4 matcher {matcher_name}",
                                child.name.line,
                                child.name.column
                            )
                        })?;
                        if !parsed.sni.is_empty() {
                            if is_udp {
                                return Err(at(
                                    &child.name,
                                    "tls matcher cannot be used on a UDP layer4 listener; use quic",
                                ));
                            }
                            if stream.mode != StreamMode::TlsTerminate {
                                stream.mode = StreamMode::TlsPassthrough;
                            }
                            for pattern in &parsed.sni {
                                stream.routes.push(StreamRouteConfig {
                                    sni: Some(pattern.clone()),
                                    upstreams: proxy_cfg.upstreams.clone(),
                                    proxy_protocol: proxy_cfg.proxy_protocol,
                                    remote_ip: parsed.remote_ip.clone(),
                                    remote_ip_file: parsed.remote_ip_file.clone(),
                                    lb_policy: proxy_cfg.lb_policy,
                                    fail_duration_secs: proxy_cfg.fail_duration_secs,
                                    max_fails: proxy_cfg.max_fails,
                                    health_interval_secs: proxy_cfg.health_interval_secs,
                                    health_timeout_secs: proxy_cfg.health_timeout_secs,
                                    health_check_type: proxy_cfg.health_check_type,
                                    health_tls_sni: proxy_cfg.health_tls_sni.clone(),
                                    health_http_path: proxy_cfg.health_http_path.clone(),
                                    health_rise: proxy_cfg.health_rise,
                                    health_fall: proxy_cfg.health_fall,
                                    health_expected_statuses: proxy_cfg
                                        .health_expected_statuses
                                        .clone(),
                                    tls_alpn: Vec::new(),
                                    bridge_probe: proxy_cfg.bridge_probe.clone(),
                                    ..StreamRouteConfig::default()
                                });
                                route_tokens.push(&child.name);
                            }
                        } else if !parsed.quic_sni.is_empty() {
                            if !is_udp {
                                return Err(at(
                                    &child.name,
                                    "quic matcher requires a udp/ or udp:// layer4 listener",
                                ));
                            }
                            stream.mode = StreamMode::QuicPassthrough;
                            for pattern in &parsed.quic_sni {
                                stream.routes.push(StreamRouteConfig {
                                    sni: Some(pattern.clone()),
                                    upstreams: proxy_cfg.upstreams.clone(),
                                    proxy_protocol: proxy_cfg.proxy_protocol,
                                    remote_ip: parsed.remote_ip.clone(),
                                    remote_ip_file: parsed.remote_ip_file.clone(),
                                    lb_policy: proxy_cfg.lb_policy,
                                    fail_duration_secs: proxy_cfg.fail_duration_secs,
                                    max_fails: proxy_cfg.max_fails,
                                    health_interval_secs: proxy_cfg.health_interval_secs,
                                    health_timeout_secs: proxy_cfg.health_timeout_secs,
                                    health_check_type: proxy_cfg.health_check_type,
                                    health_tls_sni: proxy_cfg.health_tls_sni.clone(),
                                    health_http_path: proxy_cfg.health_http_path.clone(),
                                    health_rise: proxy_cfg.health_rise,
                                    health_fall: proxy_cfg.health_fall,
                                    health_expected_statuses: proxy_cfg
                                        .health_expected_statuses
                                        .clone(),
                                    tls_alpn: Vec::new(),
                                    bridge_probe: proxy_cfg.bridge_probe.clone(),
                                    ..StreamRouteConfig::default()
                                });
                                route_tokens.push(&child.name);
                            }
                        } else {
                            stream.routes.push(StreamRouteConfig {
                                sni: None,
                                upstreams: proxy_cfg.upstreams,
                                proxy_protocol: proxy_cfg.proxy_protocol,
                                remote_ip: parsed.remote_ip.clone(),
                                remote_ip_file: parsed.remote_ip_file.clone(),
                                lb_policy: proxy_cfg.lb_policy,
                                fail_duration_secs: proxy_cfg.fail_duration_secs,
                                max_fails: proxy_cfg.max_fails,
                                health_interval_secs: proxy_cfg.health_interval_secs,
                                health_timeout_secs: proxy_cfg.health_timeout_secs,
                                health_check_type: proxy_cfg.health_check_type,
                                health_tls_sni: proxy_cfg.health_tls_sni,
                                health_http_path: proxy_cfg.health_http_path,
                                health_rise: proxy_cfg.health_rise,
                                health_fall: proxy_cfg.health_fall,
                                health_expected_statuses: proxy_cfg.health_expected_statuses,
                                tls_alpn: Vec::new(),
                                bridge_probe: proxy_cfg.bridge_probe,
                                ..StreamRouteConfig::default()
                            });
                            route_tokens.push(&child.name);
                        }
                    } else {
                        stream.routes.push(StreamRouteConfig {
                            sni: None,
                            upstreams: proxy_cfg.upstreams,
                            proxy_protocol: proxy_cfg.proxy_protocol,
                            lb_policy: proxy_cfg.lb_policy,
                            fail_duration_secs: proxy_cfg.fail_duration_secs,
                            max_fails: proxy_cfg.max_fails,
                            health_interval_secs: proxy_cfg.health_interval_secs,
                            health_timeout_secs: proxy_cfg.health_timeout_secs,
                            health_check_type: proxy_cfg.health_check_type,
                            health_tls_sni: proxy_cfg.health_tls_sni,
                            health_http_path: proxy_cfg.health_http_path,
                            health_rise: proxy_cfg.health_rise,
                            health_fall: proxy_cfg.health_fall,
                            health_expected_statuses: proxy_cfg.health_expected_statuses,
                            bridge_probe: proxy_cfg.bridge_probe,
                            ..StreamRouteConfig::default()
                        });
                        route_tokens.push(&child.name);
                    }
                }
                "connect_timeout" => {
                    no_children(child)?;
                    if is_udp {
                        return Err(at(
                            &child.name,
                            "connect_timeout is not supported on a UDP layer4 listener",
                        ));
                    }
                    stream.connect_timeout_secs = duration_arg(child)?;
                    specified.connect_timeout = true;
                }
                "idle_timeout" => {
                    no_children(child)?;
                    stream.idle_timeout_secs = duration_or_off_arg(child)?;
                    if is_udp && stream.idle_timeout_secs == 0 {
                        return Err(at(
                            &child.args[0],
                            "idle_timeout cannot be 'off' or 0s on UDP and QUIC streams",
                        ));
                    }
                    specified.idle_timeout = true;
                }
                "max_sessions" => {
                    no_children(child)?;
                    one_arg(child)?;
                    if !is_udp {
                        return Err(at(
                            &child.name,
                            "max_sessions is only supported on UDP and QUIC listeners",
                        ));
                    }
                    let count: usize = parse_number(args[0], &child.args[0])?;
                    if !(1..=crate::config::MAX_UDP_MAX_SESSIONS).contains(&count) {
                        return Err(at(
                            &child.args[0],
                            format!(
                                "max_sessions must be between 1 and {}",
                                crate::config::MAX_UDP_MAX_SESSIONS
                            ),
                        ));
                    }
                    stream.max_sessions = count;
                    specified.max_sessions = true;
                }
                "handshake_timeout" => {
                    no_children(child)?;
                    if is_udp {
                        return Err(at(
                            &child.name,
                            "handshake_timeout is not supported on a UDP layer4 listener",
                        ));
                    }
                    stream.handshake_timeout_secs = duration_arg(child)?;
                    specified.handshake_timeout = true;
                    handshake_token = Some(&child.name);
                }
                "max_handshake_bytes" => {
                    no_children(child)?;
                    one_arg(child)?;
                    if is_udp {
                        return Err(at(
                            &child.name,
                            "max_handshake_bytes is not supported on a UDP layer4 listener",
                        ));
                    }
                    stream.max_handshake_bytes = parse_number(args[0], &child.args[0])?;
                    specified.max_handshake_bytes = true;
                    handshake_token = Some(&child.name);
                }
                "tls" => {
                    if is_udp {
                        return Err(at(
                            &child.name,
                            "tls termination is not supported on a UDP layer4 listener",
                        ));
                    }
                    self.parse_stream_tls_directive(child, &mut stream, "layer4")?;
                }
                "tls_alpn" => {
                    if is_udp {
                        return Err(at(
                            &child.name,
                            "tls_alpn is not supported on a UDP layer4 listener",
                        ));
                    }
                    parse_tls_alpn_args(child, &mut stream.tls_alpn)?;
                    tls_alpn_token = Some(&child.name);
                }
                option => {
                    return Err(at(
                        &child.name,
                        format!("unsupported layer4 listener option {option:?}"),
                    ));
                }
            }
        }
        if stream.mode == StreamMode::Tcp
            && let Some(tok) = handshake_token
        {
            return Err(at(
                tok,
                format!(
                    "unsupported layer4 directive {:?} on plain TCP listener",
                    tok.text
                ),
            ));
        }
        if stream.mode != StreamMode::TlsTerminate
            && let Some(tok) = tls_alpn_token
        {
            return Err(at(
                tok,
                "tls_alpn requires tls <cert_file> <key_file>, tls internal, or tls acme on a layer4 listener",
            ));
        }
        let mut fallback_stream: Option<StreamConfig> = None;
        if matches!(
            stream.mode,
            StreamMode::TlsPassthrough | StreamMode::QuicPassthrough
        ) {
            let fallback_mode = if stream.mode == StreamMode::QuicPassthrough {
                StreamMode::Udp
            } else {
                StreamMode::Tcp
            };
            let old_routes = std::mem::take(&mut stream.routes);
            let old_tokens = std::mem::take(&mut route_tokens);
            let mut fallback_routes = Vec::new();
            for (route, tok) in old_routes.into_iter().zip(old_tokens) {
                if route.sni.is_some() {
                    stream.routes.push(route);
                    route_tokens.push(tok);
                } else {
                    fallback_routes.push(route);
                }
            }
            if !fallback_routes.is_empty() {
                let mut fb = stream.clone();
                fb.mode = fallback_mode;
                fb.routes = fallback_routes;
                fallback_stream = Some(fb);
            }
        }
        if matches!(
            stream.mode,
            StreamMode::TlsPassthrough | StreamMode::TlsTerminate | StreamMode::QuicPassthrough
        ) {
            let proto_label = if stream.mode == StreamMode::QuicPassthrough {
                "QUIC"
            } else {
                "TLS"
            };
            let mut seen_unconditional_sni = std::collections::BTreeSet::new();
            for (route, tok) in stream.routes.iter_mut().zip(route_tokens.iter().copied()) {
                if route.sni.is_none() {
                    route.sni = Some("*".to_owned());
                }
                if !route.has_ip_filter()
                    && let Some(sni) = &route.sni
                {
                    let normalized = sni.trim_end_matches('.').to_ascii_lowercase();
                    if !seen_unconditional_sni.insert(normalized.clone()) {
                        return Err(at(
                            tok,
                            format!(
                                "duplicate {proto_label} SNI route {normalized} in layer4 listener"
                            ),
                        ));
                    }
                }
            }
        }
        let mut streams_to_add = vec![stream];
        if let Some(fb) = fallback_stream {
            streams_to_add.push(fb);
        }
        for candidate in streams_to_add {
            let expanded = crate::config::expand_stream_with_port_range(
                candidate, listen_ip, port_start, port_end,
            )
            .map_err(|e| at(&directive.name, e))?;
            for mut port_stream in expanded {
                if let Some(index) = self.config.streams.iter().position(|current| {
                    current.listen == port_stream.listen && current.mode == port_stream.mode
                }) {
                    let current = &mut self.config.streams[index];
                    if current.mode == StreamMode::Tcp {
                        return Err(at(
                            &directive.name,
                            "TCP listener is already configured on this port",
                        ));
                    }
                    if current.mode == StreamMode::Udp {
                        return Err(at(
                            &directive.name,
                            "UDP listener is already configured on this port",
                        ));
                    }
                    let key = (port_stream.listen, port_stream.mode.clone());
                    let previous = self.stream_settings.entry(key).or_default();
                    merge_stream_settings(
                        current,
                        &port_stream,
                        previous,
                        &specified,
                        &directive.name,
                    )?;
                    let proto_label = if port_stream.mode == StreamMode::QuicPassthrough {
                        "QUIC"
                    } else {
                        "TLS"
                    };
                    for (route, tok) in port_stream.routes.iter().zip(route_tokens.iter().copied())
                    {
                        if !route.has_ip_filter()
                            && let Some(sni) = &route.sni
                        {
                            let normalized = sni.trim_end_matches('.').to_ascii_lowercase();
                            if current.routes.iter().any(|existing| {
                                !existing.has_ip_filter()
                                    && existing.sni.as_deref().is_some_and(|existing_sni| {
                                        existing_sni
                                            .trim_end_matches('.')
                                            .eq_ignore_ascii_case(&normalized)
                                    })
                            }) {
                                return Err(at(
                                    tok,
                                    format!(
                                        "duplicate {proto_label} SNI route {normalized} in layer4 listener"
                                    ),
                                ));
                            }
                        }
                    }
                    let mut routes = std::mem::take(&mut port_stream.routes);
                    if !port_stream.mode.is_udp() {
                        merge_stream_tls_options(current, &port_stream, &mut routes);
                    }
                    current.routes.extend(routes);
                } else {
                    if matches!(
                        port_stream.mode,
                        StreamMode::TlsPassthrough
                            | StreamMode::TlsTerminate
                            | StreamMode::QuicPassthrough
                    ) {
                        let key = (port_stream.listen, port_stream.mode.clone());
                        self.stream_settings.insert(key, specified);
                    }
                    let new_idx = self.config.streams.len();
                    self.config.streams.push(port_stream);
                    if !explicit_ip {
                        self.implicit_layer4_binds.push(new_idx);
                    }
                }
            }
        }
        Ok(())
    }

    fn parse_stream_tls_directive(
        &mut self,
        child: &Directive,
        stream: &mut StreamConfig,
        context_label: &str,
    ) -> Result<()> {
        let args = strings(&child.args);
        let mut saw_internal = false;
        let mut saw_acme = false;
        match args.as_slice() {
            ["internal"] => {
                saw_internal = true;
            }
            ["acme"] => {
                saw_acme = true;
            }
            ["force_automate"] if child.children.is_empty() => {
                saw_acme = true;
            }
            [email]
                if child.children.is_empty()
                    && email.contains('@')
                    && !email.contains('/')
                    && !email.contains('\\') =>
            {
                saw_acme = true;
                set_email(&mut self.config, email, &child.args[0])?;
            }
            [] if !child.children.is_empty() => {}
            [_cert, _key] if child.children.is_empty() => {
                if stream.tls_internal || stream.tls_acme || stream.dns_provider.is_some() {
                    return Err(at(
                        &child.name,
                        format!(
                            "{context_label} tls internal or acme cannot be combined with certificate files in the same block"
                        ),
                    ));
                }
                stream.mode = StreamMode::TlsTerminate;
                let pair = CertificateFilePair {
                    certificate_file: resolve_source_path(&child.args[0]),
                    private_key_file: resolve_source_path(&child.args[1]),
                };
                if !stream.certificates.contains(&pair) {
                    stream.certificates.push(pair);
                }
                return Ok(());
            }
            _ => {
                return Err(at(
                    &child.name,
                    format!(
                        "{context_label} tls expects internal, acme, an email, <cert_file> <key_file>, or a supported block for TLS termination"
                    ),
                ));
            }
        }
        for opt in &child.children {
            match opt.name.text.as_str() {
                "internal" => {
                    no_children(opt)?;
                    if !opt.args.is_empty() {
                        return Err(at(&opt.name, "internal takes no arguments"));
                    }
                    saw_internal = true;
                }
                "acme" => {
                    no_children(opt)?;
                    if !opt.args.is_empty() {
                        return Err(at(&opt.name, "acme takes no arguments"));
                    }
                    saw_acme = true;
                }
                "issuer" => {
                    no_children(opt)?;
                    one_arg(opt)?;
                    match strings(&opt.args)[0] {
                        "internal" => saw_internal = true,
                        "acme" => saw_acme = true,
                        other => {
                            return Err(at(
                                &opt.args[0],
                                format!(
                                    "unsupported tls issuer {other:?}; expected internal or acme"
                                ),
                            ));
                        }
                    }
                }
                "on_demand" => {
                    no_children(opt)?;
                    if !opt.args.is_empty() {
                        return Err(at(&opt.name, "on_demand takes no arguments"));
                    }
                    stream.tls_on_demand = true;
                }
                "dns" => {
                    saw_acme = true;
                    let provider = self.apply_dns_provider(opt)?;
                    if stream
                        .dns_provider
                        .replace(provider)
                        .is_some_and(|prev| prev != provider)
                    {
                        return Err(at(&opt.name, "conflicting DNS providers in one tls block"));
                    }
                }
                "email" => {
                    saw_acme = true;
                    no_children(opt)?;
                    one_arg(opt)?;
                    set_email(&mut self.config, strings(&opt.args)[0], &opt.args[0])?;
                }
                "ca" => {
                    saw_acme = true;
                    no_children(opt)?;
                    one_arg(opt)?;
                    let ca = strings(&opt.args)[0];
                    if self.config.acme_ca != Config::default().acme_ca && self.config.acme_ca != ca
                    {
                        return Err(at(&opt.name, "all sites must use the same ACME CA"));
                    }
                    self.config.acme_ca = ca.to_owned();
                }
                "protocols"
                    if strings(&opt.args) == ["tls1.2", "tls1.3"] && opt.children.is_empty() => {}
                other => {
                    return Err(at(
                        &opt.name,
                        format!("unsupported {context_label} tls option {other:?}"),
                    ));
                }
            }
        }
        if !saw_internal && !saw_acme {
            return Err(at(
                &child.name,
                format!(
                    "{context_label} tls block requires internal, acme, issuer, dns, email, or ca"
                ),
            ));
        }
        let next_internal = stream.tls_internal || saw_internal;
        let next_acme = stream.tls_acme || saw_acme || stream.dns_provider.is_some();
        if stream.tls_on_demand && !next_internal {
            return Err(at(&child.name, "on_demand requires tls internal"));
        }
        if !stream.certificates.is_empty() || (next_internal && next_acme) {
            return Err(at(
                &child.name,
                format!(
                    "{context_label} tls internal, tls acme, and static certificate files cannot be combined in the same block"
                ),
            ));
        }
        stream.mode = StreamMode::TlsTerminate;
        stream.tls_internal = next_internal;
        stream.tls_acme = next_acme;
        Ok(())
    }
}

#[derive(Clone, Debug, Default)]
struct Layer4Matcher {
    sni: Vec<String>,
    quic_sni: Vec<String>,
    remote_ip: Vec<String>,
    remote_ip_file: Vec<PathBuf>,
}

fn stream_handle_route(
    directive: &Directive,
    sni: Option<String>,
    is_udp: bool,
) -> Result<StreamRouteConfig> {
    if !directive.has_block {
        return Err(at(&directive.name, "stream handle requires a block"));
    }
    let mut remote_ip = Vec::new();
    let mut remote_ip_file = Vec::new();
    let args = strings(&directive.args);
    match args.as_slice() {
        [] => {}
        ["remote_ip", cidrs @ ..] if !cidrs.is_empty() => {
            remote_ip.extend(cidrs.iter().map(|cidr| (*cidr).to_owned()));
        }
        ["remote_ip_file", _] => {
            remote_ip_file.push(resolve_source_path(&directive.args[1]));
        }
        _ => {
            return Err(at(
                &directive.name,
                "stream handle expects 'remote_ip <cidrs...>', 'remote_ip_file <path>', or a block with remote_ip/remote_ip_file",
            ));
        }
    }
    let mut parsed_proxy: Option<ParsedLayer4Proxy> = None;
    for child in &directive.children {
        let child_args = strings(&child.args);
        match child.name.text.as_str() {
            "remote_ip" => {
                no_children(child)?;
                if child_args.is_empty() {
                    return Err(at(
                        &child.name,
                        "remote_ip requires at least one IP or CIDR",
                    ));
                }
                remote_ip.extend(child_args.iter().map(|cidr| (*cidr).to_owned()));
            }
            "remote_ip_file" => {
                no_children(child)?;
                one_arg(child)?;
                remote_ip_file.push(resolve_source_path(&child.args[0]));
            }
            "proxy" => {
                if parsed_proxy.is_some() {
                    return Err(at(
                        &child.name,
                        "only one proxy is allowed per stream handle block",
                    ));
                }
                parsed_proxy = Some(layer4_upstreams_for(child, is_udp)?);
            }
            option => {
                return Err(at(
                    &child.name,
                    format!("unsupported stream handle directive {option:?}"),
                ));
            }
        }
    }
    let Some(proxy_cfg) = parsed_proxy else {
        return Err(at(&directive.name, "stream handle block requires proxy"));
    };
    if proxy_cfg.upstreams.is_empty() {
        return Err(at(&directive.name, "stream handle block requires proxy"));
    }
    if remote_ip.is_empty() && remote_ip_file.is_empty() {
        return Err(at(
            &directive.name,
            "stream handle requires remote_ip or remote_ip_file; use top-level proxy for fallback",
        ));
    }
    Ok(StreamRouteConfig {
        sni,
        upstreams: proxy_cfg.upstreams,
        proxy_protocol: proxy_cfg.proxy_protocol,
        remote_ip,
        remote_ip_file,
        lb_policy: proxy_cfg.lb_policy,
        fail_duration_secs: proxy_cfg.fail_duration_secs,
        max_fails: proxy_cfg.max_fails,
        health_interval_secs: proxy_cfg.health_interval_secs,
        health_timeout_secs: proxy_cfg.health_timeout_secs,
        health_check_type: proxy_cfg.health_check_type,
        health_tls_sni: proxy_cfg.health_tls_sni,
        health_http_path: proxy_cfg.health_http_path,
        health_rise: proxy_cfg.health_rise,
        health_fall: proxy_cfg.health_fall,
        health_expected_statuses: proxy_cfg.health_expected_statuses,
        tls_alpn: Vec::new(),
        bridge_probe: proxy_cfg.bridge_probe,
        ..StreamRouteConfig::default()
    })
}

fn layer4_matcher(directive: &Directive) -> Result<Layer4Matcher> {
    let args = strings(&directive.args);
    if !args.is_empty() {
        return match args[0] {
            "tls" => {
                let sni = parse_sni_matcher_rule(
                    &directive.name,
                    "tls",
                    &args[1..],
                    &directive.children,
                )?;
                Ok(Layer4Matcher {
                    sni,
                    ..Layer4Matcher::default()
                })
            }
            "quic" => {
                let quic_sni = parse_sni_matcher_rule(
                    &directive.name,
                    "quic",
                    &args[1..],
                    &directive.children,
                )?;
                Ok(Layer4Matcher {
                    quic_sni,
                    ..Layer4Matcher::default()
                })
            }
            "remote_ip" => {
                no_children(directive)?;
                if args.len() < 2 {
                    return Err(at(
                        &directive.name,
                        "remote_ip matcher requires at least one IP or CIDR",
                    ));
                }
                Ok(Layer4Matcher {
                    remote_ip: args[1..].iter().map(|cidr| (*cidr).to_owned()).collect(),
                    ..Layer4Matcher::default()
                })
            }
            "remote_ip_file" => {
                no_children(directive)?;
                if directive.args.len() != 2 {
                    return Err(at(
                        &directive.name,
                        "remote_ip_file matcher expects exactly one file path",
                    ));
                }
                Ok(Layer4Matcher {
                    remote_ip_file: vec![resolve_source_path(&directive.args[1])],
                    ..Layer4Matcher::default()
                })
            }
            _ => Err(at(
                &directive.name,
                "unsupported layer4 matcher; expected tls, quic, remote_ip, or remote_ip_file",
            )),
        };
    }
    if !directive.has_block || directive.children.is_empty() {
        return Err(at(
            &directive.name,
            "layer4 matcher requires a rule or block",
        ));
    }
    let mut matcher = Layer4Matcher::default();
    for child in &directive.children {
        let child_args = strings(&child.args);
        match child.name.text.as_str() {
            "tls" => {
                if !matcher.quic_sni.is_empty() {
                    return Err(at(
                        &child.name,
                        "layer4 matcher cannot combine tls and quic rules",
                    ));
                }
                matcher.sni.extend(parse_sni_matcher_rule(
                    &child.name,
                    "tls",
                    &child_args,
                    &child.children,
                )?);
            }
            "quic" => {
                if !matcher.sni.is_empty() {
                    return Err(at(
                        &child.name,
                        "layer4 matcher cannot combine tls and quic rules",
                    ));
                }
                matcher.quic_sni.extend(parse_sni_matcher_rule(
                    &child.name,
                    "quic",
                    &child_args,
                    &child.children,
                )?);
            }
            "remote_ip" => {
                no_children(child)?;
                if child_args.is_empty() {
                    return Err(at(
                        &child.name,
                        "remote_ip matcher requires at least one IP or CIDR",
                    ));
                }
                matcher
                    .remote_ip
                    .extend(child_args.iter().map(|cidr| (*cidr).to_owned()));
            }
            "remote_ip_file" => {
                no_children(child)?;
                one_arg(child)?;
                matcher
                    .remote_ip_file
                    .push(resolve_source_path(&child.args[0]));
            }
            other => {
                return Err(at(
                    &child.name,
                    format!(
                        "unsupported layer4 matcher rule {other:?}; expected tls, quic, remote_ip, or remote_ip_file"
                    ),
                ));
            }
        }
    }
    Ok(matcher)
}

fn parse_sni_matcher_rule(
    token: &Token,
    kind: &str,
    args: &[&str],
    children: &[Directive],
) -> Result<Vec<String>> {
    let mut names = Vec::new();
    match args {
        [] if children.is_empty() => names.push("*".to_owned()),
        [] => {}
        ["sni", patterns @ ..] if !patterns.is_empty() => {
            names.extend(patterns.iter().map(|name| (*name).to_owned()));
        }
        _ => {
            return Err(at(
                token,
                format!("{kind} matcher supports only sni <names...>"),
            ));
        }
    }
    for child in children {
        if child.name.text != "sni" || child.args.is_empty() || !child.children.is_empty() {
            return Err(at(
                &child.name,
                format!("{kind} matcher block supports only sni <names...>"),
            ));
        }
        names.extend(strings(&child.args).iter().map(|name| (*name).to_owned()));
    }
    Ok(names)
}

struct ParsedLayer4Proxy {
    upstreams: Vec<String>,
    proxy_protocol: Option<crate::proxy_protocol::Version>,
    lb_policy: StreamLbPolicy,
    fail_duration_secs: Option<u64>,
    max_fails: u32,
    health_interval_secs: Option<u64>,
    health_timeout_secs: Option<u64>,
    health_check_type: StreamHealthCheckType,
    health_tls_sni: Option<String>,
    health_http_path: Option<String>,
    health_rise: u32,
    health_fall: u32,
    health_expected_statuses: Vec<u16>,
    bridge_probe: crate::bridge_probe::BridgeProbeConfig,
}

fn layer4_upstreams_for(directive: &Directive, is_udp: bool) -> Result<ParsedLayer4Proxy> {
    if directive.name.text != "proxy" {
        return Err(at(
            &directive.name,
            "layer4 route requires proxy; TLS termination is not supported here",
        ));
    }
    let parse_up = |raw: &str, tok: &Token| -> Result<String> {
        if is_udp {
            udp_upstream(raw, tok)
        } else {
            tcp_upstream(raw, tok)
        }
    };
    let mut upstreams = strings(&directive.args)
        .iter()
        .map(|upstream| parse_up(upstream, &directive.name))
        .collect::<Result<Vec<_>>>()?;
    let mut proxy_protocol = None;
    let mut lb_policy = StreamLbPolicy::RoundRobin;
    let mut fail_duration_secs = None;
    let mut max_fails: Option<u32> = None;
    let mut health_interval_secs = None;
    let mut health_timeout_secs = None;
    let mut health_check_type = StreamHealthCheckType::Tcp;
    let mut health_tls_sni = None;
    let mut health_http_path = None;
    let mut health_rise: u32 = 1;
    let mut health_fall: u32 = 1;
    let mut health_expected_statuses: Vec<u16> = Vec::new();
    let mut bridge_probe = crate::bridge_probe::BridgeProbeConfig::default();
    for child in &directive.children {
        let args = strings(&child.args);
        match child.name.text.as_str() {
            "to" => {
                no_children(child)?;
                if args.is_empty() {
                    return Err(at(&child.name, "proxy to requires at least one upstream"));
                }
                for upstream in args {
                    upstreams.push(parse_up(upstream, &child.name)?);
                }
            }
            "upstream" => {
                for upstream in args {
                    upstreams.push(parse_up(upstream, &child.name)?);
                }
                for option in &child.children {
                    if option.name.text != "dial"
                        || option.args.is_empty()
                        || !option.children.is_empty()
                    {
                        return Err(at(
                            &option.name,
                            "layer4 upstream block supports only dial <addresses...>",
                        ));
                    }
                    for upstream in strings(&option.args) {
                        upstreams.push(parse_up(upstream, &option.name)?);
                    }
                }
            }
            "proxy_protocol" => {
                if is_udp {
                    return Err(at(
                        &child.name,
                        "proxy_protocol is not supported on UDP or QUIC streams",
                    ));
                }
                set_proxy_protocol(child, &mut proxy_protocol)?;
            }
            "fail_duration" => {
                no_children(child)?;
                let secs = duration_or_off_arg(child)?;
                if fail_duration_secs.replace(secs).is_some() {
                    return Err(at(&child.name, "duplicate fail_duration"));
                }
            }
            "max_fails" => {
                no_children(child)?;
                one_arg(child)?;
                let count: u32 = parse_number(args[0], &child.args[0])?;
                if count == 0 {
                    return Err(at(&child.args[0], "max_fails must be at least 1"));
                }
                if max_fails.replace(count).is_some() {
                    return Err(at(&child.name, "duplicate max_fails"));
                }
            }
            "health_interval" => {
                no_children(child)?;
                let secs = duration_arg(child)?;
                if secs == 0 {
                    return Err(at(&child.args[0], "health_interval must be positive"));
                }
                if health_interval_secs.replace(secs).is_some() {
                    return Err(at(&child.name, "duplicate health_interval"));
                }
            }
            "health_timeout" => {
                no_children(child)?;
                let secs = duration_arg(child)?;
                if secs == 0 {
                    return Err(at(&child.args[0], "health_timeout must be positive"));
                }
                if health_timeout_secs.replace(secs).is_some() {
                    return Err(at(&child.name, "duplicate health_timeout"));
                }
            }
            "health_check_type" => {
                no_children(child)?;
                one_arg(child)?;
                health_check_type = match args[0].to_ascii_lowercase().as_str() {
                    "tcp" => StreamHealthCheckType::Tcp,
                    "tls" => StreamHealthCheckType::Tls,
                    "xhttp" | "http" | "https" => StreamHealthCheckType::Xhttp,
                    other => {
                        return Err(at(
                            &child.args[0],
                            format!(
                                "unsupported health_check_type {other:?}; expected tcp, tls, or xhttp"
                            ),
                        ));
                    }
                };
            }
            "health_tls_sni" => {
                no_children(child)?;
                one_arg(child)?;
                health_tls_sni = Some(args[0].to_owned());
            }
            "health_http_path" => {
                no_children(child)?;
                one_arg(child)?;
                if !args[0].starts_with('/') {
                    return Err(at(&child.args[0], "health_http_path must start with '/'"));
                }
                health_http_path = Some(args[0].to_owned());
            }
            "health_rise" => {
                no_children(child)?;
                one_arg(child)?;
                let count: u32 = parse_number(args[0], &child.args[0])?;
                if count == 0 {
                    return Err(at(&child.args[0], "health_rise must be at least 1"));
                }
                health_rise = count;
            }
            "health_fall" => {
                no_children(child)?;
                one_arg(child)?;
                let count: u32 = parse_number(args[0], &child.args[0])?;
                if count == 0 {
                    return Err(at(&child.args[0], "health_fall must be at least 1"));
                }
                health_fall = count;
            }
            "health_expected_status" => {
                no_children(child)?;
                if args.is_empty() {
                    return Err(at(
                        &child.name,
                        "health_expected_status expects at least one HTTP status code",
                    ));
                }
                for (arg, token) in args.iter().zip(&child.args) {
                    let code: u16 = parse_number(arg, token)?;
                    if !(100..=599).contains(&code) {
                        return Err(at(
                            token,
                            "health_expected_status code must be between 100 and 599",
                        ));
                    }
                    health_expected_statuses.push(code);
                }
            }
            "lb_policy" => {
                no_children(child)?;
                one_arg(child)?;
                lb_policy = match args[0].to_ascii_lowercase().as_str() {
                    "round_robin" => StreamLbPolicy::RoundRobin,
                    "least_conn" => StreamLbPolicy::LeastConn,
                    "lowest_latency" => StreamLbPolicy::LowestLatency,
                    "ip_hash" => StreamLbPolicy::IpHash,
                    other => {
                        return Err(at(
                            &child.args[0],
                            format!(
                                "unsupported layer4 lb_policy {other:?}; expected round_robin, least_conn, lowest_latency, or ip_hash"
                            ),
                        ));
                    }
                };
            }
            "bridge_probe" => {
                bridge_probe = parse_bridge_probe(child)?;
            }
            option => {
                return Err(at(
                    &child.name,
                    format!("unsupported layer4 proxy option {option:?}"),
                ));
            }
        }
    }
    if upstreams.is_empty() {
        return Err(at(&directive.name, "proxy requires at least one upstream"));
    }
    Ok(ParsedLayer4Proxy {
        upstreams,
        proxy_protocol,
        lb_policy,
        fail_duration_secs,
        max_fails: max_fails.unwrap_or(1),
        health_interval_secs,
        health_timeout_secs,
        health_check_type,
        health_tls_sni,
        health_http_path,
        health_rise,
        health_fall,
        health_expected_statuses,
        bridge_probe,
    })
}

fn parse_on_off(value: &str, token: &Token) -> Result<bool> {
    match value {
        "on" | "true" => Ok(true),
        "off" | "false" => Ok(false),
        other => Err(at(
            token,
            format!("unsupported boolean value {other:?}; expected on or off"),
        )),
    }
}

fn parse_blocking_telemetry(directive: &Directive) -> Result<BlockingTelemetryConfig> {
    let mut cfg = BlockingTelemetryConfig {
        enabled: true,
        ..BlockingTelemetryConfig::default()
    };
    let args = strings(&directive.args);
    match args.as_slice() {
        [] => {}
        ["on"] => cfg.enabled = true,
        ["off"] => cfg.enabled = false,
        _ => {
            return Err(at(
                &directive.name,
                "blocking_telemetry expects optional on/off and/or a configuration block",
            ));
        }
    }
    for child in &directive.children {
        let child_args = strings(&child.args);
        match child.name.text.as_str() {
            "asn_db" | "asn_mmdb" => {
                no_children(child)?;
                one_arg(child)?;
                cfg.asn_db = Some(resolve_source_path(&child.args[0]));
            }
            "top_asns" => {
                no_children(child)?;
                one_arg(child)?;
                cfg.top_asns = parse_number(child_args[0], &child.args[0])?;
            }
            "small_drop_min_bytes" => {
                no_children(child)?;
                one_arg(child)?;
                cfg.small_drop_min_bytes = parse_size_bytes(child_args[0], &child.args[0])?;
            }
            "small_drop_max_bytes" => {
                no_children(child)?;
                one_arg(child)?;
                cfg.small_drop_max_bytes = parse_size_bytes(child_args[0], &child.args[0])?;
            }
            "capture_failed_hellos" => {
                no_children(child)?;
                one_arg(child)?;
                let on = parse_on_off(child_args[0], &child.args[0])?;
                if on && cfg.failed_hello_ring == 0 {
                    cfg.failed_hello_ring = 256;
                } else if !on {
                    cfg.failed_hello_ring = 0;
                }
            }
            "failed_hello_ring" | "failed_hello_ring_size" => {
                no_children(child)?;
                one_arg(child)?;
                cfg.failed_hello_ring = parse_number(child_args[0], &child.args[0])?;
            }
            "stall_timeout" => {
                no_children(child)?;
                cfg.stall_timeout_secs = duration_or_off_arg(child)?;
            }
            "max_sni_labels" => {
                no_children(child)?;
                one_arg(child)?;
                cfg.max_sni_labels = parse_number(child_args[0], &child.args[0])?;
            }
            other => {
                return Err(at(
                    &child.name,
                    format!("unsupported blocking_telemetry option {other:?}"),
                ));
            }
        }
    }
    Ok(cfg)
}

fn parse_optional_enable_block(directive: &Directive, name: &str) -> Result<bool> {
    let args = strings(&directive.args);
    match args.as_slice() {
        [] => Ok(true),
        ["on" | "true"] => Ok(true),
        ["off" | "false"] => Ok(false),
        _ => Err(at(
            &directive.name,
            format!("{name} expects optional on/off and/or a configuration block"),
        )),
    }
}

fn parse_xhttp_resumption(
    directive: &Directive,
) -> Result<crate::xhttp_session::XhttpResumptionConfig> {
    let mut cfg = crate::xhttp_session::XhttpResumptionConfig {
        enabled: parse_optional_enable_block(directive, "xhttp_resumption")?,
        ..Default::default()
    };
    for child in &directive.children {
        let child_args = strings(&child.args);
        match child.name.text.as_str() {
            "path_prefix" => {
                no_children(child)?;
                one_arg(child)?;
                cfg.path_prefix = child_args[0].to_owned();
            }
            "session_idle_timeout" | "session_idle_timeout_secs" => {
                no_children(child)?;
                one_arg(child)?;
                cfg.session_idle_timeout_secs = parse_duration_secs(child_args[0], &child.args[0])?;
            }
            "per_session_ring_bytes" => {
                no_children(child)?;
                one_arg(child)?;
                cfg.per_session_ring_bytes =
                    usize::try_from(parse_size_bytes(child_args[0], &child.args[0])?)
                        .map_err(|_| at(&child.args[0], "per_session_ring_bytes out of range"))?;
            }
            "max_total_ring_bytes" => {
                no_children(child)?;
                one_arg(child)?;
                cfg.max_total_ring_bytes =
                    usize::try_from(parse_size_bytes(child_args[0], &child.args[0])?)
                        .map_err(|_| at(&child.args[0], "max_total_ring_bytes out of range"))?;
            }
            "max_sessions" => {
                no_children(child)?;
                one_arg(child)?;
                cfg.max_sessions = parse_number(child_args[0], &child.args[0])?;
            }
            "stall_reconnect" | "stall_reconnect_secs" => {
                no_children(child)?;
                cfg.stall_reconnect_secs = duration_or_off_arg(child)?;
            }
            other => {
                return Err(at(
                    &child.name,
                    format!("unsupported xhttp_resumption option {other:?}"),
                ));
            }
        }
    }
    cfg.validate().map_err(|e| at(&directive.name, e))?;
    Ok(cfg)
}

fn parse_client_reports(
    directive: &Directive,
) -> Result<crate::client_reports::ClientReportsConfig> {
    let mut cfg = crate::client_reports::ClientReportsConfig {
        enabled: parse_optional_enable_block(directive, "client_reports")?,
        ..Default::default()
    };
    for child in &directive.children {
        let child_args = strings(&child.args);
        match child.name.text.as_str() {
            "path" => {
                no_children(child)?;
                one_arg(child)?;
                cfg.path = child_args[0].to_owned();
            }
            "hmac_secret" => {
                no_children(child)?;
                one_arg(child)?;
                cfg.hmac_secret = child_args[0].to_owned();
            }
            "max_skew" | "max_skew_secs" => {
                no_children(child)?;
                one_arg(child)?;
                cfg.max_skew_secs = parse_duration_secs(child_args[0], &child.args[0])?;
            }
            "top_asns" => {
                no_children(child)?;
                one_arg(child)?;
                cfg.top_asns = parse_number(child_args[0], &child.args[0])?;
            }
            "max_entries" => {
                no_children(child)?;
                one_arg(child)?;
                cfg.max_entries = parse_number(child_args[0], &child.args[0])?;
            }
            "ru_asn_alert_threshold" => {
                no_children(child)?;
                one_arg(child)?;
                cfg.ru_asn_alert_threshold = parse_number(child_args[0], &child.args[0])?;
            }
            "failure_window" | "failure_window_secs" => {
                no_children(child)?;
                one_arg(child)?;
                cfg.failure_window_secs = parse_duration_secs(child_args[0], &child.args[0])?;
            }
            other => {
                return Err(at(
                    &child.name,
                    format!("unsupported client_reports option {other:?}"),
                ));
            }
        }
    }
    cfg.validate().map_err(|e| at(&directive.name, e))?;
    Ok(cfg)
}

fn parse_packet_shaping(directive: &Directive) -> Result<crate::shaping::PacketShapingConfig> {
    let mut cfg = crate::shaping::PacketShapingConfig {
        enabled: parse_optional_enable_block(directive, "packet_shaping")?,
        rules: Vec::new(),
    };
    for child in &directive.children {
        if child.name.text != "rule" {
            return Err(at(
                &child.name,
                format!(
                    "unsupported packet_shaping directive {:?}; expected rule {{ ... }}",
                    child.name.text
                ),
            ));
        }
        let mut rule = crate::shaping::ShapingRule {
            variant: child
                .args
                .first()
                .map(|t| t.text.clone())
                .unwrap_or_default(),
            ..Default::default()
        };
        if child.args.len() > 1 {
            return Err(at(&child.args[1], "rule expects at most one variant name"));
        }
        for opt in &child.children {
            let opt_args = strings(&opt.args);
            match opt.name.text.as_str() {
                "variant" => {
                    no_children(opt)?;
                    one_arg(opt)?;
                    rule.variant = opt_args[0].to_owned();
                }
                "subnets" => {
                    no_children(opt)?;
                    if opt_args.is_empty() {
                        return Err(at(&opt.name, "subnets requires at least one CIDR"));
                    }
                    rule.subnets
                        .extend(opt_args.iter().map(|s| (*s).to_owned()));
                }
                "sni" => {
                    no_children(opt)?;
                    if opt_args.is_empty() {
                        return Err(at(&opt.name, "sni requires at least one pattern"));
                    }
                    rule.sni.extend(opt_args.iter().map(|s| (*s).to_owned()));
                }
                "fraction" => {
                    no_children(opt)?;
                    one_arg(opt)?;
                    rule.fraction = parse_number(opt_args[0], &opt.args[0])?;
                }
                "tls_record_max_bytes" => {
                    no_children(opt)?;
                    one_arg(opt)?;
                    rule.tls_record_max_bytes = Some(
                        usize::try_from(parse_size_bytes(opt_args[0], &opt.args[0])?)
                            .map_err(|_| at(&opt.args[0], "tls_record_max_bytes out of range"))?,
                    );
                }
                "initial_window_bytes" => {
                    no_children(opt)?;
                    one_arg(opt)?;
                    rule.initial_window_bytes =
                        usize::try_from(parse_size_bytes(opt_args[0], &opt.args[0])?)
                            .map_err(|_| at(&opt.args[0], "initial_window_bytes out of range"))?;
                }
                "chunk_bytes" => {
                    no_children(opt)?;
                    one_arg(opt)?;
                    rule.chunk_bytes =
                        usize::try_from(parse_size_bytes(opt_args[0], &opt.args[0])?)
                            .map_err(|_| at(&opt.args[0], "chunk_bytes out of range"))?;
                }
                "chunk_delay_ms" => {
                    no_children(opt)?;
                    one_arg(opt)?;
                    rule.chunk_delay_ms = parse_number(opt_args[0], &opt.args[0])?;
                }
                "h2_padding_bytes" => {
                    no_children(opt)?;
                    one_arg(opt)?;
                    rule.h2_padding_bytes = parse_number(opt_args[0], &opt.args[0])?;
                }
                other => {
                    return Err(at(
                        &opt.name,
                        format!("unsupported packet_shaping rule option {other:?}"),
                    ));
                }
            }
        }
        cfg.rules.push(rule);
    }
    cfg.validate().map_err(|e| at(&directive.name, e))?;
    Ok(cfg)
}

fn parse_mesh(directive: &Directive) -> Result<crate::mesh::MeshConfig> {
    let mut cfg = crate::mesh::MeshConfig {
        enabled: parse_optional_enable_block(directive, "mesh")?,
        ..Default::default()
    };
    for child in &directive.children {
        let child_args = strings(&child.args);
        match child.name.text.as_str() {
            "node_id" => {
                no_children(child)?;
                one_arg(child)?;
                cfg.node_id = child_args[0].to_owned();
            }
            "shared_secret" => {
                no_children(child)?;
                one_arg(child)?;
                cfg.shared_secret = child_args[0].to_owned();
            }
            "marker_header" => {
                no_children(child)?;
                one_arg(child)?;
                cfg.marker_header = child_args[0].to_owned();
            }
            "peer" => {
                no_children(child)?;
                if child_args.len() != 2 {
                    return Err(at(&child.name, "mesh peer expects: peer <node_id> <url>"));
                }
                cfg.peers
                    .insert(child_args[0].to_owned(), child_args[1].to_owned());
            }
            "proxy_protocol" => {
                no_children(child)?;
                cfg.proxy_protocol = parse_optional_bool_flag(child)?;
            }
            "max_transit_conns" => {
                no_children(child)?;
                one_arg(child)?;
                cfg.max_transit_conns = parse_number(child_args[0], &child.args[0])?;
            }
            "max_transit_bps" => {
                no_children(child)?;
                one_arg(child)?;
                cfg.max_transit_bps = parse_number(child_args[0], &child.args[0])?;
            }
            "marker_ttl" | "marker_ttl_secs" => {
                no_children(child)?;
                one_arg(child)?;
                cfg.marker_ttl_secs = parse_duration_secs(child_args[0], &child.args[0])?;
            }
            other => {
                return Err(at(
                    &child.name,
                    format!("unsupported mesh option {other:?}"),
                ));
            }
        }
    }
    cfg.validate().map_err(|e| at(&directive.name, e))?;
    Ok(cfg)
}

fn parse_drr(directive: &Directive) -> Result<crate::drr::DrrConfig> {
    let mut cfg = crate::drr::DrrConfig {
        enabled: parse_optional_enable_block(directive, "drr")?,
        ..Default::default()
    };
    for child in &directive.children {
        let child_args = strings(&child.args);
        match child.name.text.as_str() {
            "quantum_bytes" => {
                no_children(child)?;
                one_arg(child)?;
                cfg.quantum_bytes =
                    usize::try_from(parse_size_bytes(child_args[0], &child.args[0])?)
                        .map_err(|_| at(&child.args[0], "quantum_bytes out of range"))?;
            }
            "interactive_threshold_bytes" => {
                no_children(child)?;
                one_arg(child)?;
                cfg.interactive_threshold_bytes =
                    usize::try_from(parse_size_bytes(child_args[0], &child.args[0])?).map_err(
                        |_| at(&child.args[0], "interactive_threshold_bytes out of range"),
                    )?;
            }
            "per_user_rate_bps" => {
                no_children(child)?;
                one_arg(child)?;
                cfg.per_user_rate_bps = parse_number(child_args[0], &child.args[0])?;
            }
            "node_rate_bps" => {
                no_children(child)?;
                one_arg(child)?;
                cfg.node_rate_bps = parse_number(child_args[0], &child.args[0])?;
            }
            "max_queued_bytes_per_user" => {
                no_children(child)?;
                one_arg(child)?;
                cfg.max_queued_bytes_per_user =
                    usize::try_from(parse_size_bytes(child_args[0], &child.args[0])?).map_err(
                        |_| at(&child.args[0], "max_queued_bytes_per_user out of range"),
                    )?;
            }
            other => {
                return Err(at(&child.name, format!("unsupported drr option {other:?}")));
            }
        }
    }
    cfg.validate().map_err(|e| at(&directive.name, e))?;
    Ok(cfg)
}

fn parse_probe_detector(
    directive: &Directive,
) -> Result<crate::probe_detector::ProbeDetectorConfig> {
    let mut cfg = crate::probe_detector::ProbeDetectorConfig {
        enabled: parse_optional_enable_block(directive, "probe_detector")?,
        ..Default::default()
    };
    for child in &directive.children {
        let child_args = strings(&child.args);
        match child.name.text.as_str() {
            "sni_pair_window" | "sni_pair_window_ms" => {
                no_children(child)?;
                one_arg(child)?;
                let ms = if let Some(trimmed) = child_args[0].strip_suffix("ms") {
                    parse_number(trimmed, &child.args[0])?
                } else if child_args[0].ends_with('s') {
                    parse_duration_secs(child_args[0], &child.args[0])?.saturating_mul(1000)
                } else {
                    parse_number(child_args[0], &child.args[0])?
                };
                cfg.sni_pair_window_ms = ms;
            }
            "path_enum_threshold" => {
                no_children(child)?;
                one_arg(child)?;
                cfg.path_enum_threshold = parse_number(child_args[0], &child.args[0])?;
            }
            "path_enum_window" | "path_enum_window_secs" => {
                no_children(child)?;
                one_arg(child)?;
                cfg.path_enum_window_secs = parse_duration_secs(child_args[0], &child.args[0])?;
            }
            "mask_duration" | "mask_duration_secs" => {
                no_children(child)?;
                cfg.mask_duration_secs = duration_or_off_arg(child)?;
            }
            "protected_paths" | "protected_path" => {
                no_children(child)?;
                if child_args.is_empty() {
                    return Err(at(
                        &child.name,
                        "protected_paths requires at least one path",
                    ));
                }
                cfg.protected_paths
                    .extend(child_args.iter().map(|s| (*s).to_owned()));
            }
            "max_subnets" => {
                no_children(child)?;
                one_arg(child)?;
                cfg.max_subnets = parse_number(child_args[0], &child.args[0])?;
            }
            other => {
                return Err(at(
                    &child.name,
                    format!("unsupported probe_detector option {other:?}"),
                ));
            }
        }
    }
    cfg.validate().map_err(|e| at(&directive.name, e))?;
    Ok(cfg)
}

fn parse_core_health(directive: &Directive) -> Result<CoreHealthConfig> {
    let mut cfg = CoreHealthConfig {
        enabled: parse_optional_enable_block(directive, "core_health")?,
        ..Default::default()
    };
    for child in &directive.children {
        let child_args = strings(&child.args);
        match child.name.text.as_str() {
            "ping_interval" | "ping_interval_secs" => {
                no_children(child)?;
                one_arg(child)?;
                cfg.ping_interval_secs = parse_duration_secs(child_args[0], &child.args[0])?;
            }
            "ping_timeout" | "ping_timeout_secs" => {
                no_children(child)?;
                one_arg(child)?;
                cfg.ping_timeout_secs = parse_duration_secs(child_args[0], &child.args[0])?;
            }
            "fall" => {
                no_children(child)?;
                one_arg(child)?;
                cfg.fall = parse_number(child_args[0], &child.args[0])?;
            }
            "rise" => {
                no_children(child)?;
                one_arg(child)?;
                cfg.rise = parse_number(child_args[0], &child.args[0])?;
            }
            "secret_paths" | "secret_path" => {
                no_children(child)?;
                if child_args.is_empty() {
                    return Err(at(&child.name, "secret_paths requires at least one path"));
                }
                cfg.secret_paths
                    .extend(child_args.iter().map(|s| (*s).to_owned()));
            }
            "decoy_mode" => {
                no_children(child)?;
                one_arg(child)?;
                cfg.decoy_mode = match child_args[0].to_ascii_lowercase().as_str() {
                    "s3_403" => CoreDownDecoy::S3403,
                    "site_decoy" => CoreDownDecoy::SiteDecoy,
                    other => {
                        return Err(at(
                            &child.args[0],
                            format!(
                                "unsupported decoy_mode {other:?}; expected s3_403 or site_decoy"
                            ),
                        ));
                    }
                };
            }
            "restart_grace" | "restart_grace_secs" => {
                no_children(child)?;
                cfg.restart_grace_secs = duration_or_off_arg(child)?;
            }
            other => {
                return Err(at(
                    &child.name,
                    format!("unsupported core_health option {other:?}"),
                ));
            }
        }
    }
    cfg.validate().map_err(|e| at(&directive.name, e))?;
    Ok(cfg)
}

fn parse_bridge_probe(directive: &Directive) -> Result<crate::bridge_probe::BridgeProbeConfig> {
    let mut cfg = crate::bridge_probe::BridgeProbeConfig {
        enabled: parse_optional_enable_block(directive, "bridge_probe")?,
        ..Default::default()
    };
    for child in &directive.children {
        let child_args = strings(&child.args);
        match child.name.text.as_str() {
            "interval" | "interval_secs" => {
                no_children(child)?;
                one_arg(child)?;
                cfg.interval_secs = parse_duration_secs(child_args[0], &child.args[0])?;
            }
            "timeout" | "timeout_secs" => {
                no_children(child)?;
                one_arg(child)?;
                cfg.timeout_secs = parse_duration_secs(child_args[0], &child.args[0])?;
            }
            "sni" => {
                no_children(child)?;
                one_arg(child)?;
                cfg.sni = child_args[0].to_owned();
            }
            "xhttp_path" => {
                no_children(child)?;
                one_arg(child)?;
                cfg.xhttp_path = child_args[0].to_owned();
            }
            "transfer_bytes" => {
                no_children(child)?;
                one_arg(child)?;
                cfg.transfer_bytes =
                    usize::try_from(parse_size_bytes(child_args[0], &child.args[0])?)
                        .map_err(|_| at(&child.args[0], "transfer_bytes out of range"))?;
            }
            "tls_fingerprint" => {
                no_children(child)?;
                one_arg(child)?;
                cfg.tls_fingerprint = match child_args[0].to_ascii_lowercase().as_str() {
                    "rustls_ferrum_aligned" => {
                        crate::bridge_probe::FerrumTlsFingerprint::RustlsFerrumAligned
                    }
                    "external_ferrum" => crate::bridge_probe::FerrumTlsFingerprint::ExternalFerrum,
                    other => {
                        return Err(at(
                            &child.args[0],
                            format!(
                                "unsupported tls_fingerprint {other:?}; expected rustls_ferrum_aligned or external_ferrum"
                            ),
                        ));
                    }
                };
            }
            "ferrum_binary" => {
                no_children(child)?;
                one_arg(child)?;
                cfg.ferrum_binary = Some(resolve_source_path(&child.args[0]));
            }
            "fall" => {
                no_children(child)?;
                one_arg(child)?;
                cfg.fall = parse_number(child_args[0], &child.args[0])?;
            }
            "rise" => {
                no_children(child)?;
                one_arg(child)?;
                cfg.rise = parse_number(child_args[0], &child.args[0])?;
            }
            "insecure_skip_verify" => {
                no_children(child)?;
                cfg.insecure_skip_verify = parse_optional_bool_flag(child)?;
            }
            other => {
                return Err(at(
                    &child.name,
                    format!("unsupported bridge_probe option {other:?}"),
                ));
            }
        }
    }
    cfg.validate().map_err(|e| at(&directive.name, e))?;
    Ok(cfg)
}

fn parse_s3_decoy(directive: &Directive) -> Result<crate::s3_decoy::S3DecoyConfig> {
    let mut cfg = crate::s3_decoy::S3DecoyConfig {
        enabled: parse_optional_enable_block(directive, "s3_decoy")?,
        ..Default::default()
    };
    for child in &directive.children {
        let child_args = strings(&child.args);
        match child.name.text.as_str() {
            "region" => {
                no_children(child)?;
                one_arg(child)?;
                cfg.region = child_args[0].to_owned();
            }
            "server_header" => {
                no_children(child)?;
                one_arg(child)?;
                cfg.server_header = child_args[0].to_owned();
            }
            "bucket_domains" | "bucket_domain" => {
                no_children(child)?;
                if child_args.is_empty() {
                    return Err(at(
                        &child.name,
                        "bucket_domains requires at least one domain",
                    ));
                }
                cfg.bucket_domains
                    .extend(child_args.iter().map(|s| (*s).to_owned()));
            }
            "console_hosts" | "console_host" => {
                no_children(child)?;
                if child_args.is_empty() {
                    return Err(at(&child.name, "console_hosts requires at least one host"));
                }
                cfg.console_hosts
                    .extend(child_args.iter().map(|s| (*s).to_owned()));
            }
            "cors_allow_origin" => {
                no_children(child)?;
                one_arg(child)?;
                cfg.cors_allow_origin = Some(child_args[0].to_owned());
            }
            other => {
                return Err(at(
                    &child.name,
                    format!("unsupported s3_decoy option {other:?}"),
                ));
            }
        }
    }
    cfg.validate().map_err(|e| at(&directive.name, e))?;
    Ok(cfg)
}

fn set_proxy_protocol(
    directive: &Directive,
    target: &mut Option<crate::proxy_protocol::Version>,
) -> Result<()> {
    no_children(directive)?;
    one_arg(directive)?;
    if target.is_some() {
        return Err(at(&directive.name, "duplicate proxy_protocol"));
    }
    *target = Some(
        directive.args[0]
            .text
            .parse()
            .map_err(|error| at(&directive.args[0], error))?,
    );
    Ok(())
}

#[derive(Default)]
struct CloudflareExplicit {
    timeout: bool,
    retries: bool,
    global_configured: bool,
}

struct ParsedCloudflare {
    api_token: String,
    zone_token: Option<String>,
    api_base: Option<String>,
    timeout_secs: Option<u64>,
    retries: Option<usize>,
}

fn cloudflare(directive: &Directive) -> Result<ParsedCloudflare> {
    let mut args = strings(&directive.args);
    let is_dns_selector = matches!(directive.name.text.as_str(), "dns" | "acme_dns");
    if is_dns_selector {
        if args.first() != Some(&"cloudflare") {
            return Err(at(
                &directive.name,
                "only the cloudflare DNS provider is supported here",
            ));
        }
        args.remove(0);
    }
    let mut settings = ParsedCloudflare {
        api_token: String::new(),
        zone_token: None,
        api_base: None,
        timeout_secs: None,
        retries: None,
    };
    if is_dns_selector && args.is_empty() && !directive.has_block {
        return Ok(settings);
    }
    if let [token] = args.as_slice() {
        if !directive.children.is_empty() {
            return Err(at(
                &directive.name,
                "cloudflare accepts a token or a block, not both",
            ));
        }
        settings.api_token = (*token).to_owned();
        return Ok(settings);
    }
    if !args.is_empty() || directive.children.is_empty() {
        return Err(at(
            &directive.name,
            "cloudflare expects one API token or a block with api_token/zone_token",
        ));
    }
    for child in &directive.children {
        no_children(child)?;
        one_arg(child)?;
        let value = strings(&child.args)[0];
        match child.name.text.as_str() {
            "api_token" => settings.api_token = value.to_owned(),
            "zone_token" => settings.zone_token = Some(value.to_owned()),
            "api_base" => settings.api_base = Some(value.to_owned()),
            "timeout" => {
                let secs = duration_arg(child)?;
                if secs == 0 {
                    return Err(at(&child.args[0], "cloudflare timeout must be positive"));
                }
                settings.timeout_secs = Some(secs);
            }
            "retries" => settings.retries = Some(parse_number(value, &child.args[0])?),
            option => {
                return Err(at(
                    &child.name,
                    format!("unsupported cloudflare option {option:?}"),
                ));
            }
        }
    }
    if settings.api_token.is_empty() {
        return Err(at(&directive.name, "cloudflare api_token is missing"));
    }
    Ok(settings)
}

fn merge_cloudflare(
    target: &mut CloudflareSettings,
    explicit: &mut CloudflareExplicit,
    source: ParsedCloudflare,
    token: &Token,
) -> Result<()> {
    if !source.api_token.is_empty() {
        if !target.api_token.is_empty() && target.api_token != source.api_token {
            return Err(at(
                token,
                "all sites must use the same Cloudflare API token",
            ));
        }
        target.api_token = source.api_token;
    }
    if let Some(zone_token) = source.zone_token {
        if target
            .zone_token
            .as_deref()
            .is_some_and(|existing| existing != zone_token)
        {
            return Err(at(
                token,
                "all sites must use the same Cloudflare zone token",
            ));
        }
        target.zone_token = Some(zone_token);
    }
    if let Some(api_base) = source.api_base {
        if target
            .api_base
            .as_deref()
            .is_some_and(|existing| existing != api_base)
        {
            return Err(at(token, "all sites must use the same Cloudflare API URL"));
        }
        target.api_base = Some(api_base);
    }
    if let Some(timeout_secs) = source.timeout_secs {
        if explicit.timeout && target.timeout_secs != timeout_secs {
            return Err(at(token, "all sites must use the same Cloudflare timeout"));
        }
        target.timeout_secs = timeout_secs;
        explicit.timeout = true;
    }
    if let Some(retries) = source.retries {
        if explicit.retries && target.retries != retries {
            return Err(at(token, "all sites must use the same Cloudflare retries"));
        }
        target.retries = retries;
        explicit.retries = true;
    }
    Ok(())
}

#[derive(Default)]
struct HostupExplicit {
    api_token_env: bool,
    timeout: bool,
    retries: bool,
    global_configured: bool,
}

struct ParsedHostup {
    api_token: Option<String>,
    api_token_env: Option<String>,
    api_base: Option<String>,
    timeout_secs: Option<u64>,
    retries: Option<usize>,
}

fn hostup(directive: &Directive) -> Result<ParsedHostup> {
    let mut args = strings(&directive.args);
    if matches!(directive.name.text.as_str(), "dns" | "acme_dns") {
        if args.first() != Some(&"hostup") {
            return Err(at(&directive.name, "expected hostup DNS provider"));
        }
        args.remove(0);
    }
    let mut settings = ParsedHostup {
        api_token: None,
        api_token_env: None,
        api_base: None,
        timeout_secs: None,
        retries: None,
    };
    match args.as_slice() {
        [] if !directive.has_block => {
            return Ok(settings);
        }
        [token] if !directive.has_block => {
            settings.api_token = Some((*token).to_owned());
            return Ok(settings);
        }
        [] if directive.has_block => {}
        _ => {
            return Err(at(
                &directive.name,
                "hostup expects an optional API token or a block with api_token/api_base/timeout/retries",
            ));
        }
    }
    for child in &directive.children {
        no_children(child)?;
        one_arg(child)?;
        let value = strings(&child.args)[0];
        match child.name.text.as_str() {
            "api_token" => settings.api_token = Some(value.to_owned()),
            "api_token_env" => settings.api_token_env = Some(value.to_owned()),
            "api_base" => settings.api_base = Some(value.to_owned()),
            "timeout" => {
                let secs = duration_arg(child)?;
                if secs == 0 {
                    return Err(at(&child.args[0], "hostup timeout must be positive"));
                }
                settings.timeout_secs = Some(secs);
            }
            "retries" => settings.retries = Some(parse_number(value, &child.args[0])?),
            option => {
                return Err(at(
                    &child.name,
                    format!("unsupported hostup option {option:?}"),
                ));
            }
        }
    }
    Ok(settings)
}

fn merge_hostup(
    target: &mut HostupSettings,
    explicit: &mut HostupExplicit,
    source: ParsedHostup,
    token: &Token,
) -> Result<()> {
    if let Some(api_token) = source.api_token {
        if !target.api_token.is_empty() && target.api_token != api_token {
            return Err(at(token, "all sites must use the same HostUp API token"));
        }
        target.api_token = api_token;
    }
    if let Some(api_token_env) = source.api_token_env {
        if explicit.api_token_env && target.api_token_env != api_token_env {
            return Err(at(
                token,
                "all sites must use the same HostUp API token env var",
            ));
        }
        target.api_token_env = api_token_env;
        explicit.api_token_env = true;
    }
    if let Some(api_base) = source.api_base {
        if target
            .api_base
            .as_deref()
            .is_some_and(|existing| existing != api_base)
        {
            return Err(at(token, "all sites must use the same HostUp API URL"));
        }
        target.api_base = Some(api_base);
    }
    if let Some(timeout_secs) = source.timeout_secs {
        if explicit.timeout && target.timeout_secs != timeout_secs {
            return Err(at(token, "all sites must use the same HostUp timeout"));
        }
        target.timeout_secs = timeout_secs;
        explicit.timeout = true;
    }
    if let Some(retries) = source.retries {
        if explicit.retries && target.retries != retries {
            return Err(at(token, "all sites must use the same HostUp retries"));
        }
        target.retries = retries;
        explicit.retries = true;
    }
    Ok(())
}

fn parse_rate_limit_block(directive: &Directive) -> Result<RateLimitConfig> {
    let mut zones = Vec::new();
    let mut jitter = 0.0;
    let mut jitter_seen = false;
    let mut log_key = false;
    for child in &directive.children {
        let child_args = strings(&child.args);
        match child.name.text.as_str() {
            "zone" => {
                if child_args.len() != 1 || !child.has_block {
                    return Err(at(
                        &child.name,
                        "rate_limit zone expects a name and a block",
                    ));
                }
                let name = child_args[0].to_owned();
                let mut key = "{client_ip}".to_owned();
                let mut events: Option<u32> = None;
                let mut window_secs: Option<u64> = None;
                let mut ipv4_prefix: Option<u8> = None;
                let mut ipv6_prefix: Option<u8> = None;
                let mut matcher: Option<RequestMatcher> = None;
                for opt in &child.children {
                    let opt_args = strings(&opt.args);
                    match opt.name.text.as_str() {
                        "key" => {
                            no_children(opt)?;
                            one_arg(opt)?;
                            key = opt_args[0].to_owned();
                        }
                        "events" => {
                            no_children(opt)?;
                            one_arg(opt)?;
                            events = Some(parse_number(opt_args[0], &opt.args[0])?);
                        }
                        "window" => {
                            no_children(opt)?;
                            window_secs = Some(duration_arg(opt)?);
                        }
                        "ipv4_prefix" => {
                            no_children(opt)?;
                            one_arg(opt)?;
                            ipv4_prefix = Some(parse_number(opt_args[0], &opt.args[0])?);
                        }
                        "ipv6_prefix" => {
                            no_children(opt)?;
                            one_arg(opt)?;
                            ipv6_prefix = Some(parse_number(opt_args[0], &opt.args[0])?);
                        }
                        "match" => {
                            if !opt_args.is_empty() || !opt.has_block || opt.children.is_empty() {
                                return Err(at(
                                    &opt.name,
                                    "rate_limit zone match expects a non-empty matcher block",
                                ));
                            }
                            if matcher.is_some() {
                                return Err(at(
                                    &opt.name,
                                    "duplicate match block in rate_limit zone",
                                ));
                            }
                            let mut zone_matcher = RequestMatcher::default();
                            for rule in &opt.children {
                                no_children(rule)?;
                                add_matcher(&mut zone_matcher, &name, &rule.name, &rule.args)?;
                            }
                            zone_matcher
                                .validate()
                                .map_err(|error| at(&opt.name, error))?;
                            matcher = Some(zone_matcher);
                        }
                        other => {
                            return Err(at(
                                &opt.name,
                                format!("unsupported rate_limit zone option {other:?}"),
                            ));
                        }
                    }
                }
                let Some(events) = events else {
                    return Err(at(&child.name, "rate_limit zone requires events"));
                };
                let Some(window_secs) = window_secs else {
                    return Err(at(&child.name, "rate_limit zone requires window"));
                };
                zones.push(RateLimitZoneConfig {
                    name,
                    key,
                    events,
                    window_secs,
                    ipv4_prefix,
                    ipv6_prefix,
                    matcher,
                });
            }
            "jitter" => {
                no_children(child)?;
                one_arg(child)?;
                if jitter_seen {
                    return Err(at(&child.name, "duplicate jitter in rate_limit"));
                }
                jitter = parse_number(child_args[0], &child.args[0])?;
                jitter_seen = true;
            }
            "log_key" => {
                no_children(child)?;
                if !child_args.is_empty() {
                    return Err(at(&child.name, "log_key takes no arguments"));
                }
                log_key = true;
            }
            other => {
                return Err(at(
                    &child.name,
                    format!("unsupported rate_limit option {other:?}"),
                ));
            }
        }
    }
    let cfg = RateLimitConfig {
        zones,
        jitter,
        log_key,
    };
    cfg.validate().map_err(|error| at(&directive.name, error))?;
    Ok(cfg)
}

fn parse_waf_block(directive: &Directive) -> Result<crate::waf::WafConfig> {
    use crate::waf::{WafAction, WafBodyLimitAction, WafConfig, WafMode, WafRuleConfig, WafTarget};

    let mut cfg = WafConfig::default();
    for child in &directive.children {
        let args = strings(&child.args);
        match child.name.text.as_str() {
            "mode" => {
                no_children(child)?;
                one_arg(child)?;
                cfg.mode = match args[0] {
                    "on" => WafMode::On,
                    "detect" | "detection_only" => WafMode::DetectionOnly,
                    "off" => WafMode::Off,
                    other => {
                        return Err(at(
                            &child.args[0],
                            format!("unsupported waf mode {other:?}; expected on, detect, or off"),
                        ));
                    }
                };
                cfg.mark_explicit_mode();
            }
            "preset" => {
                no_children(child)?;
                one_arg(child)?;
                match args[0] {
                    "owasp" => cfg.preset_owasp = true,
                    other => {
                        return Err(at(
                            &child.args[0],
                            format!("unsupported waf preset {other:?}; expected owasp"),
                        ));
                    }
                }
            }
            "anomaly_threshold" => {
                no_children(child)?;
                one_arg(child)?;
                cfg.anomaly_threshold = parse_number(args[0], &child.args[0])?;
            }
            "inspect_body" => {
                no_children(child)?;
                one_arg(child)?;
                cfg.inspect_body = match args[0] {
                    "on" | "true" => true,
                    "off" | "false" => false,
                    other => {
                        return Err(at(
                            &child.args[0],
                            format!("inspect_body expects on or off, got {other:?}"),
                        ));
                    }
                };
                cfg.mark_explicit_inspect_body();
            }
            "max_body_bytes" => {
                no_children(child)?;
                one_arg(child)?;
                cfg.max_body_bytes = parse_number(args[0], &child.args[0])?;
                cfg.mark_explicit_max_body_bytes();
            }
            "body_limit_action" => {
                no_children(child)?;
                one_arg(child)?;
                cfg.body_limit_action = match args[0] {
                    "reject" => WafBodyLimitAction::Reject,
                    "process_partial" | "processpartial" => WafBodyLimitAction::ProcessPartial,
                    "skip" => WafBodyLimitAction::Skip,
                    other => {
                        return Err(at(
                            &child.args[0],
                            format!(
                                "body_limit_action expects reject, process_partial, or skip, got {other:?}"
                            ),
                        ));
                    }
                };
                cfg.mark_explicit_body_limit_action();
            }
            "status" => {
                no_children(child)?;
                one_arg(child)?;
                cfg.status = parse_number(args[0], &child.args[0])?;
            }
            "exclude_path" => {
                no_children(child)?;
                if args.is_empty() {
                    return Err(at(&child.name, "exclude_path requires at least one path"));
                }
                cfg.exclude_paths
                    .extend(args.iter().map(|path| (*path).to_owned()));
            }
            "exclude_rule" => {
                no_children(child)?;
                if args.is_empty() {
                    return Err(at(
                        &child.name,
                        "exclude_rule requires at least one rule ID",
                    ));
                }
                for tok in &child.args {
                    cfg.exclude_rules.push(parse_number(&tok.text, tok)?);
                }
            }
            "exclude_category" => {
                no_children(child)?;
                if args.is_empty() {
                    return Err(at(
                        &child.name,
                        "exclude_category requires at least one category",
                    ));
                }
                cfg.exclude_categories
                    .extend(args.iter().map(|cat| (*cat).to_owned()));
            }
            "exclude_ip" => {
                no_children(child)?;
                if args.is_empty() {
                    return Err(at(
                        &child.name,
                        "exclude_ip requires at least one IP or CIDR",
                    ));
                }
                cfg.exclude_ips
                    .extend(args.iter().map(|ip| (*ip).to_owned()));
            }
            "rules_file" => {
                no_children(child)?;
                one_arg(child)?;
                cfg.rules_files.push(resolve_source_path(&child.args[0]));
            }
            "rule" => {
                if args.len() != 1 || !child.has_block {
                    return Err(at(
                        &child.name,
                        "waf rule expects an integer ID and a block",
                    ));
                }
                let id: u32 = parse_number(args[0], &child.args[0])?;
                let mut targets = Vec::new();
                let mut pattern = String::new();
                let mut case_insensitive = true;
                let mut negate = false;
                let mut action = WafAction::Deny;
                let mut status = None;
                let mut score = 5u32;
                let mut category = None;
                let mut msg = String::new();
                for opt in &child.children {
                    let opt_args = strings(&opt.args);
                    match opt.name.text.as_str() {
                        "target" => {
                            no_children(opt)?;
                            if opt_args.is_empty() {
                                return Err(at(
                                    &opt.name,
                                    "waf rule target requires at least one target",
                                ));
                            }
                            for (idx, t) in opt_args.iter().enumerate() {
                                let target = match *t {
                                    "uri" => WafTarget::Uri,
                                    "query" => WafTarget::Query,
                                    "headers" => WafTarget::Headers,
                                    "cookies" => WafTarget::Cookies,
                                    "user_agent" => WafTarget::UserAgent,
                                    "method" => WafTarget::Method,
                                    "body" => WafTarget::Body,
                                    other if other.starts_with("header:") => {
                                        let hdr = &other["header:".len()..];
                                        if hdr.is_empty()
                                            || HeaderName::from_bytes(hdr.as_bytes()).is_err()
                                        {
                                            return Err(at(
                                                &opt.args[idx],
                                                format!("invalid waf header target {other:?}"),
                                            ));
                                        }
                                        WafTarget::Header(hdr.to_ascii_lowercase())
                                    }
                                    other => {
                                        return Err(at(
                                            &opt.args[idx],
                                            format!("unsupported waf target {other:?}"),
                                        ));
                                    }
                                };
                                targets.push(target);
                            }
                        }
                        "regex" => {
                            no_children(opt)?;
                            one_arg(opt)?;
                            pattern = opt_args[0].to_owned();
                        }
                        "case_insensitive" => {
                            no_children(opt)?;
                            one_arg(opt)?;
                            case_insensitive = match opt_args[0] {
                                "on" | "true" => true,
                                "off" | "false" => false,
                                other => {
                                    return Err(at(
                                        &opt.args[0],
                                        format!(
                                            "case_insensitive expects on or off, got {other:?}"
                                        ),
                                    ));
                                }
                            };
                        }
                        "negate" => {
                            no_children(opt)?;
                            one_arg(opt)?;
                            negate = match opt_args[0] {
                                "on" | "true" => true,
                                "off" | "false" => false,
                                other => {
                                    return Err(at(
                                        &opt.args[0],
                                        format!("negate expects on or off, got {other:?}"),
                                    ));
                                }
                            };
                        }
                        "action" => {
                            no_children(opt)?;
                            one_arg(opt)?;
                            action = match opt_args[0] {
                                "deny" | "block" => WafAction::Deny,
                                "log" => WafAction::Log,
                                "pass" => WafAction::Pass,
                                other => {
                                    return Err(at(
                                        &opt.args[0],
                                        format!("unsupported waf rule action {other:?}"),
                                    ));
                                }
                            };
                        }
                        "status" => {
                            no_children(opt)?;
                            one_arg(opt)?;
                            status = Some(parse_number(opt_args[0], &opt.args[0])?);
                        }
                        "score" => {
                            no_children(opt)?;
                            one_arg(opt)?;
                            score = parse_number(opt_args[0], &opt.args[0])?;
                        }
                        "category" => {
                            no_children(opt)?;
                            one_arg(opt)?;
                            category = Some(opt_args[0].to_owned());
                        }
                        "msg" => {
                            no_children(opt)?;
                            one_arg(opt)?;
                            msg = opt_args[0].to_owned();
                        }
                        other => {
                            return Err(at(
                                &opt.name,
                                format!("unsupported waf rule option {other:?}"),
                            ));
                        }
                    }
                }
                if targets.is_empty() {
                    return Err(at(&child.name, "waf rule requires at least one target"));
                }
                if pattern.is_empty() {
                    return Err(at(&child.name, "waf rule requires a regex pattern"));
                }
                cfg.rules.push(WafRuleConfig {
                    id,
                    targets,
                    pattern,
                    case_insensitive,
                    negate,
                    action,
                    status,
                    score,
                    category,
                    msg,
                });
            }
            other => {
                return Err(at(&child.name, format!("unsupported waf option {other:?}")));
            }
        }
    }
    let base_dir = directive
        .name
        .source
        .as_deref()
        .and_then(|source| source.parent())
        .filter(|parent| !parent.as_os_str().is_empty());
    cfg.validate(base_dir)
        .map_err(|error| at(&directive.name, error))?;
    Ok(cfg)
}

fn parse_coraza_waf_block(directive: &Directive) -> Result<crate::waf::WafConfig> {
    let mut cfg = crate::waf::WafConfig::default();
    let base_dir = directive
        .name
        .source
        .as_deref()
        .and_then(|source| source.parent())
        .filter(|parent| !parent.as_os_str().is_empty());
    for child in &directive.children {
        let args = strings(&child.args);
        match child.name.text.as_str() {
            "load_owasp_crs" => {
                no_children(child)?;
                if !args.is_empty() {
                    return Err(at(&child.name, "load_owasp_crs takes no arguments"));
                }
                cfg.preset_owasp = true;
            }
            "directives" => {
                no_children(child)?;
                one_arg(child)?;
                let child_base = child.args[0]
                    .source
                    .as_deref()
                    .and_then(|source| source.parent())
                    .filter(|parent| !parent.as_os_str().is_empty())
                    .or(base_dir);
                crate::waf::parse_seclang_directives(&child.args[0].text, child_base, &mut cfg)
                    .map_err(|error| at(&child.args[0], error))?;
            }
            "include" => {
                no_children(child)?;
                one_arg(child)?;
                cfg.rules_files.push(resolve_source_path(&child.args[0]));
            }
            other => {
                return Err(at(
                    &child.name,
                    format!("unsupported coraza_waf option {other:?}"),
                ));
            }
        }
    }
    cfg.validate(base_dir)
        .map_err(|error| at(&directive.name, error))?;
    Ok(cfg)
}

#[derive(Clone, Copy, Default)]
struct StreamSettings {
    connect_timeout: bool,
    idle_timeout: bool,
    handshake_timeout: bool,
    max_handshake_bytes: bool,
    max_sessions: bool,
}

fn merge_stream_settings(
    target: &mut StreamConfig,
    source: &StreamConfig,
    previous: &mut StreamSettings,
    specified: &StreamSettings,
    token: &Token,
) -> Result<()> {
    let settings = [
        (
            "connect_timeout",
            previous.connect_timeout,
            specified.connect_timeout,
            target.connect_timeout_secs,
            source.connect_timeout_secs,
        ),
        (
            "idle_timeout",
            previous.idle_timeout,
            specified.idle_timeout,
            target.idle_timeout_secs,
            source.idle_timeout_secs,
        ),
        (
            "handshake_timeout",
            previous.handshake_timeout,
            specified.handshake_timeout,
            target.handshake_timeout_secs,
            source.handshake_timeout_secs,
        ),
    ];
    for (name, was_set, is_set, current, new) in settings {
        if was_set && is_set && current != new {
            return Err(at(
                token,
                format!(
                    "conflicting {name} for stream port {}",
                    target.listen.port()
                ),
            ));
        }
        if is_set {
            match name {
                "connect_timeout" => target.connect_timeout_secs = new,
                "idle_timeout" => target.idle_timeout_secs = new,
                _ => target.handshake_timeout_secs = new,
            }
        }
    }
    if previous.max_handshake_bytes
        && specified.max_handshake_bytes
        && target.max_handshake_bytes != source.max_handshake_bytes
    {
        return Err(at(
            token,
            format!(
                "conflicting max_handshake_bytes for stream port {}",
                target.listen.port()
            ),
        ));
    }
    if specified.max_handshake_bytes {
        target.max_handshake_bytes = source.max_handshake_bytes;
    }
    if previous.max_sessions && specified.max_sessions && target.max_sessions != source.max_sessions
    {
        return Err(at(
            token,
            format!(
                "conflicting max_sessions for stream port {}",
                target.listen.port()
            ),
        ));
    }
    if specified.max_sessions {
        target.max_sessions = source.max_sessions;
    }
    previous.connect_timeout |= specified.connect_timeout;
    previous.idle_timeout |= specified.idle_timeout;
    previous.handshake_timeout |= specified.handshake_timeout;
    previous.max_handshake_bytes |= specified.max_handshake_bytes;
    previous.max_sessions |= specified.max_sessions;
    Ok(())
}

fn parse_tls_alpn_args(child: &Directive, dest: &mut Vec<String>) -> Result<()> {
    no_children(child)?;
    if child.args.is_empty() {
        return Err(at(
            &child.name,
            "tls_alpn requires at least one protocol name",
        ));
    }
    for arg in &child.args {
        if arg.text.is_empty() {
            return Err(at(arg, "tls_alpn must not contain empty protocol names"));
        }
        if arg.text.len() > 255 {
            return Err(at(
                arg,
                "tls_alpn protocol name exceeds RFC 7301 limit of 255 bytes",
            ));
        }
        if !dest.iter().any(|p| p == &arg.text) {
            dest.push(arg.text.clone());
        }
    }
    Ok(())
}

fn merge_stream_tls_options(
    target: &mut StreamConfig,
    source: &StreamConfig,
    source_routes: &mut [StreamRouteConfig],
) {
    let target_pure_acme = (target.tls_acme || target.dns_provider.is_some())
        && target.certificates.is_empty()
        && !target.tls_internal
        && target
            .routes
            .iter()
            .all(|r| !r.tls_internal && !r.tls_acme && r.dns_provider.is_none());
    let source_pure_acme = (source.tls_acme || source.dns_provider.is_some())
        && source.certificates.is_empty()
        && !source.tls_internal
        && source_routes
            .iter()
            .all(|r| !r.tls_internal && !r.tls_acme && r.dns_provider.is_none());
    if !(target_pure_acme
        && source_pure_acme
        && target.tls_acme == source.tls_acme
        && target.dns_provider == source.dns_provider)
    {
        if target.tls_acme || target.dns_provider.is_some() {
            let target_acme = std::mem::replace(&mut target.tls_acme, false);
            let target_dns = target.dns_provider.take();
            for route in &mut target.routes {
                route.tls_acme |= target_acme || target_dns.is_some();
                if route.dns_provider.is_none() {
                    route.dns_provider = target_dns;
                }
            }
        }
        if source.tls_acme || source.dns_provider.is_some() {
            for route in source_routes.iter_mut() {
                route.tls_acme |= source.tls_acme || source.dns_provider.is_some();
                if route.dns_provider.is_none() {
                    route.dns_provider = source.dns_provider;
                }
            }
        }
    }
    let target_pure_internal = target.tls_internal
        && target.certificates.is_empty()
        && !target.tls_acme
        && target.dns_provider.is_none()
        && target
            .routes
            .iter()
            .all(|r| !r.tls_internal && !r.tls_acme && r.dns_provider.is_none());
    let source_pure_internal = source.tls_internal
        && source.certificates.is_empty()
        && !source.tls_acme
        && source.dns_provider.is_none()
        && source_routes
            .iter()
            .all(|r| !r.tls_internal && !r.tls_acme && r.dns_provider.is_none());
    if !(target_pure_internal && source_pure_internal)
        && (target.tls_internal
            || source.tls_internal
            || target.has_explicit_route_tls_internal()
            || source_routes.iter().any(|r| r.tls_internal))
    {
        if target.tls_internal
            && !target.has_explicit_route_tls_internal()
            && target.certificates.is_empty()
        {
            for route in &mut target.routes {
                if !route.tls_acme && route.dns_provider.is_none() {
                    route.tls_internal = true;
                }
            }
        }
        if source.tls_internal
            && !source_routes.iter().any(|r| r.tls_internal)
            && source.certificates.is_empty()
        {
            for route in source_routes.iter_mut() {
                if !route.tls_acme && route.dns_provider.is_none() {
                    route.tls_internal = true;
                }
            }
        }
    }
    target.tls_internal |= source.tls_internal;
    target.tls_on_demand |= source.tls_on_demand;
    let has_unconditional_catchall = |routes: &[StreamRouteConfig]| {
        routes
            .iter()
            .any(|r| !r.has_ip_filter() && matches!(r.sni.as_deref(), None | Some("*")))
    };
    let has_any_catchall = |routes: &[StreamRouteConfig]| {
        routes
            .iter()
            .any(|r| matches!(r.sni.as_deref(), None | Some("*")))
    };
    let prepend_source_certs = has_unconditional_catchall(source_routes)
        || (has_any_catchall(source_routes) && !has_any_catchall(&target.routes));
    if prepend_source_certs {
        let mut merged = Vec::with_capacity(source.certificates.len() + target.certificates.len());
        for pair in &source.certificates {
            if !merged.contains(pair) {
                merged.push(pair.clone());
            }
        }
        for pair in &target.certificates {
            if !merged.contains(pair) {
                merged.push(pair.clone());
            }
        }
        target.certificates = merged;
    } else {
        for pair in &source.certificates {
            if !target.certificates.contains(pair) {
                target.certificates.push(pair.clone());
            }
        }
    }
    if !target.tls_alpn.is_empty() {
        let listener_alpn = std::mem::take(&mut target.tls_alpn);
        for route in &mut target.routes {
            if route.tls_alpn.is_empty() {
                route.tls_alpn = listener_alpn.clone();
            }
        }
    }
    if !source.tls_alpn.is_empty() {
        for route in source_routes.iter_mut() {
            if route.tls_alpn.is_empty() {
                route.tls_alpn = source.tls_alpn.clone();
            }
        }
    }
}

struct StreamAddress {
    mode: StreamMode,
    sni: Option<String>,
    port_start: u16,
    port_end: u16,
    listen: Option<IpAddr>,
}

fn stream_address(token: &Token) -> Result<StreamAddress> {
    let address = &token.text;
    let (scheme, rest) = address.split_once("://").ok_or_else(|| {
        anyhow!(
            "{}:{}: invalid stream address {address:?}",
            token.line,
            token.column
        )
    })?;
    let (host, port_spec) = if let Some(p) = rest.strip_prefix(':') {
        ("", p)
    } else if rest.starts_with('[') {
        crate::config::split_authority_host_port(rest).ok_or_else(|| {
            anyhow!(
                "{}:{}: {address:?} requires a bracketed IPv6 host and explicit listener port",
                token.line,
                token.column
            )
        })?
    } else {
        rest.rsplit_once(':').ok_or_else(|| {
            anyhow!(
                "{}:{}: {address:?} requires an explicit listener port",
                token.line,
                token.column
            )
        })?
    };
    if port_spec.is_empty()
        || host.is_empty() && !rest.starts_with(':')
        || matches!(scheme, "tls" | "quic" if host.is_empty())
    {
        return Err(at(token, format!("invalid stream address {address:?}")));
    }
    if !host.is_empty() && !host.starts_with('[') && host.matches(':').count() != 0 {
        return Err(at(
            token,
            "IPv6 listener addresses must be written in brackets, for example tcp://[::1]:5432",
        ));
    }
    let (port_start, port_end) =
        crate::config::parse_port_or_range(port_spec, &format!("stream address {address:?}"))
            .map_err(|e| at(token, e))?;
    if matches!(scheme, "tcp" | "udp" if host.is_empty()) {
        return Ok(StreamAddress {
            mode: if scheme == "udp" {
                StreamMode::Udp
            } else {
                StreamMode::Tcp
            },
            sni: None,
            port_start,
            port_end,
            listen: None,
        });
    }
    let single_port_url = format!("{scheme}://{host}:{port_start}");
    let url = url::Url::parse(&single_port_url).map_err(|error| {
        anyhow!(
            "{}:{}: invalid stream address {address:?}: {error}",
            token.line,
            token.column
        )
    })?;
    if url.path() != ""
        || url.query().is_some()
        || url.fragment().is_some()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.port() != Some(port_start)
    {
        return Err(at(
            token,
            "stream address must contain only scheme, host and listener port",
        ));
    }
    match scheme {
        "tls" | "quic" => {
            let host = url.host_str().ok_or_else(|| {
                anyhow!(
                    "{}:{}: {scheme}:// requires an SNI name or * for fallback",
                    token.line,
                    token.column
                )
            })?;
            Ok(StreamAddress {
                mode: if scheme == "quic" {
                    StreamMode::QuicPassthrough
                } else {
                    StreamMode::TlsPassthrough
                },
                sni: Some(host.trim_end_matches('.').to_ascii_lowercase()),
                port_start,
                port_end,
                listen: None,
            })
        }
        "tcp" | "udp" => {
            let listen = url
                .host_str()
                .map(|host| {
                    host.trim_start_matches('[')
                        .trim_end_matches(']')
                        .parse()
                        .map_err(|_| {
                            anyhow!(
                                "{}:{}: {scheme}:// listener must be :port or an IP:port, not a hostname",
                                token.line,
                                token.column
                            )
                        })
                })
                .transpose()?;
            Ok(StreamAddress {
                mode: if scheme == "udp" {
                    StreamMode::Udp
                } else {
                    StreamMode::Tcp
                },
                sni: None,
                port_start,
                port_end,
                listen,
            })
        }
        scheme => Err(at(token, format!("unsupported stream scheme {scheme:?}"))),
    }
}

struct SiteAddress {
    host: String,
    tls: bool,
    explicit_http: bool,
    port: Option<u16>,
    unix_bind: Option<(PathBuf, Option<u32>)>,
}

fn resolve_token_unix_path(mut path: PathBuf, token: &Token) -> PathBuf {
    if !path.is_absolute()
        && let Some(parent) = token.source.as_deref().and_then(|s| s.parent())
        && !parent.as_os_str().is_empty()
    {
        path = parent.join(path);
    }
    path
}

fn site_address(
    address: &str,
    token: &Token,
    automatic_https: bool,
    http_port: u16,
    https_port: u16,
) -> Result<SiteAddress> {
    if let Some(res) = crate::config::parse_unix_bind_spec(address) {
        let (path, mode) = res.map_err(|err| at(token, err))?;
        return Ok(SiteAddress {
            host: "*".to_owned(),
            tls: false,
            explicit_http: false,
            port: None,
            unix_bind: Some((resolve_token_unix_path(path, token), mode)),
        });
    }
    let (scheme, rest) = address
        .split_once("://")
        .map_or((None, address), |(scheme, rest)| (Some(scheme), rest));
    let explicit_http = scheme == Some("http");
    if scheme.is_some_and(|scheme| !matches!(scheme, "http" | "https")) {
        return Err(at(token, format!("unsupported site scheme in {address:?}")));
    }
    if scheme.is_some()
        && let Some(res) = crate::config::parse_unix_bind_spec(rest)
    {
        let (path, mode) = res.map_err(|err| at(token, err))?;
        return Ok(SiteAddress {
            host: "*".to_owned(),
            tls: scheme == Some("https"),
            explicit_http,
            port: None,
            unix_bind: Some((resolve_token_unix_path(path, token), mode)),
        });
    }
    if rest.contains('/') || rest.contains('?') || rest.contains('#') || rest.contains('@') {
        return Err(at(
            token,
            "site address must not contain a path, query or userinfo",
        ));
    }
    if rest.is_empty() {
        if scheme == Some("https") {
            return Err(at(token, "https:// without a hostname is not supported"));
        }
        return Ok(SiteAddress {
            host: "*".to_owned(),
            tls: false,
            explicit_http,
            port: None,
            unix_bind: None,
        });
    }
    if rest == "*" {
        let tls = site_tls(
            scheme,
            None,
            false,
            automatic_https,
            http_port,
            https_port,
            token,
        )?;
        return Ok(SiteAddress {
            host: "*".to_owned(),
            tls,
            explicit_http,
            port: None,
            unix_bind: None,
        });
    }
    if let Some(port) = rest.strip_prefix("*:") {
        let port = parse_port(port, token)?;
        return Ok(SiteAddress {
            host: "*".to_owned(),
            tls: site_tls(
                scheme,
                Some(port),
                false,
                automatic_https,
                http_port,
                https_port,
                token,
            )?,
            explicit_http,
            port: Some(port),
            unix_bind: None,
        });
    }
    if let Some(port) = rest.strip_prefix(':') {
        let port = parse_port(port, token)?;
        return Ok(SiteAddress {
            host: "*".to_owned(),
            tls: site_tls(
                scheme,
                Some(port),
                false,
                automatic_https,
                http_port,
                https_port,
                token,
            )?,
            explicit_http,
            port: Some(port),
            unix_bind: None,
        });
    }
    let url = url::Url::parse(&format!("http://{rest}")).map_err(|_| {
        anyhow!(
            "{}:{}: invalid site address {address:?}",
            token.line,
            token.column
        )
    })?;
    let host = url
        .host_str()
        .ok_or_else(|| {
            anyhow!(
                "{}:{}: site address has no hostname",
                token.line,
                token.column
            )
        })?
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let host_end = if rest.starts_with('[') {
        rest.find(']').map_or(rest.len(), |end| end + 1)
    } else {
        rest.find(':').unwrap_or(rest.len())
    };
    let port = rest[host_end..]
        .strip_prefix(':')
        .map(|value| parse_port(value, token))
        .transpose()?;
    let tls = site_tls(
        scheme,
        port,
        true,
        automatic_https,
        http_port,
        https_port,
        token,
    )?;
    Ok(SiteAddress {
        host,
        tls,
        explicit_http,
        port,
        unix_bind: None,
    })
}

fn site_tls(
    scheme: Option<&str>,
    port: Option<u16>,
    has_host: bool,
    automatic_https: bool,
    http_port: u16,
    https_port: u16,
    token: &Token,
) -> Result<bool> {
    match scheme {
        Some("http") if port == Some(https_port) => Err(at(
            token,
            "http:// conflicts with the configured HTTPS port",
        )),
        Some("https") if port == Some(http_port) => Err(at(
            token,
            "https:// conflicts with the configured HTTP port",
        )),
        Some("http") => Ok(false),
        Some("https") => Ok(true),
        _ if port == Some(http_port) => Ok(false),
        _ => Ok(automatic_https && (has_host || port == Some(https_port))),
    }
}

fn set_root(site: &mut SiteConfig, root: PathBuf, token: &Token) -> Result<()> {
    if site.root.as_ref().is_some_and(|current| *current != root) {
        return Err(at(token, "conflicting site root paths"));
    }
    site.root = Some(root);
    Ok(())
}

fn set_email(config: &mut Config, email: &str, token: &Token) -> Result<()> {
    if config
        .email
        .as_deref()
        .is_some_and(|current| current != email)
    {
        return Err(at(token, "all sites must use the same ACME email"));
    }
    config.email = Some(email.to_owned());
    Ok(())
}

fn needs_http_routes(directive: &Directive) -> bool {
    let name = directive.name.text.as_str();
    name.starts_with('@')
        || matches!(
            name,
            "handle"
                | "handle_path"
                | "handle_errors"
                | "route"
                | "rewrite"
                | "try_files"
                | "error"
                | "rate_limit"
                | "waf"
                | "coraza_waf"
        )
        || name == "header"
            && (directive.args.len() > 2
                || directive
                    .args
                    .first()
                    .is_some_and(|token| token.text.starts_with(['+', '-', '?', '>']))
                || directive.children.iter().any(|child| {
                    child.has_block
                        || matches!(child.name.text.as_str(), "defer" | "match")
                        || child.name.text.starts_with(['+', '-', '?', '>'])
                        || child.args.len() > 1
                }))
        || matches!(
            name,
            "reverse_proxy" | "file_server" | "header" | "respond" | "s3_decoy"
        ) && directive.args.first().is_some_and(|token| {
            !token.quoted
                && (token.text.starts_with('@')
                    || name != "respond" && token.text.starts_with('/')
                    || matches!(name, "header" | "s3_decoy") && token.text == "*")
        })
        || name == "access_log"
            && (directive.args.len() > 1
                || directive.args.first().is_some_and(|token| {
                    !token.quoted && (token.text.starts_with(['@', '/']) || token.text == "*")
                }))
}

fn route_root(directive: &Directive, root: &mut PathBuf, used: &mut bool) -> Result<()> {
    no_children(directive)?;
    let path_tok = match directive.args.as_slice() {
        [tok] => tok,
        [star, tok] if star.text == "*" => tok,
        _ => {
            return Err(at(
                &directive.name,
                "root expects a path and no request matcher",
            ));
        }
    };
    let resolved = resolve_root_path(path_tok);
    if *used && *root != resolved {
        return Err(at(&directive.name, "conflicting root paths in one block"));
    }
    *root = resolved;
    *used = true;
    Ok(())
}

fn take_matcher<'a>(
    directive: &'a Directive,
    named: &BTreeMap<String, RequestMatcher>,
) -> Result<(RequestMatcher, &'a [Token])> {
    let mut args = directive.args.as_slice();
    if directive.name.text == "try_files" || directive.name.text == "rewrite" && args.len() == 1 {
        return Ok((RequestMatcher::default(), args));
    }
    let mut matcher = RequestMatcher::default();
    if let Some((first, rest)) = args.split_first()
        && !first.quoted
    {
        let value = &first.text;
        if value.starts_with('@') {
            matcher = named
                .get(value)
                .ok_or_else(|| at(first, format!("undefined HTTP matcher {value:?}")))?
                .clone();
            args = rest;
        } else if value.starts_with('/') {
            validate_match_path(value).map_err(|error| at(first, error))?;
            matcher.paths.push(value.clone());
            args = rest;
        } else if value == "*" {
            args = rest;
        }
    }
    Ok((matcher, args))
}

fn collect_http_matchers(
    directives: &[Directive],
    matchers: &BTreeMap<String, RequestMatcher>,
) -> Result<BTreeMap<String, RequestMatcher>> {
    let mut local_matchers = matchers.clone();
    for directive in directives.iter().filter(|d| d.name.text.starts_with('@')) {
        if local_matchers.contains_key(&directive.name.text) {
            return Err(at(&directive.name, "duplicate named HTTP matcher"));
        }
        local_matchers.insert(directive.name.text.clone(), named_matcher(directive)?);
    }
    Ok(local_matchers)
}

fn named_matcher(directive: &Directive) -> Result<RequestMatcher> {
    if directive.name.text.len() < 2 || directive.has_block && !directive.args.is_empty() {
        return Err(at(
            &directive.name,
            "expected a named HTTP matcher with either a rule or a block",
        ));
    }
    let mut matcher = RequestMatcher::default();
    let scope_name = &directive.name.text[1..];
    if directive.has_block {
        if directive.children.is_empty() {
            return Err(at(&directive.name, "named HTTP matcher requires a rule"));
        }
        for rule in &directive.children {
            no_children(rule)?;
            add_matcher(&mut matcher, scope_name, &rule.name, &rule.args)?;
        }
    } else if let [expression] = directive.args.as_slice()
        && expression.quoted
    {
        matcher.expression = Some(expression.text.clone());
    } else if let Some((name, args)) = directive.args.split_first() {
        add_matcher(&mut matcher, scope_name, name, args)?;
    } else {
        return Err(at(&directive.name, "named HTTP matcher requires a rule"));
    }
    matcher
        .validate()
        .map_err(|error| at(&directive.name, error))?;
    Ok(matcher)
}

fn add_matcher(
    matcher: &mut RequestMatcher,
    scope: &str,
    name: &Token,
    tokens: &[Token],
) -> Result<()> {
    if tokens.is_empty() {
        return Err(at(name, "HTTP matcher requires arguments"));
    }
    let args = tokens.iter().map(|token| token.text.clone());
    match name.text.as_str() {
        "path" => matcher.paths.extend(args),
        "method" => matcher
            .methods
            .extend(args.map(|method| method.to_ascii_uppercase())),
        "header" if tokens.len() == 1 && tokens[0].text.starts_with('!') => {
            let field = tokens[0].text[1..].to_ascii_lowercase();
            if matcher.headers.get(&field).is_some_and(|v| !v.is_empty()) {
                return Err(at(
                    name,
                    "cannot combine negated '!header' and positive 'header' matchers for the same field",
                ));
            }
            matcher.headers.insert(field, Vec::new());
        }
        "header" if tokens.len() == 2 && !tokens[0].text.starts_with('!') => {
            let field = tokens[0].text.to_ascii_lowercase();
            if matcher.headers.get(&field).is_some_and(Vec::is_empty) {
                return Err(at(
                    name,
                    "cannot combine negated '!header' and positive 'header' matchers for the same field",
                ));
            }
            matcher
                .headers
                .entry(field)
                .or_default()
                .push(tokens[1].text.clone());
        }
        "expression" => {
            let [expression] = tokens else {
                return Err(at(
                    name,
                    "expression expects a single quoted CEL expression",
                ));
            };
            if matcher
                .expression
                .replace(expression.text.clone())
                .is_some()
            {
                return Err(at(name, "duplicate expression matcher"));
            }
        }
        "path_regexp" => {
            let (capture_name, pattern) = match tokens {
                [pattern] => (scope, pattern),
                [capture, pattern] => (capture.text.as_str(), pattern),
                _ => return Err(at(name, "path_regexp expects [name] pattern")),
            };
            if matcher.path_regexp.is_some() {
                return Err(at(name, "duplicate path_regexp matcher"));
            }
            matcher.path_regexp = Some(RegexpMatcher {
                name: capture_name.to_owned(),
                pattern: pattern.text.clone(),
            });
        }
        "header_regexp" => {
            let (capture_name, field, pattern) = match tokens {
                [field, pattern] => (scope, field, pattern),
                [capture, field, pattern] => (capture.text.as_str(), field, pattern),
                _ => return Err(at(name, "header_regexp expects [name] field pattern")),
            };
            let regexp = RegexpMatcher {
                name: capture_name.to_owned(),
                pattern: pattern.text.clone(),
            };
            if matcher
                .header_regexp
                .insert(field.text.to_ascii_lowercase(), regexp)
                .is_some()
            {
                return Err(at(field, "duplicate header_regexp for this field"));
            }
        }
        "query" => {
            let query = matcher.query.get_or_insert_with(BTreeMap::new);
            for token in tokens.iter().filter(|token| !token.text.is_empty()) {
                let Some((key, value)) = token.text.split_once('=') else {
                    return Err(at(token, "query matcher expects parameter=value"));
                };
                query
                    .entry(key.to_owned())
                    .or_default()
                    .push(value.to_owned());
            }
        }
        "remote_ip" => {
            matcher.remote_ip.extend(args);
        }
        "remote_ip_file" => {
            if tokens.len() != 1 {
                return Err(at(name, "remote_ip_file expects exactly one file path"));
            }
            matcher.remote_ip_file.push(resolve_source_path(&tokens[0]));
        }
        "client_ip" => {
            matcher.client_ip.extend(args);
        }
        "client_ip_file" => {
            if tokens.len() != 1 {
                return Err(at(name, "client_ip_file expects exactly one file path"));
            }
            matcher.client_ip_file.push(resolve_source_path(&tokens[0]));
        }
        _ => {
            return Err(at(name, "unsupported HTTP matcher"));
        }
    }
    Ok(())
}

fn route_headers(directive: &Directive, args: &[Token]) -> Result<HttpAction> {
    fn operation(name: &Token, args: &[Token]) -> Result<ResponseHeader> {
        let (value, replacement) = match args {
            [] => (None, None),
            [value] => (Some(value.text.clone()), None),
            [pattern, replacement] => (Some(pattern.text.clone()), Some(replacement.text.clone())),
            _ => {
                return Err(at(
                    name,
                    "header expects a field, optional value and optional regexp replacement",
                ));
            }
        };
        let operation = ResponseHeader {
            name: name.text.trim_end_matches(':').to_owned(),
            value,
            replacement,
        };
        operation.validate().map_err(|error| at(name, error))?;
        Ok(operation)
    }
    let mut operations = Vec::new();
    let mut defer = false;
    let mut condition = None;
    if let Some((name, values)) = args.split_first() {
        operations.push(operation(name, values)?);
    }
    for child in &directive.children {
        match child.name.text.as_str() {
            "defer" if child.args.is_empty() && !child.has_block => defer = true,
            "match" if child.has_block && child.args.is_empty() && condition.is_none() => {
                let mut response = ResponseCondition::default();
                for rule in &child.children {
                    no_children(rule)?;
                    match rule.name.text.as_str() {
                        "status" if !rule.args.is_empty() => {
                            for code in &rule.args {
                                let status = if let Some(class) =
                                    code.text.strip_suffix("xx").filter(|part| part.len() == 1)
                                {
                                    parse_number(class, code)?
                                } else if code.text.len() == 3 {
                                    parse_number(&code.text, code)?
                                } else {
                                    return Err(at(
                                        code,
                                        "expected status code or class, e.g. 404 or 5xx",
                                    ));
                                };
                                response.statuses.push(status);
                            }
                        }
                        "header" => {
                            let mut parsed = RequestMatcher {
                                headers: std::mem::take(&mut response.headers),
                                ..RequestMatcher::default()
                            };
                            add_matcher(&mut parsed, "", &rule.name, &rule.args)?;
                            response.headers = parsed.headers;
                        }
                        _ => {
                            return Err(at(
                                &rule.name,
                                "response matcher expects status or header",
                            ));
                        }
                    }
                }
                condition = Some(response);
            }
            _ if args.is_empty() => {
                no_children(child)?;
                operations.push(operation(&child.name, &child.args)?);
            }
            _ => {
                return Err(at(
                    &child.name,
                    "header cannot set fields in both arguments and block",
                ));
            }
        }
    }
    if operations.is_empty() {
        return Err(at(&directive.name, "header expects at least one operation"));
    }
    Ok(HttpAction::Header {
        operations,
        defer,
        condition,
    })
}

fn path_specificity(path: &str) -> (usize, bool) {
    let bytes = path.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i = (i + 2).min(bytes.len());
            continue;
        }
        if matches!(bytes[i], b'*' | b'?' | b'[') {
            return (i, false);
        }
        i += 1;
    }
    (path.len(), true)
}

fn matcher_extra_count(matcher: &RequestMatcher) -> usize {
    usize::from(!matcher.methods.is_empty())
        + matcher.headers.len()
        + usize::from(matcher.query.is_some())
        + usize::from(matcher.path_regexp.is_some())
        + matcher.header_regexp.len()
        + usize::from(matcher.expression.is_some())
        + usize::from(!matcher.remote_ip.is_empty() || !matcher.remote_ip_file.is_empty())
        + usize::from(!matcher.client_ip.is_empty() || !matcher.client_ip_file.is_empty())
}

fn multi_path_specificity(matcher: &RequestMatcher) -> (usize, bool, usize) {
    let (prefix_len, is_exact) = matcher
        .paths
        .iter()
        .map(|p| path_specificity(p))
        .min()
        .unwrap_or((0, false));
    (prefix_len, is_exact, matcher_extra_count(matcher))
}

fn wildcard_shadows_any(pattern: &str, targets: &[String]) -> bool {
    let (prefix_len, is_exact) = path_specificity(pattern);
    if is_exact {
        return false;
    }
    let literal_prefix = &pattern[..prefix_len];
    targets
        .iter()
        .any(|target| target.starts_with(literal_prefix))
}

fn matcher_order(matcher: &RequestMatcher) -> (u8, (usize, bool, usize)) {
    let extra = matcher_extra_count(matcher);
    match matcher.paths.as_slice() {
        [] if extra == 0 => (2, (0, false, 0)),
        [path] => {
            let (prefix_len, is_exact) = path_specificity(path);
            (0, (prefix_len, is_exact, extra))
        }
        _ => (1, (0, false, extra)),
    }
}

fn respond(directive: &Directive) -> Result<RespondConfig> {
    let mut args = directive.args.as_slice();
    let mut path = None;
    if let Some((first, remaining)) = args.split_first()
        && !first.quoted
    {
        if first.text.starts_with('@') {
            return Err(at(first, "respond does not support named request matchers"));
        }
        if first.text == "*" || first.text.starts_with('/') {
            if first.text != "*" {
                path = Some(first.text.clone());
            }
            args = remaining;
        }
    }
    respond_body(directive, path, args)
}

fn respond_body(
    directive: &Directive,
    path: Option<String>,
    args: &[Token],
) -> Result<RespondConfig> {
    let is_status_only = |value: &Token| {
        !value.quoted
            && value.text.len() == 3
            && value.text.bytes().all(|byte| byte.is_ascii_digit())
    };
    let (mut body, status) = match args {
        [value] if is_status_only(value) => (None, parse_number(&value.text, value)?),
        [body] => (Some(body.text.clone()), 200),
        [body, status] => (Some(body.text.clone()), parse_number(&status.text, status)?),
        _ => {
            return Err(at(
                &directive.name,
                "respond expects [path] <body|status> [status]",
            ));
        }
    };
    let mut close = false;
    let mut headers: BTreeMap<String, String> = BTreeMap::new();
    let mut headers_ordered = Vec::new();
    for option in &directive.children {
        no_children(option)?;
        match option.name.text.as_str() {
            "body" if body.is_none() => {
                one_arg(option)?;
                body = Some(option.args[0].text.clone());
            }
            "body" => return Err(at(&option.name, "respond body already specified")),
            "close" if !close && option.args.is_empty() => close = true,
            "close" => {
                return Err(at(
                    &option.name,
                    "respond close takes no arguments and may appear only once",
                ));
            }
            "header" => {
                if option.args.len() != 2 {
                    return Err(at(&option.name, "respond header expects <name> <value>"));
                }
                let name = option.args[0].text.clone();
                let value = option.args[1].text.clone();
                HeaderName::from_bytes(name.as_bytes()).map_err(|_| {
                    at(
                        &option.args[0],
                        format!("invalid respond header name {name:?}"),
                    )
                })?;
                let stale_keys: Vec<String> = headers
                    .keys()
                    .filter(|existing| existing.eq_ignore_ascii_case(&name))
                    .cloned()
                    .collect();
                for stale in stale_keys {
                    headers.remove(&stale);
                }
                headers.insert(name.clone(), value.clone());
                if let Some(entry) =
                    headers_ordered
                        .iter_mut()
                        .find(|(existing, _): &&mut (String, String)| {
                            existing.eq_ignore_ascii_case(&name)
                        })
                {
                    *entry = (name, value);
                } else {
                    headers_ordered.push((name, value));
                }
            }
            other => {
                return Err(at(
                    &option.name,
                    format!("unsupported respond option {other:?}"),
                ));
            }
        }
    }
    let response = RespondConfig {
        path,
        status,
        implicit_status: matches!(args, [value] if !is_status_only(value)),
        body: body.unwrap_or_default(),
        close,
        headers,
        headers_ordered,
    };
    response
        .validate()
        .map_err(|error| at(&directive.name, error))?;
    Ok(response)
}

fn response_header(site: &mut SiteConfig, token: &Token, values: &[&str]) -> Result<()> {
    if let [name, values @ ..] = values
        && !values.is_empty()
        && !name.starts_with(['-', '+', '?', '<', '>'])
    {
        HeaderName::from_bytes(name.as_bytes()).map_err(|_| {
            anyhow!(
                "{}:{}: invalid header name {name:?}",
                token.line,
                token.column
            )
        })?;
        let value = values.join(" ");
        HeaderValue::from_str(&value).map_err(|_| {
            anyhow!(
                "{}:{}: invalid value for response header {name}",
                token.line,
                token.column
            )
        })?;
        let stale_keys: Vec<String> = site
            .response_headers
            .keys()
            .filter(|existing| existing.eq_ignore_ascii_case(name))
            .cloned()
            .collect();
        for stale in stale_keys {
            site.response_headers.remove(&stale);
        }
        site.response_headers
            .insert((*name).to_owned(), value.clone());
        if let Some(entry) = site
            .response_headers_ordered
            .iter_mut()
            .find(|(existing, _)| existing.eq_ignore_ascii_case(name))
        {
            *entry = ((*name).to_owned(), value);
        } else {
            site.response_headers_ordered
                .push(((*name).to_owned(), value));
        }
        return Ok(());
    }
    Err(at(
        token,
        "header expects a name and value; mutations and matchers are not supported",
    ))
}

fn http_upstreams(upstream: &str, token: &Token) -> Result<Vec<String>> {
    crate::config::expand_http_upstream_spec(upstream, true).map_err(|e| at(token, e))
}

fn convert_upstream_to_h2c(upstream: &str, allow_https_h2: bool, token: &Token) -> Result<String> {
    if let Some((is_h2c, path)) = crate::config::parse_http_unix_upstream(upstream) {
        if is_h2c {
            return Ok(upstream.to_owned());
        }
        return Ok(format!("h2c+unix/{path}"));
    }
    if let Some(rest) = upstream.strip_prefix("http://") {
        return Ok(format!("h2c://{rest}"));
    }
    if upstream.starts_with("h2c://") {
        return Ok(upstream.to_owned());
    }
    if allow_https_h2 && upstream.starts_with("https://") {
        return Ok(upstream.to_owned());
    }
    Err(at(
        token,
        format!("transport http versions h2c cannot be used with upstream {upstream:?}"),
    ))
}

fn udp_upstream(upstream: &str, token: &Token) -> Result<String> {
    if crate::config::parse_unix_socket_path(upstream).is_some()
        || upstream.starts_with("unix/")
        || upstream.starts_with("unix:")
    {
        return Err(at(
            token,
            format!(
                "Unix domain socket upstreams are not supported on UDP or QUIC streams: {upstream:?}"
            ),
        ));
    }
    let upstream = upstream.strip_prefix("udp/").unwrap_or(upstream);
    if upstream.contains("://") || upstream.starts_with("tcp/") {
        return Err(at(token, format!("unsupported UDP upstream {upstream:?}")));
    }
    Ok(upstream.to_owned())
}

fn tcp_upstream(upstream: &str, token: &Token) -> Result<String> {
    if crate::config::parse_unix_socket_path(upstream).is_some() {
        return Ok(upstream.to_owned());
    }
    let upstream = upstream.strip_prefix("tcp/").unwrap_or(upstream);
    if upstream.contains("://") || upstream.starts_with("udp/") || upstream.starts_with("unix/") {
        return Err(at(token, format!("unsupported TCP upstream {upstream:?}")));
    }
    Ok(upstream.to_owned())
}

fn resolve_source_path(token: &Token) -> PathBuf {
    let path = PathBuf::from(&token.text);
    if path.as_os_str().is_empty() || path.is_absolute() {
        return path;
    }
    if let Some(parent) = token.source.as_deref().and_then(|source| source.parent())
        && !parent.as_os_str().is_empty()
    {
        return parent.join(path);
    }
    path
}

fn resolve_root_path(token: &Token) -> PathBuf {
    let path = PathBuf::from(&token.text);
    if path.as_os_str().is_empty() || path.is_absolute() || path == std::path::Path::new(".") {
        return path;
    }
    if let Some(parent) = token.source.as_deref().and_then(|source| source.parent())
        && !parent.as_os_str().is_empty()
    {
        let joined = parent.join(&path);
        if joined.exists() || !path.exists() {
            return joined;
        }
    }
    path
}

fn parse_layer4_listen_range(
    value: &str,
    default_bind: IpAddr,
    token: &Token,
) -> Result<(bool, bool, IpAddr, u16, u16)> {
    let (is_udp, address) = if let Some(rest) = value.strip_prefix("udp://") {
        (true, rest)
    } else if let Some(rest) = value.strip_prefix("udp/") {
        (true, rest)
    } else if let Some(rest) = value.strip_prefix("tcp://") {
        (false, rest)
    } else if let Some(rest) = value.strip_prefix("tcp/") {
        (false, rest)
    } else {
        (false, value)
    };
    if address.contains('/') {
        return Err(at(
            token,
            format!("unsupported listener network in {value:?}"),
        ));
    }
    let (explicit_ip, with_ip) = if let Some(port) = address.strip_prefix(':') {
        let formatted = match default_bind {
            IpAddr::V4(v4) => format!("{v4}:{port}"),
            IpAddr::V6(v6) => format!("[{v6}]:{port}"),
        };
        (false, formatted)
    } else {
        (true, address.to_owned())
    };
    let proto = if is_udp { "UDP" } else { "TCP" };
    let (ip, start, end) = crate::config::parse_socket_addr_or_range(&with_ip)
        .map_err(|e| at(token, format!("invalid {proto} listener {value:?}: {e}")))?;
    Ok((is_udp, explicit_ip, ip, start, end))
}

fn parse_listen(value: &str, default_bind: IpAddr, token: &Token) -> Result<(bool, SocketAddr)> {
    let address = value.strip_prefix("tcp/").unwrap_or(value);
    if address.contains('/') {
        return Err(at(
            token,
            format!("unsupported listener network in {value:?}"),
        ));
    }
    let (explicit_ip, address) = if let Some(port) = address.strip_prefix(':') {
        let formatted = match default_bind {
            IpAddr::V4(v4) => format!("{v4}:{port}"),
            IpAddr::V6(v6) => format!("[{v6}]:{port}"),
        };
        (false, formatted)
    } else {
        (true, address.to_owned())
    };
    let parsed = address.parse().map_err(|_| {
        anyhow!(
            "{}:{}: invalid TCP listener {value:?}",
            token.line,
            token.column
        )
    })?;
    Ok((explicit_ip, parsed))
}

fn parse_ip(value: &str, token: &Token) -> Result<IpAddr> {
    value.parse().map_err(|_| {
        anyhow!(
            "{}:{}: invalid bind address {value:?}",
            token.line,
            token.column
        )
    })
}

fn parse_port(value: &str, token: &Token) -> Result<u16> {
    let port = parse_number(value, token)?;
    if port == 0 {
        return Err(at(token, "port must be in 1..65535"));
    }
    Ok(port)
}

fn parse_max_streams_per_conn(directive: &Directive) -> Result<usize> {
    no_children(directive)?;
    one_arg(directive)?;
    let token = &directive.args[0];
    if token.text == "auto" {
        Ok(0)
    } else {
        Ok(parse_number::<u32>(&token.text, token)? as usize)
    }
}

fn parse_optional_bool_flag(directive: &Directive) -> Result<bool> {
    match directive.args.as_slice() {
        [] => Ok(true),
        [arg] => match arg.text.as_str() {
            "on" | "true" => Ok(true),
            "off" | "false" => Ok(false),
            other => Err(at(
                arg,
                format!(
                    "unsupported {} value {other:?}; expected on, off, or no argument",
                    directive.name.text
                ),
            )),
        },
        _ => Err(at(
            &directive.name,
            format!("{} expects at most one argument", directive.name.text),
        )),
    }
}

fn parse_duration_secs(value: &str, token: &Token) -> Result<u64> {
    let duration = parse_duration(value)
        .map_err(|message| anyhow!("{}:{}: {message}", token.line, token.column))?;
    if duration.subsec_nanos() != 0 {
        return Err(at(token, "this setting requires a whole number of seconds"));
    }
    Ok(duration.as_secs())
}

fn parse_size_bytes(raw: &str, token: &Token) -> Result<u64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(at(token, format!("invalid byte size {raw:?}")));
    }
    let split = trimmed
        .find(|ch: char| !ch.is_ascii_digit())
        .unwrap_or(trimmed.len());
    let (digits, unit) = trimmed.split_at(split);
    if digits.is_empty() {
        return Err(at(token, format!("invalid byte size {raw:?}")));
    }
    let count: u64 = digits
        .parse()
        .map_err(|_| at(token, format!("invalid byte size {raw:?}")))?;
    let mult: u64 = match unit.to_ascii_lowercase().as_str() {
        "" | "b" => 1,
        "k" | "kb" | "kib" => 1024,
        "m" | "mb" | "mib" => 1024 * 1024,
        "g" | "gb" | "gib" => 1024 * 1024 * 1024,
        _ => return Err(at(token, format!("unsupported byte size unit in {raw:?}"))),
    };
    count
        .checked_mul(mult)
        .ok_or_else(|| at(token, format!("byte size overflow in {raw:?}")))
}

fn parse_number<T: std::str::FromStr>(value: &str, token: &Token) -> Result<T> {
    value
        .parse()
        .map_err(|_| anyhow!("{}:{}: invalid number {value:?}", token.line, token.column))
}

fn duration_arg(directive: &Directive) -> Result<u64> {
    one_arg(directive)?;
    let value = &directive.args[0];
    let duration = parse_duration(&value.text)
        .map_err(|message| anyhow!("{}:{}: {message}", value.line, value.column))?;
    if duration.subsec_nanos() != 0 {
        return Err(at(value, "this setting requires a whole number of seconds"));
    }
    Ok(duration.as_secs())
}

fn duration_or_off_arg(directive: &Directive) -> Result<u64> {
    one_arg(directive)?;
    if directive.args[0].text == "off" {
        return Ok(0);
    }
    duration_arg(directive)
}

pub(super) fn parse_duration(input: &str) -> std::result::Result<Duration, String> {
    if input.is_empty() || input.starts_with('-') {
        return Err(format!("invalid duration {input:?}"));
    }
    if input.bytes().all(|byte| byte.is_ascii_digit()) {
        let seconds = input
            .parse::<u64>()
            .map_err(|_| format!("invalid duration {input:?}"))?;
        return Ok(Duration::from_secs(seconds));
    }
    let mut rest = input;
    let mut total = Duration::ZERO;
    while !rest.is_empty() {
        let digits = rest
            .find(|character: char| !character.is_ascii_digit())
            .ok_or_else(|| format!("duration unit is missing in {input:?}"))?;
        let (whole, after_whole) = rest.split_at(digits);
        let (fraction, after_number) = if let Some(after_dot) = after_whole.strip_prefix('.') {
            let end = after_dot
                .find(|character: char| !character.is_ascii_digit())
                .unwrap_or(after_dot.len());
            if end == 0 {
                return Err(format!("invalid duration {input:?}"));
            }
            (&after_dot[..end], &after_dot[end..])
        } else {
            ("", after_whole)
        };
        let unit_end = after_number
            .find(|character: char| character.is_ascii_digit())
            .unwrap_or(after_number.len());
        let (unit, remainder) = after_number.split_at(unit_end);
        let seconds_per_unit = match unit {
            "ms" => 0.001,
            "s" => 1.0,
            "m" => 60.0,
            "h" => 3600.0,
            "d" => 86400.0,
            _ => return Err(format!("unknown duration unit {unit:?}")),
        };
        let seconds = whole
            .parse::<u64>()
            .map_err(|_| format!("invalid duration {input:?}"))? as f64
            * seconds_per_unit;
        let fraction = if fraction.is_empty() {
            0.0
        } else {
            format!("0.{fraction}")
                .parse::<f64>()
                .map_err(|_| format!("invalid duration {input:?}"))?
                * seconds_per_unit
        };
        total = total
            .checked_add(
                Duration::try_from_secs_f64(seconds + fraction)
                    .map_err(|_| format!("duration is too large {input:?}"))?,
            )
            .ok_or_else(|| format!("duration is too large {input:?}"))?;
        rest = remainder;
    }
    Ok(total)
}

fn at(token: &Token, message: impl std::fmt::Display) -> anyhow::Error {
    token.error(message)
}

fn strings(tokens: &[Token]) -> Vec<&str> {
    tokens.iter().map(|token| token.text.as_str()).collect()
}

fn one_arg(directive: &Directive) -> Result<()> {
    if directive.args.len() != 1 {
        return Err(at(&directive.name, "expected exactly one argument"));
    }
    Ok(())
}

fn no_children(directive: &Directive) -> Result<()> {
    if directive.has_block {
        return Err(at(&directive.name, "directive does not accept a block"));
    }
    Ok(())
}

pub(super) fn build(tokens: &[Token]) -> Result<Config> {
    let directives = directives::parse(tokens)?;
    let mut builder = Builder::new();
    for (index, directive) in directives.iter().enumerate() {
        if directive.name.text.is_empty() {
            if index != 0 || !directive.args.is_empty() {
                return Err(at(
                    &directive.name,
                    "global options must be the first block",
                ));
            }
            for option in &directive.children {
                if option.name.text == "default_bind" {
                    builder.global(option)?;
                }
            }
            for option in &directive.children {
                if !matches!(option.name.text.as_str(), "default_bind" | "layer4") {
                    builder.global(option)?;
                }
            }
            for option in &directive.children {
                if option.name.text == "layer4" {
                    builder.global(option)?;
                }
            }
        } else if directive.name.text.starts_with("tls://")
            || directive.name.text.starts_with("tcp://")
            || directive.name.text.starts_with("udp://")
            || directive.name.text.starts_with("quic://")
        {
            builder.stream_site(directive)?;
        } else {
            builder.site(directive)?;
        }
    }
    let listeners = builder.config.https_listeners();
    if let Some(primary) = listeners
        .iter()
        .find(|address| address.port() == builder.default_https_port)
        .or_else(|| listeners.first().filter(|_| listeners.len() == 1))
    {
        builder.config.https_addr = *primary;
    }
    if builder.config.default_dns_provider.is_none()
        && builder.hostup_explicit.global_configured
        && !builder.cloudflare_explicit.global_configured
    {
        builder.config.default_dns_provider = Some(DnsChallengeProvider::Hostup);
    }
    builder.config.validate()?;
    builder.config.record_ip_set_source_files();
    Ok(builder.config)
}
