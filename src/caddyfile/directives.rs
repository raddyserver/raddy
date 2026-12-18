use anyhow::{Result, bail};

use super::lexer::Token;

#[derive(Clone, Debug)]
pub struct Directive {
    pub name: Token,
    pub args: Vec<Token>,
    pub children: Vec<Directive>,
    pub has_block: bool,
}

pub fn parse(tokens: &[Token]) -> Result<Vec<Directive>> {
    let mut cursor = 0;
    parse_directives(tokens, &mut cursor, 0)
}

fn parse_directives(tokens: &[Token], cursor: &mut usize, depth: usize) -> Result<Vec<Directive>> {
    if depth > 48 {
        bail!("Caddyfile nesting exceeds 48 blocks");
    }
    let mut directives = Vec::new();
    while *cursor < tokens.len() {
        let mut name = tokens[*cursor].clone();
        *cursor += 1;
        if name.structural {
            if name.text == "}" {
                if depth > 0 {
                    return Ok(directives);
                }
                return Err(name.error("unexpected closing brace"));
            }
            name.text.clear();
            directives.push(Directive {
                name,
                args: Vec::new(),
                children: parse_directives(tokens, cursor, depth + 1)?,
                has_block: true,
            });
            continue;
        }
        let mut directive = Directive {
            name,
            args: Vec::new(),
            children: Vec::new(),
            has_block: false,
        };
        while let Some(token) = tokens.get(*cursor) {
            if token.structural {
                if token.text == "{" {
                    *cursor += 1;
                    directive.children = parse_directives(tokens, cursor, depth + 1)?;
                    directive.has_block = true;
                }
                break;
            }
            if token.new_line {
                let previous = directive.args.last().unwrap_or(&directive.name);
                if depth != 0
                    || !previous.text.ends_with(',')
                    || directive.name.text.starts_with("tcp://")
                    || directive.name.text.starts_with("tls://")
                {
                    break;
                }
            }
            if fixed_argument_count(&directive) == Some(directive.args.len()) {
                break;
            }
            directive.args.push(token.clone());
            *cursor += 1;
        }
        directives.push(directive);
    }
    if depth > 0 {
        bail!("unclosed block in Caddyfile");
    }
    Ok(directives)
}

/// Число аргументов, после которого директива заканчивается.
/// Позволяет писать директивы в одну строку: `root * ./public`.
fn fixed_argument_count(directive: &Directive) -> Option<usize> {
    match directive.name.text.as_str() {
        "tls" => match directive.args.first().map(|token| token.text.as_str()) {
            Some("off" | "force_automate" | "internal") => Some(1),
            Some("sni") => None,
            Some(value) if value.contains('@') && !value.contains('/') && !value.contains('\\') => {
                Some(1)
            }
            Some(_) => Some(2),
            None => None,
        },
        "access_log" => match directive.args.first().map(|token| token.text.as_str()) {
            Some(value) if value.starts_with('/') || value.starts_with('@') || value == "*" => {
                Some(2)
            }
            Some(_) => Some(1),
            None => None,
        },
        "root" if directive.args.first().map(|token| token.text.as_str()) == Some("*") => Some(2),
        "root" => Some(1),
        "email"
        | "acme_ca"
        | "data_dir"
        | "default_bind"
        | "http_port"
        | "https_port"
        | "http_addr"
        | "https_addr"
        | "tls_cipher_preference"
        | "tls_prefer_server_ciphers"
        | "tls_min_version"
        | "tls_session_tickets"
        | "tls_alpn_mode"
        | "tls_trusted_ca_certs"
        | "tls_server_name"
        | "profile"
        | "http1_profile"
        | "server_header"
        | "client_header_timeout"
        | "keepalive_timeout"
        | "h2c_retry_stale_get"
        | "upgrade_timeout"
        | "upgrade_drain_timeout"
        | "health_check_type"
        | "health_tls_sni"
        | "health_http_path"
        | "health_rise"
        | "health_fall"
        | "asn_db"
        | "asn_mmdb"
        | "top_asns"
        | "small_drop_min_bytes"
        | "small_drop_max_bytes"
        | "capture_failed_hellos"
        | "failed_hello_ring"
        | "failed_hello_ring_size"
        | "stall_timeout"
        | "max_sni_labels"
        | "auto_https"
        | "request_timeout"
        | "max_connections"
        | "max_connections_per_ip"
        | "metrics_addr"
        | "log_level"
        | "max_header_size"
        | "max_request_line_size"
        | "static_cache_entries"
        | "static_cache_ttl"
        | "h2_keepalive_interval"
        | "h2_keepalive_timeout"
        | "h2_max_frame_size"
        | "h2_profile"
        | "h2_max_concurrent_streams"
        | "h2_initial_stream_window_size"
        | "h2_initial_connection_window_size"
        | "h2_stream_window_limit"
        | "client_body_buffer_size"
        | "h2c_initial_stream_window_size"
        | "h2c_initial_connection_window_size"
        | "upgrade_binary"
        | "freebind"
        | "trusted_proxies_file"
        | "remote_ip_file"
        | "client_ip_file"
        | "fail_duration"
        | "flush_interval"
        | "max_fails"
        | "health_interval"
        | "health_timeout"
        | "stream_connect_timeout"
        | "stream_idle_timeout"
        | "stream_handshake_timeout"
        | "stream_max_handshake_bytes"
        | "connect_timeout"
        | "http1_pool"
        | "max_streams_per_conn"
        | "response_header_timeout"
        | "idle_timeout"
        | "handshake_timeout"
        | "max_handshake_bytes"
        | "api_token"
        | "api_token_env"
        | "zone_token"
        | "api_base"
        | "timeout"
        | "retries"
        | "bind"
        | "ca"
        | "proxy_protocol"
        | "half_close_timeout"
        | "key"
        | "events"
        | "window"
        | "ipv4_prefix"
        | "ipv6_prefix"
        | "jitter"
        | "mode"
        | "preset"
        | "anomaly_threshold"
        | "inspect_body"
        | "max_body_bytes"
        | "body_limit_action"
        | "rules_file"
        | "regex"
        | "action"
        | "score"
        | "msg"
        | "path_prefix"
        | "session_idle_timeout"
        | "per_session_ring_bytes"
        | "max_total_ring_bytes"
        | "max_sessions"
        | "stall_reconnect"
        | "hmac_secret"
        | "max_skew"
        | "max_entries"
        | "ru_asn_alert_threshold"
        | "failure_window"
        | "variant"
        | "fraction"
        | "tls_record_max_bytes"
        | "initial_window_bytes"
        | "chunk_bytes"
        | "chunk_delay_ms"
        | "h2_padding_bytes"
        | "node_id"
        | "shared_secret"
        | "marker_header"
        | "max_transit_conns"
        | "max_transit_bps"
        | "marker_ttl"
        | "ping_interval"
        | "ping_timeout"
        | "fall"
        | "rise"
        | "decoy_mode"
        | "restart_grace"
        | "quantum_bytes"
        | "interactive_threshold_bytes"
        | "per_user_rate_bps"
        | "node_rate_bps"
        | "max_queued_bytes_per_user"
        | "sni_pair_window"
        | "path_enum_threshold"
        | "path_enum_window"
        | "mask_duration"
        | "max_subnets"
        | "interval"
        | "xhttp_path"
        | "transfer_bytes"
        | "tls_fingerprint"
        | "ferrum_binary"
        | "insecure_skip_verify"
        | "region"
        | "cors_allow_origin" => Some(1),
        "protocols" if directive.args.len() == 2 => Some(2),
        _ => None,
    }
}
