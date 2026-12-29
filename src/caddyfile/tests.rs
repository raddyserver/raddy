use std::{path::PathBuf, time::Duration};

use super::lexer::tokenize;
use super::{builder::parse_duration, parse};
use crate::config::StreamMode;

#[test]
fn expands_caddyfile_environment_before_lexing() {
    use super::imports::expand_env;

    let expanded = expand_env(
        "{$PORT:8080} {$UNSET} \"{$BODY:fallback text}\" {$EMPTY:never}",
        |name| match name {
            "PORT" => Some("9000".to_owned()),
            "EMPTY" => Some(String::new()),
            _ => None,
        },
    )
    .unwrap();
    assert_eq!(expanded, "9000  \"fallback text\" ");
    let config = parse(":8080 {\nrespond \"{$RADDY_TEST_UNSET_F32ED2:from default}\"\n}").unwrap();
    assert_eq!(config.sites[0].responses[0].body, "from default");
    assert!(expand_env("{$BAD-NAME}", |_| None).is_err());
}

#[test]
fn snippets_expand_positional_arguments_and_slices() {
    let config = parse(
        r#"
(snippet) {
    reverse_proxy {args[1:]}
    respond /probe "prefix {args[0]}" 201
}
:8080 {
    import snippet "two words" localhost:9001 localhost:9002
}
"#,
    )
    .unwrap();
    let site = &config.sites[0];
    assert_eq!(
        site.upstreams,
        ["http://localhost:9001", "http://localhost:9002"]
    );
    assert_eq!(site.responses[0].body, "prefix two words");
    assert_eq!(site.responses[0].status, 201);
    assert!(
        parse("(loop) {\nimport loop\n}\n:8080 {\nimport loop\n}")
            .unwrap_err()
            .chain()
            .any(|error| error.to_string().contains("recursive import"))
    );
    assert!(parse("(arg) {\nrespond \"{args[:]}\"\n}\n:8080 {\nimport arg one two\n}").is_err());
}

#[test]
fn file_imports_resolve_relative_paths_and_ignore_hidden_glob_entries() {
    let work = std::env::temp_dir().join(format!("raddy-caddyfile-imports-{}", std::process::id()));
    std::fs::create_dir_all(work.join("parts/sites")).unwrap();
    let result = (|| -> anyhow::Result<()> {
        std::fs::write(
            work.join("Caddyfile"),
            "import parts/common outer\nimport parts/sites/*\nimport parts/missing/*.caddy\n",
        )?;
        std::fs::write(
            work.join("parts/common"),
            "(health) {\nimport routes {args[:]}\n}\n",
        )?;
        std::fs::write(work.join("parts/sites/.hidden"), "{\n")?;
        std::fs::write(
            work.join("parts/sites/one"),
            ":8080 {\nimport health /health ok\n}\n",
        )?;
        std::fs::write(work.join("parts/routes"), "respond {args[0]} {args[1]}\n")?;
        let config = super::parse_file(&work.join("Caddyfile"))?;
        assert_eq!(
            config.sites[0].responses[0].path.as_deref(),
            Some("/health")
        );
        assert_eq!(config.sites[0].responses[0].body, "ok");
        std::fs::write(work.join("parts/routes"), "import routes\n")?;
        let error = super::parse_file(&work.join("Caddyfile")).unwrap_err();
        assert!(error.chain().any(|cause| {
            let message = cause.to_string();
            message.contains("recursive import") && message.contains("parts/routes:1:")
        }));
        std::fs::write(work.join("Caddyfile"), "import missing\n")?;
        let error = super::parse_file(&work.join("Caddyfile")).unwrap_err();
        assert_eq!(
            error.downcast_ref::<std::io::Error>().unwrap().kind(),
            std::io::ErrorKind::NotFound
        );
        Ok(())
    })();
    std::fs::remove_dir_all(work).unwrap();
    result.unwrap();
}

#[test]
fn http1_pool_defaults_and_overrides() {
    for (options, expected) in [
        ("", true),
        (" { http1_pool on }", true),
        (" { http1_pool off }", false),
    ] {
        let cfg = parse(&format!(
            ":8080 {{\nreverse_proxy localhost:9001{options}\n}}"
        ))
        .unwrap();
        assert_eq!(cfg.sites[0].proxy.http1_pool, expected);
    }
    for (json, expected) in [
        (r#"{"hosts":[]}"#, true),
        (r#"{"hosts":[],"proxy":{"lb_retries":1}}"#, true),
        (r#"{"hosts":[],"proxy":{"http1_pool":false}}"#, false),
    ] {
        let site: crate::config::SiteConfig = serde_json::from_str(json).unwrap();
        assert_eq!(site.proxy.http1_pool, expected);
    }
}

#[test]
fn proxy_accept_modes_validate_and_round_trip() {
    let parse_rules = |rules: &str| {
        parse(&format!(
            "{{\n{rules}\n}}\ntls://a.test:443 {{ proxy localhost:3000 }}"
        ))
    };
    for mode in ["", "from_trusted "] {
        let rule = format!("proxy_protocol_accept 443 {mode}");
        let config = parse_rules(&format!("{rule}192.0.2.1\n{rule}2001:db8::/64")).unwrap();
        let json = serde_json::to_string(&config).unwrap();
        let config: crate::config::Config = serde_json::from_str(&json).unwrap();
        let policies = config.proxy_protocol_networks().unwrap();
        assert_eq!(policies[&443].direct_tls, !mode.is_empty());
        assert_eq!(policies[&443].networks.len(), 2);
    }
    for rules in [
        "proxy_protocol_accept 443 from_trusted",
        "proxy_protocol_accept 443 from_trusted 0.0.0.0/0",
        "proxy_protocol_accept 443 192.0.2.1\nproxy_protocol_accept 443 from_trusted 192.0.2.2",
    ] {
        assert!(parse_rules(rules).is_err());
    }
    assert!(parse("{ proxy_protocol_accept 9000 from_trusted 127.0.0.1 }\ntcp://:9000 { proxy localhost:3000 }").is_err());
}

const TOKEN: &str = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMN";

#[test]
fn parses_cloudflare_site_and_static_files() {
    let config = parse(&format!(
        r#"
            {{
                email admin@example.com
                default_bind 127.0.0.1
                https_port 8443
            }}
            example.com, www.example.com {{
                root * "./public files"
                file_server {{
                    index home.html index.html # comment
                }}
                header {{
                    Strict-Transport-Security "max-age=31536000; includeSubDomains"
                }}
                tls {{
                    dns cloudflare {{
                        api_token {TOKEN}
                        zone_token {TOKEN}
                    }}
                }}
            }}
            "#
    ))
    .unwrap();
    assert_eq!(config.email.as_deref(), Some("admin@example.com"));
    assert_eq!(config.https_addr.to_string(), "127.0.0.1:8443");
    assert_eq!(config.sites.len(), 1);
    let site = &config.sites[0];
    assert_eq!(site.hosts, ["example.com", "www.example.com"]);
    assert_eq!(
        site.root.as_deref(),
        Some(PathBuf::from("./public files").as_path())
    );
    assert_eq!(site.index, ["home.html", "index.html"]);
    assert_eq!(
        site.response_headers["Strict-Transport-Security"],
        "max-age=31536000; includeSubDomains"
    );
    assert_eq!(config.cloudflare.api_token, TOKEN);
    assert_eq!(config.cloudflare.zone_token.as_deref(), Some(TOKEN));
}

#[test]
fn multiline_site_addresses_match_single_line() {
    let single = "https://*.eu2.example.test:9443, https://one.example.test, two.example.test";
    let multi = "https://*.eu2.example.test:9443, # first endpoint\r\n\r\n  # public sites\n  https://one.example.test,\n  two.example.test";
    let config = |header| {
        parse(&format!(
            "{{ cloudflare {TOKEN} }}\n{header} {{ respond shared }}\nother.example.test {{ respond separate }}"
        ))
        .unwrap()
    };
    assert_eq!(
        serde_json::to_value(config(multi)).unwrap(),
        serde_json::to_value(config(single)).unwrap()
    );
    let err = parse("one.example.test,\n  tls://two.example.test:443 { respond no }")
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("2:3:") && err.contains("unsupported site scheme"),
        "{err}"
    );
}

#[test]
fn commas_inside_blocks_do_not_continue_directives() {
    let config =
        parse("http://one.test,\nhttp://two.test {\n respond /a hello,\n respond /b bye\n}")
            .unwrap();
    assert_eq!(config.sites.len(), 1);
    assert_eq!(config.sites[0].hosts, ["one.test", "two.test"]);
    assert_eq!(config.sites[0].responses[0].body, "hello,");
    assert_eq!(config.sites[0].responses[1].body, "bye");
}

#[test]
fn parses_http_reverse_proxy_and_port() {
    let config = parse(
        r#"
            http://localhost:8080 {
                reverse_proxy localhost:9000 {
                    upstream https://127.0.0.1:9443
                    lb_policy round_robin
                }
            }
            "#,
    )
    .unwrap();
    assert_eq!(config.http_addr.to_string(), "0.0.0.0:8080");
    assert!(!config.sites[0].tls);
    assert_eq!(
        config.sites[0].upstreams,
        ["http://localhost:9000", "https://127.0.0.1:9443"]
    );
}

#[test]
fn compiles_http_matchers_and_preserves_explicit_route_order() {
    use crate::routes::{HttpAction, HttpRoute};

    let config = parse(
        r#":8080 {
            root * ./public
            @api {
                path /api/* /v2/*
                method GET POST
                header X-API v2
            }
            handle {
                try_files {path} index.html =404
                file_server
            }
            handle @api {
                route {
                    rewrite /backend?{query}
                    reverse_proxy localhost:9001
                    respond "unreachable"
                }
            }
            handle_path /assets/* {
                file_server {
                    root ./assets
                }
            }
        }"#,
    )
    .unwrap();
    let routes = &config.sites[0].routes;
    let HttpAction::Handle { routes: api, .. } = &routes[0].action else {
        panic!()
    };
    assert_eq!(routes[0].matcher.paths, ["/api/*", "/v2/*"]);
    assert_eq!(routes[0].matcher.methods, ["GET", "POST"]);
    assert_eq!(routes[0].matcher.headers["x-api"], ["v2"]);
    let HttpAction::Route { routes: api } = &api[0].action else {
        panic!()
    };
    assert!(matches!(&api[0].action, HttpAction::Rewrite { to } if to == "/backend?{query}"));
    assert!(matches!(&api[1].action, HttpAction::ReverseProxy { .. }));
    assert!(matches!(&api[2].action, HttpAction::Respond { .. }));
    assert!(
        matches!(&routes[1].action, HttpAction::Handle { strip_prefix: Some(prefix), .. } if prefix == "/assets")
    );
    let HttpAction::Handle {
        routes: fallback, ..
    } = &routes[2].action
    else {
        panic!()
    };
    assert!(
        matches!(&fallback[0].action, HttpAction::TryFiles { root, paths, status: Some(404), .. } if root == std::path::Path::new("./public") && paths == &["{path}", "index.html"])
    );
    let json = serde_json::to_string(&config).unwrap();
    let decoded: crate::config::Config = serde_json::from_str(&json).unwrap();
    decoded.validate().unwrap();
    let routes: Vec<HttpRoute> = decoded.sites.into_iter().next().unwrap().routes;
    assert_eq!(routes.len(), 3);
}

#[test]
fn parses_quoted_cel_matchers_and_rejects_invalid_expressions() {
    let config = parse(
        r#"
:8080 {
    @check `{method} == "POST"`
    @api expression `method("get", "HEAD") && path("/api/*")`
    handle @check {
        respond ok
    }
    respond @api api
}
"#,
    )
    .unwrap();
    assert_eq!(
        config.sites[0].routes[0].matcher.expression.as_deref(),
        Some("{method} == \"POST\"")
    );
    assert!(parse(":8080 {\n@bad `unknown == 2`\nrespond @bad ok\n}").is_err());
    assert!(parse(":8080 {\n@bad `1`\nrespond @bad ok\n}").is_err());
    assert!(parse(":8080 {\n@bad `{path} &&`\nrespond @bad ok\n}").is_err());
}

#[test]
fn parses_deferred_response_header_operations() {
    use crate::routes::HttpAction;

    let config = parse(
        r#"
:8080 {
    header /example {
        defer
        ?X-Mode default
        -X-Temp*
        >X-Result `^id-(\d+)$` "${1}"
        match {
            status 2xx
            header Content-Type text/*
        }
    }
    respond ok
}
"#,
    )
    .unwrap();
    let HttpAction::Header {
        operations,
        defer,
        condition,
    } = &config.sites[0].routes[0].action
    else {
        panic!()
    };
    assert!(*defer);
    assert_eq!(operations[0].name, "?X-Mode");
    assert_eq!(operations[1].name, "-X-Temp*");
    assert_eq!(operations[2].replacement.as_deref(), Some("${1}"));
    assert_eq!(condition.as_ref().unwrap().statuses, [2]);
    assert!(parse(":8080 {\nheader X-Result `[invalid` value\nrespond ok\n}").is_err());
}

#[test]
fn parses_named_regexp_and_escaped_path_matchers() {
    let config = parse(
        r#"
:8080 {
    @match {
        path_regexp `^/items/(?P<id>\d+)$`
        header_regexp agent X-Mode `^user-(\w+)$`
    }
    handle @match {
        rewrite /item/{re.match.id}
        respond "{re.agent.1}"
    }
    respond /file%2Fname escaped
    respond /bands/%*/* raw
}
"#,
    )
    .unwrap();
    let matcher = &config.sites[0].routes[0].matcher;
    assert_eq!(matcher.path_regexp.as_ref().unwrap().name, "match");
    assert_eq!(matcher.header_regexp["x-mode"].name, "agent");
    assert!(parse(":8080 {\n@bad path_regexp `[invalid`\nrespond @bad ok\n}").is_err());
    assert!(parse(":8080 {\n@bad path /invalid%\nrespond @bad ok\n}").is_err());
    assert!(
        parse(":8080 {\n@bad {\npath_regexp /one\npath_regexp /two\n}\nrespond @bad ok\n}")
            .is_err()
    );
}

#[test]
fn parses_query_globs_response_headers_and_error_routes() {
    use crate::routes::HttpAction;

    let config = parse(
        r#"
:8080 {
    @api query mode=fast mode=slow key=*
    handle /items/*/info {
        @missing header !X-Mode
        route {
            header X-Test value
            header @api +X-Test second
            respond @missing ok
            error "bad mode" 418
        }
    }
    handle_errors 4xx {
        respond "failed: {err.status_code}"
    }
}
"#,
    )
    .unwrap();
    let site = &config.sites[0];
    assert!(site.error_routes[0].matches(418));
    assert!(!site.error_routes[0].matches(503));
    let HttpAction::Handle { routes, .. } = &site.routes[0].action else {
        panic!()
    };
    let HttpAction::Route { routes } = &routes[0].action else {
        panic!()
    };
    assert_eq!(
        routes[1].matcher.query.as_ref().unwrap()["mode"],
        ["fast", "slow"]
    );
    assert!(routes[2].matcher.headers["x-mode"].is_empty());
    assert!(matches!(
        routes[3].action,
        HttpAction::Error { status: 418, .. }
    ));
    assert!(
        parse(":8080 {\n@same method GET\nhandle {\n@same method POST\nrespond @same ok\n}\n}")
            .is_err()
    );
}

#[test]
fn rejects_unsupported_or_ambiguous_http_routes() {
    for rule in [
        "reverse_proxy @missing localhost:9001",
        "handle_path @api { respond no }",
        "route /ok",
        "rewrite https://example.com/",
        "rewrite /has/{unknown}",
        "try_files /index.* { policy unknown }",
        "@bad header !X-Test value",
        "@bad path /item/[",
    ] {
        assert!(parse(&format!(":8080 {{\n {rule}\n}}")).is_err(), "{rule}");
    }
    assert!(
        parse(&format!(
            ":8080 {{ {}respond ok{} }}",
            "route { ".repeat(64),
            " }".repeat(64)
        ))
        .is_err()
    );
}

#[test]
fn parses_global_tls_cipher_preference_and_defaults_to_auto() {
    let default = parse(":8080 { reverse_proxy localhost:9000 }").unwrap();
    assert_eq!(
        default.effective_tls_cipher_preference(),
        crate::config::TlsCipherPreference::Auto
    );
    let client = parse("{ tls_cipher_preference client }\n:8080 { respond ok }").unwrap();
    assert_eq!(
        client.effective_tls_cipher_preference(),
        crate::config::TlsCipherPreference::Client
    );
    let chacha = parse("{ tls_cipher_preference chacha20 }\n:8080 { respond ok }").unwrap();
    assert_eq!(
        chacha.effective_tls_cipher_preference(),
        crate::config::TlsCipherPreference::Chacha20
    );
    let config =
        parse("{ tls_cipher_preference aes128 }\n:8080 { reverse_proxy localhost:9000 }").unwrap();
    assert_eq!(
        config.effective_tls_cipher_preference(),
        crate::config::TlsCipherPreference::Aes128
    );
    let round_trip: crate::config::Config =
        serde_json::from_slice(&serde_json::to_vec(&config).unwrap()).unwrap();
    assert_eq!(
        round_trip.tls_cipher_preference,
        config.tls_cipher_preference
    );
    assert!(
        parse("{ tls_cipher_preference legacy }\n:8080 { reverse_proxy localhost:9000 }").is_err()
    );
}

#[test]
fn proxy_timeouts_are_validated_and_round_trip_through_json() {
    let config = parse(":8080 { reverse_proxy localhost:9000 { connect_timeout 3s response_header_timeout 4s stream_idle_timeout 2m } }").unwrap();
    let json = serde_json::to_string(&config).unwrap();
    let config: crate::config::Config = serde_json::from_str(&json).unwrap();
    config.validate().unwrap();
    let proxy = &config.sites[0].proxy;
    assert_eq!(
        (
            proxy.connect_timeout_secs,
            proxy.response_header_timeout_secs,
            proxy.stream_idle_timeout_secs
        ),
        (Some(3), Some(4), Some(120))
    );
    let off = parse(
        ":8080 { reverse_proxy localhost:9000 { response_header_timeout off\n stream_idle_timeout 0s } }",
    )
    .unwrap();
    assert_eq!(off.sites[0].proxy.response_header_timeout_secs, Some(0));
    assert_eq!(off.sites[0].proxy.stream_idle_timeout_secs, Some(0));
    assert_eq!(off.sites[0].proxy.effective_stream_idle_timeout(), None);
    for setting in [
        "connect_timeout 0",
        "connect_timeout off",
        "stream_idle_timeout 1s stream_idle_timeout 2s",
    ] {
        assert!(
            parse(&format!(
                ":8080 {{ reverse_proxy localhost:9000 {{ {setting} }} }}"
            ))
            .is_err(),
            "{setting}"
        );
    }
}

#[test]
fn parses_proxy_health_retries_and_literal_header_operations() {
    let config = parse(
        r#":8080 {
            reverse_proxy * {
                to localhost:9001 localhost:9002
                lb_policy first
                lb_retries 1
                health_uri /ready?q=1
                health_interval 5s
                health_timeout 2s
                header_up +X-Example value
                header_down -X-Internal
            }
        }"#,
    )
    .unwrap();
    let site = &config.sites[0];
    assert_eq!(site.upstreams.len(), 2);
    assert!(matches!(
        site.proxy.lb_policy,
        crate::config::ProxyPolicy::First
    ));
    assert_eq!(site.proxy.lb_retries, 1);
    assert_eq!(site.proxy.health_uri.as_deref(), Some("/ready?q=1"));
    assert_eq!(site.proxy.health_interval_secs, Some(5));
    assert_eq!(site.proxy.health_timeout_secs, Some(2));
    assert_eq!(site.proxy.header_up[0].name, "+X-Example");
    assert_eq!(site.proxy.header_down[0].value, None);
    assert!(parse(":80 { reverse_proxy localhost:9000 { header_up Content-Length 1 } }").is_err());
    assert!(parse(":80 { reverse_proxy localhost:9000 { health_interval 1s } }").is_err());
}

#[test]
fn infers_https_from_named_addresses_except_on_the_configured_http_port() {
    let config = parse("example.com:8443 { tls cert.pem key.pem }").unwrap();
    assert!(config.sites[0].tls);
    assert_eq!(config.https_addr.port(), 8443);
    let config = parse("{ http_port 8080 } example.com:8080 { respond ok }").unwrap();
    assert!(!config.sites[0].tls);
    assert_eq!(config.http_addr.port(), 8080);
    let config = parse(":8443 { respond ok }").unwrap();
    assert!(!config.sites[0].tls);
    assert!(parse("http://example.com:443 { respond ok }").is_err());
    assert!(parse("https://example.com:80 { tls cert.pem key.pem }").is_err());
}

#[test]
fn parses_respond_body_status_and_matchers() {
    let config = parse(
        r#"
        :8080 {
            respond "default"
            respond /healthz "ok" 201
            respond /empty 204
            respond /prefix/* 202 {
                body `line one
line two`
                close
            }
            respond /multiline `one
two` 203
            respond /brace "{" 400
            respond /literal "503" 200
            respond * 404
        }
        "#,
    )
    .unwrap();
    let rules = &config.sites[0].responses;
    assert_eq!(rules[0].status, 200);
    assert_eq!(rules[0].body, "default");
    assert_eq!(rules[1].path.as_deref(), Some("/healthz"));
    assert_eq!(rules[1].status, 201);
    assert_eq!(rules[1].body, "ok");
    assert_eq!(rules[2].status, 204);
    assert_eq!(rules[2].body, "");
    assert_eq!(rules[3].path.as_deref(), Some("/prefix/*"));
    assert!(rules[3].close);
    assert_eq!(rules[3].body, "line one\nline two");
    assert_eq!(rules[4].status, 203);
    assert_eq!(rules[4].body, "one\ntwo");
    assert_eq!(rules[5].body, "{");
    assert_eq!(rules[6].body, "503");
    assert_eq!(rules[7].path, None);
}

#[test]
fn rejects_unsupported_or_invalid_respond_arguments() {
    for instruction in [
        "respond",
        "respond /healthz",
        "respond @healthz ok",
        "respond /api/[ ok",
        "respond /encoded%2xpath ok",
        "respond ok text",
        "respond 103",
        "respond ok 600",
        "respond a 200 { body b }",
        "respond 200 { close now }",
    ] {
        let input = format!(":8080 {{\n    {instruction}\n}}");
        assert!(
            parse(&input).unwrap_err().to_string().starts_with("2:"),
            "{input}"
        );
    }
}

#[test]
fn parses_layer4_sni_routes_and_tcp() {
    let config = parse(
        r#"
            {
                layer4 {
                    :9443 {
                        connect_timeout 2s
                        idle_timeout 1m30s
                        handshake_timeout 5
                        max_handshake_bytes 8192
                        @app tls sni app.example.com api.example.com
                        route @app {
                            proxy {
                                lb_policy round_robin
                                upstream 10.0.0.10:443
                                upstream 10.0.0.11:443
                            }
                        }
                        @wildcard tls {
                            sni *.internal.example.com
                        }
                        route @wildcard { proxy tcp/10.0.1.10:443 }
                        @fallback tls
                        route @fallback { proxy 10.0.2.10:443 }
                    }
                    127.0.0.1:5432 {
                        route { proxy 10.0.0.20:5432 }
                    }
                }
            }
            "#,
    )
    .unwrap();
    assert_eq!(config.sites.len(), 0);
    assert_eq!(config.streams.len(), 2);
    let tls = &config.streams[0];
    assert_eq!(tls.listen.to_string(), "0.0.0.0:9443");
    assert_eq!(tls.mode, StreamMode::TlsPassthrough);
    assert_eq!(tls.connect_timeout_secs, 2);
    assert_eq!(tls.idle_timeout_secs, 90);
    assert_eq!(tls.max_handshake_bytes, 8192);
    assert_eq!(tls.routes.len(), 4, "{:#?}", tls.routes);
    assert_eq!(tls.routes[0].sni.as_deref(), Some("app.example.com"));
    assert_eq!(tls.routes[0].upstreams, ["10.0.0.10:443", "10.0.0.11:443"]);
    assert_eq!(tls.routes[2].sni.as_deref(), Some("*.internal.example.com"));
    assert_eq!(tls.routes[3].sni.as_deref(), Some("*"));
    assert_eq!(config.streams[1].mode, StreamMode::Tcp);
    assert_eq!(config.streams[1].routes[0].sni, None);
}

#[test]
fn short_stream_addresses_merge_tls_routes_and_keep_tcp_separate() {
    let config = parse(
        r#"
            tls://app.example.com:9443 {
                bind 127.0.0.1
                connect_timeout 2s
                idle_timeout 45s
                proxy 10.0.0.10:443 10.0.0.11:443
            }
            tls://*.internal.example.com:9443 {
                bind 127.0.0.1
                proxy 10.0.1.10:443
            }
            tls://*:9443 {
                bind 127.0.0.1
                handshake_timeout 3s
                proxy 10.0.2.10:443
            }
            tcp://127.0.0.1:5432 {
                proxy 10.0.0.20:5432
            }
            "#,
    )
    .unwrap();
    assert_eq!(config.streams.len(), 2);
    let stream = &config.streams[0];
    assert_eq!(stream.listen.to_string(), "127.0.0.1:9443");
    assert_eq!(stream.mode, StreamMode::TlsPassthrough);
    assert_eq!(stream.connect_timeout_secs, 2);
    assert_eq!(stream.idle_timeout_secs, 45);
    assert_eq!(stream.handshake_timeout_secs, 3);
    assert_eq!(
        stream
            .routes
            .iter()
            .map(|route| route.sni.as_deref().unwrap())
            .collect::<Vec<_>>(),
        ["app.example.com", "*.internal.example.com", "*"]
    );
    assert_eq!(
        stream.routes[0].upstreams,
        ["10.0.0.10:443", "10.0.0.11:443"]
    );
    assert_eq!(config.streams[1].mode, StreamMode::Tcp);
    assert_eq!(config.streams[1].routes[0].sni, None);
}

#[test]
fn short_stream_addresses_reject_ambiguous_ports_and_routes() {
    let cases = [
        (
            "tls://app.example.com:9443 { proxy 127.0.0.1:4443 } tls://app.example.com:9443 { proxy 127.0.0.1:4444 }",
            "duplicate TLS SNI route",
        ),
        (
            "tcp://:5432 { proxy 127.0.0.1:5433 } tcp://:5432 { proxy 127.0.0.1:5434 }",
            "use one tcp:// block",
        ),
        (
            "tcp://:9443 { proxy 127.0.0.1:4443 } http://localhost:9443 { root . }",
            "conflicts with the HTTP listener",
        ),
        (
            "tls://app.example.com:9443 { proxy 127.0.0.1:4443 } tls://api.example.com:9443 { bind 127.0.0.2 proxy 127.0.0.1:4443 }",
            "must use the same bind address",
        ),
        (
            "tls://app.example.com:9443 { connect_timeout 2s proxy 127.0.0.1:4443 } tls://api.example.com:9443 { connect_timeout 3s proxy 127.0.0.1:4443 }",
            "conflicting connect_timeout",
        ),
        (
            "tcp://example.com:5432 { proxy 127.0.0.1:5433 }",
            "must be :port or an IP:port",
        ),
    ];
    for (input, message) in cases {
        let error = parse(input).unwrap_err();
        assert!(
            error.to_string().contains(message),
            "expected {message:?}, got {error}"
        );
    }
}

#[test]
fn conflicting_sni_cannot_be_both_passthrough_and_https() {
    let error = parse("tls://app.example.com:443 { proxy 127.0.0.1:4443 } https://app.example.com { tls cert.pem key.pem root . }")
            .unwrap_err();
    assert!(error.to_string().contains("duplicate SNI pattern"));
    assert!(parse("tls://app.example.com { proxy 127.0.0.1:443 }").is_err());
    assert!(parse("tcp://:443 { tls off proxy 127.0.0.1:4443 }").is_err());
}

#[test]
fn tls_https_and_tcp_share_a_port_in_any_order() {
    let tcp = "tcp://:443 { proxy 127.0.0.1:10003 }";
    let passthrough = "tls://test.example.com:443 { proxy 127.0.0.1:10002 }";
    let https = "*.example.com { tls cert.pem key.pem respond ok }";
    for input in [
        format!("{tcp}\n{passthrough}\n{https}"),
        format!("{https}\n{passthrough}\n{tcp}"),
    ] {
        let config = parse(&input).unwrap();
        assert_eq!(config.streams.len(), 2);
        assert!(
            config
                .streams
                .iter()
                .all(|stream| stream.listen == config.https_addr)
        );
    }
    assert!(parse("tls://*.example.com:443 { proxy 127.0.0.1:10002 }\n*.EXAMPLE.com { tls cert.pem key.pem }").is_err());
}

#[test]
fn supports_custom_certificates_without_cloudflare() {
    let config = parse(
            "https://example.com:9443 { tls ./certificate.pem ./private.key reverse_proxy 127.0.0.1:9000 }",
        )
        .unwrap();
    assert_eq!(config.https_addr.port(), 9443);
    assert_eq!(
        config.sites[0].certificate_file.as_deref(),
        Some(PathBuf::from("./certificate.pem").as_path())
    );
    assert!(config.cloudflare.api_token.is_empty());
}

#[test]
fn reports_unsupported_directives_and_bad_syntax() {
    let error = parse("http://localhost { encode zstd }").unwrap_err();
    assert!(error.to_string().contains("1:20"), "{error}");
    assert!(error.to_string().contains("unsupported site directive"));
    assert!(parse("http://localhost {").is_err());
    assert!(parse("http://localhost { root \"unterminated }").is_err());
}

#[test]
fn rejects_incompatible_listener_ports_and_unknown_matchers() {
    assert!(parse("http://a.local:8080 { root . } http://b.local:8081 { root . }").is_err());
    assert!(parse("{ layer4 { :9443 { route @missing { proxy localhost:443 } } } }").is_err());
}

#[test]
fn parses_quoted_braces_and_comments() {
    let tokens = tokenize("http://localhost { header X-Test \"a {b} # c\" }").unwrap();
    assert!(tokens.iter().any(|token| token.text == "a {b} # c"));
}

#[test]
fn parses_compound_durations() {
    assert_eq!(parse_duration("2m3s").unwrap(), Duration::from_secs(123));
    assert_eq!(parse_duration("1.5s").unwrap(), Duration::from_millis(1500));
    assert!(parse_duration("-1").is_err());
    assert!(parse_duration("1w").is_err());
}

#[test]
fn listener_binds_are_independent_and_conflicts_are_rejected() {
    let config = parse("{ default_bind 127.0.0.1 }\nhttp://a.test { bind 127.0.0.2 respond a }\nhttps://b.test { tls cert.pem key.pem respond b }\ntcp://:9999 { proxy 127.0.0.1:9000 }").unwrap();
    assert_eq!(config.http_addr.ip().to_string(), "127.0.0.2");
    assert_eq!(config.https_addr.ip().to_string(), "127.0.0.1");
    assert_eq!(config.streams[0].listen.ip().to_string(), "127.0.0.1");
    for second in ["bind 127.0.0.1 respond b", "respond b"] {
        assert!(
            parse(&format!(
                "http://a.test {{ bind 127.0.0.2 respond a }}\nhttp://b.test {{ {second} }}"
            ))
            .is_err()
        );
        assert!(
            parse(&format!(
                "http://b.test {{ {second} }}\nhttp://a.test {{ bind 127.0.0.2 respond a }}"
            ))
            .is_err()
        );
    }
}

#[test]
fn wildcard_sites_are_scoped_to_the_https_listener_in_any_order() {
    let global = format!("{{ cloudflare {TOKEN} }}");
    let public = "*.eu2.example.test {\n handle /ws { reverse_proxy 127.0.0.1:10002 { proxy_protocol v2 } }\n handle { respond fallback }\n}";
    let local = "https://*.eu2.example.test:9443 {\n bind 127.0.0.1\n handle {\n rewrite /private/\n reverse_proxy https://origin.example.test\n }\n}";
    let pass = "tls://test.eu2.example.test:443 { proxy 127.0.0.1:10003 }";
    for blocks in [[local, public, pass], [pass, public, local]] {
        let config = parse(&format!("{global}\n{}", blocks.join("\n"))).unwrap();
        let json = serde_json::to_vec(&config).unwrap();
        let config: crate::config::Config = serde_json::from_slice(&json).unwrap();
        config.validate().unwrap();
        assert_eq!(config.https_addr.to_string(), "0.0.0.0:443");
        assert_eq!(config.https_listeners().len(), 2);
        assert!(
            config
                .https_listeners()
                .contains(&"127.0.0.1:9443".parse().unwrap())
        );
        assert_eq!(config.streams[0].listen, config.https_addr);
    }
    let collision = "tls://*.eu2.example.test:443 { proxy 127.0.0.1:10003 }";
    assert!(parse(&format!("{global}\n{local}\n{public}\n{collision}")).is_err());
    assert!(parse(&format!("{global}\n{local}\n{collision}")).is_ok());
}

#[test]
fn root_without_file_server_does_not_enable_static_files() {
    let config = parse("http://a.test { root ./public }").unwrap();
    assert!(config.sites[0].root.is_none());
    let config = parse("http://a.test { root ./public file_server }").unwrap();
    assert_eq!(config.sites[0].root, Some(PathBuf::from("./public")));
}

#[test]
fn duplicate_sites_and_late_tls_stream_conflicts_are_rejected() {
    assert!(parse("http://a.test { respond one }\nhttp://A.test. { respond two }").is_err());
    let first = "tls://a.test:9443 { proxy 127.0.0.1:9000 }";
    let second = "tls://b.test:9443 { handshake_timeout 2s proxy 127.0.0.1:9000 }";
    let third = "tls://c.test:9443 { handshake_timeout 3s proxy 127.0.0.1:9000 }";
    assert!(
        parse(&format!("{first}\n{second}\n{third}"))
            .unwrap_err()
            .to_string()
            .contains("conflicting handshake_timeout")
    );
}

#[test]
fn inline_header_and_default_port_keep_their_meaning() {
    let config = parse("http://a.test:80 {\n header X-Test hello\n root .\n}").unwrap();
    assert_eq!(config.http_addr.port(), 80);
    assert_eq!(config.sites[0].response_headers["X-Test"], "hello");
    for input in [
        "http://a.test:80 { root . }\nhttp://b.test:8181 { root . }",
        "http://b.test:8181 { root . }\nhttp://a.test:80 { root . }",
    ] {
        assert!(
            parse(input)
                .unwrap_err()
                .to_string()
                .contains("multiple HTTP ports")
        );
    }
}

#[test]
fn handle_errors_inherits_site_root_and_supports_error_placeholders() {
    use crate::routes::HttpAction;

    let config = parse(
        r#"
:8080 {
    root * /srv/www
    file_server
    handle_errors 404 {
        rewrite /{err.status_code}.html
        file_server
    }
    handle_errors 5xx {
        root * /srv/err
        try_files /{err.status_code}.html /500.html
        file_server
    }
}
"#,
    )
    .unwrap();
    let errors = &config.sites[0].error_routes;
    assert_eq!(errors.len(), 2);
    assert!(matches!(
        &errors[0].routes[1].action,
        HttpAction::FileServer { root, .. } if root == std::path::Path::new("/srv/www")
    ));
    assert!(matches!(
        &errors[1].routes[0].action,
        HttpAction::TryFiles { root, .. } if root == std::path::Path::new("/srv/err")
    ));
    assert!(matches!(
        &errors[1].routes[1].action,
        HttpAction::FileServer { root, .. } if root == std::path::Path::new("/srv/err")
    ));
}

#[test]
fn snippet_args_with_colons_empty_slices_and_single_line_imports() {
    let config = parse(
        r#"
(upstream_pair) {
    reverse_proxy {args[0]}:{args[1]}
    respond /info "{args[0]}:{args[1]}"
}
(empty_slice_line) {
    header X-One first
    {args[1:]} respond /after "{args[0]}"
}
(inline_snip) {
    respond /inline ok
}
:8080 {
    import upstream_pair 127.0.0.1 9001
    import empty_slice_line done
}
http://single.test:8080 { import inline_snip }
"#,
    )
    .unwrap();
    let site = &config.sites[0];
    assert_eq!(site.upstreams, ["http://127.0.0.1:9001"]);
    assert_eq!(site.response_headers["X-One"], "first");
    assert!(
        site.responses
            .iter()
            .any(|r| r.path.as_deref() == Some("/info") && r.body == "127.0.0.1:9001")
    );
    assert!(
        site.responses
            .iter()
            .any(|r| r.path.as_deref() == Some("/after") && r.body == "done")
    );
    assert_eq!(config.sites[1].responses[0].body, "ok");
}

#[test]
fn comments_skip_env_expansion_and_dollar_env_does_not_double_expand() {
    use super::imports::expand_env_with_ranges;
    use super::lexer::tokenize_with_substituted;

    let input =
        "# comment with {$BAD-NAME} and {$UNCLOSED\n:8080 {\n    respond \"{$PAYLOAD}\"\n}\n";
    let (expanded, ranges) = expand_env_with_ranges(input, |name| match name {
        "PAYLOAD" => Some("{env.DEFINITELY_UNSET_SECRET_9876}".to_owned()),
        _ => None,
    })
    .unwrap();
    let tokens = tokenize_with_substituted(&expanded, &ranges).unwrap();
    assert!(
        tokens
            .iter()
            .any(|token| token.text == "{env.DEFINITELY_UNSET_SECRET_9876}")
    );
}

#[test]
fn glob_imports_skip_subdirectories_and_deduplicate_source_files() {
    let work = std::env::temp_dir().join(format!("raddy-caddyfile-globdir-{}", std::process::id()));
    std::fs::create_dir_all(work.join("sites/subdir")).unwrap();
    let result = (|| -> anyhow::Result<()> {
        std::fs::write(work.join("common.caddy"), "header X-Common yes\n")?;
        std::fs::write(
            work.join("sites/a.caddy"),
            "http://a.test:8080 {\nimport ../common.caddy\nrespond a\n}\n",
        )?;
        std::fs::write(
            work.join("sites/b.caddy"),
            "http://b.test:8080 {\nimport ../common.caddy\nrespond b\n}\n",
        )?;
        std::fs::write(work.join("Caddyfile"), "import sites/*\n")?;
        let config = super::parse_file(&work.join("Caddyfile"))?;
        assert_eq!(config.sites.len(), 2);
        let common = std::fs::canonicalize(work.join("common.caddy"))?;
        assert_eq!(
            config.source_files.iter().filter(|p| **p == common).count(),
            1
        );
        Ok(())
    })();
    let _ = std::fs::remove_dir_all(work);
    result.unwrap();
}

#[test]
fn quoted_respond_and_error_arguments_are_bodies_not_matchers() {
    let config = parse(
        r#"
:8080 {
    respond "/hello" 200
    respond "/slash"
    respond "@user"
    respond "*"
    respond "503"
}
"#,
    )
    .unwrap();
    let responses = &config.sites[0].responses;
    assert_eq!(responses[0].path, None);
    assert_eq!(responses[0].body, "/hello");
    assert_eq!(responses[0].status, 200);
    assert_eq!(responses[1].body, "/slash");
    assert_eq!(responses[2].body, "@user");
    assert_eq!(responses[3].body, "*");
    assert_eq!(responses[4].body, "503");
    assert_eq!(responses[4].status, 200);

    let err_cfg = parse(":8080 {\n    error \"404\"\n}").unwrap();
    assert!(matches!(
        &err_cfg.sites[0].routes[0].action,
        crate::routes::HttpAction::Error { status: 500, message } if message == "404"
    ));
}

#[test]
fn route_sorting_orders_non_contiguous_paths_and_predicate_specificity() {
    let config = parse(
        r#"
:8080 {
    @post method POST
    @post_api {
        path /api/*
        method POST
    }
    handle /api/* {
        respond any_api
    }
    handle @post {
        respond post
    }
    handle /api/v1/* {
        respond v1
    }
    handle @post_api {
        respond post_api
    }
}
"#,
    )
    .unwrap();
    let routes = &config.sites[0].routes;
    assert_eq!(routes[0].matcher.paths, ["/api/v1/*"]);
    assert_eq!(routes[1].matcher.methods, ["POST"]);
    assert!(routes[1].matcher.paths.is_empty());
    assert_eq!(routes[2].matcher.paths, ["/api/*"]);
    assert_eq!(routes[2].matcher.methods, ["POST"]);
    assert_eq!(routes[3].matcher.paths, ["/api/*"]);
    assert!(routes[3].matcher.methods.is_empty());
}

#[test]
fn rejects_braceless_sites_port_conflicts_and_preserves_cloudflare_merge() {
    assert!(parse("example.com\nrespond ok").is_err());
    assert!(parse("{ http_port 8080 }\nhttp://a.test:9090 { respond ok }").is_err());
    assert!(
        parse("{ http_port 8080\nhttp_addr 127.0.0.1:9090 }\nhttp://a.test { respond ok }")
            .is_err()
    );

    let merged = parse(&format!(
        r#"
{{
    cloudflare {{
        api_token {TOKEN}
        zone_token {TOKEN}
        timeout 45s
        retries 5
    }}
}}
example.com {{
    tls {{
        dns cloudflare {TOKEN}
    }}
    respond ok
}}
"#
    ))
    .unwrap();
    assert_eq!(merged.cloudflare.timeout_secs, 45);
    assert_eq!(merged.cloudflare.retries, 5);
    assert_eq!(merged.cloudflare.zone_token.as_deref(), Some(TOKEN));

    // Matching explicit timeout/retries across sites succeeds; conflicting values are rejected
    assert!(
        parse(&format!(
            r#"
{{
    cloudflare {{
        api_token {TOKEN}
        timeout 45s
        retries 5
    }}
}}
example.com {{
    tls {{
        dns cloudflare {{
            api_token {TOKEN}
            timeout 45s
            retries 5
        }}
    }}
    respond ok
}}
"#
        ))
        .is_ok()
    );
    assert!(
        parse(&format!(
            r#"
{{
    cloudflare {{
        api_token {TOKEN}
        timeout 45s
    }}
}}
example.com {{
    tls {{
        dns cloudflare {{
            api_token {TOKEN}
            timeout 15s
        }}
    }}
    respond ok
}}
"#
        ))
        .unwrap_err()
        .to_string()
        .contains("same Cloudflare timeout")
    );
    assert!(
        parse(&format!(
            r#"
a.example.com {{
    tls {{
        dns cloudflare {{
            api_token {TOKEN}
            retries 5
        }}
    }}
    respond ok
}}
b.example.com {{
    tls {{
        dns cloudflare {{
            api_token {TOKEN}
            retries 2
        }}
    }}
    respond ok
}}
"#
        ))
        .unwrap_err()
        .to_string()
        .contains("same Cloudflare retries")
    );
}

#[test]
fn lexer_and_directives_handle_crlf_quantifiers_at_paths_and_status_match() {
    let tokens = tokenize("\"hello\\\r\nworld\"").unwrap();
    assert_eq!(tokens[0].text, "helloworld");

    let cfg = parse(
        r#"
example.com {
    tls /etc/certs/user@host/cert.pem /etc/certs/key.pem
    @id path_regexp ^/items/[0-9]{2,4}$
    respond @id ok
}
"#,
    )
    .unwrap();
    assert_eq!(
        cfg.sites[0].certificate_file.as_deref(),
        Some(PathBuf::from("/etc/certs/user@host/cert.pem").as_path())
    );
    assert_eq!(
        cfg.sites[0].private_key_file.as_deref(),
        Some(PathBuf::from("/etc/certs/key.pem").as_path())
    );
    assert!(parse(":8080 {\nheader {\nmatch {\nstatus 4\n}\nX-A 1\n}\nrespond ok\n}").is_err());
}

#[test]
fn stream_proxy_supports_to_directive_for_multiple_upstreams() {
    let config = parse(
        r#"
tls://a.example.com:9443 {
    proxy {
        to 10.0.0.10:443 10.0.0.11:443
    }
}
tls://b.example.com:9443 {
    proxy {
        to 10.0.1.10:443
        to tcp/10.0.1.11:443
        proxy_protocol v2
        lb_policy round_robin
    }
}
tls://c.example.com:9443 {
    proxy 10.0.2.10:443 {
        to 10.0.2.11:443
    }
}
tcp://127.0.0.1:5432 {
    proxy {
        to 10.0.3.10:5432 10.0.3.11:5432
    }
}
"#,
    )
    .unwrap();
    assert_eq!(config.streams.len(), 2);
    let tls = &config.streams[0];
    assert_eq!(tls.mode, StreamMode::TlsPassthrough);
    assert_eq!(tls.routes.len(), 3);
    assert_eq!(tls.routes[0].upstreams, ["10.0.0.10:443", "10.0.0.11:443"]);
    assert_eq!(tls.routes[1].upstreams, ["10.0.1.10:443", "10.0.1.11:443"]);
    assert_eq!(
        tls.routes[1].proxy_protocol,
        Some(crate::proxy_protocol::Version::V2)
    );
    assert_eq!(tls.routes[2].upstreams, ["10.0.2.10:443", "10.0.2.11:443"]);
    assert_eq!(config.streams[1].mode, StreamMode::Tcp);
    assert_eq!(
        config.streams[1].routes[0].upstreams,
        ["10.0.3.10:5432", "10.0.3.11:5432"]
    );

    let l4 = parse(
        r#"
{
    layer4 {
        :9443 {
            @app tls sni app.example.com
            route @app {
                proxy {
                    to 10.0.4.10:443 10.0.4.11:443
                }
            }
        }
    }
}
"#,
    )
    .unwrap();
    assert_eq!(
        l4.streams[0].routes[0].upstreams,
        ["10.0.4.10:443", "10.0.4.11:443"]
    );

    for invalid in [
        "tls://a.example.com:9443 { proxy { to } }",
        "tls://a.example.com:9443 { proxy { to {} } }",
        "tls://a.example.com:9443 { proxy { to 10.0.0.10:443 { dial 10.0.0.11:443 } } }",
    ] {
        assert!(parse(invalid).is_err(), "{invalid}");
    }
}

#[test]
fn parses_global_h2_and_trusted_proxies_options() {
    let config = parse(
        r#"
{
    h2_keepalive_interval 30s
    h2_keepalive_timeout 15s
    h2_max_frame_size 32768
    trusted_proxies static cloudflare 10.0.0.0/8
    trusted_proxies private_ranges
    client_ip_headers CF-Connecting-IP X-Forwarded-For
}
http://example.test:8080 {
    respond "ok"
}
"#,
    )
    .unwrap();
    assert_eq!(config.h2_keepalive_interval_secs, Some(30));
    assert_eq!(config.h2_keepalive_timeout_secs, 15);
    assert_eq!(config.effective_h2_max_frame_size(), 32768);
    assert_eq!(
        config.trusted_proxies,
        ["cloudflare", "10.0.0.0/8", "private_ranges"]
    );
    assert_eq!(
        config.client_ip_headers,
        ["CF-Connecting-IP", "X-Forwarded-For"]
    );

    let off = parse(
        r#"
{
    h2_keepalive_interval off
}
http://example.test:8080 {
    respond "ok"
}
"#,
    )
    .unwrap();
    assert_eq!(off.h2_keepalive_interval_secs, None);

    let zero = parse("{ h2_keepalive_interval 0s }\nhttp://a:8080 { respond ok }").unwrap();
    assert_eq!(zero.h2_keepalive_interval_secs, None);
    assert_eq!(zero.h2_keepalive_interval(), None);

    for invalid in [
        "{ h2_keepalive_timeout 0s }\nhttp://a:8080 { respond ok }",
        "{ h2_max_frame_size 16383 }\nhttp://a:8080 { respond ok }",
        "{ h2_max_frame_size 16777216 }\nhttp://a:8080 { respond ok }",
        "{ trusted_proxies }\nhttp://a:8080 { respond ok }",
        "{ trusted_proxies static }\nhttp://a:8080 { respond ok }",
        "{ trusted_proxies not-a-cidr }\nhttp://a:8080 { respond ok }",
        "{ trusted_proxies 0.0.0.0/0 }\nhttp://a:8080 { respond ok }",
        "{ trusted_proxies ::/0 }\nhttp://a:8080 { respond ok }",
        "{ client_ip_headers }\nhttp://a:8080 { respond ok }",
        "{ client_ip_headers CF-Connecting-IP }\nhttp://a:8080 { respond ok }",
        "{ trusted_proxies cloudflare\n client_ip_headers \"bad header\" }\nhttp://a:8080 { respond ok }",
    ] {
        assert!(parse(invalid).is_err(), "{invalid}");
    }
}

#[test]
fn parses_unix_socket_upstreams_and_transport_http_h2c() {
    let config = parse(
        r#"
http://a.example.test:8080 {
    reverse_proxy unix//var/run/app.sock unix:/var/run/app2.sock unix/rel/app3.sock
}
http://b.example.test:8080 {
    reverse_proxy unix//var/run/xray.sock 127.0.0.1:9000 {
        transport http {
            versions h2c
        }
    }
}
http://c.example.test:8080 {
    reverse_proxy {
        to h2c+unix//var/run/xray2.sock h2c://unix:/var/run/xray3.sock
    }
}
tls://vpn.example.test:9443 {
    proxy unix//var/run/reality.sock {
        to unix:///var/run/reality2.sock
        upstream {
            dial unix:/var/run/reality3.sock
        }
        proxy_protocol v2
    }
}
tcp://127.0.0.1:5432 {
    proxy unix/rel/pg.sock
}
"#,
    )
    .unwrap();
    assert_eq!(
        config.sites[0].upstreams,
        [
            "unix//var/run/app.sock",
            "unix:/var/run/app2.sock",
            "unix/rel/app3.sock"
        ]
    );
    assert_eq!(
        config.sites[1].upstreams,
        ["h2c+unix//var/run/xray.sock", "h2c://127.0.0.1:9000"]
    );
    assert_eq!(
        config.sites[2].upstreams,
        [
            "h2c+unix//var/run/xray2.sock",
            "h2c://unix:/var/run/xray3.sock"
        ]
    );
    assert_eq!(
        config.streams[0].routes[0].upstreams,
        [
            "unix//var/run/reality.sock",
            "unix:///var/run/reality2.sock",
            "unix:/var/run/reality3.sock"
        ]
    );
    assert_eq!(config.streams[1].routes[0].upstreams, ["unix/rel/pg.sock"]);

    for invalid in [
        "http://a:8080 { reverse_proxy https://127.0.0.1:8443 { transport http { versions h2c } } }",
        "http://a:8080 { reverse_proxy 127.0.0.1:9000 { transport http { versions 2 } } }",
        "http://a:8080 { reverse_proxy 127.0.0.1:9000 { transport http {} } }",
        "http://a:8080 { reverse_proxy 127.0.0.1:9000 { transport fastcgi {} } }",
        "http://a:8080 { reverse_proxy unix// }",
        "tls://a.example.test:9443 { proxy unix/ }",
    ] {
        assert!(parse(invalid).is_err(), "{invalid}");
    }
}

#[test]
fn parses_http_and_layer4_source_ip_routing() {
    let config = parse(
        r#"
http://app.example.test:8080 {
    @mobile remote_ip 185.0.0.0/16 2001:db8::/32
    @cf_vip {
        path /api/*
        client_ip 198.51.100.0/24
    }
    handle {
        reverse_proxy 127.0.0.1:8000
    }
    handle @mobile {
        reverse_proxy unix//var/run/mobile.sock
    }
    handle @cf_vip {
        reverse_proxy 127.0.0.1:8001
    }
}
tls://vpn.example.test:9443 {
    handle remote_ip 185.0.0.0/16 {
        proxy unix//var/run/xray-mobile.sock {
            proxy_protocol v2
        }
    }
    handle {
        remote_ip 95.24.0.0/14
        proxy 127.0.0.1:8444
    }
    proxy 127.0.0.1:8443
}
tcp://127.0.0.1:5432 {
    handle remote_ip 10.0.0.0/8 {
        proxy unix//var/run/pg-int.sock
    }
    proxy 127.0.0.1:5433
}
"#,
    )
    .unwrap();
    // HTTP: matched routes (@cf_vip and @mobile) sort before the unconditional catch-all handle.
    let http_routes = &config.sites[0].routes;
    assert_eq!(http_routes.len(), 3);
    assert!(!http_routes[0].matcher.is_empty());
    assert!(!http_routes[1].matcher.is_empty());
    assert!(http_routes[2].matcher.is_empty());
    assert!(
        http_routes
            .iter()
            .any(|r| r.matcher.remote_ip == ["185.0.0.0/16", "2001:db8::/32"])
    );
    assert!(
        http_routes
            .iter()
            .any(|r| r.matcher.client_ip == ["198.51.100.0/24"] && r.matcher.paths == ["/api/*"])
    );

    // Layer 4 tls:// preserves handle order before default fallback proxy.
    let tls_routes = &config.streams[0].routes;
    assert_eq!(tls_routes.len(), 3);
    assert_eq!(tls_routes[0].sni.as_deref(), Some("vpn.example.test"));
    assert_eq!(tls_routes[0].remote_ip, ["185.0.0.0/16"]);
    assert_eq!(tls_routes[0].upstreams, ["unix//var/run/xray-mobile.sock"]);
    assert_eq!(tls_routes[1].remote_ip, ["95.24.0.0/14"]);
    assert_eq!(tls_routes[1].upstreams, ["127.0.0.1:8444"]);
    assert!(tls_routes[2].remote_ip.is_empty());
    assert_eq!(tls_routes[2].upstreams, ["127.0.0.1:8443"]);

    // Layer 4 tcp:// supports handle remote_ip + fallback proxy.
    let tcp_routes = &config.streams[1].routes;
    assert_eq!(tcp_routes.len(), 2);
    assert_eq!(tcp_routes[0].remote_ip, ["10.0.0.0/8"]);
    assert_eq!(tcp_routes[0].upstreams, ["unix//var/run/pg-int.sock"]);
    assert!(tcp_routes[1].remote_ip.is_empty());
    assert_eq!(tcp_routes[1].upstreams, ["127.0.0.1:5433"]);

    // Layer 4 block syntax: combined tls + remote_ip and standalone TCP remote_ip.
    let l4 = parse(
        r#"
{
    layer4 {
        :9443 {
            @mobile_vpn {
                tls {
                    sni vpn.example.test
                }
                remote_ip 185.0.0.0/16
            }
            @default_vpn tls sni vpn.example.test
            route @mobile_vpn {
                proxy unix//var/run/xray-mobile.sock
            }
            route @default_vpn {
                proxy 127.0.0.1:8443
            }
        }
        :5432 {
            @mobile remote_ip 10.0.0.0/8
            route @mobile {
                proxy unix//var/run/pg-mobile.sock
            }
            route {
                proxy 127.0.0.1:5433
            }
        }
    }
}
"#,
    )
    .unwrap();
    assert_eq!(l4.streams[0].mode, StreamMode::TlsPassthrough);
    assert_eq!(l4.streams[0].routes.len(), 2);
    assert_eq!(l4.streams[0].routes[0].remote_ip, ["185.0.0.0/16"]);
    assert_eq!(
        l4.streams[0].routes[0].sni.as_deref(),
        Some("vpn.example.test")
    );
    assert!(l4.streams[0].routes[1].remote_ip.is_empty());
    assert_eq!(l4.streams[1].mode, StreamMode::Tcp);
    assert_eq!(l4.streams[1].routes.len(), 2);
    assert_eq!(l4.streams[1].routes[0].remote_ip, ["10.0.0.0/8"]);
    assert!(l4.streams[1].routes[1].remote_ip.is_empty());

    // Stream handle without remote_ip/remote_ip_file is rejected.
    assert!(parse("tls://a.example.test:9443 { handle { proxy 127.0.0.1:8443 } }").is_err());
}

#[tokio::test]
async fn config_load_resolves_relative_cidr_files_and_records_source_files() {
    let dir = std::env::temp_dir().join(format!(
        "raddy-cidr-files-test-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(dir.join("lists")).unwrap();
    let cf_file = dir.join("lists/cf.txt");
    let http_file = dir.join("lists/http.txt");
    let l4_file = dir.join("lists/l4.txt");
    std::fs::write(&cf_file, "cloudflare\n").unwrap();
    std::fs::write(&http_file, "198.51.100.0/24 # vip\n").unwrap();
    std::fs::write(&l4_file, "185.0.0.0/16 # mobile\n").unwrap();

    let caddyfile = dir.join("Raddyfile");
    std::fs::write(
        &caddyfile,
        r#"
{
    trusted_proxies_file ./lists/cf.txt
}
http://app.example.test:8080 {
    @vip client_ip_file ./lists/http.txt
    handle @vip {
        respond "vip"
    }
    handle {
        respond "std"
    }
}
tls://vpn.example.test:9443 {
    handle remote_ip_file ./lists/l4.txt {
        proxy 127.0.0.1:8444
    }
    proxy 127.0.0.1:8443
}
"#,
    )
    .unwrap();

    let config = crate::config::Config::load(&caddyfile).await.unwrap();
    assert_eq!(
        config.trusted_proxies_file,
        vec![dir.join("./lists/cf.txt")]
    );
    for expected in [&cf_file, &http_file, &l4_file] {
        let canonical = std::fs::canonicalize(expected).unwrap();
        assert!(
            config.source_files.contains(&canonical),
            "missing {} in {:?}",
            canonical.display(),
            config.source_files
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn parses_metrics_per_ip_access_log_rate_limit_and_failover_directives() {
    let config = parse(
        r#"
{
    metrics_addr 127.0.0.1:9100
    max_connections_per_ip 32
    access_log stderr
}
http://app.example.test:8080 {
    @api path /api/*
    reverse_proxy 127.0.0.1:9001 127.0.0.1:9002 {
        fail_duration 15s
    }
    rate_limit @api 20 1s
    rate_limit 100 1m
}
http://no-cooldown.example.test:8080 {
    reverse_proxy 127.0.0.1:9001 127.0.0.1:9002 {
        fail_duration off
    }
}
tls://vpn.example.test:9443 {
    handle remote_ip 185.0.0.0/16 {
        proxy 127.0.0.1:8441 127.0.0.1:8442 {
            fail_duration 12s
            max_fails 3
            health_interval 5s
            health_timeout 2s
        }
    }
    proxy 127.0.0.1:8443 127.0.0.1:8444 {
        fail_duration off
    }
}
tcp://127.0.0.1:5432 {
    proxy 127.0.0.1:5433 127.0.0.1:5434 {
        fail_duration 20s
        max_fails 2
        health_interval 10s
        health_timeout 3s
    }
}
"#,
    )
    .unwrap();

    assert_eq!(config.metrics_addr, Some("127.0.0.1:9100".parse().unwrap()));
    assert_eq!(config.max_connections_per_ip, 32);
    assert_eq!(config.access_log, crate::config::AccessLogMode::Stderr);

    // RateLimit routes sort before ReverseProxy regardless of declared order.
    let routes = &config.sites[0].routes;
    assert_eq!(routes.len(), 3);
    match &routes[0].action {
        crate::routes::HttpAction::RateLimit(cfg) => {
            assert_eq!(cfg.zones.len(), 1);
            assert_eq!(cfg.zones[0].events, 20);
            assert_eq!(cfg.zones[0].window_secs, 1);
        }
        other => panic!("expected RateLimit, got {other:?}"),
    }
    assert_eq!(routes[0].matcher.paths, ["/api/*"]);
    match &routes[1].action {
        crate::routes::HttpAction::RateLimit(cfg) => {
            assert_eq!(cfg.zones.len(), 1);
            assert_eq!(cfg.zones[0].events, 100);
            assert_eq!(cfg.zones[0].window_secs, 60);
        }
        other => panic!("expected RateLimit, got {other:?}"),
    }
    assert!(routes[1].matcher.is_empty());
    match &routes[2].action {
        crate::routes::HttpAction::ReverseProxy { proxy, .. } => {
            assert_eq!(proxy.fail_duration_secs, Some(15));
        }
        other => panic!("expected ReverseProxy, got {other:?}"),
    }
    assert_eq!(config.sites[1].proxy.fail_duration_secs, Some(0));

    let tls_routes = &config.streams[0].routes;
    assert_eq!(tls_routes[0].fail_duration_secs, Some(12));
    assert_eq!(tls_routes[0].max_fails, 3);
    assert_eq!(tls_routes[0].health_interval_secs, Some(5));
    assert_eq!(tls_routes[0].health_timeout_secs, Some(2));
    assert_eq!(tls_routes[1].fail_duration_secs, Some(0));
    assert_eq!(tls_routes[1].max_fails, 1);

    let tcp_route = &config.streams[1].routes[0];
    assert_eq!(tcp_route.fail_duration_secs, Some(20));
    assert_eq!(tcp_route.max_fails, 2);
    assert_eq!(tcp_route.health_interval_secs, Some(10));
    assert_eq!(tcp_route.health_timeout_secs, Some(3));

    // JSON round-trip of full parsed config.
    let decoded: crate::config::Config =
        serde_json::from_str(&serde_json::to_string(&config).unwrap()).unwrap();
    decoded.validate().unwrap();
    assert_eq!(decoded.metrics_addr, config.metrics_addr);
    assert_eq!(decoded.access_log, config.access_log);
    assert_eq!(decoded.max_connections_per_ip, 32);

    for invalid in [
        "{ metrics_addr 127.0.0.1:0 }\nhttp://a:8080 { respond ok }",
        "{ metrics_addr 127.0.0.1:8080 }\nhttp://a:8080 { respond ok }",
        "{ metrics_addr unix/ }\nhttp://a:8080 { respond ok }",
        "{ metrics_addr unix://host/metrics.sock }\nhttp://a:8080 { respond ok }",
        "{ access_log file }\nhttp://a:8080 { respond ok }",
        "http://a:8080 { rate_limit 0 1m }",
        "http://a:8080 { rate_limit 10 0s }",
        "http://a:8080 { rate_limit 10 500ms }",
        "http://a:8080 { rate_limit 10 }",
        "http://a:8080 { reverse_proxy 127.0.0.1:9000 { fail_duration 5s\n fail_duration 10s } }",
        "tls://a.test:9443 { proxy 127.0.0.1:8443 { max_fails 0 } }",
        "tls://a.test:9443 { proxy 127.0.0.1:8443 { health_timeout 2s } }",
        "tls://a.test:9443 { proxy 127.0.0.1:8443 { health_interval 0s } }",
    ] {
        assert!(parse(invalid).is_err(), "{invalid}");
    }

    #[cfg(unix)]
    {
        for raw in [
            "{ metrics_addr unix:///etc/raddy/metrics.sock }\nhttp://a:8080 { respond ok }",
            "{ metrics_addr unix//etc/raddy/metrics.sock }\nhttp://a:8080 { respond ok }",
            "{ metrics_addr unix:/etc/raddy/metrics.sock }\nhttp://a:8080 { respond ok }",
        ] {
            let cfg = parse(raw).unwrap();
            assert_eq!(
                cfg.metrics_addr,
                Some(crate::config::MetricsAddr::Unix(PathBuf::from(
                    "/etc/raddy/metrics.sock"
                )))
            );
            let decoded: crate::config::Config =
                serde_json::from_str(&serde_json::to_string(&cfg).unwrap()).unwrap();
            decoded.validate().unwrap();
            assert_eq!(decoded.metrics_addr, cfg.metrics_addr);
        }

        let dir = std::env::temp_dir().join(format!("raddy-unix-metrics-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let raddyfile = dir.join("Raddyfile");
        std::fs::write(
            &raddyfile,
            "{ metrics_addr unix/metrics.sock }\nhttp://a:8080 { respond ok }\n",
        )
        .unwrap();
        let loaded = super::parse_file(&raddyfile).unwrap();
        assert_eq!(
            loaded.metrics_addr,
            Some(crate::config::MetricsAddr::Unix(dir.join("metrics.sock")))
        );
        assert!(!loaded.metrics_addr_off);

        let off_cfg = parse("{ metrics_addr off }\nhttp://a:8080 { respond ok }").unwrap();
        assert_eq!(off_cfg.metrics_addr, None);
        assert!(off_cfg.metrics_addr_off);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[test]
fn parses_caddy_ergonomics_flush_interval_versions_h2c_2_servers_block_and_idle_off() {
    let config = parse(
        r#"
{
    stream_idle_timeout off
    servers {
        trusted_proxies static cloudflare
        client_ip_headers CF-Connecting-IP X-Forwarded-For
    }
    layer4 {
        :9444 {
            idle_timeout 0s
            route {
                proxy 127.0.0.1:9000
            }
        }
    }
}
http://xray.example.test:8080 {
    reverse_proxy unix//var/run/xray.sock {
        flush_interval -1
        response_header_timeout off
        stream_idle_timeout off
        header_up X-Real-IP {client_ip}
        header_up Host {upstream_hostport}
        transport http {
            versions h2c 2
        }
    }
}
http://xray2.example.test:8080 {
    reverse_proxy 127.0.0.1:8082 {
        flush_interval 0s
        transport http {
            versions 2 h2c
        }
    }
}
tls://vpn.example.test:9443 {
    idle_timeout off
    proxy 127.0.0.1:8443
}
"#,
    )
    .unwrap();

    assert_eq!(config.trusted_proxies, ["cloudflare"]);
    assert_eq!(
        config.client_ip_headers,
        ["CF-Connecting-IP", "X-Forwarded-For"]
    );
    assert_eq!(config.sites[0].upstreams, ["h2c+unix//var/run/xray.sock"]);
    assert_eq!(config.sites[0].proxy.response_header_timeout_secs, Some(0));
    assert_eq!(config.sites[0].proxy.stream_idle_timeout_secs, Some(0));
    assert_eq!(
        config.sites[0].proxy.header_up[0].value.as_deref(),
        Some("{client_ip}")
    );
    assert_eq!(config.sites[1].upstreams, ["h2c://127.0.0.1:8082"]);
    assert_eq!(config.streams[0].idle_timeout_secs, 0);
    assert_eq!(config.streams[0].effective_idle_timeout(), None);
    assert_eq!(config.streams[1].idle_timeout_secs, 0);

    for invalid in [
        "http://a:8080 { reverse_proxy 127.0.0.1:9000 { flush_interval 100ms } }",
        "http://a:8080 { reverse_proxy 127.0.0.1:9000 { flush_interval 1s } }",
        "http://a:8080 { reverse_proxy 127.0.0.1:9000 { header_up X-Bad {nope} } }",
        "{ servers { email a@b.com } }\nhttp://a:8080 { respond ok }",
        "{ servers arg {} }\nhttp://a:8080 { respond ok }",
    ] {
        assert!(parse(invalid).is_err(), "{invalid}");
    }
}

#[test]
fn parses_hostup_dns_challenge_global_site_and_mixed_providers() {
    let config = parse(
        r#"
{
    email ops@example.com
    acme_dns hostup hu-global-token
}
*.hostup.example.com {
    reverse_proxy 127.0.0.1:8080
}
cf.example.com {
    tls {
        dns cloudflare cf-scoped-token-0123456789abcdef01234567
    }
    reverse_proxy 127.0.0.1:8081
}
"#,
    )
    .unwrap();

    assert_eq!(
        config.default_dns_provider,
        Some(crate::config::DnsChallengeProvider::Hostup)
    );
    assert_eq!(config.hostup.api_token, "hu-global-token");
    assert_eq!(
        config.cloudflare.api_token,
        "cf-scoped-token-0123456789abcdef01234567"
    );
    assert_eq!(
        config.effective_dns_provider(&config.sites[0]),
        Some(crate::config::DnsChallengeProvider::Hostup)
    );
    assert_eq!(
        config.effective_dns_provider(&config.sites[1]),
        Some(crate::config::DnsChallengeProvider::Cloudflare)
    );

    let block_cfg = parse(
        r#"
{
    email ops@example.com
}
*.block.example.com {
    tls {
        dns hostup {
            api_token hu-block-token
            api_base https://api.hostup.se/v2
            timeout 45s
            retries 5
        }
    }
    reverse_proxy 127.0.0.1:8080
}
"#,
    )
    .unwrap();
    assert_eq!(block_cfg.hostup.api_token, "hu-block-token");
    assert_eq!(
        block_cfg.hostup.api_base.as_deref(),
        Some("https://api.hostup.se/v2")
    );
    assert_eq!(block_cfg.hostup.timeout_secs, 45);
    assert_eq!(block_cfg.hostup.retries, 5);
    assert_eq!(
        block_cfg.effective_dns_provider(&block_cfg.sites[0]),
        Some(crate::config::DnsChallengeProvider::Hostup)
    );

    // Conflicting HostUp tokens across sites must fail.
    let conflict = parse(
        r#"
{
    email ops@example.com
}
a.example.com {
    tls {
        dns hostup tok-one
    }
    reverse_proxy 127.0.0.1:8080
}
b.example.com {
    tls {
        dns hostup tok-two
    }
    reverse_proxy 127.0.0.1:8081
}
"#,
    );
    assert!(conflict.is_err());
}

#[test]
fn parses_multi_zone_rate_limit_blocks() {
    let config = parse(
        r#"
{
    order rate_limit before reverse_proxy
}
http://api.example.test:8080 {
    reverse_proxy 127.0.0.1:9000
    rate_limit {
        zone dynamic {
            key {http.request.remote.ip}
            events 60
            window 1m
            ipv4_prefix 24
            ipv6_prefix 64
        }
        zone login {
            match {
                method POST
                path /login
            }
            key {client_ip}
            events 5
            window 30s
        }
        zone global {
            key static
            events 1000
            window 1s
        }
        jitter 0.15
        log_key
    }
}
"#,
    )
    .unwrap();

    let routes = &config.sites[0].routes;
    assert_eq!(routes.len(), 2);
    match &routes[0].action {
        crate::routes::HttpAction::RateLimit(cfg) => {
            assert_eq!(cfg.zones.len(), 3);
            assert_eq!(cfg.zones[0].name, "dynamic");
            assert_eq!(cfg.zones[0].key, "{http.request.remote.ip}");
            assert_eq!(cfg.zones[0].events, 60);
            assert_eq!(cfg.zones[0].window_secs, 60);
            assert_eq!(cfg.zones[0].ipv4_prefix, Some(24));
            assert_eq!(cfg.zones[0].ipv6_prefix, Some(64));
            assert!(cfg.zones[0].matcher.is_none());

            assert_eq!(cfg.zones[1].name, "login");
            assert_eq!(cfg.zones[1].key, "{client_ip}");
            assert_eq!(cfg.zones[1].events, 5);
            assert_eq!(cfg.zones[1].window_secs, 30);
            let m = cfg.zones[1].matcher.as_ref().unwrap();
            assert_eq!(m.methods, ["POST"]);
            assert_eq!(m.paths, ["/login"]);

            assert_eq!(cfg.zones[2].name, "global");
            assert_eq!(cfg.zones[2].key, "static");
            assert_eq!(cfg.zones[2].events, 1000);
            assert_eq!(cfg.zones[2].window_secs, 1);

            assert!((cfg.jitter - 0.15).abs() < 1e-9);
            assert!(cfg.log_key);
        }
        other => panic!("expected RateLimit, got {other:?}"),
    }
    assert!(matches!(
        routes[1].action,
        crate::routes::HttpAction::ReverseProxy { .. }
    ));

    for invalid in [
        "http://a:8080 { rate_limit { zone z { events 10\n window 1s }\n zone z { events 5\n window 1s } } }",
        "http://a:8080 { rate_limit { zone z { events 10\n window 1s\n ipv4_prefix 33 } } }",
        "http://a:8080 { rate_limit { zone z { events 10\n window 1s\n ipv6_prefix 129 } } }",
        "http://a:8080 { rate_limit { zone z { events 10\n window 1s }\n jitter 1.5 } }",
        "http://a:8080 { rate_limit { } }",
    ] {
        assert!(parse(invalid).is_err(), "{invalid}");
    }
}

#[test]
fn parses_native_waf_and_coraza_waf_directives_and_orders_before_rate_limit() {
    let config = parse(
        r#"
{
    order coraza_waf first
    order waf before rate_limit
}
http://app.example.test:8080 {
    reverse_proxy 127.0.0.1:9000
    rate_limit 100 1m
    waf {
        mode on
        preset owasp
        anomaly_threshold 7
        status 403
        inspect_body on
        max_body_bytes 65536
        body_limit_action reject
        exclude_path /healthz /metrics
        exclude_rule 942100 941100
        exclude_category protocol
        exclude_ip 127.0.0.1 10.0.0.0/8
        rule 10001 {
            target uri query
            regex "(?i)evil_payload"
            case_insensitive on
            action deny
            status 406
            score 10
            category custom
            msg "Blocked evil payload"
        }
    }
}
http://coraza.example.test:8080 {
    coraza_waf {
        load_owasp_crs
        directives `
            SecRuleEngine DetectionOnly
            SecRequestBodyAccess On
            SecRule REQUEST_URI "@rx /admin-secret" "id:20001,deny,status:403,msg:'Admin blocked'"
        `
    }
    reverse_proxy 127.0.0.1:9001
}
"#,
    )
    .unwrap();

    // Order must be: Waf (0) < RateLimit (1) < ReverseProxy (5)
    let routes = &config.sites[0].routes;
    assert_eq!(routes.len(), 3);
    match &routes[0].action {
        crate::routes::HttpAction::Waf(waf) => {
            assert_eq!(waf.mode, crate::waf::WafMode::On);
            assert!(waf.preset_owasp);
            assert_eq!(waf.anomaly_threshold, 7);
            assert_eq!(waf.status, 403);
            assert!(waf.inspect_body);
            assert_eq!(waf.max_body_bytes, 65536);
            assert_eq!(
                waf.body_limit_action,
                crate::waf::WafBodyLimitAction::Reject
            );
            assert_eq!(waf.exclude_paths, ["/healthz", "/metrics"]);
            assert_eq!(waf.exclude_rules, [942100, 941100]);
            assert_eq!(waf.exclude_categories, ["protocol"]);
            assert_eq!(waf.exclude_ips, ["127.0.0.1", "10.0.0.0/8"]);
            assert_eq!(waf.rules.len(), 1);
            assert_eq!(waf.rules[0].id, 10001);
            assert_eq!(
                waf.rules[0].targets,
                [crate::waf::WafTarget::Uri, crate::waf::WafTarget::Query]
            );
            assert_eq!(waf.rules[0].status, Some(406));
            assert_eq!(waf.rules[0].score, 10);
            assert_eq!(waf.rules[0].msg, "Blocked evil payload");
        }
        other => panic!("expected Waf first, got {other:?}"),
    }
    assert!(matches!(
        routes[1].action,
        crate::routes::HttpAction::RateLimit(_)
    ));
    assert!(matches!(
        routes[2].action,
        crate::routes::HttpAction::ReverseProxy { .. }
    ));

    let coraza_routes = &config.sites[1].routes;
    assert_eq!(coraza_routes.len(), 2);
    match &coraza_routes[0].action {
        crate::routes::HttpAction::Waf(waf) => {
            assert_eq!(waf.mode, crate::waf::WafMode::DetectionOnly);
            assert!(waf.preset_owasp);
            assert!(waf.inspect_body);
            assert!(waf.rules.iter().any(|r| r.id == 20001));
        }
        other => panic!("expected Waf from coraza_waf, got {other:?}"),
    }
}

#[tokio::test]
async fn caddyfile_load_tracks_waf_rules_file_and_seclang_include_in_source_files() {
    let dir = std::env::temp_dir().join(format!(
        "raddy-caddyfile-waf-sources-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let extra_conf = dir.join("extra.conf");
    let main_conf = dir.join("custom.conf");
    let caddyfile = dir.join("Caddyfile");
    std::fs::write(
        &extra_conf,
        "SecRule REQUEST_URI \"@rx /nested\" \"id:30002,deny,status:403\"\n",
    )
    .unwrap();
    std::fs::write(
        &main_conf,
        "Include extra.conf\nSecRule REQUEST_URI \"@rx /blocked\" \"id:30001,deny,status:403\"\n",
    )
    .unwrap();
    std::fs::write(
        &caddyfile,
        r#"
http://waf-file.example.test:8080 {
    waf {
        rules_file custom.conf
    }
    reverse_proxy 127.0.0.1:9000
}
"#,
    )
    .unwrap();

    let config = crate::config::Config::load(&caddyfile).await.unwrap();
    let canonical_main = std::fs::canonicalize(&main_conf).unwrap();
    assert!(
        config.source_files.contains(&canonical_main),
        "expected {} in {:?}",
        canonical_main.display(),
        config.source_files
    );

    // Direct caddyfile::parse_file also records referenced WAF files in source_files.
    let direct = crate::caddyfile::parse_file(&caddyfile).unwrap();
    assert!(
        direct.source_files.contains(&canonical_main),
        "expected {} in {:?}",
        canonical_main.display(),
        direct.source_files
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn global_dns_hostup_and_hostup_block_with_env_token_set_default_provider() {
    // SAFETY: unique test-only environment variables not touched by any other test.
    unsafe {
        std::env::set_var("RADDY_TEST_HOSTUP_DNS_ENV_TOKEN", "hu-from-dns-env");
        std::env::set_var("RADDY_TEST_HOSTUP_BLK_ENV_TOKEN", "hu-from-blk-env");
    }

    let dns_cfg = parse(
        r#"
{
    email ops@example.com
    dns hostup {
        api_token_env RADDY_TEST_HOSTUP_DNS_ENV_TOKEN
    }
}
*.wild.example.com {
    reverse_proxy 127.0.0.1:8080
}
"#,
    )
    .unwrap();
    assert_eq!(
        dns_cfg.default_dns_provider,
        Some(crate::config::DnsChallengeProvider::Hostup)
    );
    assert_eq!(
        dns_cfg.effective_dns_provider(&dns_cfg.sites[0]),
        Some(crate::config::DnsChallengeProvider::Hostup)
    );
    assert_eq!(
        dns_cfg.hostup_config().unwrap().api_token,
        "hu-from-dns-env"
    );

    let blk_cfg = parse(
        r#"
{
    email ops@example.com
    hostup {
        api_token_env RADDY_TEST_HOSTUP_BLK_ENV_TOKEN
    }
}
*.wild2.example.com {
    reverse_proxy 127.0.0.1:8080
}
cf.example.com {
    tls {
        dns cloudflare cf-scoped-token-0123456789abcdef01234567
    }
    reverse_proxy 127.0.0.1:8081
}
"#,
    )
    .unwrap();
    assert_eq!(
        blk_cfg.default_dns_provider,
        Some(crate::config::DnsChallengeProvider::Hostup)
    );
    assert_eq!(
        blk_cfg.effective_dns_provider(&blk_cfg.sites[0]),
        Some(crate::config::DnsChallengeProvider::Hostup)
    );
    assert_eq!(
        blk_cfg.effective_dns_provider(&blk_cfg.sites[1]),
        Some(crate::config::DnsChallengeProvider::Cloudflare)
    );
    assert_eq!(
        blk_cfg.hostup_config().unwrap().api_token,
        "hu-from-blk-env"
    );

    unsafe {
        std::env::remove_var("RADDY_TEST_HOSTUP_DNS_ENV_TOKEN");
        std::env::remove_var("RADDY_TEST_HOSTUP_BLK_ENV_TOKEN");
    }
}

#[test]
fn order_directive_validates_position_syntax() {
    parse(
        r#"
{
    order waf first
    order coraza_waf last
    order rate_limit before reverse_proxy
    order waf after header
}
http://a.example.test:8080 {
    respond ok
}
"#,
    )
    .unwrap();

    for invalid in [
        "{ order waf anything_here }\nhttp://a:8080 { respond ok }",
        "{ order waf first extra }\nhttp://a:8080 { respond ok }",
        "{ order waf before }\nhttp://a:8080 { respond ok }",
        "{ order waf before a b }\nhttp://a:8080 { respond ok }",
        "{ order unknown first }\nhttp://a:8080 { respond ok }",
        "{ order waf before nonexistent }\nhttp://a:8080 { respond ok }",
    ] {
        assert!(parse(invalid).is_err(), "{invalid}");
    }

    // `{ order rate_limit first }` and `{ order waf after rate_limit }` actually reorder routes.
    let reordered = parse(
        r#"
{
    order rate_limit first
}
http://order.example.test:8080 {
    waf {
        preset owasp
    }
    rate_limit 10 1s
    reverse_proxy 127.0.0.1:9000
}
"#,
    )
    .unwrap();
    assert!(matches!(
        reordered.sites[0].routes[0].action,
        crate::routes::HttpAction::RateLimit(_)
    ));
    assert!(matches!(
        reordered.sites[0].routes[1].action,
        crate::routes::HttpAction::Waf(_)
    ));
    assert!(matches!(
        reordered.sites[0].routes[2].action,
        crate::routes::HttpAction::ReverseProxy { .. }
    ));

    let after_rl = parse(
        r#"
{
    order waf after rate_limit
}
http://order2.example.test:8080 {
    waf {
        preset owasp
    }
    rate_limit 10 1s
    reverse_proxy 127.0.0.1:9000
}
"#,
    )
    .unwrap();
    assert!(matches!(
        after_rl.sites[0].routes[0].action,
        crate::routes::HttpAction::RateLimit(_)
    ));
    assert!(matches!(
        after_rl.sites[0].routes[1].action,
        crate::routes::HttpAction::Waf(_)
    ));
}

#[test]
fn tls_cert_key_enables_tls_resolves_relative_paths_and_rejects_explicit_http() {
    let dir = std::env::temp_dir().join(format!("raddy-tls-rel-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let caddyfile = dir.join("Caddyfile");
    std::fs::write(
        &caddyfile,
        r#"
{
    auto_https off
}
example.com {
    tls certs/site.pem certs/site.key
    respond ok
}
"#,
    )
    .unwrap();

    let cfg = crate::caddyfile::parse_file(&caddyfile).unwrap();
    assert!(cfg.sites[0].tls);
    assert_eq!(
        cfg.sites[0].certificate_file.as_deref(),
        Some(dir.join("certs/site.pem").as_path())
    );
    assert_eq!(
        cfg.sites[0].private_key_file.as_deref(),
        Some(dir.join("certs/site.key").as_path())
    );

    // Explicit http:// site must reject `tls cert key` and `tls { ... }`.
    assert!(parse("http://a.example.test:8080 { tls cert.pem key.pem\n respond ok }").is_err());
    assert!(parse("http://a.example.test:8080 { tls { email a@b.com }\n respond ok }").is_err());

    // Mixed `http://..., https://... { tls ... }` multi-address blocks apply `tls` to the
    // HTTPS site and leave the HTTP site plaintext (matching Caddy v2 & Raddy v0.5.0).
    let mixed =
        parse("http://localhost, https://localhost {\n    tls cert.pem key.pem\n    respond ok\n}")
            .unwrap();
    assert_eq!(mixed.sites.len(), 2);
    let plain_site = mixed.sites.iter().find(|s| !s.tls).unwrap();
    let tls_site = mixed.sites.iter().find(|s| s.tls).unwrap();
    assert!(plain_site.certificate_file.is_none());
    assert!(tls_site.certificate_file.is_some());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn raw_backtick_strings_do_not_expand_dollar_env_placeholders() {
    // SAFETY: unique test-only env var.
    unsafe {
        std::env::set_var("RADDY_TEST_RAW_BACKTICK_ENV", "INJECTED");
    }
    let cfg = parse(
        r#"
http://raw.example.test:8080 {
    respond `literal {$RADDY_TEST_RAW_BACKTICK_ENV} and {$NONEXISTENT_999}`
}
"#,
    )
    .unwrap();
    assert_eq!(
        cfg.sites[0].responses[0].body,
        "literal {$RADDY_TEST_RAW_BACKTICK_ENV} and {$NONEXISTENT_999}"
    );
    unsafe {
        std::env::remove_var("RADDY_TEST_RAW_BACKTICK_ENV");
    }
}

#[test]
fn layer4_dial_accepts_multiple_upstreams_on_one_line() {
    let cfg = parse(
        r#"
{
    layer4 {
        127.0.0.1:9443 {
            @sni tls sni app.example.com
            route @sni {
                proxy {
                    upstream {
                        dial 127.0.0.1:9001 127.0.0.1:9002
                    }
                }
            }
        }
    }
}
"#,
    )
    .unwrap();
    assert_eq!(
        cfg.streams[0].routes[0].upstreams,
        vec!["127.0.0.1:9001", "127.0.0.1:9002"]
    );
}

#[test]
fn matcher_order_sorts_mid_path_wildcards_and_multi_path_matchers_by_specificity() {
    let cfg = parse(
        r#"
:8080 {
    @exact_two {
        path /api/a /api/b
    }
    handle /api/* {
        respond api_wild
    }
    handle @exact_two {
        respond exact_two
    }
    handle /a*bbbbbb {
        respond mid_wild
    }
    handle /a/b/c {
        respond exact_abc
    }
}
"#,
    )
    .unwrap();
    let routes = &cfg.sites[0].routes;
    assert_eq!(routes.len(), 4);
    assert_eq!(routes[0].matcher.paths, ["/a/b/c"]);
    assert_eq!(routes[1].matcher.paths, ["/api/a", "/api/b"]);
    assert_eq!(routes[2].matcher.paths, ["/api/*"]);
    assert_eq!(routes[3].matcher.paths, ["/a*bbbbbb"]);
}

#[test]
fn waf_header_target_explicit_overrides_and_upstream_h2c_and_unix_edge_cases() {
    let dir = std::env::temp_dir().join(format!("raddy-waf-override-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let vendor_conf = dir.join("vendor.conf");
    std::fs::write(
        &vendor_conf,
        "SecRuleEngine DetectionOnly\nSecRequestBodyAccess On\nSecRequestBodyLimit 4096\nSecRequestBodyLimitAction Reject\n",
    )
    .unwrap();
    let caddyfile = dir.join("Caddyfile");
    std::fs::write(
        &caddyfile,
        r#"
http://waf-ov.example.test:8080 {
    waf {
        mode on
        inspect_body off
        max_body_bytes 131072
        body_limit_action skip
        rules_file vendor.conf
        rule 99001 {
            target header:X-Custom-Token
            regex "bad-token"
            action deny
            status 403
        }
    }
    reverse_proxy https://127.0.0.1:8443 {
        transport http {
            versions h2c 2
        }
    }
}
"#,
    )
    .unwrap();

    let cfg = crate::caddyfile::parse_file(&caddyfile).unwrap();
    match &cfg.sites[0].routes[0].action {
        crate::routes::HttpAction::Waf(waf) => {
            assert_eq!(waf.mode, crate::waf::WafMode::On);
            assert!(!waf.inspect_body);
            assert_eq!(waf.max_body_bytes, 131072);
            assert_eq!(waf.body_limit_action, crate::waf::WafBodyLimitAction::Skip);
            assert_eq!(
                waf.rules[0].targets,
                vec![crate::waf::WafTarget::Header("x-custom-token".to_owned())]
            );
            let engine = crate::waf::WafEngine::compile(waf).unwrap();
            assert_eq!(engine.mode(), crate::waf::WafMode::On);
            assert!(!engine.inspect_body_enabled());
            assert_eq!(engine.max_body_bytes(), 131072);
            assert_eq!(
                engine.body_limit_action(),
                crate::waf::WafBodyLimitAction::Skip
            );
        }
        other => panic!("expected Waf, got {other:?}"),
    }
    match &cfg.sites[0].routes[1].action {
        crate::routes::HttpAction::ReverseProxy { upstreams, .. } => {
            assert_eq!(upstreams, &["https://127.0.0.1:8443"]);
        }
        other => panic!("expected ReverseProxy, got {other:?}"),
    }

    // Invalid unix: upstream fails instead of rewriting to http://unix:bad.sock.
    assert!(parse("http://u.example.test:8080 { reverse_proxy unix:bad.sock }").is_err());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn h2c_max_streams_per_conn_defaults_parses_round_trips_and_validates() {
    let cfg = parse(
        r#"
http://default.example.test:8080 {
    reverse_proxy h2c://127.0.0.1:9000
}
http://transport-with-versions.example.test:8080 {
    reverse_proxy 127.0.0.1:9001 {
        transport http {
            versions h2c
            max_streams_per_conn auto
        }
    }
}
http://transport-alone.example.test:8080 {
    reverse_proxy h2c+unix//var/run/xray.sock {
        transport http {
            max_streams_per_conn 64
        }
    }
}
http://direct-zero.example.test:8080 {
    reverse_proxy h2c://127.0.0.1:9002 {
        max_streams_per_conn 0
    }
}
http://direct-one.example.test:8080 {
    reverse_proxy h2c://127.0.0.1:9003 {
        max_streams_per_conn 1
    }
}
"#,
    )
    .unwrap();

    assert_eq!(cfg.sites[0].proxy.h2c_max_streams_per_conn, 1);
    assert_eq!(cfg.sites[1].upstreams, ["h2c://127.0.0.1:9001"]);
    assert_eq!(cfg.sites[1].proxy.h2c_max_streams_per_conn, 0);
    assert_eq!(cfg.sites[2].upstreams, ["h2c+unix//var/run/xray.sock"]);
    assert_eq!(cfg.sites[2].proxy.h2c_max_streams_per_conn, 64);
    assert_eq!(cfg.sites[3].proxy.h2c_max_streams_per_conn, 0);
    assert_eq!(cfg.sites[4].proxy.h2c_max_streams_per_conn, 1);

    // JSON defaults to 1 and supports both `h2c_max_streams_per_conn` and alias `max_streams_per_conn`.
    let default_json: crate::config::ProxySettings = serde_json::from_str("{}").unwrap();
    assert_eq!(default_json.h2c_max_streams_per_conn, 1);
    let canonical_json: crate::config::ProxySettings =
        serde_json::from_str(r#"{"h2c_max_streams_per_conn": 32}"#).unwrap();
    assert_eq!(canonical_json.h2c_max_streams_per_conn, 32);
    let alias_json: crate::config::ProxySettings =
        serde_json::from_str(r#"{"max_streams_per_conn": 0}"#).unwrap();
    assert_eq!(alias_json.h2c_max_streams_per_conn, 0);
    let round_trip: crate::config::Config =
        serde_json::from_str(&serde_json::to_string(&cfg).unwrap()).unwrap();
    assert_eq!(round_trip.sites[0].proxy.h2c_max_streams_per_conn, 1);
    assert_eq!(round_trip.sites[1].proxy.h2c_max_streams_per_conn, 0);
    assert_eq!(round_trip.sites[2].proxy.h2c_max_streams_per_conn, 64);

    // Validation rejects values > u32::MAX on 64-bit platforms.
    #[cfg(target_pointer_width = "64")]
    {
        let mut too_big = crate::config::Config {
            sites: vec![crate::config::SiteConfig {
                hosts: vec!["example.test".to_owned()],
                tls: false,
                upstreams: vec!["h2c://127.0.0.1:9000".to_owned()],
                proxy: crate::config::ProxySettings {
                    h2c_max_streams_per_conn: (u32::MAX as usize) + 1,
                    ..crate::config::ProxySettings::default()
                },
                ..crate::config::SiteConfig::default()
            }],
            ..crate::config::Config::default()
        };
        assert!(too_big.validate().is_err());
        too_big.sites[0].proxy.h2c_max_streams_per_conn = u32::MAX as usize;
        too_big.validate().unwrap();
    }

    // Duplicates and invalid values must be rejected.
    for invalid in [
        "http://a:8080 { reverse_proxy h2c://127.0.0.1:9000 { max_streams_per_conn 1\n max_streams_per_conn 2 } }",
        "http://a:8080 { reverse_proxy h2c://127.0.0.1:9000 { max_streams_per_conn 1\n transport http { max_streams_per_conn 2 } } }",
        "http://a:8080 { reverse_proxy h2c://127.0.0.1:9000 { transport http { max_streams_per_conn 1\n max_streams_per_conn 2 } } }",
        "http://a:8080 { reverse_proxy h2c://127.0.0.1:9000 { max_streams_per_conn -1 } }",
        "http://a:8080 { reverse_proxy h2c://127.0.0.1:9000 { max_streams_per_conn bogus } }",
        "http://a:8080 { reverse_proxy h2c://127.0.0.1:9000 { max_streams_per_conn 4294967296 } }",
        "http://a:8080 { reverse_proxy h2c://127.0.0.1:9000 { transport http { max_streams_per_conn -5 } } }",
    ] {
        assert!(parse(invalid).is_err(), "{invalid}");
    }
}

#[test]
fn parses_rc8_tls_h2_keepalive_upstream_ssl_respond_headers_and_access_log() {
    let cfg = parse(
        r#"
{
    log_level warn
    tls_min_version 1.3
    tls_session_tickets off
    tls_alpn_mode nginx
    tcp_keepalive 300s 30s 4
    h2_profile nginx
    h2_max_concurrent_streams 256
    h2_initial_stream_window_size 256KiB
    h2_initial_connection_window_size 4MiB
    h2c_initial_stream_window_size 512KiB
    h2c_initial_connection_window_size 64MiB
    access_log stdout
}

https://*:8443 {
    tls /tmp/catchall.crt /tmp/catchall.key
    access_log off
    respond 403 {
        header Content-Type application/xml
        header x-amz-request-id {request_id}
        body "<Error><Code>AccessDenied</Code><RequestId>{request_id}</RequestId></Error>"
    }
}

https://decoy.example.test:8443 {
    tls /tmp/decoy.crt /tmp/decoy.key
    @secret path /secret/*
    handle @secret {
        access_log off
        reverse_proxy h2c://127.0.0.1:9000
    }
    reverse_proxy https://127.0.0.1:9443 {
        transport http {
            tls_insecure_skip_verify
            tls_server_name {http.request.host}
        }
    }
}
"#,
    )
    .unwrap();

    assert_eq!(cfg.log_level.as_deref(), Some("warn"));
    assert_eq!(cfg.tls_min_version, crate::config::TlsMinVersion::Tls13);
    assert!(!cfg.tls_session_tickets);
    assert_eq!(
        cfg.effective_tls_alpn_mode(),
        crate::config::TlsAlpnMode::Nginx
    );
    assert!(cfg.tcp_keepalive.enabled);
    assert_eq!(cfg.tcp_keepalive.idle_secs, 300);
    assert_eq!(cfg.tcp_keepalive.interval_secs, 30);
    assert_eq!(cfg.tcp_keepalive.retries, 4);
    assert_eq!(cfg.effective_h2_profile(), crate::config::H2Profile::Nginx);
    assert_eq!(cfg.effective_h2_max_concurrent_streams(), 256);
    assert_eq!(cfg.effective_h2_initial_stream_window_size(), 256 * 1024);
    assert_eq!(
        cfg.effective_h2_initial_connection_window_size(),
        4 * 1024 * 1024
    );
    assert_eq!(cfg.h2c_initial_stream_window_size, 512 * 1024);
    assert_eq!(cfg.h2c_initial_connection_window_size, 64 * 1024 * 1024);

    // Catchall site
    assert_eq!(cfg.sites[0].hosts, ["*"]);
    assert!(cfg.sites[0].tls);
    assert_eq!(cfg.sites[0].access_log, Some(false));
    assert_eq!(cfg.sites[0].responses[0].status, 403);
    assert_eq!(
        cfg.sites[0].responses[0]
            .headers
            .get("Content-Type")
            .map(String::as_str),
        Some("application/xml")
    );
    assert_eq!(
        cfg.sites[0].responses[0]
            .headers
            .get("x-amz-request-id")
            .map(String::as_str),
        Some("{request_id}")
    );

    // Upstream SSL + secret route access_log off
    assert!(cfg.sites[1].routes.iter().any(|r| {
        matches!(
            &r.action,
            crate::routes::HttpAction::ReverseProxy { proxy, .. }
                if proxy.tls_insecure_skip_verify
                    && proxy.tls_server_name.as_deref() == Some("{http.request.host}")
        )
    }));

    // Verify nginx profile defaults when explicit window/stream overrides are omitted
    let nginx_profile =
        parse("{ h2_profile nginx\n tcp_keepalive off }\nhttp://a:8080 { respond ok 200 }")
            .unwrap();
    assert!(!nginx_profile.tcp_keepalive.enabled);
    assert_eq!(nginx_profile.effective_h2_max_concurrent_streams(), 128);
    assert_eq!(nginx_profile.effective_h2_max_frame_size(), 16_777_215);
    assert_eq!(
        nginx_profile.effective_h2_initial_stream_window_size(),
        64 * 1024
    );
    assert_eq!(
        nginx_profile.effective_h2_initial_connection_window_size(),
        2_147_483_647
    );

    // Reject conflicting tls_insecure_skip_verify + tls_trusted_ca_certs
    assert!(
        parse(
            r#"
http://bad.test:8080 {
    reverse_proxy https://127.0.0.1:8443 {
        tls_insecure_skip_verify
        tls_trusted_ca_certs /tmp/ca.pem
    }
}
"#
        )
        .is_err()
    );
}

#[test]
fn site_accepts_multiple_tls_certificate_directives() {
    use std::path::Path;

    let config = parse(
        "a.example.test, b.example.test, *.c.example.test {\n\
         tls certs/a.crt certs/a.key\n\
         tls certs/b.crt certs/b.key\n\
         tls certs/b.crt certs/b.key\n\
         tls certs/c.crt certs/c.key\n\
         respond ok\n\
         }",
    )
    .unwrap();
    let pairs = config.sites[0].configured_certificates();
    assert_eq!(
        pairs,
        vec![
            (Path::new("certs/a.crt"), Path::new("certs/a.key")),
            (Path::new("certs/b.crt"), Path::new("certs/b.key")),
            (Path::new("certs/c.crt"), Path::new("certs/c.key")),
        ]
    );
}

#[test]
fn parses_max_request_line_size_openssl_tls_ciphers_and_ordered_headers() {
    let cfg = parse(
        r#"
{
    tls_ciphers HIGH:!aNULL:!MD5
    large_client_header_buffers 4 16k
}
http://order.test:8080 {
    header x-Second 2
    header X-First 1
    respond 403 {
        header x-amz-request-id {request_id}
        header X-Amz-Id-2 opq
        body "denied"
    }
}
"#,
    )
    .unwrap();
    assert_eq!(cfg.max_request_line_size, Some(16 * 1024));
    assert_eq!(cfg.effective_max_request_line_size(), Some(16 * 1024));
    assert_eq!(
        cfg.sites[0].ordered_response_headers(),
        vec![
            ("x-Second".to_owned(), "2".to_owned()),
            ("X-First".to_owned(), "1".to_owned()),
        ]
    );
    assert_eq!(
        cfg.sites[0].responses[0].ordered_headers(),
        vec![
            ("x-amz-request-id".to_owned(), "{request_id}".to_owned()),
            ("X-Amz-Id-2".to_owned(), "opq".to_owned()),
        ]
    );

    let err = parse("{ tls_ciphers RC4-SHA }\nhttp://a:8080 { respond ok }")
        .unwrap_err()
        .to_string();
    assert!(err.contains("supported TLS 1.2/1.3 AEAD suites"), "{err}");

    let limit_cfg = parse("{ max_request_line_size 4k }\nhttp://a:8080 { respond ok }").unwrap();
    assert_eq!(limit_cfg.effective_max_request_line_size(), Some(4096));
}

#[test]
fn parses_b6_to_b15_directives_and_rejects_invalid_values() {
    let cfg = parse(
        r#"
{
    xhttp_resumption {
        path_prefix /xhttp
        session_idle_timeout 90s
        per_session_ring_bytes 4MiB
        max_total_ring_bytes 128MiB
        max_sessions 4096
        stall_reconnect 5s
    }
    client_reports {
        path /_raddy/report
        hmac_secret deadbeef01020304
        max_skew 300s
        top_asns 16
        max_entries 64
        ru_asn_alert_threshold 3
        failure_window 10m
    }
    packet_shaping {
        rule rec512 {
            subnets 185.0.0.0/8
            sni cdn.example.test
            fraction 0.5
            tls_record_max_bytes 512
            initial_window_bytes 32768
            chunk_bytes 1024
            chunk_delay_ms 10
            h2_padding_bytes 16
        }
    }
    mesh {
        node_id entry-1
        shared_secret super-mesh-secret
        marker_header x-padding
        peer exit-1 h2c://100.64.0.2:8080
        proxy_protocol off
        max_transit_conns 2048
        max_transit_bps 10000000
        marker_ttl 300s
    }
    drr {
        quantum_bytes 16384
        interactive_threshold_bytes 4096
        per_user_rate_bps 1000000
        node_rate_bps 10000000
        max_queued_bytes_per_user 4MiB
    }
    probe_detector {
        sni_pair_window 15ms
        path_enum_threshold 8
        path_enum_window 60s
        mask_duration 1h
        protected_paths /xhttp /_raddy/report
        max_subnets 8192
    }
}
http://edge.example.test:8080 {
    s3_decoy {
        region eu-central-1
        server_header AmazonS3
        bucket_domains static.example.test
        console_hosts console.example.test
    }
    reverse_proxy 127.0.0.1:9001 {
        core_health {
            ping_interval 2s
            ping_timeout 1s
            fall 2
            rise 1
            secret_paths /xhttp /_raddy/report
            decoy_mode s3_403
            restart_grace 15s
        }
    }
}
http://route-decoy.example.test:8080 {
    @secret path /secret/*
    s3_decoy @secret {
        region us-west-2
    }
    respond "ok" 200
}
tls://cdn.example.test:9443 {
    proxy 198.51.100.10:443 {
        bridge_probe {
            interval 60s
            timeout 15s
            sni cdn.example.test
            xhttp_path /xhttp/probe
            transfer_bytes 163840
            tls_fingerprint rustls_ferrum_aligned
            fall 2
            rise 1
            insecure_skip_verify on
        }
    }
}
"#,
    )
    .unwrap();

    assert!(cfg.xhttp_resumption.enabled);
    assert_eq!(cfg.xhttp_resumption.path_prefix, "/xhttp");
    assert_eq!(cfg.xhttp_resumption.session_idle_timeout_secs, 90);
    assert!(cfg.client_reports.enabled);
    assert_eq!(cfg.client_reports.path, "/_raddy/report");
    assert!(cfg.packet_shaping.enabled);
    assert_eq!(cfg.packet_shaping.rules.len(), 1);
    assert_eq!(cfg.packet_shaping.rules[0].variant, "rec512");
    assert!(cfg.mesh.enabled);
    assert_eq!(cfg.mesh.node_id, "entry-1");
    assert_eq!(
        cfg.mesh.peers.get("exit-1").map(String::as_str),
        Some("h2c://100.64.0.2:8080")
    );
    assert!(cfg.drr.enabled);
    assert_eq!(cfg.drr.quantum_bytes, 16_384);
    assert!(cfg.probe_detector.enabled);
    assert_eq!(cfg.probe_detector.sni_pair_window_ms, 15);
    assert_eq!(cfg.probe_detector.mask_duration_secs, 3600);
    assert!(cfg.sites[0].s3_decoy.enabled);
    assert_eq!(cfg.sites[0].s3_decoy.region, "eu-central-1");
    assert!(cfg.sites[0].proxy.core_health.enabled);
    assert_eq!(
        cfg.sites[0].proxy.core_health.secret_paths,
        vec!["/xhttp", "/_raddy/report"]
    );
    assert!(matches!(
        cfg.sites[1].routes[0].action,
        crate::routes::HttpAction::S3Decoy(_)
    ));
    let bp = &cfg.streams[0].routes[0].bridge_probe;
    assert!(bp.enabled);
    assert_eq!(bp.sni, "cdn.example.test");
    assert_eq!(bp.transfer_bytes, 163_840);
    assert!(bp.insecure_skip_verify);

    let json = serde_json::to_string(&cfg).unwrap();
    let round_trip: crate::config::Config = serde_json::from_str(&json).unwrap();
    round_trip.validate().unwrap();

    // Missing hmac_secret in client_reports must be rejected.
    assert!(parse("{ client_reports on }\nhttp://a:8080 { respond ok }").is_err());
    // Missing node_id in mesh must be rejected.
    assert!(parse("{ mesh on }\nhttp://a:8080 { respond ok }").is_err());
    // Missing sni in bridge_probe must be rejected.
    assert!(parse("tls://a:9443 {\n proxy 127.0.0.1:443 {\n bridge_probe on\n }\n}").is_err());
}

#[test]
fn high01_keepalive_timeout_and_client_header_timeout_off_validate() {
    let cfg = parse(
        r#"
{
    auto_https off
    keepalive_timeout off
    client_header_timeout off
}
http://ws.example.test:8080 {
    respond ok
}
"#,
    )
    .unwrap();
    assert_eq!(cfg.keepalive_timeout_secs, Some(0));
    assert_eq!(cfg.client_header_timeout_secs, Some(0));
    assert_eq!(cfg.effective_keepalive_timeout(), Duration::ZERO);
    assert_eq!(cfg.effective_client_header_timeout(), Duration::ZERO);
}

#[test]
fn high15_s3_decoy_false_and_routed_off_do_not_emit_blocking_route() {
    let cfg = parse(
        r#"
http://app.example.test:8080 {
    s3_decoy false
    s3_decoy /disabled off
    handle /api/* {
        respond "api" 200
    }
    respond "root" 200
}
"#,
    )
    .unwrap();
    assert!(!cfg.sites[0].s3_decoy.enabled);
    assert!(
        !cfg.sites[0]
            .routes
            .iter()
            .any(|r| matches!(r.action, crate::routes::HttpAction::S3Decoy(_))),
        "disabled s3_decoy must never emit HttpAction::S3Decoy: {:?}",
        cfg.sites[0].routes
    );
    assert!(!cfg.sites[0].has_b6_to_b15_active(&cfg));
}

#[test]
fn high12_waf_body_limit_action_process_partial_and_med25_directives() {
    let cfg = parse(
        r#"
{
    auto_https off
    order waf before access_log
    layer4 {
        :9443 {
            @multi {
                tls sni a.example.test b.example.test
            }
            route @multi {
                proxy 127.0.0.1:8443
            }
        }
    }
}
http://waf.example.test:8080 {
    access_log /healthz off
    waf {
        mode on
        inspect_body on
        body_limit_action process_partial
    }
    respond ok
}
"#,
    )
    .unwrap();

    // MED-25: block-form multi-SNI tls sni parses both SNIs.
    assert_eq!(cfg.streams.len(), 1);
    assert_eq!(cfg.streams[0].routes.len(), 2);
    assert_eq!(
        cfg.streams[0].routes[0].sni.as_deref(),
        Some("a.example.test")
    );
    assert_eq!(
        cfg.streams[0].routes[1].sni.as_deref(),
        Some("b.example.test")
    );

    // MED-25: matcher-qualified `access_log /healthz off` parses into HttpAction::AccessLog.
    assert!(cfg.sites[0].routes.iter().any(|r| {
        matches!(
            r.action,
            crate::routes::HttpAction::AccessLog { enabled: false }
        ) && r.matcher.paths == vec!["/healthz".to_owned()]
    }));

    // HIGH-12: `body_limit_action process_partial` parses to WafBodyLimitAction::ProcessPartial.
    let waf = cfg.sites[0]
        .routes
        .iter()
        .find_map(|r| match &r.action {
            crate::routes::HttpAction::Waf(w) => Some(w),
            _ => None,
        })
        .expect("expected Waf route");
    assert_eq!(
        waf.body_limit_action,
        crate::waf::WafBodyLimitAction::ProcessPartial
    );
}

#[test]
fn parses_tls_terminate_stream_blocks_and_layer4_syntax() {
    let config = parse(
        r#"
tcp://:443 {
    tls /etc/certs/default.crt /etc/certs/default.key
    proxy 127.0.0.1:8080 {
        proxy_protocol v2
    }
}

tls://a.example.test:8443 {
    tls /etc/certs/a.crt /etc/certs/a.key
    tls_alpn custom/1
    proxy 127.0.0.1:8081
}

tls://b.example.test:8443 {
    tls /etc/certs/b.crt /etc/certs/b.key
    proxy 127.0.0.1:8082
}

tls://c.example.test:8443 {
    tls /etc/certs/c.crt /etc/certs/c.key
    tls_alpn http/1.1
    proxy 127.0.0.1:8083
}
"#,
    )
    .expect("tls_terminate stream config should parse");
    config
        .validate()
        .expect("tls_terminate config should validate");

    assert_eq!(config.streams.len(), 2);

    let s443 = &config.streams[0];
    assert_eq!(s443.listen.port(), 443);
    assert_eq!(s443.mode, StreamMode::TlsTerminate);
    assert_eq!(s443.certificates.len(), 1);
    assert_eq!(s443.routes.len(), 1);
    assert_eq!(s443.routes[0].sni.as_deref(), Some("*"));
    assert_eq!(
        s443.routes[0].proxy_protocol,
        Some(crate::proxy_protocol::Version::V2)
    );

    let s8443 = &config.streams[1];
    assert_eq!(s8443.listen.port(), 8443);
    assert_eq!(s8443.mode, StreamMode::TlsTerminate);
    assert_eq!(s8443.certificates.len(), 3);
    // M-01: stream_site tls_alpn stays per-route, never leaking onto sibling SNIs.
    assert!(s8443.tls_alpn.is_empty());
    assert_eq!(s8443.routes.len(), 3);
    assert_eq!(s8443.routes[0].sni.as_deref(), Some("a.example.test"));
    assert_eq!(s8443.routes[0].tls_alpn, vec!["custom/1"]);
    assert_eq!(
        s8443.effective_route_alpn(&s8443.routes[0]),
        &["custom/1".to_owned()]
    );
    assert_eq!(s8443.routes[1].sni.as_deref(), Some("b.example.test"));
    assert!(s8443.routes[1].tls_alpn.is_empty());
    assert!(s8443.effective_route_alpn(&s8443.routes[1]).is_empty());
    assert_eq!(s8443.routes[2].sni.as_deref(), Some("c.example.test"));
    assert_eq!(s8443.routes[2].tls_alpn, vec!["http/1.1"]);
    assert_eq!(
        s8443.effective_route_alpn(&s8443.routes[2]),
        &["http/1.1".to_owned()]
    );

    let l4 = parse(
        r#"
{
    layer4 {
        :9443 {
            tls /etc/certs/a.crt /etc/certs/a.key
            tls /etc/certs/b.crt /etc/certs/b.key
            tls_alpn http/1.1
            @app {
                tls sni app.example.test
            }
            route @app {
                proxy 127.0.0.1:9001
            }
            route {
                proxy 127.0.0.1:9002
            }
        }
    }
}
"#,
    )
    .expect("layer4 tls_terminate should parse");
    l4.validate().expect("layer4 tls_terminate should validate");
    assert_eq!(l4.streams.len(), 1);
    assert_eq!(l4.streams[0].mode, StreamMode::TlsTerminate);
    assert_eq!(l4.streams[0].certificates.len(), 2);
    assert_eq!(l4.streams[0].tls_alpn, vec!["http/1.1"]);
    assert_eq!(
        l4.streams[0].routes[0].sni.as_deref(),
        Some("app.example.test")
    );
    assert_eq!(l4.streams[0].routes[1].sni.as_deref(), Some("*"));

    // M-01: merging layer4 (with tls_alpn) and a stream_site (without tls_alpn) on the same port
    // pushes layer4's tls_alpn onto layer4's routes so it does not leak onto the sibling stream_site.
    let merged_l4 = parse(
        r#"
{
    layer4 {
        :9443 {
            tls /etc/certs/a.crt /etc/certs/a.key
            tls_alpn http/1.1
            @app {
                tls sni app.example.test
            }
            route @app {
                proxy 127.0.0.1:9001
            }
        }
    }
}
tls://sibling.example.test:9443 {
    tls /etc/certs/b.crt /etc/certs/b.key
    proxy 127.0.0.1:9002
}
"#,
    )
    .expect("merged layer4 + stream_site should parse");
    merged_l4.validate().unwrap();
    let merged = &merged_l4.streams[0];
    assert!(merged.tls_alpn.is_empty());
    assert_eq!(merged.routes.len(), 2);
    assert_eq!(merged.routes[0].sni.as_deref(), Some("app.example.test"));
    assert_eq!(merged.routes[0].tls_alpn, vec!["http/1.1"]);
    assert_eq!(
        merged.routes[1].sni.as_deref(),
        Some("sibling.example.test")
    );
    assert!(merged.routes[1].tls_alpn.is_empty());

    // Reject duplicate SNI between TLS passthrough and TLS termination on the same port.
    let err = parse(
        r#"
tls://dup.example.test:443 {
    proxy 127.0.0.1:8080
}
tls://dup.example.test:443 {
    tls /etc/certs/a.crt /etc/certs/a.key
    proxy 127.0.0.1:8081
}
"#,
    )
    .expect_err("duplicate SNI between passthrough and termination must be rejected");
    assert!(
        err.to_string()
            .contains("duplicate SNI pattern \"dup.example.test\"")
    );

    // Reject tls_alpn on plain TCP stream.
    assert!(
        parse(
            r#"
tcp://:5000 {
    tls_alpn h2
    proxy 127.0.0.1:8080
}
"#,
        )
        .is_err()
    );
}

#[test]
fn h04_stream_and_layer4_tls_paths_resolve_relative_to_caddyfile() {
    let dir = std::env::temp_dir().join(format!(
        "raddy-h04-rel-tls-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .subsec_nanos()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("certs")).unwrap();
    let caddyfile = dir.join("Raddyfile");
    std::fs::write(
        &caddyfile,
        r#"
{
    layer4 {
        :9444 {
            tls certs/l4.crt certs/l4.key
            route {
                proxy 127.0.0.1:9001
            }
        }
    }
}
tcp://:9443 {
    tls certs/site.crt certs/site.key
    proxy 127.0.0.1:9002
}
"#,
    )
    .unwrap();

    let cfg = super::parse_file(&caddyfile).expect("relative stream/layer4 tls paths should parse");
    cfg.validate().unwrap();
    assert_eq!(cfg.streams.len(), 2);

    let l4 = cfg
        .streams
        .iter()
        .find(|s| s.listen.port() == 9444)
        .expect("layer4 stream");
    assert_eq!(
        l4.certificates[0].certificate_file,
        dir.join("certs/l4.crt")
    );
    assert_eq!(
        l4.certificates[0].private_key_file,
        dir.join("certs/l4.key")
    );

    let site = cfg
        .streams
        .iter()
        .find(|s| s.listen.port() == 9443)
        .expect("stream_site");
    assert_eq!(
        site.certificates[0].certificate_file,
        dir.join("certs/site.crt")
    );
    assert_eq!(
        site.certificates[0].private_key_file,
        dir.join("certs/site.key")
    );

    assert!(cfg.source_files.contains(&dir.join("certs/l4.key")));
    assert!(cfg.source_files.contains(&dir.join("certs/site.key")));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn m07_catchall_block_cert_is_always_first_regardless_of_declaration_order() {
    let sni_before_catchall = parse(
        r#"
tls://a.example.test:443 {
    tls /etc/certs/a.crt /etc/certs/a.key
    proxy 127.0.0.1:8081
}
tcp://:443 {
    tls /etc/certs/default.crt /etc/certs/default.key
    proxy 127.0.0.1:8080
}
tls://b.example.test:443 {
    tls /etc/certs/b.crt /etc/certs/b.key
    proxy 127.0.0.1:8082
}
"#,
    )
    .expect("sni before catchall should parse");
    sni_before_catchall.validate().unwrap();
    assert_eq!(sni_before_catchall.streams.len(), 1);
    let certs = &sni_before_catchall.streams[0].certificates;
    assert_eq!(certs.len(), 3);
    assert_eq!(
        certs[0].certificate_file,
        PathBuf::from("/etc/certs/default.crt"),
        "catch-all block cert must be placed at index 0 for fallback"
    );

    let catchall_before_sni = parse(
        r#"
tcp://:443 {
    tls /etc/certs/default.crt /etc/certs/default.key
    proxy 127.0.0.1:8080
}
tls://a.example.test:443 {
    tls /etc/certs/a.crt /etc/certs/a.key
    proxy 127.0.0.1:8081
}
"#,
    )
    .expect("catchall before sni should parse");
    catchall_before_sni.validate().unwrap();
    assert_eq!(
        catchall_before_sni.streams[0].certificates[0].certificate_file,
        PathBuf::from("/etc/certs/default.crt")
    );
}

#[test]
fn l02_parse_time_stream_and_layer4_validation_diagnostics() {
    // tls_alpn on tls:// passthrough (without tls <cert> <key>) gives line:col parse error.
    let err = parse("tls://p.example.test:443 {\n    tls_alpn h2\n    proxy 127.0.0.1:8080\n}")
        .expect_err("tls_alpn on tls:// passthrough must fail at parse time");
    let msg = err.to_string();
    assert!(
        msg.starts_with("2:"),
        "expected line:col diagnostic, got {msg}"
    );
    assert!(msg.contains("tls_alpn requires tls"));

    // tls_alpn on layer4 passthrough (without tls <cert> <key>) gives line:col parse error.
    let err = parse(
        "{\n    layer4 {\n        :443 {\n            tls_alpn http/1.1\n            @a { tls sni a.example.test }\n            route @a { proxy 127.0.0.1:8080 }\n        }\n    }\n}",
    )
    .expect_err("tls_alpn on layer4 passthrough must fail at parse time");
    let msg = err.to_string();
    assert!(
        msg.starts_with("4:"),
        "expected line:col diagnostic, got {msg}"
    );
    assert!(msg.contains("tls_alpn requires tls"));

    // handshake_timeout and max_handshake_bytes on plain TCP layer4 listener fail with line:col.
    let err = parse(
        "{\n    layer4 {\n        :5000 {\n            handshake_timeout 5s\n            route { proxy 127.0.0.1:8080 }\n        }\n    }\n}",
    )
    .expect_err("handshake_timeout on plain TCP layer4 must fail");
    assert!(err.to_string().starts_with("4:"));

    let err = parse(
        "{\n    layer4 {\n        :5000 {\n            max_handshake_bytes 4096\n            route { proxy 127.0.0.1:8080 }\n        }\n    }\n}",
    )
    .expect_err("max_handshake_bytes on plain TCP layer4 must fail");
    assert!(err.to_string().starts_with("4:"));

    // Duplicate unconditional SNI inside layer4 fails at parse time with line:col.
    let err = parse(
        "{\n    layer4 {\n        :443 {\n            @a1 { tls sni a.example.test }\n            @a2 { tls sni A.EXAMPLE.TEST. }\n            route @a1 { proxy 127.0.0.1:8081 }\n            route @a2 { proxy 127.0.0.1:8082 }\n        }\n    }\n}",
    )
    .expect_err("duplicate unconditional SNI in layer4 must fail");
    let msg = err.to_string();
    assert!(
        msg.starts_with("7:"),
        "expected line:col diagnostic, got {msg}"
    );
    assert!(msg.contains("duplicate TLS SNI route a.example.test"));

    // RFC 7301 >255-byte ALPN protocol name and empty ALPN name rejected with line:col.
    let long_alpn = "x".repeat(256);
    let err = parse(&format!(
        "tcp://:443 {{\n    tls /etc/certs/a.crt /etc/certs/a.key\n    tls_alpn {long_alpn}\n    proxy 127.0.0.1:8080\n}}"
    ))
    .expect_err("256-byte ALPN must fail");
    assert!(err.to_string().starts_with("3:"));
    assert!(err.to_string().contains("255"));

    let err = parse(
        "tcp://:443 {\n    tls /etc/certs/a.crt /etc/certs/a.key\n    tls_alpn \"\"\n    proxy 127.0.0.1:8080\n}",
    )
    .expect_err("empty ALPN must fail");
    assert!(err.to_string().starts_with("3:"));
}

#[test]
fn tls_internal_caddyfile_sites_streams_and_json_roundtrip() {
    let caddyfile = r#"
{
    http_port 18080
    https_port 18443
    layer4 {
        :19443 {
            tls internal {
                on_demand
            }
            tls_alpn h2 http/1.1
            @api {
                tls sni api.l4.local *.wild.l4.local
            }
            route @api {
                proxy 127.0.0.1:9001
            }
            route {
                proxy 127.0.0.1:9002
            }
        }
    }
}

example.local, *.example.local {
    tls internal
    respond "named-and-wildcard"
}

http://localhost:18080, https://localhost:18443 {
    tls internal
    respond "mixed-localhost"
}

https://127.0.0.1:28443 {
    tls internal
    respond "ipv4"
}

https://[::1]:28444 {
    bind ::1
    tls internal
    respond "ipv6"
}

https://*:28445 {
    tls internal
    respond "https-star"
}

:28446 {
    tls internal {
        on_demand
    }
    respond "hostless-port"
}

:28447 {
    tls {
        issuer internal
        on_demand
    }
    respond "issuer-internal-block"
}

tls://sni.stream.local:19444 {
    tls internal
    tls_alpn http/1.1
    proxy 127.0.0.1:9003
}

tcp://:19445 {
    tls internal
    proxy 127.0.0.1:9004
}
"#;

    let config = parse(caddyfile).expect("tls internal Caddyfile should parse");
    config
        .validate()
        .expect("tls internal Caddyfile should validate without ACME tokens");
    assert!(config.has_tls_internal());

    // Verify HTTP vs HTTPS split on mixed block.
    let http_local = config
        .sites
        .iter()
        .find(|s| !s.tls && s.hosts == vec!["localhost"])
        .expect("http://localhost site");
    assert!(!http_local.tls_internal);
    let https_local = config
        .sites
        .iter()
        .find(|s| s.tls && s.hosts == vec!["localhost"])
        .expect("https://localhost site");
    assert!(https_local.tls_internal);

    // Verify catchall & explicit on_demand flags.
    let star_site = config
        .sites
        .iter()
        .find(|s| s.listen.map(|a| a.port()) == Some(28445))
        .unwrap();
    assert!(star_site.tls_internal);
    assert!(star_site.effective_tls_on_demand());

    let hostless_site = config
        .sites
        .iter()
        .find(|s| s.listen.map(|a| a.port()) == Some(28446))
        .unwrap();
    assert!(hostless_site.tls_internal);
    assert!(hostless_site.tls_on_demand);
    assert_eq!(hostless_site.hosts, vec!["*"]);

    let issuer_site = config
        .sites
        .iter()
        .find(|s| s.listen.map(|a| a.port()) == Some(28447))
        .unwrap();
    assert!(issuer_site.tls_internal);
    assert!(issuer_site.tls_on_demand);

    // Verify all 3 L4 tls_terminate stream forms (layer4, tls://, tcp://).
    assert_eq!(config.streams.len(), 3);
    for stream in &config.streams {
        assert_eq!(stream.mode, StreamMode::TlsTerminate);
        assert!(stream.tls_internal);
        assert!(stream.certificates.is_empty());
    }
    assert!(config.streams[0].tls_on_demand);
    assert!(config.streams[0].effective_tls_on_demand());
    assert!(!config.streams[1].effective_tls_on_demand());
    assert!(config.streams[2].effective_tls_on_demand());

    // Caddyfile -> JSON -> Config round-trip parity!
    let json_str = serde_json::to_string_pretty(&config).expect("serialize Config to JSON");
    let roundtrip: crate::config::Config =
        serde_json::from_str(&json_str).expect("deserialize Config from JSON");
    roundtrip
        .validate()
        .expect("round-tripped JSON Config must validate");
    assert_eq!(roundtrip.sites.len(), config.sites.len());
    assert_eq!(roundtrip.streams.len(), config.streams.len());
    for (a, b) in config.sites.iter().zip(roundtrip.sites.iter()) {
        assert_eq!(a.hosts, b.hosts);
        assert_eq!(a.tls, b.tls);
        assert_eq!(a.tls_internal, b.tls_internal);
        assert_eq!(a.tls_on_demand, b.tls_on_demand);
        assert_eq!(a.listen, b.listen);
    }
    for (a, b) in config.streams.iter().zip(roundtrip.streams.iter()) {
        assert_eq!(a.listen, b.listen);
        assert_eq!(a.mode, b.mode);
        assert_eq!(a.tls_internal, b.tls_internal);
        assert_eq!(a.tls_on_demand, b.tls_on_demand);
    }

    // Also verify JSON `"internal": true` and `"on_demand": true` field aliases!
    let alias_json = r#"{
        "sites": [
            {
                "hosts": ["*"] ,
                "internal": true,
                "on_demand": true,
                "responses": [{"path": "/", "status": 200, "body": "ok"}]
            }
        ],
        "streams": [
            {
                "listen": "127.0.0.1:29443",
                "type": "tls_terminate",
                "internal": true,
                "on_demand": true,
                "routes": [{"sni": "*", "upstreams": ["127.0.0.1:9000"]}]
            }
        ]
    }"#;
    let alias_cfg: crate::config::Config =
        serde_json::from_str(alias_json).expect("alias JSON should parse");
    alias_cfg.validate().expect("alias JSON should validate");
    assert!(alias_cfg.sites[0].tls_internal && alias_cfg.sites[0].tls_on_demand);
    assert!(alias_cfg.streams[0].tls_internal && alias_cfg.streams[0].tls_on_demand);

    // Negative checks: invalid combinations must fail cleanly.
    assert!(parse("http://localhost {\n    tls internal\n    respond \"no\"\n}").is_err());
    assert!(
        parse("example.local {\n    tls {\n        on_demand\n    }\n    respond \"no\"\n}")
            .is_err()
    );
    assert!(
        parse("example.local {\n    tls internal\n    tls /a.crt /a.key\n    respond \"no\"\n}")
            .is_err()
    );
    assert!(
        parse(
            "tcp://:9443 {\n    tls internal\n    tls /a.crt /a.key\n    proxy 127.0.0.1:9000\n}"
        )
        .is_err()
    );
}

#[test]
fn l4_acme_caddyfile_syntax_merging_validation_and_json_roundtrip() {
    use crate::config::{Config, DnsChallengeProvider, StreamMode};

    // 1. Single L4 HTTP-01 ACME stream (`sites` empty -> still needs HTTP-01 listener on http_addr).
    let http01_only = parse(
        r#"
tls://vless.example.test:8443 {
    tls acme
    tls_alpn h2 http/1.1
    proxy 127.0.0.1:10001
}
"#,
    )
    .expect("tls acme stream should parse");
    http01_only
        .validate()
        .expect("HTTP-01 L4 stream should validate");
    assert!(http01_only.sites.is_empty());
    assert_eq!(http01_only.streams.len(), 1);
    assert_eq!(http01_only.streams[0].mode, StreamMode::TlsTerminate);
    assert!(http01_only.streams[0].tls_acme);
    assert_eq!(http01_only.streams[0].dns_provider, None);
    assert!(http01_only.has_stream_acme());
    assert!(http01_only.needs_stream_http01());
    assert!(http01_only.needs_http_listener());

    // 2. Single L4 DNS-01 Cloudflare stream (`sites` empty -> does NOT need port 80 HTTP listener!).
    let cf_token = "0123456789abcdef0123456789abcdef01234567";
    let dns01_only = parse(&format!(
        r#"
tls://*.wild.example.test:80 {{
    tls {{
        dns cloudflare {cf_token}
        email ops@example.test
        ca https://acme-staging-v02.api.letsencrypt.org/directory
        protocols tls1.2 tls1.3
    }}
    proxy 127.0.0.1:10002
}}
"#
    ))
    .expect("DNS-01 L4 stream on port 80 should parse");
    // Notice this listens on port 80! Because `sites` is empty and it uses DNS-01 (not HTTP-01),
    // port 80 is NOT needed for HTTP-01 challenges so listening on :80 succeeds without conflict!
    dns01_only
        .validate()
        .expect("DNS-01 L4 stream without HTTP sites should not reserve port 80");
    assert!(!dns01_only.needs_stream_http01());
    assert!(!dns01_only.needs_http_listener());
    assert_eq!(dns01_only.email.as_deref(), Some("ops@example.test"));
    assert_eq!(
        dns01_only.acme_ca,
        "https://acme-staging-v02.api.letsencrypt.org/directory"
    );
    assert_eq!(
        dns01_only.effective_stream_dns_provider(
            &dns01_only.streams[0],
            &dns01_only.streams[0].routes[0]
        ),
        Some(DnsChallengeProvider::Cloudflare)
    );

    // Token-less `tls { dns cloudflare }` inheriting from global `cloudflare { api_token ... }` (and rejecting missing token).
    let global_cf = parse(&format!(
        "{{\n    cloudflare {{\n        api_token {cf_token}\n    }}\n}}\ntls://*.sub.example.test:18443 {{\n    tls {{\n        dns cloudflare\n    }}\n    proxy 127.0.0.1:10002\n}}"
    ))
    .expect("token-less dns cloudflare with global cloudflare block should parse and validate");
    assert_eq!(global_cf.cloudflare.api_token, cf_token);
    assert!(
        parse("tls://*.sub.example.test:18443 {\n    tls {\n        dns cloudflare\n    }\n    proxy 127.0.0.1:10002\n}")
            .is_err(),
        "token-less dns cloudflare without global token must fail validation"
    );

    // 3. All shorthand forms (`tls <email>`, `tls force_automate`, `tls { acme }`,
    // `tls { issuer acme }`, `tls acme { dns hostup ... }`, and `layer4` blocks).
    let forms = parse(
        r#"
{
    http_port 18080
    https_port 18443
    layer4 {
        :19443 {
            tls acme
            tls_alpn h2
            @sni {
                tls sni l4a.example.test l4b.example.test
            }
            route @sni {
                proxy 127.0.0.1:10010
            }
        }
    }
}

tls://mail.example.test:19444 {
    tls admin@example.test
    proxy 127.0.0.1:10011
}

tls://auto.example.test:19445 {
    tls force_automate
    proxy 127.0.0.1:10012
}

tls://block1.example.test:19446 {
    tls {
        acme
    }
    proxy 127.0.0.1:10013
}

tls://block2.example.test:19447 {
    tls {
        issuer acme
    }
    proxy 127.0.0.1:10014
}

tls://*.hostup.example.test:19448 {
    tls acme {
        dns hostup {
            api_token hostup-secret-token-123456
        }
    }
    proxy 127.0.0.1:10015
}
"#,
    )
    .expect("all L4 ACME directive forms should parse");
    forms
        .validate()
        .expect("all L4 ACME directive forms should validate");
    assert_eq!(forms.email.as_deref(), Some("admin@example.test"));
    assert_eq!(forms.streams.len(), 6);
    for s in &forms.streams {
        assert_eq!(s.mode, StreamMode::TlsTerminate);
        assert!(s.uses_acme());
    }
    // Global `hostup.api_token` was populated by the HostUp block; explicit per-stream HostUp wins on 19448,
    // and routes without an explicit `dns_provider` inherit global `hostup.api_token` automatically!
    let s_hostup = forms
        .streams
        .iter()
        .find(|s| s.listen.port() == 19448)
        .unwrap();
    assert_eq!(s_hostup.dns_provider, Some(DnsChallengeProvider::Hostup));
    assert_eq!(
        forms.effective_stream_dns_provider(s_hostup, &s_hostup.routes[0]),
        Some(DnsChallengeProvider::Hostup)
    );

    // 4. Shared `:18443` multiplexing: TlsPassthrough + HTTPS site + L4 TlsTerminate mixing
    // ACME (Cloudflare), ACME (HostUp), static PEM, and `tls internal` on the SAME port!
    let mux = parse(&format!(
        r#"
{{
    http_port 18080
    https_port 18443
}}

tls://reality.example.test:18443 {{
    proxy 127.0.0.1:20001
}}

tls://*.cf.example.test:18443 {{
    tls {{
        dns cloudflare {cf_token}
    }}
    tls_alpn h2
    proxy 127.0.0.1:20002
}}

tls://*.hu.example.test:18443 {{
    tls {{
        dns hostup {{
            api_token hostup-secret-token-123456
        }}
    }}
    tls_alpn http/1.1
    proxy 127.0.0.1:20003
}}

tls://static.example.test:18443 {{
    tls /etc/certs/static.crt /etc/certs/static.key
    proxy 127.0.0.1:20004
}}

tls://dev.internal:18443 {{
    tls internal
    proxy 127.0.0.1:20005
}}

https://web.example.test:18443 {{
    respond "https-ok"
}}
"#
    ))
    .expect("shared-port L4 ACME + static + internal + passthrough + HTTPS should parse");
    mux.validate()
        .expect("shared-port L4 ACME + static + internal + passthrough + HTTPS should validate");
    assert_eq!(mux.sites.len(), 1);
    assert_eq!(mux.streams.len(), 2); // 1 TlsPassthrough + 1 merged TlsTerminate
    let pass = mux
        .streams
        .iter()
        .find(|s| s.mode == StreamMode::TlsPassthrough)
        .expect("TlsPassthrough stream preserved");
    assert!(!pass.uses_acme());
    let term = mux
        .streams
        .iter()
        .find(|s| s.mode == StreamMode::TlsTerminate)
        .expect("merged TlsTerminate stream");
    assert!(
        !term.tls_acme,
        "stream-level tls_acme pushed down to ACME routes on mixed port"
    );
    assert!(term.tls_internal);
    assert_eq!(term.certificates.len(), 1);
    assert_eq!(term.routes.len(), 4);

    let r_cf = term
        .routes
        .iter()
        .find(|r| r.sni.as_deref() == Some("*.cf.example.test"))
        .unwrap();
    assert!(term.route_uses_acme(r_cf));
    assert_eq!(
        mux.effective_stream_dns_provider(term, r_cf),
        Some(DnsChallengeProvider::Cloudflare)
    );
    assert_eq!(r_cf.tls_alpn, vec!["h2"]);

    let r_hu = term
        .routes
        .iter()
        .find(|r| r.sni.as_deref() == Some("*.hu.example.test"))
        .unwrap();
    assert!(term.route_uses_acme(r_hu));
    assert_eq!(
        mux.effective_stream_dns_provider(term, r_hu),
        Some(DnsChallengeProvider::Hostup)
    );
    assert_eq!(r_hu.tls_alpn, vec!["http/1.1"]);

    let r_static = term
        .routes
        .iter()
        .find(|r| r.sni.as_deref() == Some("static.example.test"))
        .unwrap();
    assert!(!term.route_uses_acme(r_static));
    assert!(!r_static.tls_internal);
    assert!(!term.route_uses_tls_internal(r_static));

    let r_internal = term
        .routes
        .iter()
        .find(|r| r.sni.as_deref() == Some("dev.internal"))
        .unwrap();
    assert!(!term.route_uses_acme(r_internal));
    assert!(r_internal.tls_internal);
    assert!(term.route_uses_tls_internal(r_internal));

    // Full JSON roundtrip & `"acme": true` alias parity.
    let json = serde_json::to_string_pretty(&mux).expect("serialize mux Config");
    let roundtrip: Config = serde_json::from_str(&json).expect("deserialize mux Config");
    roundtrip
        .validate()
        .expect("roundtripped mux Config validates");

    let alias_cfg: Config = serde_json::from_str(
        r#"{
            "http_addr": "127.0.0.1:18080",
            "streams": [{
                "listen": "127.0.0.1:18443",
                "type": "tls_terminate",
                "routes": [{
                    "sni": "alias.example.test",
                    "acme": true,
                    "upstreams": ["127.0.0.1:9000"]
                }]
            }]
        }"#,
    )
    .expect("route acme alias JSON should parse");
    alias_cfg
        .validate()
        .expect("route acme alias JSON should validate");
    assert!(alias_cfg.streams[0].uses_acme());
    assert!(alias_cfg.needs_stream_http01());

    // 5. Negative checks: catchall `*`, IP literals, wildcard without DNS-01, HTTP-01 port 80
    // conflict with `sites: []`, and conflicting TLS modes in one block (`caddyfile::parse`
    // runs `Config::validate()` before returning, so all of these must return `Err`).
    for invalid_caddyfile in [
        "tls://*:8443 {\n    tls acme\n    proxy 127.0.0.1:9000\n}",
        "tcp://:8443 {\n    tls acme\n    proxy 127.0.0.1:9000\n}",
        "tls://192.0.2.10:8443 {\n    tls acme\n    proxy 127.0.0.1:9000\n}",
        "tls://*.wild.example.test:8443 {\n    tls acme\n    proxy 127.0.0.1:9000\n}",
        "tls://conflict-port80.example.test:80 {\n    tls acme\n    proxy 127.0.0.1:9000\n}",
        "tls://a.example.test:8443 {\n    tls internal\n    tls acme\n    proxy 127.0.0.1:9000\n}",
        "tls://a.example.test:8443 {\n    tls acme\n    tls /a.crt /a.key\n    proxy 127.0.0.1:9000\n}",
        "tls://a.example.test:8443 {\n    tls {\n        internal\n        acme\n    }\n    proxy 127.0.0.1:9000\n}",
        "tls://a.example.test:8443 {\n    tls {\n        acme\n        on_demand\n    }\n    proxy 127.0.0.1:9000\n}",
    ] {
        assert!(
            parse(invalid_caddyfile).is_err(),
            "expected error for:\n{invalid_caddyfile}"
        );
    }

    // IPv6 literal SNI and uncovered mixed route in JSON are rejected cleanly.
    let ipv6_sni: Config = serde_json::from_str(
        r#"{
            "http_addr": "127.0.0.1:18080",
            "streams": [{
                "listen": "127.0.0.1:18443",
                "type": "tls_terminate",
                "acme": true,
                "routes": [{"sni": "[2001:db8::1]", "upstreams": ["127.0.0.1:9000"]}]
            }]
        }"#,
    )
    .unwrap();
    assert!(ipv6_sni.validate().is_err());

    let uncovered_mixed: Config = serde_json::from_str(
        r#"{
            "http_addr": "127.0.0.1:18080",
            "streams": [{
                "listen": "127.0.0.1:18443",
                "type": "tls_terminate",
                "routes": [
                    {"sni": "acme.example.test", "tls_acme": true, "upstreams": ["127.0.0.1:9001"]},
                    {"sni": "orphan.example.test", "tls_acme": false, "upstreams": ["127.0.0.1:9002"]}
                ]
            }]
        }"#,
    )
    .unwrap();
    assert!(uncovered_mixed.validate().is_err());
}

#[test]
fn upstream_and_listener_port_ranges_caddyfile_and_json() {
    use crate::config::{Config, StreamMode};
    use crate::routes::HttpAction;

    // 1. Feature A: HTTP upstream port-range expansion across schemes, IPv4, IPv6, domains,
    // `transport http { versions h2c }`, `to` / `upstream`, single-port range `N-N`,
    // hyphenated hostnames without ranges, and Unix sockets containing hyphens.
    let http_cfg = parse(
        r#"
http://a.example.test {
    reverse_proxy http://127.0.0.1:10000-10003 https://[::1]:10010-10011 h2c://my-app-1.local:10020-10021
}

http://b.example.test {
    handle /bare/* {
        reverse_proxy 127.0.0.1:11000-11002 [::1]:11010-11011 backend-pool.internal:11020-11020 {
            to unix//dev/shm/xray-1.sock my-hyphen-host.internal:8080
        }
    }
    handle /h2c/* {
        reverse_proxy 127.0.0.1:12000-12002 {
            transport http {
                versions h2c
            }
        }
    }
}
"#,
    )
    .expect("HTTP port-range Caddyfile should parse and validate");

    assert_eq!(
        http_cfg.sites[0].upstreams,
        vec![
            "http://127.0.0.1:10000",
            "http://127.0.0.1:10001",
            "http://127.0.0.1:10002",
            "http://127.0.0.1:10003",
            "https://[::1]:10010",
            "https://[::1]:10011",
            "h2c://my-app-1.local:10020",
            "h2c://my-app-1.local:10021",
        ]
    );

    let HttpAction::Handle {
        routes: ref bare_inner,
        ..
    } = http_cfg.sites[1].routes[0].action
    else {
        panic!("expected handle route 0");
    };
    let HttpAction::ReverseProxy {
        upstreams: ref bare_ups,
        ..
    } = bare_inner[0].action
    else {
        panic!("expected reverse_proxy in /bare/*");
    };
    assert_eq!(
        bare_ups,
        &vec![
            "http://127.0.0.1:11000".to_owned(),
            "http://127.0.0.1:11001".to_owned(),
            "http://127.0.0.1:11002".to_owned(),
            "http://[::1]:11010".to_owned(),
            "http://[::1]:11011".to_owned(),
            "http://backend-pool.internal:11020".to_owned(),
            "unix//dev/shm/xray-1.sock".to_owned(),
            "http://my-hyphen-host.internal:8080".to_owned(),
        ]
    );

    let HttpAction::Handle {
        routes: ref h2c_inner,
        ..
    } = http_cfg.sites[1].routes[1].action
    else {
        panic!("expected handle route 1");
    };
    let HttpAction::ReverseProxy {
        upstreams: ref h2c_ups,
        ..
    } = h2c_inner[0].action
    else {
        panic!("expected reverse_proxy in /h2c/*");
    };
    assert_eq!(
        h2c_ups,
        &vec![
            "h2c://127.0.0.1:12000".to_owned(),
            "h2c://127.0.0.1:12001".to_owned(),
            "h2c://127.0.0.1:12002".to_owned(),
        ]
    );

    // Max 1024-port upstream range is accepted (`10001-11024` == 1024 ports).
    let max_ok = parse("http://max.example.test {\n    reverse_proxy 127.0.0.1:10001-11024\n}")
        .expect("1024-port range must succeed");
    assert_eq!(max_ok.sites[0].upstreams.len(), 1024);

    // 2. Feature A + Feature B: Layer 4 single-port LB expansion + 1-to-1 listener port ranges
    // (`tcp://`, `tls://`, `layer4`, `bind`, offset ranges, multi-range LB, `{port}`, all-to-one,
    // and overlapping SNI merging across overlapping TLS port ranges).
    let l4_cfg = parse(
        r#"
{
    layer4 {
        127.0.0.1:26000-26002 {
            route {
                proxy 127.0.0.1:36000-36002
            }
        }
    }
}

# Single-port listener with upstream range -> 4 LB upstreams + `{port}` on single-port listener
tcp://127.0.0.1:20000 {
    proxy 127.0.0.1:30000-30003
}

tcp://127.0.0.1:20001 {
    proxy 127.0.0.1:{port}
}

# 1-to-1 listener range with `bind`, offset multi-backend ranges, `{port}`, and fixed Unix fallback
tcp://:21000-21002 {
    bind 127.0.0.1
    proxy 10.0.0.1:31000-31002 10.0.0.2:41000-41002 unix//dev/shm/xray-fallback-1.sock
}

# IPv6 `{port}` 1-to-1 listener range
tcp://[::1]:22000-22002 {
    proxy [::1]:{port}
}

# Overlapping TLS SNI port ranges merge cleanly on shared ports 23001..=23002!
tls://a.example.test:23000-23002 {
    proxy backend-a.local:33000-33002
}

tls://b.example.test:23001-23003 {
    proxy backend-b.local:{port}
}
"#,
    )
    .expect("L4 port-range Caddyfile should parse and validate");

    let find_stream = |addr: &str, mode: StreamMode| {
        let sock: std::net::SocketAddr = addr.parse().unwrap();
        l4_cfg
            .streams
            .iter()
            .find(|s| s.listen == sock && s.mode == mode)
            .unwrap_or_else(|| panic!("missing stream {addr} {mode:?}"))
    };

    assert_eq!(
        find_stream("127.0.0.1:20000", StreamMode::Tcp).routes[0].upstreams,
        vec![
            "127.0.0.1:30000",
            "127.0.0.1:30001",
            "127.0.0.1:30002",
            "127.0.0.1:30003"
        ]
    );
    assert_eq!(
        find_stream("127.0.0.1:20001", StreamMode::Tcp).routes[0].upstreams,
        vec!["127.0.0.1:20001"]
    );

    for i in 0..3u16 {
        assert_eq!(
            find_stream(&format!("127.0.0.1:{}", 26000 + i), StreamMode::Tcp).routes[0].upstreams,
            vec![format!("127.0.0.1:{}", 36000 + i)]
        );
        assert_eq!(
            find_stream(&format!("127.0.0.1:{}", 21000 + i), StreamMode::Tcp).routes[0].upstreams,
            vec![
                format!("10.0.0.1:{}", 31000 + i),
                format!("10.0.0.2:{}", 41000 + i),
                "unix//dev/shm/xray-fallback-1.sock".to_owned(),
            ]
        );
        assert_eq!(
            find_stream(&format!("[::1]:{}", 22000 + i), StreamMode::Tcp).routes[0].upstreams,
            vec![format!("[::1]:{}", 22000 + i)]
        );
    }

    // Port 23000 has only `a`; ports 23001 & 23002 merged `a` + `b`; port 23003 has only `b`.
    assert_eq!(
        find_stream("0.0.0.0:23000", StreamMode::TlsPassthrough)
            .routes
            .len(),
        1
    );
    let merged_23002 = find_stream("0.0.0.0:23002", StreamMode::TlsPassthrough);
    assert_eq!(merged_23002.routes.len(), 2);
    assert_eq!(
        merged_23002.routes[0].sni.as_deref(),
        Some("a.example.test")
    );
    assert_eq!(
        merged_23002.routes[0].upstreams,
        vec!["backend-a.local:33002"]
    );
    assert_eq!(
        merged_23002.routes[1].sni.as_deref(),
        Some("b.example.test")
    );
    assert_eq!(
        merged_23002.routes[1].upstreams,
        vec!["backend-b.local:23002"]
    );
    assert_eq!(
        find_stream("0.0.0.0:23003", StreamMode::TlsPassthrough).routes[0].upstreams,
        vec!["backend-b.local:23003"]
    );

    // 3. JSON deserialization parity: `sites[].upstreams`, nested route `upstreams`, and
    // `streams[].listen` ranges (`0.0.0.0:start-end`, `[::]:start-end`) + roundtrip!
    let json_cfg: Config = serde_json::from_str(
        r#"{
            "http_addr": "127.0.0.1:18080",
            "sites": [
                {
                    "hosts": ["json-site.example.test"],
                    "tls": false,
                    "upstreams": ["http://127.0.0.1:14000-14002", "127.0.0.1:14010-14011", "[::1]:14020-14021", "h2c://app-1.local:14030-14031"]
                },
                {
                    "hosts": ["json-route.example.test"],
                    "tls": false,
                    "routes": [{
                        "matcher": {"paths": ["/api/*"]},
                        "type": "reverse_proxy",
                        "upstreams": ["https://backend-1.local:15000-15001"]
                    }]
                }
            ],
            "streams": [
                {
                    "listen": "0.0.0.0:24000-24002",
                    "type": "tcp",
                    "routes": [{"upstreams": ["127.0.0.1:34000-34002"]}]
                },
                {
                    "listen": "[::]:25000-25001",
                    "type": "tls_passthrough",
                    "routes": [{"sni": "v6.example.test", "upstreams": ["[::1]:{port}"]}]
                }
            ]
        }"#,
    )
    .expect("JSON port-range config should deserialize");
    json_cfg
        .validate()
        .expect("JSON port-range config should validate");
    assert_eq!(json_cfg.sites[0].upstreams.len(), 9);
    assert_eq!(json_cfg.sites[0].upstreams[3], "http://127.0.0.1:14010");
    assert_eq!(json_cfg.sites[0].upstreams[5], "http://[::1]:14020");
    assert_eq!(json_cfg.sites[0].upstreams[7], "h2c://app-1.local:14030");
    assert_eq!(json_cfg.streams.len(), 5);
    assert_eq!(
        json_cfg.streams[2].listen,
        "0.0.0.0:24002".parse::<std::net::SocketAddr>().unwrap()
    );
    assert_eq!(
        json_cfg.streams[2].routes[0].upstreams,
        vec!["127.0.0.1:34002"]
    );
    assert_eq!(
        json_cfg.streams[4].listen,
        "[::]:25001".parse::<std::net::SocketAddr>().unwrap()
    );
    assert_eq!(json_cfg.streams[4].routes[0].upstreams, vec!["[::1]:25001"]);

    let serialized = serde_json::to_string(&json_cfg).unwrap();
    let roundtrip: Config = serde_json::from_str(&serialized).unwrap();
    roundtrip.validate().unwrap();
    assert_eq!(roundtrip.streams.len(), 5);

    // 4. Negative checks: >1024 cap, start > end, port 0, `{port}` in HTTP reverse_proxy,
    // mismatched listener vs upstream range length, and overlapping TCP listener ranges.
    for bad_caddyfile in [
        "http://bad.test {\n    reverse_proxy 127.0.0.1:0-10\n}",
        "http://bad.test {\n    reverse_proxy 127.0.0.1:10005-10000\n}",
        "http://bad.test {\n    reverse_proxy 127.0.0.1:10000-11024\n}", // 1025 ports > 1024
        "http://bad.test {\n    reverse_proxy 127.0.0.1:{port}\n}",
        "http://bad.test {\n    reverse_proxy http://127.0.0.1:{port}\n}",
        "tcp://:0-5 {\n    proxy 127.0.0.1:9000\n}",
        "tcp://:10005-10000 {\n    proxy 127.0.0.1:9000\n}",
        "tcp://:10000-11024 {\n    proxy 127.0.0.1:9000\n}", // 1025 ports > 1024
        "tcp://:10000-10009 {\n    proxy 127.0.0.1:20000-20008\n}", // 10 != 9 mismatch
        "tcp://:10000-10005 {\n    proxy 127.0.0.1:20000-20005\n}\ntcp://:10005-10009 {\n    proxy 127.0.0.1:30005-30009\n}", // overlap on 10005
    ] {
        assert!(
            parse(bad_caddyfile).is_err(),
            "expected error for:\n{bad_caddyfile}"
        );
    }

    // JSON overlapping TCP ranges and mismatched range length also fail cleanly.
    assert!(
        serde_json::from_str::<Config>(
            r#"{"streams":[{"listen":"127.0.0.1:10000-10009","type":"tcp","routes":[{"upstreams":["127.0.0.1:20000-20008"]}]}]}"#
        )
        .is_err()
    );
    let overlap_json: Config = serde_json::from_str(
        r#"{
            "streams": [
                {"listen": "127.0.0.1:10000-10005", "type": "tcp", "routes": [{"upstreams": ["127.0.0.1:9000"]}]},
                {"listen": "127.0.0.1:10005-10009", "type": "tcp", "routes": [{"upstreams": ["127.0.0.1:9001"]}]}
            ]
        }"#,
    )
    .unwrap();
    assert!(overlap_json.validate().is_err());
}

#[test]
fn udp_and_quic_passthrough_caddyfile_layer4_json_and_validation() {
    use crate::config::{
        Config, DEFAULT_UDP_IDLE_TIMEOUT_SECS, DEFAULT_UDP_MAX_SESSIONS, StreamLbPolicy, StreamMode,
    };

    // 1. Coexistence of HTTPS :443, tls://:443, tcp://:443, HTTP :80, udp://:80,
    // multiple quic:// SNI blocks on UDP :443, AND udp://:443 fallback + Hysteria2 port hopping
    // + 1-to-1 UDP/QUIC port ranges + layer4 udp/:... with @quic matcher!
    let cfg = parse(
        r#"
{
    http_addr 0.0.0.0:80
    https_addr 0.0.0.0:443
    layer4 {
        udp/:5443 {
            idle_timeout 45s
            max_sessions 2048
            @hy2 {
                quic {
                    sni hy2-l4.example.test *.wild-l4.example.test
                }
                remote_ip 10.0.0.0/8
            }
            @quic_any quic
            route @hy2 {
                proxy 127.0.0.1:15443
            }
            route @quic_any {
                proxy 127.0.0.1:15444
            }
            route {
                proxy 127.0.0.1:15445
            }
        }
        udp://127.0.0.1:28000-28002 {
            route {
                proxy 127.0.0.1:38000-38002
            }
        }
    }
}

web.example.test {
    tls internal
    respond "https-443"
}

tls://reality.example.test:443 {
    proxy 127.0.0.1:10443
}

tcp://:443 {
    proxy 127.0.0.1:10444
}

quic://hy2.example.test:443 {
    max_sessions 8192
    handle remote_ip 192.168.0.0/16 {
        proxy 127.0.0.1:20441
    }
    proxy {
        to 127.0.0.1:20442 127.0.0.1:20443
        lb_policy ip_hash
        fail_duration 15s
        max_fails 2
    }
}

quic://*.edge.example.test:443 {
    proxy 127.0.0.1:20444
}

quic://*:443 {
    proxy 127.0.0.1:20445
}

udp://:443 {
    proxy 127.0.0.1:51820
}

udp://:80 {
    proxy 127.0.0.1:10053
}

# Hysteria2 all-to-one port hopping range
udp://:29000-29004 {
    idle_timeout 90s
    proxy 127.0.0.1:10010
}

# 1-to-1 QUIC range with {port} and bind
quic://hop.example.test:29100-29102 {
    bind 127.0.0.1
    proxy 127.0.0.1:{port}
}
"#,
    )
    .expect("valid UDP + QUIC Raddyfile should parse and validate");

    let find_stream = |addr: &str, mode: StreamMode| {
        let sa: std::net::SocketAddr = addr.parse().unwrap();
        cfg.streams
            .iter()
            .find(|s| s.listen == sa && s.mode == mode)
            .unwrap_or_else(|| panic!("missing stream {addr} ({mode:?})"))
    };

    let quic_443 = find_stream("0.0.0.0:443", StreamMode::QuicPassthrough);
    assert_eq!(quic_443.idle_timeout_secs, DEFAULT_UDP_IDLE_TIMEOUT_SECS);
    assert_eq!(quic_443.max_sessions, 8192);
    assert_eq!(quic_443.routes.len(), 4);
    assert_eq!(quic_443.routes[0].sni.as_deref(), Some("hy2.example.test"));
    assert!(quic_443.routes[0].has_ip_filter());
    assert_eq!(quic_443.routes[1].lb_policy, StreamLbPolicy::IpHash);
    assert_eq!(quic_443.routes[1].fail_duration_secs, Some(15));
    assert_eq!(quic_443.routes[1].max_fails, 2);
    assert_eq!(
        quic_443.routes[2].sni.as_deref(),
        Some("*.edge.example.test")
    );
    assert_eq!(quic_443.routes[3].sni.as_deref(), Some("*"));

    let udp_443 = find_stream("0.0.0.0:443", StreamMode::Udp);
    assert_eq!(udp_443.idle_timeout_secs, DEFAULT_UDP_IDLE_TIMEOUT_SECS);
    assert_eq!(udp_443.max_sessions, DEFAULT_UDP_MAX_SESSIONS);
    assert_eq!(udp_443.routes[0].upstreams, vec!["127.0.0.1:51820"]);

    let l4_quic = find_stream("0.0.0.0:5443", StreamMode::QuicPassthrough);
    assert_eq!(l4_quic.idle_timeout_secs, 45);
    assert_eq!(l4_quic.max_sessions, 2048);
    assert_eq!(l4_quic.routes.len(), 3);
    let l4_udp_fb = find_stream("0.0.0.0:5443", StreamMode::Udp);
    assert_eq!(l4_udp_fb.idle_timeout_secs, 45);
    assert_eq!(l4_udp_fb.max_sessions, 2048);
    assert_eq!(l4_udp_fb.routes[0].upstreams, vec!["127.0.0.1:15445"]);

    for i in 0..5u16 {
        let hop = find_stream(&format!("0.0.0.0:{}", 29000 + i), StreamMode::Udp);
        assert_eq!(hop.idle_timeout_secs, 90);
        assert_eq!(hop.routes[0].upstreams, vec!["127.0.0.1:10010"]);
    }
    for i in 0..3u16 {
        let qhop = find_stream(
            &format!("127.0.0.1:{}", 29100 + i),
            StreamMode::QuicPassthrough,
        );
        assert_eq!(
            qhop.routes[0].upstreams,
            vec![format!("127.0.0.1:{}", 29100 + i)]
        );
        let l4_range = find_stream(&format!("127.0.0.1:{}", 28000 + i), StreamMode::Udp);
        assert_eq!(
            l4_range.routes[0].upstreams,
            vec![format!("127.0.0.1:{}", 38000 + i)]
        );
    }

    // 2. JSON parity (`type: "udp"` & `"quic_passthrough"`, default idle_timeout_secs=60, listen ranges)
    let json_cfg: Config = serde_json::from_str(
        r#"{
            "http_addr": "127.0.0.1:8080",
            "sites": [{"hosts": ["example.test"], "tls": false, "upstreams": ["http://127.0.0.1:9000"]}],
            "streams": [
                {
                    "listen": "127.0.0.1:8080",
                    "type": "udp",
                    "routes": [{"upstreams": ["127.0.0.1:15353-15354"]}]
                },
                {
                    "listen": "0.0.0.0:27000-27001",
                    "type": "quic_passthrough",
                    "max_sessions": 1024,
                    "routes": [
                        {"sni": "hy2.example.test", "upstreams": ["127.0.0.1:{port}"]},
                        {"sni": "*", "upstreams": ["127.0.0.1:19999"]}
                    ]
                }
            ]
        }"#,
    )
    .expect("JSON UDP/QUIC config should deserialize");
    json_cfg
        .validate()
        .expect("JSON UDP/QUIC config should validate");
    assert_eq!(json_cfg.streams.len(), 3);
    assert_eq!(json_cfg.streams[0].idle_timeout_secs, 60);
    assert_eq!(json_cfg.streams[0].max_sessions, 4096);
    assert_eq!(
        json_cfg.streams[0].routes[0].upstreams,
        vec!["127.0.0.1:15353", "127.0.0.1:15354"]
    );
    assert_eq!(json_cfg.streams[1].max_sessions, 1024);
    assert_eq!(
        json_cfg.streams[2].routes[0].upstreams,
        vec!["127.0.0.1:27001"]
    );

    // 3. Negative checks: idle_timeout off/0, max_sessions out of bounds, TCP-only directives on UDP/QUIC,
    // Unix sockets, proxy_protocol, active health checks, duplicate UDP ports, bind mismatch on shared UDP port.
    for bad in [
        "udp://:5353 {\n    idle_timeout off\n    proxy 127.0.0.1:9000\n}",
        "udp://:5353 {\n    idle_timeout 0s\n    proxy 127.0.0.1:9000\n}",
        "quic://hy2.test:443 {\n    idle_timeout off\n    proxy 127.0.0.1:9000\n}",
        "udp://:5353 {\n    max_sessions 0\n    proxy 127.0.0.1:9000\n}",
        "udp://:5353 {\n    max_sessions 1000001\n    proxy 127.0.0.1:9000\n}",
        "tcp://:5353 {\n    max_sessions 100\n    proxy 127.0.0.1:9000\n}",
        "udp://:5353 {\n    connect_timeout 5s\n    proxy 127.0.0.1:9000\n}",
        "quic://hy2.test:443 {\n    handshake_timeout 5s\n    proxy 127.0.0.1:9000\n}",
        "quic://hy2.test:443 {\n    max_handshake_bytes 8192\n    proxy 127.0.0.1:9000\n}",
        "quic://hy2.test:443 {\n    tls internal\n    proxy 127.0.0.1:9000\n}",
        "quic://hy2.test:443 {\n    tls_alpn h3\n    proxy 127.0.0.1:9000\n}",
        "udp://:5353 {\n    proxy unix//tmp/udp.sock\n}",
        "udp://:5353 {\n    proxy 127.0.0.1:9000 {\n        proxy_protocol v2\n    }\n}",
        "udp://:5353 {\n    proxy 127.0.0.1:9000 {\n        health_interval 5s\n    }\n}",
        "udp://:5353 {\n    proxy 127.0.0.1:9000\n}\nudp://:5353 {\n    proxy 127.0.0.1:9001\n}",
        "quic://a.test:443 {\n    bind 127.0.0.1\n    proxy 127.0.0.1:9000\n}\nudP://:443 {\n    proxy 127.0.0.1:9001\n}",
        "quic://a.test:443 {\n    bind 127.0.0.1\n    proxy 127.0.0.1:9000\n}\nudp://0.0.0.0:443 {\n    proxy 127.0.0.1:9001\n}",
        "{\n    layer4 {\n        :443 {\n            @q quic sni hy2.test\n            route @q {\n                proxy 127.0.0.1:9000\n            }\n        }\n    }\n}",
        "{\n    layer4 {\n        udp/:443 {\n            @t tls sni tcp.test\n            route @t {\n                proxy 127.0.0.1:9000\n            }\n        }\n    }\n}",
    ] {
        assert!(parse(bad).is_err(), "expected error for:\n{bad}");
    }

    for bad_json in [
        r#"{"streams":[{"listen":"127.0.0.1:5353","type":"udp","idle_timeout_secs":0,"routes":[{"upstreams":["127.0.0.1:9000"]}]}]}"#,
        r#"{"streams":[{"listen":"127.0.0.1:5353","type":"udp","max_sessions":0,"routes":[{"upstreams":["127.0.0.1:9000"]}]}]}"#,
        r#"{"streams":[{"listen":"127.0.0.1:5353","type":"udp","routes":[{"upstreams":["unix//tmp/x.sock"]}]}]}"#,
        r#"{"streams":[{"listen":"127.0.0.1:5353","type":"udp","routes":[{"upstreams":["127.0.0.1:9000"],"proxy_protocol":"v2"}]}]}"#,
        r#"{"streams":[{"listen":"127.0.0.1:5353","type":"udp","routes":[{"upstreams":["127.0.0.1:9000"],"health_interval_secs":5}]}]}"#,
        r#"{"streams":[{"listen":"127.0.0.1:5353","type":"quic_passthrough","tls_internal":true,"routes":[{"sni":"a.test","upstreams":["127.0.0.1:9000"]}]}]}"#,
    ] {
        let parsed: Config = serde_json::from_str(bad_json).unwrap();
        assert!(
            parsed.validate().is_err(),
            "expected JSON validation error for: {bad_json}"
        );
    }
}

#[cfg(unix)]
#[test]
fn parses_unix_socket_site_listeners_and_rejects_invalid_combinations() {
    // 1) Coexistence of TCP :80 catchall (default bind 0.0.0.0) + Unix-bound HTTP vhost + shorthand Unix site
    let cfg = parse(
        r#"
http://*.sub.example.com {
    bind unix//run/raddy/sub.sock|0666
    proxy_protocol v2
    reverse_proxy http://127.0.0.1:9001
}

unix//run/raddy/fallback.sock {
    proxy_protocol
    handle /health {
        respond "healthy" 200
    }
    handle {
        respond "fallback" 200
    }
}

https://unix//run/raddy/internal-tls.sock|0600 {
    tls internal
    respond "secure-unix" 200
}

:80 {
    respond 301 {
        header Location https://{host}{uri}
    }
}
"#,
    )
    .unwrap();

    assert_eq!(cfg.sites.len(), 4);
    assert!(cfg.needs_http_listener());
    assert!(cfg.https_listeners().is_empty());
    assert!(cfg.has_unix_sites());
    assert!(cfg.has_unix_https());

    assert_eq!(
        cfg.sites[0].unix_listen.as_deref(),
        Some(std::path::Path::new("/run/raddy/sub.sock"))
    );
    assert_eq!(cfg.sites[0].unix_mode, Some(0o666));
    assert!(cfg.sites[0].proxy_protocol);
    assert!(!cfg.sites[0].tls);

    assert_eq!(
        cfg.sites[1].unix_listen.as_deref(),
        Some(std::path::Path::new("/run/raddy/fallback.sock"))
    );
    assert_eq!(cfg.sites[1].unix_mode, None);
    assert!(cfg.sites[1].proxy_protocol);
    assert!(!cfg.sites[1].routes.is_empty());

    assert_eq!(
        cfg.sites[2].unix_listen.as_deref(),
        Some(std::path::Path::new("/run/raddy/internal-tls.sock"))
    );
    assert_eq!(cfg.sites[2].unix_mode, Some(0o600));
    assert!(cfg.sites[2].tls);
    assert!(cfg.sites[2].tls_internal);

    assert!(cfg.sites[3].unix_listen.is_none());
    assert!(!cfg.sites[3].tls);

    // 2) Unix-only config must not require TCP :80 listener
    let unix_only = parse(
        r#"
unix//run/raddy/a.sock|0660,
unix//run/raddy/b.sock|0666 {
    respond "ok" 200
}
"#,
    )
    .unwrap();
    assert_eq!(unix_only.sites.len(), 2);
    assert!(!unix_only.needs_http_listener());
    assert!(unix_only.https_listeners().is_empty());

    // 3) Invalid combinations
    for bad in [
        ":80 {\n    proxy_protocol v2\n    respond \"no\" 200\n}",
        "unix//run/raddy/a.sock {\n    bind 127.0.0.1\n    respond \"no\" 200\n}",
        "unix//run/raddy/a.sock|0999 {\n    respond \"no\" 200\n}",
        "unix//run/raddy/a.sock {\n    handle /a {\n        proxy_protocol v2\n        respond \"no\" 200\n    }\n}",
        "http://a.test {\n    bind unix//run/raddy/shared.sock\n    respond \"a\" 200\n}\nhttps://b.test {\n    bind unix//run/raddy/shared.sock\n    tls internal\n    respond \"b\" 200\n}",
    ] {
        assert!(parse(bad).is_err(), "expected Caddyfile error for:\n{bad}");
    }
}

#[test]
fn route_root_resolves_relative_to_caddyfile_and_imported_file_directory() {
    use crate::routes::HttpAction;

    let work = std::env::temp_dir().join(format!(
        "raddy-m18-route-root-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(work.join("sites/public")).unwrap();
    std::fs::create_dir_all(work.join("main_pub")).unwrap();
    let result = (|| -> anyhow::Result<()> {
        std::fs::write(
            work.join("sites/app.caddy"),
            "http://app.test:8080 {\n    root * ./public\n    handle {\n        try_files {path} index.html\n        file_server\n    }\n}\n",
        )?;
        std::fs::write(
            work.join("Raddyfile"),
            "import sites/app.caddy\nhttp://main.test:8080 {\n    root * ./main_pub\n    @static path /assets/*\n    file_server @static\n}\n",
        )?;
        let cfg = super::parse_file(&work.join("Raddyfile"))?;
        assert_eq!(cfg.sites.len(), 2);
        match &cfg.sites[0].routes[0].action {
            HttpAction::Handle { routes, .. } => {
                match &routes[0].action {
                    HttpAction::TryFiles { root, .. } => {
                        assert_eq!(root, &work.join("sites").join("./public"));
                    }
                    other => panic!("expected TryFiles, got {other:?}"),
                }
                match &routes[1].action {
                    HttpAction::FileServer { root, .. } => {
                        assert_eq!(root, &work.join("sites").join("./public"));
                    }
                    other => panic!("expected FileServer, got {other:?}"),
                }
            }
            other => panic!("expected Handle, got {other:?}"),
        }
        match &cfg.sites[1].routes[0].action {
            HttpAction::FileServer { root, .. } => {
                assert_eq!(root, &work.join("./main_pub"));
            }
            other => panic!("expected FileServer, got {other:?}"),
        }
        Ok(())
    })();
    let _ = std::fs::remove_dir_all(&work);
    result.unwrap();
}

#[test]
fn wildcard_star_matcher_on_header_and_s3_decoy_uses_http_routes() {
    use crate::routes::HttpAction;

    // M-20: `header * -Server` and `header * { ... }` must enter http_routes, never emit a literal `*` header.
    let cfg = parse(
        r#"http://a.test:8080 {
            header * -Server
            respond "ok" 200
        }"#,
    )
    .unwrap();
    assert!(cfg.sites[0].response_headers.is_empty());
    assert!(cfg.sites[0].routes.iter().any(|r| {
        r.matcher.is_empty()
            && matches!(
                &r.action,
                HttpAction::Header { operations, .. }
                    if operations.len() == 1 && operations[0].name == "-Server"
            )
    }));

    let cfg_block = parse(
        r#"http://a.test:8080 {
            header * {
                X-Custom "one"
                -X-Powered-By
            }
            s3_decoy * {
                region "eu-west-1"
            }
            respond "ok" 200
        }"#,
    )
    .unwrap();
    assert!(cfg_block.sites[0].response_headers.is_empty());
    assert!(cfg_block.sites[0].routes.iter().any(|r| {
        r.matcher.is_empty()
            && matches!(
                &r.action,
                HttpAction::Header { operations, .. } if operations.len() == 2
            )
    }));
    assert!(cfg_block.sites[0].routes.iter().any(|r| {
        r.matcher.is_empty()
            && matches!(
                &r.action,
                HttpAction::S3Decoy(decoy) if decoy.region == "eu-west-1"
            )
    }));

    let cfg_fs_rp = parse(
        r#"http://a.test:8080 {
            header * -Server
            root * ./pub
            file_server *
        }
        http://b.test:8080 {
            header * -Server
            reverse_proxy * 127.0.0.1:9000
        }"#,
    )
    .unwrap();
    assert!(cfg_fs_rp.sites[0].routes.iter().any(|r| {
        r.matcher.is_empty()
            && matches!(
                &r.action,
                HttpAction::FileServer { root, .. } if root == std::path::Path::new("./pub")
            )
    }));
    assert!(cfg_fs_rp.sites[1].routes.iter().any(|r| {
        r.matcher.is_empty()
            && matches!(
                &r.action,
                HttpAction::ReverseProxy { upstreams, .. }
                    if upstreams == &["http://127.0.0.1:9000"]
            )
    }));
}

#[test]
fn global_option_ordering_and_default_bind_apply_to_port_only_addrs_and_layer4() {
    // M-21 & M-22: `layer4`, `http_addr :port`, `https_addr :port`, and `metrics_addr :port`
    // placed BEFORE `default_bind` and `stream_*` timeouts inherit them consistently.
    let cfg_v4 = parse(
        r#"{
            layer4 {
                :9443 {
                    @app tls sni app.example.test
                    route @app {
                        proxy 127.0.0.1:19443
                    }
                }
            }
            http_addr :8080
            https_addr :8443
            metrics_addr :9100
            stream_connect_timeout 4s
            stream_idle_timeout 75s
            stream_handshake_timeout 6s
            stream_max_handshake_bytes 8192
            default_bind 127.0.0.1
        }
        http://a.test {
            respond "ok"
        }
        https://b.test {
            tls internal
            respond "ok"
        }"#,
    )
    .unwrap();
    assert_eq!(cfg_v4.http_addr, "127.0.0.1:8080".parse().unwrap());
    assert_eq!(cfg_v4.https_addr, "127.0.0.1:8443".parse().unwrap());
    assert_eq!(cfg_v4.metrics_addr, Some("127.0.0.1:9100".parse().unwrap()));
    assert_eq!(cfg_v4.streams.len(), 1);
    assert_eq!(cfg_v4.streams[0].listen, "127.0.0.1:9443".parse().unwrap());
    assert_eq!(cfg_v4.streams[0].connect_timeout_secs, 4);
    assert_eq!(cfg_v4.streams[0].idle_timeout_secs, 75);
    assert_eq!(cfg_v4.streams[0].handshake_timeout_secs, 6);
    assert_eq!(cfg_v4.streams[0].max_handshake_bytes, 8192);

    // IPv6 default_bind with `:port` formatting (`[::1]:port`).
    let cfg_v6 = parse(
        r#"{
            http_addr :18080
            https_addr :18443
            metrics_addr :19100
            default_bind ::1
        }
        http://a.test {
            respond "ok"
        }"#,
    )
    .unwrap();
    assert_eq!(cfg_v6.http_addr, "[::1]:18080".parse().unwrap());
    assert_eq!(cfg_v6.https_addr, "[::1]:18443".parse().unwrap());
    assert_eq!(cfg_v6.metrics_addr, Some("[::1]:19100".parse().unwrap()));
}

#[test]
fn layer4_tls_passthrough_splits_unmatched_fallback_into_tcp_stream() {
    // M-23: unmatched `route { proxy ... }` (and IP-only matcher without `tls`) on a
    // `TlsPassthrough` layer4 listener emits a separate `StreamMode::Tcp` fallback stream.
    let cfg = parse(
        r#"{
            default_bind 127.0.0.1
            layer4 {
                :9443 {
                    @app tls sni app.example.test
                    route @app {
                        proxy 127.0.0.1:19001
                    }
                    @trusted_raw remote_ip 10.0.0.0/8
                    route @trusted_raw {
                        proxy 127.0.0.1:19002
                    }
                    route {
                        proxy 127.0.0.1:19003
                    }
                }
            }
        }"#,
    )
    .unwrap();
    assert_eq!(cfg.streams.len(), 2);
    let tls_stream = cfg
        .streams
        .iter()
        .find(|s| s.mode == StreamMode::TlsPassthrough)
        .expect("missing TlsPassthrough stream");
    assert_eq!(tls_stream.listen, "127.0.0.1:9443".parse().unwrap());
    assert_eq!(tls_stream.routes.len(), 1);
    assert_eq!(
        tls_stream.routes[0].sni.as_deref(),
        Some("app.example.test")
    );
    assert_eq!(tls_stream.routes[0].upstreams, vec!["127.0.0.1:19001"]);

    let tcp_stream = cfg
        .streams
        .iter()
        .find(|s| s.mode == StreamMode::Tcp)
        .expect("missing Tcp fallback stream");
    assert_eq!(tcp_stream.listen, "127.0.0.1:9443".parse().unwrap());
    assert_eq!(tcp_stream.routes.len(), 2);
    assert_eq!(tcp_stream.routes[0].sni, None);
    assert_eq!(tcp_stream.routes[0].remote_ip, vec!["10.0.0.0/8"]);
    assert_eq!(tcp_stream.routes[0].upstreams, vec!["127.0.0.1:19002"]);
    assert_eq!(tcp_stream.routes[1].sni, None);
    assert!(tcp_stream.routes[1].remote_ip.is_empty());
    assert_eq!(tcp_stream.routes[1].upstreams, vec!["127.0.0.1:19003"]);
}

#[test]
fn snippet_positional_arg_preserves_quoted_flag_and_conflicting_header_matchers_error() {
    // M-24: `{args[0]}` preserves `Token::quoted`, keeping `"404"` as a 200 body rather than status 404,
    // and keeping quoted CEL expressions valid on `@m {args[0]}`.
    let cfg = parse(
        r#"
        (body_reply) {
            respond /quoted {args[0]}
        }
        (status_reply) {
            respond /unquoted {args[0]}
        }
        (cel_route) {
            @m {args[0]}
            respond @m "matched" 200
        }
        http://a.test:8080 {
            import body_reply "404"
            import status_reply 404
            import cel_route `{path} == "/cel"`
        }
        "#,
    )
    .unwrap();
    let routes = &cfg.sites[0].routes;
    let quoted_resp = routes
        .iter()
        .find(|r| r.matcher.paths == ["/quoted"])
        .expect("missing /quoted route");
    match &quoted_resp.action {
        crate::routes::HttpAction::Respond { response } => {
            assert_eq!(response.status, 200);
            assert_eq!(response.body, "404");
        }
        other => panic!("unexpected action: {other:?}"),
    }
    let unquoted_resp = routes
        .iter()
        .find(|r| r.matcher.paths == ["/unquoted"])
        .expect("missing /unquoted route");
    match &unquoted_resp.action {
        crate::routes::HttpAction::Respond { response } => {
            assert_eq!(response.status, 404);
            assert_eq!(response.body, "");
        }
        other => panic!("unexpected action: {other:?}"),
    }
    assert!(
        routes
            .iter()
            .any(|r| { r.matcher.expression.as_deref() == Some(r#"{path} == "/cel""#) })
    );

    // L-06: combining `!Field` and `Field <value>` on the same header in either order is rejected.
    for bad in [
        "http://a.test:8080 {\n    @m {\n        header !X-Auth\n        header x-auth Bearer*\n    }\n    respond @m ok\n}",
        "http://a.test:8080 {\n    @m {\n        header X-Auth Bearer*\n        header !x-auth\n    }\n    respond @m ok\n}",
        "http://a.test:8080 {\n    header {\n        match {\n            header !X-Upstream\n            header x-upstream val\n        }\n        X-Out 1\n    }\n    respond ok\n}",
    ] {
        let err = parse(bad).unwrap_err().to_string();
        assert!(
            err.contains("cannot combine negated '!header' and positive 'header' matchers"),
            "unexpected error: {err}"
        );
    }

    // L-03 & L-02 via Caddyfile: proxy_protocol_accept presets + full placeholders & globs in try_files/rewrite.
    let preset_cfg = parse(
        r#"{
            proxy_protocol_accept 8443 from_trusted private_ranges cloudflare
        }
        https://a.test:8443 {
            tls internal
            try_files {http.request.uri.path} /assets/app.[0-9a-f]*.js /index.html?h={header.X-Host}
            rewrite /v1/{http.request.method}?ip={http.vars.client_ip}
            file_server
        }"#,
    )
    .unwrap();
    assert!(
        preset_cfg
            .proxy_protocol_networks()
            .unwrap()
            .contains_key(&8443)
    );
}

#[tokio::test]
async fn merged_stream_per_route_tls_internal_wildcard_pem_m31_m32_and_bridge_probe_unix_m39() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let dir = std::env::temp_dir().join(format!(
        "raddy-caddyfile-m31-m32-m39-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .subsec_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();

    let write_cert =
        |name: &str, sans: &[&str]| -> (std::path::PathBuf, std::path::PathBuf, Vec<u8>) {
            let g = rcgen::generate_simple_self_signed(
                sans.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>(),
            )
            .unwrap();
            let crt = dir.join(format!("{name}.crt"));
            let key = dir.join(format!("{name}.key"));
            std::fs::write(&crt, g.cert.pem()).unwrap();
            std::fs::write(&key, g.signing_key.serialize_pem()).unwrap();
            (crt, key, g.cert.der().as_ref().to_vec())
        };

    let (wild_crt, wild_key, wild_der) = write_cert("wild", &["*.example.com"]);
    let (catchall_crt, catchall_key, _catchall_der) =
        write_cert("catchall", &["default.other.org"]);

    // 1. M-31: Wildcard PEM `*.example.com` on `tls://api.example.com:9443` + `tls internal` on
    //    `tls://sub.example.com:9443` serves `wild.crt` for `api.example.com` and internal PKI
    //    leaf for `sub.example.com` (and round-trips per-route `tls_internal` in JSON).
    let cfg_a = parse(&format!(
        "tls://api.example.com:9443 {{\n\
             tls {} {}\n\
             proxy 127.0.0.1:19001\n\
         }}\n\
         tls://sub.example.com:9443 {{\n\
             tls internal\n\
             proxy 127.0.0.1:19002\n\
         }}",
        wild_crt.display(),
        wild_key.display(),
    ))
    .expect("mixed wildcard static PEM + tls internal should parse");
    assert_eq!(cfg_a.streams.len(), 1);
    let stream_a = &cfg_a.streams[0];
    assert!(stream_a.tls_internal);
    assert!(stream_a.has_explicit_route_tls_internal());
    assert!(!stream_a.effective_tls_on_demand());
    let r_api = stream_a
        .routes
        .iter()
        .find(|r| r.sni.as_deref() == Some("api.example.com"))
        .unwrap();
    let r_sub = stream_a
        .routes
        .iter()
        .find(|r| r.sni.as_deref() == Some("sub.example.com"))
        .unwrap();
    assert!(!r_api.tls_internal && !stream_a.route_uses_tls_internal(r_api));
    assert!(r_sub.tls_internal && stream_a.route_uses_tls_internal(r_sub));

    let json_a = serde_json::to_string_pretty(&cfg_a).unwrap();
    let rt_a: crate::config::Config = serde_json::from_str(&json_a).unwrap();
    rt_a.validate().unwrap();
    assert!(!rt_a.streams[0].routes[0].tls_internal);
    assert!(rt_a.streams[0].routes[1].tls_internal);

    crate::acme::validate_configured_certificates(&cfg_a)
        .await
        .unwrap();
    let static_a = crate::acme::load_stream_static_cert_resolver(stream_a)
        .await
        .unwrap();
    let pki = crate::local_pki::LocalPki::ephemeral().unwrap();
    let internal_a = crate::local_pki::InternalStreamCertResolver::build_for_stream(
        pki.clone(),
        Some(static_a.clone()),
        stream_a,
    )
    .unwrap();
    let store_a = crate::acme::CertificateStore::new(std::sync::Arc::new(cfg_a.clone()), None);
    let mux_resolver_a = std::sync::Arc::new(crate::acme::StreamCertResolver::new(
        stream_a,
        store_a,
        Some(static_a),
        Some(internal_a),
    ));
    let acceptor_a = crate::acme::build_stream_tls_acceptor(&cfg_a, mux_resolver_a, &[]).unwrap();

    // Perform real TLS handshakes for `api.example.com` and `sub.example.com` to confirm end-to-end resolution!
    let handshake_leaf_der = |acceptor: tokio_rustls::TlsAcceptor, sni: &'static str| async move {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.unwrap();
            let _ = tokio::io::AsyncWriteExt::shutdown(&mut tls).await;
        });

        #[derive(Debug)]
        struct NoVerify;
        impl rustls::client::danger::ServerCertVerifier for NoVerify {
            fn verify_server_cert(
                &self,
                _end_entity: &rustls::pki_types::CertificateDer<'_>,
                _intermediates: &[rustls::pki_types::CertificateDer<'_>],
                _server_name: &rustls::pki_types::ServerName<'_>,
                _ocsp_response: &[u8],
                _now: rustls::pki_types::UnixTime,
            ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
                Ok(rustls::client::danger::ServerCertVerified::assertion())
            }
            fn verify_tls12_signature(
                &self,
                _message: &[u8],
                _cert: &rustls::pki_types::CertificateDer<'_>,
                _dss: &rustls::DigitallySignedStruct,
            ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
            {
                Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
            }
            fn verify_tls13_signature(
                &self,
                _message: &[u8],
                _cert: &rustls::pki_types::CertificateDer<'_>,
                _dss: &rustls::DigitallySignedStruct,
            ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
            {
                Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
            }
            fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
                rustls::crypto::ring::default_provider()
                    .signature_verification_algorithms
                    .supported_schemes()
            }
        }

        let client_cfg = rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(std::sync::Arc::new(NoVerify))
            .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(std::sync::Arc::new(client_cfg));
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let name = rustls::pki_types::ServerName::try_from(sni).unwrap();
        let tls = connector.connect(name, tcp).await.unwrap();
        let certs = tls.get_ref().1.peer_certificates().unwrap();
        let leaf = certs[0].as_ref().to_vec();
        let chain_len = certs.len();
        drop(tls);
        srv.await.unwrap();
        (leaf, chain_len)
    };

    let (api_leaf, api_chain_len) = handshake_leaf_der(acceptor_a.clone(), "api.example.com").await;
    assert_eq!(
        api_leaf, wild_der,
        "api.example.com must serve static wildcard PEM *.example.com"
    );
    assert_eq!(api_chain_len, 1);

    let (sub_leaf, sub_chain_len) = handshake_leaf_der(acceptor_a, "sub.example.com").await;
    assert_ne!(sub_leaf, wild_der);
    assert_eq!(
        sub_chain_len, 2,
        "sub.example.com must serve 2-tier LocalPki internal leaf"
    );

    // 2. M-31: `tls://api.example.com:9443 { tls wild.crt wild.key }` + `tls://*:9443 { tls internal }`
    //    keeps `effective_tls_on_demand()` and on-demand minting active alongside `wild.crt`!
    let cfg_b = parse(&format!(
        "tls://api.example.com:9443 {{\n\
             tls {} {}\n\
             proxy 127.0.0.1:19001\n\
         }}\n\
         tls://*:9443 {{\n\
             tls internal\n\
             proxy 127.0.0.1:19002\n\
         }}",
        wild_crt.display(),
        wild_key.display(),
    ))
    .unwrap();
    let stream_b = &cfg_b.streams[0];
    assert!(stream_b.effective_tls_on_demand());
    let static_b = crate::acme::load_stream_static_cert_resolver(stream_b)
        .await
        .unwrap();
    let internal_b = crate::local_pki::InternalStreamCertResolver::build_for_stream(
        pki.clone(),
        Some(static_b.clone()),
        stream_b,
    )
    .unwrap();
    let store_b = crate::acme::CertificateStore::new(std::sync::Arc::new(cfg_b.clone()), None);
    let mux_resolver_b = std::sync::Arc::new(crate::acme::StreamCertResolver::new(
        stream_b,
        store_b,
        Some(static_b),
        Some(internal_b),
    ));
    let acceptor_b = crate::acme::build_stream_tls_acceptor(&cfg_b, mux_resolver_b, &[]).unwrap();
    let (api_leaf_b, _) = handshake_leaf_der(acceptor_b.clone(), "api.example.com").await;
    assert_eq!(api_leaf_b, wild_der);
    let (_, dynamic_chain_len) = handshake_leaf_der(acceptor_b, "random.unmatched.test").await;
    assert_eq!(dynamic_chain_len, 2);

    // Conversely, static catch-all `tls://*:9443 { tls catchall.crt catchall.key }` +
    // `tls://sub.example.com:9443 { tls internal }` does NOT enable `effective_tls_on_demand()`.
    let cfg_c = parse(&format!(
        "tls://*:9443 {{\n\
             tls {} {}\n\
             proxy 127.0.0.1:19001\n\
         }}\n\
         tls://sub.example.com:9443 {{\n\
             tls internal\n\
             proxy 127.0.0.1:19002\n\
         }}",
        catchall_crt.display(),
        catchall_key.display(),
    ))
    .unwrap();
    assert!(!cfg_c.streams[0].effective_tls_on_demand());

    // 3. M-32: Mismatched static cert on `tls://wrong.other.org:9443 { tls wild.crt wild.key }`
    //    merged with `tls://api.example.com:9443 { tls internal }` fails `validate_configured_certificates`.
    let cfg_bad_m32 = parse(&format!(
        "tls://wrong.other.org:9443 {{\n\
             tls {} {}\n\
             proxy 127.0.0.1:19001\n\
         }}\n\
         tls://api.example.com:9443 {{\n\
             tls internal\n\
             proxy 127.0.0.1:19002\n\
         }}",
        wild_crt.display(),
        wild_key.display(),
    ))
    .unwrap();
    assert!(
        crate::acme::validate_configured_certificates(&cfg_bad_m32)
            .await
            .is_err()
    );

    // 4. M-39: `bridge_probe` on a Caddyfile stream route with `unix/` or `unix:` upstream is rejected!
    for bad_unix in [
        "unix//tmp/bridge.sock",
        "unix:/tmp/bridge.sock",
        "unix/rel.sock",
    ] {
        let err = parse(&format!(
            "tls://bridge.example.com:9443 {{\n\
                 proxy {bad_unix} {{\n\
                     bridge_probe {{\n\
                         sni bridge.example.com\n\
                     }}\n\
                 }}\n\
             }}"
        ))
        .unwrap_err()
        .to_string();
        assert!(
            err.contains("bridge_probe cannot be used with Unix domain socket upstreams"),
            "unexpected error for {bad_unix}: {err}"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}
