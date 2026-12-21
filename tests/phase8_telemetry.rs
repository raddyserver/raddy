use std::{net::SocketAddr, time::Duration};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

fn reserve_port() -> SocketAddr {
    let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    std_listener.local_addr().unwrap()
}

async fn http1_exchange(addr: SocketAddr, raw_req: &[u8]) -> Vec<u8> {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(raw_req).await.unwrap();
    let mut out = Vec::new();
    stream.read_to_end(&mut out).await.unwrap();
    out
}

#[tokio::test]
async fn phase8_end_to_end_site_and_stream_telemetry_across_reload() {
    let _ = rustls::crypto::ring::default_provider().install_default();

    // Temp directory for static site + storage_dir.
    let tmp_dir = std::env::temp_dir().join(format!(
        "raddy-phase8-test-{}-{}",
        std::process::id(),
        raddy::runtime::monotonic_usec()
    ));
    let static_root = tmp_dir.join("www");
    let storage_dir = tmp_dir.join("storage");
    std::fs::create_dir_all(&static_root).unwrap();
    std::fs::create_dir_all(&storage_dir).unwrap();
    std::fs::write(static_root.join("hello.txt"), b"static-payload-12345").unwrap();

    // 1. Upstream HTTP/1.1 server for fast-path reverse proxy (`alpha.test`).
    let up_http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_http_addr = up_http_listener.local_addr().unwrap();
    let up_http_task = tokio::spawn(async move {
        while let Ok((mut sock, _)) = up_http_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                loop {
                    let n = match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => n,
                    };
                    if buf[..n].windows(4).any(|w| w == b"\r\n\r\n") {
                        let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\nhello-alpha";
                        if sock.write_all(resp).await.is_err() {
                            return;
                        }
                    }
                }
            });
        }
    });

    // 2. Dead upstream port for `dead.test` to verify `upstream_errors` + `502`.
    let dead_upstream_addr = reserve_port();

    // 3. Upstream L4 TCP echo server.
    let up_l4_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_l4_addr = up_l4_listener.local_addr().unwrap();
    let up_l4_task = tokio::spawn(async move {
        while let Ok((mut sock, _)) = up_l4_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                while let Ok(n) = sock.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if sock.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    let http_addr = reserve_port();
    let https_addr = reserve_port();
    let metrics_addr = reserve_port();
    let stream_addr = reserve_port();

    let caddyfile_v1 = format!(
        r#"{{
    http_port {http_port}
    https_port {https_port}
    auto_https off
    metrics_addr {metrics_addr}
    order waf before rate_limit
}}

tcp://{stream_addr} {{
    proxy {up_l4_addr}
}}

http://alpha.test {{
    reverse_proxy {up_http_addr}
}}

http://dead.test {{
    reverse_proxy {dead_upstream_addr}
}}

http://static.test {{
    root * {static_root}
    file_server
}}

http://guarded.test {{
    waf {{
        mode on
        preset owasp
    }}
    rate_limit 1 1m
    respond "guarded-ok" 200
}}
"#,
        http_port = http_addr.port(),
        https_port = https_addr.port(),
        static_root = static_root.display(),
    );

    let mut cfg_v1 = raddy::caddyfile::parse(&caddyfile_v1).unwrap();
    cfg_v1.data_dir = storage_dir.clone();
    cfg_v1.http_addr = http_addr;
    cfg_v1.https_addr = https_addr;

    let mut runtime = raddy::runtime::Runtime::new();
    runtime.apply(cfg_v1).await.unwrap();

    // Exercise fast-path reverse proxy (`http1_proxy_fast.rs`).
    for _ in 0..2 {
        let resp = http1_exchange(
            http_addr,
            b"GET /ping HTTP/1.1\r\nHost: alpha.test\r\nConnection: close\r\n\r\n",
        )
        .await;
        let text = String::from_utf8_lossy(&resp);
        assert!(text.starts_with("HTTP/1.1 200 OK"), "{text}");
        assert!(text.ends_with("hello-alpha"), "{text}");
    }

    // Exercise upstream dial failure (`upstream_errors` + `502`).
    let dead_resp = http1_exchange(
        http_addr,
        b"GET /fail HTTP/1.1\r\nHost: dead.test\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        String::from_utf8_lossy(&dead_resp).starts_with("HTTP/1.1 502"),
        "{}",
        String::from_utf8_lossy(&dead_resp)
    );

    // Exercise fast-path static server (`static_server.rs`) when no fast-proxy site blocks it,
    // AND Hyper static response path here (plus a dedicated static-only reload check below).
    let static_resp = http1_exchange(
        http_addr,
        b"GET /hello.txt HTTP/1.1\r\nHost: static.test\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        String::from_utf8_lossy(&static_resp).ends_with("static-payload-12345"),
        "{}",
        String::from_utf8_lossy(&static_resp)
    );

    // Exercise WAF block (`403`) + valid request (`200`) + rate limit (`429`) on `guarded.test`.
    let waf_resp = http1_exchange(
        http_addr,
        b"GET /?q=%27%20UNION%20SELECT%201,2,3-- HTTP/1.1\r\nHost: guarded.test\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        String::from_utf8_lossy(&waf_resp).starts_with("HTTP/1.1 403"),
        "{}",
        String::from_utf8_lossy(&waf_resp)
    );

    let ok_resp = http1_exchange(
        http_addr,
        b"GET /ok HTTP/1.1\r\nHost: guarded.test\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        String::from_utf8_lossy(&ok_resp).starts_with("HTTP/1.1 200"),
        "{}",
        String::from_utf8_lossy(&ok_resp)
    );

    let rl_resp = http1_exchange(
        http_addr,
        b"GET /ok HTTP/1.1\r\nHost: guarded.test\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        String::from_utf8_lossy(&rl_resp).starts_with("HTTP/1.1 429"),
        "{}",
        String::from_utf8_lossy(&rl_resp)
    );

    // Send 25 arbitrary unmatched Host headers to verify cardinality stays strictly bounded!
    for i in 0..25 {
        let req = format!(
            "GET /probe HTTP/1.1\r\nHost: random-scanner-{i}.invalid\r\nConnection: close\r\n\r\n"
        );
        let resp = http1_exchange(http_addr, req.as_bytes()).await;
        assert!(String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 404"));
    }

    // Exercise Layer 4 TCP stream route (`stream.rs`).
    {
        let mut l4 = TcpStream::connect(stream_addr).await.unwrap();
        l4.write_all(b"layer4-telemetry-ping").await.unwrap();
        let mut echo = [0u8; 21];
        l4.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"layer4-telemetry-ping");
        l4.shutdown().await.unwrap();
    }
    // Brief yield so L4 server task drops `BiCopy` and flushes bytes.
    tokio::time::sleep(Duration::from_millis(40)).await;

    // Scrape `/metrics?format=json` and `/metrics` over the live metrics listener.
    let raw_json_resp = http1_exchange(
        metrics_addr,
        b"GET /metrics?format=json HTTP/1.1\r\nHost: localhost\r\n\r\n",
    )
    .await;
    let raw_json_str = String::from_utf8(raw_json_resp).unwrap();
    let (_, json_body) = raw_json_str.split_once("\r\n\r\n").unwrap();
    let m1: serde_json::Value = serde_json::from_str(json_body).unwrap();

    assert!(m1["http_bytes_in_total"].as_u64().unwrap() > 500);
    assert!(m1["http_bytes_out_total"].as_u64().unwrap() > 500);

    let sites1 = m1["sites"].as_array().unwrap();
    // Strictly 4 configured sites + 1 `_unmatched` = 5 entries (NOT 4 + 25!).
    assert_eq!(
        sites1.len(),
        5,
        "cardinality must stay bounded: {sites1:#?}"
    );

    let find_site = |arr: &[serde_json::Value], name: &str| -> serde_json::Value {
        arr.iter()
            .find(|s| s["site"] == name)
            .unwrap_or_else(|| panic!("missing site {name} in {arr:#?}"))
            .clone()
    };

    let alpha1 = find_site(sites1, "alpha.test");
    assert_eq!(alpha1["requests"]["2xx"], 2);
    assert_eq!(alpha1["active_requests"], 0);
    assert!(alpha1["bytes_in"].as_u64().unwrap() > 80);
    assert!(alpha1["bytes_out"].as_u64().unwrap() > 60);
    assert_eq!(alpha1["duration_count"], 2);
    let alpha_bucket_sum: u64 = [
        "le_1", "le_5", "le_25", "le_100", "le_500", "le_2000", "gt_2000",
    ]
    .iter()
    .map(|k| alpha1["latency_buckets_ms"][*k].as_u64().unwrap())
    .sum();
    assert_eq!(alpha_bucket_sum, 2);

    let dead1 = find_site(sites1, "dead.test");
    assert_eq!(dead1["requests"]["5xx"], 1);
    assert!(dead1["upstream_errors"].as_u64().unwrap() >= 1);

    let static1 = find_site(sites1, "static.test");
    assert_eq!(static1["requests"]["2xx"], 1);
    assert!(static1["bytes_out"].as_u64().unwrap() >= 20);

    let guarded1 = find_site(sites1, "guarded.test");
    assert_eq!(guarded1["waf_blocked"], 1);
    assert_eq!(guarded1["rate_limited"], 1);
    assert_eq!(guarded1["requests"]["2xx"], 1);
    assert_eq!(guarded1["requests"]["4xx"], 2);

    let unmatched1 = find_site(sites1, "_unmatched");
    assert_eq!(unmatched1["tls"], false);
    assert_eq!(unmatched1["requests"]["4xx"], 25);

    let streams1 = m1["streams"].as_array().unwrap();
    assert_eq!(streams1.len(), 1);
    assert_eq!(streams1[0]["listener"], stream_addr.to_string());
    assert_eq!(streams1[0]["sni"], "*");
    assert_eq!(streams1[0]["mode"], "tcp");
    assert_eq!(streams1[0]["active_conns"], 0);
    assert_eq!(streams1[0]["total_conns"], 1);
    assert_eq!(streams1[0]["bytes_in"], 21);
    assert_eq!(streams1[0]["bytes_out"], 21);

    let l4_backends1 = m1["l4_backends"].as_array().unwrap();
    assert_eq!(l4_backends1.len(), 1);
    assert_eq!(l4_backends1[0]["upstream"], up_l4_addr.to_string());
    assert_eq!(l4_backends1[0]["total_conns"], 1);

    // Verify Prometheus endpoint as well.
    let raw_prom_resp = http1_exchange(
        metrics_addr,
        b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n",
    )
    .await;
    let prom_str = String::from_utf8(raw_prom_resp).unwrap();
    assert!(prom_str.contains("raddy_http_bytes_in_total "));
    assert!(prom_str.contains("raddy_http_bytes_out_total "));
    assert!(prom_str.contains(
        "raddy_site_requests_total{site=\"alpha.test\",tls=\"false\",class=\"2xx\"} 2\n"
    ));
    assert!(prom_str.contains(&format!(
        "raddy_stream_route_bytes_in_total{{listener=\"{stream_addr}\",sni=\"*\",mode=\"tcp\"}} 21\n"
    )));

    // 4. Reload (`SIGUSR1` equivalent): keep `alpha.test` + L4 stream, drop `dead.test` & `guarded.test`,
    // keep `static.test` as the ONLY HTTP static fast-path site (with access_log off) + add `beta.test`!
    let caddyfile_v2 = format!(
        r#"{{
    http_port {http_port}
    https_port {https_port}
    auto_https off
    metrics_addr {metrics_addr}
}}

tcp://{stream_addr} {{
    proxy {up_l4_addr}
}}

http://alpha.test {{
    reverse_proxy {up_http_addr}
}}

http://static.test {{
    root * {static_root}
    file_server
}}

http://beta.test {{
    respond "hello-beta" 200
}}
"#,
        http_port = http_addr.port(),
        https_port = https_addr.port(),
        static_root = static_root.display(),
    );
    let mut cfg_v2 = raddy::caddyfile::parse(&caddyfile_v2).unwrap();
    cfg_v2.data_dir = storage_dir.clone();
    cfg_v2.http_addr = http_addr;
    cfg_v2.https_addr = https_addr;
    runtime.apply(cfg_v2).await.unwrap();

    // Hit `alpha.test`, `static.test` (two keep-alive requests on one socket to exercise BOTH
    // `static_server.rs` initial hit AND `conn_hit` fast path!), `beta.test`, and L4 stream again!
    let _ = http1_exchange(
        http_addr,
        b"GET /after-reload HTTP/1.1\r\nHost: alpha.test\r\nConnection: close\r\n\r\n",
    )
    .await;
    let st2 = http1_exchange(
        http_addr,
        b"GET /hello.txt HTTP/1.1\r\nHost: static.test\r\n\r\nGET /hello.txt HTTP/1.1\r\nHost: static.test\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(String::from_utf8_lossy(&st2).ends_with("static-payload-12345"));
    let beta_resp = http1_exchange(
        http_addr,
        b"GET / HTTP/1.1\r\nHost: beta.test\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(String::from_utf8_lossy(&beta_resp).ends_with("hello-beta"));

    {
        let mut l4 = TcpStream::connect(stream_addr).await.unwrap();
        l4.write_all(b"reload-ok").await.unwrap();
        let mut echo = [0u8; 9];
        l4.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"reload-ok");
        l4.shutdown().await.unwrap();
    }
    tokio::time::sleep(Duration::from_millis(40)).await;

    let raw_json_resp2 = http1_exchange(
        metrics_addr,
        b"GET /metrics?format=json HTTP/1.1\r\nHost: localhost\r\n\r\n",
    )
    .await;
    let raw_json_str2 = String::from_utf8(raw_json_resp2).unwrap();
    let (_, json_body2) = raw_json_str2.split_once("\r\n\r\n").unwrap();
    let m2: serde_json::Value = serde_json::from_str(json_body2).unwrap();
    let sites2 = m2["sites"].as_array().unwrap();

    // `dead.test` and `guarded.test` must be pruned; `alpha.test`, `static.test`, `beta.test`, `_unmatched` remain (4 entries).
    assert_eq!(sites2.len(), 4, "{sites2:#?}");
    assert!(sites2.iter().all(|s| s["site"] != "dead.test"));
    assert!(sites2.iter().all(|s| s["site"] != "guarded.test"));

    // Counters for `alpha.test`, `static.test`, and L4 stream must have monotonically accumulated across reload!
    let alpha2 = find_site(sites2, "alpha.test");
    assert_eq!(alpha2["requests"]["2xx"], 3);
    assert!(alpha2["bytes_out"].as_u64().unwrap() > alpha1["bytes_out"].as_u64().unwrap());

    let static2 = find_site(sites2, "static.test");
    assert_eq!(static2["requests"]["2xx"], 3);
    assert!(static2["bytes_out"].as_u64().unwrap() > static1["bytes_out"].as_u64().unwrap());

    let beta2 = find_site(sites2, "beta.test");
    assert_eq!(beta2["requests"]["2xx"], 1);

    let streams2 = m2["streams"].as_array().unwrap();
    assert_eq!(streams2[0]["total_conns"], 2);
    assert_eq!(streams2[0]["bytes_in"], 30);
    assert_eq!(streams2[0]["bytes_out"], 30);

    runtime.shutdown(Duration::from_millis(100)).await;
    up_http_task.abort();
    up_l4_task.abort();
    let _ = std::fs::remove_dir_all(&tmp_dir);
}
