use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use nntpbench::tls::{build_client_tls_config, build_server_tls_acceptor};
use nntpbench::{
    Article, ArticleValidation, Client, ClientCommandMix, ClientOptions, FetchArgs,
    FetchRequestKind, LoadVerificationPolicy, LoadWorkloadPolicy, PayloadMode, Request, ServerArgs,
    ServerConfig, Stats, bind_listener, fetch_response, run_load, serve_session, serve_tls_session,
};

fn base_server_args() -> ServerArgs {
    ServerArgs {
        listen: "127.0.0.1:0".parse().unwrap(),
        body_bytes: 64 * 1024,
        article_bytes: 64 * 1024,
        payload_mode: PayloadMode::Yenc,
        article_dir: None,
        max_connections: 64,
        threads: 1,
        max_pipeline_depth: 64,
        backlog: 128,
        reuse_port: false,
        nodelay: true,
        socket_recv_buffer: 0,
        socket_send_buffer: 0,
        stats_interval_secs: 0,
        flush: false,
        pending_write_bytes: 64 * 1024,
        json: false,
        tls_cert: None,
        tls_key: None,
        tls_self_signed: false,
        latency_ms: 0,
        latency_jitter_ms: 0,
        max_mbps: None,
        per_conn_mbps: None,
        miss_rate: 0.0,
    }
}

fn base_fetch_args(connect: SocketAddr) -> FetchArgs {
    FetchArgs {
        connect,
        request: None,
        message_id: None,
        article_body: None,
        article_file: None,
        capability: None,
        session: None,
        auth_value: None,
        header: None,
        group: None,
        wildmat: None,
        date: None,
        time: None,
        gmt: true,
        selector: None,
        threads: 1,
        read_buffer_bytes: 256 * 1024,
        max_response_bytes: 64 * 1024 * 1024,
        pipeline_depth: 64,
        ports: Vec::new(),
        segments: None,
        requests: 0,
        transfer_bytes: 0,
        duration_secs: 0,
        setup_timeout_secs: 10,
        drain_timeout_secs: 5,
        offered_rate: None,
        latency_range_ms: 60_000,
        latency_precision_us: 1_000,
        connections: 1,
        client_offset: 0,
        total_clients: 0,
        command_mix: ClientCommandMix::Article,
        start_id: 1,
        workload_policy: LoadWorkloadPolicy::Disjoint,
        verification_policy: LoadVerificationPolicy::None,
        csv: false,
        json: false,
        stats_interval_secs: 0,
        nodelay: true,
        socket_recv_buffer: 0,
        socket_send_buffer: 0,
        tls: false,
        tls_insecure: false,
        tls_ca: None,
        tls_server_name: None,
    }
}

async fn spawn_test_server(args: ServerArgs) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let tls_acceptor = build_server_tls_acceptor(
        args.listen,
        args.tls_cert.as_deref(),
        args.tls_key.as_deref(),
        args.tls_self_signed,
    )
    .unwrap();
    let listener = bind_listener(args.listen, args.backlog, args.reuse_port).unwrap();
    let addr = listener.local_addr().unwrap();
    let config = Arc::new(ServerConfig::try_from_args(args).unwrap());
    let stats = Arc::new(Stats::new());

    let handle = tokio::spawn(async move {
        loop {
            let Ok((stream, peer_addr)) = listener.accept().await else {
                break;
            };
            stream.set_nodelay(true).unwrap();
            let config = Arc::clone(&config);
            let stats = Arc::clone(&stats);
            if let Some(acceptor) = tls_acceptor.clone() {
                tokio::spawn(async move {
                    let _ = serve_tls_session(stream, peer_addr, acceptor, config, stats).await;
                });
            } else {
                tokio::spawn(async move {
                    let _ = serve_session(stream, peer_addr, config, stats).await;
                });
            }
        }
    });

    (addr, handle)
}

#[test]
fn validates_invalid_tls_and_wan_flag_combinations() {
    let mut cert_only = base_server_args();
    cert_only.tls_cert = Some(PathBuf::from("cert.pem"));
    assert_eq!(
        ServerConfig::try_from_args(cert_only).unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );

    let mut key_only = base_server_args();
    key_only.tls_key = Some(PathBuf::from("key.pem"));
    assert_eq!(
        ServerConfig::try_from_args(key_only).unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );

    let mut conflict = base_server_args();
    conflict.tls_cert = Some(PathBuf::from("cert.pem"));
    conflict.tls_key = Some(PathBuf::from("key.pem"));
    conflict.tls_self_signed = true;
    assert_eq!(
        ServerConfig::try_from_args(conflict).unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );

    for bad_rate in [0.0, -10.0, f64::NAN, f64::INFINITY] {
        let mut bad_max = base_server_args();
        bad_max.max_mbps = Some(bad_rate);
        assert_eq!(
            ServerConfig::try_from_args(bad_max).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );

        let mut bad_conn = base_server_args();
        bad_conn.per_conn_mbps = Some(bad_rate);
        assert_eq!(
            ServerConfig::try_from_args(bad_conn).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }

    for bad_miss in [-0.01, 1.01, f64::NAN, f64::INFINITY] {
        let mut bad = base_server_args();
        bad.miss_rate = bad_miss;
        assert_eq!(
            ServerConfig::try_from_args(bad).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }

    let addr: SocketAddr = "127.0.0.1:1199".parse().unwrap();
    assert_eq!(
        build_client_tls_config(addr, false, true, None, None)
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidInput
    );
    assert_eq!(
        build_client_tls_config(
            addr,
            false,
            false,
            Some(PathBuf::from("ca.pem").as_path()),
            None
        )
        .unwrap_err()
        .kind(),
        io::ErrorKind::InvalidInput
    );
    assert_eq!(
        build_client_tls_config(addr, false, false, None, Some("localhost"))
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidInput
    );
    assert_eq!(
        build_client_tls_config(
            addr,
            true,
            true,
            Some(PathBuf::from("ca.pem").as_path()),
            None
        )
        .unwrap_err()
        .kind(),
        io::ErrorKind::InvalidInput
    );
    assert_eq!(
        build_client_tls_config(addr, true, false, None, Some(""))
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidInput
    );
}

#[tokio::test]
async fn tls_self_signed_transfers_and_verifies_full_articles() {
    let mut server_args = base_server_args();
    server_args.tls_self_signed = true;
    server_args.article_bytes = 32 * 1024;
    server_args.body_bytes = 32 * 1024;
    let (addr, server_handle) = spawn_test_server(server_args).await;

    let tls = build_client_tls_config(addr, true, true, None, None)
        .unwrap()
        .unwrap();
    let client = Client::connect_tls_with_options(
        addr,
        ClientOptions {
            article_validation: ArticleValidation::Full,
            ..ClientOptions::default()
        },
        tls,
    )
    .await
    .unwrap();

    let article = client
        .article("<tls.verify@nntpbench.local>")
        .await
        .unwrap();
    assert_eq!(article.status().as_u16(), 220);
    let parsed = article.article().unwrap();
    assert_eq!(parsed.message_id.as_str(), "<tls.verify@nntpbench.local>");
    assert!(parsed.body.as_deref().unwrap().starts_with(b"=ybegin "));

    let mut fetch_args = base_fetch_args(addr);
    fetch_args.request = Some(FetchRequestKind::Article);
    fetch_args.message_id = Some("<tls.fetch@nntpbench.local>".to_string());
    fetch_args.tls = true;
    fetch_args.tls_insecure = true;
    let fetched = fetch_response(&fetch_args).await.unwrap();
    assert_eq!(fetched.status().as_u16(), 220);
    let fetched_parsed = Article::parse(fetched.as_bytes()).unwrap();
    assert_eq!(
        fetched_parsed.message_id.as_str(),
        "<tls.fetch@nntpbench.local>"
    );

    let mut load_args = base_fetch_args(addr);
    load_args.tls = true;
    load_args.tls_insecure = true;
    load_args.connections = 2;
    load_args.requests = 16;
    load_args.pipeline_depth = 4;
    load_args.verification_policy = LoadVerificationPolicy::Full;
    run_load(load_args).await.unwrap();

    server_handle.abort();
}

#[tokio::test]
async fn tls_ca_and_server_name_verify_pem_certificates() {
    let certified =
        rcgen::generate_simple_self_signed(vec!["nntp.test.local".to_string()]).unwrap();
    let dir = std::env::temp_dir().join(format!(
        "nntpbench-tls-test-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let cert_path = dir.join("server.crt");
    let key_path = dir.join("server.key");
    std::fs::write(&cert_path, certified.cert.pem()).unwrap();
    std::fs::write(&key_path, certified.signing_key.serialize_pem()).unwrap();

    let mut server_args = base_server_args();
    server_args.tls_cert = Some(cert_path.clone());
    server_args.tls_key = Some(key_path.clone());
    let (addr, server_handle) = spawn_test_server(server_args).await;

    let mut verified_fetch = base_fetch_args(addr);
    verified_fetch.request = Some(FetchRequestKind::Stat);
    verified_fetch.message_id = Some("<ca.ok@nntpbench.local>".to_string());
    verified_fetch.tls = true;
    verified_fetch.tls_ca = Some(cert_path.clone());
    verified_fetch.tls_server_name = Some("nntp.test.local".to_string());
    let ok = fetch_response(&verified_fetch).await.unwrap();
    assert_eq!(ok.status().as_u16(), 223);

    let mut wrong_name = verified_fetch.clone();
    wrong_name.tls_server_name = Some("wrong.test.local".to_string());
    assert!(fetch_response(&wrong_name).await.is_err());

    let mut untrusted = base_fetch_args(addr);
    untrusted.request = Some(FetchRequestKind::Stat);
    untrusted.message_id = Some("<ca.fail@nntpbench.local>".to_string());
    untrusted.tls = true;
    untrusted.tls_server_name = Some("nntp.test.local".to_string());
    assert!(fetch_response(&untrusted).await.is_err());

    server_handle.abort();
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn latency_ms_measurably_delays_responses() {
    let mut server_args = base_server_args();
    server_args.latency_ms = 60;
    let (addr, server_handle) = spawn_test_server(server_args).await;

    let client = Client::connect(addr).await.unwrap();
    let started = Instant::now();
    for idx in 1..=3 {
        let resp = client
            .stat(format!("<lat.{idx}@nntpbench.local>"))
            .await
            .unwrap();
        assert_eq!(resp.status().as_u16(), 223);
    }
    let elapsed = started.elapsed();
    assert!(
        elapsed >= Duration::from_millis(165),
        "expected >= 165ms for 3 sequential 60ms-delayed requests, got {elapsed:?}"
    );

    server_handle.abort();
}

#[tokio::test]
async fn per_conn_mbps_bounds_single_connection_throughput() {
    let mut server_args = base_server_args();
    server_args.article_bytes = 64 * 1024;
    server_args.body_bytes = 64 * 1024;
    server_args.per_conn_mbps = Some(8.0);
    let (addr, server_handle) = spawn_test_server(server_args).await;

    let client = Client::connect(addr).await.unwrap();
    // Warm up one small STAT so handshake/setup is not counted.
    let _ = client.stat("<warmup@nntpbench.local>").await.unwrap();

    let started = Instant::now();
    let mut total_bytes = 0_usize;
    for idx in 1..=8 {
        let article = client
            .article(format!("<pace.conn.{idx}@nntpbench.local>"))
            .await
            .unwrap();
        assert_eq!(article.status().as_u16(), 220);
        total_bytes += article.as_bytes().len();
    }
    let elapsed = started.elapsed();
    let observed_mbps = (total_bytes as f64 * 8.0) / (elapsed.as_secs_f64() * 1_000_000.0);

    // 8 * ~65 KiB (~524 KB) at 8 Mbps (~1 MB/s) should take ~0.52s.
    assert!(
        (4.5..=10.0).contains(&observed_mbps),
        "expected per-connection rate near 8.0 Mbps, observed {observed_mbps:.2} Mbps ({total_bytes} bytes in {elapsed:?})"
    );

    server_handle.abort();
}

#[tokio::test]
async fn max_mbps_bounds_aggregate_throughput_across_connections() {
    let mut server_args = base_server_args();
    server_args.article_bytes = 64 * 1024;
    server_args.body_bytes = 64 * 1024;
    server_args.max_mbps = Some(16.0);
    let (addr, server_handle) = spawn_test_server(server_args).await;

    let mut clients = Vec::with_capacity(4);
    for _ in 0..4 {
        let client = Client::connect(addr).await.unwrap();
        let _ = client.stat("<warmup@nntpbench.local>").await.unwrap();
        clients.push(client);
    }

    let started = Instant::now();
    let mut tasks = tokio::task::JoinSet::new();
    for (conn_idx, client) in clients.into_iter().enumerate() {
        tasks.spawn(async move {
            let mut bytes = 0_usize;
            for req_idx in 0..4 {
                let article = client
                    .article(format!("<agg.{conn_idx}.{req_idx}@nntpbench.local>"))
                    .await
                    .unwrap();
                assert_eq!(article.status().as_u16(), 220);
                bytes += article.as_bytes().len();
            }
            bytes
        });
    }

    let mut total_bytes = 0_usize;
    while let Some(res) = tasks.join_next().await {
        total_bytes += res.unwrap();
    }
    let elapsed = started.elapsed();
    let observed_mbps = (total_bytes as f64 * 8.0) / (elapsed.as_secs_f64() * 1_000_000.0);

    // 16 * ~65 KiB (~1.05 MB) at 16 Mbps (2 MB/s) should take ~0.52s.
    assert!(
        (9.0..=20.0).contains(&observed_mbps),
        "expected aggregate rate near 16.0 Mbps, observed {observed_mbps:.2} Mbps ({total_bytes} bytes in {elapsed:?})"
    );

    server_handle.abort();
}

#[tokio::test]
async fn miss_rate_controls_430_responses() {
    // miss_rate = 1.0 -> all 430 for ARTICLE/BODY/HEAD/STAT
    let mut all_miss_args = base_server_args();
    all_miss_args.miss_rate = 1.0;
    let (all_miss_addr, all_miss_handle) = spawn_test_server(all_miss_args).await;
    let client = Client::connect(all_miss_addr).await.unwrap();
    for idx in 1..=8 {
        let msg = format!("<miss.all.{idx}@nntpbench.local>");
        let art = client
            .execute_raw(Request::article(&msg).unwrap())
            .await
            .unwrap();
        assert_eq!(art.status().as_u16(), 430);
        assert_eq!(art.as_bytes(), b"430 No such article\r\n");
        assert_eq!(
            client
                .execute_raw(Request::body(&msg).unwrap())
                .await
                .unwrap()
                .status()
                .as_u16(),
            430
        );
        assert_eq!(
            client
                .execute_raw(Request::head(&msg).unwrap())
                .await
                .unwrap()
                .status()
                .as_u16(),
            430
        );
        assert_eq!(
            client
                .execute_raw(Request::stat(&msg).unwrap())
                .await
                .unwrap()
                .status()
                .as_u16(),
            430
        );
    }
    all_miss_handle.abort();

    // miss_rate = 0.0 -> none 430
    let mut no_miss_args = base_server_args();
    no_miss_args.miss_rate = 0.0;
    let (no_miss_addr, no_miss_handle) = spawn_test_server(no_miss_args).await;
    let client = Client::connect(no_miss_addr).await.unwrap();
    for idx in 1..=8 {
        let msg = format!("<miss.none.{idx}@nntpbench.local>");
        assert_eq!(client.article(&msg).await.unwrap().status().as_u16(), 220);
        assert_eq!(client.body(&msg).await.unwrap().status().as_u16(), 222);
        assert_eq!(client.head(&msg).await.unwrap().status().as_u16(), 221);
        assert_eq!(client.stat(&msg).await.unwrap().status().as_u16(), 223);
    }
    no_miss_handle.abort();

    // miss_rate = 0.5 -> roughly half 430
    let mut half_miss_args = base_server_args();
    half_miss_args.miss_rate = 0.5;
    let (half_miss_addr, half_miss_handle) = spawn_test_server(half_miss_args).await;
    let client = Client::connect(half_miss_addr).await.unwrap();
    let mut misses = 0_usize;
    let total = 200;
    for idx in 1..=total {
        let msg = format!("<miss.half.{idx}@nntpbench.local>");
        let resp = client
            .execute_raw(Request::stat(msg).unwrap())
            .await
            .unwrap();
        match resp.status().as_u16() {
            430 => misses += 1,
            223 => {}
            other => panic!("unexpected status {other}"),
        }
    }
    assert!(
        (60..=140).contains(&misses),
        "expected ~100 misses out of {total} at miss_rate=0.5, got {misses}"
    );
    half_miss_handle.abort();
}
