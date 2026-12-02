#[test]
fn ci_lane_catalog_covers_every_scheduled_and_advisory_taxonomy_job() {
    let raw = include_str!("../../../../docs/ci_taxonomy.json");
    let document: Value = serde_json::from_str(raw).expect("taxonomy parses as JSON");
    let expected = document["jobs"]
        .as_array()
        .expect("taxonomy jobs")
        .iter()
        .filter(|job| matches!(job["tier"].as_str(), Some("scheduled" | "advisory")))
        .map(|job| job["check_name"].as_str().expect("check name").to_owned())
        .collect::<HashSet<_>>();
    let catalog = parse_ci_lane_catalog(raw).expect("lane catalog parses");
    let actual = catalog
        .iter()
        .map(|lane| lane.check_name.clone())
        .collect::<HashSet<_>>();

    assert_eq!(
        actual, expected,
        "the dashboard may not omit a watched lane"
    );
    assert_eq!(
        catalog.len(),
        expected.len(),
        "lane identities must be unique"
    );
    assert!(
        catalog
            .iter()
            .all(|lane| matches!(lane.tier.as_str(), "scheduled" | "advisory"))
    );
}

#[test]
fn ci_lane_catalog_rejects_unobservable_or_unsafe_workflows() {
    let unsafe_path = r#"{
        "schema":"ci-taxonomy/v1",
        "repo":"oraclemcp",
        "jobs":[{
            "check_name":"mutation",
            "tier":"scheduled",
            "workflow":"Mutation",
            "workflow_file":"../mutation.yml",
            "job_id":"mutation",
            "triggers":["schedule"],
            "path_filtered":false
        }]
    }"#;
    assert!(
        parse_ci_lane_catalog(unsafe_path)
            .expect_err("path escape must fail")
            .contains("safe basename")
    );

    let no_schedule = unsafe_path
        .replace("../mutation.yml", "mutation.yml")
        .replace("[\"schedule\"]", "[\"workflow_dispatch\"]");
    assert!(
        parse_ci_lane_catalog(&no_schedule)
            .expect_err("scheduled lane without schedule event must fail")
            .contains("no schedule trigger")
    );
}

fn fixture_catalog_entry() -> CiLaneCatalogEntry {
    CiLaneCatalogEntry {
        check_name: "guard + audit cargo-mutants".to_owned(),
        tier: "scheduled".to_owned(),
        workflow: "Mutation Safety".to_owned(),
        workflow_file: "mutation-safety.yml".to_owned(),
        job_id: "mutation-safety".to_owned(),
        event: "schedule".to_owned(),
        path_filtered: false,
        whole_workflow: true,
    }
}

fn heartbeat_lane(
    state: &str,
    conclusion: Option<&str>,
    run_url: Option<&str>,
    updated_at: Option<&str>,
) -> Value {
    serde_json::json!({
        "repo": "MuhDur/oraclemcp",
        "check_name": "scheduled:mutation-safety.yml",
        "tier": "scheduled",
        "state": state,
        "conclusion": conclusion,
        "run_url": run_url,
        "head_sha": run_url.map(|_| "e004ebd5b5532a4b85984a62f8ad48a81aa3460c"),
        "updated_at": updated_at,
    })
}

fn heartbeat_job_lane(
    catalog: &CiLaneCatalogEntry,
    state: &str,
    conclusion: Option<&str>,
    run_url: Option<&str>,
    updated_at: Option<&str>,
) -> Value {
    serde_json::json!({
        "repo": "MuhDur/oraclemcp",
        "check_name": catalog.check_name,
        "tier": catalog.tier,
        "workflow_file": catalog.workflow_file,
        "job_id": catalog.job_id,
        "event": catalog.event,
        "state": state,
        "conclusion": conclusion,
        "run_url": run_url,
        "head_sha": run_url.map(|_| "e004ebd5b5532a4b85984a62f8ad48a81aa3460c"),
        "updated_at": updated_at,
    })
}

fn heartbeat_document(blocked: bool, any_red: bool, any_unknown: bool, lane: Value) -> String {
    serde_json::json!({
        "schema": "ci-heartbeat/v1",
        "generated_at": "2026-07-20T07:00:00Z",
        "blocked": blocked,
        "any_red": any_red,
        "any_unknown": any_unknown,
        "lanes": [lane],
        "errors": [],
    })
    .to_string()
}

#[test]
fn heartbeat_snapshot_maps_real_success_and_failure_without_upgrading_unknown() {
    let catalog = vec![fixture_catalog_entry()];
    let success = heartbeat_document(
        false,
        false,
        false,
        heartbeat_lane(
            "success",
            Some("success"),
            Some("https://github.com/MuhDur/oraclemcp/actions/runs/42"),
            Some("2026-07-20T06:59:00Z"),
        ),
    );
    let snapshot =
        ci_lane_snapshot_from_heartbeat(&catalog, &success).expect("heartbeat success parses");
    assert!(snapshot.errors.is_empty());
    assert_eq!(
        ci_lane_health_json(&snapshot.lanes[0], false)["state"],
        "success"
    );
    assert_eq!(
        snapshot.lanes[0]
            .latest
            .as_ref()
            .map(|latest| latest.run_id),
        Some(42)
    );

    let failure = heartbeat_document(
        false,
        false,
        false,
        heartbeat_lane(
            "not_green",
            Some("failure"),
            Some("https://github.com/MuhDur/oraclemcp/actions/runs/43"),
            Some("2026-07-20T06:59:30Z"),
        ),
    );
    let snapshot =
        ci_lane_snapshot_from_heartbeat(&catalog, &failure).expect("heartbeat failure parses");
    assert_eq!(
        ci_lane_health_json(&snapshot.lanes[0], false)["state"],
        "not_green"
    );

    let unknown = heartbeat_document(
        false,
        false,
        false,
        heartbeat_lane("unknown", None, None, None),
    );
    let snapshot =
        ci_lane_snapshot_from_heartbeat(&catalog, &unknown).expect("heartbeat unknown parses");
    assert_eq!(
        ci_lane_health_json(&snapshot.lanes[0], false)["state"],
        "unknown"
    );
}

#[test]
fn durable_snapshot_loader_accepts_the_heartbeat_writer_schema() {
    let catalog = parse_ci_lane_catalog(include_str!("../../../../docs/ci_taxonomy.json"))
        .expect("current taxonomy parses");
    let watched = catalog
        .iter()
        .find(|lane| lane.workflow_file == "fuzz.yml")
        .expect("current fuzz lane");
    let raw = heartbeat_document(
        false,
        false,
        false,
        heartbeat_job_lane(
            watched,
            "success",
            Some("success"),
            Some("https://github.com/MuhDur/oraclemcp/actions/runs/42"),
            Some("2026-07-20T06:59:00Z"),
        ),
    );
    let dir = dashboard_test_dir("ci-heartbeat-storage");
    let path = dir.join("ci-heartbeat.json");
    std::fs::write(&path, raw).expect("write heartbeat fixture");

    let snapshot = load_ci_lane_snapshot(&path).expect("heartbeat schema loads");
    let loaded = snapshot
        .lanes
        .iter()
        .find(|lane| lane.catalog.check_name == watched.check_name)
        .expect("heartbeat-backed scheduled lane exists");
    assert_eq!(ci_lane_health_json(loaded, false)["state"], "success");
    assert_eq!(loaded.latest.as_ref().map(|latest| latest.run_id), Some(42));
}

#[test]
fn current_multi_job_taxonomy_maps_only_exact_per_job_heartbeat_evidence() {
    let catalog = parse_ci_lane_catalog(include_str!("../../../../docs/ci_taxonomy.json"))
        .expect("current taxonomy parses");
    let fuzz = catalog
        .iter()
        .filter(|lane| lane.workflow_file == "fuzz.yml")
        .cloned()
        .collect::<Vec<_>>();
    assert_eq!(fuzz.len(), 12, "current scheduled fuzz shards");
    assert!(
        fuzz.iter()
            .any(|lane| lane.check_name == "fuzz oraclemcp-core / custom_tool_wrapper shard 0/1")
    );
    assert!(fuzz.iter().all(|lane| !lane.whole_workflow));
    assert!(
        catalog
            .iter()
            .all(|lane| lane.check_name != "bounded loom model checks"),
        "workflow-dispatch-only (tier C) jobs are not scheduled heartbeat lanes"
    );

    let lanes = fuzz
        .iter()
        .map(|lane| {
            heartbeat_job_lane(
                lane,
                "success",
                Some("success"),
                Some("https://github.com/MuhDur/oraclemcp/actions/runs/420"),
                Some("2026-07-20T06:59:00Z"),
            )
        })
        .collect::<Vec<_>>();
    let raw = serde_json::json!({
        "schema": "ci-heartbeat/v1",
        "generated_at": "2026-07-20T07:00:00Z",
        "blocked": false,
        "any_red": false,
        "any_unknown": false,
        "lanes": lanes,
        "errors": [],
    })
    .to_string();
    let snapshot = ci_lane_snapshot_from_heartbeat(&catalog, &raw)
        .expect("exact per-job heartbeat maps current taxonomy");
    for lane in snapshot
        .lanes
        .iter()
        .filter(|lane| lane.catalog.workflow_file == "fuzz.yml")
    {
        assert_eq!(
            ci_lane_health_json(lane, false)["state"],
            "success",
            "{} should use its own exact evidence",
            lane.catalog.check_name
        );
    }

    let mut legacy_lane = heartbeat_lane(
        "success",
        Some("success"),
        Some("https://github.com/MuhDur/oraclemcp/actions/runs/420"),
        Some("2026-07-20T06:59:00Z"),
    );
    legacy_lane["check_name"] = Value::from("scheduled:fuzz.yml");
    let legacy = heartbeat_document(false, false, false, legacy_lane);
    let legacy_snapshot = ci_lane_snapshot_from_heartbeat(&catalog, &legacy)
        .expect("legacy workflow evidence is structurally valid");
    assert!(
        legacy_snapshot
            .lanes
            .iter()
            .filter(|lane| lane.catalog.workflow_file == "fuzz.yml")
            .all(|lane| ci_lane_health_json(lane, false)["state"] == "unknown"),
        "workflow-level green must never fan out over current per-job lanes"
    );
}

#[test]
fn heartbeat_snapshot_rejects_or_quarantines_contradictory_evidence() {
    let catalog = vec![fixture_catalog_entry()];
    let inconsistent_verdict = heartbeat_document(
        false,
        true,
        false,
        heartbeat_lane(
            "success",
            Some("success"),
            Some("https://github.com/MuhDur/oraclemcp/actions/runs/42"),
            Some("2026-07-20T06:59:00Z"),
        ),
    );
    assert!(
        ci_lane_snapshot_from_heartbeat(&catalog, &inconsistent_verdict)
            .expect_err("blocked=false cannot contradict any_red=true")
            .contains("blocked verdict")
    );

    for (name, lane) in [
        (
            "state/conclusion contradiction",
            heartbeat_lane(
                "not_green",
                Some("success"),
                Some("https://github.com/MuhDur/oraclemcp/actions/runs/42"),
                Some("2026-07-20T06:59:00Z"),
            ),
        ),
        (
            "foreign run URL",
            heartbeat_lane(
                "success",
                Some("success"),
                Some("https://github.com/other/repo/actions/runs/42"),
                Some("2026-07-20T06:59:00Z"),
            ),
        ),
        (
            "trailing run URL data",
            heartbeat_lane(
                "success",
                Some("success"),
                Some("https://github.com/MuhDur/oraclemcp/actions/runs/42/attempts/1"),
                Some("2026-07-20T06:59:00Z"),
            ),
        ),
        (
            "missing completion timestamp",
            heartbeat_lane(
                "success",
                Some("success"),
                Some("https://github.com/MuhDur/oraclemcp/actions/runs/42"),
                None,
            ),
        ),
        (
            "completion after snapshot",
            heartbeat_lane(
                "success",
                Some("success"),
                Some("https://github.com/MuhDur/oraclemcp/actions/runs/42"),
                Some("2026-07-20T08:00:01Z"),
            ),
        ),
    ] {
        let raw = heartbeat_document(false, false, false, lane);
        let snapshot = ci_lane_snapshot_from_heartbeat(&catalog, &raw).unwrap_or_else(|error| {
            panic!("{name} should quarantine one lane, not abort: {error}")
        });
        assert_eq!(
            ci_lane_health_json(&snapshot.lanes[0], false)["state"],
            "unknown",
            "{name} must never render green"
        );
    }
}

#[test]
fn blocked_or_stale_heartbeat_never_renders_a_green_summary() {
    let catalog = vec![fixture_catalog_entry()];
    let raw = heartbeat_document(
        true,
        true,
        false,
        heartbeat_lane(
            "success",
            Some("success"),
            Some("https://github.com/MuhDur/oraclemcp/actions/runs/42"),
            Some("2026-07-20T06:59:00Z"),
        ),
    );
    let mut snapshot =
        ci_lane_snapshot_from_heartbeat(&catalog, &raw).expect("blocked heartbeat parses");
    snapshot.refreshed_at_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock after epoch")
        .as_secs();
    let blocked = render_ci_lane_health_data(&catalog, Some(&snapshot), None);
    assert_eq!(blocked["summary"]["posture"], "unknown");
    assert_ne!(blocked["source"], "github_actions");

    snapshot.errors.clear();
    snapshot.refreshed_at_unix = 0;
    let stale = render_ci_lane_health_data(&catalog, Some(&snapshot), None);
    assert_eq!(stale["freshness"], "stale");
    assert_eq!(stale["lanes"][0]["state"], "unknown");
    assert_eq!(stale["summary"]["posture"], "unknown");
}

#[test]
fn heartbeat_timestamp_parser_is_strict_and_leap_year_aware() {
    assert_eq!(
        parse_ci_heartbeat_generated_at("1970-01-01T00:00:00Z"),
        Ok(0)
    );
    assert!(parse_ci_heartbeat_generated_at("2000-02-29T23:59:59Z").is_ok());
    for malformed in [
        "1969-12-31T23:59:59Z",
        "2026-02-29T00:00:00Z",
        "2026-07-20T07:00:00+00:00",
        "2026-07-20T07:00:00.000Z",
        "2026-07-20t07:00:00Z",
    ] {
        assert!(
            parse_ci_heartbeat_generated_at(malformed).is_err(),
            "accepted malformed timestamp {malformed}"
        );
    }
}

#[test]
fn ci_lane_streak_is_exact_and_missing_evidence_is_never_green() {
    let catalog = fixture_catalog_entry();
    let observation = |run_id, conclusion: &str| {
        Ok(CiLaneObservation {
            status: "completed".to_owned(),
            conclusion: Some(conclusion.to_owned()),
            run_id,
            run_url: format!("https://github.com/MuhDur/oraclemcp/actions/runs/{run_id}"),
            head_sha: "e004ebd5b5532a4b85984a62f8ad48a81aa3460c".to_owned(),
            completed_at: Some("2026-07-18T00:00:00Z".to_owned()),
        })
    };
    let health = ci_lane_health_from_observations(
        catalog.clone(),
        &[
            observation(4, "success"),
            observation(3, "success"),
            observation(2, "success"),
            observation(1, "cancelled"),
        ],
    );
    assert_eq!(health.streak_conclusion.as_deref(), Some("success"));
    assert_eq!(health.streak_count, 3);
    assert!(!health.streak_capped);
    assert_eq!(ci_lane_health_json(&health, false)["state"], "success");
    assert_eq!(
        ci_lane_health_json(&health, true)["state"],
        "unknown",
        "stale success cannot render green"
    );

    let missing_latest = ci_lane_health_from_observations(
        catalog.clone(),
        &[Err("job missing from latest completed run".to_owned())],
    );
    assert_eq!(
        ci_lane_health_json(&missing_latest, false)["state"],
        "unknown"
    );
    assert_eq!(missing_latest.streak_count, 0);

    let history_gap = ci_lane_health_from_observations(
        catalog,
        &[
            observation(4, "success"),
            Err("older job observation missing".to_owned()),
        ],
    );
    assert!(history_gap.source_error.is_some());
    assert_eq!(
        ci_lane_health_json(&history_gap, false)["state"],
        "unknown",
        "an unprovable streak cannot render as a green lane"
    );
}

/// Drives an async future on a dedicated test-only runtime. `block_on` is
/// allowed here because the concurrency lint scans production code only
/// (`#[cfg(test)]` items are skipped). Production drives the same future from
/// its dedicated CI-lane worker; neither path runs on an HTTP request thread.
fn drive<F: std::future::Future>(future: F) -> F::Output {
    let reactor =
        asupersync::runtime::reactor::create_reactor().expect("test fetch reactor builds");
    let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
        .with_reactor(reactor)
        .build()
        .expect("test fetch runtime builds");
    // block-on-boundary: test-only helper driving fetch_ci_lane_snapshot; the
    // production caller has its own marked background-worker boundary. This
    // marker predates E7 (oraclemcp-eng-program-bp8ia.6.7): the lint's
    // git_files() skip was path-based (/tests/ or tests.rs) and did not match
    // this tests_-prefixed src file (included into a #[cfg(test)] mod via
    // `include!()`, so it carries no #[cfg(test)] marker of its own), which
    // is why this helper needed explicit sanctioning to pass. E7 widened
    // git_files() to also skip tests_*.rs / *_tests.rs by filename, so this
    // whole file is now out of the production scan; the marker is kept as a
    // belt-and-suspenders documentation note in case that scoping ever
    // narrows again.
    runtime.block_on(async {
        let _cx = Cx::current().expect("block_on installs a current Cx");
        future.await
    })
}

/// Minimal single-shot HTTP/1.1 mock: accepts one connection, ignores the
/// request, and replies with `body` as `application/json`.
fn spawn_json_mock(body: &'static str) -> (u16, std::thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock GitHub server");
    let port = listener.local_addr().expect("mock server address").port();
    let handle = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept mock request");
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("set mock read timeout");
        let mut buf = [0_u8; 8 * 1024];
        let _ = stream.read(&mut buf);
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = stream.write_all(response.as_bytes());
    });
    (port, handle)
}

/// Client settings that mirror what the production poller configures
/// (bounded body, no redirects/retries/cookies) so the test proves the same
/// shape of client asupersync's HTTP/1 client would actually be built with.
fn ci_lane_test_client() -> asupersync::http::h1::http_client::HttpClient {
    asupersync::http::h1::http_client::HttpClient::builder()
        .no_redirects()
        .no_retries()
        .no_cookie_store()
        .request_timeout(Duration::from_secs(2))
        .max_body_size(CI_LANE_MAX_RESPONSE_BYTES)
        .build()
}

fn spawn_status_mock(status_line: &'static str) -> (u16, std::thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock GitHub server");
    let port = listener.local_addr().expect("mock server address").port();
    let handle = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept mock request");
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("set mock read timeout");
        let mut buf = [0_u8; 8 * 1024];
        let _ = stream.read(&mut buf);
        let response = format!("{status_line}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        let _ = stream.write_all(response.as_bytes());
    });
    (port, handle)
}

fn spawn_ci_lane_poll_mock() -> (u16, std::thread::JoinHandle<()>) {
    const RUNS_BODY: &str = r#"{"workflow_runs":[{
        "id": 42,
        "status": "completed",
        "conclusion": "failure",
        "html_url": "https://github.com/MuhDur/oraclemcp/actions/runs/42",
        "head_sha": "e004ebd5b5532a4b85984a62f8ad48a81aa3460c",
        "updated_at": "2026-07-20T00:00:00Z"
    }]}"#;
    const JOBS_BODY: &str = r#"{"jobs":[
        {
            "name": "scheduled alpha",
            "status": "completed",
            "conclusion": "success",
            "html_url": "https://github.com/MuhDur/oraclemcp/actions/runs/42/job/1",
            "completed_at": "2026-07-20T00:00:00Z"
        },
        {
            "name": "scheduled beta",
            "status": "completed",
            "conclusion": "failure",
            "html_url": "https://github.com/MuhDur/oraclemcp/actions/runs/42/job/2",
            "completed_at": "2026-07-20T00:00:00Z"
        }
    ]}"#;
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind CI poll mock");
    let port = listener.local_addr().expect("mock address").port();
    let handle = std::thread::spawn(move || {
        for _ in 0..2 {
            let (mut stream, _) = listener.accept().expect("accept poll request");
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .expect("set mock read timeout");
            let mut buf = [0_u8; 16 * 1024];
            let read = stream.read(&mut buf).expect("read mock request");
            let request = String::from_utf8_lossy(&buf[..read]);
            let body = if request.contains("/actions/runs/42/jobs?") {
                JOBS_BODY
            } else {
                assert!(request.contains("/actions/workflows/mock.yml/runs?"));
                RUNS_BODY
            };
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            stream
                .write_all(response.as_bytes())
                .expect("write mock response");
        }
    });
    (port, handle)
}

fn wait_for_snapshot(path: &Path) -> CiLaneSnapshot {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok(snapshot) = load_ci_lane_snapshot(path) {
            return snapshot;
        }
        assert!(
            Instant::now() < deadline,
            "poller did not deliver a snapshot"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn fetch_ci_lane_snapshot_is_genuinely_async_and_never_blocks_on_a_new_runtime() {
    // The lint that catches the reintroduced trap (`unsanctioned-block-on`)
    // scans production `.rs` files textually; this asserts the behavioral
    // side instead — that the fetch pipeline itself is a real `.await` chain
    // that correctly threads a mocked GitHub response end to end.
    const RUNS_BODY: &str = r#"{"workflow_runs":[{
        "id": 42,
        "status": "completed",
        "conclusion": "success",
        "html_url": "https://github.com/MuhDur/oraclemcp/actions/runs/42",
        "head_sha": "e004ebd5b5532a4b85984a62f8ad48a81aa3460c",
        "updated_at": "2026-07-18T00:00:00Z"
    }]}"#;
    let (port, handle) = spawn_json_mock(RUNS_BODY);
    let base_url = format!("http://127.0.0.1:{port}");
    let catalog = vec![fixture_catalog_entry()];

    let client = ci_lane_test_client();
    let snapshot = drive(async {
        let cx = Cx::current().expect("current Cx inside block_on");
        fetch_ci_lane_snapshot(&cx, &client, &base_url, &catalog).await
    });
    handle.join().expect("mock server thread joins");

    assert!(snapshot.errors.is_empty(), "errors: {:?}", snapshot.errors);
    assert_eq!(snapshot.lanes.len(), 1);
    assert_eq!(
        snapshot.lanes[0].streak_conclusion.as_deref(),
        Some("success")
    );
    assert_eq!(snapshot.lanes[0].catalog.check_name, catalog[0].check_name);
    assert_eq!(
        snapshot.lanes[0]
            .latest
            .as_ref()
            .expect("latest observation")
            .run_id,
        42
    );
}

#[test]
fn fetch_ci_lane_snapshot_never_upgrades_a_transport_failure_to_green() {
    let (port, handle) = spawn_status_mock("HTTP/1.1 503 Service Unavailable");
    let base_url = format!("http://127.0.0.1:{port}");
    let catalog = vec![fixture_catalog_entry()];

    let client = ci_lane_test_client();
    let snapshot = drive(async {
        let cx = Cx::current().expect("current Cx inside block_on");
        fetch_ci_lane_snapshot(&cx, &client, &base_url, &catalog).await
    });
    handle.join().expect("mock server thread joins");

    assert!(!snapshot.errors.is_empty());
    assert_eq!(snapshot.lanes.len(), 1);
    assert_eq!(
        ci_lane_health_json(&snapshot.lanes[0], false)["state"],
        "unknown"
    );
}

#[test]
fn production_poller_delivers_current_per_job_state_outside_the_request_path() {
    let catalog = vec![
        CiLaneCatalogEntry {
            check_name: "scheduled alpha".to_owned(),
            tier: "scheduled".to_owned(),
            workflow: "Mock".to_owned(),
            workflow_file: "mock.yml".to_owned(),
            job_id: "matrix".to_owned(),
            event: "schedule".to_owned(),
            path_filtered: false,
            whole_workflow: false,
        },
        CiLaneCatalogEntry {
            check_name: "scheduled beta".to_owned(),
            tier: "scheduled".to_owned(),
            workflow: "Mock".to_owned(),
            workflow_file: "mock.yml".to_owned(),
            job_id: "matrix".to_owned(),
            event: "schedule".to_owned(),
            path_filtered: false,
            whole_workflow: false,
        },
    ];
    let (port, mock) = spawn_ci_lane_poll_mock();
    let dir = dashboard_test_dir("ci-lane-production-poller");
    let path = dir.join("ci-lanes.json");
    let poller = CiLanePoller::start(
        path.clone(),
        format!("http://127.0.0.1:{port}"),
        catalog,
        Duration::from_secs(60),
    )
    .expect("production poller starts");
    let snapshot = wait_for_snapshot(&path);
    drop(poller);
    mock.join().expect("poll mock joins");

    assert!(snapshot.errors.is_empty(), "errors: {:?}", snapshot.errors);
    assert_eq!(snapshot.lanes.len(), 2);
    assert_eq!(
        ci_lane_health_json(&snapshot.lanes[0], false)["state"],
        "success"
    );
    assert_eq!(
        ci_lane_health_json(&snapshot.lanes[1], false)["state"],
        "not_green"
    );
}

#[test]
fn production_poller_persists_unknown_when_github_is_unavailable() {
    let catalog = vec![fixture_catalog_entry()];
    let (port, mock) = spawn_status_mock("HTTP/1.1 503 Service Unavailable");
    let dir = dashboard_test_dir("ci-lane-production-poller-failure");
    let path = dir.join("ci-lanes.json");
    let poller = CiLanePoller::start(
        path.clone(),
        format!("http://127.0.0.1:{port}"),
        catalog,
        Duration::from_secs(60),
    )
    .expect("production poller starts");
    let snapshot = wait_for_snapshot(&path);
    drop(poller);
    mock.join().expect("poll mock joins");

    assert!(!snapshot.errors.is_empty());
    assert_eq!(snapshot.lanes.len(), 1);
    assert_eq!(
        ci_lane_health_json(&snapshot.lanes[0], false)["state"],
        "unknown"
    );
}

#[test]
fn ci_lane_snapshot_round_trips_through_durable_storage() {
    let dir = dashboard_test_dir("ci-lanes-storage");
    let path = dir.join("ci-lanes-snapshot.json");
    let catalog = fixture_catalog_entry();
    let health = ci_lane_health_from_observations(
        catalog,
        &[Ok(CiLaneObservation {
            status: "completed".to_owned(),
            conclusion: Some("success".to_owned()),
            run_id: 7,
            run_url: "https://github.com/MuhDur/oraclemcp/actions/runs/7".to_owned(),
            head_sha: "e004ebd5b5532a4b85984a62f8ad48a81aa3460c".to_owned(),
            completed_at: Some("2026-07-18T00:00:00Z".to_owned()),
        })],
    );
    let snapshot = CiLaneSnapshot::new(vec![health], Vec::new());

    write_ci_lane_snapshot(&path, &snapshot).expect("snapshot writes");
    let reloaded = load_ci_lane_snapshot(&path).expect("snapshot reads back");
    assert_eq!(reloaded.schema, snapshot.schema);
    assert_eq!(reloaded.refreshed_at_unix, snapshot.refreshed_at_unix);
    assert_eq!(reloaded.lanes.len(), 1);
    assert_eq!(
        reloaded.lanes[0].catalog.check_name,
        snapshot.lanes[0].catalog.check_name
    );
    assert_eq!(
        reloaded.lanes[0].streak_count,
        snapshot.lanes[0].streak_count
    );
}

#[test]
fn load_ci_lane_snapshot_fails_closed_on_a_missing_or_corrupt_file() {
    let dir = dashboard_test_dir("ci-lanes-corrupt");
    let missing = dir.join("does-not-exist.json");
    assert!(load_ci_lane_snapshot(&missing).is_err());

    let corrupt = dir.join("corrupt.json");
    std::fs::write(&corrupt, b"not json").expect("write corrupt fixture");
    assert!(load_ci_lane_snapshot(&corrupt).is_err());

    let wrong_schema = dir.join("wrong-schema.json");
    std::fs::write(
        &wrong_schema,
        br#"{"schema":"other/v1","refreshed_at_unix":1,"lanes":[],"errors":[]}"#,
    )
    .expect("write wrong-schema fixture");
    assert!(load_ci_lane_snapshot(&wrong_schema).is_err());
}

#[cfg(unix)]
#[test]
fn load_ci_lane_snapshot_refuses_a_fifo_without_blocking_or_leaking_its_path() {
    use std::sync::mpsc;
    use std::time::Duration;

    let dir = dashboard_test_dir("ci-lanes-fifo");
    let fifo = dir.join("customer-tenant-ci-lanes.fifo");
    let status = std::process::Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .expect("mkfifo starts");
    assert!(status.success(), "mkfifo must create the FIFO fixture");

    let (sender, receiver) = mpsc::channel();
    let read_path = fifo.clone();
    let reader = std::thread::spawn(move || {
        sender
            .send(load_ci_lane_snapshot(&read_path))
            .expect("result receiver remains alive");
    });
    let result = match receiver.recv_timeout(Duration::from_secs(2)) {
        Ok(result) => result,
        Err(mpsc::RecvTimeoutError::Timeout) => {
            // Release the legacy blocking reader before failing the test, so a
            // regression cannot strand a test thread and the suite remains
            // diagnostic instead of hanging.
            let writer = std::fs::OpenOptions::new()
                .write(true)
                .open(&fifo)
                .expect("release blocked FIFO reader");
            drop(writer);
            reader.join().expect("released reader joins");
            panic!("configured FIFO must not block a CI-lane operator read");
        }
        Err(mpsc::RecvTimeoutError::Disconnected) => panic!("FIFO reader disconnected"),
    };
    reader.join().expect("nonblocking reader joins");
    let error = result.expect_err("FIFO must be rejected");
    assert!(error.contains("not a regular file"));
    assert!(!error.contains("customer-tenant-ci-lanes"));
}

#[cfg(unix)]
#[test]
fn load_ci_lane_snapshot_refuses_a_symlink_without_leaking_its_path() {
    use std::os::unix::fs::symlink;

    let dir = dashboard_test_dir("ci-lanes-symlink");
    let target = dir.join("valid-snapshot.json");
    std::fs::write(
        &target,
        br#"{\"schema\":\"ci-lane-snapshot/v1\",\"refreshed_at_unix\":1,\"lanes\":[],\"errors\":[]}"#,
    )
    .expect("write valid snapshot");
    let linked = dir.join("customer-tenant-ci-lanes-link.json");
    symlink(&target, &linked).expect("create snapshot symlink");

    let error = load_ci_lane_snapshot(&linked).expect_err("symlink must be rejected");
    assert!(error.contains("not a regular file"));
    assert!(!error.contains("customer-tenant-ci-lanes"));
}

#[cfg(unix)]
#[test]
fn load_ci_lane_snapshot_refuses_a_regular_file_replacement_after_open() {
    let dir = dashboard_test_dir("ci-lanes-regular-swap");
    let configured = dir.join("customer-tenant-ci-lanes.json");
    let replacement = dir.join("replacement.json");
    let snapshot =
        br#"{"schema":"ci-lane-snapshot/v1","refreshed_at_unix":1,"lanes":[],"errors":[]}"#;
    std::fs::write(&configured, snapshot).expect("write configured snapshot");
    std::fs::write(&replacement, snapshot).expect("write replacement snapshot");

    let moved_configured = configured.clone();
    let moved_replacement = replacement.clone();
    super::ci_lanes::set_ci_lane_snapshot_open_hook(move || {
        std::fs::rename(&moved_replacement, &moved_configured)
            .expect("atomically replace the configured regular file");
    });

    let error = load_ci_lane_snapshot(&configured)
        .expect_err("a regular-file replacement after open must fail closed");
    assert_eq!(error, "configured CI lane snapshot changed while opening");
    assert!(
        !error.contains("customer-tenant-ci-lanes"),
        "the unavailable diagnostic must not reveal the configured path"
    );
}

#[cfg(unix)]
#[test]
fn load_ci_lane_snapshot_refuses_a_regular_file_replacement_before_open() {
    let dir = dashboard_test_dir("ci-lanes-pre-open-regular-swap");
    let configured = dir.join("customer-tenant-ci-lanes.json");
    let replacement = dir.join("replacement.json");
    let snapshot =
        br#"{"schema":"ci-lane-snapshot/v1","refreshed_at_unix":1,"lanes":[],"errors":[]}"#;
    std::fs::write(&configured, snapshot).expect("write inspected snapshot A");
    std::fs::write(&replacement, snapshot).expect("write replacement snapshot B");

    let moved_configured = configured.clone();
    let moved_replacement = replacement.clone();
    super::ci_lanes::set_ci_lane_snapshot_inspect_hook(move || {
        std::fs::rename(&moved_replacement, &moved_configured)
            .expect("atomically replace A with B before the descriptor open");
    });

    let error = load_ci_lane_snapshot(&configured)
        .expect_err("a regular-file replacement before open must fail closed");
    assert_eq!(error, "configured CI lane snapshot changed while opening");
    assert!(
        !error.contains("customer-tenant-ci-lanes"),
        "the unavailable diagnostic must not reveal the configured path"
    );
}

#[test]
fn operator_ci_lanes_route_is_unavailable_without_a_configured_snapshot() {
    let (auditor, _sink) = operator_auditor();
    let cfg = HttpTransportConfig {
        operator_auditor: Some(auditor),
        ..Default::default()
    };
    let response = handle_http_request(
        &test_server(),
        &cfg,
        HttpRequest::new(
            "GET",
            "/operator/v1/ci-lanes",
            [("host", "127.0.0.1"), ("accept", "application/json")],
            Vec::new(),
        )
        .with_peer_loopback(true),
    );
    assert_eq!(response.status, 200);
    let body = response_json(&response);
    assert_eq!(body["data"]["source"], serde_json::json!("unavailable"));
    assert_eq!(body["data"]["refresh_state"], serde_json::json!("failed"));
    assert_eq!(body["data"]["freshness"], serde_json::json!("unavailable"));
    assert_eq!(
        body["data"]["summary"]["posture"],
        serde_json::json!("unknown")
    );
    assert!(
        body["data"]["lanes"]
            .as_array()
            .expect("lanes array")
            .iter()
            .all(|lane| lane["state"] == "unknown"),
        "an unconfigured snapshot must never render a green lane"
    );
}

#[test]
fn operator_ci_lanes_route_serves_a_fresh_configured_snapshot() {
    let raw = include_str!("../../../../docs/ci_taxonomy.json");
    let catalog = parse_ci_lane_catalog(raw).expect("lane catalog parses");
    let watched = catalog
        .first()
        .expect("catalog has at least one lane")
        .clone();
    let watched_check_name = watched.check_name.clone();
    let health = ci_lane_health_from_observations(
        watched,
        &[Ok(CiLaneObservation {
            status: "completed".to_owned(),
            conclusion: Some("success".to_owned()),
            run_id: 99,
            run_url: "https://github.com/MuhDur/oraclemcp/actions/runs/99".to_owned(),
            head_sha: "e004ebd5b5532a4b85984a62f8ad48a81aa3460c".to_owned(),
            completed_at: Some("2026-07-18T00:00:00Z".to_owned()),
        })],
    );
    let snapshot = CiLaneSnapshot::new(vec![health], Vec::new());
    let dir = dashboard_test_dir("ci-lanes-route");
    let path = dir.join("ci-lanes-snapshot.json");
    write_ci_lane_snapshot(&path, &snapshot).expect("snapshot writes");

    let (auditor, _sink) = operator_auditor();
    let cfg = HttpTransportConfig {
        operator_auditor: Some(auditor),
        ci_lane_snapshot_path: Some(path),
        ..Default::default()
    };
    let response = handle_http_request(
        &test_server(),
        &cfg,
        HttpRequest::new(
            "GET",
            "/operator/v1/ci-lanes",
            [("host", "127.0.0.1"), ("accept", "application/json")],
            Vec::new(),
        )
        .with_peer_loopback(true),
    );
    assert_eq!(response.status, 200);
    let body = response_json(&response);
    assert_eq!(body["data"]["source"], serde_json::json!("github_actions"));
    assert_eq!(body["data"]["refresh_state"], serde_json::json!("ready"));
    assert_eq!(body["data"]["freshness"], serde_json::json!("fresh"));
    let lanes = body["data"]["lanes"].as_array().expect("lanes array");
    assert_eq!(lanes.len(), catalog.len());
    let watched_lane = lanes
        .iter()
        .find(|lane| lane["check_name"] == serde_json::json!(watched_check_name))
        .expect("watched lane is present");
    assert_eq!(watched_lane["state"], serde_json::json!("success"));
    let unwatched_count = lanes
        .iter()
        .filter(|lane| lane["check_name"] != serde_json::json!(watched_check_name))
        .count();
    assert_eq!(
        lanes
            .iter()
            .filter(
                |lane| lane["check_name"] != serde_json::json!(watched_check_name)
                    && lane["state"] == "unknown"
            )
            .count(),
        unwatched_count,
        "lanes absent from the stored snapshot must render unknown, never green"
    );
}

#[test]
fn crate_local_ci_taxonomy_matches_repo_root() {
    // `ci_lanes.rs` embeds a crate-local copy of `docs/ci_taxonomy.json` (not
    // the repo-root file directly) so `cargo package`'s tarball is
    // self-contained -- see the comment on `CI_LANE_TAXONOMY`. This must stay
    // byte-identical to the repo-root original, exactly like
    // `embedded_installers_match_repo_root` in crates/oraclemcp/main_tests.rs.
    // Skips when the repo-root file is absent (e.g. inside a published crate).
    let embedded = include_str!("../../ci_taxonomy.json");
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("docs")
        .join("ci_taxonomy.json");
    let Ok(original) = std::fs::read_to_string(&root) else {
        return;
    };
    assert_eq!(
        embedded, original,
        "crates/oraclemcp-core/ci_taxonomy.json drifted from docs/ci_taxonomy.json; \
         they must stay byte-identical (copy the repo-root file into the crate)"
    );
}
