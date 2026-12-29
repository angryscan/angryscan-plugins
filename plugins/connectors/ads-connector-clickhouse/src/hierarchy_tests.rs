use std::sync::{Arc, Mutex};

use ads_connector_common::runtime::{DEFAULT_WORKER_THREADS, PluginTokioRuntime};
use ads_plugin_sdk::error::{ADS_ERR_CANCELLED, ADS_ERR_CURSOR_INVALID, ADS_ERR_INVALID_ARGUMENT};
use ads_plugin_sdk::traits::{ConnectorDiscoverContext, ConnectorOpenMode, ConnectorPlugin as _};
use ads_plugin_sdk::{ConnectorChildKind, ConnectorHasChildrenHint, ConnectorListRequest};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use crate::ClickHouseConnector;
use crate::client::ClickHouseClient;
use crate::config::ClickHouseConfig;
use crate::sql_gen::{build_discover_tables_query, build_list_databases_query};

fn make_test_plugin(cfg_json: &[u8]) -> ClickHouseConnector {
    let cfg = ClickHouseConfig::from_json(cfg_json).expect("cfg");
    let client = ClickHouseClient::new(&cfg).expect("client");
    let runtime =
        Arc::new(PluginTokioRuntime::new("ch-hier-test", DEFAULT_WORKER_THREADS).expect("rt"));
    ClickHouseConnector {
        config: cfg,
        client,
        runtime,
    }
}

#[derive(Debug, Clone)]
struct RecordedHttp {
    path_and_query: String,
    body: String,
}

fn spawn_mock_ch_server<F>(
    rt: &PluginTokioRuntime,
    handler: F,
) -> (u16, Arc<Mutex<Vec<RecordedHttp>>>)
where
    F: Fn(&RecordedHttp) -> (u16, String) + Send + Sync + 'static,
{
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let recorded_clone = Arc::clone(&recorded);
    let handler = Arc::new(handler);

    let port = rt.block_on(async move {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let port = listener.local_addr().expect("local_addr").port();

        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let rec = Arc::clone(&recorded_clone);
                let h = Arc::clone(&handler);
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut chunk = [0_u8; 4096];
                    let header_end;
                    loop {
                        let n = match stream.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => n,
                        };
                        buf.extend_from_slice(&chunk[..n]);
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            header_end = pos + 4;
                            break;
                        }
                    }
                    let header_str = String::from_utf8_lossy(&buf[..header_end]).into_owned();
                    let content_length = header_str
                        .lines()
                        .find_map(|line| {
                            let (k, v) = line.split_once(':')?;
                            k.eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    while buf.len() < header_end + content_length {
                        let n = match stream.read(&mut chunk).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => n,
                        };
                        buf.extend_from_slice(&chunk[..n]);
                    }
                    let first_line = header_str.lines().next().unwrap_or("");
                    let path_and_query = first_line
                        .split_whitespace()
                        .nth(1)
                        .unwrap_or("/")
                        .to_owned();
                    let body = String::from_utf8_lossy(
                        &buf[header_end..(header_end + content_length).min(buf.len())],
                    )
                    .into_owned();
                    let req = RecordedHttp {
                        path_and_query,
                        body,
                    };
                    rec.lock().expect("lock").push(req.clone());
                    let (status, resp_body) = h(&req);
                    let status_text = if status == 200 { "OK" } else { "Error" };
                    let resp = format!(
                        "HTTP/1.1 {status} {status_text}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                        resp_body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                });
            }
        });

        port
    });

    (port, recorded)
}

#[test]
fn pre_network_validation_for_list_children() {
    let plugin = make_test_plugin(
        br#"{"host":"192.0.2.1","port":8123,"databases":["analytics","billing"]}"#,
    );

    // Cancelled -> ADS_ERR_CANCELLED (0 network calls)
    assert_eq!(
        plugin
            .list_children_with_cancel(
                &ConnectorListRequest {
                    parent_key: None,
                    prefix_filter: None,
                    cursor: None,
                    page_size: 10,
                },
                || true,
            )
            .expect_err("cancelled")
            .status(),
        ADS_ERR_CANCELLED
    );

    // page_size > 1000 -> ADS_ERR_INVALID_ARGUMENT
    assert_eq!(
        plugin
            .list_children_with_cancel(
                &ConnectorListRequest {
                    parent_key: None,
                    prefix_filter: None,
                    cursor: None,
                    page_size: 1001,
                },
                || false,
            )
            .expect_err("page_size > 1000")
            .status(),
        ADS_ERR_INVALID_ARGUMENT
    );

    // Corrupted cursor -> ADS_ERR_CURSOR_INVALID
    assert_eq!(
        plugin
            .list_children_with_cancel(
                &ConnectorListRequest {
                    parent_key: None,
                    prefix_filter: None,
                    cursor: Some("corrupted-cursor"),
                    page_size: 10,
                },
                || false,
            )
            .expect_err("bad cursor")
            .status(),
        ADS_ERR_CURSOR_INVALID
    );

    let bad_parent_keys = [
        "../finance",
        r"..\finance",
        "%2e%2e/x",
        "https://evil.host/x",
        r#" {"database":"analytics"}"#,
        "{\"database\":\"analytics\u{0000}\"}",
        r#"{"database":"analytics","endpoint":"http://evil"}"#,
        r#"{"database":"analytics","host":"evil"}"#,
        r#"{"database":"analytics","password":"pw"}"#,
        r#"{"database":"analytics","secret":"s"}"#,
        r#"{"database":"system"}"#,
        r#"{"database":"information_schema"}"#,
        r#"{"database":"INFORMATION_SCHEMA"}"#,
        r#"{"database":"other_db"}"#,
        r#"{"database":""}"#,
        r#"{"database":null}"#,
        r#"{"database":"analytics","extra":1}"#,
        r#"{"database":"analytics","table":"users"}"#,
        "hr'; DROP TABLE x; --",
    ];
    for bad in bad_parent_keys {
        assert_eq!(
            plugin
                .list_children_with_cancel(
                    &ConnectorListRequest {
                        parent_key: Some(bad),
                        prefix_filter: None,
                        cursor: None,
                        page_size: 10,
                    },
                    || false,
                )
                .expect_err(&format!("parent_key should fail: {bad:?}"))
                .status(),
            ADS_ERR_INVALID_ARGUMENT,
            "parent_key={bad:?}"
        );
    }
}

#[test]
fn pre_network_validation_for_discover_v2_and_open() {
    let plugin = make_test_plugin(
        br#"{"host":"192.0.2.1","port":8123,"databases":["analytics","billing"]}"#,
    );

    // discover_v2 cancellation
    let empty_ctx = ConnectorDiscoverContext {
        max_file_size_bytes: 0,
        include_globs_json: None,
        exclude_globs_json: None,
        read_plan_kind: 0,
        selected_roots: Vec::new(),
    };
    assert_eq!(
        plugin
            .prepare_discover_v2(&empty_ctx, || true)
            .expect_err("discover cancelled")
            .status(),
        ADS_ERR_CANCELLED
    );

    // discover_v2 invalid selected_roots
    let bad_roots = [
        "../finance",
        r"..\finance",
        "%2e%2e/x",
        "https://evil.host/x",
        r#" {"database":"analytics"}"#,
        "{\"database\":\"analytics\u{0000}\"}",
        r#"{"database":"analytics","endpoint":"http://evil"}"#,
        r#"{"database":"analytics","host":"evil"}"#,
        r#"{"database":"analytics","password":"pw"}"#,
        r#"{"database":"analytics","secret":"s"}"#,
        r#"{"database":"system"}"#,
        r#"{"database":"system","table":"tables"}"#,
        r#"{"database":"information_schema"}"#,
        r#"{"database":"INFORMATION_SCHEMA"}"#,
        r#"{"database":"other_db"}"#,
        r#"{"database":"other_db","table":"users"}"#,
        r#"{"database":"analytics","table":""}"#,
        r#"{"database":"analytics","table":null}"#,
        r#"{"table":"users"}"#,
        r"{}",
        r#"{"database":"analytics","extra":1}"#,
        "hr'; DROP TABLE x; --",
    ];
    for bad in bad_roots {
        let ctx = ConnectorDiscoverContext {
            max_file_size_bytes: 0,
            include_globs_json: None,
            exclude_globs_json: None,
            read_plan_kind: 0,
            selected_roots: vec![bad.to_owned()],
        };
        assert_eq!(
            plugin
                .prepare_discover_v2(&ctx, || false)
                .expect_err(&format!("selected_root should fail: {bad:?}"))
                .status(),
            ADS_ERR_INVALID_ARGUMENT,
            "selected_root={bad:?}"
        );
    }

    // open_object consistency: reject system DBs, out-of-scope DBs, malformed keys
    for bad_open in [
        r#"{"database":"system","table":"tables"}"#,
        r#"{"database":"information_schema","table":"tables"}"#,
        r#"{"database":"other_db","table":"users"}"#,
        r#" {"database":"analytics","table":"users"}"#,
        r#"{"database":"analytics","table":"users","extra":1}"#,
        r#"{"database":"analytics","table":""}"#,
        "not-json",
    ] {
        assert_eq!(
            plugin
                .open_object(bad_open, ConnectorOpenMode::RecordStream)
                .expect_err(&format!("open_object should fail: {bad_open:?}"))
                .status(),
            ADS_ERR_INVALID_ARGUMENT,
            "open_key={bad_open:?}"
        );
    }
}

#[test]
fn reveal_and_catalog_helpers_enforce_database_boundaries() {
    let plugin = make_test_plugin(
        br#"{"host":"192.0.2.1","port":8123,"databases":["analytics","billing"]}"#,
    );

    // reveal_bytes rejects system DBs and out-of-scope DBs before any HTTP call
    for bad_db in ["system", "information_schema", "other_db"] {
        let segs = vec![ads_types::LocatorSegment::DbRecord {
            schema: Some(bad_db.to_owned()),
            table: String::from("users"),
            row_locator: String::from(r#"{"id":1}"#),
            column: String::from("email"),
            byte_range: None,
        }];
        let seg_json = serde_json::to_vec(&segs).expect("json");
        assert_eq!(
            plugin
                .reveal_bytes(&seg_json)
                .expect_err(&format!("reveal should fail for db={bad_db:?}"))
                .status(),
            ADS_ERR_INVALID_ARGUMENT
        );
    }

    // Defense-in-depth: build_table_child_entries and filter_discovered_tables drop system/out-of-scope DBs
    let filter =
        ads_connector_common::filter::PathGlobFilter::compile::<&str>(&[], &[]).expect("filter");
    let raw_tables = vec![
        crate::client::DiscoveredTable {
            database: String::from("analytics"),
            table: String::from("events"),
            total_bytes: Some(10),
        },
        crate::client::DiscoveredTable {
            database: String::from("system"),
            table: String::from("tables"),
            total_bytes: Some(10),
        },
        crate::client::DiscoveredTable {
            database: String::from("other_db"),
            table: String::from("secret"),
            total_bytes: Some(10),
        },
    ];
    let child_entries =
        crate::build_table_child_entries(&plugin.config, raw_tables.clone(), &filter)
            .expect("child entries");
    assert_eq!(child_entries.len(), 1);
    assert_eq!(child_entries[0].display_name, "events");
    let filtered_tables =
        crate::filter_discovered_tables(&plugin.config, raw_tables, &filter, None);
    assert_eq!(filtered_tables.len(), 1);
    assert_eq!(filtered_tables[0].table, "events");
}

#[test]
fn catalog_queries_never_use_count_star_and_escape_literals() {
    let db_q_all = build_list_databases_query(&[]).expect("db_q_all");
    let db_q_scoped =
        build_list_databases_query(&[String::from("analytics"), String::from("a'b\\c")])
            .expect("db_q_scoped");
    let tbl_q = build_discover_tables_query(&[String::from("analytics")]).expect("tbl_q");
    for sql in [db_q_all.as_str(), db_q_scoped.as_str(), tbl_q.as_str()] {
        assert!(
            !sql.to_ascii_uppercase().contains("COUNT("),
            "catalog SQL must not use COUNT(*): {sql}"
        );
        assert!(sql.contains("NOT IN ('system', 'information_schema', 'INFORMATION_SCHEMA')"));
    }
    assert!(db_q_scoped.contains(r"AND name IN ('analytics', 'a\'b\\c')"));
}

#[test]
#[allow(clippy::too_many_lines)]
fn mock_http_end_to_end_list_children_and_discover_v2_selected_roots() {
    let server_rt =
        PluginTokioRuntime::new("ch-hier-srv", DEFAULT_WORKER_THREADS).expect("server rt");
    let (port, recorded) = spawn_mock_ch_server(&server_rt, |req| {
        if !req.path_and_query.contains("readonly=1") {
            return (400, String::from("missing readonly=1"));
        }
        if req.body.contains("FROM system.databases") {
            return (
                200,
                String::from("[\"analytics\"]\n[\"billing\"]\n[\"crm\"]\n"),
            );
        }
        if req.body.contains("FROM system.tables") {
            if req.body.contains("AND database IN ('analytics')") {
                return (
                    200,
                    String::from(
                        "[\"analytics\",\"events_a\",100]\n\
                         [\"analytics\",\"events_b\",200]\n\
                         [\"analytics\",\"events_c\",300]\n\
                         [\"analytics\",\"audit_tmp\",50]\n\
                         [\"analytics\",\"users\",400]\n",
                    ),
                );
            }
            if req
                .body
                .contains("AND database IN ('analytics', 'billing')")
            {
                return (
                    200,
                    String::from(
                        "[\"analytics\",\"events_a\",100]\n\
                         [\"analytics\",\"events_a\",100]\n\
                         [\"analytics\",\"users\",400]\n\
                         [\"billing\",\"invoices\",500]\n\
                         [\"billing\",\"payments\",600]\n",
                    ),
                );
            }
            return (
                200,
                String::from(
                    "[\"analytics\",\"events_a\",100]\n\
                     [\"billing\",\"invoices\",500]\n\
                     [\"crm\",\"leads\",700]\n",
                ),
            );
        }
        (404, String::from("unexpected query"))
    });

    let cfg_json = serde_json::json!({
        "host": "127.0.0.1",
        "port": port,
        "exclude_tables": ["*.*_tmp"]
    });
    let plugin = make_test_plugin(cfg_json.to_string().as_bytes());

    // 1. Root level list_children -> Databases with pagination
    let db_page1 = plugin
        .list_children_with_cancel(
            &ConnectorListRequest {
                parent_key: None,
                prefix_filter: None,
                cursor: None,
                page_size: 2,
            },
            || false,
        )
        .expect("db page1");
    assert_eq!(db_page1.entries.len(), 2);
    assert_eq!(db_page1.entries[0].display_name, "analytics");
    assert_eq!(
        db_page1.entries[0].opaque_key,
        r#"{"database":"analytics"}"#
    );
    assert_eq!(db_page1.entries[0].kind, ConnectorChildKind::Database);
    assert_eq!(
        db_page1.entries[0].has_children_hint,
        ConnectorHasChildrenHint::True
    );
    assert!(db_page1.entries[0].item_count_hint.is_none());
    assert!(db_page1.entries[0].size_bytes.is_none());
    assert_eq!(db_page1.entries[1].display_name, "billing");
    assert!(db_page1.truncated);
    let db_cursor = db_page1.next_cursor.expect("db cursor");

    let db_page2 = plugin
        .list_children_with_cancel(
            &ConnectorListRequest {
                parent_key: None,
                prefix_filter: None,
                cursor: Some(&db_cursor),
                page_size: 2,
            },
            || false,
        )
        .expect("db page2");
    assert_eq!(db_page2.entries.len(), 1);
    assert_eq!(db_page2.entries[0].display_name, "crm");
    assert!(!db_page2.truncated);
    assert!(db_page2.next_cursor.is_none());

    // 2. Child level list_children (Database -> Table) with prefix_filter & pagination
    let tbl_page1 = plugin
        .list_children_with_cancel(
            &ConnectorListRequest {
                parent_key: Some(r#"{"database":"analytics"}"#),
                prefix_filter: Some("events_"),
                cursor: None,
                page_size: 2,
            },
            || false,
        )
        .expect("tbl page1");
    assert_eq!(tbl_page1.entries.len(), 2);
    assert_eq!(tbl_page1.entries[0].display_name, "events_a");
    assert_eq!(
        tbl_page1.entries[0].opaque_key,
        r#"{"database":"analytics","table":"events_a"}"#
    );
    assert_eq!(tbl_page1.entries[0].kind, ConnectorChildKind::Table);
    assert_eq!(
        tbl_page1.entries[0].has_children_hint,
        ConnectorHasChildrenHint::False
    );
    assert_eq!(tbl_page1.entries[0].size_bytes, Some(100));
    assert_eq!(tbl_page1.entries[1].display_name, "events_b");
    assert!(tbl_page1.truncated);
    let tbl_cursor = tbl_page1.next_cursor.expect("tbl cursor");

    // Cursor bound to different parent_key -> ADS_ERR_CURSOR_INVALID without HTTP call
    let req_count_before = recorded.lock().expect("lock").len();
    assert_eq!(
        plugin
            .list_children_with_cancel(
                &ConnectorListRequest {
                    parent_key: Some(r#"{"database":"billing"}"#),
                    prefix_filter: Some("events_"),
                    cursor: Some(&tbl_cursor),
                    page_size: 2,
                },
                || false,
            )
            .expect_err("cursor mismatch")
            .status(),
        ADS_ERR_CURSOR_INVALID
    );
    assert_eq!(recorded.lock().expect("lock").len(), req_count_before);

    let tbl_page2 = plugin
        .list_children_with_cancel(
            &ConnectorListRequest {
                parent_key: Some(r#"{"database":"analytics"}"#),
                prefix_filter: Some("events_"),
                cursor: Some(&tbl_cursor),
                page_size: 2,
            },
            || false,
        )
        .expect("tbl page2");
    assert_eq!(tbl_page2.entries.len(), 1);
    assert_eq!(tbl_page2.entries[0].display_name, "events_c");
    assert!(!tbl_page2.truncated);

    // 3. discover_v2 with selected_roots: whole db "analytics" + exact table "billing.invoices"
    let ctx = ConnectorDiscoverContext {
        max_file_size_bytes: 0,
        include_globs_json: None,
        exclude_globs_json: None,
        read_plan_kind: 0,
        selected_roots: vec![
            String::from(r#"{"database":"analytics"}"#),
            String::from(r#"{"database":"analytics","table":"events_a"}"#),
            String::from(r#"{"database":"billing","table":"invoices"}"#),
        ],
    };
    let (filter, selection) = plugin
        .prepare_discover_v2(&ctx, || false)
        .expect("prepare_discover_v2");
    let discovered = plugin
        .discover_filtered_tables(&filter, selection.as_ref(), || false)
        .expect("discover_filtered_tables");
    let qualified: Vec<String> = discovered
        .iter()
        .map(|t| format!("{}.{}", t.database, t.table))
        .collect();
    assert_eq!(
        qualified,
        vec![
            String::from("analytics.events_a"),
            String::from("analytics.users"),
            String::from("billing.invoices"),
        ]
    );

    // Verify SQL pushdown pruned `crm` and never used COUNT(*)
    let reqs = recorded.lock().expect("lock");
    let last_sql = &reqs.last().expect("last req").body;
    assert!(
        last_sql.contains("AND database IN ('analytics', 'billing')"),
        "expected pruned database IN clause, got: {last_sql}"
    );
    for r in reqs.iter() {
        assert!(!r.body.to_ascii_uppercase().contains("COUNT("));
    }
    drop(reqs);
    drop(server_rt);
}
