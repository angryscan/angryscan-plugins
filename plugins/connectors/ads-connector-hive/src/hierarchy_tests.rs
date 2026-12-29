use std::sync::Arc;

use ads_connector_common::filter::PathGlobFilter;
use ads_connector_common::hierarchy::paginate_entries_with_cancel;
use ads_connector_common::runtime::{DEFAULT_WORKER_THREADS, PluginTokioRuntime};
use ads_plugin_sdk::error::{ADS_ERR_CANCELLED, ADS_ERR_CURSOR_INVALID, ADS_ERR_INVALID_ARGUMENT};
use ads_plugin_sdk::traits::{ConnectorDiscoverContext, ConnectorOpenMode, ConnectorPlugin as _};
use ads_plugin_sdk::{ConnectorChildKind, ConnectorHasChildrenHint, ConnectorListRequest};

use crate::config::{HiveConfig, HiveRootSelection};
use crate::tcliservice::DiscoveredHiveTable;
use crate::{HiveConnector, build_table_child_entries, filter_discovered_tables};

fn make_test_plugin(cfg_json: &[u8]) -> HiveConnector {
    let cfg = HiveConfig::from_json(cfg_json).expect("cfg");
    let runtime =
        Arc::new(PluginTokioRuntime::new("hive-hier-test", DEFAULT_WORKER_THREADS).expect("rt"));
    HiveConnector {
        config: cfg,
        runtime,
    }
}

#[test]
fn pre_network_validation_for_list_children() {
    let plugin =
        make_test_plugin(br#"{"host":"192.0.2.1","port":10000,"database":"dw","username":"ro"}"#);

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
        r#" {"database":"dw"}"#,
        "{\"database\":\"dw\u{0000}\"}",
        r#"{"database":"dw","endpoint":"http://evil"}"#,
        r#"{"database":"dw","host":"evil"}"#,
        r#"{"database":"dw","password":"pw"}"#,
        r#"{"database":"dw","secret":"s"}"#,
        r#"{"database":"other"}"#,
        r#"{"database":"system"}"#,
        r#"{"database":null}"#,
        r#"{"database":"dw","extra":1}"#,
        r#"{"table":"orders"}"#,
        r#"{"database":"dw","table":"orders"}"#,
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

    assert!(
        plugin
            .config
            .parse_parent_key(Some(r#"{"database":"dw"}"#))
            .is_ok()
    );
}

#[test]
fn pre_network_validation_for_discover_v2_and_open() {
    let plugin =
        make_test_plugin(br#"{"host":"192.0.2.1","port":10000,"database":"dw","username":"ro"}"#);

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

    let bad_roots = [
        "../finance",
        r"..\finance",
        "%2e%2e/x",
        "https://evil.host/x",
        r#" {"table":"orders"}"#,
        "{\"table\":\"orders\u{0000}\"}",
        r#"{"table":"orders","endpoint":"http://evil"}"#,
        r#"{"table":"orders","host":"evil"}"#,
        r#"{"table":"orders","password":"pw"}"#,
        r#"{"table":"orders","secret":"s"}"#,
        r#"{"database":"other","table":"orders"}"#,
        r#"{"database":"other"}"#,
        r#"{"database":"system"}"#,
        r#"{"database":null,"table":"orders"}"#,
        r#"{"database":"dw","table":null}"#,
        r#"{"table":""}"#,
        r"{}",
        r#"{"table":"orders","extra":1}"#,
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

    // open_object consistency: reject other databases & malformed keys
    for bad_open in [
        r#"{"database":"other","table":"orders"}"#,
        r#"{"database":"system","table":"orders"}"#,
        r#" {"database":"dw","table":"orders"}"#,
        r#"{"database":"dw","table":"orders","extra":1}"#,
        r#"{"database":"dw","table":""}"#,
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

    // reveal_bytes rejects out-of-scope / system databases before connecting
    for bad_db in ["other", "system"] {
        let segs = vec![ads_types::LocatorSegment::DbRecord {
            schema: Some(bad_db.to_owned()),
            table: String::from("orders"),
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
}

#[test]
fn selected_roots_subsumption_pruning_and_deduplication() {
    let cfg = HiveConfig::from_json(br#"{"host":"192.0.2.1","database":"dw","username":"ro"}"#)
        .expect("cfg");

    let sel_tables = cfg
        .parse_selected_roots(&[
            String::from(r#"{"table":"orders"}"#),
            String::from(r#"{"database":"dw","table":"orders"}"#),
            String::from(r#"{"table":"customers"}"#),
        ])
        .expect("valid table roots");
    assert!(matches!(sel_tables, HiveRootSelection::Tables(ref s) if s.len() == 2));

    let filter = PathGlobFilter::compile(&[], &[String::from("dw.tmp_*")]).expect("filter");
    let catalog_rows = vec![
        DiscoveredHiveTable {
            database: String::from("dw"),
            table: String::from("orders"),
        },
        DiscoveredHiveTable {
            database: String::from("dw"),
            table: String::from("orders"),
        },
        DiscoveredHiveTable {
            database: String::from("dw"),
            table: String::from("customers"),
        },
        DiscoveredHiveTable {
            database: String::from("dw"),
            table: String::from("audit_log"),
        },
        DiscoveredHiveTable {
            database: String::from("dw"),
            table: String::from("tmp_stage"),
        },
        DiscoveredHiveTable {
            database: String::from("other_db"),
            table: String::from("orders"),
        },
    ];

    let kept = filter_discovered_tables(&cfg, catalog_rows.clone(), &filter, Some(&sel_tables));
    let names: Vec<&str> = kept.iter().map(|t| t.table.as_str()).collect();
    assert_eq!(names, vec!["orders", "customers"]);

    let sel_all = cfg
        .parse_selected_roots(&[
            String::from(r#"{"table":"orders"}"#),
            String::from(r#"{"database":"dw"}"#),
        ])
        .expect("valid db root");
    assert_eq!(sel_all, HiveRootSelection::AllTables);
    let kept_all = filter_discovered_tables(&cfg, catalog_rows, &filter, Some(&sel_all));
    let all_names: Vec<&str> = kept_all.iter().map(|t| t.table.as_str()).collect();
    assert_eq!(all_names, vec!["orders", "customers", "audit_log"]);
}

#[test]
fn list_children_mapping_pagination_prefix_filter_and_no_count_star() {
    // Verify Hive catalog discovery uses Thrift GetTables (no COUNT(*) SQL anywhere in sql_gen/lib).
    let sql_gen_src = include_str!("sql_gen.rs");
    assert!(
        !sql_gen_src.to_ascii_uppercase().contains("COUNT("),
        "Hive sql_gen must not contain COUNT(*)"
    );

    let cfg = HiveConfig::from_json(br#"{"host":"192.0.2.1","database":"dw","username":"ro"}"#)
        .expect("cfg");
    let filter = PathGlobFilter::compile(&[], &[String::from("dw.tmp_*")]).expect("filter");
    let mk = |name: &str| DiscoveredHiveTable {
        database: String::from("dw"),
        table: String::from(name),
    };
    let entries = build_table_child_entries(
        &cfg,
        vec![
            mk("ord_a"),
            mk("ord_b"),
            mk("ord_c"),
            mk("customers"),
            mk("tmp_stage"),
            DiscoveredHiveTable {
                database: String::from("other_db"),
                table: String::from("secret"),
            },
        ],
        &filter,
    )
    .expect("entries");
    assert_eq!(entries.len(), 4);
    assert!(entries.iter().all(|e| {
        e.kind == ConnectorChildKind::Table
            && e.has_children_hint == ConnectorHasChildrenHint::False
            && e.item_count_hint.is_none()
            && e.size_bytes.is_none()
    }));

    let page1 = paginate_entries_with_cancel(
        entries.clone(),
        &ConnectorListRequest {
            parent_key: None,
            prefix_filter: Some("ord_"),
            cursor: None,
            page_size: 2,
        },
        || false,
        false,
    )
    .expect("page1");
    assert_eq!(page1.entries.len(), 2);
    assert_eq!(page1.entries[0].display_name, "ord_a");
    assert_eq!(
        page1.entries[0].opaque_key,
        r#"{"database":"dw","table":"ord_a"}"#
    );
    assert_eq!(page1.entries[1].display_name, "ord_b");
    assert!(page1.truncated);
    let cursor = page1.next_cursor.expect("next_cursor");

    // Cursor bound to different parent_key -> ADS_ERR_CURSOR_INVALID
    assert_eq!(
        paginate_entries_with_cancel(
            entries.clone(),
            &ConnectorListRequest {
                parent_key: Some(r#"{"database":"dw"}"#),
                prefix_filter: Some("ord_"),
                cursor: Some(&cursor),
                page_size: 2,
            },
            || false,
            false,
        )
        .expect_err("wrong parent_key")
        .status(),
        ADS_ERR_CURSOR_INVALID
    );

    let page2 = paginate_entries_with_cancel(
        entries,
        &ConnectorListRequest {
            parent_key: None,
            prefix_filter: Some("ord_"),
            cursor: Some(&cursor),
            page_size: 2,
        },
        || false,
        false,
    )
    .expect("page2");
    assert_eq!(page2.entries.len(), 1);
    assert_eq!(page2.entries[0].display_name, "ord_c");
    assert!(!page2.truncated);
    assert!(page2.next_cursor.is_none());
}
