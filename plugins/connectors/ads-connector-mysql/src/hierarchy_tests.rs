use std::sync::Arc;

use ads_connector_common::filter::PathGlobFilter;
use ads_connector_common::hierarchy::paginate_entries_with_cancel;
use ads_connector_common::runtime::{DEFAULT_WORKER_THREADS, PluginTokioRuntime};
use ads_plugin_sdk::error::{ADS_ERR_CANCELLED, ADS_ERR_CURSOR_INVALID, ADS_ERR_INVALID_ARGUMENT};
use ads_plugin_sdk::traits::{ConnectorDiscoverContext, ConnectorOpenMode, ConnectorPlugin as _};
use ads_plugin_sdk::{ConnectorChildKind, ConnectorHasChildrenHint, ConnectorListRequest};

use crate::client::{DiscoveredTable, MYSQL_DISCOVER_TABLES_SQL, build_discover_tables_sql};
use crate::config::{MySqlConfig, MySqlRootSelection};
use crate::{MySqlConnector, build_table_child_entries, filter_discovered_tables};

fn make_test_plugin(cfg_json: &[u8]) -> MySqlConnector {
    let cfg = MySqlConfig::from_json(cfg_json).expect("cfg");
    let runtime =
        Arc::new(PluginTokioRuntime::new("mysql-test", DEFAULT_WORKER_THREADS).expect("rt"));
    MySqlConnector {
        config: cfg,
        runtime,
    }
}

#[test]
fn pre_network_validation_for_list_children() {
    let plugin =
        make_test_plugin(br#"{"host":"192.0.2.1","port":3306,"database":"shop","username":"ro"}"#);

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
        r#" {"database":"shop"}"#,
        "{\"database\":\"shop\u{0000}\"}",
        r#"{"database":"shop","endpoint":"http://evil"}"#,
        r#"{"database":"shop","host":"evil"}"#,
        r#"{"database":"shop","password":"pw"}"#,
        r#"{"database":"shop","secret":"s"}"#,
        r#"{"database":"other"}"#,
        r#"{"database":null}"#,
        r#"{"database":"shop","extra":1}"#,
        r#"{"table":"orders"}"#,
        r#"{"database":"shop","table":"orders"}"#,
        r#"{"database":"shop","table":null}"#,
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
            .parse_parent_key(Some(r#"{"database":"shop"}"#))
            .is_ok()
    );
}

#[test]
fn pre_network_validation_for_discover_v2_and_open() {
    let plugin =
        make_test_plugin(br#"{"host":"192.0.2.1","port":3306,"database":"shop","username":"ro"}"#);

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
        r#"{"database":null,"table":"orders"}"#,
        r#"{"database":"shop","table":null}"#,
        r#"{"table":""}"#,
        r"{}",
        r#"{"table":"orders","unknown":true}"#,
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

    for bad_open in [
        r#" {"table":"orders"}"#,
        r#"{"table":"orders","extra":1}"#,
        r#"{"table":null}"#,
        r#"{"table":""}"#,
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
fn selected_roots_subsumption_pruning_and_deduplication() {
    let cfg = MySqlConfig::from_json(br#"{"host":"192.0.2.1","database":"shop","username":"ro"}"#)
        .expect("cfg");

    let sel_tables = cfg
        .parse_selected_roots(&[
            String::from(r#"{"table":"orders"}"#),
            String::from(r#"{"database":"shop","table":"orders"}"#),
            String::from(r#"{"table":"customers"}"#),
        ])
        .expect("valid table roots");
    assert!(matches!(sel_tables, MySqlRootSelection::Tables(ref s) if s.len() == 2));

    let filter = PathGlobFilter::compile::<&str>(&[], &[]).expect("filter");
    let catalog_rows = vec![
        DiscoveredTable {
            table: String::from("orders"),
            estimated_bytes: 100,
        },
        DiscoveredTable {
            table: String::from("orders"),
            estimated_bytes: 100,
        },
        DiscoveredTable {
            table: String::from("customers"),
            estimated_bytes: 200,
        },
        DiscoveredTable {
            table: String::from("audit_log"),
            estimated_bytes: 300,
        },
    ];

    let kept = filter_discovered_tables(catalog_rows.clone(), &filter, Some(&sel_tables));
    let names: Vec<&str> = kept.iter().map(|t| t.table.as_str()).collect();
    assert_eq!(names, vec!["orders", "customers"]);

    let sel_all = cfg
        .parse_selected_roots(&[
            String::from(r#"{"table":"orders"}"#),
            String::from(r#"{"database":"shop"}"#),
        ])
        .expect("valid db root");
    assert_eq!(sel_all, MySqlRootSelection::AllTables);
    let kept_all = filter_discovered_tables(catalog_rows, &filter, Some(&sel_all));
    let all_names: Vec<&str> = kept_all.iter().map(|t| t.table.as_str()).collect();
    assert_eq!(all_names, vec!["orders", "customers", "audit_log"]);
}

#[test]
fn catalog_queries_never_use_count_star_and_are_parameterized() {
    let q0 = build_discover_tables_sql(0);
    let q3 = build_discover_tables_sql(3);
    for sql in [MYSQL_DISCOVER_TABLES_SQL, q0.as_str(), q3.as_str()] {
        assert!(
            !sql.to_ascii_uppercase().contains("COUNT("),
            "catalog SQL must not use COUNT(*): {sql}"
        );
    }
    assert!(q3.contains("table_name IN (?, ?, ?)"));
}

#[test]
fn list_children_mapping_pagination_prefix_filter_and_cursor_binding() {
    let filter = PathGlobFilter::compile(&[], &[String::from("tmp_*")]).expect("filter");
    let mk = |name: &str, est: u64| DiscoveredTable {
        table: String::from(name),
        estimated_bytes: est,
    };
    let entries = build_table_child_entries(
        vec![
            mk("ord_a", 1024),
            mk("ord_b", 0),
            mk("ord_c", 2048),
            mk("customers", 512),
            mk("tmp_stage", 128),
        ],
        &filter,
    )
    .expect("entries");
    assert_eq!(entries.len(), 4);
    assert!(entries.iter().all(|e| {
        e.kind == ConnectorChildKind::Table
            && e.has_children_hint == ConnectorHasChildrenHint::False
            && e.item_count_hint.is_none()
    }));
    assert_eq!(entries[0].size_bytes, Some(1024));
    assert_eq!(entries[1].size_bytes, None);
    assert_eq!(entries[2].size_bytes, Some(2048));
    assert_eq!(entries[3].size_bytes, Some(512));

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
    assert_eq!(page1.entries[1].display_name, "ord_b");
    assert!(page1.truncated);
    let cursor = page1.next_cursor.expect("next_cursor");

    assert_eq!(
        paginate_entries_with_cancel(
            entries.clone(),
            &ConnectorListRequest {
                parent_key: Some(r#"{"database":"shop"}"#),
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
    assert_eq!(
        paginate_entries_with_cancel(
            entries.clone(),
            &ConnectorListRequest {
                parent_key: None,
                prefix_filter: Some("cust"),
                cursor: Some(&cursor),
                page_size: 2,
            },
            || false,
            false,
        )
        .expect_err("wrong prefix_filter")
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
