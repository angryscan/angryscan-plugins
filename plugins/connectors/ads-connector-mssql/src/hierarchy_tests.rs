use std::sync::Arc;

use ads_connector_common::filter::PathGlobFilter;
use ads_connector_common::hierarchy::paginate_entries_with_cancel;
use ads_connector_common::runtime::{DEFAULT_WORKER_THREADS, PluginTokioRuntime};
use ads_plugin_sdk::error::{ADS_ERR_CANCELLED, ADS_ERR_CURSOR_INVALID, ADS_ERR_INVALID_ARGUMENT};
use ads_plugin_sdk::traits::{ConnectorDiscoverContext, ConnectorOpenMode, ConnectorPlugin as _};
use ads_plugin_sdk::{ConnectorChildKind, ConnectorHasChildrenHint, ConnectorListRequest};

use crate::client::{
    DiscoveredTable, MAX_MSSQL_SCHEMA_PUSHDOWN_PARAMS, MSSQL_LIST_SCHEMAS_SQL,
    MSSQL_LIST_TABLES_IN_SCHEMA_SQL, build_discover_tables_sql,
};
use crate::config::MssqlConfig;
use crate::{
    MssqlConnector, build_schema_child_entries, build_table_child_entries, filter_discovered_tables,
};

fn make_test_plugin(cfg_json: &[u8]) -> MssqlConnector {
    let cfg = MssqlConfig::from_json(cfg_json).expect("cfg");
    let runtime =
        Arc::new(PluginTokioRuntime::new("mssql-test", DEFAULT_WORKER_THREADS).expect("rt"));
    MssqlConnector {
        config: cfg,
        runtime,
    }
}

#[test]
fn pre_network_validation_for_list_children() {
    let plugin = make_test_plugin(
        br#"{"host":"192.0.2.1","port":1433,"database":"erp","username":"ro","schemas":["dbo","hr"]}"#,
    );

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
                    cursor: Some("not-a-valid-cursor"),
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
        r#" {"schema":"dbo"}"#,
        "{\"schema\":\"dbo\u{0000}\"}",
        r#"{"schema":"dbo","endpoint":"http://evil"}"#,
        r#"{"schema":"dbo","host":"evil"}"#,
        r#"{"schema":"dbo","password":"pw"}"#,
        r#"{"schema":"dbo","secret":"s"}"#,
        r#"{"database":"other","schema":"dbo"}"#,
        r#"{"database":null,"schema":"dbo"}"#,
        r#"{"schema":"dbo","table":null}"#,
        r#"{"schema":"finance"}"#,
        r#"{"schema":"sys"}"#,
        r#"{"schema":"SYS"}"#,
        r#"{"schema":"INFORMATION_SCHEMA"}"#,
        r#"{"schema":"information_schema"}"#,
        r#"{"schema":"dbo","extra":1}"#,
        r#"{"schema":"dbo","table":"users"}"#,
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
        br#"{"host":"192.0.2.1","port":1433,"database":"erp","username":"ro","schemas":["dbo","hr"]}"#,
    );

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
        r#" {"schema":"dbo"}"#,
        "{\"schema\":\"dbo\u{0000}\"}",
        r#"{"schema":"dbo","endpoint":"http://evil"}"#,
        r#"{"schema":"dbo","host":"evil"}"#,
        r#"{"schema":"dbo","password":"pw"}"#,
        r#"{"schema":"dbo","secret":"s"}"#,
        r#"{"database":"other","schema":"dbo"}"#,
        r#"{"database":null,"schema":"dbo"}"#,
        r#"{"schema":"dbo","table":null}"#,
        r#"{"schema":"finance"}"#,
        r#"{"schema":"sys"}"#,
        r#"{"schema":"INFORMATION_SCHEMA"}"#,
        r#"{"schema":"dbo","unknown":true}"#,
        r#"{"schema":"dbo","table":""}"#,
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
        r#"{"schema":"finance","table":"payroll"}"#,
        r#"{"schema":"sys","table":"tables"}"#,
        r#"{"schema":"INFORMATION_SCHEMA","table":"TABLES"}"#,
        r#" {"schema":"dbo","table":"users"}"#,
        r#"{"schema":"dbo","table":"users","extra":1}"#,
        r#"{"schema":"dbo","table":null}"#,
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

    // fetch_locator_slice rejects system schemas, out-of-scope schemas, and missing schema before connecting
    for bad_schema in [
        Some("sys"),
        Some("INFORMATION_SCHEMA"),
        Some("finance"),
        None,
    ] {
        let segs = vec![ads_types::LocatorSegment::DbRecord {
            schema: bad_schema.map(str::to_owned),
            table: String::from("users"),
            row_locator: String::from(r#"{"id":1}"#),
            column: String::from("email"),
            byte_range: None,
        }];
        let seg_json = serde_json::to_vec(&segs).expect("json");
        let mut buf = [std::mem::MaybeUninit::uninit(); 64];
        let mut slice = ads_plugin_sdk::traits::MutableSlice::new(&mut buf);
        assert_eq!(
            plugin
                .fetch_locator_slice("mssql://192.0.2.1/erp", &seg_json, &mut slice)
                .expect_err(&format!("reveal should fail for schema={bad_schema:?}"))
                .status(),
            ADS_ERR_INVALID_ARGUMENT
        );
    }
}

#[test]
fn selected_roots_subsumption_pruning_and_deduplication() {
    let cfg = MssqlConfig::from_json(
        br#"{"host":"192.0.2.1","database":"erp","username":"ro","schemas":["dbo","hr","audit"]}"#,
    )
    .expect("cfg");
    let roots = vec![
        String::from(r#"{"schema":"hr"}"#),
        String::from(r#"{"database":"erp","schema":"hr","table":"employees"}"#),
        String::from(r#"{"schema":"dbo","table":"users"}"#),
        String::from(r#"{"schema":"dbo","table":"users"}"#),
    ];
    let sel = cfg.parse_selected_roots(&roots).expect("valid roots");
    assert_eq!(sel.target_schemas(), vec!["dbo", "hr"]);
    assert!(sel.schemas.contains("hr"));
    assert!(
        !sel.tables
            .contains(&(String::from("hr"), String::from("employees")))
    );
    assert!(
        sel.tables
            .contains(&(String::from("dbo"), String::from("users")))
    );

    let filter = PathGlobFilter::compile::<&str>(&[], &[]).expect("filter");
    let mk = |schema: &str, table: &str| DiscoveredTable {
        schema: String::from(schema),
        table: String::from(table),
        estimated_bytes: 0,
    };
    let catalog_rows = vec![
        mk("hr", "employees"),
        mk("hr", "employees"),
        mk("hr", "salaries"),
        mk("dbo", "users"),
        mk("dbo", "ignored_table"),
        mk("audit", "events"),
    ];

    let kept = filter_discovered_tables(&cfg, catalog_rows, &filter, Some(&sel));
    let names: Vec<String> = kept
        .iter()
        .map(|t| format!("{}.{}", t.schema, t.table))
        .collect();
    assert_eq!(names, vec!["hr.employees", "hr.salaries", "dbo.users"]);
}

#[test]
fn catalog_queries_never_use_count_star_and_are_valid_tsql() {
    let q0 = build_discover_tables_sql(0);
    let q2 = build_discover_tables_sql(2);
    for sql in [
        MSSQL_LIST_SCHEMAS_SQL,
        MSSQL_LIST_TABLES_IN_SCHEMA_SQL,
        q0.as_str(),
        q2.as_str(),
    ] {
        assert!(
            !sql.to_ascii_uppercase().contains("COUNT("),
            "catalog SQL must not use COUNT(*): {sql}"
        );
    }
    // T-SQL Msg 145 invariant: SELECT DISTINCT CAST(...) AS schema_name must ORDER BY schema_name.
    assert!(MSSQL_LIST_SCHEMAS_SQL.contains("AS schema_name"));
    assert!(MSSQL_LIST_SCHEMAS_SQL.contains("ORDER BY schema_name"));
    assert!(!MSSQL_LIST_SCHEMAS_SQL.contains("ORDER BY TABLE_SCHEMA"));

    assert!(MSSQL_LIST_TABLES_IN_SCHEMA_SQL.contains("TABLE_SCHEMA = @P1"));
    assert!(q2.contains("TABLE_SCHEMA IN (@P1, @P2)"));
    const { assert!(MAX_MSSQL_SCHEMA_PUSHDOWN_PARAMS < 2100) };
}

#[test]
fn list_children_schema_mapping_filters_system_and_disallowed_schemas() {
    let cfg = MssqlConfig::from_json(
        br#"{"host":"192.0.2.1","database":"erp","username":"ro","schemas":["dbo","hr"]}"#,
    )
    .expect("cfg");
    let schema_entries = build_schema_child_entries(
        &cfg,
        vec![
            String::from("sys"),
            String::from("INFORMATION_SCHEMA"),
            String::from("finance"),
            String::from("dbo"),
            String::from("hr"),
        ],
    )
    .expect("schema entries");
    assert_eq!(schema_entries.len(), 2);
    assert!(schema_entries.iter().all(|e| {
        e.kind == ConnectorChildKind::Schema
            && e.has_children_hint == ConnectorHasChildrenHint::True
            && e.item_count_hint.is_none()
            && e.size_bytes.is_none()
    }));
}

#[test]
fn list_children_table_pagination_prefix_filter_and_cursor_binding() {
    let filter = PathGlobFilter::compile(&[], &[String::from("dbo.tmp_*")]).expect("filter");
    let mk = |name: &str| DiscoveredTable {
        schema: String::from("dbo"),
        table: String::from(name),
        estimated_bytes: 0,
    };
    let table_entries = build_table_child_entries(
        vec![
            mk("emp_a"),
            mk("emp_b"),
            mk("emp_c"),
            mk("departments"),
            mk("tmp_stage"),
        ],
        &filter,
    )
    .expect("table entries");
    assert_eq!(table_entries.len(), 4);
    assert!(table_entries.iter().all(|e| {
        e.kind == ConnectorChildKind::Table
            && e.has_children_hint == ConnectorHasChildrenHint::False
            && e.item_count_hint.is_none()
            && e.size_bytes.is_none()
    }));

    let parent = r#"{"schema":"dbo"}"#;
    let page1 = paginate_entries_with_cancel(
        table_entries.clone(),
        &ConnectorListRequest {
            parent_key: Some(parent),
            prefix_filter: Some("emp_"),
            cursor: None,
            page_size: 2,
        },
        || false,
        false,
    )
    .expect("page1");
    assert_eq!(page1.entries.len(), 2);
    assert_eq!(page1.entries[0].display_name, "emp_a");
    assert_eq!(page1.entries[1].display_name, "emp_b");
    assert!(page1.truncated);
    let cursor = page1.next_cursor.expect("next_cursor");

    assert_eq!(
        paginate_entries_with_cancel(
            table_entries.clone(),
            &ConnectorListRequest {
                parent_key: Some(r#"{"schema":"hr"}"#),
                prefix_filter: Some("emp_"),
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
            table_entries.clone(),
            &ConnectorListRequest {
                parent_key: Some(parent),
                prefix_filter: Some("dep"),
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
        table_entries,
        &ConnectorListRequest {
            parent_key: Some(parent),
            prefix_filter: Some("emp_"),
            cursor: Some(&cursor),
            page_size: 2,
        },
        || false,
        false,
    )
    .expect("page2");
    assert_eq!(page2.entries.len(), 1);
    assert_eq!(page2.entries[0].display_name, "emp_c");
    assert!(!page2.truncated);
    assert!(page2.next_cursor.is_none());
}
