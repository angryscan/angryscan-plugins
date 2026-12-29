use std::sync::Arc;

use ads_connector_common::filter::PathGlobFilter;
use ads_connector_common::hierarchy::paginate_entries_with_cancel;
use ads_connector_common::runtime::{DEFAULT_WORKER_THREADS, PluginTokioRuntime};
use ads_plugin_sdk::error::{ADS_ERR_CANCELLED, ADS_ERR_CURSOR_INVALID, ADS_ERR_INVALID_ARGUMENT};
use ads_plugin_sdk::traits::{ConnectorDiscoverContext, ConnectorOpenMode, ConnectorPlugin as _};
use ads_plugin_sdk::{ConnectorChildKind, ConnectorHasChildrenHint, ConnectorListRequest};

use crate::client::{
    DiscoveredTable, MAX_REDSHIFT_SCHEMA_PUSHDOWN_PARAMS, PG_LIST_SCHEMAS_ALL_SQL,
    PG_LIST_SCHEMAS_FILTERED_SQL, pg_discover_tables_sql, pg_list_schemas_sql,
    pg_list_tables_in_schema_sql,
};
use crate::config::PgConfig;
use crate::sql_gen::{ResolvedDialect, TableKind};
use crate::{
    PostgresConnector, build_schema_child_entries, build_table_child_entries,
    filter_discovered_tables,
};

fn make_test_plugin(cfg_json: &[u8]) -> PostgresConnector {
    let cfg = PgConfig::from_json(cfg_json).expect("cfg");
    let runtime = Arc::new(PluginTokioRuntime::new("pg-test", DEFAULT_WORKER_THREADS).expect("rt"));
    PostgresConnector {
        config: cfg,
        runtime,
    }
}

#[test]
fn pre_network_validation_for_list_children() {
    let plugin = make_test_plugin(
        br#"{"host":"192.0.2.1","port":5432,"database":"corp","username":"ro","schemas":["public","hr"]}"#,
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
        r#" {"schema":"public"}"#,
        "{\"schema\":\"public\u{0000}\"}",
        r#"{"schema":"public","endpoint":"http://169.254.169.254"}"#,
        r#"{"schema":"public","host":"evil"}"#,
        r#"{"schema":"public","password":"secret"}"#,
        r#"{"schema":"public","secret":"x"}"#,
        r#"{"database":"other","schema":"public"}"#,
        r#"{"database":null,"schema":"public"}"#,
        r#"{"schema":"public","table":null}"#,
        r#"{"schema":"finance"}"#,
        r#"{"schema":"pg_catalog"}"#,
        r#"{"schema":"information_schema"}"#,
        r#"{"schema":"pg_toast_123"}"#,
        r#"{"schema":"public","extra":1}"#,
        r#"{"schema":"public","table":"users"}"#,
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
        br#"{"host":"192.0.2.1","port":5432,"database":"corp","username":"ro","schemas":["public","hr"]}"#,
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
        r#" {"schema":"public"}"#,
        "{\"schema\":\"public\u{0000}\"}",
        r#"{"schema":"public","endpoint":"http://evil"}"#,
        r#"{"schema":"public","host":"evil"}"#,
        r#"{"schema":"public","password":"pw"}"#,
        r#"{"schema":"public","secret":"s"}"#,
        r#"{"database":"wrong","schema":"public"}"#,
        r#"{"database":null,"schema":"public"}"#,
        r#"{"schema":"public","table":null}"#,
        r#"{"schema":"finance"}"#,
        r#"{"schema":"pg_catalog"}"#,
        r#"{"schema":"pg_toast_temp_1"}"#,
        r#"{"schema":"public","unknown":true}"#,
        r#"{"schema":"public","table":""}"#,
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
        r#"{"schema":"pg_catalog","table":"pg_class"}"#,
        r#" {"schema":"public","table":"users"}"#,
        r#"{"schema":"public","table":"users","extra":1}"#,
        r#"{"schema":"public","table":null}"#,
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
    for bad_schema in [Some("pg_catalog"), Some("finance"), None] {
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
                .fetch_locator_slice("postgres://192.0.2.1/corp", &seg_json, &mut slice)
                .expect_err(&format!("reveal should fail for schema={bad_schema:?}"))
                .status(),
            ADS_ERR_INVALID_ARGUMENT
        );
    }
}

#[test]
fn selected_roots_subsumption_pruning_and_deduplication() {
    let cfg = PgConfig::from_json(
        br#"{"host":"192.0.2.1","database":"corp","username":"ro","schemas":["public","hr","audit"]}"#,
    )
    .expect("cfg");
    let roots = vec![
        String::from(r#"{"schema":"hr"}"#),
        String::from(r#"{"database":"corp","schema":"hr","table":"employees"}"#),
        String::from(r#"{"schema":"public","table":"users"}"#),
        String::from(r#"{"schema":"public","table":"users"}"#),
    ];
    let sel = cfg.parse_selected_roots(&roots).expect("valid roots");
    assert_eq!(sel.target_schemas(), vec!["hr", "public"]);
    assert!(sel.schemas.contains("hr"));
    assert!(
        !sel.tables
            .contains(&(String::from("hr"), String::from("employees")))
    );
    assert!(
        sel.tables
            .contains(&(String::from("public"), String::from("users")))
    );

    let filter = PathGlobFilter::compile::<&str>(&[], &[]).expect("filter");
    let mk = |schema: &str, table: &str, est: u64| DiscoveredTable {
        schema: String::from(schema),
        table: String::from(table),
        kind: TableKind::BaseTable,
        estimated_bytes: est,
    };
    let catalog_rows = vec![
        mk("hr", "employees", 100),
        mk("hr", "employees", 100),
        mk("hr", "salaries", 200),
        mk("public", "users", 300),
        mk("public", "ignored_table", 400),
        mk("audit", "events", 500),
    ];

    let kept = filter_discovered_tables(&cfg, catalog_rows, &filter, Some(&sel));
    let names: Vec<String> = kept
        .iter()
        .map(|t| format!("{}.{}", t.schema, t.table))
        .collect();
    assert_eq!(names, vec!["hr.employees", "hr.salaries", "public.users"]);
}

#[test]
fn catalog_queries_never_use_count_star_and_are_dialect_safe() {
    let pg_schemas_2 = pg_list_schemas_sql(ResolvedDialect::Postgres, 2);
    let rs_schemas_2 = pg_list_schemas_sql(ResolvedDialect::Redshift, 2);
    let rs_schemas_overflow = pg_list_schemas_sql(
        ResolvedDialect::Redshift,
        MAX_REDSHIFT_SCHEMA_PUSHDOWN_PARAMS + 1,
    );
    let pg_disc_0 = pg_discover_tables_sql(ResolvedDialect::Postgres, 0);
    let pg_disc_2 = pg_discover_tables_sql(ResolvedDialect::Postgres, 2);
    let rs_disc_0 = pg_discover_tables_sql(ResolvedDialect::Redshift, 0);
    let rs_disc_2 = pg_discover_tables_sql(ResolvedDialect::Redshift, 2);
    let rs_disc_overflow = pg_discover_tables_sql(
        ResolvedDialect::Redshift,
        MAX_REDSHIFT_SCHEMA_PUSHDOWN_PARAMS + 1,
    );

    for sql in [
        PG_LIST_SCHEMAS_ALL_SQL,
        PG_LIST_SCHEMAS_FILTERED_SQL,
        pg_schemas_2.as_str(),
        rs_schemas_2.as_str(),
        rs_schemas_overflow.as_str(),
        pg_disc_0.as_str(),
        pg_disc_2.as_str(),
        rs_disc_0.as_str(),
        rs_disc_2.as_str(),
        rs_disc_overflow.as_str(),
        pg_list_tables_in_schema_sql(ResolvedDialect::Postgres),
        pg_list_tables_in_schema_sql(ResolvedDialect::Redshift),
    ] {
        assert!(
            !sql.to_ascii_uppercase().contains("COUNT("),
            "catalog SQL must not use COUNT(*): {sql}"
        );
    }

    // PostgreSQL uses explicit ::text = ANY($1::text[]).
    assert!(PG_LIST_SCHEMAS_FILTERED_SQL.contains("table_schema::text = ANY($1::text[])"));
    assert!(pg_disc_2.contains("t.table_schema::text = ANY($1::text[])"));
    assert!(pg_list_tables_in_schema_sql(ResolvedDialect::Postgres).contains("$1"));

    // Redshift never uses ANY($1); it uses scalar IN ($1, $2) or falls back on overflow.
    assert!(!rs_schemas_2.contains("ANY("));
    assert!(rs_schemas_2.contains("table_schema IN ($1, $2)"));
    assert!(!rs_disc_2.contains("ANY("));
    assert!(rs_disc_2.contains("table_schema IN ($1, $2)"));
    assert!(!rs_schemas_overflow.contains("table_schema IN ("));
    assert!(!rs_schemas_overflow.contains("$1"));
    assert!(!rs_disc_overflow.contains("table_schema IN ("));
    assert!(!rs_disc_overflow.contains("$1"));
    assert!(pg_list_tables_in_schema_sql(ResolvedDialect::Redshift).contains("$1"));
}

#[test]
fn list_children_schema_mapping_filters_system_and_disallowed_schemas() {
    let cfg = PgConfig::from_json(
        br#"{"host":"192.0.2.1","database":"corp","username":"ro","schemas":["public","hr"]}"#,
    )
    .expect("cfg");
    let schema_entries = build_schema_child_entries(
        &cfg,
        vec![
            String::from("pg_catalog"),
            String::from("finance"),
            String::from("public"),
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
    let filter = PathGlobFilter::compile(&[], &[String::from("public.tmp_*")]).expect("filter");
    let mk = |name: &str, est: u64| DiscoveredTable {
        schema: String::from("public"),
        table: String::from(name),
        kind: TableKind::BaseTable,
        estimated_bytes: est,
    };
    let table_entries = build_table_child_entries(
        vec![
            mk("users_a", 1024),
            mk("users_b", 0),
            mk("users_c", 2048),
            mk("orders", 512),
            mk("tmp_stage", 128),
        ],
        &filter,
    )
    .expect("table entries");
    assert_eq!(table_entries.len(), 4);
    assert!(table_entries.iter().all(|e| {
        e.kind == ConnectorChildKind::Table
            && e.has_children_hint == ConnectorHasChildrenHint::False
            && e.item_count_hint.is_none()
    }));

    let parent = r#"{"schema":"public"}"#;
    let page1 = paginate_entries_with_cancel(
        table_entries.clone(),
        &ConnectorListRequest {
            parent_key: Some(parent),
            prefix_filter: Some("users_"),
            cursor: None,
            page_size: 2,
        },
        || false,
        false,
    )
    .expect("page1");
    assert_eq!(page1.entries.len(), 2);
    assert_eq!(page1.entries[0].display_name, "users_a");
    assert_eq!(page1.entries[0].size_bytes, Some(1024));
    assert_eq!(page1.entries[1].display_name, "users_b");
    assert_eq!(page1.entries[1].size_bytes, None);
    assert!(page1.truncated);
    let cursor = page1.next_cursor.expect("next_cursor");

    assert_eq!(
        paginate_entries_with_cancel(
            table_entries.clone(),
            &ConnectorListRequest {
                parent_key: Some(r#"{"schema":"hr"}"#),
                prefix_filter: Some("users_"),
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
                prefix_filter: Some("orders"),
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
            prefix_filter: Some("users_"),
            cursor: Some(&cursor),
            page_size: 2,
        },
        || false,
        false,
    )
    .expect("page2");
    assert_eq!(page2.entries.len(), 1);
    assert_eq!(page2.entries[0].display_name, "users_c");
    assert!(!page2.truncated);
    assert!(page2.next_cursor.is_none());
}
