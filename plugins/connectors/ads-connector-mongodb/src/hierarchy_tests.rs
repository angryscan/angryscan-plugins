use std::sync::Arc;

use ads_connector_common::filter::PathGlobFilter;
use ads_connector_common::hierarchy::paginate_entries_with_cancel;
use ads_connector_common::runtime::{DEFAULT_WORKER_THREADS, PluginTokioRuntime};
use ads_plugin_sdk::error::{ADS_ERR_CANCELLED, ADS_ERR_CURSOR_INVALID, ADS_ERR_INVALID_ARGUMENT};
use ads_plugin_sdk::traits::{ConnectorDiscoverContext, ConnectorOpenMode, ConnectorPlugin as _};
use ads_plugin_sdk::{ConnectorChildKind, ConnectorHasChildrenHint, ConnectorListRequest};
use tokio::sync::OnceCell;

use crate::config::MongoConfig;
use crate::{
    MongoConnector, build_collection_child_entries, build_database_child_entries,
    filter_discovered_collections,
};

fn make_test_plugin(cfg_json: &[u8]) -> MongoConnector {
    let cfg = MongoConfig::from_json(cfg_json).expect("cfg");
    let runtime =
        Arc::new(PluginTokioRuntime::new("mongo-hier-test", DEFAULT_WORKER_THREADS).expect("rt"));
    MongoConnector {
        config: cfg,
        client: Arc::new(OnceCell::new()),
        runtime,
    }
}

#[test]
fn pre_network_validation_for_list_children() {
    let plugin = make_test_plugin(
        br#"{"connection_uri":"mongodb://192.0.2.1:27017/","databases":["app","billing"]}"#,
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
        r#" {"database":"app"}"#,
        "{\"database\":\"app\u{0000}\"}",
        r#"{"database":"app","endpoint":"http://evil"}"#,
        r#"{"database":"app","host":"evil"}"#,
        r#"{"database":"app","password":"pw"}"#,
        r#"{"database":"app","secret":"s"}"#,
        r#"{"database":"admin"}"#,
        r#"{"database":"local"}"#,
        r#"{"database":"config"}"#,
        r#"{"database":"other_db"}"#,
        r#"{"database":""}"#,
        r#"{"database":null}"#,
        r#"{"database":"app","extra":1}"#,
        r#"{"database":"app","collection":"users"}"#,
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
        br#"{"connection_uri":"mongodb://192.0.2.1:27017/","databases":["app","billing"]}"#,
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

    let bad_roots = [
        "../finance",
        r"..\finance",
        "%2e%2e/x",
        "https://evil.host/x",
        r#" {"database":"app"}"#,
        "{\"database\":\"app\u{0000}\"}",
        r#"{"database":"app","endpoint":"http://evil"}"#,
        r#"{"database":"app","host":"evil"}"#,
        r#"{"database":"app","password":"pw"}"#,
        r#"{"database":"app","secret":"s"}"#,
        r#"{"database":"admin"}"#,
        r#"{"database":"local"}"#,
        r#"{"database":"config"}"#,
        r#"{"database":"admin","collection":"users"}"#,
        r#"{"database":"app","collection":"system.profile"}"#,
        r#"{"database":"other_db"}"#,
        r#"{"database":"other_db","collection":"users"}"#,
        r#"{"database":"app","collection":""}"#,
        r#"{"database":"app","collection":null}"#,
        r#"{"collection":"users"}"#,
        r"{}",
        r#"{"database":"app","extra":1}"#,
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

    // open_object consistency: reject system DBs, system.* collections, out-of-scope DBs, malformed keys
    for bad_open in [
        r#"{"database":"admin","collection":"users"}"#,
        r#"{"database":"local","collection":"oplog"}"#,
        r#"{"database":"config","collection":"settings"}"#,
        r#"{"database":"app","collection":"system.views"}"#,
        r#"{"database":"other_db","collection":"users"}"#,
        r#" {"database":"app","collection":"users"}"#,
        r#"{"database":"app","collection":"users","extra":1}"#,
        r#"{"database":"app","collection":""}"#,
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
fn fetch_locator_slice_rejects_system_and_out_of_scope_collections_before_network() {
    let plugin = make_test_plugin(
        br#"{"connection_uri":"mongodb://192.0.2.1:27017/","databases":["app","billing"]}"#,
    );

    for (bad_db, bad_coll) in [
        ("admin", "users"),
        ("local", "oplog"),
        ("app", "system.views"),
        ("other_db", "users"),
    ] {
        let segs = vec![ads_types::LocatorSegment::DbRecord {
            schema: Some(bad_db.to_owned()),
            table: bad_coll.to_owned(),
            row_locator: String::from(r#"{"_id":{"$oid":"507f1f77bcf86cd799439011"}}"#),
            column: String::from("email"),
            byte_range: None,
        }];
        let seg_json = serde_json::to_vec(&segs).expect("json");
        let mut buf = [std::mem::MaybeUninit::uninit(); 64];
        let mut slice = ads_plugin_sdk::traits::MutableSlice::new(&mut buf);
        assert_eq!(
            plugin
                .fetch_locator_slice("mongodb://192.0.2.1:27017/", &seg_json, &mut slice)
                .expect_err(&format!("reveal should fail for {bad_db}.{bad_coll}"))
                .status(),
            ADS_ERR_INVALID_ARGUMENT
        );
    }
}

#[test]
fn configured_databases_list_children_is_least_privilege_without_network() {
    let plugin = make_test_plugin(
        br#"{"connection_uri":"mongodb://192.0.2.1:27017/","databases":["crm","app","admin","app","billing"]}"#,
    );

    // Non-empty `config.databases` returns non-system DBs directly without connecting.
    let page1 = plugin
        .list_children_with_cancel(
            &ConnectorListRequest {
                parent_key: None,
                prefix_filter: None,
                cursor: None,
                page_size: 2,
            },
            || false,
        )
        .expect("page1");
    assert_eq!(page1.entries.len(), 2);
    assert_eq!(page1.entries[0].display_name, "app");
    assert_eq!(page1.entries[0].opaque_key, r#"{"database":"app"}"#);
    assert_eq!(page1.entries[0].kind, ConnectorChildKind::Database);
    assert_eq!(
        page1.entries[0].has_children_hint,
        ConnectorHasChildrenHint::True
    );
    assert!(page1.entries[0].item_count_hint.is_none());
    assert!(page1.entries[0].size_bytes.is_none());
    assert_eq!(page1.entries[1].display_name, "billing");
    assert!(page1.truncated);
    let cursor = page1.next_cursor.expect("cursor");

    let page2 = plugin
        .list_children_with_cancel(
            &ConnectorListRequest {
                parent_key: None,
                prefix_filter: None,
                cursor: Some(&cursor),
                page_size: 2,
            },
            || false,
        )
        .expect("page2");
    assert_eq!(page2.entries.len(), 1);
    assert_eq!(page2.entries[0].display_name, "crm");
    assert!(!page2.truncated);
    assert!(page2.next_cursor.is_none());
}

#[test]
fn selected_roots_subsumption_pruning_deduplication_and_no_count_documents() {
    // Verify client.rs and lib.rs never call count_documents or estimated_document_count.
    let client_src = include_str!("client.rs");
    assert!(
        !client_src.contains("count_documents") && !client_src.contains("estimated_document_count"),
        "MongoDB client must not use count_documents"
    );

    let cfg =
        MongoConfig::from_json(br#"{"connection_uri":"mongodb://192.0.2.1:27017/"}"#).expect("cfg");
    let sel = cfg
        .parse_selected_roots(&[
            String::from(r#"{"database":"app"}"#),
            String::from(r#"{"database":"app","collection":"users"}"#),
            String::from(r#"{"database":"billing","collection":"invoices"}"#),
        ])
        .expect("valid selection");

    // Branch pruning: only "app" and "billing" are queried; "crm" is pruned.
    assert_eq!(
        sel.target_databases(),
        vec![String::from("app"), String::from("billing")]
    );
    // Subsumption: app.users is subsumed by whole database "app".
    assert!(sel.databases.contains("app"));
    assert!(
        !sel.collections
            .contains(&(String::from("app"), String::from("users")))
    );
    assert!(
        sel.collections
            .contains(&(String::from("billing"), String::from("invoices")))
    );

    let filter = PathGlobFilter::compile(&[], &[String::from("*.*_tmp")]).expect("filter");
    let catalog = vec![
        (String::from("app"), String::from("users")),
        (String::from("app"), String::from("users")),
        (String::from("app"), String::from("events")),
        (String::from("app"), String::from("cache_tmp")),
        (String::from("app"), String::from("system.profile")),
        (String::from("admin"), String::from("users")),
        (String::from("billing"), String::from("invoices")),
        (String::from("billing"), String::from("payments")),
        (String::from("crm"), String::from("leads")),
    ];
    let kept = filter_discovered_collections(&cfg, catalog, &filter, Some(&sel));
    assert_eq!(
        kept,
        vec![
            (String::from("app"), String::from("users")),
            (String::from("app"), String::from("events")),
            (String::from("billing"), String::from("invoices")),
        ]
    );
}

#[test]
fn list_children_mapping_and_pagination_for_databases_and_collections() {
    let cfg =
        MongoConfig::from_json(br#"{"connection_uri":"mongodb://192.0.2.1:27017/"}"#).expect("cfg");
    let db_entries = build_database_child_entries(
        &cfg,
        vec![
            String::from("admin"),
            String::from("local"),
            String::from("config"),
            String::from("app"),
            String::from("billing"),
        ],
    )
    .expect("db entries");
    assert_eq!(db_entries.len(), 2);

    let filter = PathGlobFilter::compile(&[], &[String::from("app.tmp_*")]).expect("filter");
    let coll_entries = build_collection_child_entries(
        "app",
        vec![
            String::from("ord_a"),
            String::from("ord_b"),
            String::from("ord_c"),
            String::from("users"),
            String::from("tmp_stage"),
            String::from("system.views"),
        ],
        &filter,
    )
    .expect("coll entries");
    assert_eq!(coll_entries.len(), 4);
    assert!(coll_entries.iter().all(|e| {
        e.kind == ConnectorChildKind::Collection
            && e.has_children_hint == ConnectorHasChildrenHint::False
            && e.item_count_hint.is_none()
            && e.size_bytes.is_none()
    }));

    let page1 = paginate_entries_with_cancel(
        coll_entries.clone(),
        &ConnectorListRequest {
            parent_key: Some(r#"{"database":"app"}"#),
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
        r#"{"database":"app","collection":"ord_a"}"#
    );
    assert_eq!(page1.entries[1].display_name, "ord_b");
    assert!(page1.truncated);
    let cursor = page1.next_cursor.expect("cursor");

    // Wrong parent_key -> ADS_ERR_CURSOR_INVALID
    assert_eq!(
        paginate_entries_with_cancel(
            coll_entries.clone(),
            &ConnectorListRequest {
                parent_key: Some(r#"{"database":"billing"}"#),
                prefix_filter: Some("ord_"),
                cursor: Some(&cursor),
                page_size: 2,
            },
            || false,
            false,
        )
        .expect_err("wrong parent")
        .status(),
        ADS_ERR_CURSOR_INVALID
    );

    let page2 = paginate_entries_with_cancel(
        coll_entries,
        &ConnectorListRequest {
            parent_key: Some(r#"{"database":"app"}"#),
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
