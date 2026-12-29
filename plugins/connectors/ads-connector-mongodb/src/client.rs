//! `MongoDB` async client wrapper with `rustls`+`ring` TLS configuration.

use std::io::Write as _;

use ads_plugin_sdk::{SdkError, SdkResult};
use futures_util::TryStreamExt as _;
use mongodb::Client;
use mongodb::bson::{Bson, Document, doc};
use mongodb::error::ErrorKind;
use mongodb::options::{ClientOptions, Tls, TlsOptions};
use tempfile::NamedTempFile;

use crate::config::{MongoConfig, is_system_collection, is_system_database};

/// Builds [`ClientOptions`] from [`MongoConfig`], preserving any URI-specified TLS options.
pub async fn build_client_options(
    config: &MongoConfig,
) -> SdkResult<(ClientOptions, Option<NamedTempFile>)> {
    let mut opts = ClientOptions::parse(config.connection_uri.as_str())
        .await
        .map_err(|err| {
            SdkError::invalid_argument(
                config.sanitize_error(&format!("invalid MongoDB connection URI: {err}")),
            )
        })?;

    opts.connect_timeout = Some(config.connect_timeout);
    opts.server_selection_timeout = Some(config.connect_timeout);

    if config.username.is_some() || config.password.is_some() || config.auth_source.is_some() {
        let mut cred = opts.credential.take().unwrap_or_default();
        if let Some(user) = &config.username {
            cred.username = Some(user.clone());
        }
        if let Some(pass) = &config.password {
            cred.password = Some(pass.as_str().to_owned());
        }
        if let Some(source) = &config.auth_source {
            cred.source = Some(source.clone());
        }
        opts.credential = Some(cred);
    }

    let mut ca_temp_file: Option<NamedTempFile> = None;
    let existing_tls = match opts.tls.take() {
        Some(Tls::Enabled(tls_opts)) => Some(tls_opts),
        other => {
            opts.tls = other;
            None
        }
    };

    let needs_tls = config.tls_enabled
        || config.ca_cert_pem.is_some()
        || config.tls_insecure_skip_verify
        || existing_tls.is_some();

    if needs_tls {
        let mut tls_opts = existing_tls.unwrap_or_else(|| TlsOptions::builder().build());
        if let Some(pem) = &config.ca_cert_pem {
            let mut temp = NamedTempFile::new().map_err(|err| {
                SdkError::io(format!("failed to create temporary CA PEM file: {err}"))
            })?;
            temp.write_all(pem.as_bytes()).map_err(|err| {
                SdkError::io(format!("failed to write temporary CA PEM file: {err}"))
            })?;
            temp.flush().map_err(|err| {
                SdkError::io(format!("failed to flush temporary CA PEM file: {err}"))
            })?;
            tls_opts.ca_file_path = Some(temp.path().to_path_buf());
            ca_temp_file = Some(temp);
        }
        if config.tls_insecure_skip_verify {
            tls_opts.allow_invalid_certificates = Some(true);
        }
        opts.tls = Some(Tls::Enabled(tls_opts));
    }

    Ok((opts, ca_temp_file))
}

/// Builds a `MongoDB` [`Client`] from [`MongoConfig`].
pub async fn build_client(config: &MongoConfig) -> SdkResult<Client> {
    let (opts, _ca_temp_file) = build_client_options(config).await?;
    Client::with_options(opts).map_err(|err| {
        SdkError::io(config.sanitize_error(&format!("failed to initialize MongoDB client: {err}")))
    })
}

/// Pings the `MongoDB` deployment and returns a status summary.
pub async fn ping_server(client: &Client, config: &MongoConfig) -> SdkResult<String> {
    let ping_res = tokio::time::timeout(
        config.query_timeout,
        client.database("admin").run_command(doc! { "ping": 1 }),
    )
    .await
    .map_err(|_| SdkError::io("MongoDB ping timed out"))?
    .map_err(|err| map_mongo_error(config, "MongoDB ping failed", &err))?;

    let ok_val = ping_res.get_f64("ok").unwrap_or(1.0);
    Ok(format!("connected (MongoDB, ok={ok_val})"))
}

/// Lists non-system `MongoDB` database names via `list_database_names()`.
pub async fn list_databases(client: &Client, config: &MongoConfig) -> SdkResult<Vec<String>> {
    let listed = tokio::time::timeout(config.query_timeout, client.list_database_names())
        .await
        .map_err(|_| SdkError::io("MongoDB list_database_names timed out"))?
        .map_err(|err| map_mongo_error(config, "failed to list MongoDB databases", &err))?;
    let mut dbs: Vec<String> = listed
        .into_iter()
        .filter(|db| !is_system_database(db))
        .collect();
    dbs.sort();
    dbs.dedup();
    Ok(dbs)
}

/// Lists non-system collection names within a single `MongoDB` database via `list_collection_names()`.
pub async fn list_collections_in_database(
    client: &Client,
    config: &MongoConfig,
    database: &str,
) -> SdkResult<Vec<String>> {
    let collections = tokio::time::timeout(
        config.query_timeout,
        client.database(database).list_collection_names(),
    )
    .await
    .map_err(|_| SdkError::io("MongoDB list_collection_names timed out"))?
    .map_err(|err| map_mongo_error(config, "failed to list MongoDB collections", &err))?;
    let mut out: Vec<String> = collections
        .into_iter()
        .filter(|coll| !is_system_collection(coll))
        .collect();
    out.sort();
    out.dedup();
    Ok(out)
}

/// Discovers non-system `(database, collection)` pairs only for the specified `databases`.
pub async fn discover_collections_for_databases(
    client: &Client,
    config: &MongoConfig,
    databases: &[String],
) -> SdkResult<Vec<(String, String)>> {
    let mut unique_dbs: Vec<&str> = databases
        .iter()
        .map(String::as_str)
        .filter(|db| !is_system_database(db))
        .collect();
    unique_dbs.sort_unstable();
    unique_dbs.dedup();
    let mut discovered = Vec::new();
    for db_name in unique_dbs {
        let collections = list_collections_in_database(client, config, db_name).await?;
        for coll in collections {
            discovered.push((db_name.to_owned(), coll));
        }
    }
    discovered.sort();
    discovered.dedup();
    Ok(discovered)
}

/// Discovers non-system `(database, collection)` pairs.
pub async fn discover_collections(
    client: &Client,
    config: &MongoConfig,
) -> SdkResult<Vec<(String, String)>> {
    if config.databases.is_empty() {
        let db_names = list_databases(client, config).await?;
        discover_collections_for_databases(client, config, &db_names).await
    } else {
        discover_collections_for_databases(client, config, &config.databases).await
    }
}

/// Fetches a keyset batch of documents ordered by `_id ASC` with `_id > last_id` and `limit`.
pub async fn fetch_keyset_batch(
    client: &Client,
    config: &MongoConfig,
    database: &str,
    collection: &str,
    last_id: Option<&Bson>,
    limit: i64,
) -> SdkResult<Vec<Document>> {
    let coll = client.database(database).collection::<Document>(collection);

    let filter = match last_id {
        Some(prev) => doc! { "_id": { "$gt": prev.clone() } },
        None => Document::new(),
    };

    let mut cursor = tokio::time::timeout(
        config.query_timeout,
        coll.find(filter).sort(doc! { "_id": 1 }).limit(limit),
    )
    .await
    .map_err(|_| SdkError::io("MongoDB find query timed out"))?
    .map_err(|err| map_mongo_error(config, "MongoDB find failed", &err))?;

    let mut docs = Vec::new();
    while let Some(doc) = tokio::time::timeout(config.query_timeout, cursor.try_next())
        .await
        .map_err(|_| SdkError::io("MongoDB cursor iteration timed out"))?
        .map_err(|err| map_mongo_error(config, "MongoDB cursor read failed", &err))?
    {
        docs.push(doc);
    }
    Ok(docs)
}

/// Fetches a single document by `_id` with optional projection for Reveal.
pub async fn fetch_reveal_doc(
    client: &Client,
    config: &MongoConfig,
    database: &str,
    collection: &str,
    id: &Bson,
    projection: Option<Document>,
) -> SdkResult<Option<Document>> {
    let coll = client.database(database).collection::<Document>(collection);

    let mut action = coll.find_one(doc! { "_id": id.clone() });
    if let Some(proj) = projection {
        action = action.projection(proj);
    }

    tokio::time::timeout(config.query_timeout, action)
        .await
        .map_err(|_| SdkError::io("MongoDB reveal find_one timed out"))?
        .map_err(|err| map_mongo_error(config, "MongoDB reveal find_one failed", &err))
}

fn map_mongo_error(config: &MongoConfig, context: &str, err: &mongodb::error::Error) -> SdkError {
    let msg = config.sanitize_error(&format!("{context}: {err}"));
    let is_auth = match err.kind.as_ref() {
        ErrorKind::Authentication { .. } => true,
        ErrorKind::Command(cmd) => matches!(cmd.code, 13 | 18),
        _ => false,
    };
    if is_auth {
        SdkError::auth_failed(msg)
    } else {
        SdkError::io(msg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn preserves_uri_tls_options_when_building_client_options() {
        let cfg = MongoConfig::from_json(
            br#"{
                "connection_uri": "mongodb://127.0.0.1:27017/?tls=true&tlsCAFile=/tmp/ca.pem&tlsCertificateKeyFile=/tmp/client.pem"
            }"#,
        )
        .expect("cfg");

        let (opts, _tmp) = build_client_options(&cfg).await.expect("build options");
        let Some(Tls::Enabled(tls)) = opts.tls else {
            panic!("expected Tls::Enabled");
        };
        assert_eq!(
            tls.ca_file_path.as_deref(),
            Some(std::path::Path::new("/tmp/ca.pem"))
        );
        assert_eq!(
            tls.cert_key_file_path.as_deref(),
            Some(std::path::Path::new("/tmp/client.pem"))
        );
        assert_ne!(tls.allow_invalid_certificates, Some(true));
    }
}
