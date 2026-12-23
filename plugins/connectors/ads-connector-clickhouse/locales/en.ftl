host = Host
    .description = Hostname or IP address of the ClickHouse HTTP(S) server.

port = Port
    .description = HTTP(S) port of the ClickHouse server (typically 8123 for HTTP or 8443 for HTTPS).

scheme = Transport scheme
    .description = HTTP or HTTPS transport scheme for the ClickHouse interface.

username = Username
    .description = Read-only ClickHouse user account.

password = Password
    .description = Password for the ClickHouse user account.

databases = Databases
    .description = Optional list of databases to include. When empty, all non-system databases are discovered.

include-tables = Include tables
    .description = Optional glob patterns for database.table names to include.

exclude-tables = Exclude tables
    .description = Optional glob patterns for database.table names to exclude.

cursor-key-columns = Global cursor key columns
    .description = Optional global keyset pagination columns applied when no per-table override is set.

table-cursor-key-columns = Per-table cursor key columns
    .description = Optional map of database.table to ordered unique keyset cursor columns.

reveal-key-columns = Global reveal key columns
    .description = Optional global unique key columns used for Reveal lookups.

table-reveal-key-columns = Per-table reveal key columns
    .description = Optional map of database.table to unique key columns used for Reveal lookups.

batch-size = Batch size
    .description = Maximum number of rows fetched per batch.

ca-cert-pem = Custom CA certificate (PEM)
    .description = Optional PEM-encoded custom root CA certificate chain for HTTPS verification.

tls-insecure-skip-verify = Skip TLS certificate verification
    .description = Disable TLS server certificate verification (insecure; use only in controlled test environments).

connect-timeout-secs = Connect timeout (seconds)
    .description = Maximum seconds to wait when establishing an HTTP(S) connection (HTTP transport applies query_timeout_secs as the end-to-end request timeout).

query-timeout-secs = Query timeout (seconds)
    .description = Maximum seconds allowed for a single read-only query.
