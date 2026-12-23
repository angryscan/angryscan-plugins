host = Host
    .description = Hostname or IP address of the Microsoft SQL Server instance.

port = Port
    .description = TCP port of the Microsoft SQL Server instance.

database = Database
    .description = Target database name to scan.

username = Username
    .description = Read-only SQL Server login username.

password = Password
    .description = Password for the SQL Server login.

schemas = Schemas
    .description = Optional list of schemas to include. When empty, all non-system schemas are discovered.

include-tables = Include tables
    .description = Optional glob patterns for schema.table names to include.

exclude-tables = Exclude tables
    .description = Optional glob patterns for schema.table names to exclude.

batch-size = Batch size
    .description = Maximum number of rows fetched per batch.

tls-mode = TLS mode
    .description = Transport encryption mode: disable (NotSupported), prefer (On: encrypt session when server supports TLS), or require (Required).

ca-cert-pem = Custom CA certificate (PEM)
    .description = Optional PEM-encoded custom root CA certificate chain for TLS verification.

tls-insecure-skip-verify = Skip TLS certificate verification
    .description = Disable TLS server certificate verification (insecure; use only in controlled test environments).

connect-timeout-secs = Connect timeout (seconds)
    .description = Maximum seconds to wait when establishing a database connection.

query-timeout-secs = Query timeout (seconds)
    .description = Maximum seconds allowed for a single read query.
