host = Host
    .description = Hostname or IP address of the MySQL or MariaDB server.

port = Port
    .description = TCP port of the MySQL or MariaDB server.

database = Database
    .description = Target database (schema) name to scan.

username = Username
    .description = Read-only database user account.

password = Password
    .description = Password for the database user account.

include-tables = Include tables
    .description = Optional glob patterns for table names to include.

exclude-tables = Exclude tables
    .description = Optional glob patterns for table names to exclude.

batch-size = Batch size
    .description = Maximum number of rows fetched per batch.

tls-mode = TLS mode
    .description = Transport encryption mode: disable, prefer (opportunistic TLS), or require.

ca-cert-pem = Custom CA certificate (PEM)
    .description = Optional PEM-encoded custom root CA certificate chain for TLS verification.

tls-insecure-skip-verify = Skip TLS certificate verification
    .description = Disable TLS server certificate verification (insecure; use only in controlled test environments).

connect-timeout-secs = Connect timeout (seconds)
    .description = Maximum seconds to wait when establishing a database connection.

query-timeout-secs = Query timeout (seconds)
    .description = Maximum seconds allowed for a single read query.
