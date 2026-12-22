host = Host
    .description = Hostname or IP address of the Apache HiveServer2 host.

port = Port
    .description = TCP port of HiveServer2 (typically 10000 for binary mode or 10001 for HTTP mode).

database = Database
    .description = Target Hive database (schema) to discover and scan.

transport-mode = Transport mode
    .description = HiveServer2 transport protocol: binary (TCP + SASL PLAIN/NOSASL) or http (HTTP Basic POST /cliservice).

http-path = HTTP path
    .description = Endpoint path used when transport_mode is http (default: cliservice).

auth-mode = Authentication mode
    .description = Binary transport SASL authentication mode: plain (SASL PLAIN) or nosasl.

username = Username
    .description = Read-only HiveServer2 username.

password = Password
    .description = Password for SASL PLAIN or HTTP Basic authentication.

include-tables = Include tables
    .description = Optional glob patterns for database.table names to include.

exclude-tables = Exclude tables
    .description = Optional glob patterns for database.table names to exclude.

cursor-column = Cursor column
    .description = Optional unique monotonically ordered column for keyset cursor resume and Reveal.

reveal-key-columns = Reveal key columns
    .description = Optional unique key columns used for Reveal lookups.

batch-size = Batch size
    .description = Maximum number of rows fetched per FetchResults batch.

tls-enabled = Enable TLS
    .description = Wrap binary TCP or HTTP transport in TLS (rustls + ring).

ca-cert-pem = Custom CA certificate (PEM)
    .description = Optional PEM-encoded custom root CA certificate chain for TLS verification.

tls-insecure-skip-verify = Skip TLS certificate verification
    .description = Disable TLS server certificate verification (insecure; use only in controlled test environments).

connect-timeout-secs = Connect timeout (seconds)
    .description = Maximum seconds to wait when connecting to HiveServer2 in binary mode (HTTP mode applies query_timeout_secs as the end-to-end request timeout).

query-timeout-secs = Query timeout (seconds)
    .description = Maximum seconds allowed for a single HiveServer2 RPC or query.
