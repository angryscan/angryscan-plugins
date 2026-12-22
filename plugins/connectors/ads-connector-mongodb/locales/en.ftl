connection-uri = Connection URI
    .description = MongoDB connection URI (mongodb:// or mongodb+srv://). Credentials may also be provided separately via username/password.

username = Username
    .description = Optional read-only MongoDB username overriding URI credentials.

password = Password
    .description = Optional password for the MongoDB user account.

auth-source = Auth source
    .description = Optional authentication database (e.g. admin).

databases = Databases
    .description = Optional list of databases to include. When empty, all non-system databases are discovered.

include-collections = Include collections
    .description = Optional glob patterns for database.collection names to include.

exclude-collections = Exclude collections
    .description = Optional glob patterns for database.collection names to exclude.

batch-size = Batch size
    .description = Maximum number of documents fetched per batch.

tls-enabled = Enable TLS
    .description = Force TLS encryption even when not specified in the connection URI (mongodb+srv enables TLS automatically).

ca-cert-pem = Custom CA certificate (PEM)
    .description = Optional PEM-encoded custom root CA certificate chain for TLS verification.

tls-insecure-skip-verify = Skip TLS certificate verification
    .description = Disable TLS server certificate verification (insecure; use only in controlled test environments).

connect-timeout-secs = Connect timeout (seconds)
    .description = Maximum seconds to wait when establishing a MongoDB connection.

query-timeout-secs = Query timeout (seconds)
    .description = Maximum seconds allowed for a single read operation.
