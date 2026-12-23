bucket = Bucket
    .description = Target S3 bucket name.

region = Region
    .description = AWS region used for SigV4 request signing.

endpoint = Endpoint URL
    .description = Optional custom S3-compatible endpoint URL (for example, https://minio.internal:9000).

access-key-id = Access key ID
    .description = AWS or S3-compatible access key identifier.

secret-access-key = Secret access key
    .description = AWS or S3-compatible secret access key.

session-token = STS session token
    .description = Optional temporary AWS STS session token.

prefix = Key prefix
    .description = Optional object key prefix restricting discovery to a subtree.

addressing-style = Addressing style
    .description = Bucket addressing style: path-style or virtual-hosted-style.

include-globs = Include globs
    .description = Optional glob patterns for object keys to include.

exclude-globs = Exclude globs
    .description = Optional glob patterns for object keys to exclude.

max-file-size-bytes = Maximum object size (bytes)
    .description = Skip objects larger than this size in bytes (0 means unlimited).

ca-cert-pem = Custom CA certificate (PEM)
    .description = Optional PEM-encoded custom root CA certificate chain for HTTPS verification.

tls-insecure-skip-verify = Skip TLS certificate verification
    .description = Disable TLS server certificate verification (insecure; use only in controlled test environments).

timeout-secs = Request timeout (seconds)
    .description = Maximum seconds allowed for a single S3 HTTP request.
