base-url = Base URL
    .description = HTTP(S) base URL of the WebDAV endpoint (without embedded credentials).

username = Username
    .description = Optional HTTP Basic authentication username.

password = Password
    .description = Optional HTTP Basic authentication password.

root-path = Root path
    .description = Optional relative subdirectory under base_url to restrict discovery.

include-globs = Include globs
    .description = Optional glob patterns for relative object paths to include.

exclude-globs = Exclude globs
    .description = Optional glob patterns for relative object paths to exclude.

max-file-size-bytes = Maximum file size (bytes)
    .description = Skip files larger than this size in bytes (0 means unlimited).

max-depth = Maximum recursion depth
    .description = Maximum directory depth for recursive Depth: 1 PROPFIND traversal.

ca-cert-pem = Custom CA certificate (PEM)
    .description = Optional PEM-encoded custom root CA certificate chain for HTTPS verification.

tls-insecure-skip-verify = Skip TLS certificate verification
    .description = Disable TLS server certificate verification (insecure; use only in controlled test environments).

timeout-secs = Request timeout (seconds)
    .description = Maximum seconds allowed for a single WebDAV HTTP request.
