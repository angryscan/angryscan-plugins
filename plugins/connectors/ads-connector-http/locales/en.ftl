seed-urls = Seed URLs
    .description = One or more HTTP(S) URLs to scan (without embedded credentials).

auth-mode = Authentication mode
    .description = HTTP authentication scheme: none, basic, or bearer.

username = Username
    .description = HTTP Basic authentication username (used when auth_mode is basic).

password = Password
    .description = HTTP Basic authentication password (used when auth_mode is basic).

bearer-token = Bearer token
    .description = HTTP Bearer token (used when auth_mode is bearer).

custom-headers = Custom HTTP headers
    .description = Optional additional HTTP headers sent to same-origin targets (stripped on cross-origin redirects).

max-depth = Maximum crawl depth
    .description = HTML link crawl depth (0 scans only seed_urls without following links).

max-pages = Maximum pages
    .description = Maximum number of HTTP resources visited during discovery.

max-bytes-per-object = Maximum bytes per object
    .description = Maximum size in bytes per scanned object (0 means unlimited).

max-total-bytes = Maximum total bytes
    .description = Maximum cumulative bytes discovered/crawled across all objects (0 means unlimited).

rate-limit-rps = Rate limit (requests/sec)
    .description = Maximum HTTP requests per second during discovery (0 means unlimited).

include-globs = Include globs
    .description = Optional glob patterns for URL paths to include.

exclude-globs = Exclude globs
    .description = Optional glob patterns for URL paths to exclude.

ca-cert-pem = Custom CA certificate (PEM)
    .description = Optional PEM-encoded custom root CA certificate chain for HTTPS verification.

tls-insecure-skip-verify = Skip TLS certificate verification
    .description = Disable TLS server certificate verification (insecure; use only in controlled test environments).

connect-timeout-secs = Connect timeout (seconds)
    .description = Maximum seconds allowed to establish a TCP/TLS connection.

request-timeout-secs = Request timeout (seconds)
    .description = Maximum seconds allowed for a single HTTP request.
