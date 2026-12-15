# Transport and TLS

[source]: https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html

## TLS SSL and certificate findings
Use TLS 1.2 or newer, disable weak protocols and cipher suites, and avoid expired or
self-signed certificates in production. Enable HSTS on HTTPS sites. A missing or weak
TLS configuration is a real security issue when confirmed by a handshake or scanner
evidence; a certificate name mismatch may be expected in a local lab and should be
marked lower confidence or false positive when the target is intentionally local.
