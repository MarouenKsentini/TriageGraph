# HTTP Security Headers

[source]: https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html

## Secure headers hardening
Set Strict-Transport-Security on HTTPS sites with a long max-age and includeSubDomains
after verifying all subdomains support TLS. Set X-Content-Type-Options nosniff,
X-Frame-Options DENY or a CSP frame-ancestors directive, Referrer-Policy strict-origin-
when-cross-origin, and Permissions-Policy to disable unused browser features. Missing
or invalid security headers are configuration issues rather than exploitable defects;
their remediation is a server or middleware configuration change.

## Cache and informational responses
Cache-Control and content caching observations are usually informational. Modern web
application fingerprints and technology detection banners are informational unless they
expose a known vulnerable component with a concrete exploit path. Do not spend model
calls on informational rows.
