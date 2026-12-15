# Content Security Policy

[source]: https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html

## Missing Content Security Policy header
A missing Content-Security-Policy response header is a configuration weakness, not a
directly exploitable vulnerability. Configure a restrictive policy on the web server or
application: default-src 'none' or 'self', explicit script-src and object-src 'none',
frame-ancestors, and base-uri. Deploy in report-only mode first, then enforce. A policy
can mitigate cross site scripting impact but does not replace output encoding.

## Cross-Origin headers
Cross-Origin-Embedder-Policy and Cross-Origin-Opener-Policy are isolation headers.
Set Cross-Origin-Opener-Policy to same-origin and Cross-Origin-Embedder-Policy to
require-corp only after verifying third-party embeds still load. Missing isolation
headers are hardening gaps, categorized as configuration issues.
