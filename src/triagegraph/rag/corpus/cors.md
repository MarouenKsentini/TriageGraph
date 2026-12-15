# Cross-Origin Resource Sharing

[source]: https://cheatsheetseries.owasp.org/cheatsheets/HTML5_Security_Cheat_Sheet.html

## Cross-Domain Misconfiguration CORS
A permissive Access-Control-Allow-Origin value, especially reflecting arbitrary origins
or combined with Access-Control-Allow-Credentials true, lets other sites read responses
from the application. Never reflect the Origin header blindly. Use a strict server-side
allowlist of trusted origins and only enable credentials when required. Do not use
wildcard origins with credentials. Treat overly permissive CORS as a configuration issue
with concrete impact. Test with an untrusted Origin header and inspect the response.
