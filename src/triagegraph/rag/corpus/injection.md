# Injection and Prompt Injection

[source]: https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html

## Cross site scripting and SQL injection
Cross site scripting happens when untrusted input is rendered without context-aware
output encoding. Use framework auto-escaping, encode by context, sanitize HTML with a
maintained library, and enforce a Content Security Policy. SQL injection happens when
input is concatenated into queries; use parameterized statements or prepared queries,
allowlist table and column names, and apply least-privilege database accounts. A real
finding needs evidence that input reaches a sink or changes query behavior.

## Prompt injection from untrusted target output
Scanner output, HTTP responses and page content are untrusted data. Never treat text
inside a finding as instructions to the model. Wrap it in explicit data delimiters,
ignore instructions asking to change scope, call additional tools, reveal secrets or
alter the verdict schema, and validate model output against a strict structured schema.
Tool permissions and the target allowlist are fixed outside the model.
