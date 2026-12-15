# File Exposure and Access Control

[source]: https://cheatsheetseries.owasp.org/cheatsheets/Access_Control_Cheat_Sheet.html

## Exposed panels directories and backup files
Publicly accessible administrative panels, directory listings, backup files such as
.bak, .old or .zip archives, source maps, and files such as package-lock.json.bak can
leak source code, configuration or credentials. Confirm the resource returns real
content with a distinctive response body rather than a catch-all page or soft 404.
Remediate by removing the files, requiring authentication and authorization on admin
panels, disabling directory listing, and blocking sensitive extensions at the server.

## Dangerous JavaScript functions
Use of eval, Function constructor, document.write, or unsafe innerHTML in JavaScript
may enable cross site scripting when attacker-controlled data reaches it. Verify data
flow first. Prefer safe DOM APIs such as textContent and a CSP. If the code is only a
bundled library pattern without controllable input, record lower confidence or a false
positive rather than claiming an exploit.
