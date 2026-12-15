# Module — Injection

**Trigger:** any client-controlled value that plausibly reaches a query, a template, a shell, a parser, a directory service, or a header. Practically: search boxes, filters, sort fields, pagination, "find by id/email/phone", report and export builders, PDF/invoice generation, XML/SOAP/SAML endpoints, error pages echoing input, headers echoed into logs or mail, and any parameter named like `q`, `filter`, `where`, `sort`, `order`, `template`, `lang`, `path`, `host`, `redirect`.

**Order matters.** Test the cheapest, safest, highest-signal payload for each family, then escalate only if the app reacts.

---

## H-01 Error-based SQL injection

| | |
|---|---|
| CWE | CWE-89 SQL Injection · CWE-943 Improper Neutralization of Special Elements in Data Query Logic · CWE-564 |
| WSTG | WSTG-INPV-05 |
| ASVS | V5.3.4, V5.3.5 |
| CAPEC | CAPEC-66 |

Payload ladder, each in a fresh request, one parameter at a time:

1. `'` — look for a 500, a SQL error string, or a changed body length.
2. `'` vs `''` — if both break identically, the escaping is likely broken on both; if `''` works and `'` fails, it is string concatenation.
3. `' AND 1=1--` vs `' AND 1=2--` — differing results is the cleanest signal.
4. Numeric context: `1 AND 1=1` vs `1 AND 1=2`.
5. `'||'` (Oracle/Postgres concat), `+`, `%27`, and the same inside a JSON body (`{"id": "1' AND 1=2--"}`) and a search path parameter.

## H-02 Blind and time-based

| | |
|---|---|
| CWE | CWE-89 |
| WSTG | WSTG-INPV-05 |

Only when `scope.yaml` says `techniques.time_based_blind_injection: true`.

Compare median latency of 3 requests of a true condition vs 3 of a false condition, with a delay larger than observed jitter (typically 3–5s). Postgres `pg_sleep(4)`, MySQL `SLEEP(4)`, MSSQL `WAITFOR DELAY '0:0:4'`, Oracle `dbms_pipe.receive_message('a',4)`.

**Trap:** a slow response from a heavy query is not a sleep. Repeat, and confirm the delay scales with the number you supply (3s vs 5s).

## H-03 NoSQL injection

| | |
|---|---|
| CWE | CWE-943 · CWE-1321 Prototype Pollution · CWE-89 |
| WSTG | WSTG-INPV-05 |

JSON-shaped input is where this lives. Try, in a login or lookup endpoint:

```
{"email": {"$ne": null}, "password": {"$ne": null}}
{"email": {"$gt": ""}, "password": {"$gt": ""}}
{"email": "victim@example.com", "password": {"$regex": "^a"}}
{"$where": "sleep(3000)"}
{"id": {"$exists": true}}
```

Then the query-string variants: `?id[$ne]=1`, `?id=a&id=b`, `?id[$gt]=`.

**Validation:** a successful auth bypass with `$ne` against your **own** second account is a clean proof; against a real account it is not permitted. Otherwise a timing difference on `$regex` prefix matching is the standard proof — show that the match position changes the response time.

## H-04 Command injection

| | |
|---|---|
| CWE | CWE-78 OS Command Injection · CWE-77 · CWE-88 Argument Injection |
| WSTG | WSTG-INPV-12 |

Look for features that shell out: image/PDF conversion, ping/traceroute/dns lookup, archive, git clone, ffmpeg, "export to", format detection, thumbnail generation.

Safe probe ladder — **no reverse shells, no `curl | sh`**. Every request must match the endpoint/method scope rule.

1. Timing check only when `techniques.time_based_blind_injection: true`: at most one bounded 1-second delay and one control request; never scale the delay or request count.
2. `; echo <marker>` — harmless output marker, only on a test account and an explicitly allowed endpoint.
3. Argument parsing: use non-mutating `--help`/`--version`-style behavior only. Do not use output paths, config writes, or filesystem-changing options.
4. A benign out-of-band DNS lookup only when `techniques.out_of_band_callbacks: true`, the tester-controlled `callback_domain` has a written authorization reference, and `out_of_band_callback_attempts` budget remains.

## H-05 Template injection (SSTI)

| | |
|---|---|
| CWE | CWE-1336 Improper Neutralization of Special Elements Used in a Template Engine · CWE-94 Code Injection |
| WSTG | WSTG-INPV-18 |
| ASVS | V5.2.5, V5.3.1 |

Arithmetic polyglot first: `${7*7}`, `{{7*7}}`, `<%= 7*7 %>`, `#{7*7}`, `${7*7}`, `*{7*7}`, `@(7*7)`. A literal `49` in the output confirms evaluation. Then fingerprint: `{{7*'7'}}` → `7777777` is Twig/Jinja-ish, `49` is more Nunjucks.

**Do not** attempt to reach the OS. Stop at arithmetic evaluation and a template-engine fingerprint; that is enough for a High.

Where to look: email templates, PDF templates, invoice headers, "custom notification" bodies, i18n strings, and any "preview" renderer.

## H-06 LDAP / XPath / XQuery

| | |
|---|---|
| CWE | CWE-90 Improper Neutralization of Special Elements used in an LDAP Query ("LDAP Injection") · CWE-643 XPath Injection · CWE-652 |
| WSTG | WSTG-INPV-06, INPV-09 |

Test `*`, `)(|(uid=*`, `admin*`, and `)(cn=*))(|(cn=*` in directory-backed search, org lookup, and address-book features.

**Validation:** a result set that should not match does. `*` returning everything your account should not see is the proof — an empty-result difference is not.

## H-07 XML external entities / parser injection

| | |
|---|---|
| CWE | CWE-611 Improper Restriction of XML External Entity Reference · CWE-776 · CWE-827 |
| WSTG | WSTG-INPV-07 |
| ASVS | V5.5.2 |

Send a small external-entity document to every XML-accepting endpoint (SOAP, SAML, SVG upload, DOCX/XLSX import, RSS import). Use a `file://` target to a harmless system file first — no network callback needed. If the app reflects file contents, that is confirmed XXE.

Billion-laughs and quadratic blowup: state the hypothesis, use the smallest document that shows the entity expansion happens at all, and stop. `scope.yaml` forbids the resource-exhaustion version.

## H-08 Header, log, and CRLF injection

| | |
|---|---|
| CWE | CWE-113 HTTP Response Splitting · CWE-117 Improper Output Neutralization for Logs · CWE-93 |
| WSTG | WSTG-INPV-15 |

`%0d%0a` in a parameter that reaches a redirect `Location`, a `Set-Cookie`, a filename (`Content-Disposition`), or a value shown in the admin log viewer. Then a `Host`, `X-Forwarded-For`, `Forwarded`, `Origin`, and `Referer` sweep for the same effect in links and logs.

## H-09 SSRF-adjacent injection in URL parameters

Short pointer only — full work is in `ssrf-url-fetch.md`. If a parameter names a URL, a path, or a host, do not stop at SQL: go there.

---

## Validation criteria

| Signal | Meaning |
|---|---|
| Different result for `AND 1=1` vs `AND 1=2` | Confirmed SQLi, no data extraction needed |
| Reproducible, scaling time delay | Confirmed blind injection |
| `7*7` → `49` | Confirmed SSTI |
| Auth bypass with `$ne` on your own account | Confirmed NoSQL injection |
| File contents returned from `file://` | Confirmed XXE |
| Error message only, no behavioural difference | Not a finding — note it, it may be a lead |
| A payload reflected unchanged | Not injection |

Never dump tables. Extract the schema version or one column name to prove reach, then stop and write the report. Never write, drop, or modify data.
