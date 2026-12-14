# Module — Configuration, CORS, caching, and exposed surface

**Trigger:** you are looking at response headers, a CDN, a CORS policy, cookies, cache behaviour, an admin/debug/staging host, a `.git` or `.env` path, source maps, a backup file, an S3/GCS bucket, a subdomain that might be takeoverable, or default credentials.

This module carries the most low-severity noise of any module. Most items here are Informational **by default**. The job is to find the small subset that chains into real impact — and to say clearly which is which.

---

## H-01 CORS

| | |
|---|---|
| CWE | CWE-942 Permissive Cross-domain Policy with Untrusted Domains · CWE-346 · CWE-1021 |
| WSTG | WSTG-CLNT-07 |
| ASVS | V14.5.2, V14.5.3 |

Test, with an `Origin` you control that is **not** a subdomain of the target:

```
Origin: https://evil.example
Origin: null
Origin: https://app.example.com.evil.example
Origin: https://evilexample.com          (prefix/suffix trick)
```

Read `Access-Control-Allow-Origin` and `Access-Control-Allow-Credentials`.

| Result | Verdict |
|---|---|
| `ACAO: *` with no credentials, on public data | Informational |
| `ACAO: *` with `ACAC: true` | Not exploitable — browsers reject it. Informational. |
| Reflects any origin **and** `ACAC: true` | **High** — any site can read authenticated responses |
| Reflects `null` with `ACAC: true` | High (sandboxed iframe / data: URL) |
| Reflects any origin, no credentials, on an endpoint with sensitive data | Medium |
| Regex flaw accepting `evil.example` for `example.com` | High |

**Validation:** show the reflected header *and* one endpoint where a cross-origin read returns non-public data. The header alone is not a finding. Preflight: confirm the actual `OPTIONS` response, not just the `GET`.

## H-02 Security headers

| | |
|---|---|
| CWE | CWE-693 Protection Mechanism Failure · CWE-1021 · CWE-1004 · CWE-614 |
| WSTG | WSTG-CONF-02, CONF-07 |

Check once per host: `Content-Security-Policy`, `Strict-Transport-Security`, `X-Content-Type-Options`, `X-Frame-Options`/`frame-ancestors`, `Referrer-Policy`, `Permissions-Policy`, `Cross-Origin-Opener-Policy`.

**Default verdict: Informational, one finding for the whole host.** It becomes higher only when you chain it: missing CSP + a confirmed XSS, clickjacking + a state-changing action, missing HSTS + a realistic MITM path. Never report each header separately — that is the single most common way a report loses credibility.

## H-03 Cookies

| | |
|---|---|
| CWE | CWE-614 · CWE-1004 · CWE-1275 · CWE-539 |

One finding for the app: which cookies lack `Secure`, `HttpOnly`, `SameSite`, a proper `Path`, or a `__Host-`/`__Secure-` prefix. Elevate only for the session cookie with a demonstrated consequence (XSS can read it, or it is sent over plain HTTP).

## H-04 Cache and CDN

| | |
|---|---|
| CWE | CWE-524 Use of Cache Containing Sensitive Information · CWE-525 |
| WSTG | no v4.2 item — nearest is CONF-02 |

- Does an authenticated page return `Cache-Control: no-store`? Check the browser back button after logout.
- **Cache deception:** request `/account/profile/nonexistent.css` — does the CDN cache the authenticated response? Only test on the target's own CDN with a single request and a single verification fetch from a logged-out client; state clearly that you did not poison anything for other users.
- **Cache poisoning** — requires explicit approval (`techniques.cache_poisoning`). It affects other users; do not do it otherwise.
- Unkeyed input: does `X-Forwarded-Host` change a cached response? Test with a benign value and one confirmation fetch.
- `Vary` correctness on `Accept-Encoding`/`Origin`.

## H-05 Exposed files and VCS

| | |
|---|---|
| CWE | CWE-538 Insertion of Sensitive Information into Externally-Accessible File or Directory · CWE-548 · CWE-215 · CWE-497 |
| WSTG | WSTG-CONF-03, CONF-04 |

Check these paths once each (no directory busting — that is scanning):

```
/.git/HEAD  /.git/config  /.svn/entries  /.hg/
/.env  /.env.local  /.env.production
/config.json  /config.js  /settings.py  /web.config
/backup.zip  /backup.sql  /db.sql  /dump.sql  /.DS_Store
/app.js.map  /main.js.map  /bundle.js.map
/.well-known/security.txt  /robots.txt  /sitemap.xml
/swagger.json  /openapi.json  /api-docs  /graphiql
/actuator  /actuator/env  /actuator/health  /metrics  /debug  /phpinfo.php
/console  /admin  /server-status  /trace
```

Then follow up: a `.js.map` reveals source and sometimes API keys and internal hosts. An `/actuator/env` may expose configuration. Fetch a hit and read it, but redact secrets in the report — report the *class* of secret and its location, not the value.

## H-06 Default and weak credentials

| | |
|---|---|
| CWE | CWE-1392 Use of Default Credentials · CWE-798 · CWE-521 |
| WSTG | WSTG-ATHN-02 |

Only if `techniques.credential_attacks: true`. Try the documented default for the identified product on admin panels and management interfaces, one pair per service. Never spray.

## H-07 Subdomain takeover

| | |
|---|---|
| CWE | CWE-16 · CWE-350 Reliance on Reverse DNS Resolution · CWE-1021 |
| WSTG | WSTG-CONF-10 |

Only if `techniques.subdomain_takeover_probe: true`. A dangling CNAME to a deprovisioned SaaS host, or an unclaimed bucket. Confirm with a single fingerprint request (the provider's own "not found" page), and **do not claim the subdomain** — report the dangling record.

## H-08 TLS and transport

| | |
|---|---|
| CWE | CWE-319 · CWE-326 · CWE-327 |
| WSTG | WSTG-CRYP-01 |

TLS 1.0/1.1 accepted, a certificate name mismatch, an HTTP-only origin that accepts credentials, mixed content on the login page. Mostly Informational; a login over HTTP is High.

## H-09 Error handling and information disclosure

| | |
|---|---|
| CWE | CWE-209 Generation of Error Message Containing Sensitive Information · CWE-497 · CWE-200 |
| WSTG | WSTG-ERRH-01, ERRH-02 |

Trigger errors with a malformed body, a wrong type, a missing field, and an oversized value. A stack trace with framework versions is Low. A trace with source paths, SQL, connection strings, or internal hostnames is Medium. One finding for the app, not one per endpoint.

---

## Validation criteria

**Default to Informational for everything in this module.** A configuration finding moves up only with a demonstrated chain, and the chain must be in the same report:

| Alone | With |
|---|---|
| Missing CSP (Info) | A confirmed XSS → High |
| Permissive CORS (Info) | A cross-origin read of authenticated data → High |
| Missing HSTS (Info) | A reachable plaintext login → Medium |
| `.git` accessible (High on its own) | Source with secrets → Critical |

Anything you cannot chain stays Informational/Low. Write it up anyway — it is useful to the client — but state plainly that there is no demonstrated impact.
