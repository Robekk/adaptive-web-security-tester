# Adaptive Web Security Tester

A skill for an AI agent that does authorized web and API security testing the way a
professional pentester works: it looks at what the application actually does, then tests
only what that surface can plausibly break.

Most security skills hand the model a fixed checklist, so it sprays XSS payloads at an app
that has no HTML output and never checks whether the invoice endpoint next door returns
another tenant's data. This one routes instead. A login form loads the authentication
module; a numeric id in a path loads the authorization module; nothing observed means
nothing tested.

## What is in here

```
adaptive-web-security-tester/
├── SKILL.md                          the core: authorization gate, five-phase loop,
│                                     feature→module routing table, output contract
├── engagement/
│   ├── scope.template.yaml           hosts, budgets, forbidden techniques, test accounts
│   └── findings.template.md          recon coverage, feature inventory, findings log
├── workflows/
│   └── reconnaissance.md             passive-first discovery + explicit active-recon gates
├── modules/                          read one at a time, on demand
│   ├── authentication.md             login, MFA, reset, session, enumeration
│   ├── authorization.md              BOLA/IDOR, BFLA, tenancy, mass assignment
│   ├── file-upload.md                upload, import, traversal, CSV injection
│   ├── injection.md                  SQLi, NoSQL, command, SSTI, LDAP, XXE, CRLF
│   ├── xss-client-side.md            reflected, stored, DOM, CSP, open redirect
│   ├── ssrf-url-fetch.md             internal reach, filter bypass, blind SSRF
│   ├── oauth-jwt.md                  redirect_uri, state, JWT, SAML, token lifetime
│   ├── api-graphql-websocket.md      API surface, GraphQL, WebSocket, batching
│   ├── business-logic-payment.md     price tampering, coupons, races, workflows
│   └── config-cors-cache.md          CORS, headers, caching, exposed files, TLS
└── references/                       opened only when a module says so
    ├── cwe-masterlist.md             130 unique CWEs, deduplicated
    ├── severity-cvss.md              CVSS v4.0 reasoning + program severity mapping
    └── reporting.md                  bug bounty report structure
```

## Design decisions

**Conditional testing with honest coverage.** Recon uses a source ledger and separates candidate discovery from authorized testing. Each active method is opt-in and budgeted; the routing table in `SKILL.md` names the exact test module for each evidenced feature. A partial survey can never be reported as “clean.”

**Authorization is a file, not a paragraph.** `engagement/scope.template.yaml` maps exact hosts or explicitly granted wildcards, schemes, ports, paths, methods, exclusions, budgets, and techniques. Recon builds asset, endpoint/role, and dependency maps against the source rule; denials win, and redirects, CNAMEs, links, or server-side fetches never inherit scope.

**Impact before severity.** Each module separates a signal from a finding, and lists the
false positives that get reports closed: a reflected marker is not XSS, a 200 with an empty
body is not IDOR, a missing header is informational unless it is chained.

**Verified identifiers.** CWE names and CAPEC mappings were checked against
`cwe.mitre.org` and `capec.mitre.org`; WSTG ids against the v4.2 index; ASVS ids against
`OWASP/ASVS` v4.0.3. `SKILL.md` carries a reference-integrity section so the agent does not
invent an id it half-remembers. Notably, CAPEC-639 is "Probe System Files", not IDOR, and
ASVS 4.0.3 has no OAuth chapter — V10 is Malicious Code.

## Install

The skill is a folder, not a single file. `SKILL.md` refers to `modules/` and
`references/` by relative path, so keep the tree intact.

Download `adaptive-web-security-tester.zip` from the latest
[Actions run](../../actions), extract it, and add the folder to your agent's local skill
library. For OpenBot: Settings → Skills → Local skills.

`adaptive-web-security-tester.bundle.md` is the same content as one file with
`=== FILE: <path> ===` markers, for a target that only accepts a single file. Split it
before use if the agent needs to load modules selectively.

## Use it carefully

This skill tells an agent to send requests to a live application. Before the first one it
requires written authorization and a filled-in scope file, and it forbids denial of service,
destructive writes, real malware, and exfiltration of real personal data regardless of what
the scope text says. Those are instructions, not sandboxing: if your agent runtime runs
without per-action confirmation, the scope file is only as strong as the model following it.
Read `SKILL.md` §0 before you point it at anything.

## Scope of testing

The reference data was verified; the testing methodology has not been run against a live
target here. Treat module hypotheses as a starting point that still needs validating on a
real application.
