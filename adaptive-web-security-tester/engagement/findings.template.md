# Engagement: <name>

> Copy to `engagement/findings.md` at the start. Update in place — never re-recon from scratch.
> Status values: `not-started` · `in-progress` · `done` · `blocked`

## Engagement state

| Field | Value |
|---|---|
| Scope file | `engagement/scope.yaml` |
| Authorization confirmed | no |
| Modules run | — |
| Modules remaining | — |
| Requests used / budget | 0 / — |
| Stop condition hit | — |
| Recon coverage | not-started · partial · reconciled within authorized plan |
| Recon limits | — |

## Recon source coverage

Mark every applicable source/method. `not run` is not clean; explain why. Add rows for program-specific sources.

| Source / method | Status (done / not authorized / not available / blocked / not run) | Evidence or counts | Limits / note |
|---|---|---|---|
| Program scope and exclusions | | | |
| User-provided URLs/docs/HAR/spec/source | | | |
| In-scope app navigation (anonymous + permitted roles) | | | |
| robots.txt / sitemap / security.txt / API docs | | | |
| Browser network/API operations | | | |
| In-scope JavaScript and exposed source maps | | | |
| Passive DNS / certificate transparency | | | |
| Wayback / public search | | | |
| Subdomain DNS/liveness checks (only if authorized) | | | |
| Port scan/fingerprinting (only if authorized) | | | |
| Directory/content discovery (only if authorized) | | | |

## Asset-to-scope map

Every candidate gets a disposition. A discovered relationship never grants authorization; `PENDING` means do not contact it.

| ID | Host/IP | Relationship | Discovery source/date | Allow-rule reference | Scheme/port/path/method match | Deny match | Disposition + reason | Evidence / last checked |
|---|---|---|---|---|---|---|---|---|
| A-01 | | first-party / wildcard / vendor / CDN / tester-controlled / unknown | | | | | PENDING | |

## Endpoint and feature map

Inventory observed routes and operations, not just page names. Split different methods, roles, API versions, and state-changing actions into separate rows. Inferred leads stay `open question` until safely verified.

| ID | Parent page/flow | Host + scheme:port | Method + path / operation ID | Auth / role / tenant | Object/data + read/write/side effect | Evidence + observed/inferred | Scope rule / disposition | Module | Status |
|---|---|---|---|---|---|---|---|---|---|
| F-01 | | | | | | | | | not-started |

## Dependency and redirect map

Record cross-host links, API calls, OAuth destinations, webhooks, URL fetches, CNAMEs, and redirect targets as relationships. Do not follow or probe a destination unless it independently maps to an `AUTHORIZED` rule; for server-side fetches, it must also appear in the matching `ssrf_destinations` (HTTP[S]) or `ssrf_non_http_targets` list.

| Source feature | Destination host/scheme:port/path | Relationship type | Evidence | Separate scope rule | Disposition | Followed/tested? |
|---|---|---|---|---|---|---|
| | | | | | PENDING | no |

## Attack surface notes

- Auth mechanism observed:
- Session / token type:
- Frameworks and versions observed:
- Third-party integrations (and whether they are in scope):
- Interesting parameters / object ids seen:
- Errors or stack traces seen:

## Hypotheses

| ID | Feature | Hypothesis | Precondition | Status | Reason |
|---|---|---|---|---|---|
| H-01 | F-01 | | | open | |

## Confirmed findings

| ID | Title | Severity | CVSS | CWE | Endpoint | Reported |
|---|---|---|---|---|---|---|
| — | — | — | — | — | — | — |

## Ruled out (keep this — it is worth as much as the findings)

| Feature | Hypothesis | Why it was rejected | Evidence |
|---|---|---|---|

## Open questions / blocked

| Question | Blocked on | Since |
|---|---|---|

## Tested with no finding observed

List the exact endpoints and test classes that produced no confirmed issue, with scope/method limits, so later sessions do not repeat them. This is not a claim that the target is clean.
