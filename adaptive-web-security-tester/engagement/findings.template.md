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

## Discovered asset candidates

Candidates are not authorization. Do not probe a candidate until it matches an explicit allow rule.

| Candidate host/path | Source + date | Scope disposition | Checked? / method | Evidence / limit |
|---|---|---|---|---|
| | | | | |

## Feature inventory

Only features with evidence. A guess is not a feature.

| ID | Feature | Evidence (page/endpoint/spec op) | Endpoints | Auth | Roles | Data sensitivity | Module | Status |
|---|---|---|---|---|---|---|---|---|
| F-01 | | | | | | | | not-started |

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
