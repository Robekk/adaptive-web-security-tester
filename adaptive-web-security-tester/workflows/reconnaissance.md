# Workflow — Authorized Reconnaissance

Use this workflow before routing discovered features to the vulnerability modules. Recon builds a bounded, evidenced map; it does not prove that a target is secure. Read `engagement/scope.yaml` first. If the file is missing, incomplete, or ambiguous, stop before sending requests.

## Safety and truth rules

- A root domain is not blanket authorization for its subdomains, sibling domains, IPs, cloud accounts, vendors, or archived URLs. Only the exact host/path/method rules in `scope.yaml` are testable. A wildcard is valid only when the program explicitly grants it.
- Keep discovered assets as **candidates** until scope is checked. Do not resolve, request, scan, or otherwise touch an out-of-scope candidate. Record it as `out-of-scope — not tested` without probing it.
- Separate passive source review from active interaction. Public search, certificate-transparency or archive results can reveal leads; they do not grant permission to probe those assets. Use these sources only when `techniques.passive_external_recon` is enabled and program rules permit it.
- DNS resolution, automated crawling, port scans, path guessing, and fuzzing are active actions. Run them only when the matching `techniques` switch is enabled, the target is explicitly in scope, and the relevant budget is nonzero. Manual read-only browsing of explicitly allowed app pages is not automated crawling. Check every request against scope and budget.
- Never claim a tool ran if it is unavailable. Record `not available`, `not authorized`, `blocked`, or `not run` rather than silently treating missing coverage as clean.
- Do not use discovered credentials, tokens, API keys, or personal data. Redact secrets in notes; do not test a credential against another service. A version/banner or exposed route is a lead, not by itself a vulnerability.
- Do not promise exhaustive discovery. The honest claim is coverage of named sources and authorized methods during this engagement.

## Phase 0 — Establish bounds

1. Read `scope.yaml`; list authorized roots, exact hosts, paths, methods, test accounts, time windows, denied assets, techniques, and remaining budgets.
2. Record which tools and inputs are actually available: browser, HTTP client, DNS lookup, permitted passive datasets, source/spec files, and authenticated test accounts. Do not assume shell tools such as `subfinder`, `httpx`, `nmap`, or `ffuf` exist.
3. Create the source coverage ledger in `engagement/findings.md` before discovery. Every row must end with a status and a short limit/evidence note.
4. If the user asks for recon but scope only authorizes the main website, do not expand authorization based on findings. Ask for updated written scope before touching newly discovered hosts or paths.

## Phase 0.5 — Build the scope map (blocking)

Treat scope as a rule-matching problem, not a guess about who owns a domain.

1. Preserve the authorization source and exact rule wording in the engagement notes: URL/document, program name, review date, eligible time window, and any exclusions or method restrictions. If scope changed, record which version is current.
2. For each discovered or named asset, create a mapping row with: exact hostname/IP; asset relationship (`first-party`, `explicit wildcard`, `vendor`, `CDN/shared`, `tester-controlled`, `unknown`); discovery source/date; matching allow-rule reference; scheme, port, path, and method; matching deny rules; and final disposition (`AUTHORIZED`, `EXCLUDED`, or `PENDING`). Only `AUTHORIZED` assets may receive requests.
3. Match each request against **all** dimensions in one allow entry. `host` is exact. Normalize DNS names case-insensitively (IDNA form and an optional trailing dot); compare IP literals as parsed addresses, never by text suffix. `wildcard_host` must be copied from the written scope exactly; `*.example.com` matches subdomains on a label boundary, not `notexample.com`, and does not include bare `example.com` unless the scope says it does. A more specific denial overrides a broad allow. If an allow and exclusion conflict or the text cannot be mapped unambiguously, mark `PENDING` and do not test.
4. Scheme, port, path, and method are all required dimensions. Empty or missing fields authorize nothing; never assume HTTPS, port 443, all paths, or all methods. A path glob such as `/api/*` is not permission for a different host or method; query strings never widen host scope. Normalize the URL once for comparison. If encoded slashes, dot segments, backslashes, userinfo, alternate ports, or parser disagreement make the destination unclear, do not send it until the rule is clarified.
5. Evaluate every redirect `Location` as a new destination before following it. Never follow a cross-host redirect automatically. An IP found by DNS, a CNAME target, CDN address, API hostname in JS, vendor login, or archived hostname is a relationship/candidate—not an allow rule. Do not replace an authorized hostname with its CNAME/IP and scan that infrastructure.
6. Treat server-side destinations as separate assets. For SSRF, URL import, webhooks, or callbacks, the application endpoint and the destination it may contact each need authorization. HTTP(S) destinations must match `ssrf_destinations` and have remaining `ssrf_destination_requests`; non-HTTP schemes/resources must match `ssrf_non_http_targets`. Private/loopback targets additionally require `ssrf_internal_targets: true`; metadata also requires `cloud_metadata_probe: true`. A callback must be tester-controlled, match `callback_domain`, have a recorded authorization reference, and use its specific technique switch plus a nonzero `out_of_band_callback_attempts` budget. If no exact destination rule exists, skip the probe.

## Phase 1 — Passive-first source review

Review applicable sources in this order, recording each as `done`, `not authorized`, `not available`, `blocked`, or `not run`:

1. **Authorization/program scope** — allowed assets, exclusions, rate limits, and prohibited methods. This is the source of truth, not search results.
2. **User-provided material** — URLs, screenshots, HAR files, source, OpenAPI/Swagger specs, app documentation, test accounts, prior reports.
3. **In-scope app navigation** — public pages and, when test accounts are provided, the user journeys available to each permitted role. Record links, forms, route patterns, API calls, and role boundaries. Avoid state-changing actions unless explicitly authorized and safe test data is used.
4. **Published app metadata** — `robots.txt`, `sitemap.xml`, `security.txt`, and documented API/schema endpoints on an explicitly allowed host and path. A disallow entry is a discovery hint, not permission to visit the path.
5. **Client-side/API surface** — JavaScript bundles loaded by an in-scope page, browser network activity, source maps if directly exposed in scope, API specs, GraphQL schema when permitted. Extract route/operation names, parameter shapes, auth requirements, and integration names; do not dump whole bundles/specs into context.
6. **External passive sources** — certificate-transparency/passive DNS data, Wayback/other archives, and search-engine results only when `passive_external_recon: true`. Search exact authorized domain names. Treat every result as a dated lead: historical URLs may no longer exist, and a result never authorizes a live request.

## Phase 1.5 — Build the route and dependency graph

Create three connected maps in `engagement/findings.md`, not one flat list of domains:

1. **Asset graph:** candidate hostname/IP → relationship (first-party, vendor, CDN/shared, identity/payment/storage provider, tester-controlled, unknown) → discovery source/date → exact allow/deny rule → disposition. A dependency is recorded even when it is not authorized for testing.
2. **Application surface graph:** page or user journey → exact in-scope host/scheme/port → HTTP method + route/API operation ID → auth state, role and tenant → object/data class → read/write/side effect → evidence → scope rule → candidate module. Keep methods, API versions, roles, and object types as separate rows where authorization may differ. For an API spec, record operations discovered/reviewed/tested counts and operation IDs; for navigation, record the pages/flows and roles actually walked.
3. **Dependency/redirect graph:** source feature → destination host/scheme/port/path → edge type (browser API, OAuth, webhook, URL fetch, redirect, CNAME, CDN/storage) → destination scope decision. Never follow a redirect or send a request to a dependency unless its own rule is `AUTHORIZED`; server-side fetches also need an exact `ssrf_destinations` entry.

Label evidence `observed` (seen in a permitted live response/flow), `source-derived` (spec, JS, archive, docs), or `inferred`. A source-derived or inferred route is a lead until verified through an authorized request; an inferred feature alone must not trigger active tests. Preserve evidence source/date and whether live verification happened. Do not deduplicate distinct methods, API versions, roles, or state transitions. Use counts as denominators and call out every unwalked role, unreviewed operation, or inaccessible flow.

## Phase 2 — Candidate asset handling

Subdomain discovery is useful only when it does not turn into unauthorized probing:

1. Collect candidate names from permitted passive sources or user-provided scope material. Keep the source and observation date.
2. Compare candidates against `allowed` and `denied` rules literally. Do not infer wildcard permission from a shared parent domain, branding, DNS relationship, or certificate.
3. Only for explicitly allowed candidates, and only if `subdomain_resolution: true`, perform budgeted DNS resolution. HTTP liveness checks separately require `subdomain_http_checks: true` and a request budget. Record each method and result. Do not scan shared CDN/cloud IPs or expand to adjacent IP ranges.
4. Record every candidate as `in-scope and checked`, `in-scope but not checked`, `out-of-scope — not tested`, or `unresolved`. Do not label the candidate set complete unless its source coverage and limits are stated.

## Phase 3 — Conditional active discovery

These methods are opt-in. Skip them unless both the scope switch and the corresponding request budget permit the action.

- **Port scanning/fingerprinting:** requires `port_scanning: true`, explicit host/port authorization, and a nonzero port-check budget. No CIDR/range scans, high-rate scans, or probing shared infrastructure. Record ports, protocol, observation time, and uncertainty. Do not turn a banner/version into an exploit attempt without a separate authorized test plan.
- **Automated crawling:** requires `automated_crawling: true` and a nonzero crawl-request budget. Keep it within explicitly allowed paths, honor rate/concurrency limits, and do not follow links to a different host unless that host is separately allowed.
- **Directory/content discovery:** requires `content_discovery: true` and a nonzero per-host request budget. Guessed paths/inputs additionally require `fuzzing: true`; use only a small, documented list, one request per candidate, and the configured rate/concurrency limits. Stop at the budget or any service instability. Never brute-force credentials.
- **Subdomain HTTP checks:** only use for exact allowed hosts, with `subdomain_http_checks: true` and a request budget. A tool's output does not establish scope or vulnerability.

If an active method is not permitted, mark it `not authorized`; do not compensate by using another unapproved tool or source.

## Phase 4 — Reconcile and report coverage

Before concluding recon, reconcile the ledger:

- Every source is marked with a status; missing tools, permissions, credentials, time, and budgets are visible.
- Every discovered host candidate has a scope disposition; every tested host/path has evidence that it matched scope.
- Every discovered app feature/API operation has an inventory entry or a documented reason it was excluded.
- Distinguish **observed**, **tested**, **not tested**, and **not discoverable from available sources**. “Not observed” is not the same as “absent.”
- State counts where useful (for example, routes in spec vs reviewed, candidate hosts vs in-scope candidates checked) and the sources used. Counts need a denominator; “tested the site” is not a coverage statement.
- Report results as “no confirmed findings in the tested coverage,” never “the target is clean/secure.” If any applicable source or method was blocked, unavailable, unauthorized, or over budget, label coverage `partial` and explain why.

A finished ledger means the authorized plan was reconciled, not that every possible asset or vulnerability was found. Continue with the feature-specific modules for the mapped attack surface; recon alone does not substitute for testing.
