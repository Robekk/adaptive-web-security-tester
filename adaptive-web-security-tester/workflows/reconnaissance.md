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

## Phase 1 — Passive-first source review

Review applicable sources in this order, recording each as `done`, `not authorized`, `not available`, `blocked`, or `not run`:

1. **Authorization/program scope** — allowed assets, exclusions, rate limits, and prohibited methods. This is the source of truth, not search results.
2. **User-provided material** — URLs, screenshots, HAR files, source, OpenAPI/Swagger specs, app documentation, test accounts, prior reports.
3. **In-scope app navigation** — public pages and, when test accounts are provided, the user journeys available to each permitted role. Record links, forms, route patterns, API calls, and role boundaries. Avoid state-changing actions unless explicitly authorized and safe test data is used.
4. **Published app metadata** — `robots.txt`, `sitemap.xml`, `security.txt`, and documented API/schema endpoints on an explicitly allowed host and path. A disallow entry is a discovery hint, not permission to visit the path.
5. **Client-side/API surface** — JavaScript bundles loaded by an in-scope page, browser network activity, source maps if directly exposed in scope, API specs, GraphQL schema when permitted. Extract route/operation names, parameter shapes, auth requirements, and integration names; do not dump whole bundles/specs into context.
6. **External passive sources** — certificate-transparency/passive DNS data, Wayback/other archives, and search-engine results only when `passive_external_recon: true`. Search exact authorized domain names. Treat every result as a dated lead: historical URLs may no longer exist, and a result never authorizes a live request.

For each relevant feature or endpoint, add an evidence-backed inventory row and route it through `SKILL.md` §2. Record source, observation date, host/path, auth/role, and whether it was verified live. Avoid duplicating equivalent routes; preserve distinct methods, API versions, and role contexts where behavior may differ.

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
- **Directory/content discovery:** requires `content_discovery: true` and a nonzero per-host request budget; `fuzzing` must also be enabled if the method sends guessed inputs. Use a small, documented wordlist and the configured rate/concurrency limits. Stop at the budget or any service instability. Never brute-force credentials.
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
