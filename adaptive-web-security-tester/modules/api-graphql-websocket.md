# Module — API, GraphQL, and WebSocket

**Trigger:** a JSON REST API (especially one with an OpenAPI spec), a GraphQL endpoint, a WebSocket, a mobile app's API, versioned endpoints (`/v1/`, `/v2/`), batch/bulk endpoints, an exposed `/swagger`, `/api-docs`, `/graphql`, or a hidden `/internal` API discovered in a JS bundle.

This module is about the surface that the web UI does not show you. The UI is a client; the API is the application.

---

## H-01 API surface discovery (still passive)

| | |
|---|---|
| CWE | CWE-200 Exposure of Sensitive Information · CWE-16 Configuration |
| WSTG | WSTG-CONF-02, CONF-04 |
| ASVS | V13.2.2, V13.1.5 |

Start with user-provided specifications, in-scope browser traffic, and routes referenced by in-scope JavaScript. The paths below are common locations, not permission to probe them: request a path only when it is already documented/linked or when `techniques.content_discovery: true`, `techniques.fuzzing: true` for guessed paths, its request budget is nonzero, and the exact host/path/method is allowed. GraphQL introspection additionally requires `techniques.graphql_introspection: true`; do not send introspection as a discovery shortcut.

Common documented candidates include `/openapi.json`, `/swagger.json`, `/api-docs`, `/v2/api-docs`, `/graphql`, `/graphiql`, `/playground`, `/.well-known/`, `/actuator`, `/metrics`, `/health`, source maps (`*.js.map`), and `fetch`/`axios`/`graphql` calls found in an in-scope bundle. Record candidates before requesting them; do not dump full specifications or bundles into context.

A public OpenAPI spec is not a finding. **Undocumented, unauthenticated admin operations in it are.** Record operation totals and reviewed coverage before testing anything.

## H-02 BOLA/authorization at API scale

| | |
|---|---|
| CWE | CWE-639 · CWE-862 · CWE-863 |
| WSTG | WSTG-ATHZ-02, ATHZ-04 |

Run `authorization.md` against the spec — but do it systematically, endpoint by endpoint, and record coverage. This is the highest-yield activity in most API programs.

**Method:** for every operation with a path parameter, do the two-tenant test. Every `GET` first, then state-changing ones within the write budget.

## H-03 Version and shadow endpoints

| | |
|---|---|
| CWE | CWE-288 · CWE-1059 Insufficient Technical Documentation (as a proxy for forgotten surface) |
| WSTG | WSTG-CONF-05 |

These guessed variants are active content discovery. Test them only when each resulting path is allowed, `techniques.content_discovery` and `techniques.fuzzing` are enabled, and the request budget is nonzero. Prefer versions/routes already evidenced by the spec, JS, or browser traffic; those are mapped candidates, not permission to expand host or path scope. Never guess a new hostname.

For an authorized variant, compare the same operation and role across versions. An old version may lack an authorization fix; treat it as a separate operation in the endpoint map and record the comparison.

## H-04 GraphQL specifics

| | |
|---|---|
| CWE | CWE-200 · CWE-639 · CWE-770 Allocation of Resources Without Limits · CWE-799 |
| WSTG | WSTG-APIT-01 |
| ASVS | V13.4.1, V13.4.2 |

1. **Introspection.** Only send introspection queries when `techniques.graphql_introspection: true`, the endpoint is explicitly in scope, and request budget remains. If enabled, record operation/field counts and inspect only the relevant schema portions; fields absent from UI traffic are leads, not findings.
2. **Field-level authorization.** Query a field you should not reach on an object you *can* reach: `{ user(id:"<victim_c>") { email phone role internalNotes } }`. GraphQL resolvers often check the object but not each field.
3. **Nested traversal.** `{ viewer { organization { members { email } } } }` — walking a relationship chain to cross a boundary.
4. **Alias/batch behavior.** Only when `techniques.graphql_batching: true`, the endpoint is in scope, and `graphql_operations_per_request` is nonzero. Stay at or below that cap, use only harmless test-account queries, and stop if latency/errors rise; no amplification or resource-exhaustion testing.
5. **Introspection disabled.** Do not use `__type` or error-suggestion probes to bypass a disabled introspection permission. Use existing in-scope JS/spec/browser evidence instead.
6. **Batching.** Treat batch behavior as a separate authorized hypothesis; only test it under the same `graphql_batching` switch and operation cap.

## H-05 WebSocket

| | |
|---|---|
| CWE | CWE-1385 Missing Origin Validation in WebSockets · CWE-346 · CWE-345 · CWE-639 |
| ASVS | V14.5.2, V13.1.3 |
| WSTG | WSTG-CLNT-10 |

- **Handshake auth.** Connect with no token, an expired token, and another user's token. Many stacks authenticate on HTTP but forget the upgrade.
- **Origin.** Send a handshake with `Origin: https://evil.example`. If it is accepted *and* the socket carries authenticated actions, that is CSWSH.
- **Message-level authorization.** After a valid connection as `attacker_a`, send a message referencing `victim_c`'s object id — subscriptions are often unfiltered.
- **Channel join.** If there is a `subscribe`/`join` action, subscribe to another tenant's channel.
- **No per-message checks.** Authorization done once at connect, never again.

## H-06 Mass assignment and over-fetching in API bodies

| | |
|---|---|
| CWE | CWE-915 · CWE-201 Insertion of Sensitive Information Into Sent Data |
| WSTG | WSTG-BUSL-02 |

Send the object back with extra fields (`role`, `isAdmin`, `credits`, `ownerId`, `verified`). And for reads: does the API return more fields than the UI uses? Compare a "public profile" response with your own — extra fields in the public one (email, phone, internal id, password hash, API key) is a real finding, often High.

## H-07 Rate limiting and quotas on the API

| | |
|---|---|
| CWE | CWE-770 · CWE-799 Improper Control of Interaction Frequency · CWE-307 |
| WSTG | WSTG-BUSL-05 |

Test only that the limit exists and is enforced, within `max_requests_per_endpoint`. Look for: limit applied per IP but not per token (change the token, keep the IP), per endpoint but not across the batch, or only on the web route and not the mobile route.

**Trap:** no rate limit on a search endpoint is Informational. A bypassable rate limit on *login* is Medium, and only High with a demonstrated brute force.

---

## Validation criteria

Same bar as `authorization.md`: cross-tenant data with content is a finding; a 200 with an empty body is not. For GraphQL, show the field returning another tenant's value. For WebSocket, show the message delivered across a boundary or an action taken as another user.

Record in `findings.md` a coverage table of operations tested vs total, because "I tested the API" without a denominator is not evidence.
