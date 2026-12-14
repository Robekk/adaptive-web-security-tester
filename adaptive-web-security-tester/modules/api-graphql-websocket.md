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

Find and read: `/openapi.json`, `/swagger.json`, `/api-docs`, `/v2/api-docs`, `/graphql` (introspection), `/graphiql`, `/playground`, `/.well-known/`, `/actuator`, `/metrics`, `/health`, source maps (`*.js.map`), and every `fetch`/`axios`/`graphql` call in the bundle.

A public OpenAPI spec is not a finding. **Undocumented, unauthenticated admin operations in it are.** Record the full operation list into the inventory before testing anything.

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

For each endpoint, try: `/v1/` for a `/v2/`, `/api/users` for `/api/v2/users`, trailing slash, `.json` suffix, lowercase/uppercase, `_` vs `-`, `/internal/`, `/admin/`, `/beta/`, `/legacy/`, `/mobile/`, `/graphql` for `/api/graphql`.

The old version frequently lacks the authorization fix the new one has. Diff your results.

## H-04 GraphQL specifics

| | |
|---|---|
| CWE | CWE-200 · CWE-639 · CWE-770 Allocation of Resources Without Limits · CWE-799 |
| WSTG | WSTG-APIT-01 |
| ASVS | V13.4.1, V13.4.2 |

1. **Introspection.** If it is on, dump the schema. Then look for mutations and fields the UI never calls — `adminUsers`, `exportAll`, `debugInfo`, `internalNotes`, `userByEmail`.
2. **Field-level authorization.** Query a field you should not reach on an object you *can* reach: `{ user(id:"<victim_c>") { email phone role internalNotes } }`. GraphQL resolvers often check the object but not each field.
3. **Nested traversal.** `{ viewer { organization { members { email } } } }` — walking a relationship chain to cross a boundary.
4. **Alias-based amplification** (bounded): repeat one query 50 times with aliases in a single request. If rate limiting is per-request and the app happily does 50 auth checks, that is a rate-limit bypass. Do not push to a resource-exhaustion test — `scope.yaml` forbids it.
5. **Introspection off?** Reconstruct field names from error suggestions ("did you mean..."), the JS bundle, and `__type` probes.
6. **Batching.** An array of operations in one request: does the rate limit count 1 or N? Does one failing auth check abort the batch?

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
