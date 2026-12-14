# Module — Authorization (IDOR / BOLA / BFLA / tenancy)

**Trigger:** any endpoint that takes an object reference from the client. Concretely: `/{id}`, `?userId=`, `uuid` in path, numeric ids in a list response, tenant/org slugs, `X-Org-Id` headers, sharing links, invite tokens, export/download URLs, admin panels, "switch account" features, and any request body containing `role`, `plan`, `ownerId`, `isAdmin`, `permissions`.

This module is where most modern bug bounty money is. It is also where most false positives are. Be slow and precise.

**You need two tenants.** `attacker_a` and `victim_c` must be in **different organisations**, not two accounts in one org. Cross-account in one tenant is expected behaviour in many apps and is not a finding. If `scope.yaml` has no second tenant, stop and ask before claiming a tenancy bug.

---

## Method: build the map before you test

For every feature in scope, write down: the object type, its id format, the endpoints that read it, the endpoints that write it, and which role is *supposed* to reach it.

Id format tells you where to spend effort:

- **Sequential integers** → highest value to test, cheapest to reason about.
- **UUIDv4 / random** → still testable: harvest your own ids, and check whether the server verifies ownership. Entropy does not replace an access check. Also check whether any list endpoint or public page leaks other users' UUIDs.
- **Opaque / signed** → test decode and replay, and whether swapping a nested id inside a signed payload is re-verified.

---

## H-01 BOLA / IDOR — read

| | |
|---|---|
| CWE | CWE-639 Authorization Bypass Through User-Controlled Key · CWE-862 Missing Authorization · CWE-863 Incorrect Authorization |
| WSTG | WSTG-ATHZ-04, ATHZ-02 |
| ASVS | V4.1.2, V4.2.1, V13.1.4 |
| CAPEC | CAPEC-180 · CAPEC-122 |

Procedure:

1. As `victim_c`, create an object. Record every id it returns (nested ids too: attachment id, message id, invoice line id).
2. As `attacker_a`, request the same endpoint with the victim's id.
3. Record status, body, and body *length*.
4. Then try the variants that find the real gaps: the same object through a **different** endpoint (`/api/orders/{id}`, `/api/orders/{id}/pdf`, `/api/v2/orders/{id}`, `/api/orders/{id}?fields=full`, `/api/orders/{id}/items`), through an **export** endpoint, through a **search** filter, and with the id in the body instead of the path.

**Validation:** you must show the victim's data in the response (a field value you set deliberately, like a marker string in the victim's object, is the cleanest proof). A 200 with `{}` proves nothing. A 403 that becomes 200 after removing a header is not a bypass until the action succeeds.

## H-02 BOLA — write / delete / state change

| | |
|---|---|
| CWE | CWE-639 · CWE-862 · CWE-863 · CWE-566 Authorization Bypass Through User-Controlled SQL Key |
| WSTG | WSTG-ATHZ-04 |

Same procedure with PUT/PATCH/DELETE. This is higher severity than read.

**Hard limit:** never modify or delete `victim_c`'s real data destructively. Use throwaway objects created for the test, and prefer writing a harmless marker field. If the only way to prove a delete is to delete, delete an object you created as `victim_c` for exactly that purpose, and say so in the report.

## H-03 BFLA — function level

| | |
|---|---|
| CWE | CWE-862 · CWE-863 · CWE-269 Improper Privilege Management · CWE-285 |
| WSTG | WSTG-ATHZ-02, ATHZ-03 |
| ASVS | V4.1.3, V4.1.5, V13.1.4 |

Call admin-only endpoints as a normal user. Then call them with **no** authentication at all. Then call them with a token from a different role.

Enumerate the admin surface from: JS bundles, source maps, the OpenAPI spec, `/api/docs`, error messages, and the admin UI's own network tab (the UI hiding a button is not a control — the endpoint is).

## H-04 Tenancy and multi-org

| | |
|---|---|
| CWE | CWE-639 · CWE-284 · CWE-1220 Insufficient Granularity of Access Control |
| WSTG | WSTG-ATHZ-02, ATHZ-04 |

- Change `X-Org-Id`, `X-Tenant`, an org slug in the path, or an `orgId` in the body to `victim_c`'s org while holding `attacker_a`'s session.
- Invitations: accept another org's invite token, or re-invite yourself into a tenant.
- Cross-tenant search, global list endpoints, autocomplete, "recent items", notification feeds, and stats aggregates.
- `attacker_a` in two orgs, with the same email — does switching orgs leak the other org's session state?

## H-05 Mass assignment / privilege escalation by body

| | |
|---|---|
| CWE | CWE-915 Improperly Controlled Modification of Dynamically-Determined Object Attributes · CWE-472 External Control of Assumed-Immutable Web Parameter · CWE-1321 |
| WSTG | WSTG-BUSL-02 |
| ASVS | V5.1.2 |

In a PATCH/update request, add fields that the UI never sends: `role`, `roles[]`, `isAdmin`, `permissions`, `plan`, `tier`, `credits`, `balance`, `verified`, `tenantId`, `ownerId`, `createdAt`, `status: "approved"`. Re-read the object afterwards as a *fresh* session to confirm persistence.

Also try JSON key pollution: `{"__proto__": {...}}`, `{"constructor": {"prototype": {...}}}`.

## H-06 Reference in headers, cookies, and hidden params

| | |
|---|---|
| CWE | CWE-639 · CWE-565 Reliance on Cookies without Validation · CWE-384 |

A cookie or header carrying `userId`, `tenant`, `role`, or `account` is a client-side authorization decision — treat it as a finding candidate immediately. Change it, base64-decode and re-encode it, or re-sign it if the signature is not verified.

## H-07 Sharing, publishing, and access by link

| | |
|---|---|
| CWE | CWE-639 · CWE-200 Exposure of Sensitive Information · CWE-1385 |
| WSTG | WSTG-ATHZ-04 |

- Public share links: is the token the *only* control? Is it revoked when the object is unshared? Is it guessable/sequential?
- Does an "unlisted" link still appear in search or in the sitemap?
- Does setting `visibility: "private"` actually remove public access, or only hide the UI?
- Exports and generated PDFs/CSVs: are they in a predictable bucket path, and does the signed URL expire?

---

## Validation criteria

Reportable when: **`attacker_a` reads or changes data belonging to `victim_c`, in a different tenant/org, and the data is a real object with real content.**

Not reportable:

- 403/404 differences that reveal only existence (that is enumeration — Low).
- A "no access" page that still renders the object's *title* only, unless the title itself is sensitive.
- Any behaviour reproduced using two accounts inside the same organisation, without checking whether same-org access is by design.
- A UI-only restriction. Always hit the API.

Ask the app: does the docs, the help centre, or a legitimate role explain this access as intended? Write the answer in the finding's Notes.
