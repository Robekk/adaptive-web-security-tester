# Reporting

The report is the deliverable. A correct finding described badly gets closed as informational, or triaged as a duplicate.

---

## Structure

### 1. Executive summary (5–10 lines)

What was tested, when, against what scope. How many findings at each severity. The one or two things that matter most. No jargon, no payloads. A manager must be able to act on this paragraph alone.

### 2. Scope and method

- The authorization source/date and asset-to-scope map: authorized hosts, schemes, ports, paths, methods, and explicit exclusions.
- Candidate assets and dependencies that were excluded or left pending; identify them as not tested, never as findings.
- Endpoint/feature coverage with denominators where available (for example, spec operations reviewed / total), including roles/tenants and read/write flows covered.
- Features and methods explicitly **not** covered, and why (out of scope, blocked, unavailable, or out of budget).
- Test accounts and roles used; date range and request counts.
- Which WSTG areas were exercised and which were not.

This section protects you. "I tested the login" is worthless without the list of what you did not test.

### 3. Findings

Order by severity, then by ease of exploitation. One block each:

```markdown
### [High] BOLA in GET /api/v2/invoices/{id} lets any user read another tenant's invoices

| | |
|---|---|
| ID | F-03 |
| Severity | High (program: P2) |
| CVSS v4.0 | CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N (7.1) |
| CWE | CWE-639 Authorization Bypass Through User-Controlled Key |
| CAPEC | CAPEC-180 |
| WSTG | WSTG-ATHZ-04 |
| ASVS | V4.2.1 |
| Asset | https://app.example.com/api/v2/invoices/8842 |
| Roles | authenticated user (tenant A) → tenant B |

**Summary.** `GET /api/v2/invoices/{id}` returns the invoice of any tenant when the
id belongs to that tenant. The endpoint checks that the caller is authenticated but
never checks that the invoice belongs to the caller's organisation.

**Precondition.** Any self-registered account. No special role.

**Steps to reproduce.**
1. Sign in as `a@attacker.test` (tenant A). Create an invoice and note its id, 8841.
2. Sign in as `v@victim.test` (tenant B) in a second browser. Create an invoice; its id is 8842.
3. Back in tenant A's session:
   `GET /api/v2/invoices/8842 HTTP/1.1`
   `Authorization: Bearer <token A>`
4. The response returns tenant B's invoice, including `customer_name`,
   `billing_address`, and `total`.

**Evidence.**

Request — [poc/F-03-request.txt]
Response — [poc/F-03-response.txt], status 200, 4.1 KB

```http
GET /api/v2/invoices/8842 HTTP/1.1
Host: app.example.com
Authorization: Bearer eyJ...<redacted>
```

```http
HTTP/1.1 200 OK
Content-Type: application/json

{"id":8842,"tenant":"tenant-b","customer_name":"PT Contoh","total":48200000,
 "lines":[ ... ]}
```

Control: the same request with tenant A's own id 8841 returns only tenant A's
invoice. The same request without a token returns 401. Removing the `X-Tenant`
header changes nothing, so the tenant is taken from the object, not the session —
which is what makes this a missing object-level check rather than a header bug.

**Impact.** Any of the service's users can read any other tenant's invoices,
including customer names and billing amounts, by iterating a sequential id.
With roughly 9,000 invoices issued, a script running at 1 req/s reads the whole
book in under three hours.

**Remediation.** Scope the query by the caller's tenant on the server:
`WHERE id = ? AND tenant_id = :session_tenant`. Do not rely on the `X-Tenant`
header. Apply the same scoping to every endpoint under `/api/v2/invoices/`,
including `/{id}/pdf` and `/{id}/lines`, which share the handler.

**Notes and limits.** We confirmed read access. We did not attempt a write
(`PATCH`) outside our own test objects. We limited enumeration to three
consecutive ids on our own two tenants.
```

### 4. Coverage appendix

Include the asset-to-scope map (authorized, excluded, pending), endpoint/role coverage and denominators, test modules/hypotheses, results, and limits. Show gaps and untested items explicitly; do not imply that a blank or excluded row was tested.

### 5. Out-of-scope observations

Keep out-of-scope relationships brief and clearly label them `not tested`. Do not publish secrets or imply that an excluded or pending asset was tested.

---

## Writing rules

- **Title = impact in the target's words.** "BOLA in GET /api/v2/invoices/{id} lets any user read another tenant's invoices", not "IDOR vulnerability". It must read as a sentence a human wrote.
- **Reproduction steps must be copy-pasteable by a triager who has never seen the app.** Numbered. Every value, every header, every URL. No "and then use your token".
- **Redact secrets, keep structure.** `<redacted>` in the value, real field names and lengths. A triager needs to see *that* a token was returned, not the token.
- **Prove the control case.** Always show the request that *should* fail and does, next to the one that does not. It separates a finding from a misunderstanding of the feature.
- **State what you did not do.** Every finding has a "limits" line. It is what makes the rest believable.
- **No payload dumps.** One payload that works, not twelve that might.
- **No claims you did not verify.** Delete "could lead to full compromise" unless you did it.
- **One finding, one issue.** Split a chain into its links, and cross-reference.
- **English or Indonesian?** Use `engagement.language`. Indonesian reports: keep technical terms in English (endpoint, payload, token, request), write the narrative in Indonesian, and use "Dampak" / "Langkah reproduksi" / "Perbaikan" as headings.

---

## Before you submit

- [ ] Every finding reproduced twice, from a clean session.
- [ ] Every finding has a control case in the report.
- [ ] No real user data, secrets, or tokens in the report — checked by reading the whole document once.
- [ ] Duplicate check done against the program's disclosed reports.
- [ ] Known-issues / out-of-scope list checked; severity matches the program's scale.
- [ ] CVSS vectors recomputed once, not copied from memory.
- [ ] Asset in the report is in `scope.yaml`, and no redirect or second-hop destination escapes its separate allow rule.
- [ ] No excluded or pending asset was contacted; verify the scope map.
- [ ] The reproduction works when followed literally by someone else.
- [ ] Coverage appendix lists what was not tested.

## Platform-specific notes

- **HackerOne** — title field is what gets searched, so make it descriptive. Severity is set by you and can be disputed; be ready to defend with the CVSS breakdown. Attach the raw request files rather than pasting huge blobs.
- **Bugcrowd** — VRT category affects priority; pick the closest exact category instead of a generic one.
- **Email / internal** — lead with the executive summary, put the most severe finding first, and attach the full report as a file.
- **Any platform** — if a finding is borderline, submit it with an honest severity and an honest limitation rather than inflating it. A closed-as-informational hurts less than a closed-as-n/a for exaggeration.
