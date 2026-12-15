# Module — SSRF and server-side URL fetching

**Trigger:** any place the server fetches a URL or reaches a host on the user's behalf. Concretely: "import from URL", avatar/image by URL, link unfurling and preview cards, webhook configuration, RSS/feed import, PDF/HTML-to-PDF or screenshot services, oEmbed, SSO/OIDC metadata URL, WSDL/SOAP endpoint, "test connection" buttons, proxy features, and any parameter that is a URL, host, port, or IP.

**Read the fetcher's own behaviour first.** Use only an exact destination listed in `ssrf_destinations` that you control or that the written scope explicitly authorizes. Do not test an arbitrary public URL just to learn the response behavior.

## Second-hop scope gate (blocking)

The in-scope application endpoint does not authorize the destination the server fetches. Before each SSRF hypothesis, confirm both (1) the app endpoint matches `allowed` and (2) the exact HTTP(S) destination scheme, host/IP, port, and path matches one `ssrf_destinations` entry. Every redirect hop must be checked separately. If the destination is private/loopback, require `techniques.ssrf_internal_targets: true` as well; metadata requires `cloud_metadata_probe: true` and an exact destination entry. `file`, `gopher`, `dict`, or other non-HTTP schemes require `ssrf_non_http_schemes: true` and an exact `ssrf_non_http_targets` scheme/resource entry. An empty applicable destination list means no fetch tests of that type.

Never retrieve credentials, session tokens, real PII, or cloud secrets. A safe reachability marker or harmless endpoint response is enough. If policy does not authorize a second-hop destination, record the hypothesis as `not authorized` and stop.

---

## H-01 Internal service reach

| | |
|---|---|
| CWE | CWE-918 Server-Side Request Forgery · CWE-441 Unintended Proxy or Intermediary · CWE-610 Externally Controlled Reference to a Resource in Another Sphere |
| WSTG | WSTG-INPV-19 |
| ASVS | V5.2.6, V12.6.1 |
| CAPEC | CAPEC-664 |

Only perform a probe when its exact destination, scheme, port, and path are authorized in `ssrf_destinations`; internal targets additionally require `techniques.ssrf_internal_targets: true`. Otherwise mark it `not authorized` and skip it.

1. **Loopback/private services.** No default probe list. Use only a specific approved address/port from `ssrf_destinations`; never sweep ports or adjacent addresses.
2. **Cloud metadata.** Requires `techniques.cloud_metadata_probe: true`, `ssrf_internal_targets: true`, and the exact metadata destination/path in `ssrf_destinations`. Use only a harmless reachability/metadata proof; never request credential or token paths.
3. **Non-HTTP schemes.** `file`, `gopher`, and `dict` are off by default. They require `techniques.ssrf_non_http_schemes: true` and an exact matching entry in `ssrf_non_http_targets`. Never read sensitive files or retrieve secrets; do not claim severity from reachability alone.

**Detection channels**, in order of reliability: response content from an allowlisted harmless marker; a title/filename/thumbnail derived from controlled content; a different error message; a different latency; a callback to the exact allowlisted `techniques.callback_domain` when enabled.

## H-02 Host and IP filter bypass

| | |
|---|---|
| CWE | CWE-918 · CWE-20 |
| WSTG | WSTG-INPV-19 |

If the application rejects an approved destination, test parser/filter variants only while the ultimate resolved destination remains within the exact `ssrf_destinations` authorization. A bypass payload is not permission to target a different host or address.

- Decimal, octal, hex, short-form, userinfo, fragment, or scheme parsing variants: use only when they resolve to the same exact, explicitly approved destination. Do not use public DNS-alias services as a shortcut around scope.
- Redirect: a tester-controlled redirector must itself be listed in `ssrf_destinations`; each redirect destination must also be listed and authorized before the request is sent.
- DNS rebinding: only when `techniques.ssrf_dns_rebinding: true`, the domain is tester-controlled, and every possible resolved destination is individually listed and allowed. Otherwise do not attempt it.
- Never use a parser variant to introduce an unlisted IP, hostname, port, or protocol.

## H-03 What the fetched content can do

| | |
|---|---|
| CWE | CWE-918 · CWE-611 · CWE-502 |
| WSTG | WSTG-INPV-19 |

Once a fetch is controllable, establish only the capability permitted by the scope:

- Use a harmless marker on a tester-controlled, allowlisted destination to see whether response content is returned. Do not retrieve internal files or sensitive records.
- Do not follow a fetched document's second hop unless that exact destination is independently listed in `ssrf_destinations`.
- If parsing is in scope, use a benign controlled document; external entities or callbacks require their own destination and technique approvals. Cross-reference `injection.md` H-07 only when those gates pass.
- For deserialization, document the observed parser/data path; do not send exploit objects or infer code execution without a separately authorized safe proof.
- If an allowlisted URL appears in an admin log with a preview, record the flow and test only with controlled data/accounts.

## H-04 Blind SSRF

| | |
|---|---|
| CWE | CWE-918 |

No reflection, no timing difference. Then the only valid proof is a callback you receive. The domain must be tester-controlled, enabled by `out_of_band_callbacks: true`, have a recorded authorization reference, and have remaining `out_of_band_callback_attempts` budget. For HTTP(S) callbacks, list the exact scheme/host/port/path in `ssrf_destinations` and keep `ssrf_destination_requests` within budget; for DNS-only callbacks, use the exact `callback_domain`. Without these, do not trigger the callback and do not claim blind SSRF.

---

## Validation criteria

| Level | Evidence |
|---|---|
| Critical | Only when critical impact is independently demonstrated through a safe, expressly authorized proof; never retrieve credentials or secrets |
| High | Confirmed access to a specifically authorized internal service using harmless proof data |
| Medium | Authorized internal reach demonstrated by a distinguishable response, without accessing sensitive content |
| Low | Timing-only or error-only difference, no confirmed internal reach |
| Not a finding | An external URL fetched successfully — that is the feature working |

**Hard limits:** never loop across ports or addresses; never retrieve cloud credentials, tokens, secrets, or real personal data; never use SSRF to reach a destination outside the corresponding exact `ssrf_destinations` or `ssrf_non_http_targets` allowlist. Every request consumes `ssrf_destination_requests`; one request per hypothesis, logged.

Report only the demonstrated capability and the exact authorized destination used. Do not claim arbitrary-address access from one allowlisted URL, and do not inflate metadata reach into a credential leak.
