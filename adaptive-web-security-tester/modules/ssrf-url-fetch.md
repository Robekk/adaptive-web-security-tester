# Module — SSRF and server-side URL fetching

**Trigger:** any place the server fetches a URL or reaches a host on the user's behalf. Concretely: "import from URL", avatar/image by URL, link unfurling and preview cards, webhook configuration, RSS/feed import, PDF/HTML-to-PDF or screenshot services, oEmbed, SSO/OIDC metadata URL, WSDL/SOAP endpoint, "test connection" buttons, proxy features, and any parameter that is a URL, host, port, or IP.

**Read the fetcher's own behaviour first.** Send a plain URL you control nothing on (e.g. the target's own homepage) and see how the app handles it: does it echo content, a title, an error, or nothing? That tells you what the detection channel will be.

---

## H-01 Internal service reach

| | |
|---|---|
| CWE | CWE-918 Server-Side Request Forgery · CWE-441 Unintended Proxy or Intermediary · CWE-610 Externally Controlled Reference to a Resource in Another Sphere |
| WSTG | WSTG-INPV-19 |
| ASVS | V5.2.6, V12.6.1 |
| CAPEC | CAPEC-664 |

Probe ladder, from most benign to most intrusive:

1. **Loopback.** `http://127.0.0.1:80/`, `http://localhost/`, `http://[::1]/`. Success = the app returns its own front door, or a different error than the external case.
2. **Common internal ports**, one request each, no loops: `127.0.0.1:22`, `:6379`, `:9200`, `:8080`, `:3000`, `:5432`.
3. **Cloud metadata** — only if `techniques.cloud_metadata_probe: true`. `http://169.254.169.254/latest/meta-data/`, `http://metadata.google.internal/computeMetadata/v1/`, and the AWS variants with alternate IP encodings. If it works, **do not** retrieve IAM credentials; record the metadata path response and stop.
4. **File protocol.** `file:///etc/passwd`, `file:///c:/windows/win.ini`, `gopher://`, `dict://`. A file read is a clean, high-severity proof.

**Detection channels**, in order of reliability: response content reflected back; a title/filename/thumbnail derived from the fetched page; a different error message; a different latency; a callback to `techniques.callback_domain` when enabled.

## H-02 Host and IP filter bypass

| | |
|---|---|
| CWE | CWE-918 · CWE-20 |
| WSTG | WSTG-INPV-19 |

If a blocklist rejected `127.0.0.1`, the blocklist is the thing to test:

- Decimal, octal, hex: `http://2130706433/`, `http://0x7f000001/`, `http://0177.0.0.1/`
- Short forms: `http://127.1/`, `http://127.0.0.1.nip.io/`, `http://127.0.0.1.sslip.io/`
- Credentials and fragments: `http://expected@127.0.0.1/`, `http://127.0.0.1#@expected.com/`
- Redirect to internal: point at a URL you control that 302s to `http://127.0.0.1/` — requires a callback host, so only with `out_of_band_callbacks: true`.
- DNS rebinding: state the theory; do not attempt unless the program allows it.
- Scheme and case: `HTTP://`, `http:/\/`, `//127.0.0.1`, `http://127.0.0.1:80%09/`

## H-03 What the fetched content can do

| | |
|---|---|
| CWE | CWE-918 · CWE-611 · CWE-502 |
| WSTG | WSTG-INPV-19 |

Once a fetch is controllable, establish **capability**, not just reachability:

- Can the response body be read back? → arbitrary internal read.
- Can the fetched document make the server follow a second hop? → pivot.
- Does the fetcher parse XML? → XXE from a remote document (`file://` entity), cross-reference `injection.md` H-07.
- Does it deserialise? → CWE-502, high impact, handle with care.
- Does the fetched URL appear in an admin log that has a link-preview? → stored SSRF in an admin context.

## H-04 Blind SSRF

| | |
|---|---|
| CWE | CWE-918 |

No reflection, no timing difference. Then the only valid proof is a callback you receive. Without `out_of_band_callbacks: true` and a callback host, blind SSRF is **not reportable** beyond a Low note. Say so plainly instead of guessing at impact.

---

## Validation criteria

| Level | Evidence |
|---|---|
| Critical | Metadata credentials, or arbitrary internal read with sensitive content shown (redact it) |
| High | Reachable internal service whose response is returned, or a `file://` read |
| Medium | Internal reach demonstrated by a distinguishable response but no content read |
| Low | Timing-only or error-only difference, no confirmed internal reach |
| Not a finding | An external URL fetched successfully — that is the feature working |

**Hard limits:** never loop a probe across a port range, never retrieve cloud credentials, never use SSRF to reach a host outside the scope. One request per hypothesis, logged.

Report it as "the server can be made to request an address of the attacker's choosing" and give the exact request that proves it. Do not inflate a metadata *reach* into a *credential leak* you did not see.
