# Severity

Severity is a claim about **demonstrated** impact. Score what you proved, not what you suspect.

Two numbers exist:
1. **CVSS v4.0** — an industry number, expected in a report.
2. **Program severity** — the platform's own scale (P1–P5 / Critical–Low). This decides submission priority. When they disagree, the program wins, and you say so in the report.

---

## CVSS v4.0 base metrics

Score with the official calculator; do not hand-compute. This is the reasoning you need to choose each metric correctly.

### Exploitability

**AV — Attack Vector**
- `N` Network — over the internet (almost everything web)
- `A` Adjacent — same network segment
- `L` Local — needs shell or file access
- `P` Physical

**AC — Attack Complexity**
- `L` Low — works as-is, repeatable
- `H` High — needs a race won, a specific configuration, another user to act, or a value you cannot control

**AT — Attack Requirements**
- `N` None — no conditions beyond the attack itself
- `P` Present — needs a precondition: the victim to be logged in, a specific browser, a misconfiguration, a feature flag

**PR — Privileges Required**
- `N` None — unauthenticated
- `L` Low — any ordinary user
- `H` High — admin or a privileged role

**UI — User Interaction**
- `N` None
- `P` Passive — the victim must visit a page or open a file, and does nothing else
- `A` Active — the victim must perform a specific action

### Impact — vulnerable system (VC / VI / VA) and subsequent system (SC / SI / SA)

- `H` High — total loss, or complete control of the affected component
- `L` Low — partial, some data, some disruption
- `N` None

For a web app, "vulnerable system" is the app/API. "Subsequent system" is another tenant's data, a downstream service, the user's browser, or a connected internal system.

### Worked patterns

Vectors that fit the common cases. **The scores are deliberately omitted** — compute them with the FIRST calculator, because CVSS v4.0 impact attribution (vulnerable vs subsequent system) changes the number in ways you cannot eyeball.

| Finding | Starting vector |
|---|---|
| Unauthenticated SQLi with data read | `AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N` |
| BOLA read across tenants, authenticated | `AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N` |
| BOLA write across tenants | `AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N` |
| Stored XSS in an admin panel (victim is admin) | `AV:N/AC:L/AT:N/PR:L/UI:P/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N` |
| Reflected XSS, unauthenticated, no CSP | `AV:N/AC:L/AT:N/PR:N/UI:P/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N` |
| CORS reflects any origin with credentials | `AV:N/AC:L/AT:N/PR:N/UI:P/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N` |
| File upload → code execution | `AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N` |
| SSRF with internal data read | `AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:L/SI:N/SA:N` |
| Missing rate limit on login, no brute force shown | `AV:N/AC:H/AT:P/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N` |
| Missing `HttpOnly` on a session cookie | `AV:N/AC:H/AT:P/PR:N/UI:A/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N` |
| Open redirect | `AV:N/AC:L/AT:N/PR:N/UI:P/VC:N/VI:N/VA:N/SC:L/SI:N/SA:N` |

Two adjustments that matter most in practice:

- **`AT:P` (Attack Requirements: Present)** is what separates "an IDOR" from "an IDOR that worked". If the target needed a config, a specific browser, or a race won, set `AT:P`.
- **`SC/SI/SA`** is where XSS and SSRF earn their score. A reflected XSS against the app itself is often `VC:N/VI:N/VA:N` with impact only in the *subsequent* system (the reader's browser). Put the impact there, not in `VC`.


---

## The three questions that decide severity

1. **Who can start it?** Unauthenticated beats authenticated beats privileged.
2. **What does the attacker get?** Read of data you should not see < write of data you should not change < code execution or full account takeover.
3. **What must be true first?** A precondition (a config, a victim action, a race won) drops it by a step. No precondition, no drop.

## Severity anchors per finding class

| Class | Typical | Becomes Critical when |
|---|---|---|
| BOLA / IDOR read | High | the data is regulated PII, credentials, or financial records at scale |
| BOLA / IDOR write | High | it enables account takeover or payment manipulation |
| SQLi | High | unauthenticated, or full read of the user table |
| Command injection / RCE | Critical | — |
| Auth bypass / MFA bypass | Critical | — |
| Stored XSS | Medium | the viewer is an admin, or it chains to session theft |
| Reflected XSS | Medium | unauthenticated and self-contained on a high-traffic page |
| SSRF | Medium | internal data read, or cloud credentials reachable |
| File upload RCE | Critical | — |
| Business logic (money) | High | direct, unbounded financial gain |
| Race condition | Medium | double-spend or unlimited credit |
| Subdomain takeover | Medium | the subdomain carries session cookies or OAuth redirects |
| Open redirect | Low | it defeats an OAuth `redirect_uri` check |
| Missing security header | Info | it is the only thing standing between a confirmed XSS and execution |
| Missing rate limit | Low | brute force is demonstrated against a real account |
| Info disclosure / stack trace | Low | it contains credentials, tokens, or internal auth material |
| Account enumeration | Low | combined with weak throttling and a real mass-enumeration demo |

## Program severity mapping

Most platforms use this shape — read the program's own page and use its words.

| CVSS v4.0 | HackerOne | Bugcrowd | Meaning |
|---|---|---|---|
| 9.0–10.0 | Critical | P1 | Immediate, severe, remote |
| 7.0–8.9 | High | P2 | Serious, needs a precondition or a user |
| 4.0–6.9 | Medium | P3 | Real but limited |
| 0.1–3.9 | Low | P4 | Minor, or needs unlikely conditions |
| 0.0 | None / Informational | P5 | No demonstrated impact |

**Downgrade one step when:** exploitation needs a non-default configuration, needs the victim to be an admin with unusual rights, is limited to your own account, or the data involved is already public.

**Do not downgrade** just because "the attacker needs an account" — if the app is self-service signup, an account is free.

## Scoring caveat

The vectors above are a starting point for a first draft, not verified output. CVSS v4.0 changed how impact is attributed (vulnerable system vs subsequent system), so a vector copied from a write-up two years old is often wrong.

Compute every vector with the official calculator at `https://www.first.org/cvss/calculator/4-0` before it goes into a report, and never reuse a vector from a different finding "because it is also an IDOR".

## Rules

- No CVSS vector until you have a reproduced PoC. Write `CVSS: pending validation`.
- If a finding has no demonstrated impact, use `Informational` and say "no impact demonstrated" — do not attach a fake CVSS.
- One finding, one severity. If it has two impacts, split it into two findings.
- Chains score as the end of the chain, and the report must show each link.
- If the program's scale and your CVSS disagree, submit at the program's level, and add a note: "CVSS v4.0 suggests X; we have used the program's P-scale."
