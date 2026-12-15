# Module — OAuth, OIDC, JWT, and token handling

**Trigger:** "Sign in with Google/GitHub/Apple", any `oauth`, `authorize`, `callback`, `redirect_uri`, `code`, `state` parameter; bearer tokens; `Authorization: Bearer`; JWTs anywhere (`eyJ` prefix, three dot-separated parts); refresh tokens; API keys; JWKS endpoints; SAML responses; "API tokens" pages; impersonation features.

**Decode everything you see.** A token's header and payload tell you the algorithm, the issuer, the audience, the expiry, and which claims actually matter. Base64url-decode, do not verify.

---

## H-01 Redirect URI handling

| | |
|---|---|
| CWE | CWE-601 · CWE-290 Authentication Bypass by Spoofing · CWE-346 Origin Validation Error |
| WSTG | WSTG-ATHN-04, CLNT-04 |
| ASVS | V3.5.3, V5.1.5 |

Use only an engagement test client and accounts you control. Treat an external redirect URL as input only; do not follow a cross-host `Location` unless that exact tester-controlled destination is separately authorized in scope. Never exchange a code from a real user's session.

For each registered client:

1. **Exact-match check.** Add a path, query, or fragment: `.../callback/../other`, `.../callback?x=1`, `.../callback#x`. If the redirect is followed with the `code` still attached, it is a bypass.
2. **Prefix check.** `https://app.example.com.evil.example/`, `https://app.example.comevil.example/`, `https://app.example.com@evil.example/`.
3. **Wildcards / subdomains.** Any attacker-controllable subdomain (a static host, a marketing site, a takeover candidate) that is registered.
4. **Weak allowlist.** `javascript:`, `data:`, `//evil.example` (protocol-relative), a scheme downgrade `http://`.
5. **Open redirect chaining.** If the client's callback is fixed but the app has an open redirect, `redirect_uri=https://app.example.com/redir?url=evil.example` can leak the code.

**Validation:** the browser must actually be sent to your domain with the `code` (or token) in the URL. You do not need to exchange the code against a real user's account — you must not. Show the redirect, redact everything.

## H-02 Missing or broken `state`

| | |
|---|---|
| CWE | CWE-352 CSRF · CWE-384 · CWE-345 Insufficient Verification of Data Authenticity |
| ASVS | V3.7.1, V4.2.2 |

Initiate the flow, drop the `state` from the callback, then replay. If the callback completes without a matching `state` bound to the session, that is a login CSRF. Confirm with two of your own sessions: start in session A, complete in session B, and check whether B ends up logged into A's account.

## H-03 `code` and token reuse / replay

| | |
|---|---|
| CWE | CWE-863 · CWE-287 · CWE-384 |

- Use the same `code` twice — the second exchange must fail.
- Use a `code` issued to client X on client Y.
- Reuse a refresh token after rotation; check whether the old one still works (and whether reuse revokes the family).
- PKCE: omit `code_verifier`, send a different verifier, or use `plain` where `S256` is expected.

## H-04 JWT structural attacks

| | |
|---|---|
| CWE | CWE-347 Improper Verification of Cryptographic Signature · CWE-345 · CWE-522 · CWE-798 |
| WSTG | WSTG-ATHN-04 |
| ASVS | V3.5.3 |

Work through these in order; each is a separate hypothesis:

1. **`alg: none`.** Change the header to `{"alg":"none","typ":"JWT"}`, keep the payload, drop the signature. Try `none`, `None`, `NONE`, and with/without the trailing dot.
2. **Algorithm confusion.** If `alg` is RS256 and you can fetch the public key from JWKS: forge an HS256 token signed with the public key as the HMAC secret. This works only when the library does not pin the algorithm — try it.
3. **Signature not verified at all.** Change one payload claim and leave the signature untouched. If it is accepted anywhere (a secondary service, a gateway, a websocket handshake), that endpoint is the finding.
4. **Key injection.** A `jku`/`x5u` URL may point only to a tester-controlled endpoint whose host matches `callback_domain` and whose exact destination is listed in `ssrf_destinations`; require `out_of_band_callbacks: true`, a recorded `callback_domain_authorization_ref`, and remaining `ssrf_destination_requests` and `out_of_band_callback_attempts` budgets. For `kid` path handling, test only if a local key-file lookup is evidenced, with a harmless/nonexistent marker path and a safe response check—never read arbitrary files or secrets.
5. **Claim confusion.** Change `sub`, `user_id`, `role`, `scope`, `tenant`, `email` and see whether the app trusts it *after* verifying the signature — that is a logic bug, not a crypto bug. Also try a JWT from one service presented to another (`aud` not checked), and an expired token (`exp` not checked) — the last is a real, common High.

**Do not** attempt to crack a real secret with a wordlist unless the program allows credential attacks. Test only a small dictionary against a token you issued for yourself, and only to demonstrate a weak secret on your own account.

## H-05 Token exposure and lifetime

| | |
|---|---|
| CWE | CWE-522 · CWE-532 · CWE-598 · CWE-613 |

- Token in the URL, in a `Referer`, in a log, in an analytics payload, in the JS bundle, in a source map.
- Refresh token in localStorage rather than an HttpOnly cookie — Medium at most on its own; pairs with XSS.
- Long-lived access tokens (no `exp`, or years out) with no revocation.
- Logout / password change does not revoke.

## H-06 SAML (if present)

| | |
|---|---|
| CWE | CWE-347 · CWE-611 · CWE-290 |
| ASVS | V3.5.3, V13.3.2 |

Test: signature-wrapping (XSW) with a second assertion, a comment-truncated `NameID` (`admin@evil.com<!---->.example.com`), the unsigned assertion accepted, `Recipient`/`Audience`/`NotOnOrAfter` not enforced, and XXE in the assertion. These are all structural — one attempt each, no automated XSW sweep.

## H-07 Login with the provider's own weaknesses

| | |
|---|---|
| CWE | CWE-287 · CWE-204 |

- Does an account created by email/password sign-in with the same email as a social account merge into it? (Account takeover by pre-registration.)
- Is the email from the provider trusted as verified even when the provider says it is not?
- Can you change the email at the provider and keep the local account's privileges?
- Is the `id_token`'s `email_verified` false yet the app treats the user as verified?

---

## Validation criteria

| Claim | Evidence |
|---|---|
| Auth bypass | A token that the app accepts while its signature/claims are visibly invalid, and access granted as a result |
| Account takeover | Two of your own accounts, or a demonstrated control of a *test* account you created for this |
| Redirect bypass | The browser actually sent to your domain with the credential present |
| Login CSRF | Session A's identity inside session B |

Never test these against a real user's account, and never leave a forged token in a state that could affect others. Note that an `alg: none` acceptance on a **non-security-relevant** endpoint (a test API, a demo) is still a finding, but state the real impact honestly.
