# Module — Authentication

**Trigger:** any login form, password reset, registration, MFA/2FA enrolment or challenge, remember-me, session cookie, logout, SSO/OIDC login button, password change, email/phone verification, account lockout, "magic link", API token issuance.

**Not this module:** JWT/OAuth *token validation* internals → `oauth-jwt.md`. Role checks after login → `authorization.md`.

**Read first:** the login flow end to end as a normal user. Count the states. Most auth bugs live in the state transitions nobody re-tests: the reset link, the MFA challenge, the "verify your email" gate.

---

## H-01 Credential policy and lockout

| | |
|---|---|
| CWE | CWE-521 Weak Password Requirements · CWE-307 Improper Restriction of Excessive Authentication Attempts · CWE-620 Unverified Password Change |
| WSTG | WSTG-ATHN-07, ATHN-03 |
| ASVS | V2.1.1, V2.1.2, V2.1.7, V2.2.1 |

Test: register with `a`, `12345678`, and the app's own name. Try the same on password change. Check minimum length *server-side* by submitting directly to the API, not through the form.

**Trap:** a client-side meter that says "weak" is not a control — but weak acceptance is Low unless combined with an unthrottled login. Missing lockout is Low on its own. Only escalate when you demonstrate a full brute force inside `budgets.brute_force_attempts`.

## H-02 Account enumeration

| | |
|---|---|
| CWE | CWE-204 Observable Response Discrepancy · CWE-208 Observable Timing Discrepancy · CWE-203 |
| WSTG | WSTG-IDNT-04 |
| ASVS | V2.2.1 |
| CAPEC | CAPEC-16 |

Test: login, register, and password reset with a known account and an unknown one. Compare status code, message text, response length, and timing.

**Validation:** a *different* message ("no such user" vs "wrong password") is High only when the app also has weak throttling, because it turns into mass enumeration. With strong throttling, it is Low/Informational. Record both facts together.

## H-03 Password reset

| | |
|---|---|
| CWE | CWE-640 Weak Password Recovery · CWE-620 · CWE-384 Session Fixation · CWE-330 Insufficiently Random Values · CWE-598 GET with sensitive data |
| WSTG | WSTG-ATHN-09 |
| ASVS | V2.5.1, V2.5.3, V2.5.6, V2.3.1 |

Hypotheses to separate (do not lump them):

1. **Token entropy.** Capture two reset tokens for your own accounts. Base64-decode, hex-decode, decode JWT. Compare. Identical, sequential, timestamp-derived, or under ~128 bits of entropy → CWE-330.
2. **Token binding.** Does the token work from a different session/device/browser? Does it work for a different account if you swap the username field? Only the second is Critical.
3. **Token lifetime and reuse.** Wait past the stated expiry, then use it. Use it twice.
4. **Host header poisoning in the reset link.** If the link in the email is built from the Host header, set `X-Forwarded-Host` / `Host` to a domain you control in the request. You are testing whether the *email body* changes — you are not sending mail to a real user.
5. **Response leaks the token** in body, headers, or a redirect `Location` → that alone is Critical.
6. **Reset flow skips verification** — the "set new password" step accepts a session that was never validated.

**Trap:** a reset form that always says "if that account exists we sent an email" is correct behaviour, not CWE-204.

## H-04 MFA / 2FA

| | |
|---|---|
| CWE | CWE-287 Improper Authentication · CWE-304 Missing Critical Step in Authentication · CWE-308 Use of Single-factor Authentication · CWE-1392 · CWE-804 Guessable CAPTCHA |
| WSTG | WSTG-ATHN-04, ATHN-05 |
| ASVS | V2.8.1, V2.8.4, V2.7.2, V2.7.3 |

Hypotheses:

- **Skippable challenge.** After password, is there a state where hitting a protected endpoint directly works without completing MFA? Try the post-login home, `/api/me`, and one business endpoint.
- **Disable without re-auth.** Turn MFA off with only a session cookie, no password.
- **Re-enrol without old factor.** Bind a new authenticator while the old one is still active.
- **Replay.** Submit the previous TOTP code again; submit a code for a different user's secret.
- **Brute force the OTP.** Test guessing only when the program explicitly permits it, `techniques.credential_attacks: true`, and `budgets.brute_force_attempts` is nonzero; use only your own test account and stay within that budget. With a zero budget or disabled switch, send no guesses and record brute-force coverage as not tested. Never infer a missing limit from a successful login after unbudgeted attempts.
- **Recovery codes** usable more than once, or guessable.
- **Backup-email / phone change** as an MFA bypass: change the factor, then reset.

## H-05 Session management

| | |
|---|---|
| CWE | CWE-384 Session Fixation · CWE-613 Insufficient Session Expiration · CWE-614 Cookie without Secure · CWE-1004 HttpOnly absent · CWE-1275 SameSite absent · CWE-539 Cookie in persistent storage · CWE-798 |
| WSTG | WSTG-SESS-01..-09 |
| ASVS | V3.1.1, V3.2.1, V3.3.1, V3.4.1–V3.4.4, V3.7.1 |

Test, each as its own line in the log:

- Pre-authentication → post-authentication session id unchanged (fixation).
- Logout invalidates the session *server-side*: reuse the old cookie after logout.
- Password change invalidates other sessions.
- Idle timeout and absolute timeout actually expire.
- Cookie flags: `Secure`, `HttpOnly`, `SameSite`, `Path`, `__Host-`/`__Secure-` prefix. Score these as **one** finding for the whole app, not one per cookie.
- Token in URL, localStorage, or a non-HttpOnly cookie that an XSS can read. Cross-reference `xss-client-side.md` — an exposed token is only High if you also show a way to read it.

## H-06 Registration and identity binding

| | |
|---|---|
| CWE | CWE-287 · CWE-284 · CWE-915 Mass Assignment · CWE-352 CSRF · CWE-804 |
| WSTG | WSTG-IDNT-01, IDNT-02 |
| ASVS | V4.1.2, V5.1.2, V4.2.2 |
| CAPEC | CAPEC-162 |

Try, in the registration/challenge request body: `role: "admin"`, `isVerified: true`, `tenantId: <other>`, `plan: "enterprise"`, `emailVerified: true`, `credits: 9999`. Then confirm the effect on the resulting account — the field being accepted is not enough.

Also: can a challenge/ticket from one account be replayed into another? Is the CAPTCHA verified server-side at all?

## H-07 Login-specific logic

| | |
|---|---|
| CWE | CWE-307 · CWE-288 Authentication Bypass Using an Alternate Path · CWE-303 Incorrect Implementation of Authentication Algorithm · CWE-598 |
| WSTG | WSTG-ATHN-04, ATHN-10 |

- Blank password, `password[]=`, JSON `{"password": true}`, `null`, array-instead-of-string.
- Case-insensitive email + duplicate accounts.
- Truncated password (first 20 chars accepted).
- Unicode normalisation collisions.
- A separate `/api/v1/login` that skips the checks the web login enforces. Look for old versions and mobile endpoints.

## Validation criteria for this module

Auth findings are only reportable when you show **access without the required factor**, or **control of another account's session**. A policy weakness with no demonstrated impact is Low/Info.

Never: attack a real user's account, send SMS/email to a real person, or lock out an account that is not yours. Use the accounts in `scope.yaml`, and if lockout testing matters, use `attacker_b` as the sacrifice account.
