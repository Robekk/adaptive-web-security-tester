# Module — Business logic and payment

**Trigger:** anything with a count, a price, a quota, a state machine, or an invitation. Concretely: cart, checkout, coupon/promo, gift card, wallet/credit/points, refund, subscription and plan change, trial, seats, referral, invite, booking/reservation, transfer, voting/likes, "one per user" limits, approval workflows, and any multi-step process (order → pay → fulfil → refund).

**This module needs a plan before a single request.** Logic bugs are not found by payloads; they are found by asking "what does this flow assume is true, and what happens if it is not?". Write the assumptions down first.

---

## Step 0 — Model the flow

For the feature, write out:

1. The states and the allowed transitions (a diagram is fine).
2. Every value the client supplies and every value the server *should* derive.
3. Every place a number is counted, and where the counter lives (DB, cache, client).
4. Who is allowed to move the state, and what is checked at each step.
5. The money/credit invariant: what must never be true (negative balance, credit created from nothing, goods shipped without payment).

The finding is almost always one of: a client-supplied value the server trusted, a transition that can be skipped, a counter that can go negative, or a step that can be replayed.

---

## H-01 Price and amount tampering

| | |
|---|---|
| CWE | CWE-472 External Control of Assumed-Immutable Web Parameter · CWE-840 Business Logic Errors · CWE-602 Client-Side Enforcement of Server-Side Security |
| WSTG | WSTG-BUSL-01, BUSL-02 |
| ASVS | V11.1.5, V5.1.3 |
| CAPEC | CAPEC-162 |

Send in the checkout request: a negative quantity, a zero price, a changed `unitPrice`, `total`, `currency`, `discount`, `taxRate`, an array where a number is expected (`quantity: [1,-1]`), a float where an integer is expected, a huge exponent. Then **read the resulting order** — the client accepting the field is not the bug; the server persisting it is.

Also: change the currency from IDR to a cheaper one after the price is computed; change the quantity after the total is locked.

## H-02 Coupon, gift card, and discount abuse

| | |
|---|---|
| CWE | CWE-840 · CWE-799 · CWE-841 |
| WSTG | WSTG-BUSL-05 |

- Apply the same coupon twice in one order, or across two orders simultaneously.
- Apply two coupons that stack when only one is intended.
- Use an expired or not-yet-valid coupon (`startDate` in the future).
- Apply a coupon to a product it excludes.
- Reuse a single-use coupon by replaying the request at the same second.
- Guess coupon codes only when `techniques.coupon_code_enumeration: true`, the applicable path/method is allowed, and `budgets.enumeration_attempts` is nonzero. Use only a test account and stop at the budget; otherwise record this as not tested.
- A percentage discount over 100.

## H-03 Quantity, credit, and counter manipulation

| | |
|---|---|
| CWE | CWE-840 · CWE-190 Integer Overflow or Wraparound · CWE-1284 Improper Validation of Specified Quantity in Input |
| WSTG | WSTG-BUSL-01, BUSL-03 |

`quantity: -1`, `0`, `1e10`, `2147483648`, `0.0001`, and `"1"` vs `1`. Then place the order and check the balance: does a negative quantity credit the account? Does a zero-quantity order still grant points?

The classic: refund with `amount` greater than the paid amount, or refund a quantity larger than purchased, or refund the same line twice.

## H-04 Race conditions

| | |
|---|---|
| CWE | CWE-362 Concurrent Execution Using Shared Resource with Improper Synchronization ("Race Condition") · CWE-367 TOCTOU · CWE-841 |
| WSTG | WSTG-BUSL-04 |

Only when `techniques.race_conditions: true`.

Send N identical requests as simultaneously as you can (N ≤ `budgets.concurrent_requests`, and within the endpoint budget), using **your own** test account and a throwaway coupon, gift card, or withdrawal. Look for the invariant breaking: one coupon redeemed twice, two withdrawals from one balance, a double-spent credit.

**Hard limit:** never race against a real payment method, a real bank transfer, or another user's account. Never race a "delete" or a "send" operation. If the only way to demonstrate it involves real money, describe the theory in the report as unverified and say so.

## H-05 Workflow and state machine

| | |
|---|---|
| CWE | CWE-841 Improper Enforcement of Behavioral Workflow · CWE-840 · CWE-639 |
| WSTG | WSTG-BUSL-06 |

- Skip a step: go straight from cart to "order confirmed" without payment; jump to the final approval step.
- Replay a completed step's token.
- Reach another user's order state via the order id.
- Do the final action twice (approve twice, refund twice).
- Approve your own request (self-approval) where separation of duties is implied.
- Change the state directly: `status: "paid"`, `"approved"`, `"shipped"`.

## H-06 Limits, quotas, and "one per user"

| | |
|---|---|
| CWE | CWE-799 · CWE-840 · CWE-770 |
| WSTG | WSTG-BUSL-05, BUSL-07 |

Free trial, one-per-user claim, referral bonus, daily quota. Try: claim twice with the same account; claim from a second account with the same phone/email/payment instrument; claim, then delete the account and re-register; claim with an email alias (`a+x@`, `a.@`, unicode dot) if the app treats it as different but the business rule treats it as the same human.

Judgement call: an alias bypass is Low unless the value created is real money or a real entitlement. Say which.

## H-07 Payment integration edges

| | |
|---|---|
| CWE | CWE-840 · CWE-345 · CWE-347 · CWE-757 |
| WSTG | WSTG-BUSL-02, BUSL-03 |

- **Webhook verification.** Does the payment webhook check the signature? Send a webhook-shaped request with an invalid or absent signature to your own unpaid order. If the order is marked paid, it is Critical. Do this **only** against your own order, and only if the payment provider is in scope or the webhook endpoint is on the target's own host.
- **Signature/amount binding.** Does the verified payload include the amount and the order id, or just "success"?
- **Idempotency.** Two identical "paid" events — does the order get credited twice?
- **Callback/return URL trust.** Change the return URL to your domain; is the order marked paid on the client's word?
- **Sandbox leakage.** Real API keys in the JS bundle or the mobile app → CWE-798, usually High.

Do not interact with real card data. Use a sandbox or a test card if the program provides one; otherwise test only the server-side logic around it.

## H-08 Negative and boundary values across the app

| | |
|---|---|
| CWE | CWE-1284 · CWE-20 · CWE-190 |

A single sweep worth doing once: for every numeric field, send `-1`, `0`, a very large number, a float, and a string. Not to find a crash — to find the one place where the server accepts it and something is counted.

---

## Validation criteria

A logic finding needs **the invariant that broke, stated in one line**, plus the resulting state read back from the server (order total, balance, entitlement, status).

Not findings:

- The client displays a wrong price but the server charges correctly.
- A UI flow that can be skipped in the UI but the API rejects.
- "Coupon codes look guessable" with no demonstrated attempt.
- Anything involving a real payment method, a real customer's order, or real money you spent.

Write the impact in business terms ("an attacker can obtain the paid plan for the price of the free plan", "an attacker can mint unlimited internal credits"), not in CVSS terms alone.
