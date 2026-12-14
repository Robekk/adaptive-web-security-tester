# CWE lookup

Open this file **only** when:
1. A feature does not match the routing table in `SKILL.md`, or
2. You found a weakness and need the precise CWE id and name.

Do not read this file to plan tests. The module files carry the tests.

**Column `Module`** points at the module that contains the tests for that weakness.

**Prefer the most specific id.** CWE-284 (Improper Access Control) and CWE-285 (Improper Authorization) are fallbacks; MITRE's own guidance is to use a child such as 639, 862, 863, or 269. Use them only when nothing narrower fits, and say so.

**One finding, one primary CWE.** Add secondary CWEs in a note. Never list five equal CWEs — reviewers read that as uncertainty.

**This list holds 130 unique ids**, deduplicated. If you add one, check it is not already present under a different heading — the previous version of this file listed several ids twice (400, 918, 942) and miscounted itself. Every name below comes from the MITRE entry; if you cannot state the exact name, do not cite the id.

---

## Authentication and identity

| CWE | Name | Module | Default severity |
|---|---|---|---|
| 287 | Improper Authentication | authentication | High |
| 288 | Authentication Bypass Using an Alternate Path or Channel | api-graphql-websocket | High |
| 290 | Authentication Bypass by Spoofing | oauth-jwt | High |
| 294 | Authentication Bypass by Capture-replay | oauth-jwt | High |
| 303 | Incorrect Implementation of Authentication Algorithm | authentication | Medium |
| 304 | Missing Critical Step in Authentication | authentication | Critical |
| 305 | Authentication Bypass by Primary Weakness | authentication | High |
| 306 | Missing Authentication for Critical Function | authorization | Critical |
| 307 | Improper Restriction of Excessive Authentication Attempts | authentication | Low→Medium |
| 308 | Use of Single-factor Authentication | authentication | Low |
| 384 | Session Fixation | authentication | Medium |
| 521 | Weak Password Requirements | authentication | Low |
| 620 | Unverified Password Change | authentication | Medium |
| 640 | Weak Password Recovery Mechanism for Forgotten Password | authentication | High |
| 804 | Guessable CAPTCHA | authentication | Low |
| 1392 | Use of Default Credentials | config-cors-cache | High |
| 1393 | Use of Default Password | config-cors-cache | High |
| 203 | Observable Discrepancy | authentication | Low |
| 204 | Observable Response Discrepancy | authentication | Low→Medium |
| 208 | Observable Timing Discrepancy | authentication | Low |

## Authorization and access control

| CWE | Name | Module | Default severity |
|---|---|---|---|
| 639 | Authorization Bypass Through User-Controlled Key | authorization | High |
| 862 | Missing Authorization | authorization | High |
| 863 | Incorrect Authorization | authorization | High |
| 269 | Improper Privilege Management | authorization | High |
| 425 | Direct Request ('Forced Browsing') | authorization | Medium |
| 566 | Authorization Bypass Through User-Controlled SQL Primary Key | authorization | High |
| 565 | Reliance on Cookies without Validation and Integrity Checking | authorization | High |
| 915 | Improperly Controlled Modification of Dynamically-Determined Object Attributes | authorization | High |
| 472 | External Control of Assumed-Immutable Web Parameter | business-logic-payment | High |
| 1220 | Insufficient Granularity of Access Control | authorization | High |
| 1230 | Exposure of Sensitive Information Through Metadata | api-graphql-websocket | Medium |
| 284 | Improper Access Control *(fallback only)* | authorization | High |
| 285 | Improper Authorization *(fallback only)* | authorization | High |

## Session and token handling

| CWE | Name | Module | Default severity |
|---|---|---|---|
| 613 | Insufficient Session Expiration | authentication | Medium |
| 614 | Sensitive Cookie in HTTPS Session Without 'Secure' Attribute | config-cors-cache | Low |
| 1004 | Sensitive Cookie Without 'HttpOnly' Flag | config-cors-cache | Low |
| 1275 | Sensitive Cookie with Improper SameSite Attribute | config-cors-cache | Low |
| 539 | Use of Persistent Cookies Containing Sensitive Information | config-cors-cache | Medium |
| 598 | Use of GET Request Method With Sensitive Query Strings | authentication | Low |
| 346 | Origin Validation Error | oauth-jwt | High |
| 345 | Insufficient Verification of Data Authenticity | oauth-jwt | High |
| 347 | Improper Verification of Cryptographic Signature | oauth-jwt | Critical |
| 798 | Use of Hard-coded Credentials | oauth-jwt | High |
| 522 | Insufficiently Protected Credentials | oauth-jwt | Medium |
| 532 | Insertion of Sensitive Information into Log File | config-cors-cache | Medium |
| 352 | Cross-Site Request Forgery (CSRF) | authorization | Medium |
| 757 | Selection of Less-Secure Algorithm During Negotiation ('Algorithm Downgrade') | oauth-jwt | Medium |

## Injection — query, command, template, parser

| CWE | Name | Module | Default severity |
|---|---|---|---|
| 89 | Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection') | injection | High→Critical |
| 564 | SQL Injection: Hibernate | injection | High |
| 943 | Improper Neutralization of Special Elements in Data Query Logic | injection | High |
| 78 | Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection') | injection | Critical |
| 77 | Improper Neutralization of Special Elements used in a Command ('Command Injection') | injection | High |
| 88 | Improper Neutralization of Argument Delimiters in a Command ('Argument Injection') | injection | High |
| 94 | Improper Control of Generation of Code ('Code Injection') | injection | Critical |
| 1336 | Improper Neutralization of Special Elements Used in a Template Engine | injection | High |
| 917 | Improper Neutralization of Special Elements used in an Expression Language Statement ('Expression Language Injection') | injection | High |
| 90 | Improper Neutralization of Special Elements used in an LDAP Query ('LDAP Injection') | injection | High |
| 643 | Improper Neutralization of Data within XPath Expressions ('XPath Injection') | injection | Medium |
| 652 | Improper Neutralization of Data within XQuery Expressions ('XQuery Injection') | injection | Medium |
| 611 | Improper Restriction of XML External Entity Reference | injection | High |
| 776 | Improper Restriction of Recursive Entity References in DTDs ('XML Entity Expansion') | injection | Medium |
| 827 | Improper Control of Document Type Definition | injection | High |
| 113 | Improper Neutralization of CRLF Sequences in HTTP Headers ('HTTP Response Splitting') | injection | Medium |
| 93 | Improper Neutralization of CRLF Sequences ('CRLF Injection') | injection | Medium |
| 117 | Improper Output Neutralization for Logs | injection | Low |
| 502 | Deserialization of Untrusted Data | api-graphql-websocket | Critical |
| 1333 | Inefficient Regular Expression Complexity | injection | Low→Medium |
| 20 | Improper Input Validation *(fallback)* | injection | Medium |
| 74 | Improper Neutralization of Special Elements in Output Used by a Downstream Component ('Injection') | injection | High |

## Client-side / XSS

| CWE | Name | Module | Default severity |
|---|---|---|---|
| 79 | Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting') | xss-client-side | Medium→High |
| 80 | Improper Neutralization of Script-Related HTML Tags in a Web Page (Basic XSS) | xss-client-side | Medium |
| 83 | Improper Neutralization of Script in Attributes in a Web Page | xss-client-side | Medium |
| 116 | Improper Encoding or Escaping of Output | xss-client-side | Medium |
| 838 | Inappropriate Encoding for Output Context | xss-client-side | Medium |
| 1321 | Improperly Controlled Modification of Object Prototype Attributes ('Prototype Pollution') | xss-client-side | Medium |
| 601 | URL Redirection to Untrusted Site ('Open Redirect') | xss-client-side | Low→Medium |
| 1021 | Improper Restriction of Rendered UI Layers or Frames | config-cors-cache | Low |
| 602 | Client-Side Enforcement of Server-Side Security | business-logic-payment | Medium |

## File handling and upload

| CWE | Name | Module | Default severity |
|---|---|---|---|
| 434 | Unrestricted Upload of File with Dangerous Type | file-upload | Critical |
| 22 | Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal') | file-upload | High |
| 59 | Improper Link Resolution Before File Access ('Link Following') | file-upload | Medium |
| 73 | External Control of File Name or Path | file-upload | Medium |
| 646 | Reliance on File Name or Extension of Externally-Supplied File | file-upload | Low→High |
| 436 | Interpretation Conflict | file-upload | Medium |
| 409 | Improper Handling of Highly Compressed Data (Data Amplification) | file-upload | Medium |
| 552 | Files or Directories Accessible to External Parties | file-upload | High |
| 548 | Exposure of Information Through Directory Listing | config-cors-cache | Medium |
| 538 | Insertion of Sensitive Information into Externally-Accessible File or Directory | config-cors-cache | High |
| 1236 | Improper Neutralization of Formula Elements in a CSV File | file-upload | Medium |

## Business logic and resource control

| CWE | Name | Module | Default severity |
|---|---|---|---|
| 840 | Business Logic Errors | business-logic-payment | Medium→High |
| 841 | Improper Enforcement of Behavioral Workflow | business-logic-payment | Medium |
| 362 | Concurrent Execution Using Shared Resource with Improper Synchronization ('Race Condition') | business-logic-payment | High |
| 367 | Time-of-check Time-of-use (TOCTOU) Race Condition | business-logic-payment | High |
| 1284 | Improper Validation of Specified Quantity in Input | business-logic-payment | Medium |
| 190 | Integer Overflow or Wraparound | business-logic-payment | Medium |
| 799 | Improper Control of Interaction Frequency | api-graphql-websocket | Low→Medium |
| 770 | Allocation of Resources Without Limits or Throttling | api-graphql-websocket | Low |
| 400 | Uncontrolled Resource Consumption | — | not tested (DoS is forbidden) |

## Information disclosure and configuration

| CWE | Name | Module | Default severity |
|---|---|---|---|
| 200 | Exposure of Sensitive Information to an Unauthorized Actor | api-graphql-websocket | Medium→High |
| 201 | Insertion of Sensitive Information Into Sent Data | api-graphql-websocket | Medium |
| 209 | Generation of Error Message Containing Sensitive Information | config-cors-cache | Low→Medium |
| 213 | Exposure of Sensitive Information Due to Incompatible Policies | — | avoid: deprecation candidate, use 200/201/359 |
| 215 | Insertion of Sensitive Information Into Debugging Code | config-cors-cache | Medium |
| 248 | Uncaught Exception | config-cors-cache | Low |
| 489 | Active Debug Code | config-cors-cache | Medium |
| 497 | Exposure of Sensitive System Information to an Unauthorized Control Sphere | config-cors-cache | Low |
| 359 | Exposure of Private Personal Information to an Unauthorized Actor | authorization | High |
| 693 | Protection Mechanism Failure | config-cors-cache | Low |
| 942 | Permissive Cross-domain Policy with Untrusted Domains | config-cors-cache | Low→High |
| 524 | Use of Cache Containing Sensitive Information | config-cors-cache | Medium |
| 525 | Use of Web Browser Cache Containing Sensitive Information | config-cors-cache | Low |
| 444 | Inconsistent Interpretation of HTTP Requests ('HTTP Request/Response Smuggling') | config-cors-cache | High |
| 441 | Unintended Proxy or Intermediary ('Confused Deputy') | ssrf-url-fetch | High |
| 610 | Externally Controlled Reference to a Resource in Another Sphere | ssrf-url-fetch | High |
| 918 | Server-Side Request Forgery (SSRF) | ssrf-url-fetch | Medium→Critical |
| 1385 | Missing Origin Validation in WebSockets | api-graphql-websocket | High |
| 16 | Configuration *(fallback)* | config-cors-cache | Low |
| 1104 | Use of Unmaintained Third Party Components | config-cors-cache | Low |
| 1059 | Insufficient Technical Documentation | api-graphql-websocket | Info |

## Cryptography and data protection

| CWE | Name | Module | Default severity |
|---|---|---|---|
| 319 | Cleartext Transmission of Sensitive Information | config-cors-cache | Medium→High |
| 326 | Inadequate Encryption Strength | config-cors-cache | Medium |
| 327 | Use of a Broken or Risky Cryptographic Algorithm | config-cors-cache | Medium |
| 330 | Use of Insufficiently Random Values | authentication | High |
| 331 | Insufficient Entropy | authentication | Medium |
| 916 | Use of Password Hash With Insufficient Computational Effort | authentication | Medium |
| 256 | Plaintext Storage of a Password | config-cors-cache | Critical |
| 259 | Use of Hard-coded Password | config-cors-cache | High |
| 922 | Insecure Storage of Sensitive Information | api-graphql-websocket | Medium |
| 295 | Improper Certificate Validation | config-cors-cache | Medium |
| 350 | Reliance on Reverse DNS Resolution for a Security-Critical Action | config-cors-cache | Low |

---

## WSTG index (OWASP Testing Guide v4.2)

| Code | Area |
|---|---|
| INFO | Information gathering |
| CONF-01..11 | Configuration and deployment |
| IDNT-01..05 | Identity management |
| ATHN-01..10 | Authentication |
| ATHZ-01..04 | Authorization |
| SESS-01..09 | Session management |
| INPV-01..19 | Input validation |
| ERRH-01..02 | Error handling |
| CRYP-01..04 | Cryptography |
| BUSL-01..09 | Business logic |
| CLNT-01..13 | Client-side |
| APIT-01 | API testing (GraphQL only, v4.2) |

IDs above these ranges do not exist in v4.2. If you need the newest numbering, check the current guide rather than inventing an id.

## CAPEC quick map

Verified against capec.mitre.org (v3.9). Use a CAPEC id only when the row below fits; do not invent one.

| CAPEC | Pattern | Related CWEs |
|---|---|---|
| 63 | Cross-Site Scripting (XSS) | 79, 20 |
| 588 | DOM-Based XSS | 79 |
| 591 | Reflected XSS | 79 |
| 592 | Stored XSS | 79 |
| 7 | Blind SQL Injection | 89 |
| 66 | SQL Injection | 89, 943 |
| 248 | Command Injection | 77, 78 |
| 664 | Server Side Request Forgery | 918, 441 |
| 115 | Authentication Bypass | 287 |
| 16 | Dictionary-based Password Attack | 521, 307, 308 |
| 60 | Reusing Session IDs (Session Replay) | 294, 290, 384, 539 |
| 62 | Cross Site Request Forgery | 352 |
| 122 | Privilege Abuse | 269, 732, 1317 |
| 180 | Exploiting Incorrectly Configured Access Control Security Levels | 732, 1220 |
| 162 | Manipulating Hidden Fields | 602 |
| 639 | Probe System Files | 552 |
| 26 | Leveraging Race Conditions | 362 |

CAPEC-639 is **not** an IDOR pattern — it is file probing. Do not cite it for BOLA. The closest authorization patterns are CAPEC-122 and CAPEC-180.

