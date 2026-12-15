# Module — File upload, import, and generated exports

**Trigger:** any endpoint that takes a file, a blob, a base64 body, a multipart form, a remote URL import, an archive import, or that produces a downloadable file (CSV, XLSX, PDF, ZIP). Includes avatar, document/photo/attachment, KYC documents, support attachments, CSV/JSON bulk import, backup restore, and "export report".

**Not this module:** a URL the server fetches for its own reasons (link unfurling, thumbnails from a URL) → `ssrf-url-fetch.md`. CSV produced by the app that a human opens in Excel → the CSV injection part of this module, H-06.

Before any active test, the exact endpoint and method must match `allowed`, and each upload consumes `budgets.upload_attempts`; every follow-up request must also fit the normal request budgets. Use only disposable engagement test accounts and data. A retrieval URL or redirect is a separate request and must independently match scope.

---

## H-01 Unrestricted file type (code execution path)

| | |
|---|---|
| CWE | CWE-434 Unrestricted Upload of File with Dangerous Type · CWE-646 Reliance on File Name or Extension · CWE-436 Interpretation Conflict |
| WSTG | WSTG-BUSL-08 |
| ASVS | V12.2.1, V12.5.2 |

Test extension handling only on an explicitly in-scope upload endpoint and within `budgets.upload_attempts`. The executable-extension, double-extension, case, and null-byte probes below all require `techniques.file_upload_execution: true`; without it, do not submit executable-type samples. Use a disposable test account and a harmless, fixed marker only.

1. `marker.txt` — baseline.
2. With the execution switch enabled, try only stack-relevant server-side extensions (for example, `.php`, `.jsp`, or `.aspx`) using a file that emits one fixed marker string; do not include client-side script content.
3. If still relevant and budget remains, test one double-extension variant at a time, such as `marker.jpg.php`.
4. Case or trailing-dot handling may be checked one variant at a time, within the same budget.
5. Test null-byte handling only if the exact technique is permitted and the request is safely bounded.
6. Content-type/magic-byte mismatches belong to H-02 and still consume the upload budget.

Do not upload `.htaccess`, `web.config`, or other server configuration files; do not overwrite existing files or use shared/real-user data. **Validation:** extension acceptance alone is **Low**. Claim execution or interpretation only when a harmless marker is observed through a separately in-scope retrieval path. Check safe response headers there. Never upload a webshell or retrieve secrets.

## H-02 Content-type and magic-byte confusion

| | |
|---|---|
| CWE | CWE-436 · CWE-646 · CWE-20 |
| WSTG | WSTG-BUSL-09 |
| ASVS | V13.1.5, V13.2.5 |

Vary four things independently and log the matrix: file extension, `Content-Type` on the part, magic bytes in the body, and `Content-Type` on the response after storing. The gap to look for is validation on *one* of them only — e.g. checks the multipart `Content-Type` (client-controlled) and never inspects bytes.

## H-03 Path traversal in the filename

| | |
|---|---|
| CWE | CWE-22 Path Traversal · CWE-59 Link Following · CWE-73 External Control of File Name or Path |
| WSTG | WSTG-INPV-11.1 |

Only test this hypothesis when `techniques.file_upload_path_traversal: true`, the exact upload endpoint/method is allowed, and upload/request budgets remain. Use a disposable test account and one unique, harmless marker filename per attempt; never target a known file, overwrite an existing object, or use absolute/UNC paths. Test one relative traversal form at a time, such as `../<unique-marker>.txt`, then an encoded-separator variant only if separately budgeted. Do not enumerate directories. Retrieve a resulting URL only if that exact request path is independently in scope.

**Validation:** traversal is confirmed only when the unique marker can be retrieved from outside the intended upload directory through an authorized path. A filename that merely *appears* in the response does not confirm anything. Never attempt to overwrite or read a system file.

## H-04 Storage and access to the uploaded file

| | |
|---|---|
| CWE | CWE-200 · CWE-552 Files Accessible to External Parties · CWE-639 · CWE-611 |
| WSTG | WSTG-ATHZ-04, BUSL-08 |
| ASVS | V12.3.1, V12.3.2 |

- Is the stored file reachable without auth? Take the URL, open it in a clean session, and as a second tenant.
- Is the URL predictable? Compare only files created by your own test accounts/tenants, using their known identifiers. Do not enumerate neighboring IDs or request files belonging to unknown users; each retrieval path must independently match scope.
- Is it in an object-storage bucket? Check whether the bucket lists, and whether the signed URL expires.
- Are filenames reused across tenants?

## H-05 Archive and parser attacks

| | |
|---|---|
| CWE | CWE-409 Improper Handling of Highly Compressed Data · CWE-22 · CWE-611 XML External Entity · CWE-918 |
| ASVS | V12.1.2, V12.1.3, V12.4.1 |

Archive and document parser tests require `techniques.file_upload_parser_testing: true`, an in-scope upload endpoint/method, and remaining upload/request budgets. Use only small, benign samples with bounded processing; do not send compression bombs or inputs intended to cause high expansion, CPU, or memory use. Archive entries containing traversal paths or symlinks additionally require `techniques.file_upload_path_traversal: true` and must use a unique harmless marker without overwriting existing files. If the processing bound cannot be kept safe, do not run the test.

External entities or remote image references require `techniques.out_of_band_callbacks: true`, a tester-controlled host matching `callback_domain`, a recorded `callback_domain_authorization_ref`, nonzero `ssrf_destination_requests` and `out_of_band_callback_attempts` budgets, and the exact HTTP(S) destination in `ssrf_destinations`. Otherwise, malformed parser input still requires `techniques.file_upload_parser_testing: true` and `techniques.error_verbosity_probe: true`; keep it small and harmless, and do not expose secrets in error output.

## H-06 CSV / formula injection in exports

| | |
|---|---|
| CWE | CWE-1236 Improper Neutralization of Formula Elements in a CSV File |
| WSTG | no v4.2 item — closest is BUSL-01 |

Put into a field that ends up in an export: `=1+1`, `@SUM(1+1)`, `=HYPERLINK("http://<callback>/x","click")`, and a leading TAB then `=cmd|' /C calc'!A0`. Then trigger the export and inspect the raw CSV bytes.

**Validation:** the payload must be present and *not* prefixed with `'` in the generated file. Medium typically; it is High only if the export is consumed by staff in a predictable workflow. Do not claim code execution on the user's machine — that requires them to open it and allow the prompt.

## H-07 Processing after upload (image, PDF, video, OCR)

| | |
|---|---|
| CWE | CWE-434 · CWE-502 · CWE-611 |

Look for version disclosure in error output from the processing step (ImageMagick, Ghostscript, ffmpeg, LibreOffice, Poppler). An out-of-date processor plus an upload feature is a chain — describe it as a chain, and do not attempt to exploit the processor itself.

---

## Validation criteria

An upload finding is reportable when you can show one of:

- **Execution or interpretation** of uploaded content (Critical/High).
- **Access** to another user's uploaded file, or to an unauthorised path (High).
- **Storage outside the intended boundary** via traversal (High).
- **A parser or processor reached with attacker-controlled input** with a demonstrated, bounded effect (Medium+).

Acceptance-only, no demonstrated effect: Low. Write it up as such and do not inflate it.
