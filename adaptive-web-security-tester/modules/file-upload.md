# Module — File upload, import, and generated exports

**Trigger:** any endpoint that takes a file, a blob, a base64 body, a multipart form, a remote URL import, an archive import, or that produces a downloadable file (CSV, XLSX, PDF, ZIP). Includes avatar, document/photo/attachment, KYC documents, support attachments, CSV/JSON bulk import, backup restore, and "export report".

**Not this module:** a URL the server fetches for its own reasons (link unfurling, thumbnails from a URL) → `ssrf-url-fetch.md`. CSV produced by the app that a human opens in Excel → the CSV injection part of this module, H-06.

---

## H-01 Unrestricted file type (code execution path)

| | |
|---|---|
| CWE | CWE-434 Unrestricted Upload of File with Dangerous Type · CWE-646 Reliance on File Name or Extension · CWE-436 Interpretation Conflict |
| WSTG | WSTG-BUSL-08 |
| ASVS | V12.2.1, V12.5.2 |

Payload set — in this order, stop at the first that gives a real capability:

1. `marker.txt` — baseline, must succeed.
2. `marker.php`, `marker.php5`, `marker.phtml`, `marker.jsp`, `marker.aspx`, `marker.svg` with a harmless `<script>alert(1)</script>`.
3. Double extension: `marker.jpg.php`, `marker.php.jpg`.
4. Trailing dot/space and case: `marker.php.`, `marker.PHP`, `marker.pHp`.
5. Null byte where the stack allows: `marker.asp%00.jpg`.
6. Correct extension, wrong content: `marker.jpg` containing PHP. Then `marker.php` containing `GIF89a;`.
7. `.htaccess`, `web.config`, `sitemap.xml` as an upload — rarely allowed, high impact if so.

**Validation:** extension acceptance alone is **Low**. It becomes Critical when the file is (a) served from a path that executes, or (b) interpreted by something downstream. Check where the file is served from, and whether that host sets `Content-Disposition: attachment` and a safe `Content-Type`. Never upload a working webshell — a file that prints a constant marker is the maximum.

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

Filename values: `../../marker.txt`, `..%2f..%2fmarker.txt`, `..\..\marker.txt`, `....//marker.txt`, `/etc/marker`, `\\server\share\marker.txt`, and a very long filename. Then request the file back by the predicted path.

**Validation:** traversal is confirmed only when you can (a) retrieve the file from outside the intended directory, or (b) overwrite a file you should not. A filename that merely *appears* in the response does not confirm anything.

## H-04 Storage and access to the uploaded file

| | |
|---|---|
| CWE | CWE-200 · CWE-552 Files Accessible to External Parties · CWE-639 · CWE-611 |
| WSTG | WSTG-ATHZ-04, BUSL-08 |
| ASVS | V12.3.1, V12.3.2 |

- Is the stored file reachable without auth? Take the URL, open it in a clean session, and as a second tenant.
- Is the URL predictable (`/uploads/1234.png`)? Enumerate neighbours within budget — you are testing for a missing authorization check on file retrieval, which is a genuine BOLA.
- Is it in an object-storage bucket? Check whether the bucket lists, and whether the signed URL expires.
- Are filenames reused across tenants?

## H-05 Archive and parser attacks

| | |
|---|---|
| CWE | CWE-409 Improper Handling of Highly Compressed Data · CWE-22 · CWE-611 XML External Entity · CWE-918 |
| ASVS | V12.1.2, V12.1.3, V12.4.1 |

Zip handling: a small archive that expands hugely, an archive with `../` entries, a zip with a symlink entry, a zip bomb bounded so it does not take down the service (single file, small on disk, cap the expansion, stop if the app slows).

Parser handling: DOCX/XLSX/PDF with an external entity or an external image reference pointing at your callback host — only if `techniques.out_of_band_callbacks` is true. Otherwise use an obviously invalid parser input and read the error message for library names and versions.

**Hard limit:** never upload an actual decompression bomb large enough to exhaust memory. State what you intended to prove and stop at the smallest input that shows the missing bound.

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
