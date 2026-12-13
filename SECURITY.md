# Security Policy

## Supported Versions

Fastman is currently in pre-1.0 development (`0.4.x`). Security fixes target the latest `0.4.x` release on the default branch.

| Version | Supported |
|---|---|
| 0.4.x | Yes |
| < 0.4.0 | No |

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for suspected security vulnerabilities (credential leaks, TLS bypasses, path traversal, parser crashes, or code execution via imports).

Instead, report it privately through **[GitHub Private Vulnerability Reporting](https://github.com/EmirUfak/fastman/security/advisories/new)**. On the repository's **Security** tab, choose **Report a vulnerability**. Only the maintainer can see the report. Please include:

- A description of the issue and the affected crate (`fastman-core`, `fastman-cli`, or `fastman-desktop`).
- The Fastman version or commit, and your OS.
- Steps to reproduce, or a minimal proof of concept. Use test data only, never real credentials.
- The potential impact and any mitigation you suggest.

### What to expect

- **Acknowledgement:** reports are usually acknowledged within 7 days. This is a goal, not a guarantee.
- **Next steps:** once the issue is confirmed, any follow-up questions and the fix plan are discussed with you in the private advisory.
- **Coordinated disclosure:** please keep the issue private until a fix is released or a disclosure date is agreed. When the fix ships, a GitHub Security Advisory is published and you're credited, unless you'd rather stay anonymous.
- **Out of scope:** risks the security model below already documents, such as plaintext persistence of custom headers or an explicitly disabled TLS check. Reports showing these protections can be bypassed are in scope.

## Security Model & Known Caveats

- Literal `Auth` credentials are excluded from serialized `project.json`. Only auth template references can be saved.
- **Variables & Secrets:** Typed `Secret` variables store secret values in the OS credential store (Windows Credential Manager, macOS Keychain, Linux Secret Service via `secret-tool`) and `Env` variables read named process environment variables at runtime; `project.json` stores only reference metadata (`backend` and `key` or `var`), never plaintext secret values. Plain headers, query params, bodies, and plain variables **are** persisted locally; Fastman flags recognized plaintext credentials in request drafts with one-click Move-to-Auth / strip and masks secret values in previews and redacted cURL exports.
- **Credential-store availability:** Windows needs access to Credential Manager in the current user session. macOS requires an accessible Keychain through `/usr/bin/security`; it may prompt for access. Linux requires `secret-tool` (`libsecret-tools` on Ubuntu), a D-Bus user session, and an unlocked Secret Service provider. If a referenced secret is missing or the store cannot be accessed, operations requiring that value fail; Fastman does not fall back to plaintext storage. `Env` variables do not need a credential-store session.
- **Imports:** Postman and cURL imports detect recognized plaintext credentials before saving. OpenAPI imports bind auth to placeholders and resolve only bounded in-document references. See [interoperability](INTEROPERABILITY.md) for supported fields and credential handling.
- **Redirects & TLS:** TLS certificate verification is enabled by default and never silently disabled by imports (explicit per-request opt-out is available for local/self-signed development endpoints). Redirects do not emit `Referer` headers and stop automatically before cross-origin hops or HTTPS-to-HTTP downgrades.
- **Clipboard & Terminal:** cURL export redacts credentials and keeps `{{variables}}` unexpanded by default (full export requires explicit confirmation), validates/quotes HTTP methods, uses `--url` / `--data-raw`, and escapes control characters. CLI output escapes terminal control sequences unless `--raw` is explicitly passed.
- **Storage permissions:** Directories and files are created with private Unix modes (`0o700` / `0o600`), bounded read limits, save locks, conflict detection, and backup recovery. Filesystem permissions are not encryption at rest.
- **File uploads:** File-backed and multipart file uploads are disabled unless both `FASTMAN_UPLOAD_DIR` (absolute path) and `FASTMAN_UPLOAD_ORIGIN` (exact origin) are configured. References must resolve to regular files directly inside that directory (no subdirectories, traversal, or symlinks), match expected byte length (and optional `modified_ms`), and disable redirects and retries.
- **Response previews and downloads:** Ordinary sends cap in-memory capture at 2 MiB (observation at 64 MiB), mask known request credentials in text previews, and never write response bodies to disk. Explicit downloads (**Download…** / `send --output`, up to 512 MiB, HTTP 2xx only) write raw unredacted bytes to a temporary file in the destination directory, never overwrite existing files, and remove the temporary file on error or cancellation. See [responses and downloads](RESPONSES.md).
- **Request chains:** Chains enforce explicit origin allowlists (`primary_origin` + `trusted_origins`) and per-run cookie jars. Parallel v2 branches run only for cookie-isolated steps without configured auth or credential headers. Reports omit raw URLs, bodies, cookies, and secret values; opt-in Desktop raw previews stay in memory only (capped at 4 KiB per step).
- **Request history:** Desktop history is stored unencrypted per workspace under `.history/history.json` (private modes `0o700` / `0o600`, excluded from Git and collection exports) and capped at 1,000 attempts, 30 days, and 256 KiB (pruned on access). Only allowlisted typed metadata is written (timestamps, canonical UUIDs, standard method or `other`, status, elapsed time, decoded bytes, outcome, step order/finalizer, and project modification-time hint); URLs, names, destination paths, headers, cookies, bodies, captures, error text, credentials, and non-canonical IDs are never persisted. Malformed, oversized, or unsupported history files recover empty and disabled. **Clear history** and **Disable** invalidate in-flight writes (including running chains), though clear is not secure erasure and local file access can still reveal timing and ID correlation. **Replay** requires confirmation, verifies the on-disk project snapshot, and sends the current request definition, active environment, and current credentials (never chain captures, cookies, or download paths).
- Imported collections and scripts are treated as untrusted data and never executed.
