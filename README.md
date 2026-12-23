# Fastman

**A native, local-first API client for building and sending HTTP requests, written in Rust with GPUI Kit.**

> Status: **v0.5.0**, an early open-source preview. Expect rough edges and breaking changes before 1.0. See the [changelog](CHANGELOG.md).

![Fastman desktop workbench](assets/screenshot.png)

Fastman is for developers who want a fast desktop API client that keeps everything local:

- **Native UI.** Built on GPUI Kit, with no Electron or embedded browser.
- **Local-first.** Projects are stored as plain JSON on your machine. Fastman sends network traffic only when you send a request.
- **No account, cloud sync, ads, or telemetry.**
- **Safe by default.** TLS verification is on by default. Imported collections and scripts are never executed, and credentials are redacted when you copy a request as cURL.
- **Desktop app and CLI.** Both use the same project files.

## Download

Published [GitHub Releases](https://github.com/EmirUfak/fastman/releases/latest) distribute unsigned desktop binaries with SHA-256 sidecars. The [Rust checks workflow](https://github.com/EmirUfak/fastman/actions/workflows/rust.yml) also attaches short-lived CI artifacts to successful native jobs.

| Platform | Release assets | CI artifacts |
|---|---|---|
| Windows x86_64 | Portable `.exe`, license ZIP, and SHA-256 sidecars | Desktop package (`.exe`, license ZIP, `.sha256`) and CLI artifact |
| Linux x86_64 | `.tar.gz` with licenses and SHA-256 sidecar | Desktop `.tar.gz` and `.sha256` |
| macOS | None (build from source) | Not in the release matrix |

The [release workflow](.github/workflows/release.yml) publishes only after the tag matches the desktop version and both native jobs pass. The CLI is available from source; Windows push builds also attach a separate CI CLI artifact.

The files are distributed without a publisher signature. Windows SmartScreen may warn. Verify the SHA-256 before extracting or running a download:

```powershell
Get-FileHash .\fastman-desktop-v0.5.0-windows-x86_64.exe -Algorithm SHA256
```

Compare the Windows output to the matching `.sha256` file. On Linux, run these commands beside the downloaded files:

```sh
archive=fastman-desktop-v0.5.0-linux-x86_64-unsigned.tar.gz
sha256sum --check "$archive.sha256" && tar -xzf "$archive"
```

## Quick start (from source)

1. **Install the prerequisites:**
   - Rust stable `>= 1.100` via [rustup](https://rustup.rs). The repository's `rust-toolchain.toml` selects the stable channel.
   - The native build prerequisites for GPUI on your OS. GPUI Kit is built on Zed's GPUI, so follow Zed's per-OS guides: [Windows](https://github.com/zed-industries/zed/blob/main/docs/src/development/windows.md), [Linux](https://github.com/zed-industries/zed/blob/main/docs/src/development/linux.md), [macOS](https://github.com/zed-industries/zed/blob/main/docs/src/development/macos.md). On Windows, install Visual Studio or Build Tools with **Desktop development with C++** (MSVC and the Windows SDK). For Linux packages, see [Platform support](#platform-support).
2. **Clone the repository and run the app:**

   ```sh
   git clone https://github.com/EmirUfak/fastman.git
   cd fastman
   cargo run --release -p fastman-desktop
   ```

3. **Send your first request.** On first launch, Fastman creates an empty project named **My API Project**. Create a request, enter a URL such as `https://httpbin.org/get`, and click **Send**.

To test and lint core and CLI without a GUI toolchain, run `cargo test-core` and `cargo lint-core`; see [CONTRIBUTING.md](CONTRIBUTING.md#local-checks) for all check aliases.

## Platform support

| Platform | Native CI runner | Notes and limits |
|---|---|---|
| Windows x86_64 | Windows Server 2025 (`windows-2025`) | Portable desktop build and license ZIP. Minimum Windows client version is unverified. |
| Linux x86_64 | Ubuntu 24.04 (`ubuntu-24.04`) | Packaged desktop `.tar.gz`. Older distributions and minimum glibc/kernel versions are unverified. |

macOS is outside the release matrix (build from source). Windows arm64, Linux arm64, and other architectures are unverified. See [CONTRIBUTING.md](CONTRIBUTING.md#release-smoke-checks) for manual release smoke checks.

**Linux build prerequisites (Ubuntu 24.04):**

```sh
sudo apt-get install clang cmake pkg-config libfontconfig1-dev libssl-dev \
  libwayland-dev libxcb1-dev libxkbcommon-dev libxkbcommon-x11-dev libvulkan1
```

For a packaged desktop binary, use a graphical Wayland or X11 session with Vulkan or OpenGL/EGL drivers. On Ubuntu, runtime packages include `libxcb1`, `libxkbcommon0`, `libxkbcommon-x11-0`, `libwayland-client0`, `libfontconfig1`, and the loader and driver for your GPU (for example `libvulkan1`, `mesa-vulkan-drivers`, `libegl1`, `libgl1`, and `libgl1-mesa-dri` for Mesa). Install fonts appropriate for your locale. Build runner versions are test environments, not minimum OS requirements.

**Credential storage:** `Secret` variables require Windows Credential Manager in the current user session, an accessible macOS login Keychain, or Linux `secret-tool` (`libsecret-tools` on Ubuntu) with a running D-Bus user session and an unlocked Secret Service provider such as GNOME Keyring or KWallet with Secret Service enabled. `Env` variables read process environment variables and need no credential store. See [SECURITY.md](SECURITY.md#security-model--known-caveats).

## Usage

### Desktop

- The header selects the active **workspace**. Use **+ Workspace** to create one. Each workspace has its own projects, and existing projects stay in **My workspace**.
- The left panel has the project selector and a collection/folder/request explorer with search, context menus, and drag-and-drop.
- Request tabs edit the method, URL, Params, Auth, Headers, Body, and Settings. Use **Send**, **Cancel**, and **Save**.
- Switch to **Chains** in the header to build declarative multi-step request flows on a horizontal canvas, wire JSON fields between steps, toggle per-step cookie isolation or `always_run` cleanup steps, and add status/header/JSON/latency checks.
- `Ctrl+K` (`Cmd+K` on macOS) opens the command palette for projects, collections, requests, and common actions.
- Import Postman v2.0/v2.1, OpenAPI 3.0/3.1 JSON or YAML, or paste a cURL command. Right-click a collection to copy Postman v2.1 JSON. See [interoperability](INTEROPERABILITY.md) for previews, credential handling, and format limits.
- Inspect bounded text/hex response previews or use **Download…** to stream large HTTP 2xx responses up to 512 MiB to a new file. See [responses and downloads](RESPONSES.md).

### CLI

The CLI uses the default workspace unless you pass `--workspace <id>` to a chain command. From a source checkout, run:

```sh
cargo run -p fastman-cli -- --help
cargo run -p fastman-cli -- list
cargo run -p fastman-cli -- import-collection ./my_collection.json
cargo run -p fastman-cli -- import-openapi [--apply] ./openapi.yaml
cargo run -p fastman-cli -- export-collection <project-uuid> [collection-uuid] > collection.json
cargo run -p fastman-cli -- export-portable <project-uuid> [--output <new-file>]
cargo run -p fastman-cli -- import-portable <file.fastman.json>
cargo run -p fastman-cli -- send [--raw] [--env <name-or-id>] [--output <new-file>] <project-uuid> <request-uuid>
cargo run -p fastman-cli -- ws [--env <name-or-id>] [--send <text>]... [--send-hex <hex>]... [--wait-for <text>] [--timeout-ms <ms>] <project-uuid> <request-uuid>
cargo run -p fastman-cli -- sse [--env <name-or-id>] [--event <type>] [--wait-for <text>] [--timeout-ms <ms>] [--reconnect] <project-uuid> <request-uuid>
cargo run -p fastman-cli -- chain list --project <project-uuid> [--json]
cargo run -p fastman-cli -- chain validate --project <project-uuid> --chain <chain-uuid> --origin <https://api.example.com> [--env <name-or-id>] [--json]
cargo run -p fastman-cli -- chain run --project <project-uuid> --chain <chain-uuid> --origin <https://api.example.com> [--env <name-or-id>] [--timeout-ms <ms>] [--fail-on-http-error] [--report <new-file>] [--json]
```

`chain validate` runs the same preflight as `chain run` without sending requests. Both commands can select a saved environment by name or ID and resolve secrets through existing OS-store and process-environment references. They do not prompt for input. The whole-run timeout defaults to 300,000 ms; `--timeout-ms` accepts 0 through 300,000, with 0 expiring immediately. Saved per-request timeouts still apply.

`chain run --json` writes one JSON result to stdout. Schema version 1 has `schema_version`, `outcome` (`passed`, `failed`, or `cancelled`), `exit_code`, and `steps` in definition order. Each step contains its zero-based index, state, elapsed milliseconds, failure category, and any redacted check details and response metadata. A successful validation uses outcome `valid` and an empty step array. Configuration errors include an `error` field and an empty step array. Use `--report <new-file>` to atomically save the run result after execution; the destination must not already exist. Reports omit raw URLs, bodies, cookies, and secret values.

Exit codes: `0` passed; `2` configuration or policy; `3` transport, timeout, or cancellation; `4` assertion or HTTP status policy; `5` capture or missing dependency. The first primary failure in definition order determines the exit code; cleanup failures determine it only when the primary steps did not fail. `--fail-on-http-error` reports `http_status_policy` for HTTP 4xx/5xx when no explicit status assertion is present.

For a CI smoke check against a localhost fixture with fake secrets, run:

```sh
cargo test --locked -p fastman-cli --test cli chain_exit_codes_environment_and_redacted_summaries
```

### Example workflow: login → authenticated → cleanup

A runnable fake-credentials demo ships in [examples/workflow-demo](examples/workflow-demo/README.md): import the portable project, validate, and run a five-step chain (login with cookie+token capture → authenticated `/auth/me` → create → read → `always_run` cleanup) against the local [test-api fixture](tools/test-api/README.md). Expected: `chain run --json` reports `passed` with exit code 0, and the created item is gone afterwards. No real secrets are involved, and portable import rejects literal passwords by design — against real APIs, reference `Secret`/`Env` variables instead (see [security model](SECURITY.md#security-model--known-caveats)).

### Conditional workflows

Saved chains without graph fields keep linear execution. An omitted chain version loads as v1. To define a graph in a saved project, set the chain's `version` to `2` and set graph fields on its steps:

- `depends_on: ["step-id"]` requires those enabled steps to pass. An empty array starts an independent branch. Omission follows the previous enabled step in the same phase, if any.
- `condition: {"source_step_id":"step-id","assertion":{"kind":"status","expected":200}}` checks a successful prerequisite's response using the same typed rules as step assertions. A false condition skips the step. Dependents of failed or skipped steps also skip.
- `finalizer: true` schedules a step in the cleanup phase. Use `depends_on: []` for cleanup that should run even when primary steps fail. A finalizer with dependencies still requires them to pass.

Preflight rejects cycles, unavailable producers, and duplicate implicit capture names. Graph inputs and conditions can use transitive prerequisites. An implicit capture is visible only from a prerequisite; use explicit inputs to bind optional or linked values. Ready steps start in definition order, up to four at once. Only cookie-isolated steps without configured auth or credential headers can overlap; each starts with an empty private jar. Other steps run alone.

When a step fails, `continue_on_failure: true` lets the scheduler start independent work. Otherwise it stops launching primary steps and lets active work finish. Finalizers have a separate five-second budget after success, failure, timeout, or the first interrupt. A second interrupt stops cleanup. In v1, Ctrl-C skips later steps, including `always_run` steps. Cancellation does not undo server effects.

JSON steps include `completion_index` (zero-based terminal event order) and `finalizer`, while the `steps` array stays in definition order. Captured values and live response previews are never written to reports.

Chain checks support status equality and ranges, header presence and equality, JSON Pointer equality, existence, type, numeric comparisons and case-sensitive string containment, plus maximum response time (ms) and body size (bytes). A truncated body cannot pass a size check. CLI JSON reports list failed checks by zero-based rule index and reason without including expected or actual values.

Linear chains stop on failure by default. Enable **Continue on failure** on a step to attempt later steps after it fails. The run still fails, and steps that need an unpublished capture fail before sending a request.

In the desktop chain editor, **Run to here** runs a linear prefix or the selected graph step and its prerequisites in a fresh session. **Pause after step** waits at the next runnable step; **Resume** keeps that run's snapshot and cookies. **Cancel run** also works while paused. Requests that may change server data prompt for confirmation; cancellation does not undo changes already made by the server.

The step inspector shows check results, capture names and types, and response metadata. For debugging, enable **Raw previews** under **Origins** before a run, then use **Reveal response body** on a step. Previews are limited to 4 KiB per step, may contain secrets, and are never saved.

Importing a collection creates a new project and never runs any requests or scripts. If the collection contains secrets, you must pass either `--strip-secrets` or `--allow-plaintext-secrets`. Terminal control characters in output are escaped unless you pass `send --raw`.

### Binary and multipart uploads

In the desktop request editor, choose **Body → Binary / Multipart** and enter one of these JSON bodies. These are also the `body` values in saved requests used by `send` and `chain run`.

```json
{"kind":"bytes","value":[0,255,128]}
```

```json
{"kind":"file","value":{"name":"sample.bin","length":3}}
```

```json
{"kind":"multipart","value":[
  {"name":"message","kind":"text","text":"Hello {{name}}","content_type":"text/plain"},
  {"name":"attachment","kind":"file","file":{"name":"sample.bin","length":3},
   "filename":"attachment.bin","content_type":"application/octet-stream"}
]}
```

Inline bytes are saved as part of the request. File bodies save only a reference, and file contents stream in 64 KiB chunks. To enable file uploads, launch Fastman with both `FASTMAN_UPLOAD_DIR` (an absolute path to a dedicated directory containing only approved files) and `FASTMAN_UPLOAD_ORIGIN` (the exact destination origin, for example `https://api.example.com` without a trailing slash). Approval applies to any saved request targeting that origin in that process.

Each reference must name a regular file directly in that directory. Paths, symlinks, files over 1 TiB, and length mismatches are rejected. For same-length changes between runs, set the optional `modified_ms` field to the file's modification timestamp in Unix milliseconds. File uploads do not follow redirects or retry. Leave multipart's top-level `Content-Type` and body framing headers unset so Fastman can generate the boundary and length.

Postman collection imports support multipart text fields and warn when a file-backed body is skipped. cURL import warns about file or multipart flags it cannot represent; cURL export reports binary, file, and multipart bodies as unsupported.

### Streaming requests (WebSocket and SSE)

Set a request's protocol to **WebSocket** or **SSE** in the URL bar (handshakes always use GET; any saved body is rejected). URLs, params, headers, auth, variables, and the per-request TLS setting resolve exactly like HTTP. In the desktop app, **Send** connects and the response pane becomes a session panel with a bounded in-memory message list: type to send WebSocket text, or **Disconnect** to close cleanly. SSE reconnect is an explicit panel toggle (default off); when on, reconnects send `Last-Event-ID` and never replay messages. Streaming payloads are never saved to history, exports, or project files, and secret values are redacted from displayed text.

From the CLI, `ws` and `sse` run one bounded session and print one JSON object per line (secret values redacted). `--send`/`--send-hex` queue outgoing WebSocket messages after connect; `--wait-for` ends the session successfully when a matching message/event arrives, otherwise the session ends on close, `--max-events`, or `--timeout-ms`. `sse --reconnect` opts into bounded reconnects with server `retry:` timing or exponential backoff. See [interoperability](INTEROPERABILITY.md#websocket-and-sse-requests) for limits.

### Where data is stored

Each project is a JSON file (`schema_version = 1`) in the OS local data directory, or in `FASTMAN_HOME` if that is set. Literal `Auth` credentials are kept in memory only; template references can be saved. `Secret` variables are stored in the OS credential store (Windows Credential Manager, macOS Keychain, or Linux `secret-tool`), and `Env` variables read process environment variables at runtime. **Custom headers, query params, bodies, and plain variable values *are* saved to disk**, so don't put secrets in them. See [SECURITY.md](SECURITY.md#security-model--known-caveats).

### Request history

Desktop **History** records attempted requests, downloads, and chain steps for the current workspace (CLI commands do not write history). Entries store typed metadata only—timestamps, canonical IDs, method, status, elapsed time, decoded byte count, and outcome—never URLs, names, headers, cookies, bodies, captures, error text, or credentials.

Filter by workspace, project, request, or chain, or **Replay** (after confirmation) using the current request definition, active environment, and credentials. Each workspace keeps up to 1,000 attempts, 30 days, or 256 KiB under `.history/`, with **Clear history** and **Disable** controls. See [SECURITY.md](SECURITY.md#security-model--known-caveats) for storage and privacy caveats.

## Features

| Area | Desktop | CLI |
|---|---|---|
| Workspaces and projects | Create and switch; project environments and typed `Plain` / `Secret` / `Env` variables | Default workspace only (`list`, `send --env`) |
| Explorer | Virtualized nested folders, search, context menus, drag-and-drop | — |
| Request editor | Method, URL with `{{var}}` and `:path` highlighting, query params, path variables, headers, auth, body (JSON, text, form, binary, file, multipart), timeout, per-request TLS verification opt-out | — |
| Request execution | Async, cancellable; same-origin redirects only (max 10); 100–300,000 ms timeout; 2 MiB capture / 64 MiB observation; streaming downloads up to 512 MiB | `send` (with `--env`, `--raw`, `--output`) |
| Request history | Workspace-local metadata, filters, and replay | — |
| Request chains | Visual flow canvas, auto-linked JSON inputs, typed checks, pause/resume, opt-in raw previews, linear and v2 conditional/parallel graphs with finalizers | `chain list`, `chain validate`, `chain run` (`--timeout-ms`, `--fail-on-http-error`, `--report`, `--json`) |
| Response viewer | Status, header/body/total timing, decoded size, final URL, bounded text/hex preview, searchable pretty or raw body, headers, cookies, **Download…**, persistent panel placement | Status, header/body/total timing, bounded escaped text/hex preview, `--output` downloads |
| Command palette | `Ctrl+K` / `Cmd+K` fuzzy search across requests, folders, projects, workspaces, environments, and actions | — |
| Postman collection import/export (subset) | v2.0/v2.1 import; v2.1 export | `import-collection`, `export-collection` |
| OpenAPI 3.0/3.1 import (subset) | JSON/YAML with preview | `import-openapi` |
| cURL import | Yes (file `@path` arguments rejected safely) | — |
| WebSocket / SSE sessions | Protocol selector, connect/send/disconnect panel, opt-in SSE reconnect | `ws` / `sse` bounded sessions with JSON-line output |
| Copy as cURL (redacted by default) | Yes | — |
| Portable project export/import (deterministic, credential-stripped) | Copy portable JSON to clipboard | `export-portable`, `import-portable` |

## Performance

Measured numbers live in [docs/performance-notes.md](docs/performance-notes.md) with a reproducible harness — no unmeasured speed claims are made here. The recorded Linux baseline (`e76d858`, Intel i7-10750H, release builds) measured: CLI binary 9.700 MiB (8.652 MiB at `8717873`), desktop binary 52.337 MiB; localhost `HttpEngine` p50 26 µs at 0 B / 444 µs at 2 MiB vs a raw `TcpStream` client on the same fixture; 100-step chain p50 4.96 ms; and local cancellation returning ~1–2 ms after a 50 ms cancel signal (~51 ms total elapsed). GUI first-frame latency, idle CPU/memory, and competitor comparisons are recorded as unsupported headless rather than estimated. Reproduce locally with `python3 tools/performance-harness.py --build-release`; raw results land in `docs/performance/baseline-<sha>.json`.

## Current limitations

The following are **not implemented yet**:

- **Requests:** OAuth 2.0, Digest, and AWS SigV4 auth; proxy and client-certificate configuration.
- **Protocols:** GraphQL tooling and gRPC (GraphQL over plain HTTP works today; WebSocket and SSE sessions are supported, see Streaming requests).
- **Automation:** scripted tests and full collection runners. Fastman supports declarative request chains with checks and captures, and will never execute JavaScript.
- **Data:** unbounded streaming display in the response viewer (responses up to 512 MiB can be streamed to a file via **Download…** or `send --output`; see [RESPONSES.md](RESPONSES.md)).
- **Distribution:** installers, publisher signing, and an automatic updater.
- **Deferred until there is real demand:** a scripting DSL or plugin system, and embedded Git. Fastman deliberately executes no scripts; workflows are declarative chains.

## Repository layout

```text
apps/fastman-desktop/   GPUI workbench: explorer, request and response views
apps/fastman-cli/       Headless list, import, export, send, chains, ws/sse sessions
crates/fastman-core/    GUI-free domain model, storage, HTTP, templates, import, and cURL
.cargo/                 Shared Cargo aliases for formatting, lint, test, and check commands
.github/                CI, release workflow, and issue/PR templates
```

## Contributing and community

- [Contributing guide](CONTRIBUTING.md): workflow, checks, and engineering rules
- [Security policy](SECURITY.md): report vulnerabilities privately, not in public issues
- [Interoperability](INTEROPERABILITY.md): Postman and OpenAPI import/export details
- [Responses and downloads](RESPONSES.md): capture, preview, and file download limits
- [Changelog](CHANGELOG.md)

## License

Fastman is licensed under the [MIT License](LICENSE). GPUI Kit and other third-party dependencies are covered by their own licenses.
