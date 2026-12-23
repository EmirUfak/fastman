# Postman and OpenAPI interoperability

## Postman collections

In Desktop, use **Import → Postman Collection** to paste v2.0 or v2.1 JSON and review the preview. Right-click a collection and choose **Copy Postman v2.1 JSON** to export it. The CLI reads and writes files via:

```sh
fastman-cli import-collection collection.json
fastman-cli export-collection PROJECT_ID [COLLECTION_ID] > collection.json
```

The collection ID is optional for a single-collection project. The CLI writes warnings to stderr.

Fastman preserves HTTP methods, URL and `{{variable}}` templates, query and path parameters, headers, nested folders, scalar collection variable definitions, and Basic, Bearer, and header/query API-key auth references. Collection and folder auth is inherited by requests unless they override it. Text, JSON, URL-encoded forms, and multipart text parts are supported, including the enabled state of header, query, path, and URL-encoded rows. Fastman stores folders and requests in separate lists, so their mixed sibling order can change.

Literal values from Postman's auth settings and known credential variables become placeholders. For other recognized plaintext request credentials, Desktop asks before saving; CLI requires `--strip-secrets` or `--allow-plaintext-secrets`. Use the project's variable settings to configure imported secret references before sending requests.

Export uses saved request definitions and project variable defaults. It never resolves templates, reads runtime or keychain values, or exports literal auth. Credential variable definitions are blank, with a namespaced marker so Fastman can reimport them as secret references. Export omits recognized literal credential fields, including sensitive headers, URL userinfo and query fields, form fields, and JSON values under sensitive keys. Arbitrary text, names, and non-sensitive fields can still contain unmarked secrets; Fastman cannot identify them by meaning.

Warnings cover scripts, saved response examples, unsupported protocols and auth, unsupported body modes, disabled multipart parts, omitted uploads, folder-scoped variables, and other settings Fastman cannot represent. Binary and file bodies and file-backed multipart parts are omitted without reading any files. Postman export omits custom request timeout/TLS settings, environments, and chains. Requests that also belong to a chain are exported as individual requests in their collection; workflow steps, inputs, captures, assertions, and ordering are never emitted as a workflow.

## Fastman portable collections (Git-friendly)

Fastman's native portable format exports a whole project — collections, folders, requests, chains, environments, and variables — for ordinary Git workflows. Desktop: right-click a collection and choose **Copy Fastman Portable JSON**. CLI:

```sh
fastman-cli export-portable PROJECT_ID > api.fastman.json
fastman-cli export-portable PROJECT_ID --output api.fastman.json
fastman-cli import-portable api.fastman.json
```

Guarantees:

- **Deterministic.** Stable IDs and schema version, sorted maps, preserved folder/request/step order, LF newlines, no timestamps. Repeat exports are byte-identical; one edit produces a small diff.
- **Secret-safe.** The same boundary as Postman export: templates are never resolved and keychain/runtime values are never read. Credential variable values are omitted as secret references, literal auth is replaced with `{{FASTMAN_…}}` template references, and recognized literal credential fields are stripped. Arbitrary text can still contain unmarked secrets.
- **Validated import.** The whole file is checked before anything is saved: format and schema version (future versions are rejected), stored-definition rules (duplicate IDs, chain references, folder depth, HTTP methods), template-only auth, single-filename upload names, and no plaintext credential variables.
- **No clobber.** `--output` refuses an existing or symlinked destination and publishes atomically from a temporary file in the same directory. `import-portable` refuses an existing project ID; delete the project deliberately before importing a replacement.
- **Local state stays out.** The file contains definitions only — no history, preferences, active environment, upload timestamps, or secrets. Keep machine-local data uncommitted:

```gitignore
fastman-data/
.history/
.env
.fastman-download-*
.fastman-portable-*
```

Commit only `*.fastman.json` files. A teammate clones, runs `import-portable` into a fresh workspace, and supplies secret values through their own environment/keychain. File-upload bodies are metadata only (name and length from the approved upload directory); file contents are not included or read. Binary bodies are stored as JSON byte arrays: deterministic, but verbose.
## OpenAPI

In Desktop, use **Import → OpenAPI**, paste a 3.0 or 3.1 JSON/YAML document, and choose **Preview**. **Continue Import** saves a new project. CLI preview is read-only; `--apply` saves:

```sh
fastman-cli import-openapi api.yaml
fastman-cli import-openapi --apply api.yaml
```

Operations are ordered by path and method. Names use `operationId` with a `METHOD /path` fallback; IDs are deterministic. The same generated project cannot be imported over an existing copy.

- **Servers:** The first operation, path, or document server, in order of specificity. Server defaults become variables. Relative or missing servers use `{{baseUrl}}`; configure it before sending.
- **Parameters:** Scalar header, query, and whole-segment path parameters. Operation parameters override matching path parameters. Examples or defaults seed the editor; missing required values use placeholders. Cookie parameters, complex serialization, and unmapped path expressions produce warnings.
- **Bodies:** JSON (including `+json`), text, URL-encoded forms, and multipart text fields. Fastman uses inline examples, then schema examples/defaults or a basic schema-derived sample. Additional media types, binary data, advanced encodings, and complex schemas can require manual edits.
- **Auth:** HTTP Basic/Bearer and API keys in headers or query parameters use credential placeholders. OAuth/OpenID definitions can supply a bearer-token placeholder; Fastman does not run an authorization flow. Fastman picks the first supported alternative and warns when it cannot represent combined or unsupported requirements.
- **Other fields:** Response definitions do not generate requests. Extensions, callbacks, webhooks, and external examples are not executed or fetched.

Both file and pasted input are limited to 16 MiB. OpenAPI expands only same-document JSON Pointer references and bounds expanded size, nodes, nesting, and reference depth. Missing, cyclic, external, and traversal references are rejected, as are YAML anchors and aliases, and dynamic or rebased schema references. The importer makes no network requests.
