# Workflow demo — login → authenticated workflow → cleanup

A fake, runnable end-to-end example for the declarative chain engine.
No real credentials anywhere: the fixture (`tools/test-api`) accepts its
built-in demo user, and the login step sends an empty JSON body.

## What it proves

1. **Login** (`POST /auth/login`) — the fixture sets an `HttpOnly` cookie
   and returns a bearer token; the chain captures
   `/auth/access_token` as a sensitive runtime value.
2. **Who am I** (`GET /auth/me`) — the captured token is bound into the
   `Authorization: Bearer` header by an explicit chain input; the step
   asserts status 200 and `has_bearer == true`.
3. **Create item** (`POST /items`) — asserts 201, captures `/id`.
4. **Read item** (`GET /items/{{item_id}}`) — the captured id is bound as
   a `{{item_id}}` variable; asserts the name round-trips.
5. **Cleanup** (`DELETE /items/{{item_id}}`) — `always_run` step, so it
   still runs after an earlier failure. Cancellation never rolls back
   server effects; this step is how a workflow undoes its own changes.

Captures live only in run memory: reports, history, and project files
never contain the token or item id. Each run starts with a fresh cookie
jar and context, so a second run cannot reuse the first run's session.

## Run it (CLI, ~1 minute)

Start the fixture server (Bun, or Docker):

```sh
cd tools/test-api && bun install && bun run start   # listens on 127.0.0.1:4010
# or: docker compose -f tools/test-api/docker-compose.yml up -d --build
```

Import the portable demo project into a disposable data dir and run it:

```sh
export FASTMAN_HOME=/tmp/fastman-demo   # disposable; delete afterwards
cargo run --release -p fastman-cli -- import-portable examples/workflow-demo/demo.fastman.json
cargo run --release -p fastman-cli -- list            # note the project UUID
cargo run --release -p fastman-cli -- chain validate --project <uuid> --chain demo-workflow --origin http://127.0.0.1:4010 --json
cargo run --release -p fastman-cli -- chain run      --project <uuid> --chain demo-workflow --origin http://127.0.0.1:4010 --json
```

Expected: `validate` prints `{"outcome":"valid",...}` (exit 0, no
requests sent); `run` prints `{"outcome":"passed","exit_code":0,...}`
with all five steps `passed`. The fixture's `GET /health` then shows
`items: 0` because the cleanup step deleted the created item.
Re-running `chain run` passes again (fresh session each run).

The same project opens in the desktop app pointed at the same
`FASTMAN_HOME`: switch to **Chains**, select `demo-workflow`, and run
it visually. Desktop parts of this demo were not re-verified headless;
the CLI path above is the verified one.

## Why the login body is empty

Portable imports reject literal credential fields — by design, so a
committed collection can never carry a real password. The fixture
defaults to its demo user when `username`/`password` are omitted.
Against a real API, put the password in a `Secret` variable (OS
credential store) or an `Env` variable and reference it in the body
template; see the [security model](../../SECURITY.md#security-model--known-caveats).
