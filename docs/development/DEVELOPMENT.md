# Development Guide

This guide covers development workflows beyond the canonical first source build. If you have not
yet run the Gateway locally, complete [`GETTING_STARTED.md`](GETTING_STARTED.md) first.

## Workflow Overview

| Workflow | Use it for | Entry point |
| --- | --- | --- |
| Native debug | Backend plus frontend development server | `make run-debug` |
| Native watch | Restarting the backend after Rust changes | `make run-watch` |
| Native release | Testing an optimized binary with the built dashboard | `make run-release` |
| Named instance | Running isolated local configurations on separate ports | `make run-debug x=<name>` |
| Docker | Building and running a local container image from this source tree | `make docker-run` |
| VS Code | Debugging the backend with CodeLLDB breakpoints | `make setup-vscode`, then F5 |

```mermaid
flowchart LR
    B([Browser]) --> D[Dashboard development server]
    D -->|"/api, proxied"| G["agent-gateway<br/>https://localhost:8443"]
    G --> S[("_storage/")]
```

`make run-debug` runs both processes. In `make run-release` there is no development
server: the binary serves the built dashboard itself, on the same origin as the API.

These workflows build locally. They do not depend on a public binary or container image.

The Git hooks in [`.pre-commit-config.yaml`](../../.pre-commit-config.yaml) are installed by
`make install-deps` and `make install-git-hooks`. Pass `SKIP_GIT_HOOKS=1` to either target to keep
your own hooks instead: the install is skipped, so this repository's pre-commit checks, the gitleaks
secret scan included, do not run locally. Only `1`, `true` and `yes` skip the install; every other
value installs the hooks, and `make install-git-hooks` installs them whenever you want them back.

Run `make help` to list every available target with a short description.

## Native Development

The local environment is generated beneath `envs/local/`, with bootstrap configuration at:

```text
envs/local/config/config.toml
```

The run targets prepare configuration and certificates before launching the process.

### Debug Mode

```bash
make run-debug
```

`run-debug` starts the Rust debug binary and a frontend development server. Frontend changes hot reload. Rust backend changes do not automatically rebuild or restart in this mode.

### Backend Watch Mode

```bash
make run-watch
```

`run-watch` uses `cargo watch` for changes under `src/`, rebuilding and restarting the backend. It also runs the frontend development server, whose own tooling handles frontend hot reload.

### Release Mode

```bash
make run-release
```

`run-release` builds the optimized binary and dashboard, prepares `envs/local/`, and serves the built dashboard without a separate frontend development server.

### Standalone Frontend

```bash
make www-dev
```

Use this when the backend is already running and you only need the dashboard development server.

### Build And Configuration Targets

| Command | Purpose |
| --- | --- |
| `make cargo-build` | Build the debug binary after verifying local Rust dependencies |
| `make cargo-release` | Build the optimized binary |
| `make www` | Build the dashboard |
| `make www-rebuild` | Remove the dashboard build, rebuild it, and refresh local configuration |
| `make config-debug` | Prepare certificates, dashboard, and local debug configuration; it builds the binary when configuration generation requires it |
| `make config-debug-dev` | Prepare local debug configuration without a static dashboard build |
| `make config-release` | Prepare the release environment |

Preparation refuses an environment whose `config/gateway.json` has a channel, MCP proxy, `proxy` route or `redirect` route (with a target) prefix whose first path segment is a dashboard page. The gateway itself would start, skip that prefix and log `spa_collision_warning`, because the prefix would answer a reload of that page with a proxy `404`; preparation is stricter on purpose, so a route that would silently go missing is caught before the first run, and it cannot be bypassed to reproduce the skip locally. The message names each offending prefix and the page it shadows; rename the prefix (for `/settings`, to something such as `/svc/settings`) and the clients that call it, then rerun. Nothing is rewritten for you. The reserved pages are read from `SPA_RESERVED_TOP_LEVEL` in [`src/proxy/paths.rs`](../../src/proxy/paths.rs), the same list the gateway checks; when that list cannot be read, preparation says so and leaves the check to startup.

## Named Instances

Run isolated local instances by supplying `x`:

```bash
make run-debug x=peer-a
make run-watch x=peer-b
```

Each instance uses `envs/local-<name>/` and receives a deterministic set of HTTP, HTTPS, outbound, and frontend ports. The assigned values are written to that instance's `instance.env` and printed at startup.

Use names that are stable across runs. If two names resolve to a conflicting port set, preparation stops and asks you to choose another suffix or remove the conflicting environment.

To prepare a named instance without starting it:

```bash
make config-debug-x x=peer-a
```

## Docker

Docker builds an image from the current source tree (backend binary + dashboard)
and runs it. There are two ways to run it: `make docker-run` (one command) or
`docker compose` (against a config you generate first). Docker is an integration
workflow, not a zero-config quickstart — for the fastest first run with passkey
login, use `make run-debug` (see [GETTING_STARTED.md](GETTING_STARTED.md)).

### make docker-run (one command)

```bash
make docker-run
```

This prepares `envs/docker/`, builds `agent-gateway:local` when required, creates
the `agent-network` network, replaces the existing `agent-gateway` container,
mounts configuration and storage, and publishes the listener ports.

### docker compose

The root [`docker-compose.yml`](../../docker-compose.yml) runs the built image
against the config generated by `make config-docker`. It does not generate config
itself, so run that first:

```bash
make config-docker                                   # 1. generate envs/docker/{config,certs}
export AG_BACKUP_ENCRYPTION_KEY=$(openssl rand -hex 32)   # 2. required 64-hex key
export AG_MASTER_KEY=$(cat envs/master_encryption_key)    # 3. key for encryption at rest
docker compose up                                    # 4. run
```

If you skip step 1, compose stops immediately with `bind source path does not
exist` instead of a cryptic in-container error. Keep the backup key exported for every
`docker compose` command (including `down`).

A config that `make config-docker` creates encrypts storage at rest with the master key
from `AG_MASTER_KEY`, and the gateway refuses to start without it. Export the same
value every time: storage encrypted under one key cannot be read with another.
`make docker-run` passes it from `envs/master_encryption_key` itself, whatever
`AG_MASTER_KEY` your shell holds.

### Accessing the gateway

The container publishes `8443` (HTTPS, self-signed) and `8080` (HTTP). Both serve
the same dashboard and `/api/v1/*` endpoints. `docker compose` publishes them on
`127.0.0.1` only, so the gateway is reachable from this machine and not from the
network; `make docker-run` publishes them on every interface. To reach a compose
gateway from another host, remove the `127.0.0.1` prefix in
[`docker-compose.yml`](../../docker-compose.yml) and set the public host as
described below.

| Goal | URL |
| --- | --- |
| Dashboard + passkey registration/login | **https://localhost:8443/** (accept the self-signed cert) |
| Readiness | `curl -k https://localhost:8443/api/v1/health` |
| Liveness | `curl -k https://localhost:8443/api/v1/alive` |

Use **https://localhost:8443/** to log in: `make config-docker` sets the WebAuthn
`external_origin` to `https://localhost:8443` and `rp_id` to `localhost`, so passkey
registration only succeeds at that origin. The UI also loads over plain HTTP at
http://localhost:8080, but passkey login is rejected there (origin mismatch). For
a deployment, replace `webauthn.rp_id`, `webauthn.external_origin`, and the
`did.domain` in `envs/docker/config/gateway.json` with your public host; the
process refuses to start if `rp_id` is not an effective domain of
`external_origin`.

### Build memory (OOM)

The release compile is memory-hungry. The image build defaults to `lto=off` and
reduced `codegen-units` (via the `CARGO_PROFILE_RELEASE_*` build args) so it fits
in a memory-constrained builder such as the buildx `docker-container` driver used
by `make docker-run`. If the build is still killed with `cannot allocate memory`
(`signal: 9, SIGKILL`), raise Docker Desktop's memory limit, or lower the
optimization further:

```bash
docker build -t agent-gateway:local --build-arg CARGO_PROFILE_RELEASE_OPT_LEVEL=1 .
```

### Lower-level targets

| Command | Purpose |
| --- | --- |
| `make config-docker` | Generate configuration under `envs/docker/` |
| `make docker-build-local` | Build `agent-gateway:local` when source inputs changed |
| `make docker-rebuild-local` | Force a clean local image rebuild |
| `make docker-run-dev` | Build and run the debug image (`Dockerfile.dev`) — faster build, no release optimization |
| `make docker-shell` | Start a temporary container from the local image and open a shell in it |
| `make docker-network` | Create `agent-network` if absent |

Do not edit `scripts/d-run.sh` for ordinary local use; the run script configures
the network and port mappings.

### Storage and stopping

Both run paths persist storage to `envs/docker/_storage` on the host, beside the
generated `envs/docker/config` and `envs/docker/certs`. Stop the container with:

```bash
docker compose down          # for `docker compose up` (keep the key exported)
docker rm -f agent-gateway   # for `make docker-run`
```

To start from a clean slate, remove the storage directory as well:

```bash
rm -rf envs/docker/_storage
```

On Linux the container runs as a non-root user (uid 999); if it cannot write to
the bind-mounted storage, make the directory writable once with
`mkdir -p envs/docker/_storage && chmod 777 envs/docker/_storage`.

## VS Code Debugging

Generate local debugger configuration with:

```bash
make setup-vscode
```

Run `make config-debug-dev` first if no prepared `envs/local/config/config.toml` exists. The setup
script discovers prepared local instances and writes ignored files under `.vscode/`:

- `launch.json` with one CodeLLDB configuration per prepared local instance,
- `agent-gateway.env` with generated local development keys,
- `extensions.json` with recommended extensions, and
- `settings.json` that excludes `envs/docker` from search and file watching.

Install the recommended extensions, press F5, and select an Agent Gateway configuration. F5 builds and debugs the backend only. Run `make run-debug` when you also need the frontend development server and browser passkey flow.

## Shell Scripts

Shell scripts under `scripts/` and `www/default/` follow one convention, enforced by
`make shellcheck` (fails on warnings):

| Rule | Why |
| --- | --- |
| `#!/bin/bash` for executables | One fixed interpreter path, independent of `PATH`. Because macOS ships Bash 3.2 at `/bin/bash`, scripts must stay 3.2-compatible: no `declare -A`, `mapfile`/`readarray`, `${var,,}`, `local -n`, or `globstar` |
| `# shellcheck shell=bash` for sourced libraries | Sourced helpers (`_portable.sh`, `_run-common.sh`, `mediator/_url.sh`) have no shebang and are not executable, so ShellCheck needs the dialect declared |
| `set -e` minimum, `set -euo pipefail` for new scripts | Fail fast on errors. Older scripts are still on bare `set -e`; adding `-u`/`-o pipefail` to them needs a per-script check, since `cmd \| head -1` exits non-zero under `pipefail` |
| Executable bit matches the shebang | A file with a shebang is `755`; a sourced library is `644` |
| Use `sedi` from `_portable.sh` | BSD and GNU `sed -i` take different arguments |

ShellCheck runs with no repo-wide config file and with `--severity=warning`; it never follows a
sourced helper. A script that consumes a value from `_env.sh` or `_run-common.sh` therefore declares
that contract explicitly right after the `source` line (or after the function call that sets it):

```bash
source "$(dirname "$0")/_env.sh"

# Values the sourced helper above must provide.
: "${envs_dir:?_env.sh must set envs_dir}"
```

This documents the dependency, fails fast with a clear message if the helper contract ever breaks, and keeps SC2154 meaningful. Prefer a narrowly scoped `# shellcheck disable=...` with a comment explaining why over relaxing the lint globally.

```bash
make shellcheck   # lint every tracked *.sh
make lint         # fmt-check + clippy + eslint + shellcheck + changelog
```

## Tests And Quality Checks

```mermaid
flowchart LR
    U["Unit<br/>one function or seam"] --> B["Behaviour<br/>end to end, in Gherkin"] --> D["Dashboard<br/>in a real browser"]
```

[`TESTING.md`](TESTING.md) explains what belongs in each layer.

Use focused tests during implementation, then run the checks appropriate to the files you changed.

### Fast Rust Loop

```bash
make check
cargo test --bin agent-gateway "<module name>"
```

### Rust Tests

```bash
make test
```

Other available targets include:

| Command | Purpose |
| --- | --- |
| `make test-unit` | Unit tests and the frozen legacy component tests compiled into the `agent-gateway` binary test target |
| `make test-bins` | Binary tests |
| `make test-policies` | Focused policy-engine tests |
| `make test-coverage` | Coverage and JUnit output |
| `make gw-e2e` | Gateway-to-Gateway BDD suite using managed mediator containers |
| `make mcp-conformance` | MCP `2026-07-28` conformance harness plus legacy compatibility checks ([`scripts/mcp-conformance/README.md`](../../scripts/mcp-conformance/README.md)) |
| `make mcp-conformance-legacy` | Only the MCP legacy (`2024-11-05`) compatibility checks on the default build |

### Frontend Tests

```bash
make npm-test
make npm-lint-ci
make npm-build-ci
```

### Changelog Fragments

```bash
make lint-changelog
```

`make lint` ends with this check. It validates every fragment under `.changelog/wip/`, as CI
does, and then, on any branch but `main` and not on a detached `HEAD`, requires one for the
current branch;
[`AGENTS.md`](../../AGENTS.md) defines their format. It
needs PyYAML, either in the repository-local `.venv` that `make install-python-deps` creates or in a
`python3` on `PATH` that already has it. `make install-python-deps` and the workflows install it
with `--require-hashes` from `.github/scripts/requirements.txt`; to change the version, edit
`.github/scripts/requirements.in` and run `make python-deps-lock`. It installs pip-tools into
`.venv` with `--require-hashes` from `.github/scripts/requirements-lock.txt`, then regenerates the
hashes of both files; to change the pip-tools version, edit `.github/scripts/requirements-lock.in`.
The lock also pins pip and setuptools, so the target sets the `.venv`'s own pip to the locked
version. It holds the dependencies of the Python version named in its header; on another version,
or to update pip-tools' dependencies, recompile it with
`.venv/bin/python3 -m piptools compile --upgrade --generate-hashes --strip-extras --allow-unsafe --output-file .github/scripts/requirements-lock.txt .github/scripts/requirements-lock.in`.

### Full Local Preflight

```bash
make ci-happy-quick   # CI's format, lint and dependency checks, no tests
make ci-happy-full    # every blocking CI job, tests included (make ci-happy is the same)
make ci
```

`make ci-happy-quick` runs `make clean-stale`, then the quick part of CI side by side, usually
in a minute or two once the builds are warm (the prune's own time is on its last line): rustfmt, Clippy, cargo audit and deny, the docs, Gherkin, changelog and
toolchain checks, the local tooling tests, and the frontend's `npm ci`, format check and lint.
It runs no gateway or frontend test, no coverage and no frontend build, so it does not need
`make config-test`, Docker or Node beyond what the frontend lint uses, and of the cargo tools
`make install-rust-deps` installs it checks only for `cargo-audit` and `cargo-deny`.

`make local`, `make ci-happy-quick` and `make ci-happy-full` first run `make clean-stale`, which,
with `cargo-sweep` installed, keeps `target/` from growing without bound. Cargo gives each build configuration (dependency
versions, features, flags, rustc) its own folder and never removes old ones. `make clean-stale`
always keeps one incremental cache per crate name, the most recently built, and deletes the
others once no build has touched them in `INCREMENTAL_KEEP_HOURS` (168, a week, since one crate
name can have several live caches: binary, tests, check, Clippy). `cargo sweep` then deletes
artifacts untouched for `SWEEP_KEEP_DAYS` (7) in `target/` only, the nested target folders (rust-analyzer's,
coverage's, Clippy's) included: it finds them without `--recursive`, never touches the
incremental caches and takes no cargo build lock. With `CARGO_TARGET_DIR` set, it prunes and
sweeps that folder as well as `target/`, where Clippy (`CI_CLIPPY_TARGET_DIR`) and
`make mcp-conformance` still build; a `CARGO_TARGET_DIR` that does not exist is a warning.
`cargo-sweep` is optional: `make install-rust-deps` installs it, and
without it only the incremental caches are pruned, so `make verify-rust-deps` warns while it is
missing. A checkout set up before `make clean-stale` existed installs it once with
`cargo install cargo-sweep@0.8.0 --locked`. As it starts, `make clean-stale` says which target
folders it is cleaning and the incremental limit, plus the sweep limit when `cargo sweep` will
run, and names each target folder again before `cargo sweep` runs on it. It prints the size of
the target folders before and after, how many incremental folders it removed and their size, and
how long it took. Either setting must be a positive whole number without leading
zeros, or it stops before deleting anything; any other failure is only a warning. A wrongly
pruned artifact only costs a rebuild. `SKIP_CLEAN_STALE=1`, in the environment or on the `make` command line, skips the prune.

`make ci-happy-full` (or `make ci-happy`) runs the blocking jobs of `.github/workflows/ci.yml`, `checks.yml` and
`release-guards.yml` with each job's own commands and no autofix, one `ci-<job>` target per job
(`make help` lists them), so a single failing job can be rerun alone. It differs from CI in four
ways: it runs `make clean-stale` first, which CI does not; it uses the tools installed locally rather than CI's pinned versions (see the
`toolchain:`, `--version` and action pins in `.github/workflows/`); it leaves `ci-test` out, since coverage runs the same
unit and component tests; and the gateway-to-gateway suite runs its scenarios 8 at a time
(`G2G_BDD_PARALLELISM`), where CI runs them one by one.

The jobs run side by side, with each group's log in `tmp/local/latest/`; `PARALLEL=0` runs them
one at a time on a machine short of memory. Each group is reported as it ends, and, in parallel
mode only, every 30 seconds (`PROGRESS_SECS`, `0` for never) each group still running is named
with its time so far and its log's last line; `make local` reports the same way.
`scripts/local/test-parallel.sh` tests that runner with a stand-in `make`, and
`scripts/local/test-clean-stale.sh` tests `make clean-stale` on a fake `target/`, and
`scripts/local/test-setup-targets.sh` tests `make install-deps`, `make install-python-deps`,
`make python-deps-lock`, `make install-git-hooks`, `make lint-changelog` and `make ci-changelog`
with stand-ins for brew, rustup, cargo, pre-commit and python3 (CI job
`local-tooling`, `make ci-local-tooling`). Clippy builds in `target/ci-clippy`
and coverage in `target/llvm-cov-target`, beside `ci-suites`, which builds the `surface_bdd` and
`g2g_bdd` test binaries in one cargo call, runs them side by side, and then runs the MCP
conformance harness, whose own build replaces the gateway binary the suites start. Coverage runs
after the frontend checks, because its tests rewrite `www/default/src/generated/`, which those
checks read. The gateway-to-gateway suite needs Docker, the conformance harness Node 22 or later,
and `ci-suites` jq and a checkout path without spaces. The changelog job, as in CI, looks for the
branch's fragment in the commits since `CI_BASE` (`origin/main`), so commit it first. It does not
clear BDD mediator containers left by a crashed run (`make clean-e2e` does); the conformance
fabric suite gets a free mediator port of its own (`FABRIC_BDD_MEDIATOR_PORT`, 7037 in CI), so
such a leftover or another checkout's run does not block it. Not run:
the non-blocking smoke job, `rust-scan`, CodeQL, the Docker build and the PR title check.

`make ci` is the older preflight: it runs the frontend and Rust checks one after another, with a
full build and the whole test suite, and can take substantially longer than focused checks. [`CONTRIBUTING.md`](../../CONTRIBUTING.md) defines the minimum checks expected before a pull
request.

## Running An Agent In Docker

After `make docker-run`, attach an agent container to the existing network:

```bash
docker run --network agent-network \
  --name my-agent \
  --env-file .env \
  my-agent:local
```

Use the agent container name as the hostname when configuring an Agent Surface Target that should reach it over the Docker network. Attach required supporting services to the same network:

```bash
docker run --network agent-network --name redis-service -d redis:latest
```

Do not publish an agent port to the host unless host access is independently required. Container-to-container traffic on `agent-network` does not require a host port mapping.

## Storage Export And Backup

Agent Gateway has two different archive types. They are not interchangeable.

For supported appliance configuration and operations, use the hosted
[Agent Gateway reference](https://docs.affinidi.com/products/affinidi-trust-fabric/agent-gateway/reference/).
This section covers only commands and archive distinctions implemented by this source tree.

| Format | Purpose | Contents and protection |
| --- | --- | --- |
| `.atgx` | Diagnostic sharing | Excludes sensitive directories, redacts remaining data, then encrypts to a recipient public key |
| `.agbak` | Full restore | Contains appliance storage needed for restoration, including sensitive records, and is encrypted with the configured backup encryption key |

The `.atgx` export leaves out the storage paths configured for `identities`, `secrets`, `vc_keys`, `passkeys`, `apikeys`, `certificates`, `sessions`, `avatars`, `delegation_vault` and `identity_hash_pepper` under `[storage_paths]`, matched by their resolved path whatever they are named, any directory named `identities`, `secrets`, `vc_keys`, `passkeys`, `apikeys`, `certificates`, `sessions` or `avatars`, every `transit_token_key.json`, `transit_token_key.json.enc`, `login_decoy_credential_key.json` or `login_decoy_credential_key.json.enc` file, and every `key_<n>.json` or `key_<n>.json.enc` file, which hold the private keys of Connection Point, issuer and trust registry DIDs. In the records it keeps, the export replaces the whole value of a secret field, such as `private_key`, `privateKeyJwk`, `secrets`, `our_secrets` or `refresh_token`, whether it is a string, an object or a list.

Use `.atgx` when sharing diagnostic state with a trusted recipient. Use `.agbak` for controlled backup and restore. A redacted `.atgx` export cannot restore an appliance, and a `.agbak` file must not be treated as sanitized support data.

### Create A Redacted `.atgx` Export

Generate an Ed25519 key pair for the recipient:

```bash
openssl genpkey -algorithm Ed25519 -out private.pem
openssl pkey -in private.pem -pubout -out public.pem
```

Stop the local Gateway, then export its storage from the repository root:

```bash
cargo run -- --config envs/local/config/config.toml --export-storage export.atgx
```

Paste the contents of `public.pem` when prompted, followed by an empty line. The dashboard also
exposes the redacted export under **Settings > Admin > Export Storage**.

Decrypt a received export with the corresponding private key:

```bash
cargo run -- --decrypt-export export.atgx --output export.zip
```

Paste the contents of `private.pem` when prompted, followed by an empty line. The resulting ZIP is redacted diagnostic material.

### Full `.agbak` Backup

Full backup and restore are management operations exposed by the running Gateway and dashboard. They require a configured backup encryption key. Retain that key under your organization's key-management and recovery policy; losing it makes the encrypted backup unusable. The legacy `.tgwbak` extension written by earlier builds is still accepted on restore.

See the dashboard's backup and restore controls for the running instance. Review the storage and encryption settings before relying on backups in an operational environment. Encryption at rest is a separate option: environments created by the setup targets turn it on, and a configuration from `--generate-bootstrap` has it off.

A restore takes an uploaded backup of at most 64 MiB, as encrypted; a larger upload answers
`413`. Once decrypted, the archive may hold at most 100,000 entries, 128 MiB in any one entry and
512 MiB in all, with no entry compressed more than 200 to 1, and a manifest of at most 64 KiB.
An archive past any of these limits answers `400` before anything is restored.

## Related Documentation

- The hosted [Agent Gateway documentation](https://docs.affinidi.com/products/affinidi-trust-fabric/agent-gateway/) covers product deployment, configuration, and operator workflows.
- [`GETTING_STARTED.md`](GETTING_STARTED.md) is the canonical first source-build and login path.
- [`../CONFIGURATION_RELOAD.md`](../CONFIGURATION_RELOAD.md) describes configuration reload behavior.
- [`../FABRIC.md`](../FABRIC.md) covers Connection Points and Gateway-to-Gateway development.
- [`CONTRIBUTING.md`](../../CONTRIBUTING.md) defines contribution requirements.
