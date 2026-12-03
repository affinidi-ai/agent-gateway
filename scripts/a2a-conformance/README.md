# A2A conformance harness

Runs the A2A project's conformance suite, the
[A2A TCK](https://github.com/a2aproject/a2a-tck), against the suite's own test
agent directly and through Agent Trust Gateway, and scores each gateway entry
point on how its results differ from the direct run. The gateway-side contract
(what is covered and what the baselines record) is in
[docs/PROTOCOLS.md](../../docs/PROTOCOLS.md#a2a-conformance-harness).

## Running it

```sh
make a2a-conformance                     # A2A 1.0 suite
make a2a-conformance-legacy              # A2A 0.3 suite
make a2a-conformance ARGS=--report       # list every difference, exit 0
make a2a-conformance ARGS="--only transit --skip-build"
./scripts/a2a-conformance/run.sh --help
```

Requires git, openssl and Python: 3.15 or later for the 1.0 suite, 3.13 or 3.14
for the 0.3 suite. The 1.0 suite also needs a C++ compiler when `uv` has to
build `grpcio`, as the first run does (see
[What is pinned](#what-is-pinned)). Cargo is needed unless
`--skip-build` or `--binary` names a built gateway. The first run needs GitHub
and PyPI; later runs reuse the checkouts and virtual environments under
`target/a2a-conformance/`. Nothing is installed outside that directory; pip and
uv keep their download caches where they usually do.

Some of the caller's variables would change what is tested, so the run sets
them itself. Every variable whose name starts with `PYTHON` (`PYTHONPATH`,
`PYTHONHOME`, `PYTHONSAFEPATH` and the rest) is unset; the suite gets only the
`PYTHONPATH` that holds the harness plugins. `127.0.0.1` and `localhost` are
added to `NO_PROXY` and `no_proxy`, which both end up with the entries of
both, so a proxy set in the environment is used for the fetches and never for
the requests the run makes on loopback; a value of `*` is kept as it is. The
1.0 suite's packages go into its own environment whatever `UV_PROJECT` or
`UV_PROJECT_ENVIRONMENT` say. Other `UV_*` and `PIP_*` settings, such as an
index mirror, still apply.

CI runs both suites on every push to `main`, and on a pull request that changes
this directory or the A2A code its path filter lists (the `a2a-conformance` job
and the `a2a` filter in `.github/workflows/ci.yml`). A pull request that
changes A2A behaviour somewhere else still needs a run by hand. That includes
the inbound handler, `src/proxy/handler.rs`, which applies the A2A version and
envelope checks: about two in five gateway changes touch it, so it is left out
of the filter, as it is for the MCP conformance job.

| Option | Effect |
| --- | --- |
| `--a2a-version VERSION` | Suite to run: `1.0` (default) or `0.3` |
| `--skip-build` | Use the existing binary instead of building it; a missing one stops the run in preflight |
| `--binary PATH` | Gateway binary to test |
| `--only LIST` | Comma-separated, non-empty subset of `access-point,access-point-full,transit,a2a-proxy`; the direct run always happens |
| `--report` | Write every difference to `gaps.md` in the run directory and exit `0` whatever the baselines say; results or a baseline that cannot be read still fail the run |

| Variable | Default | Purpose |
| --- | --- | --- |
| `A2A_CONFORMANCE_PORT_BASE` | `18860` | First local port. The 1.0 suite uses base+0, +1, +2, +10 and +11; the 0.3 suite base+20, +22, +30 and +31 |
| `A2A_CONFORMANCE_TCK_REPO` | GitHub `a2aproject/a2a-tck` | Git URL or mirror holding the pinned commits |
| `A2A_CONFORMANCE_PYTHON` | `python3.15`, then `python3` | Interpreter for the 1.0 suite. When set, it is the only one tried; a missing or unsuitable one stops the run in preflight. A cached virtual environment built with another interpreter is rebuilt |
| `A2A_CONFORMANCE_LEGACY_PYTHON` | `python3.14`, `python3.13`, then `python3` | Interpreter for the 0.3 suite, with the same rule |

Exit codes: `0` pass, `1` failure, `2` invalid options or precondition not met
(another run in progress, missing tool or Python, `RUSTFLAGS` or
`CARGO_ENCODED_RUSTFLAGS` set when Cargo runs, a binary path that is not an
executable file, port in use), `3` the pinned suite or its packages could not
be fetched, `129` hung up (SIGHUP, such as a closed terminal), `130` interrupted
(SIGINT), `143` terminated (SIGTERM).

## What is pinned

| | A2A 1.0 | A2A 0.3 |
| --- | --- | --- |
| Suite | `a2a-tck` at `5e6f37c2d38eb3d7684686243c34d365c83df49b` (`main`) | `a2a-tck` at `917352a0f63e8c1ed728507e7d2e0d0f8d291b04` (branch `0.3.x`) |
| Suite packages | The suite's own `uv.lock`, installed by `uv` 0.13.10 | `legacy-suite-requirements.txt` (the branch has no lockfile) |
| Test agent | The suite's generated `sut/a2a-python/sut_agent.py` | The suite's bundled `python-sut/tck_core_agent` |
| Test agent packages | `agent-requirements.txt` (`a2a-sdk` 1.3.1) | `legacy-agent-requirements.txt` (`a2a-sdk` 0.3.26) |

The 1.0 suite is not installed as a package: pytest runs from its checkout,
so its build backend, which the lock does not pin, never runs. Two of the
packages its lock installs, `grpcio` and `markupsafe`, are there as source
archives only, so `uv` builds them from those locked, hashed sources; `grpcio`
is what needs the C++ compiler. What they build with is not in the lock:
`uv` takes the newest `setuptools` (both) and `wheel` (`grpcio`) on the index,
and the `cython` version `grpcio` itself names.

The suite is fetched by commit and verified with `git rev-parse`. The 1.0
suite runs `tests/compatibility/`, as its `run_tck.py` does. The 0.3 suite runs
the two categories that decide compliance, `mandatory` and `capabilities`.
Both run on the JSON-RPC binding only, the one binding the gateway serves.

## What a run does

1. **Preflight.** Takes the lock `target/a2a-conformance/.lock`, then checks
   the tools, the Python version, the binary it will not build and that every
   port is free. Runs share `target/a2a-conformance/`, so a second run while
   one is in progress exits `2`, whatever its port base or suite. A lock left
   by a killed run is replaced once its PID no longer runs the harness. The
   harness never stops a process it did not start. The previous run's outputs
   are removed only after every check passes. The lock, the port checks, the
   stopping of started processes, the summary and the exit on a signal live in
   `scripts/_conformance-harness.sh`, which the MCP conformance harness uses
   too.
2. **Self-tests.** `test_check_results.py`, `test_directline.py`,
   `test_env.py` and `test_probes.py` run first: the scoring, the Direct Line
   stand-in, the checks on the folder a gateway env replaces and the URLs it
   forwards to, and the check that an agent card leads to its target have to
   be right before a run relies on them.
3. **Pinned dependencies.** Fetches the suite, restores its checkout to the
   pinned commit with nothing else in it, and installs the suite's packages and
   the test agent's packages into their own virtual environments.
4. **Direct run.** Starts the test agent on loopback and runs the suite
   against it. This is the reference for the forwarding targets.
5. **Gateway targets.** Builds the gateway, writes a fresh env with `env.py`,
   starts the gateway, waits for its health endpoint, and runs the suite once
   per target. The surfaces accept A2A `1.0` for the 1.0 suite, and `0.3` and
   `1.0` for the 0.3 suite. That is the default of a forwarding surface. For
   the A2A proxy surface it is a stored setting the gateway keeps for an older
   surface: the admin API creates a new A2A proxy surface with `1.0` only,
   which the 0.3 suite could not call at all.
6. **Score.** `check_results.py` compares every target with the direct run and
   the baselines. It refuses a JUnit report that declares a document type or
   holds a NUL byte, as every UTF-16 report does. No report the suite writes
   has either, so the XML parser is never given an entity to expand or fetch.

`env.py` builds everything from scratch under `target/a2a-conformance/`. It
removes the env folder first, but only when the folder is missing, empty or an
env it wrote. Such an env has no top-level entry other than `config`,
`backup-key-var` and `targets.json`, and has the `backup-key-var` file unless
all it holds is an empty `config`. Any other `--dir` is refused and left as it
was. It writes
`config.toml` from the binary's own `--generate-bootstrap`, a certificate from
`scripts/certs/generate-cert.sh`, a `gateway.json` derived from
`config/examples/gateway.example.json`, and the records below. Every Access
Point is public (`access_point.public: true`) and the Transit Point admits
unauthenticated callers, because the suite sends no credentials. They forward
only to this machine: `env.py` refuses a test agent or Direct Line URL that is
not an `http` URL on a loopback address. The backup
encryption key is generated with `openssl rand -hex 32` when the gateway starts
and exists only in its environment.

| Target | Endpoint | Scored |
| --- | --- | --- |
| `direct` | The test agent itself | On its own failures |
| `access-point` | A2A Access Point `/conformance/a2a` forwarding to the test agent, `validation: envelope` | Against `direct` |
| `access-point-full` | A2A Access Point `/conformance/a2a-full`, same agent, `validation: full` | Against `direct` |
| `transit` | A2A Transit Point `/transit/conformance-a2a` on the outbound listener, same agent | Against `direct` |
| `a2a-proxy` | A2A Access Point `/conformance/a2a-proxy` whose Target is the gateway-owned A2A proxy over `directline.py` | On its own failures |

Outputs, all under the ignored `target/a2a-conformance/`; the 0.3 suite writes
to `run-0.3/` and `env-0.3/`:

| Path | Contents |
| --- | --- |
| `run/summary.txt` | One line per step and the overall result |
| `run/gaps.md` | With `--report`: every difference per target, with the suite's message, the direct run's message where the outcome is the same, and the baseline's cause |
| `run/logs/` | Build, install, gateway, test agent, suite and scoring logs |
| `run/results/<target>/` | The suite's JUnit report (and, for 1.0, its compatibility and HTML reports) and `probes.json` |
| `env/` | The generated gateway env and `targets.json` |

## How a target is scored

The suite's test agent fails some checks with no gateway in front of it, so a
forwarding target is not scored on what fails. It is scored on what changes:

- **Agents** (`direct`, `a2a-proxy`): every failure must be listed in the
  target's baseline, and the number of passing tests must equal its `passed`,
  so a test that stops running or starts being skipped fails the run. The
  count includes the two probes below. A pass lost and a pass gained in the
  same run cancel out and are not seen.
- **Forwarding targets** (`access-point`, `access-point-full`, `transit`):
  every test whose outcome differs from the direct run must be listed, with
  that outcome. So must a test with the same outcome both ways, other than a
  pass, when the suite gives another message for it: it then fails or is
  skipped for a reason the direct run does not have. A test that fails in
  both with the same message is the agent's and does not count.

Outcomes are `pass`, `fail`, `skip` and `xfail` (a SHOULD-level check the suite
reports without failing its run). A test that passes directly and is skipped
through the gateway is a difference: the suite skips a test when the call it
depends on did not work. The run also fails on a listed entry that no longer
applies, so a baseline cannot keep an entry the gateway has outgrown.

A listed entry stands for one cause, on every target. It names a text the
suite's message for the test holds, and a listed test whose message no longer
holds it is not the listed entry: the run fails and shows the new message. So a
test that keeps failing, or keeps being skipped, cannot change to a cause whose
message holds none of its entry's texts.

A message is compared with the direct run's as the suite's report gives it,
not as it is cut for display; the 0.3 suite's pytest shortens a long one
itself. UUIDs, the ids the 1.0 suite makes for itself, object addresses and
loopback URLs with their paths are masked first, since they change from one
call or target to the next. Both checks see only what the message says: a
gateway failure that the suite words like the agent's own still counts as the
agent's, and a new cause whose message still holds an entry's text still
counts as that entry. Two entries are known to be open in that way, and each
says so in its `reason`:

- The 1.0 suite reads an error the gateway answers itself
  (`application/problem+json`) to a streaming call as a stream with no events,
  the words it also has for a Transit Point that buffers the stream.
- The 0.3 suite's transport client turns any HTTP error or failed connection
  into `-32603`, and the failing assertion reports only that code, so
  `got -32603` is all the message says for the HTTP 400 of `validation: full`
  and for any other failure of that request.

`probes.py` adds two checks the suite does not make, scored the same way:

- `harness.entry_point::accepts_trailing_slash`: the interface URL answers
  JSON-RPC with and without a trailing slash.
- `harness.agent_card::interfaces_are_served`: every interface the agent card
  lists answers in the binding it names.

`probes.py` runs before the suite on each target and first checks where the
agent card leads. The 1.0 suite sends JSON-RPC to the URL the card gives, not
to the URL it was started with, and so do more than half of the tests of the
0.3 suite. So every URL the card fetched from a target gives for JSON-RPC must
have the target's scheme, host and port, and the target's path or one under it
(the A2A proxy's card gives `<target>/rpc`) with no `.` or `..` segment, which
a client or server could resolve to another path, and the card must give one. If
not, the suite is not run on that target and the run fails with
`the agent card does not lead to <url>`. Without this check a card rewrite
that left the test agent's own URL in place would send the suite past the
gateway, and the target would score like the direct run. The other bindings
are not held to this, since the suite never calls them.

## Baselines

`expected/<version>/<target>.toml`. Each entry names one `test` or several
`tests`, the `outcome`, the `message` and the `reason`: the cause, not a
restatement of the failure. An outcome that depends on timing is a list.
`message` is a text the suite's message holds, in the same case and with each
run of whitespace in the message read as one space; copy it from the run's
"not in the baseline" line or from `gaps.md`. Where the outcome is the same
both ways, both show the direct run's message beside the target's, and the
text is looked for in the target's only. They show `*` for a masked id or URL
and `...` where a long message is cut, and neither is in the message itself.
It is one stretch of the message, so pick the words that name the cause
(`got -32601`), as many as tell it from another cause, and no id or URL, which
change from run to run. It is a list when the entry's tests or outcomes have
several texts, and any test of the entry may then hold any of them: tests
whose texts stand for causes of different weight belong in entries of their
own. Only an entry that lists a pass alone has no `message`, and a pass that
is listed with other outcomes is not held to it. A forwarding target's entry
for a test that has the direct run's outcome for another reason gives that
outcome. An agent's baseline lists failures only and sets `passed`, the number
of tests that pass; the run fails until it is updated when that number changes
in either direction.

```toml
[[expected]]
tests = [
    "jsonrpc.test_sse_streaming.TestSseSubscribeToTask::test_subscribe_first_event_is_task",
]
outcome = ["skip", "fail"]
message = ["timed out", "received no events", "returned no events"]
reason = "A Transit Point buffers an A2A event stream until the agent closes it ..."
```

When a run fails on an unlisted test, find the cause before listing it: run
with `--report`, read `gaps.md` and the suite log, and reproduce the request by
hand against the env in `target/a2a-conformance/env/`. A gateway change that
removes a difference must remove its entry in the same change.

## Where the harness adapts the suite

The suite and its test agents run unchanged. Five small adapters sit around
them, each for one reason:

- `agent.py` and `agent_legacy.py` start the test agents on `127.0.0.1` only.
  The agents themselves listen on every interface.
- `agent_legacy.py` also gives the 0.3 agent its port and card URL (it has
  port 9999 written in) and lets it read SDK fields by their camelCase names,
  which `a2a-sdk` 0.3 no longer offers; without that every request to it ends
  in an internal error.
- `plugins/tck_plugin.py` (`--strip-trailing-slash`, `transit` target only) sends
  JSON-RPC to the interface URL as the agent card gives it. The 1.0 suite
  always appends `/`, which a Transit Point answers with 404, so every test
  would fail for that one reason. The trailing-slash probe keeps that failure
  visible as a single entry.
- `plugins/tck_plugin_legacy.py` makes the 0.3 suite look for the agent card under the
  URL it was given. That suite otherwise asks the root of the host, where a
  gateway surface, served under a path, has no card.
- `plugins/tck_loopback.py` narrows the webhook receiver both suites start
  for their push notification tests to `127.0.0.1`. The suites bind it on
  every interface, and start it even for a test that then skips itself.

`directline.py` stands in for the Direct Line service behind the A2A proxy. It
answers every text with one text reply, so the suite's checks that need a
task, an artifact or a stream cannot pass on the `a2a-proxy` target; its
baseline marks those entries "Not a finding". It listens on `127.0.0.1` only
and reads a request body of at most 16 MiB, which is above the 10 MiB default
of the gateway's `a2a.max_body_size`. It refuses a longer one, or a
`Content-Length` that is not a number, without reading it.

## Updating a pin

Change the commit in `run.sh` (and the package files, with `pip freeze` from a
fresh environment, when the test agent's SDK moves), run with `--report`, and
bring the baselines in line with what the report shows.
