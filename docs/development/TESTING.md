# Testing

Three test layers and the frozen legacy component tests: what belongs in each, and how to run
them.

[`CONTRIBUTING.md`](../../CONTRIBUTING.md) states the requirement: cover changes with
tests, positive and negative cases, and assert returned values rather than the absence of
an error. This page says which layer to put them in.

## Layers

| Layer | Lives in | Covers | Needs |
| --- | --- | --- | --- |
| Unit | `#[cfg(test)] mod tests` inline in each module | One function or type, or an in-process seam where real collaborators from several modules meet | Nothing |
| Behaviour | [`tests/`](../../tests/) with Gherkin features under [`tests/features/`](../../tests/features/) | A described behaviour end to end, in the project's own vocabulary. This is the acceptance layer | A built binary, and containers for the federation suite |
| Dashboard | [`ui-tests/`](../../ui-tests/) | The dashboard in a real browser | A running gateway and Playwright |
| Legacy component (frozen) | [`src/component_tests/`](../../src/component_tests/) | Flows written before the Behaviour layer existed; takes no additions | Nothing |

```mermaid
flowchart LR
    U["Unit<br/>one function or seam"] --> B["Behaviour<br/>end to end, in Gherkin"] --> D["Dashboard<br/>in a real browser"]
```

Left to right, each layer is slower and covers more at once.

## Choosing a layer

Work down this list and stop at the first one that fits.

| The change is | Test it as |
| --- | --- |
| A pure function, a parser, a validator, a conversion | Unit |
| A new field with validation rules | Unit, positive and negative |
| Two or more modules agreeing on something, such as a pipeline stage calling a store | Unit, at the seam where they meet |
| A protocol exchange over a real listener | Behaviour |
| A behaviour an operator would recognise and describe, such as "a caller without a valid token is refused" | Behaviour |
| Anything crossing two gateways | Behaviour, in the `g2g` feature set |
| A dashboard page, form, or interaction | Dashboard |

A change that adds a stage to the request pipeline usually needs two: a unit test for the
logic, and a scenario proving the stage runs in the right place. Nothing new goes into
`src/component_tests/`.

## Unit tests

Inline, in the module they cover.

```rust
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_a_name_longer_than_the_cap() { /* … */ }
}
```

Run all of them, or one module:

```bash
make test-unit
cargo test --bin agent-gateway "<module name>"
```

For a compile check without running anything, `cargo test --no-run`.

`every_issued_term_is_defined_by_the_built_in_contexts` checks every term each credential
builder emits against the built-in JSON-LD contexts. `make ci-published-contexts`
(`scripts/check-published-contexts.sh`) fetches those contexts from `schema.affinidi.io` and fails
when a built-in copy differs from the published file; identical bytes expand identically, so the
unit test covers the published copies too. The **Published credential contexts** job in `ci.yml`
runs the script on every push to `main` and on pull requests that change the contexts or the
script.

A seam test lives in the module that owns the seam, such as the store that notifies a
registry. It wires the real collaborators in process, keeps storage in a temporary
directory, and fakes only what sits outside the gateway, through its trait. Fixtures
shared across a module's tests go in a `test_support` module beside it, as
[`src/secrets/test_support.rs`](../../src/secrets/test_support.rs) does, never in
`src/component_tests/helpers/`.

## Behaviour tests

The acceptance layer. Every behaviour an operator or caller can observe is described as a
Gherkin scenario here, and a change that used to get a component test now gets a scenario
plus a unit test at the narrowest seam.

Two Cucumber suites, both declared as harness-free test targets in
[`Cargo.toml`](../../Cargo.toml).

| Suite | Features | Step definitions | Scope |
| --- | --- | --- | --- |
| `surface_bdd` | [`tests/features/surface/`](../../tests/features/surface/) | `tests/surface_bdd/`, `tests/surface_bdd_support.rs` | One gateway: surfaces, source auth, policy, MCP, STS, trust recording |
| `g2g_bdd` | [`tests/features/g2g/`](../../tests/features/g2g/) | `tests/g2g_bdd/`, `tests/g2g_bdd_support.rs` | Two gateways over the fabric, with a managed DIDComm mediator |

```bash
cargo test --test surface_bdd
make gw-e2e
```

`make gw-e2e` starts mediator containers, sets `FABRIC_BDD_MANAGED_MEDIATOR`, and runs
with `G2G_BDD_PARALLELISM` scenarios at once, 8 by default. Set
`G2G_BDD_PARALLELISM=1` when a failure is hard to attribute.

The two mediator-to-mediator relay scenarios (`@public-mediators`, in
`mediator_federation.feature`) need each mediator reachable at a public https URL, because a
mediator forwards only to https URLs that resolve to public addresses. So `make gw-e2e` runs in
two passes, after compiling once. First it runs only those scenarios
(`G2G_BDD_PUBLIC_MEDIATORS=only`) through [`scripts/g2g-tunnels.sh`](../../scripts/g2g-tunnels.sh),
which uses the `ASP_PAT` access token (`tunnels.manage` and `tunnels.read`; put it in the
gitignored `.env` or the environment) to create two short-lived affinidi-simple-proxy tunnels,
sets `G2G_BDD_MEDIATOR_TUNNELS`, and deletes the tunnels as soon as that pass ends. Then it runs
every other scenario (`G2G_BDD_PUBLIC_MEDIATORS=skip`) with no tunnels, so a tunnel is held for
minutes, not for the whole suite. The script needs `curl`, `docker` and `python3`; the proxy
serves a Linux arm64 client only, so an amd64 host needs qemu binfmt for Docker. Without a usable
token, or if the tunnels cannot be set up, a local run prints a warning and skips those two
scenarios. CI sets `G2G_REQUIRE_PUBLIC_MEDIATORS=1`, so the same gap fails the job, except for pull
requests from forks and from Dependabot, which cannot read the repository secret and skip those
two scenarios with a warning. The tunnels
forward to fixed ports (`G2G_TUNNEL_PORTS`, default `17037 17038`), so scenarios that start two
mediators with tunnels configured run one at a time, and only one relay pass can run per host. A token lasts at most 3 months.

Tunnels are named `g2g-bdd-<GITHUB_RUN_ID or local>-<GITHUB_RUN_ATTEMPT or 0>-<6 hex>-<n>`. A
cancelled or killed run can leave tunnels behind: CI deletes its own run's tunnels in an
`if: always()` step (`scripts/g2g-tunnels.sh cleanup-run`), and each run's start removes older
leftovers of the same kind (CI-created ones in CI, local ones locally; see
`G2G_TUNNEL_STALE_HOURS`). Anything else can be deleted in the dashboard.

### Against a deployed mediator

`G2G_REMOTE_MEDIATOR_URLS` runs the same scenarios against mediators that are already
deployed, instead of starting one per scenario. This is how a release is checked against
a hosted mediator — its real limits, WAF and store — rather than one running beside the
tests.

```bash
G2G_REMOTE_MEDIATOR_URLS=https://mediator.example G2G_BDD_PARALLELISM=1 \
  cargo test --test g2g_bdd
```

The gateways still run locally; only the mediator is remote. Each URL is read for the
mediator's own DID, so nothing has to be told it separately: `did.jsonl` is tried first
and the DID is taken from the last entry's `state`, with `did.json` as the fallback on a
404. That order matters for a `did:webvh` mediator, which publishes both — `did.json`
carries the `did:web` rendering of the same keys, and addressing the mediator by that id
would reach a DID the gateway cannot match to the mediator it registered. A mediator
served from a path rather than the host root publishes at `{base}/did.jsonl` instead of
`{base}/.well-known/did.jsonl`, and both forms are handled.

Give a comma-separated list when a scenario homes gateways on different mediators
(`tests/features/g2g/mediator_federation.feature`). Setting the variable to something
that names no mediator at all — empty, or only commas — stops the run rather than
quietly falling back to a mediator started beside the tests: that fallback would pass
and be read as evidence about the deployed mediator you meant to name. Unset the
variable for a local run.

Four things to know before reading a result:

- Scenarios that drive the mediator itself — flushing its store — are tagged
  `@managed-mediator` and are left out of a remote run. They cannot pass against a
  mediator nobody controls, and leaving them out keeps the run from claiming coverage it
  does not have.
- Scenarios that need a second mediator are tagged `@multi-mediator` and are left out
  when fewer than two URLs are given. The tag sits on the scenarios that home gateways on
  different mediators, not on the whole feature, so the rest of
  `mediator_federation.feature` still runs on a single-URL remote run.
- Scenarios tagged `@in-process-mediator` start their own mediator inside the test process, so
  they run on a local mediator even in a remote-mediator run. They say nothing about the
  deployed mediator, so do not count them as coverage of it.
- Every scenario registers fresh Connection Point DIDs. A mediator in the default
  `explicit_deny` ACL mode registers them itself; one in `explicit_allow` mode refuses at
  the challenge step, and the scenario fails with that refusal.

Lower `G2G_BDD_PARALLELISM` for a remote run: a shared mediator applies its per-DID,
per-socket and per-address rate limits across every scenario at once, and the default of
8 will trip them on a small deployment.

### The in-process mediator

Scenarios tagged `@in-process-mediator` pair their gateways through a mediator that runs inside
the test process, built from the published `affinidi-messaging-mediator` crate with an in-memory
store, instead of the Docker mediator. The Docker mediator's gateways pair through did:peer
Connection Points, which carry no ML-KEM keys, so the scenarios that need ML-KEM key agreement
(`didcomm_downgrade.feature`) or ML-DSA-87 signatures (`didcomm_signature.feature`) cannot use it: the in-process one pairs the gateways through
did:webvh Connection Points, served by the gateways themselves, and lets a scenario set each
gateway's `did.key_agreement_algorithm`, `did.refuse_didcomm_downgrade`,
`did.signing_key_algorithm` and `did.require_didcomm_signature`. The scenario starts
and owns its mediator, so a run against deployed mediators (`G2G_REMOTE_MEDIATOR_URLS`) still
runs these scenarios; every other scenario is untouched by the tag. The tag cannot be combined
with `@managed-mediator`, which drives the Docker mediator and has none to drive here, or with
`@multi-mediator`, because only a scenario's first mediator is the in-process one.

The `affinidi-messaging-mediator` dev-dependency turns on the `ml-dsa`, `network` and `did-webs`
features of `affinidi-did-resolver-cache-sdk` in every `cargo test` build, including the gateway
binary the BDD suites spawn; release builds do not get them. With `ml-dsa`, an ML-DSA `did:key` or
`did:peer` over the resolver's DID size cap resolves in tests but is refused in a release build, so
a test must not rely on that. The crate is pinned with `=0.66.0` so that a new mediator release
reaches these scenarios only through a deliberate bump.

A scenario that needs a classical envelope after a post-quantum one stops a gateway and puts in
its place a peer that holds the gateway's Connection Point DID and keys and serves its DID log.
The peer packs with a copy of its own DID document that lacks the ML-KEM keys and the
`didcomm/v2;env=pq-hybrid` profile, so the SDK uses the classical envelope, while the gateway it
writes to still resolves the real document. It can send a ping, or answer every ping with a
classical, threaded pong. The scenarios read the result through the admin API: the Remote
gateway's `peer_envelope` and the administrator's notifications.

Feature files use the vocabulary in [`CONTEXT.md`](../../CONTEXT.md). Use the glossary's
terms rather than code identifiers, so a scenario reads as behaviour rather than
implementation. Each scenario describes one behaviour, exercises the real gateway through
its public interfaces, and asserts what the caller or operator observes rather than
internal state.

[`scripts/bdd-gherkin.py`](../../scripts/bdd-gherkin.py) generates a step inventory, which
is the quickest way to find an existing step before writing a new one, and lints features
against their bindings. Run the lint after adding or changing a `.feature` file or a step
binding; errors block, and CI runs the same check.

```bash
python3 scripts/bdd-gherkin.py --inventory
python3 scripts/bdd-gherkin.py --lint
```

## Legacy component tests

[`src/component_tests/`](../../src/component_tests/) holds flows written before the
Behaviour layer existed. It is frozen: no new files, test functions or helpers. Existing
tests may be fixed when the code they cover changes, or deleted once a scenario covers the
same behaviour. The `freeze` tests in
[`src/component_tests/mod.rs`](../../src/component_tests/mod.rs) pin each file's number of
tests in `FROZEN_FILES`. They fail when a file is added, a file gains a test, or a test or
file is deleted without lowering or removing its pin. New helpers are caught in review, not
by the tests.

Pins only go down. A change that deletes tests lowers the pin in the same change. Raising a
pin needs a reason stated in the pull request; the usual one is matching main's count after
a `FROZEN_FILES` merge conflict or when main itself fails the guard. A test a branch writes
belongs outside the folder, never behind a raised pin. The guard's failure message is built
in [`src/component_test_freeze.rs`](../../src/component_test_freeze.rs), outside the folder,
so its own tests need no pin.

They compile into the binary's test target, so they still run with the unit tests:

```bash
cargo test --bin agent-gateway component_tests
```

## Dashboard tests

Playwright, in [`ui-tests/`](../../ui-tests/), with specs under `ui-tests/specs/`.

```bash
make ui-test
make ui-test-headed
make ui-test-report
```

`make ui-test` boots a gateway in test mode, runs the suite, and tears it down.

Every interactive element ships with a `data-testid`, and these tests are the consumer.
The naming convention is in [`ui-tests/README.md`](../../ui-tests/README.md): page roots
are `page-<area>`, actions are `<area>-<verb>-button`, list items are
`<area>-card-<id>` or `<area>-row-<id>`, and wizards use `wizard-<name>` with
`wizard-next`, `wizard-back`, and `wizard-submit`.

## Frontend unit tests

Jest, alongside the dashboard source:

```bash
make npm-test
```

## Running everything

| Command | Runs |
| --- | --- |
| `make test` | All Rust tests. `make test test=<filter>` narrows by name. |
| `make test-unit` | The binary's tests only |
| `make test-policies` | The OPA policy engine tests |
| `make test-vta-live` | The live trust agent tests, against a throwaway VTA built from `VTA_REPO` ([`TRUST_AGENT_SIGNING.md`](../TRUST_AGENT_SIGNING.md#testing-against-a-real-trust-agent)) |
| `make test-all` | Rust, frontend, and dashboard tests |
| `make test-rust-ci` | Coverage plus `surface_bdd`, against the coverage threshold |
| `make ci-happy-full` | The blocking CI jobs as CI runs them, side by side; `make ci-happy-quick` runs only the checks ([`DEVELOPMENT.md`](DEVELOPMENT.md#full-local-preflight)) |
| `make test-junit` | Nextest with a JUnit report at `test-results.xml` |
| `make test-coverage` | Coverage at `coverage.xml` plus the JUnit report |

Each of these depends on `config-test`, which only prepares the local certs and keys
(`make config-certs`). Rust tests build their own temporary environments, and `make ui-test`
wipes and prepares `tmp/local-ui-tests` (HTTP port 8711) at the start of each run and keeps
it afterwards for debugging, so a test run never touches a development instance.

## Before opening a pull request

Run the checks listed under _Before Opening A Pull Request_ in
[`CONTRIBUTING.md`](../../CONTRIBUTING.md#before-opening-a-pull-request).

## Related

- [`DEVELOPMENT.md`](DEVELOPMENT.md): running the gateway, Docker, and debugging.
- [`../../CONTRIBUTING.md`](../../CONTRIBUTING.md): what a contribution has to include.
- [`../../CONTEXT.md`](../../CONTEXT.md): the vocabulary feature files use.
