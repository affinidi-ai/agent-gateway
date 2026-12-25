//! Pluggable mediator abstraction.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{LazyLock, Mutex};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use serde_json::Value;
use tempfile::{Builder, TempDir};
use tokio::process::Command as TokioCommand;
use tokio::sync::Mutex as TokioMutex;

use crate::bdd_support::config::{ReservedPort, reserve_free_port};

const MANAGED_MEDIATOR_ENV: &str = "FABRIC_BDD_MANAGED_MEDIATOR";
const MEDIATOR_PORT_ENV: &str = "FABRIC_BDD_MEDIATOR_PORT";
const LEGACY_MEDIATOR_PORT_ENV: &str = "G2G_MEDIATOR_PORT";
const PARALLELISM_ENV: &str = "G2G_BDD_PARALLELISM";
const BRIDGE_TARGET_HOST_ENV: &str = "G2G_MEDIATOR_BRIDGE_TARGET_HOST";
/// Comma-separated `<public https URL>=<host port>` pairs, one per mediator a
/// multi-mediator scenario starts, in start order. See [`MediatorTunnel`].
const MEDIATOR_TUNNELS_ENV: &str = "G2G_BDD_MEDIATOR_TUNNELS";

const REMOTE_MEDIATOR_ENV: &str = "G2G_REMOTE_MEDIATOR_URLS";

const DEFAULT_MEDIATOR_PORT: u16 = 7037;
const MEDIATOR_READY_TIMEOUT: Duration = Duration::from_secs(60);
static NEXT_MEDIATOR_ID: AtomicUsize = AtomicUsize::new(1);

/// What every Gateway instance needs to know about the mediator that relays its
/// gateway-to-gateway DIDComm traffic.
#[allow(dead_code)]
pub trait Mediator: std::fmt::Debug + Send + Sync {
    fn did(&self) -> &str;
    fn did_document(&self) -> Option<&Value>;
    fn did_method(&self) -> &str;

    /// Docker container name of the mediator, if the mediator is running as
    /// a Docker container. Returned by [`ScenarioDockerMediator`]; `None`
    /// for other transports. Consumers use this to attach sibling containers
    /// to the mediator's netns via `network_mode: container:<name>`.
    fn container_name(&self) -> Option<&str> {
        None
    }

    /// Docker-compose network name the mediator's compose project owns.
    /// Default empty string for transports that don't run under
    /// docker-compose.
    fn docker_network(&self) -> &str {
        ""
    }

    /// Port the mediator listens on **inside** its netns — what sibling
    /// containers using `network_mode: container:<mediator>` see on
    /// `127.0.0.1`. Default `0` for transports that don't publish a
    /// container-internal port.
    fn internal_port(&self) -> u16 {
        0
    }

    /// Whether the mediator advertises a public https URL instead of
    /// `http://localhost:<port>`, so peers reach it without a bridge.
    fn is_published(&self) -> bool {
        false
    }
}

/// A public https URL that reaches a host port, so a mediator can advertise an
/// address another mediator's egress policy accepts.
///
/// A mediator forwards only to https URLs that resolve to public addresses, so
/// the `http://localhost:<port>` a BDD mediator advertises by default cannot be
/// the target of a mediator-to-mediator relay. Point each tunnel at the host
/// port its mediator publishes (see `scripts/g2g-tunnels.sh`) and list them in
/// `G2G_BDD_MEDIATOR_TUNNELS`. Each tunnel forwards to one fixed port, so
/// scenarios that use tunnels run one at a time (see `MultiGatewayHarness`),
/// whatever `G2G_BDD_PARALLELISM` is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MediatorTunnel {
    pub public_url: String,
    pub port: u16,
}

/// Parses `G2G_BDD_MEDIATOR_TUNNELS`: `https://a.example=7037,https://b.example=7038`.
pub fn parse_mediator_tunnels(value: &str) -> std::result::Result<Vec<MediatorTunnel>, String> {
    let mut tunnels: Vec<MediatorTunnel> = Vec::new();
    for entry in value
        .split(',')
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
    {
        let (url, port) = entry
            .rsplit_once('=')
            .ok_or_else(|| format!("{MEDIATOR_TUNNELS_ENV} entry {entry:?} is not <https url>=<port>"))?;
        let public_url = url
            .trim()
            .trim_end_matches('/')
            .to_string();
        if !public_url.starts_with("https://") || public_url.len() <= "https://".len() {
            return Err(format!(
                "{MEDIATOR_TUNNELS_ENV} URL {public_url:?} must be https: a mediator's egress policy refuses anything else"
            ));
        }
        let port = port
            .trim()
            .parse::<u16>()
            .ok()
            .filter(|port| *port != 0)
            .ok_or_else(|| format!("{MEDIATOR_TUNNELS_ENV} port in {entry:?} is not a TCP port"))?;
        if tunnels
            .iter()
            .any(|tunnel| tunnel.public_url == public_url || tunnel.port == port)
        {
            return Err(format!("{MEDIATOR_TUNNELS_ENV} lists {entry:?} twice, or reuses a URL or port"));
        }
        tunnels.push(MediatorTunnel { public_url, port });
    }
    Ok(tunnels)
}

/// The tunnels configured for this run; empty when `G2G_BDD_MEDIATOR_TUNNELS`
/// is unset.
pub fn configured_mediator_tunnels() -> std::result::Result<Vec<MediatorTunnel>, String> {
    match std::env::var(MEDIATOR_TUNNELS_ENV) {
        Ok(value) => parse_mediator_tunnels(&value),
        Err(_) => Ok(Vec::new()),
    }
}

#[derive(Debug)]
pub enum MediatorEnvCheck {
    Run,
    Skip(String),
}

#[derive(Debug)]
pub struct ScenarioDockerMediator {
    did: String,
    did_document: Value,
    did_method: String,
    compose_dir: PathBuf,
    label: String,
    network_name: String,
    port: u16,
    bridges: Vec<MediatorPortBridge>,
    public_url: Option<String>,
    _port_reservations: Vec<ReservedPort>,
    temp_dir: Option<TempDir>,
}

impl ScenarioDockerMediator {
    /// Returns Ok when the harness should manage one mediator per scenario;
    /// otherwise the test binary exits cleanly for local `cargo test` runs.
    pub fn validate_env(parallelism: usize) -> std::result::Result<MediatorEnvCheck, String> {
        if remote_mediator_urls().is_some() {
            // A remote mediator is not ours to start, so neither the managed
            // flag nor the per-scenario port rules apply. Every scenario in a
            // run shares the mediators named in the environment.
            return Ok(MediatorEnvCheck::Run);
        }

        if !managed_mediator_enabled() {
            return Ok(MediatorEnvCheck::Skip(format!(
                "Skipping g2g_bdd: set {MANAGED_MEDIATOR_ENV}=1 to run the per-scenario mediator suite, \
             or {REMOTE_MEDIATOR_ENV}=<url>[,<url>] to run against deployed mediators \
             (e.g. via `make gw-e2e`)"
            )));
        }

        if parallelism > 1
            && let Some((name, value)) = fixed_mediator_port_env()
        {
            return Err(format!(
                "{PARALLELISM_ENV}={parallelism} requires per-scenario mediator ports, but {name}={value} fixes every scenario to one port; unset {name} or run with {PARALLELISM_ENV}=1"
            ));
        }

        Ok(MediatorEnvCheck::Run)
    }

    /// Path to the generated docker-compose directory for this mediator.
    /// Callers that need to tear the stack down out-of-band (e.g. an
    /// `atexit` cleanup that runs after `Drop` is skipped for a `static`
    /// holder) can shell out `docker compose -f <dir>/docker-compose.yml
    /// down -v`.
    pub fn compose_dir(&self) -> &Path {
        &self.compose_dir
    }

    pub async fn start() -> Result<Self> {
        Self::start_impl(false, None).await
    }

    /// Stop the mediator, keeping its store, as an outage does.
    pub async fn stop(&self) -> Result<()> {
        run_docker_compose(&self.compose_dir, &["stop", "mediator"])
            .await
            .with_context(|| format!("stop mediator {}", self.label))
    }

    /// Start the mediator [`Self::stop`] stopped, and wait until it serves again.
    pub async fn start_again(&self) -> Result<()> {
        run_docker_compose(&self.compose_dir, &["start", "mediator"])
            .await
            .with_context(|| format!("start mediator {} again", self.label))?;
        wait_until_ready(self.port)
            .await
            .with_context(|| self.startup_diagnostics())
    }

    /// Restart the mediator holding at most `limit` messages from one sender
    /// for one recipient (`queued_send_messages_per_peer`); it refuses the next
    /// with `e.p.limits.queue.peer`.
    pub async fn limit_queued_messages_per_peer(
        &self,
        limit: u32,
    ) -> Result<()> {
        let path = self
            .compose_dir
            .join("conf")
            .join("mediator.toml");
        let config = std::fs::read_to_string(&path).with_context(|| format!("read {}", path.display()))?;
        let mut replaced = false;
        let limited: Vec<String> = config
            .lines()
            .map(|line| {
                if line.starts_with("queued_send_messages_per_peer =") {
                    replaced = true;
                    format!("queued_send_messages_per_peer = \"{limit}\"")
                } else {
                    line.to_string()
                }
            })
            .collect();
        if !replaced {
            bail!("{} has no queued_send_messages_per_peer to set", path.display());
        }
        // Written in place: replacing the file leaves Docker Desktop bind
        // mounts briefly serving the old one.
        std::fs::write(&path, limited.join("\n") + "\n").with_context(|| format!("write {}", path.display()))?;
        run_docker_compose(&self.compose_dir, &["restart", "mediator"])
            .await
            .with_context(|| format!("restart mediator {}", self.label))?;
        wait_until_ready(self.port)
            .await
            .with_context(|| self.startup_diagnostics())
    }

    /// Start the mediator on the tunnel's host port, advertising the tunnel's
    /// public https URL as its own address, so another mediator's egress
    /// policy accepts it as a relay target.
    pub async fn start_on_tunnel(tunnel: &MediatorTunnel) -> Result<Self> {
        Self::start_impl(false, Some(tunnel)).await
    }

    /// Start the mediator on a dynamically-reserved free port, bypassing the
    /// fixed-port fast path `mediator_port` otherwise takes when
    /// `G2G_BDD_PARALLELISM` <= 1. Used to spin up a *second* independent
    /// mediator in the same test process (gateways on different mediators)
    /// so it never collides with a first mediator already bound to the
    /// default/fixed port.
    pub async fn start_with_free_port() -> Result<Self> {
        Self::start_impl(true, None).await
    }

    /// Empties the mediator's store while the mediator keeps running, so every
    /// account, session and access list it held is gone, as after a database
    /// flush or failover. Open WebSocket connections stay up.
    #[allow(dead_code)]
    pub async fn flush_store(&self) -> Result<()> {
        run_docker_compose(&self.compose_dir, &["exec", "-T", "redis", "valkey-cli", "FLUSHALL"])
            .await
            .with_context(|| format!("flush the store of mediator {}", self.label))
    }

    async fn start_impl(
        force_free_port: bool,
        tunnel: Option<&MediatorTunnel>,
    ) -> Result<Self> {
        let parallelism = configured_parallelism().map_err(anyhow::Error::msg)?;
        let mut port = match tunnel {
            Some(tunnel) => MediatorPort {
                number: tunnel.port,
                reservation: None,
            },
            None => mediator_port(parallelism, force_free_port)?,
        };
        let label =
            format!("g2g-bdd-mediator-{}-{}", std::process::id(), NEXT_MEDIATOR_ID.fetch_add(1, Ordering::Relaxed));
        let temp_dir = mediator_temp_dir(&label)?;
        let relative_dir = relative_to_repo(temp_dir.path())?
            .to_string_lossy()
            .to_string();

        generate_mediator_config(&relative_dir, port.number, &label, tunnel.map(|tunnel| tunnel.public_url.as_str()))
            .await?;

        // mediator-setup writes `mediator_did` into `conf/mediator.toml` and the
        // resolved DID document into the last JSONL entry of `conf/did.jsonl`
        // (`.state` field).
        let mediator_toml_path = temp_dir
            .path()
            .join("conf")
            .join("mediator.toml");
        let did = extract_did_from_toml(&mediator_toml_path)
            .with_context(|| format!("extract mediator DID from {}", mediator_toml_path.display()))?;
        let did_jsonl_path = temp_dir
            .path()
            .join("conf")
            .join("did.jsonl");
        let did_document = read_did_document_from_file(&did_jsonl_path)
            .with_context(|| format!("read mediator DID document from {}", did_jsonl_path.display()))?;
        let did_method = std::env::var("FABRIC_BDD_DID_METHOD").unwrap_or_else(|_| "peer".to_string());

        let bridge_target_host = mediator_bridge_target_host();
        port.release_listener();
        let bridges = match bridge_target_host {
            Some(target_host) => {
                // Bridge the mediator port so the same 127.0.0.1:<port> address
                // works from the CI job container.
                vec![MediatorPortBridge::start(port.number, &target_host, &label)?]
            }
            None => Vec::new(),
        };

        let mut reservations = Vec::with_capacity(1);
        if let Some(reservation) = port.reservation.take() {
            reservations.push(reservation);
        }

        let mediator = Self {
            did,
            did_document,
            did_method,
            compose_dir: temp_dir.path().to_path_buf(),
            network_name: format!("{label}_mediatornet"),
            label,
            port: port.number,
            bridges,
            public_url: tunnel.map(|tunnel| tunnel.public_url.clone()),
            _port_reservations: reservations,
            temp_dir: Some(temp_dir),
        };

        let _ = run_docker_compose(&mediator.compose_dir, &["down", "-v"])
            .await
            .map_err(|error| {
                eprintln!("[harness] {} docker compose down before start failed: {error:#}", mediator.label)
            });
        run_docker_compose(&mediator.compose_dir, &["up", "-d"])
            .await
            .with_context(|| format!("start mediator {} on port {}", mediator.label, mediator.port))?;
        wait_until_ready(mediator.port)
            .await
            .with_context(|| mediator.startup_diagnostics())?;

        Ok(mediator)
    }

    fn startup_diagnostics(&self) -> String {
        let bridges = if self.bridges.is_empty() {
            "no bridges".to_string()
        } else {
            let targets: Vec<String> = self
                .bridges
                .iter()
                .map(|bridge| bridge.target())
                .collect();
            format!("bridges [{}]", targets.join(", "))
        };
        format!(
            "mediator {} did not become ready; port={}, compose_dir={}, {}",
            self.label,
            self.port,
            self.compose_dir.display(),
            bridges
        )
    }
}

impl Mediator for ScenarioDockerMediator {
    fn did(&self) -> &str {
        &self.did
    }

    fn did_document(&self) -> Option<&Value> {
        Some(&self.did_document)
    }

    fn did_method(&self) -> &str {
        &self.did_method
    }

    /// `scripts/g2g-mediator.sh` names the mediator container after the
    /// compose project (`G2G_MEDIATOR_NAME`, set to this mediator's label).
    fn container_name(&self) -> Option<&str> {
        Some(&self.label)
    }

    fn docker_network(&self) -> &str {
        &self.network_name
    }

    fn internal_port(&self) -> u16 {
        self.port
    }

    fn is_published(&self) -> bool {
        self.public_url.is_some()
    }
}

impl Drop for ScenarioDockerMediator {
    fn drop(&mut self) {
        self.bridges.clear();

        let down_status = Command::new("docker")
            .arg("compose")
            .arg("down")
            .arg("-v")
            .current_dir(&self.compose_dir)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();

        match down_status {
            Ok(status) if status.success() => {}
            Ok(status) => eprintln!("[harness] {} docker compose down exited with {status}", self.label),
            Err(error) => eprintln!("[harness] {} failed to run docker compose down: {error}", self.label),
        }

        if std::env::var("BDD_KEEP_TEMP_DIRS").is_ok()
            && let Some(temp_dir) = self.temp_dir.take()
        {
            let path = temp_dir.keep();
            eprintln!(
                "[harness] {} preserving mediator temp dir at {} (BDD_KEEP_TEMP_DIRS set)",
                self.label,
                path.display()
            );
        }
    }
}

struct MediatorPort {
    number: u16,
    reservation: Option<ReservedPort>,
}

impl MediatorPort {
    fn release_listener(&mut self) {
        if let Some(reservation) = self.reservation.as_mut() {
            reservation.release_listener();
        }
    }
}

struct MediatorPortBridge {
    port: u16,
    target_host: String,
    child: Mutex<Option<Child>>,
}

impl MediatorPortBridge {
    fn start(
        port: u16,
        target_host: &str,
        label: &str,
    ) -> Result<Self> {
        let child = Command::new("socat")
            .arg(format!("TCP-LISTEN:{port},fork,reuseaddr"))
            .arg(format!("TCP:{target_host}:{port}"))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .with_context(|| {
                format!("start mediator port bridge for {label}: 127.0.0.1:{port} -> {target_host}:{port}")
            })?;

        Ok(Self {
            port,
            target_host: target_host.to_string(),
            child: Mutex::new(Some(child)),
        })
    }

    fn target(&self) -> String {
        format!("127.0.0.1:{} -> {}:{}", self.port, self.target_host, self.port)
    }
}

impl std::fmt::Debug for MediatorPortBridge {
    fn fmt(
        &self,
        f: &mut std::fmt::Formatter<'_>,
    ) -> std::fmt::Result {
        f.debug_struct("MediatorPortBridge")
            .field("port", &self.port)
            .field("target_host", &self.target_host)
            .finish_non_exhaustive()
    }
}

impl Drop for MediatorPortBridge {
    fn drop(&mut self) {
        let Ok(mut child) = self.child.lock() else {
            return;
        };
        if let Some(mut child) = child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// Bridges cross-mediator relay traffic between two `ScenarioDockerMediator`
/// instances that each own an isolated Docker bridge network.
///
/// Each scenario mediator gets its own compose
/// project and its own `<label>_mediatornet` bridge network, so a container
/// on mediator A's network cannot resolve mediator B's advertised
/// `http://localhost:<port>` service endpoint (that hostname/port only means
/// something inside B's own netns). The endpoint string itself cannot change:
/// it is baked into the peer mediator's DID document, and the mediator
/// software rejects relay traffic whose destination does not literally match
/// its own configured `local_endpoints` (self-authority matching).
///
/// The fix runs entirely at the network layer: a short-lived sidecar
/// container joins mediator A's netns via `network_mode: container:<A>` and
/// listens on `127.0.0.1:<B's port>` inside that shared netns, forwarding to
/// B's bridge-network gateway IP — which routes to the same Docker
/// daemon/host every mediator container publishes its port on. From inside
/// A's own container, `localhost:<B's port>` now resolves through the
/// sidecar to the real B. [`bridge_mediator_pairs`] wires one such sidecar
/// per ordered pair so relay works symmetrically. Uses a plain `alpine`
/// base with `socat` installed at start (rather than a third-party
/// pre-built socat image) to keep the pipeline's image surface to the same
/// well-known base already pulled by CI runners.
pub struct MediatorCrossBridge {
    sidecar_name: String,
}

impl MediatorCrossBridge {
    async fn start(
        attach_to_container: &str,
        attach_to_network: &str,
        peer_port: u16,
        label: &str,
    ) -> Result<Self> {
        let gateway_ip = network_gateway_ip(attach_to_network).await?;
        let sidecar_name = format!("{label}-xbridge-{peer_port}");

        // Clean up a stale sidecar from a prior failed run before starting a
        // fresh one under the same name.
        let _ = TokioCommand::new("docker")
            .args(["rm", "-f", &sidecar_name])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .await;

        let socat_cmd = format!(
            "apk add --no-cache socat >/dev/null 2>&1 && exec socat TCP-LISTEN:{peer_port},fork,reuseaddr TCP:{gateway_ip}:{peer_port}"
        );
        let output = TokioCommand::new("docker")
            .args([
                "run",
                "-d",
                "--rm",
                "--name",
                &sidecar_name,
                "--network",
                &format!("container:{attach_to_container}"),
                "alpine:3",
                "sh",
                "-c",
                &socat_cmd,
            ])
            .output()
            .await
            .with_context(|| format!("start mediator cross-bridge sidecar {sidecar_name}"))?;

        if !output.status.success() {
            bail!(
                "docker run failed for mediator cross-bridge sidecar {sidecar_name}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }

        Ok(Self { sidecar_name })
    }
}

impl std::fmt::Debug for MediatorCrossBridge {
    fn fmt(
        &self,
        f: &mut std::fmt::Formatter<'_>,
    ) -> std::fmt::Result {
        f.debug_struct("MediatorCrossBridge")
            .field("sidecar_name", &self.sidecar_name)
            .finish()
    }
}

impl Drop for MediatorCrossBridge {
    fn drop(&mut self) {
        let status = Command::new("docker")
            .args(["stop", "-t", "1", &self.sidecar_name])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        if let Err(error) = status {
            eprintln!("[harness] failed to stop mediator cross-bridge sidecar {}: {error}", self.sidecar_name);
        }
    }
}

/// Resolves a Docker bridge network's gateway IP — the address any
/// container on that network uses to reach the host's other published
/// ports. Every mediator's isolated `mediatornet` routes through the same
/// underlying Docker daemon, so this IP works uniformly on Docker Desktop
/// and on Linux/dind (CI runners): no `host.docker.internal` DNS name is
/// required (which additionally cannot be combined with
/// `network_mode: container:*` at the Docker API level).
async fn network_gateway_ip(network: &str) -> Result<String> {
    let output = TokioCommand::new("docker")
        .args(["network", "inspect", network, "--format", "{{range .IPAM.Config}}{{.Gateway}}{{end}}"])
        .output()
        .await
        .with_context(|| format!("inspect docker network {network}"))?;

    if !output.status.success() {
        bail!("docker network inspect {network} failed: {}", String::from_utf8_lossy(&output.stderr));
    }

    let ip = String::from_utf8_lossy(&output.stdout)
        .trim()
        .to_string();
    if ip.is_empty() {
        bail!("docker network {network} has no gateway IP in its IPAM config");
    }
    Ok(ip)
}

/// Bridges every ordered pair of Docker-backed mediators so relay traffic
/// from one mediator's own container reaches its peer's real published
/// port instead of the sender's own loopback. A no-op for a single mediator
/// (the most common case) and for any mediator transport that
/// does not run as a Docker container (`container_name()`/`docker_network()`
/// unset). See [`MediatorCrossBridge`] for why this is needed.
pub async fn bridge_mediator_pairs(mediators: &[&dyn Mediator]) -> Result<Vec<MediatorCrossBridge>> {
    let mut bridges = Vec::new();
    // Mediators on public tunnels reach each other by their public URLs.
    if mediators
        .iter()
        .any(|mediator| mediator.is_published())
    {
        return Ok(bridges);
    }
    for (i, a) in mediators.iter().enumerate() {
        let (Some(a_name), a_network) = (a.container_name(), a.docker_network()) else {
            continue;
        };
        if a_network.is_empty() {
            continue;
        }
        for (j, b) in mediators.iter().enumerate() {
            if i == j || b.container_name().is_none() {
                continue;
            }
            let peer_port = b.internal_port();
            if peer_port == 0 {
                continue;
            }
            let label = format!("{a_name}-{j}");
            let bridge = MediatorCrossBridge::start(a_name, a_network, peer_port, &label).await?;
            bridges.push(bridge);
        }
    }
    Ok(bridges)
}

/// A mediator this harness did not start: one already deployed, named by
/// `G2G_REMOTE_MEDIATOR_URLS`.
///
/// It satisfies the same [`Mediator`] contract as the per-scenario Docker one,
/// minus the parts that only mean something for a container. The Docker-only
/// defaults on the trait (no container name, no compose network, no internal
/// port) are what make the cross-mediator bridging and the netns attachment
/// skip themselves, so nothing else in the harness needs to know which
/// transport it has.
///
/// Scenarios keep creating fresh Connection Point DIDs. A hosted mediator
/// running the default `explicit_deny` ACL mode auto-registers them, so no
/// pre-registration step is needed; one in `explicit_allow` mode will refuse
/// at the challenge step, and the scenario fails with that refusal.
#[derive(Debug)]
pub struct RemoteMediator {
    did: String,
    did_document: Value,
    did_method: String,
}

/// Resolved identities, keyed by base URL: one fetch per URL per process,
/// with concurrent scenarios waiting on the first.
static RESOLVED_REMOTE_MEDIATORS: LazyLock<TokioMutex<HashMap<String, (String, Value)>>> =
    LazyLock::new(|| TokioMutex::new(HashMap::new()));

impl RemoteMediator {
    /// Read the mediator's published DID document and take its identity from
    /// it, so the harness never has to be told the DID separately.
    ///
    /// `did.jsonl` is tried first and `did.json` second, in that order and
    /// not the other way round: a `did:webvh` mediator publishes both, and
    /// the `did.json` rendering carries the `did:web` form of the same keys.
    /// Addressing a webvh mediator by that `did:web` id would reach a DID the
    /// gateway cannot match to the mediator it registered.
    pub async fn connect(base_url: &str) -> Result<Self> {
        let base = base_url.trim_end_matches('/');
        // The method Connection Point DIDs are minted with, not the method of
        // the mediator's own DID. Same knob and default as the Docker
        // transport, so a scenario mints the same DIDs either way.
        let did_method = std::env::var("FABRIC_BDD_DID_METHOD").unwrap_or_else(|_| "peer".to_string());

        // Held across the fetch so concurrent scenarios resolve it once.
        let mut resolved = RESOLVED_REMOTE_MEDIATORS
            .lock()
            .await;
        if let Some((did, did_document)) = resolved.get(base) {
            return Ok(Self {
                did: did.clone(),
                did_document: did_document.clone(),
                did_method,
            });
        }

        let client = reqwest::Client::builder()
            .timeout(MEDIATOR_READY_TIMEOUT)
            .build()
            .context("build the HTTP client for the remote mediator")?;

        let (log_url, doc_url) = did_urls_for(base);
        let did_document = match fetch_text(&client, &log_url).await? {
            Some(body) => did_document_from_log(&body).with_context(|| format!("read the DID log at {log_url}"))?,
            None => {
                let body = fetch_text(&client, &doc_url)
                    .await?
                    .with_context(|| format!("{base} publishes neither did.jsonl nor did.json"))?;
                serde_json::from_str(&body).with_context(|| format!("parse the DID document at {doc_url}"))?
            }
        };

        let did = did_document
            .get("id")
            .and_then(Value::as_str)
            .with_context(|| format!("the DID document published by {base} has no `id`"))?
            .to_string();
        resolved.insert(base.to_string(), (did.clone(), did_document.clone()));
        Ok(Self { did, did_document, did_method })
    }
}

impl Mediator for RemoteMediator {
    fn did(&self) -> &str {
        &self.did
    }

    fn did_document(&self) -> Option<&Value> {
        Some(&self.did_document)
    }

    fn did_method(&self) -> &str {
        &self.did_method
    }
}

/// The deployed mediators this run uses, in the order scenarios claim them.
/// `None` means the harness starts its own per scenario, as it always has.
pub fn remote_mediator_urls() -> Option<Vec<String>> {
    match remote_mediator_selection() {
        RemoteMediatorSelection::Urls(urls) => Some(urls),
        _ => None,
    }
}

/// What `G2G_REMOTE_MEDIATOR_URLS` selects.
#[derive(Debug, PartialEq, Eq)]
pub enum RemoteMediatorSelection {
    /// Not set: the harness starts its own mediator per scenario.
    Unset,
    /// Set, and naming at least one deployed mediator.
    Urls(Vec<String>),
    /// Set, but naming none. Never a local run — see
    /// [`check_remote_mediator_env`].
    Blank,
}

pub fn remote_mediator_selection() -> RemoteMediatorSelection {
    match std::env::var(REMOTE_MEDIATOR_ENV) {
        Ok(raw) => parse_remote_mediator_selection(&raw),
        Err(_) => RemoteMediatorSelection::Unset,
    }
}

/// Split the variable's value into mediator URLs, dropping blank entries.
pub fn parse_remote_mediator_selection(raw: &str) -> RemoteMediatorSelection {
    let urls: Vec<String> = raw
        .split(',')
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
        .collect();
    if urls.is_empty() {
        RemoteMediatorSelection::Blank
    } else {
        RemoteMediatorSelection::Urls(urls)
    }
}

/// Refuse a run whose mediator variable is set but names no mediator.
///
/// Falling back to the harness's own mediator would be worse than stopping:
/// the suite would pass, and the result would be read as evidence about the
/// deployed mediator the operator meant to name. Someone who wants a local
/// run unsets the variable.
pub fn check_remote_mediator_env() -> std::result::Result<(), String> {
    match remote_mediator_selection() {
        RemoteMediatorSelection::Blank => Err(format!(
            "{REMOTE_MEDIATOR_ENV} is set but names no mediator. Give one or more URLs \
             separated by commas, or unset it to run against a mediator started beside \
             the tests."
        )),
        _ => Ok(()),
    }
}

/// How long a gateway waits for a fabric reply, and how long the mediator
/// keeps the message, for the mediator this run uses.
///
/// The suite's own 5s/15s pair is tuned for a mediator on loopback. A
/// deployed mediator puts two internet hops and its own queueing in the
/// request-reply path, which exceeds 5s often enough to fail scenarios on a
/// timeout that production never applies: the shipped defaults are 60s and
/// 90s (`default_fabric_timeout_ms`). Remote runs therefore take the shipped
/// pair, so a 504 in a remote run means the gateway really did not answer.
pub fn fabric_timeout_settings() -> (u64, u64) {
    fabric_timeout_settings_for(remote_mediator_urls().as_deref())
}

/// The pair for a given set of mediator URLs, split out so it can be tested
/// without setting process-wide environment variables.
pub fn fabric_timeout_settings_for(remote_urls: Option<&[String]>) -> (u64, u64) {
    if remote_urls.is_some() {
        (60_000, 90)
    } else {
        (crate::bdd_support::config::toml::FABRIC_GATEWAY_TIMEOUT_MS, 15)
    }
}

/// Name of the environment variable that selects deployed mediators, for
/// error messages that tell the reader what to set.
pub fn remote_mediator_env() -> &'static str {
    REMOTE_MEDIATOR_ENV
}

pub fn configured_parallelism() -> std::result::Result<usize, String> {
    match std::env::var(PARALLELISM_ENV) {
        Ok(value) => {
            let value = value.trim();
            value
                .parse::<usize>()
                .ok()
                .filter(|parallelism| *parallelism > 0)
                .ok_or_else(|| format!("{PARALLELISM_ENV} must be a positive integer, got {value:?}"))
        }
        Err(_) => Ok(1),
    }
}

pub fn managed_mediator_enabled() -> bool {
    std::env::var(MANAGED_MEDIATOR_ENV)
        .map(|value| matches!(value.as_str(), "1" | "true" | "TRUE" | "yes" | "YES"))
        .unwrap_or(false)
}

fn fixed_mediator_port_env() -> Option<(&'static str, String)> {
    std::env::var(MEDIATOR_PORT_ENV)
        .ok()
        .map(|value| (MEDIATOR_PORT_ENV, value))
        .or_else(|| {
            std::env::var(LEGACY_MEDIATOR_PORT_ENV)
                .ok()
                .map(|value| (LEGACY_MEDIATOR_PORT_ENV, value))
        })
}

fn mediator_port(
    parallelism: usize,
    force_free_port: bool,
) -> Result<MediatorPort> {
    if parallelism > 1 || force_free_port {
        let (port, reservation) = reserve_free_port("g2g mediator");
        return Ok(MediatorPort {
            number: port,
            reservation: Some(reservation),
        });
    }

    match fixed_mediator_port_env() {
        Some((name, value)) => Ok(MediatorPort {
            number: value
                .parse::<u16>()
                .with_context(|| format!("parse {name}={value} as a TCP port"))?,
            reservation: None,
        }),
        None => Ok(MediatorPort {
            number: DEFAULT_MEDIATOR_PORT,
            reservation: None,
        }),
    }
}

fn mediator_bridge_target_host() -> Option<String> {
    std::env::var(BRIDGE_TARGET_HOST_ENV)
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

fn mediator_temp_dir(label: &str) -> Result<TempDir> {
    let tmp_root = repo_root().join("tmp");
    std::fs::create_dir_all(&tmp_root).with_context(|| format!("create tmp dir at {}", tmp_root.display()))?;
    Builder::new()
        .prefix(label)
        .tempdir_in(&tmp_root)
        .with_context(|| format!("create mediator temp dir under {}", tmp_root.display()))
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn relative_to_repo(path: &Path) -> Result<PathBuf> {
    path.strip_prefix(repo_root())
        .map(Path::to_path_buf)
        .with_context(|| format!("make {} relative to repo root", path.display()))
}

async fn generate_mediator_config(
    relative_dir: &str,
    port: u16,
    label: &str,
    public_url: Option<&str>,
) -> Result<()> {
    let script = repo_root()
        .join("scripts")
        .join("g2g-mediator.sh");

    let mut command = TokioCommand::new(&script);
    command
        .arg("--target-dir")
        .arg(relative_dir)
        .arg("--force")
        .env("G2G_MEDIATOR_DIR", relative_dir)
        .env("G2G_MEDIATOR_PORT", port.to_string())
        .env("G2G_MEDIATOR_NAME", label)
        .env_remove("G2G_MEDIATOR_PUBLIC_URL");
    if let Some(public_url) = public_url {
        command.env("G2G_MEDIATOR_PUBLIC_URL", public_url);
    }
    let output = command
        .current_dir(repo_root())
        .output()
        .await
        .with_context(|| format!("run {}", script.display()))?;

    if !output.status.success() {
        bail!(
            "generate mediator config failed with status {}\nstdout:\n{}\nstderr:\n{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    Ok(())
}

async fn run_docker_compose(
    compose_dir: &Path,
    args: &[&str],
) -> Result<()> {
    let output = TokioCommand::new("docker")
        .arg("compose")
        .args(args)
        .current_dir(compose_dir)
        .output()
        .await
        .with_context(|| format!("docker compose {} in {}", args.join(" "), compose_dir.display()))?;

    if !output.status.success() {
        bail!(
            "docker compose {} failed with status {}\nstdout:\n{}\nstderr:\n{}",
            args.join(" "),
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    Ok(())
}

async fn wait_until_ready(port: u16) -> Result<()> {
    let addr = format!("127.0.0.1:{port}");
    let deadline = tokio::time::Instant::now() + MEDIATOR_READY_TIMEOUT;
    let mut last_error = None;

    while tokio::time::Instant::now() < deadline {
        match tokio::net::TcpStream::connect(&addr).await {
            Ok(_) => return Ok(()),
            Err(error) => last_error = Some(error.to_string()),
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }

    bail!(
        "mediator at {addr} did not become ready within {:?}; last error: {}",
        MEDIATOR_READY_TIMEOUT,
        last_error.unwrap_or_else(|| "no response".to_string())
    )
}

/// Extract the mediator DID string from `conf/mediator.toml`. Mediator-setup
/// writes the line as `mediator_did = "did://did:webvh:..."`; we strip the
/// `did://` protocol prefix and return the bare `did:` string.
///
/// Mirrored from main's `tests/g2g_bdd/harness/mediator.rs::extract_did_from_toml`
/// so the two harnesses stay in lockstep.
fn extract_did_from_toml(path: &Path) -> Result<String> {
    let contents = std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    for line in contents.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('#') {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("mediator_did") {
            let rest = rest
                .trim()
                .strip_prefix('=')
                .unwrap_or(rest)
                .trim();
            let rest = rest.trim_matches('"');
            let did = rest
                .strip_prefix("did://")
                .unwrap_or(rest);
            if did.starts_with("did:") {
                return Ok(did.to_string());
            }
        }
    }
    bail!("mediator_did not found in {}", path.display())
}

/// `Some(body)` when the URL served one, `None` on 404 so the caller can try
/// the other published form. Any other status is an error: a mediator that
/// answers 500 for its own DID log is not one to run a suite against.
async fn fetch_text(
    client: &reqwest::Client,
    url: &str,
) -> Result<Option<String>> {
    let response = client
        .get(url)
        .send()
        .await
        .with_context(|| format!("fetch {url}"))?;
    let status = response.status();
    if status == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    let body = response
        .text()
        .await
        .with_context(|| format!("read {url}"))?;
    if !status.is_success() {
        bail!(
            "{url} answered {status}: {}",
            body.chars()
                .take(300)
                .collect::<String>()
        );
    }
    Ok(Some(body))
}

/// Where a mediator publishes its DID log and document.
///
/// A mediator at the host root publishes under `/.well-known/`, as `did:web`
/// and `did:webvh` require. One served from a path publishes at that path
/// instead, so appending `.well-known` to it would reach nothing and the run
/// would fail with "publishes neither".
fn did_urls_for(base: &str) -> (String, String) {
    let has_path = reqwest::Url::parse(base)
        .map(|url| url.path() != "/" && !url.path().is_empty())
        .unwrap_or(false);
    if has_path {
        (format!("{base}/did.jsonl"), format!("{base}/did.json"))
    } else {
        (format!("{base}/.well-known/did.jsonl"), format!("{base}/.well-known/did.json"))
    }
}

/// The DID document held in the last entry of a `did:webvh` log, which is the
/// current one. Mirrors `read_did_document_from_file` for a log served over
/// HTTP rather than generated on disk.
fn did_document_from_log(body: &str) -> Result<Value> {
    let last_line = body
        .lines()
        .rfind(|line| !line.trim().is_empty())
        .context("the DID log is empty")?;
    let entry: Value = serde_json::from_str(last_line).context("parse the last entry of the DID log")?;
    entry
        .get("state")
        .cloned()
        .context("the last entry of the DID log has no `state`")
}

/// Read the mediator DID document from the generated `conf/did.jsonl` file.
/// Parses the last non-empty JSONL entry's `state` field as the DID document.
///
/// Mirrored from main's `tests/g2g_bdd/harness/mediator.rs::read_did_document_from_file`.
fn read_did_document_from_file(path: &Path) -> Result<Value> {
    let contents = std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    let last_line = contents
        .lines()
        .rfind(|l| !l.trim().is_empty())
        .with_context(|| format!("did.jsonl at {} is empty", path.display()))?;
    let entry: Value =
        serde_json::from_str(last_line).with_context(|| format!("parse last JSONL entry from {}", path.display()))?;
    entry
        .get("state")
        .cloned()
        .with_context(|| format!("no 'state' field in last JSONL entry of {}", path.display()))
}

#[cfg(test)]
mod tests {
    #[test]
    fn parses_url_and_port_pairs_in_order() {
        let tunnels = super::parse_mediator_tunnels("https://a.example.io/=7037, https://b.example.io=7038").unwrap();

        assert_eq!(
            tunnels,
            vec![
                super::MediatorTunnel {
                    public_url: "https://a.example.io".to_string(),
                    port: 7037
                },
                super::MediatorTunnel {
                    public_url: "https://b.example.io".to_string(),
                    port: 7038
                },
            ]
        );
    }

    #[test]
    fn empty_value_means_no_tunnels() {
        assert!(
            super::parse_mediator_tunnels("")
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn rejects_http_urls_bad_ports_and_duplicates() {
        for value in [
            "http://a.example.io=7037",
            "https://a.example.io",
            "https://a.example.io=0",
            "https://a.example.io=70370",
            "https://a.example.io=7037,https://b.example.io=7037",
            "https://a.example.io=7037,https://a.example.io=7038",
            "https://=7037",
        ] {
            assert!(super::parse_mediator_tunnels(value).is_err(), "{value} should be rejected");
        }
    }

    fn urls(values: &[&str]) -> super::RemoteMediatorSelection {
        super::RemoteMediatorSelection::Urls(
            values
                .iter()
                .map(|v| v.to_string())
                .collect(),
        )
    }

    #[test]
    fn remote_mediator_urls_are_split_and_trimmed() {
        assert_eq!(
            super::parse_remote_mediator_selection(" https://a.example , https://b.example "),
            urls(&["https://a.example", "https://b.example"])
        );
    }

    #[test]
    fn blank_entries_are_dropped_rather_than_kept_as_urls() {
        assert_eq!(
            super::parse_remote_mediator_selection("https://a.example,,  ,https://b.example,"),
            urls(&["https://a.example", "https://b.example"])
        );
    }

    #[test]
    fn a_value_naming_no_mediator_is_blank_rather_than_a_local_run() {
        for raw in ["", "   ", ",", " , , "] {
            assert_eq!(
                super::parse_remote_mediator_selection(raw),
                super::RemoteMediatorSelection::Blank,
                "{raw:?} must not be read as a local run"
            );
        }
    }

    #[test]
    fn did_document_is_read_from_the_last_log_entry() {
        let log = concat!(
            r#"{"state":{"id":"did:webvh:older:example"}}"#,
            "\n",
            r#"{"state":{"id":"did:webvh:current:example"}}"#,
            "\n\n",
        );
        let document = super::did_document_from_log(log).expect("read the log");
        assert_eq!(document["id"], "did:webvh:current:example");
    }

    #[test]
    fn an_empty_log_is_an_error_rather_than_an_empty_document() {
        let error = super::did_document_from_log("\n  \n").expect_err("an empty log has no document");
        assert!(
            error
                .to_string()
                .contains("DID log is empty"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn a_last_entry_without_state_is_an_error() {
        let error = super::did_document_from_log(r#"{"versionId":"1"}"#).expect_err("no state means no document");
        assert!(
            error
                .to_string()
                .contains("no `state`"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn a_host_root_mediator_publishes_under_well_known() {
        let (log, doc) = super::did_urls_for("https://mediator.example");
        assert_eq!(log, "https://mediator.example/.well-known/did.jsonl");
        assert_eq!(doc, "https://mediator.example/.well-known/did.json");
    }

    #[test]
    fn a_path_hosted_mediator_publishes_under_its_path() {
        let (log, doc) = super::did_urls_for("https://example.com/mediators/one");
        assert_eq!(log, "https://example.com/mediators/one/did.jsonl");
        assert_eq!(doc, "https://example.com/mediators/one/did.json");
    }

    #[test]
    fn a_local_run_keeps_the_loopback_timeouts() {
        assert_eq!(
            super::fabric_timeout_settings_for(None),
            (crate::bdd_support::config::toml::FABRIC_GATEWAY_TIMEOUT_MS, 15)
        );
    }

    #[test]
    fn a_remote_run_waits_as_long_as_production_does() {
        assert_eq!(super::fabric_timeout_settings_for(Some(&["https://a.example".to_string()])), (60_000, 90));
    }
}
