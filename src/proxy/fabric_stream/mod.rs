pub(crate) mod flow;
pub(crate) mod peer;
pub(crate) mod registry;
pub(crate) mod share;
pub(crate) mod transport;
pub(crate) mod wire;

#[cfg(test)]
pub(crate) mod test_fixture;

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Instant;

use uuid::Uuid;

use crate::gateways::connection_points::message_processor::ProcessingResult;
use crate::gateways::connection_points::messages::ReceivedMessage;
use crate::messages::MessageType;
use peer::{CapabilityMessage, PeerCapabilities, StreamCapabilities};
use registry::{ReceiveRegistry, RegistryLimits};

pub(crate) const INSTANCE_CONTEXT: &str = "fabric_stream_listener_instance";
const RECIPIENT_CONTEXT: &str = "fabric_stream_recipient";
/// The tenant owning the sender's Remote gateway record, set by the listener
/// once it has looked the sender up.
pub(crate) const PEER_TENANT_CONTEXT: &str = "fabric_stream_peer_tenant";

/// Framed-stream caps. Per-peer caps sit below the surface caps, so one peer
/// cannot fill a surface, and listens have a budget apart from request streams.
const STREAM_LIMITS: RegistryLimits = RegistryLimits {
    max_streams: 128,
    max_peer_streams: 8,
    max_surface_streams: 16,
    max_peer_listens: 8,
    max_surface_listens: 16,
};

type StreamTask = std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'static>>;

struct ActiveListener {
    instance_id: String,
    recipient: String,
    outgoing: tokio::sync::mpsc::Sender<StreamTask>,
}

pub(crate) struct StreamRuntime {
    pub registry: Arc<ReceiveRegistry>,
    pub peers: PeerCapabilities,
    local_capabilities: StreamCapabilities,
    listeners: Mutex<HashMap<String, ActiveListener>>,
}

impl StreamRuntime {
    fn new() -> Result<Arc<Self>, String> {
        // Framed request streams and subscriptions carry modern MCP over Fabric.
        let local_capabilities = StreamCapabilities::local(true, true);
        Self::with_capabilities(local_capabilities)
    }

    fn with_capabilities(local_capabilities: StreamCapabilities) -> Result<Arc<Self>, String> {
        Ok(Arc::new(Self {
            registry: ReceiveRegistry::new(STREAM_LIMITS)?,
            peers: PeerCapabilities::new(local_capabilities.clone()),
            local_capabilities,
            listeners: Mutex::new(HashMap::new()),
        }))
    }

    #[cfg(test)]
    pub(crate) fn test_runtime() -> Arc<Self> {
        Self::new().unwrap()
    }

    pub fn listener(
        self: &Arc<Self>,
        connection_point_id: String,
        recipient: String,
    ) -> Result<ListenerGeneration, String> {
        let instance_id = Uuid::new_v4().to_string();
        let (outgoing, queued) = tokio::sync::mpsc::channel(16);
        let mut listeners = self
            .listeners
            .lock()
            .map_err(|_| "Fabric listener registry is unavailable")?;
        if let Some(previous) = listeners.insert(
            connection_point_id.clone(),
            ActiveListener {
                instance_id: instance_id.clone(),
                recipient: recipient.clone(),
                outgoing,
            },
        ) {
            self.registry
                .cancel_listener(&connection_point_id, &previous.instance_id);
            self.peers
                .remove_listener(&connection_point_id, &previous.instance_id);
        }
        Ok(ListenerGeneration {
            runtime: self.clone(),
            connection_point_id,
            instance_id,
            recipient,
            queued,
        })
    }

    pub fn listener_context(
        &self,
        connection_point_id: &str,
    ) -> Option<(String, String)> {
        self.listeners
            .lock()
            .ok()?
            .get(connection_point_id)
            .map(|listener| (listener.instance_id.clone(), listener.recipient.clone()))
    }

    pub fn supports_request_streams(&self) -> bool {
        self.local_capabilities
            .request_streams
    }

    pub fn supports_subscriptions(&self) -> bool {
        self.local_capabilities
            .permits_mcp_method("subscriptions/listen")
    }

    pub fn enqueue_outgoing(
        &self,
        binding: &registry::StreamBinding,
        task: impl std::future::Future<Output = ()> + Send + 'static,
    ) -> Result<(), String> {
        let listeners = self
            .listeners
            .lock()
            .map_err(|_| "Fabric listeners are unavailable")?;
        let listener = listeners
            .get(&binding.connection_point_id)
            .filter(|listener| {
                listener.instance_id == binding.listener_instance_id && listener.recipient == binding.recipient_did
            })
            .ok_or("Fabric listener generation is no longer active")?;
        listener
            .outgoing
            .try_send(Box::pin(task))
            .map_err(|_| "Fabric outgoing queue is unavailable".to_string())
    }

    pub async fn prepare_incoming(
        &self,
        message: &ReceivedMessage,
        connection_point: &crate::gateways::connection_points::types::GatewayConnectionPoint,
        peer: &crate::gateways::types::Gateway,
    ) -> Result<IncomingStream, OpenRefusal> {
        self.prepare_incoming_with_versions(message, connection_point, peer, fabric_receive_policy())
            .await
    }

    pub(crate) async fn prepare_incoming_with_versions(
        &self,
        message: &ReceivedMessage,
        connection_point: &crate::gateways::connection_points::types::GatewayConnectionPoint,
        peer: &crate::gateways::types::Gateway,
        versions: crate::mcp::request_validation::McpVersionPolicy<'_>,
    ) -> Result<IncomingStream, OpenRefusal> {
        let instance_id = self.validate_message(message)?;
        let frame = wire::StreamFrame::parse(message.message_body.clone())?;
        let wire::FramePayload::Open { request } = frame.payload else {
            return Err("Expected Fabric Open frame".into());
        };
        if !self
            .local_capabilities
            .request_streams
            || !connection_point.enabled
            || connection_point.id != message.connection_point_id
            || !peer.is_active_remote_peer()
            || message.from_did.as_deref() != Some(peer.did.as_str())
            || (!connection_point
                .exposed_channels
                .is_empty()
                && !connection_point
                    .exposed_channels
                    .contains(&request.channel_id))
            || !peer.exposes_surface(&request.channel_id)
        {
            return Err("Fabric stream peer or route is unavailable".into());
        }
        let binding = registry::StreamBinding {
            peer_did: peer.did.clone(),
            recipient_did: connection_point
                .connection_point_did
                .clone(),
            connection_point_id: connection_point.id.clone(),
            listener_instance_id: instance_id.to_string(),
            surface_id: request.channel_id.clone(),
        };
        if !binding.matches(message, instance_id, frame.stream_id) {
            return Err("Fabric Open frame does not match the authenticated listener".into());
        }
        // An `Open` is admitted like a `forward-request`: its envelope must
        // carry a valid expiry, and it is admissible only until then and only
        // while its capability offer is live, so its replay record lasts no
        // longer than that.
        let now_secs = crate::gateways::connection_points::envelope_replay::now_secs();
        let envelope_expires = crate::gateways::connection_points::envelope_replay::validate_envelope_times(
            message.created_time,
            message.expires_time,
            now_secs,
        )
        .map_err(|rejection| rejection.to_string())?;
        let (capabilities, offer_expires) = self
            .peers
            .offered(&binding, request.capability_nonce, Instant::now())
            .filter(|(capabilities, _)| capabilities.request_streams)
            .ok_or_else(|| {
                OpenRefusal::new(wire::StreamErrorCode::StaleOffer, "Fabric Open has no active capability offer")
            })?;
        let replayable_until = tokio::time::Instant::from_std(offer_expires)
            .min(tokio::time::Instant::now() + std::time::Duration::from_secs(envelope_expires - now_secs));
        if request.response_window_bytes > capabilities.max_window_bytes
            || capabilities.max_window_bytes < wire::MAX_CHUNK_BYTES as u32
            || serde_json::to_vec(&message.message_body)
                .map_err(|error| error.to_string())?
                .len()
                > capabilities.max_frame_bytes as usize
        {
            return Err("Fabric Open exceeds negotiated limits".into());
        }
        capabilities.validate_frame(&wire::StreamFrame {
            stream_id: frame.stream_id,
            payload: wire::FramePayload::Open { request: request.clone() },
        })?;
        // The Open is one request from here on: a routing refusal records under
        // it, and the served stream runs as it.
        let scope = crate::observability::policy_audit::RequestScope::fresh();
        let (surface, variant) = Box::pin(crate::observability::policy_audit::in_request(
            Arc::clone(&scope),
            crate::gateways::connection_points::message_processor::resolve_stream_surface(
                message,
                &request,
                peer.tenant_id.as_deref(),
            ),
        ))
        .await?;
        if !versions.supports_modern(crate::mcp::MCP_MODERN_VERSION) {
            return Err(OpenRefusal::new(
                wire::StreamErrorCode::LegacyOnly,
                "Modern MCP execution is not active for the receiving endpoint",
            ));
        }
        let limits = surface
            .mcp_http
            .clone()
            .unwrap_or_default();
        limits.validate()?;
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|error| error.to_string())?
            .as_millis();
        // A deadline further ahead than this endpoint's lifetime, from a peer
        // with a longer lifetime or a clock ahead of this one, is bounded by the
        // lifetime rather than refused.
        let remaining_ms = u128::from(request.deadline_ms)
            .checked_sub(now_ms)
            .filter(|remaining| *remaining > 0)
            .ok_or("Fabric stream deadline has elapsed")?
            .min(
                u128::from(
                    limits
                        .stream_max_lifetime_secs
                        .get(),
                ) * 1000,
            );
        if request.body_bytes > limits.max_request_bytes.get() as u64 {
            return Err("Fabric stream request exceeds endpoint limits".into());
        }
        let deadline_ms = u64::try_from(now_ms + remaining_ms).map_err(|_| "Fabric stream deadline is out of range")?;
        let headers = wire::decode_headers(&request.headers)?;
        let http_policy = open_http_policy(&surface, &limits)?;
        // The peer is authenticated and the route resolved, so a refused caller
        // header (such as an untrusted Origin) is answered on the stream the way
        // a direct endpoint answers it, instead of leaving the sender to time out.
        let rejection = http_policy
            .validate_headers(&headers)
            .err()
            .map(|error| error.into_validation_error(None));
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(remaining_ms as u64);
        let kind = registry::StreamKind::for_method(
            headers
                .get("mcp-method")
                .and_then(|value| value.to_str().ok()),
        );
        let (receiver, sender) = self
            .registry
            .open_with_capabilities(
                frame.stream_id,
                binding.clone(),
                kind,
                wire::MAX_CHUNK_BYTES,
                request.response_window_bytes as usize,
                deadline,
                replayable_until,
                &capabilities,
                peer.tenant_id.clone(),
            )?;
        let mut message = message.clone();
        let header_values: serde_json::Map<String, serde_json::Value> = request
            .headers
            .iter()
            .map(|(name, values)| {
                let value = if values.len() == 1 {
                    serde_json::json!(values[0])
                } else {
                    serde_json::json!(values)
                };
                (name.clone(), value)
            })
            .collect();
        message.message_body = serde_json::json!({
            "channel_id": request.channel_id, "virtual_channel_alias": request.variant_alias,
            "method": "POST", "path": request.path, "headers": header_values,
            "trace_id": request.trace_id, "deadline_ms": deadline_ms,
        });
        Ok(IncomingStream {
            receiver,
            sender,
            stream_id: frame.stream_id,
            binding,
            capabilities,
            message,
            headers,
            surface,
            variant,
            declared_bytes: request.body_bytes,
            limits,
            deadline,
            rejection,
            scope,
        })
    }

    fn validate_message<'message>(
        &self,
        message: &'message ReceivedMessage,
    ) -> Result<&'message str, String> {
        let instance_id = message
            .context
            .get(INSTANCE_CONTEXT)
            .and_then(serde_json::Value::as_str)
            .ok_or("Fabric stream message lacks trusted listener context")?;
        let recipient = message
            .context
            .get(RECIPIENT_CONTEXT)
            .and_then(serde_json::Value::as_str)
            .ok_or("Fabric stream message lacks trusted recipient context")?;
        if !message.metadata.authenticated
            || !message.metadata.encrypted
            || message
                .from_did
                .as_deref()
                .is_none_or(str::is_empty)
            || !message
                .to_dids
                .iter()
                .any(|did| did == recipient)
            || self
                .listener_context(&message.connection_point_id)
                .as_ref()
                != Some(&(instance_id.to_string(), recipient.to_string()))
        {
            return Err("Fabric stream message is not bound to the active authenticated listener".to_string());
        }
        Ok(instance_id)
    }

    /// Where to answer an `Open` refused before it registered a stream: the
    /// sender's binding and the stream id. `None` unless the message is bound
    /// to this listener, so nothing is sent to a sender that is not, and
    /// `None` for a repeated `Open` of an accepted stream, whose answer would
    /// end that stream.
    pub(crate) fn refused_open_binding(
        &self,
        message: &ReceivedMessage,
    ) -> Option<(registry::StreamBinding, Uuid)> {
        let instance_id = self
            .validate_message(message)
            .ok()?;
        let frame = wire::StreamFrame::parse(message.message_body.clone()).ok()?;
        if !matches!(frame.payload, wire::FramePayload::Open { .. })
            || self
                .registry
                .was_opened(&frame.stream_id)
        {
            return None;
        }
        Some((
            registry::StreamBinding {
                peer_did: message.from_did.clone()?,
                recipient_did: message
                    .context
                    .get(RECIPIENT_CONTEXT)?
                    .as_str()?
                    .to_string(),
                connection_point_id: message
                    .connection_point_id
                    .clone(),
                listener_instance_id: instance_id.to_string(),
                surface_id: "refused-open".to_string(),
            },
            frame.stream_id,
        ))
    }

    /// Answers a refused `Open` with an `Error` frame, so the sender fails at
    /// once instead of waiting for its response deadline.
    pub(crate) async fn answer_refused_open(
        &self,
        client: &crate::comm::didcomm::client::DIDCommClient,
        message: &ReceivedMessage,
        code: wire::StreamErrorCode,
        max_envelope_bytes: usize,
    ) {
        let Some((binding, stream_id)) = self.refused_open_binding(message) else {
            return;
        };
        let sink = transport::DidCommFrameSink {
            client: client.clone(),
            binding,
            capabilities: self
                .local_capabilities
                .clone(),
            max_envelope_bytes,
        };
        let frame = wire::StreamFrame {
            stream_id,
            payload: wire::FramePayload::Error { code },
        };
        match tokio::time::timeout(std::time::Duration::from_secs(2), transport::FrameSink::send(&sink, frame)).await {
            Ok(Ok(())) => {}
            Ok(Err(code)) => tracing::warn!(?code, %stream_id, "Could not answer a refused Fabric Open"),
            Err(_) => tracing::warn!(%stream_id, "Answering a refused Fabric Open timed out"),
        }
    }

    pub async fn process(
        &self,
        message: &ReceivedMessage,
        message_type: &MessageType,
    ) -> ProcessingResult {
        let result: Result<ProcessingResult, String> = async {
            let instance_id = self.validate_message(message)?;
            match message_type {
                MessageType::ForwardStreamFrame => {
                    let frame = wire::StreamFrame::parse(message.message_body.clone())?;
                    if matches!(frame.payload, wire::FramePayload::Open { .. }) {
                        return Err("Fabric stream execution is not available".to_string());
                    }
                    self.registry
                        .deliver(message, instance_id, frame)?;
                    Ok(ProcessingResult::ProcessedNoResponse)
                }
                MessageType::ForwardStreamQuery | MessageType::ForwardStreamDisclose => {
                    if serde_json::to_vec(&message.message_body)
                        .map_err(|error| error.to_string())?
                        .len()
                        > 4096
                    {
                        return Err("Fabric capability message exceeds the byte limit".to_string());
                    }
                    let capabilities: CapabilityMessage =
                        serde_json::from_value(message.message_body.clone()).map_err(|error| error.to_string())?;
                    if matches!(message_type, MessageType::ForwardStreamDisclose) {
                        self.peers
                            .accept(message, instance_id, capabilities, Instant::now())?;
                        Ok(ProcessingResult::ProcessedNoResponse)
                    } else {
                        let binding = registry::StreamBinding {
                            peer_did: message
                                .from_did
                                .clone()
                                .ok_or("Missing Fabric peer")?,
                            recipient_did: message
                                .context
                                .get(RECIPIENT_CONTEXT)
                                .and_then(serde_json::Value::as_str)
                                .ok_or("Missing Fabric recipient")?
                                .to_string(),
                            connection_point_id: message
                                .connection_point_id
                                .clone(),
                            listener_instance_id: instance_id.to_string(),
                            surface_id: "capabilities".to_string(),
                        };
                        // A query is admitted like a `forward-request`, so a
                        // captured one cannot recreate an expired offer.
                        crate::gateways::connection_points::envelope_replay::check_capability_query(message)
                            .map_err(|rejection| rejection.to_string())?;
                        let tenant_id = message
                            .context
                            .get(PEER_TENANT_CONTEXT)
                            .and_then(serde_json::Value::as_str)
                            .map(str::to_string);
                        let capabilities =
                            self.peers
                                .offer(message, binding, capabilities, tenant_id, Instant::now())?;
                        crate::gateways::connection_points::envelope_replay::admit_capability_query(message)
                            .await
                            .map_err(|rejection| rejection.to_string())?;
                        Ok(ProcessingResult::RequiresResponse {
                            response_type: MessageType::ForwardStreamDisclose.to_string(),
                            response_body: serde_json::to_value(capabilities).map_err(|error| error.to_string())?,
                        })
                    }
                }
                _ => Err("Unexpected Fabric stream message type".to_string()),
            }
        }
        .await;
        result.unwrap_or_else(|reason| ProcessingResult::Failed { reason })
    }
}

/// Why a Fabric `Open` was refused, and the code its sender is answered with.
/// A refusal without a specific code is `Unavailable`, which the sender does
/// not treat as a reason to negotiate again.
#[derive(Debug)]
pub(crate) struct OpenRefusal {
    pub code: wire::StreamErrorCode,
    reason: String,
}

impl OpenRefusal {
    pub(crate) fn new(
        code: wire::StreamErrorCode,
        reason: impl Into<String>,
    ) -> Self {
        Self { code, reason: reason.into() }
    }
}

impl From<String> for OpenRefusal {
    fn from(reason: String) -> Self {
        Self::new(wire::StreamErrorCode::Unavailable, reason)
    }
}

/// A full cap is sent as `capacity_reached`, so the sender's caller is told to
/// retry. A 1.0.0 sender cannot parse it and holds its stream until the
/// response deadline instead.
impl From<registry::RegisterError> for OpenRefusal {
    fn from(error: registry::RegisterError) -> Self {
        match error {
            registry::RegisterError::CapacityReached(reason) => {
                Self::new(wire::StreamErrorCode::CapacityReached, reason)
            }
            registry::RegisterError::Refused(reason) => reason.into(),
        }
    }
}

impl From<&str> for OpenRefusal {
    fn from(reason: &str) -> Self {
        Self::new(wire::StreamErrorCode::Unavailable, reason)
    }
}

impl std::fmt::Display for OpenRefusal {
    fn fmt(
        &self,
        f: &mut std::fmt::Formatter<'_>,
    ) -> std::fmt::Result {
        f.write_str(&self.reason)
    }
}

pub(crate) struct IncomingStream {
    receiver: registry::ReceiveLease,
    sender: registry::SendLease,
    stream_id: Uuid,
    pub binding: registry::StreamBinding,
    pub capabilities: StreamCapabilities,
    message: ReceivedMessage,
    headers: axum::http::HeaderMap,
    surface: crate::config::agent_surface::AgentSurface,
    variant: crate::config::agent_surface_variants::ForwardedVariant,
    declared_bytes: u64,
    limits: crate::config::McpHttpConfig,
    deadline: tokio::time::Instant,
    /// Answered in place of executing the request.
    rejection: Option<Box<crate::mcp::request_validation::McpRequestValidationError>>,
    /// The request the Open was admitted as; the served stream runs as it.
    scope: Arc<crate::observability::policy_audit::RequestScope>,
}

impl IncomingStream {
    pub async fn run(
        self,
        sink: Arc<dyn transport::FrameSink>,
    ) {
        let continuations = crate::mcp::continuations::config::global().map(|runtime| Arc::new(runtime.clone()));
        self.run_with_mcp_runtime(
            sink,
            crate::mcp::request_validation::runtime_policy_for(
                crate::mcp::request_validation::McpPathKind::FabricReceive,
            ),
            continuations,
        )
        .await;
    }

    pub(crate) async fn run_with_mcp_runtime(
        self,
        sink: Arc<dyn transport::FrameSink>,
        versions: crate::mcp::request_validation::McpVersionPolicy<'static>,
        continuations: Option<Arc<crate::mcp::continuations::config::ContinuationRuntime>>,
    ) {
        let stream_id = self.stream_id;
        // A peer that stops uploading, or stops acknowledging the response,
        // releases its slots after the idle timeout rather than the deadline.
        let progress_timeout = std::time::Duration::from_secs(
            self.limits
                .stream_idle_timeout_secs
                .get(),
        );
        let mut receiver = self.receiver;
        receiver.set_progress_timeout(progress_timeout);
        self.sender
            .credit()
            .set_progress_timeout(progress_timeout);
        let result = transport::run_incoming_request(
            sink.clone(),
            receiver,
            self.sender,
            stream_id,
            self.declared_bytes,
            self.limits
                .max_request_bytes
                .get(),
            self.limits
                .max_response_bytes
                .get(),
            self.deadline,
            move |body| async move {
                if let Some(rejection) = self.rejection {
                    return ProcessingResult::StreamingResponse {
                        response: rejection.into_response(),
                    };
                }
                crate::gateways::connection_points::message_processor::process_stream_forward_request(
                    &self.message,
                    crate::gateways::connection_points::message_processor::FabricStreamRequest {
                        body,
                        headers: self.headers,
                        surface: self.surface,
                        variant: self.variant,
                        capabilities: self.capabilities,
                        scope: self.scope,
                    },
                    versions,
                    continuations,
                )
                .await
            },
        )
        .await;
        if let Err(code) = result {
            tracing::warn!(?code, %stream_id, "Fabric stream receiver failed");
            let _ = tokio::time::timeout(
                std::time::Duration::from_secs(2),
                sink.send(wire::StreamFrame {
                    stream_id,
                    payload: wire::FramePayload::Error { code },
                }),
            )
            .await;
        }
    }
}

pub(crate) struct ListenerGeneration {
    runtime: Arc<StreamRuntime>,
    connection_point_id: String,
    instance_id: String,
    recipient: String,
    queued: tokio::sync::mpsc::Receiver<StreamTask>,
}

impl ListenerGeneration {
    pub async fn next_outgoing(&mut self) -> Option<StreamTask> {
        self.queued.recv().await
    }

    /// Spawns queued outgoing stream tasks onto `tasks` until `until` completes, polling `until` in place so a
    /// pending SDK pickup passed by reference is never dropped. Fails once this generation is replaced.
    pub async fn serve_outgoing_until<T>(
        &mut self,
        tasks: &mut tokio::task::JoinSet<()>,
        until: impl std::future::Future<Output = T>,
    ) -> Result<T, String> {
        let mut until = std::pin::pin!(until);
        loop {
            tokio::select! {
                task = self.next_outgoing() => {
                    tasks.spawn(task.ok_or("Fabric listener generation was replaced")?);
                    while tasks.try_join_next().is_some() {}
                }
                output = &mut until => return Ok(output),
            }
        }
    }

    pub fn stamp(
        &self,
        message: &mut ReceivedMessage,
    ) {
        message
            .context
            .insert(INSTANCE_CONTEXT.to_string(), serde_json::json!(self.instance_id));
        message
            .context
            .insert(RECIPIENT_CONTEXT.to_string(), serde_json::json!(self.recipient));
    }
}

impl Drop for ListenerGeneration {
    fn drop(&mut self) {
        self.runtime
            .registry
            .cancel_listener(&self.connection_point_id, &self.instance_id);
        self.runtime
            .peers
            .remove_listener(&self.connection_point_id, &self.instance_id);
        if let Ok(mut listeners) = self.runtime.listeners.lock()
            && listeners
                .get(&self.connection_point_id)
                .is_some_and(|listener| listener.instance_id == self.instance_id)
        {
            listeners.remove(&self.connection_point_id);
        }
    }
}

/// The MCP versions a received Fabric `Open` is admitted under. The g2g suite
/// runs a receiver on the legacy-only policy, as a gateway whose surfaces do
/// not serve modern MCP, with `AG_BDD_FABRIC_RECEIVE_LEGACY_ONLY=true`, which
/// is read only when `AG_TEST_MODE=true`.
fn fabric_receive_policy() -> crate::mcp::request_validation::McpVersionPolicy<'static> {
    static LEGACY_ONLY: OnceLock<bool> = OnceLock::new();
    let legacy_only = *LEGACY_ONLY.get_or_init(|| {
        bdd_legacy_only_receive(
            std::env::var("AG_TEST_MODE")
                .ok()
                .as_deref(),
            std::env::var("AG_BDD_FABRIC_RECEIVE_LEGACY_ONLY")
                .ok()
                .as_deref(),
        )
    });
    if legacy_only {
        crate::mcp::request_validation::LEGACY_ONLY_POLICY
    } else {
        crate::mcp::request_validation::runtime_policy_for(crate::mcp::request_validation::McpPathKind::FabricReceive)
    }
}

fn bdd_legacy_only_receive(
    test_mode: Option<&str>,
    legacy_only: Option<&str>,
) -> bool {
    test_mode == Some("true") && legacy_only == Some("true")
}

/// The running streams an access change ends.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Revocation<'change> {
    /// Every stream with the peer, opened by either side: it left active, or
    /// its record was removed.
    Peer(&'change str),
    /// Streams the peer opened here to a surface its record no longer exposes.
    PeerExposure(&'change crate::gateways::types::Gateway),
    /// Every stream the Connection Point carries: it was disabled or removed.
    ConnectionPoint(&'change str),
    /// Streams a peer opened here through the Connection Point to a surface it
    /// no longer exposes.
    ConnectionPointExposure(&'change crate::gateways::connection_points::types::GatewayConnectionPoint),
    /// Every stream these gateway records do not admit: its peer has no
    /// active Remote record, or (for a stream it opened here) that record does
    /// not expose the surface. For a change with no previous record to compare.
    PeersOutside(&'change [crate::gateways::types::Gateway]),
    /// Every stream these Connection Point records do not admit: its
    /// Connection Point has no enabled record, or (for a stream a peer opened
    /// here) that record does not expose the surface.
    ConnectionPointsOutside(&'change [crate::gateways::connection_points::types::GatewayConnectionPoint]),
}

impl<'change> Revocation<'change> {
    /// Whether this ends the stream with `binding`; `inbound` when the peer
    /// opened it here.
    pub fn covers(
        &self,
        binding: &registry::StreamBinding,
        inbound: bool,
    ) -> bool {
        match self {
            Self::Peer(peer_did) => binding.peer_did == *peer_did,
            Self::PeerExposure(peer) => {
                inbound && binding.peer_did == peer.did && !peer.exposes_surface(&binding.surface_id)
            }
            Self::ConnectionPoint(connection_point_id) => binding.connection_point_id == *connection_point_id,
            Self::ConnectionPointExposure(connection_point) => {
                inbound
                    && binding.connection_point_id == connection_point.id
                    && !connection_point_exposes(connection_point, &binding.surface_id)
            }
            Self::PeersOutside(gateways) => !gateways.iter().any(|peer| {
                peer.did == binding.peer_did
                    && peer.is_active_remote_peer()
                    && (!inbound || peer.exposes_surface(&binding.surface_id))
            }),
            Self::ConnectionPointsOutside(connection_points) => !connection_points
                .iter()
                .any(|connection_point| {
                    connection_point.id == binding.connection_point_id
                        && connection_point.enabled
                        && (!inbound || connection_point_exposes(connection_point, &binding.surface_id))
                }),
        }
    }

    /// What a write of a gateway record revokes, from `previous` to `current`
    /// (`None` when it was removed). Only an active Remote gateway has streams,
    /// and only a change that narrows its access revokes them: a widened or
    /// reordered exposure revokes nothing.
    pub fn of_gateway_change(
        previous: &'change crate::gateways::types::Gateway,
        current: Option<&'change crate::gateways::types::Gateway>,
    ) -> Option<Self> {
        use crate::gateways::types::ExposureMode;
        if !previous.is_active_remote_peer() {
            return None;
        }
        match current {
            Some(current) if current.is_active_remote_peer() && current.did == previous.did => {
                let narrowed = match (previous.exposure(), current.exposure()) {
                    (ExposureMode::None, _) | (_, ExposureMode::All) => false,
                    (ExposureMode::All, _) => true,
                    (ExposureMode::List, _) => previous
                        .exposed_channels
                        .iter()
                        .any(|surface| !current.exposes_surface(surface)),
                };
                narrowed.then_some(Self::PeerExposure(current))
            }
            _ => Some(Self::Peer(&previous.did)),
        }
    }

    /// What a write of a Connection Point revokes, from `previous` to
    /// `current` (`None` when it was removed). Only a change that narrows its
    /// exposure list (an empty list exposes every surface) revokes streams to
    /// surfaces.
    pub fn of_connection_point_change(
        previous: &'change crate::gateways::connection_points::types::GatewayConnectionPoint,
        current: Option<&'change crate::gateways::connection_points::types::GatewayConnectionPoint>,
    ) -> Option<Self> {
        if !previous.enabled {
            return None;
        }
        match current {
            Some(current) if current.enabled && current.id == previous.id => {
                let narrowed = !current
                    .exposed_channels
                    .is_empty()
                    && (previous
                        .exposed_channels
                        .is_empty()
                        || previous
                            .exposed_channels
                            .iter()
                            .any(|surface| {
                                !current
                                    .exposed_channels
                                    .contains(surface)
                            }));
                narrowed.then_some(Self::ConnectionPointExposure(current))
            }
            _ => Some(Self::ConnectionPoint(&previous.id)),
        }
    }
}

/// Whether the Connection Point's exposure list admits `surface_id`; an empty
/// list admits every surface.
fn connection_point_exposes(
    connection_point: &crate::gateways::connection_points::types::GatewayConnectionPoint,
    surface_id: &str,
) -> bool {
    connection_point
        .exposed_channels
        .is_empty()
        || connection_point
            .exposed_channels
            .iter()
            .any(|exposed| exposed == surface_id)
}

/// Ends the running streams on this node that `records` no longer admit, after
/// each burst of record changes this node did not write itself (another node's
/// writes picked up by the shared-storage refresh, or the refresh on
/// promotion). Events this subscriber missed are treated the same way. Returns
/// when the store's event channel closes.
pub(crate) async fn revoke_on_remote_changes<T, Records, Check>(
    mut events: tokio::sync::broadcast::Receiver<crate::storage::filesystem::StorageEvent<T>>,
    mut records: Records,
) where
    T: crate::storage::filesystem::StorableEntity,
    Records: FnMut() -> Check,
    Check: std::future::Future<Output = ()>,
{
    use crate::storage::filesystem::{StorageEvent, StorageEventSource};
    use tokio::sync::broadcast::error::{RecvError, TryRecvError};
    loop {
        match events.recv().await {
            Ok(
                StorageEvent::Upsert {
                    source: StorageEventSource::RemoteWrite,
                    ..
                }
                | StorageEvent::Delete {
                    source: StorageEventSource::RemoteWrite,
                    ..
                },
            ) => {}
            Ok(_) => continue,
            Err(RecvError::Lagged(skipped)) => {
                tracing::warn!(
                    skipped,
                    "Fabric stream revocation missed record changes; checking every running stream"
                );
            }
            Err(RecvError::Closed) => return,
        }
        // One refresh emits an event per changed record: check once for all.
        while let Ok(_) | Err(TryRecvError::Lagged(_)) = events.try_recv() {}
        records().await;
    }
}

/// Ends the running streams `revocation` covers on this node, the way a
/// replaced listener ends its streams: each side is told `unavailable`.
pub(crate) fn revoke(revocation: Revocation<'_>) {
    if let Ok(runtime) = global() {
        runtime
            .registry
            .revoke(|binding, inbound| revocation.covers(binding, inbound));
    }
}

pub(crate) fn global() -> Result<&'static Arc<StreamRuntime>, String> {
    static RUNTIME: OnceLock<Result<Arc<StreamRuntime>, String>> = OnceLock::new();
    RUNTIME
        .get_or_init(StreamRuntime::new)
        .as_ref()
        .map_err(Clone::clone)
}

/// The MCP HTTP policy a framed stream Open to `surface` is admitted under, with `limits`: the
/// caller's browser `Origin` must be the surface's Access Point URL, in its allowlist or in its
/// `browser_origins`.
fn open_http_policy(
    surface: &crate::config::agent_surface::AgentSurface,
    limits: &crate::config::McpHttpConfig,
) -> Result<crate::mcp::modern_http::EndpointHttpPolicy, String> {
    crate::mcp::modern_http::EndpointHttpPolicy::framed_fabric_receive(
        surface,
        Some(limits),
        crate::mcp::request_validation::runtime_policy_for(crate::mcp::request_validation::McpPathKind::FabricReceive),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gateways::connection_points::messages::MessageMetadata;

    fn origin_headers(origin: &str) -> axum::http::HeaderMap {
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(axum::http::header::ORIGIN, origin.parse().unwrap());
        headers
    }

    fn browser_origin_surface() -> crate::config::agent_surface::AgentSurface {
        serde_json::from_value(serde_json::json!({
            "surface_id": "surface-1", "name": "surface-1",
            "access_point": { "listen_address": "https://gateway.example", "route": "/mcp", "protocol": "mcp" },
            "target": { "endpoint": "https://agent.example" },
            "browser_origins": ["https://chat.example.com"],
        }))
        .unwrap()
    }

    #[test]
    fn a_framed_open_admits_a_browser_origin_of_the_surface_and_refuses_another() {
        let policy = open_http_policy(&browser_origin_surface(), &crate::config::McpHttpConfig::default()).unwrap();
        assert_eq!(policy.validate_headers(&origin_headers("https://chat.example.com")), Ok(()));
        assert_eq!(
            policy
                .validate_headers(&origin_headers("https://other.example.com"))
                .map_err(|error| error.status),
            Err(axum::http::StatusCode::FORBIDDEN)
        );
    }

    #[tokio::test]
    async fn incoming_open_uses_current_peer_offer_and_surface() {
        use crate::gateways::connection_points::types::{ConnectionPointType, GatewayConnectionPoint};
        use crate::gateways::types::{Gateway, GatewayType};
        use crate::mcp::request_validation::{McpPathKind, runtime_policy_for};
        use crate::surfaces::{AgentSurfaceStore, FileSystemAgentSurfaceStore};
        use serde_json::json;

        if std::env::var_os("ATG_FABRIC_STREAM_ADMISSION_CHILD").is_none() {
            let test_name = std::thread::current()
                .name()
                .unwrap()
                .to_string();
            let output = tokio::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", &test_name, "--nocapture"])
                .env("ATG_FABRIC_STREAM_ADMISSION_CHILD", "1")
                .env("RUST_MIN_STACK", "8388608")
                .kill_on_drop(true)
                .output()
                .await
                .unwrap();
            assert!(
                output.status.success(),
                "isolated Open admission failed:\n{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }
        // Fabric receive resolves the sender under the parent of the surface
        // store, so surfaces and paired peers share one storage root.
        let directory = tempfile::tempdir().unwrap();
        let surfaces_path = directory
            .path()
            .join("surfaces");
        let store = FileSystemAgentSurfaceStore::new(surfaces_path.clone())
            .await
            .unwrap();
        let surface: crate::config::agent_surface::AgentSurface = serde_json::from_value(json!({
            "surface_id": "surface", "name": "Surface",
            "access_point": {"listen_address": "https://gateway.example", "route": "/mcp", "protocol": "mcp"},
            "target": {"endpoint": "https://target.example/mcp"},
            "variants": [
                {"id": "variant", "alias": "candidate", "name": "Candidate", "overrides": {
                    "target": {"endpoint": "https://candidate.example/mcp"}
                }},
                {"id": "disabled", "alias": "disabled", "name": "Disabled", "enabled": false}
            ]
        }))
        .unwrap();
        store
            .save(&surface)
            .await
            .unwrap();
        let mut connection = GatewayConnectionPoint::new(
            "gateway".into(),
            "mediator".into(),
            "did:example:local".into(),
            "Connection".into(),
            String::new(),
            "oob".into(),
            String::new(),
            json!({}),
            None,
            ConnectionPointType::User,
            String::new(),
        );
        connection.id = "cp".into();
        let mut peer = Gateway::new("Peer".into(), String::new(), "did:example:peer".into(), GatewayType::Remote);
        peer.exposure_mode = Some(crate::gateways::types::ExposureMode::All);
        let mut paired = peer.clone();
        paired.issuer_did = Some("did:example:peer-gateway".into());
        let _paired_dir =
            crate::gateways::test_helpers::install_listener_manager_with_peers(directory.path(), &[paired]).await;
        let capabilities = StreamCapabilities::local(true, true);
        let runtime = Arc::new(StreamRuntime {
            registry: ReceiveRegistry::new(RegistryLimits {
                max_streams: 4,
                max_peer_streams: 4,
                max_surface_streams: 4,
                max_peer_listens: 2,
                max_surface_listens: 2,
            })
            .unwrap(),
            peers: PeerCapabilities::new(capabilities.clone()),
            local_capabilities: capabilities.clone(),
            listeners: Mutex::new(HashMap::new()),
        });
        let listener = runtime
            .listener(
                connection.id.clone(),
                connection
                    .connection_point_did
                    .clone(),
            )
            .unwrap();
        let nonce = Uuid::new_v4();
        let mut offer = ReceivedMessage::new(
            connection.id.clone(),
            peer.id.clone(),
            MessageType::ForwardStreamQuery.to_string(),
            nonce.to_string(),
            Some(nonce.to_string()),
            Some(peer.did.clone()),
            vec![
                connection
                    .connection_point_did
                    .clone(),
            ],
            None,
            Some(crate::gateways::connection_points::envelope_replay::now_secs() + 60),
            serde_json::to_value(CapabilityMessage { nonce, capabilities }).unwrap(),
            MessageMetadata {
                authenticated: true,
                encrypted: true,
                from_key: None,
                extra: json!(null),
            },
        );
        listener.stamp(&mut offer);
        assert!(matches!(
            runtime
                .process(&offer, &MessageType::ForwardStreamQuery)
                .await,
            ProcessingResult::RequiresResponse { .. }
        ));
        let stream_id = Uuid::new_v4();
        let request = wire::OpenRequest {
            capability_nonce: nonce,
            channel_id: surface.surface_id.clone(),
            variant_alias: None,
            path: "/mcp".into(),
            headers: std::collections::BTreeMap::from([
                ("mcp-protocol-version".into(), vec![crate::mcp::MCP_MODERN_VERSION.into()]),
                ("mcp-method".into(), vec!["tools/list".into()]),
                ("x-repeated".into(), vec!["first".into(), "second".into()]),
            ]),
            body_bytes: 0,
            response_window_bytes: wire::MAX_CHUNK_BYTES as u32,
            deadline_ms: u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap() + 30_000,
            trace_id: Uuid::new_v4(),
        };
        let mut message = ReceivedMessage::new(
            connection.id.clone(),
            peer.id.clone(),
            MessageType::ForwardStreamFrame.to_string(),
            Uuid::new_v4().to_string(),
            Some(stream_id.to_string()),
            Some(peer.did.clone()),
            vec![
                connection
                    .connection_point_did
                    .clone(),
            ],
            None,
            Some(crate::gateways::connection_points::envelope_replay::now_secs() + 60),
            serde_json::to_value(wire::StreamFrame {
                stream_id,
                payload: wire::FramePayload::Open { request },
            })
            .unwrap(),
            MessageMetadata {
                authenticated: true,
                encrypted: true,
                from_key: None,
                extra: json!(null),
            },
        )
        .with_context("agent_surface_storage_path", json!(surfaces_path))
        .with_context(
            crate::gateways::connection_points::message_processor::CONNECTION_POINT_DID_CONTEXT_KEY,
            json!(connection.connection_point_did),
        );
        listener.stamp(&mut message);
        assert!(runtime_policy_for(McpPathKind::FabricReceive).supports_modern(crate::mcp::MCP_MODERN_VERSION));
        let versions = crate::mcp::request_validation::MODERN_CAPABLE_POLICY;
        let incoming = runtime
            .prepare_incoming_with_versions(&message, &connection, &peer, versions)
            .await
            .unwrap();
        assert_eq!(incoming.surface.surface_id, surface.surface_id);
        assert_eq!(incoming.variant.recorded, "_base_", "no alias and no default: the base serves");
        assert_eq!(
            incoming
                .surface
                .target
                .endpoint,
            surface.target.endpoint
        );
        assert_eq!(
            incoming
                .headers
                .get_all("x-repeated")
                .iter()
                .count(),
            2
        );
        assert_eq!(incoming.message.message_body["headers"]["x-repeated"], json!(["first", "second"]));
        assert_eq!(incoming.binding.peer_did, peer.did);
        assert_eq!(incoming.binding.recipient_did, connection.connection_point_did);
        assert!(
            runtime
                .prepare_incoming_with_versions(&message, &connection, &peer, versions)
                .await
                .is_err()
        );
        drop(incoming);
        assert!(
            runtime
                .prepare_incoming_with_versions(&message, &connection, &peer, versions)
                .await
                .is_err()
        );
        let fresh_message = || {
            let mut next = message.clone();
            let id = Uuid::new_v4();
            // Each Open is its own envelope; receive refuses a replayed message id.
            next.didcomm_message_id = Uuid::new_v4().to_string();
            next.didcomm_thid = Some(id.to_string());
            next.message_body["stream_id"] = json!(id);
            next
        };
        let mut variant_message = fresh_message();
        variant_message.message_body["payload"]["request"]["variant_alias"] = json!("candidate");
        let variant = runtime
            .prepare_incoming_with_versions(&variant_message, &connection, &peer, versions)
            .await
            .unwrap();
        assert_eq!(
            variant
                .surface
                .target
                .endpoint,
            "https://candidate.example/mcp"
        );
        assert_eq!(variant.message.message_body["virtual_channel_alias"], "candidate");
        assert_eq!(
            variant.variant,
            crate::config::agent_surface_variants::ForwardedVariant {
                id: Some("variant".into()),
                recorded: "candidate".into(),
            },
            "a stream whose target pins $candidate records candidate"
        );
        assert_eq!(
            variant
                .surface
                .access_point
                .route,
            surface.access_point.route
        );
        let mut replaced = surface.clone();
        replaced.variants[0]
            .overrides
            .target
            .as_mut()
            .unwrap()
            .endpoint = Some("https://reloaded.example/mcp".into());
        store
            .save(&replaced)
            .await
            .unwrap();
        assert_eq!(
            variant
                .surface
                .target
                .endpoint,
            "https://candidate.example/mcp"
        );
        drop(variant);
        store
            .save(&surface)
            .await
            .unwrap();

        for rejected in [
            "connection-disabled",
            "connection-exposure",
            "peer-disabled",
            "peer-local",
            "peer-exposure",
            "peer-exposure-none",
            "peer-did",
            "missing-offer",
            "past-deadline",
            "body-limit",
            "window-limit",
            "missing-surface",
            "missing-variant",
            "disabled-variant",
        ] {
            let valid = fresh_message();
            let mut invalid = valid.clone();
            let mut invalid_connection = connection.clone();
            let mut invalid_peer = peer.clone();
            let request = &mut invalid.message_body["payload"]["request"];
            match rejected {
                "connection-disabled" => invalid_connection.enabled = false,
                "connection-exposure" => invalid_connection.exposed_channels = vec!["other".into()],
                "peer-disabled" => invalid_peer.status = crate::gateways::types::GatewayStatus::Disabled,
                "peer-local" => invalid_peer.gateway_type = GatewayType::SelfGateway,
                "peer-exposure" => {
                    invalid_peer.exposure_mode = Some(crate::gateways::types::ExposureMode::List);
                    invalid_peer.exposed_channels = vec!["other".into()];
                }
                "peer-exposure-none" => invalid_peer.exposure_mode = Some(crate::gateways::types::ExposureMode::None),
                "peer-did" => invalid_peer.did = "did:example:other".into(),
                "missing-offer" => request["capability_nonce"] = json!(Uuid::new_v4()),
                "past-deadline" => request["deadline_ms"] = json!(1),
                "body-limit" => request["body_bytes"] = json!(1024 * 1024 + 1),
                "window-limit" => request["response_window_bytes"] = json!(wire::MAX_WINDOW_BYTES + 1),
                "missing-surface" => request["channel_id"] = json!("missing"),
                "missing-variant" => request["variant_alias"] = json!("missing"),
                "disabled-variant" => request["variant_alias"] = json!("disabled"),
                _ => unreachable!(),
            }
            let (refusal, records) = crate::audit::producer::capture(runtime.prepare_incoming_with_versions(
                &invalid,
                &invalid_connection,
                &invalid_peer,
                versions,
            ))
            .await;
            let refusal = refusal
                .err()
                .unwrap_or_else(|| panic!("{rejected} was admitted"));
            let routing_refusals: Vec<_> = records
                .iter()
                .filter_map(|record| match &record.event {
                    crate::delegation_vault::audit::DelegationAuditAction::RequestRejected {
                        reason,
                        http_status,
                        requested_variant,
                        ..
                    } => Some((*reason, *http_status, requested_variant.clone(), record.via_fabric)),
                    _ => None,
                })
                .collect();
            use crate::audit::request_events::RejectionReason;
            let expected_records = match rejected {
                "missing-variant" => vec![(RejectionReason::UnknownVariant, None, Some("missing".to_string()), true)],
                "disabled-variant" => vec![(RejectionReason::VariantDisabled, None, None, true)],
                _ => vec![],
            };
            assert_eq!(routing_refusals, expected_records, "{rejected}: recorded refusal");
            assert!(
                records
                    .iter()
                    .all(|record| record.request_id.is_some()),
                "{rejected}: an Open refusal records under the Open's request: {records:?}"
            );
            // Only a missing offer asks the sender to negotiate again.
            let expected = if rejected == "missing-offer" {
                wire::StreamErrorCode::StaleOffer
            } else {
                wire::StreamErrorCode::Unavailable
            };
            assert_eq!(refusal.code, expected, "{rejected}");
            drop(
                runtime
                    .prepare_incoming_with_versions(&valid, &connection, &peer, versions)
                    .await
                    .unwrap_or_else(|error| panic!("{rejected} consumed admission state: {error}")),
            );
        }
        let mut dangling = surface.clone();
        dangling.variants.clear();
        dangling.default_variant_id = Some("removed".into());
        store
            .save(&dangling)
            .await
            .unwrap();
        let (refusal, records) = crate::audit::producer::capture(runtime.prepare_incoming_with_versions(
            &fresh_message(),
            &connection,
            &peer,
            versions,
        ))
        .await;
        assert_eq!(
            refusal
                .err()
                .expect("a dangling default variant is refused")
                .code,
            wire::StreamErrorCode::Unavailable
        );
        assert!(
            records
                .iter()
                .any(|record| matches!(
                    record.event,
                    crate::delegation_vault::audit::DelegationAuditAction::RequestRejected {
                        reason: crate::audit::request_events::RejectionReason::MisconfiguredDefault,
                        http_status: None,
                        ..
                    }
                )),
            "{records:?}"
        );
        store
            .save(&surface)
            .await
            .unwrap();
        // An Open envelope is admitted like a forward-request: without a valid
        // expiry it is refused, and the refusal consumes no admission state.
        let now_secs = crate::gateways::connection_points::envelope_replay::now_secs();
        for expires_time in [None, Some(now_secs - 1), Some(now_secs + 7200)] {
            let valid = fresh_message();
            let mut invalid = valid.clone();
            invalid.expires_time = expires_time;
            let refusal = runtime
                .prepare_incoming_with_versions(&invalid, &connection, &peer, versions)
                .await
                .err()
                .unwrap_or_else(|| panic!("an Open expiring at {expires_time:?} was admitted"));
            assert_eq!(refusal.code, wire::StreamErrorCode::Unavailable, "{expires_time:?}");
            drop(
                runtime
                    .prepare_incoming_with_versions(&valid, &connection, &peer, versions)
                    .await
                    .unwrap_or_else(|error| panic!("{expires_time:?} consumed admission state: {error}")),
            );
        }
        // A deadline beyond this endpoint's lifetime (a peer with a longer
        // lifetime, or a clock ahead of this one) is bounded, not refused.
        let mut long = fresh_message();
        long.message_body["payload"]["request"]["deadline_ms"] = json!(u64::MAX);
        let bounded = runtime
            .prepare_incoming_with_versions(&long, &connection, &peer, versions)
            .await
            .expect("a deadline beyond the lifetime is bounded");
        let lifetime_ms = surface
            .mcp_http
            .clone()
            .unwrap_or_default()
            .stream_max_lifetime_secs
            .get()
            * 1000;
        let now_ms = u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap();
        let forwarded_deadline = bounded.message.message_body["deadline_ms"]
            .as_u64()
            .unwrap();
        assert!(forwarded_deadline <= now_ms + lifetime_ms, "{forwarded_deadline} exceeds the lifetime");
        assert!(forwarded_deadline + 60_000 > now_ms + lifetime_ms, "the lifetime bound, not a shorter one");
        drop(bounded);
        // A receiver that does not serve modern MCP is named as such, so the
        // sender can answer as a legacy endpoint would.
        assert_eq!(
            runtime
                .prepare_incoming_with_versions(
                    &fresh_message(),
                    &connection,
                    &peer,
                    crate::mcp::request_validation::LEGACY_ONLY_POLICY,
                )
                .await
                .err()
                .expect("a legacy-only receiver refuses modern streams")
                .code,
            wire::StreamErrorCode::LegacyOnly
        );
        // Listens have their own budget: a peer holding all of its listens
        // still opens request streams, and an Open past a full cap is refused.
        let listen_message = || {
            let mut next = fresh_message();
            next.message_body["payload"]["request"]["headers"]["mcp-method"] = json!(["subscriptions/listen"]);
            next
        };
        let mut held = Vec::new();
        for _ in 0..2 {
            held.push(
                runtime
                    .prepare_incoming_with_versions(&listen_message(), &connection, &peer, versions)
                    .await
                    .expect("a listen within the peer's listen budget"),
            );
        }
        let listen_refusal = runtime
            .prepare_incoming_with_versions(&listen_message(), &connection, &peer, versions)
            .await
            .err()
            .expect("a listen past the peer's listen budget");
        assert_eq!(listen_refusal.code, wire::StreamErrorCode::CapacityReached);
        assert_eq!(listen_refusal.to_string(), "Fabric stream concurrency limit reached");
        held.push(
            runtime
                .prepare_incoming_with_versions(&fresh_message(), &connection, &peer, versions)
                .await
                .expect("a request stream while the peer holds all of its listens"),
        );
        let refusal = loop {
            match runtime
                .prepare_incoming_with_versions(&fresh_message(), &connection, &peer, versions)
                .await
            {
                Ok(incoming) => held.push(incoming),
                Err(refusal) => break refusal,
            }
        };
        assert_eq!(refusal.code, wire::StreamErrorCode::CapacityReached, "{refusal}");
        assert_eq!(refusal.to_string(), "Fabric stream concurrency limit reached");
        drop(held);
        drop(
            runtime
                .prepare_incoming_with_versions(&listen_message(), &connection, &peer, versions)
                .await
                .expect("a listen once the held streams end"),
        );
        for change in ["disabled", "other-protocol", "empty-variant-catalog"] {
            let mut changed = surface.clone();
            match change {
                "disabled" => changed.status = crate::config::agent_surface::SurfaceStatus::Disabled,
                "other-protocol" => changed.access_point.protocol = serde_json::from_value(json!("a2a")).unwrap(),
                "empty-variant-catalog" => changed.variants.clear(),
                _ => unreachable!(),
            }
            store
                .save(&changed)
                .await
                .unwrap();
            let mut pending = fresh_message();
            if change == "empty-variant-catalog" {
                pending.message_body["payload"]["request"]["variant_alias"] = json!("candidate");
            }
            let refusal = runtime
                .prepare_incoming_with_versions(&pending, &connection, &peer, versions)
                .await
                .err()
                .unwrap_or_else(|| panic!("{change} was admitted"));
            assert_eq!(refusal.code, wire::StreamErrorCode::Unavailable, "{change}");
            store
                .save(&surface)
                .await
                .unwrap();
            drop(
                runtime
                    .prepare_incoming_with_versions(&pending, &connection, &peer, versions)
                    .await
                    .unwrap(),
            );
        }
        // A tenant-owned peer reaches its own tenant's and appliance-wide
        // surfaces, never another tenant's, even in `all` mode.
        let mut tenant_surface = surface.clone();
        tenant_surface.tenant_id = Some("tenant-a".into());
        store
            .save(&tenant_surface)
            .await
            .unwrap();
        for (peer_tenant, admitted) in [(None, true), (Some("tenant-a"), true), (Some("tenant-b"), false)] {
            let mut tenant_peer = peer.clone();
            tenant_peer.tenant_id = peer_tenant.map(str::to_string);
            let result = runtime
                .prepare_incoming_with_versions(&fresh_message(), &connection, &tenant_peer, versions)
                .await;
            assert_eq!(result.is_ok(), admitted, "peer tenant {peer_tenant:?}");
        }
        // A peer that may not reach the surface is refused before its alias is
        // resolved, so it records and logs nothing on the surface's tenant.
        for (peer_tenant, message, recorded, warnings) in [
            (Some("tenant-b"), "Fabric stream peer or route is unavailable", vec![], 0),
            (
                Some("tenant-a"),
                "Fabric stream variant is unavailable",
                vec![crate::audit::request_events::RejectionReason::UnknownVariant],
                1,
            ),
        ] {
            let mut tenant_peer = peer.clone();
            tenant_peer.tenant_id = peer_tenant.map(str::to_string);
            let mut unknown = fresh_message();
            unknown.message_body["payload"]["request"]["variant_alias"] = json!("missing");
            let logs = crate::component_tests::helpers::formatted_logs::FormattedLogs::capture();
            let (result, records) = crate::audit::producer::capture(runtime.prepare_incoming_with_versions(
                &unknown,
                &connection,
                &tenant_peer,
                versions,
            ))
            .await;
            let refusal = result
                .err()
                .unwrap_or_else(|| panic!("peer tenant {peer_tenant:?}: an unknown alias was admitted"));
            assert_eq!(refusal.code, wire::StreamErrorCode::Unavailable, "peer tenant {peer_tenant:?}");
            assert_eq!(refusal.to_string(), message, "peer tenant {peer_tenant:?}");
            let reasons: Vec<_> = records
                .iter()
                .filter_map(|record| match &record.event {
                    crate::delegation_vault::audit::DelegationAuditAction::RequestRejected { reason, .. } => {
                        Some(*reason)
                    }
                    _ => None,
                })
                .collect();
            assert_eq!(reasons, recorded, "peer tenant {peer_tenant:?}: {records:?}");
            let text = logs.text();
            let refusal_lines: Vec<&str> = text
                .lines()
                .filter(|line| line.contains("Surface variant cannot be resolved"))
                .collect();
            assert_eq!(refusal_lines.len(), warnings, "peer tenant {peer_tenant:?}: {text}");
            for line in refusal_lines {
                assert!(line.contains("WARN"), "{line}");
                assert!(
                    line.contains("[CHANNEL:surface] Surface variant cannot be resolved"),
                    "the dashboard's log filter keys on the channel prefix: {line}"
                );
                assert!(line.contains("UnknownVariant"), "{line}");
            }
        }
        store
            .save(&surface)
            .await
            .unwrap();
        let mut tenant_peer = peer.clone();
        tenant_peer.tenant_id = Some("tenant-b".into());
        drop(
            runtime
                .prepare_incoming_with_versions(&fresh_message(), &connection, &tenant_peer, versions)
                .await
                .expect("a tenant-owned peer reaches an appliance-wide surface"),
        );
        struct RecordingSink(tokio::sync::mpsc::Sender<wire::StreamFrame>);
        #[async_trait::async_trait]
        impl transport::FrameSink for RecordingSink {
            async fn send(
                &self,
                frame: wire::StreamFrame,
            ) -> Result<(), wire::StreamErrorCode> {
                self.0
                    .send(frame)
                    .await
                    .map_err(|_| wire::StreamErrorCode::Unavailable)
            }
        }
        let target_result = json!({"jsonrpc": "2.0", "id": "framed-request", "result": {
            "resultType": "complete", "tools": [], "ttlMs": 0, "cacheScope": "private",
            "_meta": {"com.example/preserved": [true, null]}
        }});
        let target = crate::component_tests::helpers::MockServer::start_with_response(target_result.to_string()).await;
        let mut routed = surface.clone();
        routed.variants[0]
            .overrides
            .target
            .as_mut()
            .unwrap()
            .endpoint = Some(format!("http://{}", target.addr));
        store
            .save(&routed)
            .await
            .unwrap();
        for case in
            ["valid", "missing-capabilities", "duplicate-method", "empty", "untrusted-origin", "legacy-receiver"]
        {
            let mut body = json!({"jsonrpc": "2.0", "id": "framed-request", "method": "tools/list", "params": {"_meta": {
                "io.modelcontextprotocol/protocolVersion": crate::mcp::MCP_MODERN_VERSION,
                "io.modelcontextprotocol/clientCapabilities": {}
            }}});
            if case == "missing-capabilities" {
                body["params"]["_meta"]
                    .as_object_mut()
                    .unwrap()
                    .remove("io.modelcontextprotocol/clientCapabilities");
            }
            let bytes = if case == "empty" {
                bytes::Bytes::new()
            } else {
                serde_json::to_vec(&body)
                    .unwrap()
                    .into()
            };
            let mut upload = fresh_message();
            let request = &mut upload.message_body["payload"]["request"];
            request["variant_alias"] = json!("candidate");
            request["body_bytes"] = json!(bytes.len());
            request["headers"]["content-type"] = json!(["application/json"]);
            request["headers"]["accept"] = json!(["application/json, text/event-stream"]);
            request["headers"]["mcp-session-id"] = json!(["must-not-reach-target"]);
            if case == "duplicate-method" {
                request["headers"]["mcp-method"] = json!(["tools/list", "tools/list"]);
            }
            // Refused like a direct endpoint refuses it, not by dropping the
            // stream and leaving the sender to time out.
            if case == "untrusted-origin" {
                request["headers"]["origin"] = json!(["https://untrusted.example"]);
            }
            let incoming = runtime
                .prepare_incoming_with_versions(&upload, &connection, &peer, versions)
                .await
                .unwrap();
            let id = incoming.stream_id;
            let mut sequence = 0;
            let mut offset = 0;
            for chunk in bytes.chunks(64) {
                let mut data = upload.clone();
                data.message_body = serde_json::to_value(wire::StreamFrame {
                    stream_id: id,
                    payload: wire::FramePayload::RequestData {
                        sequence,
                        offset,
                        data: wire::encode_chunk(chunk).unwrap(),
                    },
                })
                .unwrap();
                assert!(matches!(
                    runtime
                        .process(&data, &MessageType::ForwardStreamFrame)
                        .await,
                    ProcessingResult::ProcessedNoResponse
                ));
                sequence += 1;
                offset += chunk.len() as u64;
            }
            let mut end = upload.clone();
            end.message_body = serde_json::to_value(wire::StreamFrame {
                stream_id: id,
                payload: wire::FramePayload::RequestEnd {
                    next_sequence: sequence,
                    body_bytes: offset,
                },
            })
            .unwrap();
            assert!(matches!(
                runtime
                    .process(&end, &MessageType::ForwardStreamFrame)
                    .await,
                ProcessingResult::ProcessedNoResponse
            ));
            let (frames_tx, mut frames_rx) = tokio::sync::mpsc::channel(16);
            let receiver_versions = if case == "legacy-receiver" {
                crate::mcp::request_validation::LEGACY_ONLY_POLICY
            } else {
                versions
            };
            let admitted_in = Arc::clone(&incoming.scope);
            let run =
                Box::pin(incoming.run_with_mcp_runtime(Arc::new(RecordingSink(frames_tx)), receiver_versions, None));
            let consume = async {
                let mut status = None;
                let mut response_bytes = Vec::new();
                let mut response_sequence = 0;
                let mut finished = false;
                while let Some(frame) = frames_rx.recv().await {
                    let control = match frame.payload {
                        wire::FramePayload::Credit {
                            direction: wire::StreamDirection::Request,
                            ..
                        } => None,
                        wire::FramePayload::Start { status: value, headers } => {
                            assert!(
                                status
                                    .replace(value)
                                    .is_none()
                            );
                            assert!(!headers.contains_key("mcp-session-id"));
                            None
                        }
                        wire::FramePayload::Data { sequence, offset, data } => {
                            assert_eq!(sequence, response_sequence);
                            assert_eq!(offset, response_bytes.len() as u64);
                            response_bytes.extend_from_slice(&wire::decode_chunk(&data).unwrap());
                            response_sequence += 1;
                            Some(wire::FramePayload::Credit {
                                direction: wire::StreamDirection::Response,
                                next_sequence: response_sequence,
                                consumed_bytes: response_bytes.len() as u64,
                            })
                        }
                        wire::FramePayload::End { next_sequence, body_bytes } => {
                            assert_eq!(next_sequence, response_sequence);
                            assert_eq!(body_bytes, response_bytes.len() as u64);
                            finished = true;
                            Some(wire::FramePayload::EndAck { next_sequence, body_bytes })
                        }
                        other => panic!("unexpected receiver frame for {case}: {other:?}"),
                    };
                    if let Some(payload) = control {
                        let mut acknowledged = upload.clone();
                        acknowledged.message_body =
                            serde_json::to_value(wire::StreamFrame { stream_id: id, payload }).unwrap();
                        assert!(matches!(
                            runtime
                                .process(&acknowledged, &MessageType::ForwardStreamFrame)
                                .await,
                            ProcessingResult::ProcessedNoResponse
                        ));
                    }
                }
                assert!(finished, "{case}");
                (status.unwrap(), serde_json::from_slice::<serde_json::Value>(&response_bytes).unwrap())
            };
            let (_, (status, received)) =
                tokio::time::timeout(std::time::Duration::from_secs(10), async { tokio::join!(run, consume) })
                    .await
                    .expect("framed receiver execution timed out");
            if case == "valid" {
                assert_eq!(status, 200, "{received}");
                assert_eq!(received, target_result);
                let served_variant = crate::observability::policy_audit::in_request(admitted_in, async {
                    crate::observability::policy_audit::current_request_variant()
                })
                .await;
                assert_eq!(
                    served_variant.as_deref(),
                    Some("candidate"),
                    "the served stream runs as the request its Open was admitted in"
                );
                let request = target
                    .last_request_rx
                    .borrow()
                    .clone()
                    .unwrap();
                assert!(
                    !request
                        .headers
                        .contains_key("mcp-session-id")
                );
                assert_eq!(serde_json::from_str::<serde_json::Value>(&request.body).unwrap()["method"], "tools/list");
            } else {
                let (expected_status, expected) = match case {
                    "missing-capabilities" => (400, -32602),
                    "duplicate-method" => (400, -32020),
                    "empty" => (400, -32700),
                    "untrusted-origin" => (403, -32600),
                    "legacy-receiver" => (400, -32022),
                    _ => unreachable!(),
                };
                assert_eq!(status, expected_status, "{case}: {received}");
                assert_eq!(received["error"]["code"], expected, "{case}");
                if case == "empty" || case == "untrusted-origin" {
                    assert!(received.get("id").is_none());
                } else {
                    assert_eq!(received["id"], "framed-request");
                }
            }
            assert_eq!(
                target
                    .request_count
                    .load(std::sync::atomic::Ordering::SeqCst),
                1,
                "{case}"
            );
        }
        use futures::StreamExt;
        let release = Arc::new(tokio::sync::Notify::new());
        let (outcomes_tx, mut outcomes_rx) = tokio::sync::mpsc::channel(2);
        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap();
        let upstream_address = tcp.local_addr().unwrap();
        let final_message = target_result.clone();
        let upstream = axum::Router::new().fallback(axum::routing::post({
            let release = release.clone();
            move |request: axum::extract::Request| {
                let release = release.clone();
                let outcomes = outcomes_tx.clone();
                let final_message = final_message.clone();
                async move {
                    assert!(
                        !request
                            .headers()
                            .contains_key("mcp-session-id")
                    );
                    let progress = bytes::Bytes::from(format!(
                        "data: {}\r\n\r\n",
                        json!({
                            "jsonrpc": "2.0", "method": "notifications/progress", "params": {
                                "progressToken": "framed-progress", "progress": 1,
                                "_meta": {"com.example/preserved": [true, null]}
                            }
                        })
                    ));
                    let source = futures::stream::once(async { Ok::<_, std::io::Error>(progress) }).chain(
                        futures::stream::once(async move {
                            release.notified().await;
                            Ok(bytes::Bytes::from(format!("data: {final_message}\n\n")))
                        }),
                    );
                    let response = axum::response::Response::builder()
                        .header("content-type", "text/event-stream")
                        .body(axum::body::Body::from_stream(source))
                        .unwrap();
                    crate::mcp::modern_sse::observe_response(response, move |outcome| {
                        let _ = outcomes.try_send(outcome);
                    })
                }
            }
        }));
        let mut servers = tokio::task::JoinSet::new();
        servers.spawn(async move {
            axum::serve(tcp, upstream)
                .await
                .unwrap();
        });
        routed.variants[0]
            .overrides
            .target
            .as_mut()
            .unwrap()
            .endpoint = Some(format!("http://{upstream_address}"));
        store
            .save(&routed)
            .await
            .unwrap();
        for finish in [true, false] {
            let body = json!({"jsonrpc": "2.0", "id": "framed-request", "method": "tools/list", "params": {"_meta": {
                "io.modelcontextprotocol/protocolVersion": crate::mcp::MCP_MODERN_VERSION,
                "io.modelcontextprotocol/clientCapabilities": {}, "progressToken": "framed-progress"
            }}});
            let bytes = serde_json::to_vec(&body).unwrap();
            let mut upload = fresh_message();
            let request = &mut upload.message_body["payload"]["request"];
            request["variant_alias"] = json!("candidate");
            request["body_bytes"] = json!(bytes.len());
            request["headers"]["content-type"] = json!(["application/json"]);
            request["headers"]["accept"] = json!(["application/json, text/event-stream"]);
            request["headers"]["mcp-session-id"] = json!(["must-not-reach-target"]);
            let incoming = runtime
                .prepare_incoming_with_versions(&upload, &connection, &peer, versions)
                .await
                .unwrap();
            let id = incoming.stream_id;
            for payload in [
                wire::FramePayload::RequestData {
                    sequence: 0,
                    offset: 0,
                    data: wire::encode_chunk(&bytes).unwrap(),
                },
                wire::FramePayload::RequestEnd {
                    next_sequence: 1,
                    body_bytes: bytes.len() as u64,
                },
            ] {
                let mut frame = upload.clone();
                frame.message_body = serde_json::to_value(wire::StreamFrame { stream_id: id, payload }).unwrap();
                assert!(matches!(
                    runtime
                        .process(&frame, &MessageType::ForwardStreamFrame)
                        .await,
                    ProcessingResult::ProcessedNoResponse
                ));
            }
            let (frames_tx, mut frames_rx) = tokio::sync::mpsc::channel(16);
            let run = Box::pin(incoming.run_with_mcp_runtime(Arc::new(RecordingSink(frames_tx)), versions, None));
            let consume = async {
                let mut response_bytes = Vec::new();
                let mut saw_progress = false;
                let mut completed = false;
                let mut cancelled = false;
                while let Some(frame) = frames_rx.recv().await {
                    let control = match frame.payload {
                        wire::FramePayload::Credit {
                            direction: wire::StreamDirection::Request,
                            ..
                        } => None,
                        wire::FramePayload::Start { status, headers } => {
                            assert_eq!(status, 200);
                            assert_eq!(headers["content-type"], vec!["text/event-stream"]);
                            None
                        }
                        wire::FramePayload::Data { sequence, offset, data } => {
                            assert_eq!(offset, response_bytes.len() as u64);
                            response_bytes.extend_from_slice(&wire::decode_chunk(&data).unwrap());
                            if !saw_progress {
                                let source = futures::stream::iter([Ok::<_, std::io::Error>(bytes::Bytes::from(
                                    response_bytes.clone(),
                                ))]);
                                let events = crate::mcp::modern_sse::decode_events(
                                    source,
                                    crate::mcp::modern_sse::SseLimits::from(&crate::config::McpHttpConfig::default()),
                                );
                                let mut events = Box::pin(events);
                                if let Some(event) = events.next().await {
                                    let progress: serde_json::Value =
                                        serde_json::from_str(&event.unwrap().data).unwrap();
                                    assert_eq!(progress["method"], "notifications/progress");
                                    assert_eq!(
                                        progress["params"]["_meta"]["com.example/preserved"],
                                        json!([true, null])
                                    );
                                    assert!(
                                        outcomes_rx
                                            .try_recv()
                                            .is_err(),
                                        "Target completed before progress was delivered"
                                    );
                                    saw_progress = true;
                                    if finish {
                                        release.notify_one();
                                    }
                                }
                            }
                            if saw_progress && !finish {
                                Some(wire::FramePayload::Cancel)
                            } else {
                                Some(wire::FramePayload::Credit {
                                    direction: wire::StreamDirection::Response,
                                    next_sequence: sequence + 1,
                                    consumed_bytes: response_bytes.len() as u64,
                                })
                            }
                        }
                        wire::FramePayload::End { next_sequence, body_bytes } => {
                            assert!(finish && saw_progress);
                            assert_eq!(body_bytes, response_bytes.len() as u64);
                            completed = true;
                            Some(wire::FramePayload::EndAck { next_sequence, body_bytes })
                        }
                        wire::FramePayload::Error {
                            code: wire::StreamErrorCode::Cancelled,
                        } => {
                            assert!(!finish && saw_progress);
                            cancelled = true;
                            None
                        }
                        other => panic!("unexpected streamed receiver frame: {other:?}"),
                    };
                    if let Some(payload) = control {
                        let mut frame = upload.clone();
                        frame.message_body =
                            serde_json::to_value(wire::StreamFrame { stream_id: id, payload }).unwrap();
                        assert!(matches!(
                            runtime
                                .process(&frame, &MessageType::ForwardStreamFrame)
                                .await,
                            ProcessingResult::ProcessedNoResponse
                        ));
                    }
                }
                assert_eq!(completed, finish);
                assert_eq!(cancelled, !finish);
                if finish {
                    let source = futures::stream::iter([Ok::<_, std::io::Error>(bytes::Bytes::from(response_bytes))]);
                    let mut events = Box::pin(crate::mcp::modern_sse::decode_events(
                        source,
                        crate::mcp::modern_sse::SseLimits::from(&crate::config::McpHttpConfig::default()),
                    ));
                    assert!(
                        events
                            .next()
                            .await
                            .unwrap()
                            .is_ok()
                    );
                    assert_eq!(
                        serde_json::from_str::<serde_json::Value>(
                            &events
                                .next()
                                .await
                                .unwrap()
                                .unwrap()
                                .data
                        )
                        .unwrap(),
                        target_result
                    );
                    assert!(events.next().await.is_none());
                }
            };
            tokio::time::timeout(std::time::Duration::from_secs(10), async { tokio::join!(run, consume) })
                .await
                .expect("streamed receiver execution timed out");
            let outcome = tokio::time::timeout(std::time::Duration::from_secs(2), outcomes_rx.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(outcome.completed, finish, "quiet Target did not follow Fabric cancellation");
            assert!(!outcome.failed);
        }
        servers.shutdown().await;
        let stale = fresh_message();
        let replacement = runtime
            .listener(
                connection.id.clone(),
                connection
                    .connection_point_did
                    .clone(),
            )
            .unwrap();
        assert!(
            runtime
                .prepare_incoming_with_versions(&stale, &connection, &peer, versions)
                .await
                .is_err()
        );
        drop((listener, replacement));
        assert!(
            StreamRuntime::new()
                .unwrap()
                .supports_request_streams()
        );
    }

    #[tokio::test]
    async fn outgoing_tasks_are_bounded_and_bound_to_the_current_listener() {
        let runtime = StreamRuntime::new().unwrap();
        let mut listener = runtime
            .listener("cp".into(), "did:example:local".into())
            .unwrap();
        let (instance, recipient) = runtime
            .listener_context("cp")
            .unwrap();
        let binding = registry::StreamBinding {
            peer_did: "did:example:peer".into(),
            recipient_did: recipient,
            connection_point_id: "cp".into(),
            listener_instance_id: instance,
            surface_id: "surface".into(),
        };
        let (ran_tx, ran_rx) = tokio::sync::oneshot::channel();
        runtime
            .enqueue_outgoing(&binding, async move {
                let _ = ran_tx.send(());
            })
            .unwrap();
        listener
            .next_outgoing()
            .await
            .unwrap()
            .await;
        ran_rx.await.unwrap();
        let (dropped_tx, dropped_rx) = tokio::sync::oneshot::channel::<()>();
        runtime
            .enqueue_outgoing(&binding, async move {
                let _owned = dropped_tx;
                std::future::pending::<()>().await;
            })
            .unwrap();
        for _ in 1..16 {
            runtime
                .enqueue_outgoing(&binding, std::future::pending())
                .unwrap();
        }
        assert!(
            runtime
                .enqueue_outgoing(&binding, std::future::pending())
                .is_err()
        );
        let replacement = runtime
            .listener("cp".into(), "did:example:local".into())
            .unwrap();
        assert!(
            runtime
                .enqueue_outgoing(&binding, std::future::pending())
                .is_err()
        );
        drop(listener);
        assert!(dropped_rx.await.is_err());
        drop(replacement);
        assert!(
            runtime
                .listener_context("cp")
                .is_none()
        );
    }

    #[tokio::test]
    async fn a_refused_open_is_answered_only_on_its_bound_listener() {
        let runtime = StreamRuntime::new().unwrap();
        let listener = runtime
            .listener("cp".into(), "did:example:local".into())
            .unwrap();
        let stream_id = Uuid::new_v4();
        let message = |payload: serde_json::Value| {
            ReceivedMessage::new(
                "cp".into(),
                "gateway".into(),
                MessageType::ForwardStreamFrame.to_string(),
                Uuid::new_v4().to_string(),
                Some(stream_id.to_string()),
                Some("did:example:peer".into()),
                vec!["did:example:local".into()],
                None,
                None,
                serde_json::json!({"stream_id": stream_id, "payload": payload}),
                crate::gateways::connection_points::messages::MessageMetadata {
                    authenticated: true,
                    encrypted: true,
                    from_key: None,
                    extra: serde_json::Value::Null,
                },
            )
        };
        let open = serde_json::to_value(wire::FramePayload::Open {
            request: wire::OpenRequest {
                capability_nonce: Uuid::new_v4(),
                channel_id: "surface".into(),
                variant_alias: None,
                path: "/mcp".into(),
                headers: Default::default(),
                body_bytes: 0,
                response_window_bytes: 65536,
                deadline_ms: 1,
                trace_id: Uuid::new_v4(),
            },
        })
        .unwrap();
        let mut refused = message(open);
        // Not stamped by the listener: not bound, so never answered.
        assert!(
            runtime
                .refused_open_binding(&refused)
                .is_none()
        );
        listener.stamp(&mut refused);
        let (binding, answered) = runtime
            .refused_open_binding(&refused)
            .expect("a bound Open is answered");
        assert_eq!(answered, stream_id);
        assert_eq!(binding.peer_did, "did:example:peer");
        assert_eq!(binding.recipient_did, "did:example:local");
        // Once the stream is accepted, a repeated Open for it is not answered:
        // the Error frame would end the live stream.
        let _accepted = runtime
            .registry
            .open(stream_id, binding, 65536, 65536, tokio::time::Instant::now() + std::time::Duration::from_secs(60))
            .unwrap();
        assert!(
            runtime
                .refused_open_binding(&refused)
                .is_none(),
            "a repeated Open of a live stream"
        );
        let mut cancel = message(serde_json::json!({"kind": "cancel"}));
        listener.stamp(&mut cancel);
        assert!(
            runtime
                .refused_open_binding(&cancel)
                .is_none(),
            "only an Open is answered"
        );
    }

    fn revocation_binding(
        peer_did: &str,
        connection_point_id: &str,
        surface_id: &str,
    ) -> registry::StreamBinding {
        registry::StreamBinding {
            peer_did: peer_did.into(),
            recipient_did: "did:example:local".into(),
            connection_point_id: connection_point_id.into(),
            listener_instance_id: "instance".into(),
            surface_id: surface_id.into(),
        }
    }

    fn active_peer(
        mode: crate::gateways::types::ExposureMode,
        surfaces: &[&str],
    ) -> crate::gateways::types::Gateway {
        use crate::gateways::types::{Gateway, GatewayStatus, GatewayType};
        let mut peer = Gateway::new("Peer".into(), String::new(), "did:example:peer".into(), GatewayType::Remote);
        peer.status = GatewayStatus::Active;
        peer.exposure_mode = Some(mode);
        peer.exposed_channels = surfaces
            .iter()
            .map(|surface| surface.to_string())
            .collect();
        peer
    }

    #[test]
    fn each_revocation_covers_only_the_streams_it_names() {
        use crate::gateways::types::ExposureMode;

        let peer = active_peer(ExposureMode::List, &["kept"]);
        let peer_stream = |surface: &str| revocation_binding("did:example:peer", "cp", surface);
        let other_peer = revocation_binding("did:example:other", "cp", "lost");

        assert!(Revocation::Peer("did:example:peer").covers(&peer_stream("kept"), true));
        assert!(Revocation::Peer("did:example:peer").covers(&peer_stream("peer-channel"), false));
        assert!(!Revocation::Peer("did:example:peer").covers(&other_peer, true));

        let exposure = Revocation::PeerExposure(&peer);
        assert!(exposure.covers(&peer_stream("lost"), true));
        assert!(!exposure.covers(&peer_stream("kept"), true));
        assert!(!exposure.covers(&peer_stream("lost"), false), "streams this gateway opened are not exposure");
        assert!(!exposure.covers(&other_peer, true));

        let mut connection_point = crate::gateways::connection_points::types::GatewayConnectionPoint::new(
            "gateway".into(),
            "mediator".into(),
            "did:example:cp".into(),
            "cp".into(),
            String::new(),
            "oob".into(),
            String::new(),
            serde_json::json!({}),
            None,
            crate::gateways::connection_points::types::ConnectionPointType::User,
            String::new(),
        );
        connection_point.id = "cp".into();
        assert!(Revocation::ConnectionPoint("cp").covers(&peer_stream("kept"), false));
        assert!(!Revocation::ConnectionPoint("other-cp").covers(&peer_stream("kept"), true));
        assert!(
            !Revocation::ConnectionPointExposure(&connection_point).covers(&peer_stream("any"), true),
            "an empty list exposes every surface"
        );
        connection_point.exposed_channels = vec!["kept".into()];
        let narrowed = Revocation::ConnectionPointExposure(&connection_point);
        assert!(narrowed.covers(&peer_stream("lost"), true));
        assert!(!narrowed.covers(&peer_stream("kept"), true));
        assert!(!narrowed.covers(&peer_stream("lost"), false));
    }

    #[test]
    fn only_a_change_that_narrows_access_revokes_streams() {
        use crate::gateways::types::{ExposureMode, GatewayStatus, GatewayType};

        let previous = active_peer(ExposureMode::List, &["x", "y"]);
        let mut renamed = previous.clone();
        renamed.name = "Renamed".into();
        assert!(Revocation::of_gateway_change(&previous, Some(&renamed)).is_none());

        let mut narrowed = previous.clone();
        narrowed.exposed_channels = vec!["y".into()];
        assert!(matches!(Revocation::of_gateway_change(&previous, Some(&narrowed)), Some(Revocation::PeerExposure(_))));
        let mut closed = previous.clone();
        closed.exposure_mode = Some(ExposureMode::None);
        assert!(matches!(Revocation::of_gateway_change(&previous, Some(&closed)), Some(Revocation::PeerExposure(_))));
        assert!(
            matches!(
                Revocation::of_gateway_change(
                    &active_peer(ExposureMode::All, &[]),
                    Some(&active_peer(ExposureMode::List, &["x"]))
                ),
                Some(Revocation::PeerExposure(_))
            ),
            "all to a list narrows"
        );

        let widened = [
            active_peer(ExposureMode::List, &["x", "y", "z"]),
            active_peer(ExposureMode::List, &["y", "x"]),
            active_peer(ExposureMode::All, &[]),
        ];
        for current in &widened {
            assert!(
                Revocation::of_gateway_change(&previous, Some(current)).is_none(),
                "a widened or reordered list revokes nothing: {:?}",
                current.exposed_channels
            );
        }
        let none = active_peer(ExposureMode::None, &[]);
        assert!(Revocation::of_gateway_change(&none, Some(&previous)).is_none(), "none to a list widens");
        assert!(
            Revocation::of_gateway_change(&active_peer(ExposureMode::List, &[]), Some(&none)).is_none(),
            "an empty list exposes nothing to lose"
        );

        for status in [GatewayStatus::Disabled, GatewayStatus::Pending, GatewayStatus::Failed] {
            let mut left = previous.clone();
            left.status = status;
            assert!(matches!(
                Revocation::of_gateway_change(&previous, Some(&left)),
                Some(Revocation::Peer("did:example:peer"))
            ));
        }
        assert!(matches!(Revocation::of_gateway_change(&previous, None), Some(Revocation::Peer(_))));

        let mut inactive = previous.clone();
        inactive.status = GatewayStatus::Disabled;
        assert!(Revocation::of_gateway_change(&inactive, None).is_none(), "an inactive peer has no streams");
        let mut own = previous.clone();
        own.gateway_type = GatewayType::SelfGateway;
        assert!(Revocation::of_gateway_change(&own, None).is_none());

        let connection_point = crate::gateways::connection_points::types::GatewayConnectionPoint::new(
            "gateway".into(),
            "mediator".into(),
            "did:example:cp".into(),
            "cp".into(),
            String::new(),
            "oob".into(),
            String::new(),
            serde_json::json!({}),
            None,
            crate::gateways::connection_points::types::ConnectionPointType::User,
            String::new(),
        );
        let mut renamed = connection_point.clone();
        renamed.name = "Renamed".into();
        assert!(Revocation::of_connection_point_change(&connection_point, Some(&renamed)).is_none());
        let mut disabled = connection_point.clone();
        disabled.enabled = false;
        assert!(matches!(
            Revocation::of_connection_point_change(&connection_point, Some(&disabled)),
            Some(Revocation::ConnectionPoint(_))
        ));
        assert!(Revocation::of_connection_point_change(&disabled, None).is_none());
        let mut narrowed = connection_point.clone();
        narrowed.exposed_channels = vec!["only".into()];
        assert!(
            matches!(
                Revocation::of_connection_point_change(&connection_point, Some(&narrowed)),
                Some(Revocation::ConnectionPointExposure(_))
            ),
            "every surface to a list narrows"
        );
        let mut listed = connection_point.clone();
        listed.exposed_channels = vec!["x".into(), "y".into()];
        let mut dropped = listed.clone();
        dropped.exposed_channels = vec!["y".into()];
        assert!(matches!(
            Revocation::of_connection_point_change(&listed, Some(&dropped)),
            Some(Revocation::ConnectionPointExposure(_))
        ));
        for widened in [vec!["y".into(), "x".into()], vec!["x".into(), "y".into(), "z".into()], vec![]] {
            let mut current = listed.clone();
            current.exposed_channels = widened;
            assert!(
                Revocation::of_connection_point_change(&listed, Some(&current)).is_none(),
                "a widened or reordered list revokes nothing: {:?}",
                current.exposed_channels
            );
        }
    }

    #[test]
    fn checking_streams_against_current_records_ends_those_they_do_not_admit() {
        use crate::gateways::types::{ExposureMode, GatewayStatus, GatewayType};

        let inbound = |peer: &str, cp: &str, surface: &str| (revocation_binding(peer, cp, surface), true);
        let outbound = |peer: &str, cp: &str| (revocation_binding(peer, cp, "peer-channel"), false);

        let listed = active_peer(ExposureMode::List, &["kept"]);
        let mut disabled = active_peer(ExposureMode::All, &[]);
        disabled.did = "did:example:disabled".into();
        disabled.status = GatewayStatus::Disabled;
        let mut own = active_peer(ExposureMode::All, &[]);
        own.did = "did:example:own".into();
        own.gateway_type = GatewayType::SelfGateway;
        let gateways = [listed, disabled, own];
        let peers = Revocation::PeersOutside(&gateways);
        for (binding, opened_here) in [inbound("did:example:peer", "cp", "kept"), outbound("did:example:peer", "cp")] {
            assert!(!peers.covers(&binding, opened_here), "{binding:?}");
        }
        for (binding, opened_here) in [
            inbound("did:example:peer", "cp", "lost"),
            inbound("did:example:removed", "cp", "kept"),
            outbound("did:example:removed", "cp"),
            outbound("did:example:disabled", "cp"),
            outbound("did:example:own", "cp"),
        ] {
            assert!(peers.covers(&binding, opened_here), "{binding:?}");
        }
        assert!(
            Revocation::PeersOutside(&[]).covers(&outbound("did:example:peer", "cp").0, false),
            "no records admit no stream"
        );

        let connection_point = |id: &str, enabled: bool, surfaces: &[&str]| {
            let mut connection_point = crate::gateways::connection_points::types::GatewayConnectionPoint::new(
                "gateway".into(),
                "mediator".into(),
                format!("did:example:{id}"),
                id.into(),
                String::new(),
                "oob".into(),
                String::new(),
                serde_json::json!({}),
                None,
                crate::gateways::connection_points::types::ConnectionPointType::User,
                String::new(),
            );
            connection_point.id = id.into();
            connection_point.enabled = enabled;
            connection_point.exposed_channels = surfaces
                .iter()
                .map(|surface| surface.to_string())
                .collect();
            connection_point
        };
        let connection_points = [
            connection_point("every", true, &[]),
            connection_point("listed", true, &["kept"]),
            connection_point("off", false, &[]),
        ];
        let carried = Revocation::ConnectionPointsOutside(&connection_points);
        for (binding, opened_here) in [
            inbound("did:example:peer", "every", "any"),
            inbound("did:example:peer", "listed", "kept"),
            outbound("did:example:peer", "listed"),
        ] {
            assert!(!carried.covers(&binding, opened_here), "{binding:?}");
        }
        for (binding, opened_here) in [
            inbound("did:example:peer", "listed", "lost"),
            inbound("did:example:peer", "off", "any"),
            outbound("did:example:peer", "off"),
            outbound("did:example:peer", "removed"),
        ] {
            assert!(carried.covers(&binding, opened_here), "{binding:?}");
        }
    }

    #[tokio::test]
    async fn only_record_changes_this_node_did_not_write_check_running_streams() {
        use crate::storage::filesystem::{StorageEvent, StorageEventSource};
        use std::sync::atomic::{AtomicUsize, Ordering};

        let gateway = active_peer(crate::gateways::types::ExposureMode::All, &[]);
        let upsert = |source| StorageEvent::Upsert {
            id: gateway.id.clone(),
            entity: gateway.clone(),
            source,
        };
        let (events, receiver) = tokio::sync::broadcast::channel(4);
        let checks = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&checks);
        let watch = tokio::spawn(revoke_on_remote_changes(receiver, move || {
            counted.fetch_add(1, Ordering::SeqCst);
            async {}
        }));
        let settled = || async {
            for _ in 0..10 {
                tokio::task::yield_now().await;
            }
        };

        assert!(
            events
                .send(upsert(StorageEventSource::LocalWrite))
                .is_ok()
        );
        settled().await;
        assert_eq!(checks.load(Ordering::SeqCst), 0, "a write through this node revoked what it changed already");

        for _ in 0..3 {
            assert!(
                events
                    .send(upsert(StorageEventSource::RemoteWrite))
                    .is_ok()
            );
        }
        assert!(
            events
                .send(StorageEvent::Delete {
                    id: gateway.id.clone(),
                    source: StorageEventSource::RemoteWrite,
                })
                .is_ok()
        );
        settled().await;
        assert_eq!(checks.load(Ordering::SeqCst), 1, "one refresh's changes are checked once");

        for _ in 0..6 {
            assert!(
                events
                    .send(upsert(StorageEventSource::LocalWrite))
                    .is_ok()
            );
        }
        settled().await;
        assert_eq!(checks.load(Ordering::SeqCst), 2, "missed changes are checked too");

        drop(events);
        watch.await.unwrap();
    }

    #[test]
    fn only_test_mode_lets_the_g2g_suite_receive_fabric_streams_as_legacy_only() {
        assert!(super::bdd_legacy_only_receive(Some("true"), Some("true")));
        for (test_mode, legacy_only) in [
            (None, Some("true")),
            (Some("false"), Some("true")),
            (Some("true"), None),
            (Some("true"), Some("1")),
            (None, None),
        ] {
            assert!(
                !super::bdd_legacy_only_receive(test_mode, legacy_only),
                "AG_TEST_MODE={test_mode:?} AG_BDD_FABRIC_RECEIVE_LEGACY_ONLY={legacy_only:?}"
            );
        }
        assert!(
            super::fabric_receive_policy().supports_modern(crate::mcp::MCP_MODERN_VERSION),
            "a gateway without the BDD switch admits modern MCP over Fabric"
        );
    }

    #[test]
    fn a_full_stream_cap_is_refused_as_capacity_reached_and_other_refusals_as_unavailable() {
        let refusal = OpenRefusal::from(registry::RegisterError::CapacityReached("full"));
        assert_eq!(refusal.code, wire::StreamErrorCode::CapacityReached);
        assert_eq!(refusal.to_string(), "full");
        assert_eq!(
            OpenRefusal::from(registry::RegisterError::Refused("refused".into())).code,
            wire::StreamErrorCode::Unavailable
        );
        let frame = wire::StreamFrame {
            stream_id: Uuid::new_v4(),
            payload: wire::FramePayload::Error {
                code: wire::StreamErrorCode::CapacityReached,
            },
        };
        let value = serde_json::to_value(&frame).unwrap();
        assert_eq!(value["payload"]["code"], "capacity_reached");
        assert_eq!(wire::StreamFrame::parse(value).unwrap(), frame);
    }

    #[test]
    fn stream_message_types_round_trip_separately_from_legacy_forwarding() {
        for kind in
            [MessageType::ForwardStreamFrame, MessageType::ForwardStreamQuery, MessageType::ForwardStreamDisclose]
        {
            assert_eq!(MessageType::from_str(kind.as_str()), kind);
            assert_eq!(kind.protocol_family(), MessageType::ForwardRequest.protocol_family());
            assert_ne!(kind.as_str(), MessageType::ForwardRequest.as_str());
            assert_ne!(kind.as_str(), MessageType::ForwardResponse.as_str());
        }
    }

    #[tokio::test]
    async fn control_dispatch_requires_current_listener_and_never_advertises_unimplemented_streaming() {
        let runtime = StreamRuntime::new().unwrap();
        let listener = runtime
            .listener("cp".into(), "did:example:local".into())
            .unwrap();
        let nonce = Uuid::new_v4();
        let mut message = ReceivedMessage::new(
            "cp".into(),
            "gateway".into(),
            MessageType::ForwardStreamQuery.to_string(),
            nonce.to_string(),
            Some(nonce.to_string()),
            Some("did:example:peer".into()),
            vec!["did:example:local".into()],
            None,
            Some(crate::gateways::connection_points::envelope_replay::now_secs() + 60),
            serde_json::to_value(CapabilityMessage {
                nonce,
                capabilities: StreamCapabilities::local(true, true),
            })
            .unwrap(),
            MessageMetadata {
                authenticated: true,
                encrypted: true,
                from_key: None,
                extra: serde_json::Value::Null,
            },
        );
        assert!(matches!(
            runtime
                .process(&message, &MessageType::ForwardStreamQuery)
                .await,
            ProcessingResult::Failed { .. }
        ));
        listener.stamp(&mut message);
        let ProcessingResult::RequiresResponse { response_type, response_body } = runtime
            .process(&message, &MessageType::ForwardStreamQuery)
            .await
        else {
            panic!("expected correlated capability response");
        };
        assert_eq!(response_type, MessageType::ForwardStreamDisclose.to_string());
        assert_eq!(response_body["nonce"], nonce.to_string());
        assert_eq!(response_body["capabilities"]["request_streams"], true);
        assert_eq!(response_body["capabilities"]["subscriptions"], true);
        let replacement = runtime
            .listener("cp".into(), "did:example:local".into())
            .unwrap();
        assert!(matches!(
            runtime
                .process(&message, &MessageType::ForwardStreamQuery)
                .await,
            ProcessingResult::Failed { .. }
        ));
        drop(listener);
        replacement.stamp(&mut message);
        assert!(
            matches!(
                runtime
                    .process(&message, &MessageType::ForwardStreamQuery)
                    .await,
                ProcessingResult::Failed { .. }
            ),
            "an answered query is not answered again, even on a replacement listener"
        );
        let nonce = Uuid::new_v4();
        message.didcomm_message_id = nonce.to_string();
        message.didcomm_thid = Some(nonce.to_string());
        message.message_body["nonce"] = serde_json::json!(nonce.to_string());
        assert!(matches!(
            runtime
                .process(&message, &MessageType::ForwardStreamQuery)
                .await,
            ProcessingResult::RequiresResponse { .. }
        ));
        drop(replacement);
        assert!(
            runtime
                .listener_context("cp")
                .is_none()
        );
    }

    /// The replay proof: a captured Open is never admitted twice, and a
    /// captured capability query cannot recreate the expired offer the Open
    /// was bound to. Removing the capability-query replay check fails it.
    #[tokio::test]
    async fn replay_proof_refuses_a_replayed_open_and_a_replayed_capability_query() {
        if !test_fixture::in_isolated_child("replay proof").await {
            return;
        }
        let fixture = test_fixture::OpenFixture::new().await;
        let nonce = Uuid::new_v4();
        let query = fixture.capability_query(nonce);
        assert!(matches!(
            fixture
                .runtime
                .process(&query, &MessageType::ForwardStreamQuery)
                .await,
            ProcessingResult::RequiresResponse { .. }
        ));
        assert!(fixture.offered(&query, nonce, Instant::now()));

        let open = fixture.open(nonce);
        let accepted = fixture
            .runtime
            .prepare_incoming(&open, &fixture.connection, &fixture.peer)
            .await
            .expect("the first Open is admitted");
        drop(accepted);
        assert!(
            fixture
                .runtime
                .prepare_incoming(&open, &fixture.connection, &fixture.peer)
                .await
                .is_err(),
            "the same Open envelope is refused once its stream has ended"
        );
        tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
        assert!(
            fixture
                .runtime
                .prepare_incoming(&open, &fixture.connection, &fixture.peer)
                .await
                .is_err(),
            "the same Open envelope is refused after the 1 s clamped stream lifetime, \
             while its 60 s deadline, envelope expiry and capability offer are all still live"
        );

        let past_offer = Instant::now() + std::time::Duration::from_secs(301);
        assert!(!fixture.offered(&query, nonce, past_offer), "the offer has expired");
        assert!(
            matches!(
                fixture
                    .runtime
                    .process(&query, &MessageType::ForwardStreamQuery)
                    .await,
                ProcessingResult::Failed { .. }
            ),
            "a replayed capability query is refused while its envelope is live"
        );
        assert!(!fixture.offered(&query, nonce, Instant::now()), "the replayed query did not recreate the offer");
        assert!(
            fixture
                .runtime
                .prepare_incoming(&open, &fixture.connection, &fixture.peer)
                .await
                .is_err(),
            "the captured Open has no offer to be admitted under"
        );
    }
}
