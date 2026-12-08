//! Another gateway's OOB invitation, served from this machine with its mediator's
//! DID document, for the gateway under test to accept.

use axum::Router;
use axum::routing::get;
use tokio::net::TcpListener;

/// The id of the invitation [`ServedInvitation`] serves.
const INVITATION_ID: &str = "bdd-invitation";

/// Serves `GET /oob` (an OOB invitation from a did:peer) and the
/// `/.well-known/did.json` of the inviter's mediator, whose endpoint is this
/// server's origin on `127.0.0.1`. The server stops when this is dropped.
#[derive(Debug)]
pub struct ServedInvitation {
    origin: String,
    handle: tokio::task::JoinHandle<()>,
}

impl ServedInvitation {
    pub async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind the invitation server");
        let addr = listener
            .local_addr()
            .expect("the invitation server has an address");
        let origin = format!("http://{addr}");
        let mediator_did = format!(
            "did:web:{}",
            addr.to_string()
                .replace(':', "%3A")
        );
        let invitation = affinidi_messaging_didcomm::Message::build(
            INVITATION_ID.to_string(),
            "https://didcomm.org/out-of-band/2.0/invitation".to_string(),
            serde_json::json!({}),
        )
        .from(format!("did:peer:2.{}", uuid::Uuid::new_v4().simple()))
        .finalize();
        let invitation = serde_json::to_value(&invitation).expect("the invitation serialises");
        let app = Router::new()
            .route("/oob", get(move || async move { axum::Json(invitation) }))
            .route(
                "/.well-known/did.json",
                get(move || async move { axum::Json(serde_json::json!({ "id": mediator_did })) }),
            );
        let handle = tokio::spawn(async move {
            axum::serve(listener, app)
                .await
                .expect("serve the invitation");
        });
        Self { origin, handle }
    }

    /// `http://127.0.0.1:<port>`, which the gateway's egress allow-list must name.
    pub fn origin(&self) -> &str {
        &self.origin
    }

    /// The invitation's URL, as an operator pastes it.
    pub fn url(&self) -> String {
        format!("{}/oob?_oobid={INVITATION_ID}", self.origin)
    }
}

impl Drop for ServedInvitation {
    fn drop(&mut self) {
        self.handle.abort();
    }
}
