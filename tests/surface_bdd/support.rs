//! Request mechanics the surface suite's step modules share. Nothing here binds a step.

use reqwest::Method;
use serde_json::Value;

use crate::bdd_support::admin_client::RecordedResponse;
use crate::steps::when::ensure_admin_session;
use crate::world::SurfaceWorld;

/// Sends `method path` with `body` as the scenario's administrator, starting the
/// gateway and its session first when needed.
pub(crate) async fn send(
    world: &mut SurfaceWorld,
    method: Method,
    path: &str,
    body: Option<&Value>,
) -> RecordedResponse {
    ensure_admin_session(world).await;
    world
        .admin_client
        .as_ref()
        .expect("admin client must exist")
        .send_recorded_json(method, path, body)
        .await
        .unwrap_or_else(|error| panic!("{path} through admin API: {error}"))
}
