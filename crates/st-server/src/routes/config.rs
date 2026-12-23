//! `/api/v1/config` — what clients need before they can compute digests.

use axum::Json;
use axum::extract::State;
use serde::Serialize;
use utoipa::ToSchema;

use crate::app::AppState;
use crate::auth::TokenPrincipal;
use crate::error::{ApiResult, Problem};

#[derive(Debug, Serialize, ToSchema)]
pub struct ClientConfig {
    /// The installation's digest salt: 32 hex characters, or empty for a legacy
    /// installation. Clients compute `SHA-256("secrettrace/v2\0" || salt || normalize(value))`
    /// (legacy: `SHA-256("secrettrace/v1\0" || normalize(value))`). Not a secret.
    #[schema(example = "9f2c41e07ab35d16c84e2b90f1a7d35e")]
    pub digest_salt: String,
}

async fn config(state: &AppState) -> ApiResult<Json<ClientConfig>> {
    Ok(Json(ClientConfig { digest_salt: state.digest_salt().await?.to_hex() }))
}

/// Client configuration (digest salt). Public: the web UI and `secrettrace register` read
/// it before computing a digest.
#[utoipa::path(
    get, path = "/api/v1/config", tag = "config",
    responses(
        (status = 200, body = ClientConfig),
        (status = 503, body = Problem, content_type = "application/problem+json"),
    )
)]
pub async fn public(State(state): State<AppState>) -> ApiResult<Json<ClientConfig>> {
    config(&state).await
}

/// The same configuration for scanners on the ingest listener (mTLS), which only serves
/// `/api/v1/ingest/*`. Scope `ingest:profile`; scanners call it before reading files, so a
/// wrong token fails fast.
#[utoipa::path(
    get, path = "/api/v1/ingest/config", tag = "ingest",
    responses(
        (status = 200, body = ClientConfig),
        (status = 401, body = Problem, content_type = "application/problem+json"),
        (status = 403, description = "Token lacks ingest:profile", body = Problem, content_type = "application/problem+json"),
    ),
    security(("token" = []))
)]
pub async fn ingest(State(state): State<AppState>, principal: TokenPrincipal) -> ApiResult<Json<ClientConfig>> {
    principal.require_scope("ingest:profile")?;
    config(&state).await
}
