//! `/api/v1/alerts` — alerts raised by canary hits (`canary.triggered`) and by new
//! violations (`secret.violation`): viewers read, operators acknowledge and close them.
//! An alert that is not `open` is no longer delivered by `secrettrace-server notify`.

use axum::Json;
use axum::extract::State;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{Postgres, QueryBuilder};
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use crate::app::AppState;
use crate::audit;
use crate::auth::{CurrentUser, RequestMeta, Role};
use crate::error::{ApiError, ApiResult, Problem};
use crate::extract::{ApiJson, ApiPath, ApiQuery};
use crate::pagination::{self, Cursor, Page};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, sqlx::Type, ToSchema)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "alert_sev", rename_all = "snake_case")]
pub enum AlertSeverity {
    Low,
    Medium,
    High,
    Critical,
}

impl AlertSeverity {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

impl std::str::FromStr for AlertSeverity {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "low" => Ok(Self::Low),
            "medium" => Ok(Self::Medium),
            "high" => Ok(Self::High),
            "critical" => Ok(Self::Critical),
            other => Err(format!("expected low|medium|high|critical, got {other:?}")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, sqlx::Type, ToSchema)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "alert_status", rename_all = "snake_case")]
pub enum AlertStatus {
    Open,
    Acknowledged,
    Resolved,
    FalsePositive,
}

#[derive(Debug, Clone, Serialize, sqlx::FromRow, ToSchema)]
pub struct AlertOut {
    pub id: Uuid,
    /// `canary.triggered` or `secret.violation`.
    pub rule: String,
    pub severity: AlertSeverity,
    pub status: AlertStatus,
    pub secret_id: Option<Uuid>,
    pub location_id: Option<Uuid>,
    /// Masked details of the latest occurrence (never a value, token or digest).
    #[schema(value_type = Object)]
    pub context: Value,
    pub occurrences: i32,
    pub acknowledged_by: Option<Uuid>,
    pub note: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub resolved_at: Option<DateTime<Utc>>,
}

const COLUMNS: &str = "id, rule, severity, status, secret_id, location_id, context, occurrences, acknowledged_by, \
                       note, created_at, updated_at, resolved_at";

#[derive(Debug, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct AlertFilter {
    #[param(value_type = Option<AlertStatus>)]
    pub status: Option<AlertStatus>,
    /// Only this rule (`canary.triggered`, `secret.violation`).
    pub rule: Option<String>,
    pub secret_id: Option<Uuid>,
    pub cursor: Option<String>,
    #[param(minimum = 1, maximum = 200)]
    pub limit: Option<i64>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct AlertUpdate {
    /// `acknowledged` (someone is on it), `resolved` or `false_positive`. Closed alerts
    /// stay closed: the next occurrence opens a new alert.
    pub status: AlertStatus,
    #[serde(default)]
    #[schema(max_length = 2000)]
    pub note: Option<String>,
}

/// List alerts, newest first.
#[utoipa::path(
    get, path = "/api/v1/alerts", tag = "alerts",
    params(AlertFilter),
    responses(
        (status = 200, body = Page<AlertOut>),
        (status = 400, body = Problem, content_type = "application/problem+json"),
        (status = 401, body = Problem, content_type = "application/problem+json"),
    ),
    security(("session" = []))
)]
pub async fn list(
    State(state): State<AppState>,
    user: CurrentUser,
    ApiQuery(f): ApiQuery<AlertFilter>,
) -> ApiResult<Json<Page<AlertOut>>> {
    user.require(Role::Viewer)?;
    let limit = pagination::limit(f.limit)?;
    let cursor = f.cursor.as_deref().map(Cursor::decode).transpose()?;
    let mut qb: QueryBuilder<Postgres> = QueryBuilder::new(format!("SELECT {COLUMNS} FROM alerts WHERE true"));
    if let Some(s) = f.status {
        qb.push(" AND status = ").push_bind(s);
    }
    if let Some(r) = f.rule.as_deref() {
        if r.len() > 64 {
            return Err(ApiError::BadRequest("rule is too long".into()));
        }
        qb.push(" AND rule = ").push_bind(r.to_owned());
    }
    if let Some(s) = f.secret_id {
        qb.push(" AND secret_id = ").push_bind(s);
    }
    if let Some(c) = cursor {
        qb.push(" AND (created_at, id) < (").push_bind(c.created_at).push(", ").push_bind(c.id).push(")");
    }
    qb.push(" ORDER BY created_at DESC, id DESC LIMIT ").push_bind(limit + 1);
    let mut items: Vec<AlertOut> = qb.build_query_as().fetch_all(&state.db).await?;
    let next_cursor = if items.len() > usize::try_from(limit).unwrap_or(usize::MAX) {
        items.truncate(usize::try_from(limit).unwrap_or(usize::MAX));
        items.last().map(|a| Cursor { created_at: a.created_at, id: a.id }.encode())
    } else {
        None
    };
    Ok(Json(Page { items, next_cursor }))
}

/// Get one alert.
#[utoipa::path(
    get, path = "/api/v1/alerts/{id}", tag = "alerts",
    params(("id" = Uuid, Path)),
    responses((status = 200, body = AlertOut), (status = 404, body = Problem, content_type = "application/problem+json")),
    security(("session" = []))
)]
pub async fn get(
    State(state): State<AppState>,
    user: CurrentUser,
    ApiPath(id): ApiPath<Uuid>,
) -> ApiResult<Json<AlertOut>> {
    user.require(Role::Viewer)?;
    sqlx::query_as(&format!("SELECT {COLUMNS} FROM alerts WHERE id = $1"))
        .bind(id)
        .fetch_optional(&state.db)
        .await?
        .map(Json)
        .ok_or(ApiError::NotFound)
}

/// Acknowledge or close an alert. Only `open` and `acknowledged` alerts change; a closed
/// alert is no longer delivered, and the next occurrence opens a new one.
#[utoipa::path(
    patch, path = "/api/v1/alerts/{id}", tag = "alerts",
    params(("id" = Uuid, Path)), request_body = AlertUpdate,
    responses(
        (status = 200, body = AlertOut),
        (status = 403, body = Problem, content_type = "application/problem+json"),
        (status = 404, body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "Already closed", body = Problem, content_type = "application/problem+json"),
        (status = 422, body = Problem, content_type = "application/problem+json"),
    ),
    security(("session" = [], "csrf" = []))
)]
pub async fn update(
    State(state): State<AppState>,
    meta: RequestMeta,
    user: CurrentUser,
    ApiPath(id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<AlertUpdate>,
) -> ApiResult<Json<AlertOut>> {
    user.require(Role::Operator)?;
    if req.status == AlertStatus::Open {
        return Err(ApiError::Unprocessable("status must be acknowledged, resolved or false_positive".into()));
    }
    let note = match req.note.as_deref().map(str::trim) {
        Some(n) if n.chars().count() > 2000 => {
            return Err(ApiError::Unprocessable("note must be at most 2000 characters".into()));
        }
        Some(n) if n.chars().any(|c| c.is_control() && c != '\n') => {
            return Err(ApiError::Unprocessable("note must not contain control characters".into()));
        }
        Some("") | None => None,
        Some(n) => Some(n.to_owned()),
    };
    let mut tx = state.db.begin().await?;
    let current: AlertStatus = sqlx::query_scalar("SELECT status FROM alerts WHERE id = $1 FOR UPDATE")
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(ApiError::NotFound)?;
    if !matches!(current, AlertStatus::Open | AlertStatus::Acknowledged) {
        return Err(ApiError::Conflict("the alert is already closed".into()));
    }
    let closing = matches!(req.status, AlertStatus::Resolved | AlertStatus::FalsePositive);
    let row: AlertOut = sqlx::query_as(&format!(
        "UPDATE alerts SET status = $2,
                acknowledged_by = CASE WHEN $2 = 'acknowledged' THEN $3 ELSE acknowledged_by END,
                note = COALESCE($4, note),
                resolved_at = CASE WHEN $5 THEN now() ELSE resolved_at END,
                updated_at = now()
         WHERE id = $1 RETURNING {COLUMNS}"
    ))
    .bind(id)
    .bind(req.status)
    .bind(user.id)
    .bind(&note)
    .bind(closing)
    .fetch_one(&mut *tx)
    .await?;
    let ev = meta.user_event(user.id, "alert.update").target("alert", id.to_string());
    audit::record(&mut tx, &ev.details(json!({ "rule": row.rule, "from": current, "to": row.status }))).await?;
    tx.commit().await?;
    Ok(Json(row))
}
