//! Alerts (stage 10): `secret.violation` raised on ingest, the alerts API, and delivery by
//! `secrettrace-server notify` to a webhook (HMAC-signed) and Telegram.
//! Run with `make test` (needs `DATABASE_URL`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]

mod common;

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::Bytes;
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::routing::post;
use common::*;
use secrecy::SecretString;
use serde_json::{Value, json};
use sqlx::PgPool;
use st_core::{DigestSalt, SecretType, prepare};
use st_server::auth::Role;
use st_server::notify::{self, Channel, NotifyConfig, Telegram, Webhook};
use st_server::routes::alerts::AlertSeverity;

const SCANS: &str = "/api/v1/ingest/scans";
const URI: &str = "https://git.example/infra/app";
const SCOPES: &[&str] = &["ingest:profile", "ingest:match", "ingest:findings"];

/// A secret-like value built at runtime (no credential literals in the repository).
fn value(seed: u64) -> String {
    let mut x = seed.max(1);
    (0..32)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            char::from(b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"[usize::try_from(x % 57).unwrap()])
        })
        .collect()
}

async fn register(op: &mut Client, name: &str, v: &str, allow_rules: Value) -> (String, String) {
    let (d, hints) = prepare(&DigestSalt::LEGACY, SecretType::Token, v).unwrap();
    let body = json!({ "name": name, "type": "token", "owner": "platform", "digest": d.to_hex(), "hints": hints,
                       "allow_rules": allow_rules });
    let r = op.call(Method::POST, "/api/v1/secrets", Some(body)).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.body);
    (r.body["id"].as_str().unwrap().to_owned(), d.to_hex())
}

fn finding(digest: &str, path: &str) -> Value {
    json!({ "digest": digest, "path": path, "in_current_state": true, "detector": "key_value", "confidence": "medium" })
}

/// Start a scan, report findings, return the findings response.
async fn report(app: &Router, token: &str, findings: Value) -> Resp {
    let r = bearer(
        app,
        Method::POST,
        SCANS,
        Some(token),
        Some(json!({ "source": { "type": "git_repo", "uri": URI }, "full": false })),
    )
    .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.body);
    let scan = r.body["scan_id"].as_str().unwrap();
    let r = bearer(
        app,
        Method::POST,
        &format!("{SCANS}/{scan}/findings"),
        Some(token),
        Some(json!({ "findings": findings })),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    r
}

async fn violation_alert(pool: &PgPool, secret: &str) -> Option<(String, i32, Value)> {
    sqlx::query_as("SELECT severity::text, occurrences, context FROM alerts WHERE rule = 'secret.violation' AND secret_id = $1::uuid")
        .bind(secret)
        .fetch_optional(pool)
        .await
        .unwrap()
}

#[sqlx::test(migrator = "st_server::db::MIGRATOR")]
async fn new_violations_raise_one_alert_per_secret(pool: PgPool) {
    let app = router(state(pool.clone()));
    let mut admin = logged_in(&pool, &app, "root", Role::Admin).await;
    let mut op = logged_in(&pool, &app, "op", Role::Operator).await;
    let rules = json!([{ "uri_pattern": "https://git.example/**", "path_pattern": "sealed/**" }]);
    let v = value(11);
    let (secret, digest) = register(&mut op, "prod-db", &v, rules).await;
    let (token, _) = issue_token(&mut admin, "agent", "ci", SCOPES).await;

    // Allowed only: no alert.
    report(&app, &token, json!([finding(&digest, "sealed/a.yaml")])).await;
    assert!(violation_alert(&pool, &secret).await.is_none());

    // Two new violating places: one alert, two occurrences, the place in the context.
    report(&app, &token, json!([finding(&digest, ".env"), finding(&digest, "config/app.yaml")])).await;
    let (severity, occurrences, context) = violation_alert(&pool, &secret).await.unwrap();
    assert_eq!((severity.as_str(), occurrences), ("high", 2));
    assert_eq!(context["secret"], "prod-db");
    assert_eq!(context["uri"], URI);
    assert_eq!(context["new_locations"], 2);
    assert!(matches!(context["path"].as_str(), Some(".env" | "config/app.yaml")), "{context}");
    assert!(!context.to_string().contains(&digest) && !context.to_string().contains(&v), "no digest or value");

    // The same places again are not new; a third place bumps the alert.
    report(&app, &token, json!([finding(&digest, ".env")])).await;
    assert_eq!(violation_alert(&pool, &secret).await.unwrap().1, 2);
    report(&app, &token, json!([finding(&digest, "backup/.env")])).await;
    let (_, occurrences, context) = violation_alert(&pool, &secret).await.unwrap();
    assert_eq!((occurrences, context["path"].as_str()), (3, Some("backup/.env")));
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM alerts").fetch_one(&pool).await.unwrap();
    assert_eq!(n, 1);

    // Closed alerts stay closed: the next new place opens a new one.
    let id: String = sqlx::query_scalar("SELECT id::text FROM alerts").fetch_one(&pool).await.unwrap();
    let r = op.call(Method::PATCH, &format!("/api/v1/alerts/{id}"), Some(json!({ "status": "resolved" }))).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    report(&app, &token, json!([finding(&digest, "tmp/.env")])).await;
    let open: i64 =
        sqlx::query_scalar("SELECT count(*) FROM alerts WHERE status = 'open'").fetch_one(&pool).await.unwrap();
    assert_eq!(open, 1);
}

#[sqlx::test(migrator = "st_server::db::MIGRATOR")]
async fn alerts_api_reads_and_closes(pool: PgPool) {
    let app = router(state(pool.clone()));
    let mut op = logged_in(&pool, &app, "op", Role::Operator).await;
    let mut viewer = logged_in(&pool, &app, "viewer", Role::Viewer).await;
    for (rule, sev, key) in [("canary.triggered", "critical", "canary:a"), ("secret.violation", "high", "violation:b")]
    {
        sqlx::query("INSERT INTO alerts (rule, severity, dedup_key, context) VALUES ($1, $2::alert_sev, $3, '{}')")
            .bind(rule)
            .bind(sev)
            .bind(key)
            .execute(&pool)
            .await
            .unwrap();
    }
    let all = viewer.call(Method::GET, "/api/v1/alerts", None).await;
    assert_eq!(all.status, StatusCode::OK, "{}", all.body);
    assert_eq!(all.body["items"].as_array().unwrap().len(), 2);
    let canary = viewer.call(Method::GET, "/api/v1/alerts?rule=canary.triggered&limit=1", None).await;
    let items = canary.body["items"].as_array().unwrap();
    assert_eq!((items.len(), items[0]["severity"].as_str()), (1, Some("critical")));
    let id = items[0]["id"].as_str().unwrap().to_owned();
    let path = format!("/api/v1/alerts/{id}");

    let r = viewer.call(Method::PATCH, &path, Some(json!({ "status": "acknowledged" }))).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = op.call(Method::PATCH, &path, Some(json!({ "status": "open" }))).await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY);
    let r = op.call(Method::PATCH, &path, Some(json!({ "status": "acknowledged", "note": "looking" }))).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!((r.body["status"].as_str(), r.body["note"].as_str()), (Some("acknowledged"), Some("looking")));
    assert!(r.body["acknowledged_by"].is_string());
    let r = op.call(Method::PATCH, &path, Some(json!({ "status": "false_positive" }))).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(r.body["resolved_at"].is_string());
    let r = op.call(Method::PATCH, &path, Some(json!({ "status": "resolved" }))).await;
    assert_eq!(r.status, StatusCode::CONFLICT);

    let open = viewer.call(Method::GET, "/api/v1/alerts?status=open", None).await;
    assert_eq!(open.body["items"].as_array().unwrap().len(), 1);
    assert_eq!(viewer.call(Method::GET, &path, None).await.body["status"], "false_positive");
    let actions = audit_actions(&pool).await;
    assert_eq!(actions.iter().filter(|a| *a == "alert.update").count(), 2);
}

/// What the fake receiver saw: path, headers and body of each request.
type Seen = Arc<Mutex<Vec<(String, HeaderMap, Bytes)>>>;

/// A local HTTP endpoint answering every POST with `status`.
async fn receiver(status: Arc<AtomicU16>) -> (String, Seen) {
    let seen: Seen = Arc::default();
    let (s, st) = (seen.clone(), status.clone());
    let app = Router::new().fallback(post(move |uri: Uri, headers: HeaderMap, body: Bytes| {
        let (s, st) = (s.clone(), st.clone());
        async move {
            s.lock().unwrap().push((uri.path().to_owned(), headers, body));
            StatusCode::from_u16(st.load(Ordering::SeqCst)).unwrap()
        }
    }));
    let listener = tokio::net::TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0))).await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (format!("http://{addr}"), seen)
}

async fn insert_alert(pool: &PgPool, rule: &str, severity: &str, key: &str, context: Value) -> String {
    sqlx::query_scalar(
        "INSERT INTO alerts (rule, severity, dedup_key, context) VALUES ($1, $2::alert_sev, $3, $4) RETURNING id::text",
    )
    .bind(rule)
    .bind(severity)
    .bind(key)
    .bind(context)
    .fetch_one(pool)
    .await
    .unwrap()
}

#[sqlx::test(migrator = "st_server::db::MIGRATOR")]
async fn webhook_delivery_is_signed_throttled_and_retried(pool: PgPool) {
    let status = Arc::new(AtomicU16::new(200));
    let (base, seen) = receiver(status.clone()).await;
    let secret = SecretString::from("w".repeat(40));
    let config = Arc::new(NotifyConfig {
        webhook: Some(Webhook { url: format!("{base}/hooks/st"), secret: secret.clone() }),
        public_url: Some("https://st.example.com".into()),
        request_timeout: Duration::from_secs(5),
        ..NotifyConfig::new()
    });
    let canary = uuid::Uuid::new_v4();
    let id = insert_alert(
        &pool,
        "canary.triggered",
        "critical",
        "canary:x",
        json!({ "canary_id": canary, "name": "deploy-env", "ip": "203.0.113.9" }),
    )
    .await;
    insert_alert(&pool, "secret.violation", "low", "violation:low", json!({})).await;

    // Delivered once, signed; the low-severity alert is below the threshold.
    assert_eq!(notify::deliver_due(&pool, &config, Channel::Webhook).await.unwrap(), 1);
    {
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 1);
        let (path, headers, body) = &seen[0];
        assert_eq!(path, "/hooks/st");
        let ts: i64 = headers["x-secrettrace-timestamp"].to_str().unwrap().parse().unwrap();
        assert_eq!(headers["x-secrettrace-signature"].to_str().unwrap(), notify::signature(&secret, ts, body));
        assert_eq!(headers["x-secrettrace-event"], "alert");
        let payload: Value = serde_json::from_slice(body).unwrap();
        assert_eq!(payload["alert"]["id"], id.as_str());
        assert_eq!(payload["alert"]["context"]["ip"], "203.0.113.9");
        assert_eq!(payload["alert"]["url"], format!("https://st.example.com/canaries/{canary}"));
        assert_eq!(payload["alert"]["new_occurrences"], 1);
    }

    // Nothing new: nothing sent. New occurrences within the repeat interval: still nothing.
    assert_eq!(notify::deliver_due(&pool, &config, Channel::Webhook).await.unwrap(), 0);
    sqlx::query("UPDATE alerts SET occurrences = 4, updated_at = now() WHERE id = $1::uuid")
        .bind(&id)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(notify::deliver_due(&pool, &config, Channel::Webhook).await.unwrap(), 0);
    // After the interval: one message with the count.
    sqlx::query("UPDATE alert_deliveries SET delivered_at = now() - interval '1 hour'").execute(&pool).await.unwrap();
    assert_eq!(notify::deliver_due(&pool, &config, Channel::Webhook).await.unwrap(), 1);
    let last: Value = serde_json::from_slice(&seen.lock().unwrap().last().unwrap().2).unwrap();
    assert_eq!((last["alert"]["occurrences"].as_i64(), last["alert"]["new_occurrences"].as_i64()), (Some(4), Some(3)));

    // A failure is recorded as a category and retried later, not at the next poll.
    sqlx::query("UPDATE alerts SET occurrences = 5, updated_at = now() WHERE id = $1::uuid")
        .bind(&id)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("UPDATE alert_deliveries SET delivered_at = now() - interval '1 hour'").execute(&pool).await.unwrap();
    status.store(500, Ordering::SeqCst);
    assert_eq!(notify::deliver_due(&pool, &config, Channel::Webhook).await.unwrap(), 0);
    let (attempts, error, waiting): (i32, Option<String>, bool) =
        sqlx::query_as("SELECT attempts, last_error, retry_at > now() FROM alert_deliveries WHERE alert_id = $1::uuid")
            .bind(&id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!((attempts, error.as_deref(), waiting), (1, Some("http_500"), true));
    let before = seen.lock().unwrap().len();
    assert_eq!(notify::deliver_due(&pool, &config, Channel::Webhook).await.unwrap(), 0);
    assert_eq!(seen.lock().unwrap().len(), before, "not retried before retry_at");
    status.store(200, Ordering::SeqCst);
    sqlx::query("UPDATE alert_deliveries SET retry_at = now() - interval '1 second'").execute(&pool).await.unwrap();
    assert_eq!(notify::deliver_due(&pool, &config, Channel::Webhook).await.unwrap(), 1);

    // Acknowledged alerts are not delivered.
    sqlx::query("UPDATE alerts SET status = 'acknowledged', occurrences = 9, updated_at = now()")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("UPDATE alert_deliveries SET delivered_at = now() - interval '1 hour'").execute(&pool).await.unwrap();
    assert_eq!(notify::deliver_due(&pool, &config, Channel::Webhook).await.unwrap(), 0);
}

#[sqlx::test(migrator = "st_server::db::MIGRATOR")]
async fn telegram_gets_names_and_counts_only(pool: PgPool) {
    let (base, seen) = receiver(Arc::new(AtomicU16::new(200))).await;
    let config = Arc::new(NotifyConfig {
        telegram: Some(Telegram {
            bot_token: SecretString::from("123456:test-token"),
            chat_id: "-1001".into(),
            api_base: base,
        }),
        min_severity: AlertSeverity::Critical,
        ..NotifyConfig::new()
    });
    insert_alert(
        &pool,
        "secret.violation",
        "critical",
        "violation:c",
        json!({ "secret": "canary: infra-env", "owner": "canary", "uri": "https://git.example/leaky", "path": "x/.env" }),
    )
    .await;
    insert_alert(&pool, "secret.violation", "high", "violation:h", json!({ "secret": "below-threshold" })).await;
    assert_eq!(notify::deliver_due(&pool, &config, Channel::Telegram).await.unwrap(), 1);
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].0, "/bot123456:test-token/sendMessage");
    let body: Value = serde_json::from_slice(&seen[0].2).unwrap();
    assert_eq!(body["chat_id"], "-1001");
    let text = body["text"].as_str().unwrap();
    assert!(text.contains("Secret: canary: infra-env") && text.contains("[critical]"), "{text}");
    assert!(!text.contains("leaky") && !text.contains(".env"), "no places in Telegram: {text}");
}

/// Two notifiers never take the same alert at once: the claim is a lease.
#[sqlx::test(migrator = "st_server::db::MIGRATOR")]
async fn claims_do_not_overlap(pool: PgPool) {
    insert_alert(&pool, "canary.triggered", "critical", "canary:y", json!({ "name": "y" })).await;
    let config = NotifyConfig {
        webhook: Some(Webhook { url: "https://hooks.example/x".into(), secret: SecretString::from("z".repeat(32)) }),
        ..NotifyConfig::new()
    };
    let first = notify::claim(&pool, &config, Channel::Webhook).await.unwrap();
    let second = notify::claim(&pool, &config, Channel::Webhook).await.unwrap();
    assert_eq!((first.len(), second.len()), (1, 0));
    // Telegram has its own delivery state.
    assert_eq!(notify::claim(&pool, &config, Channel::Telegram).await.unwrap().len(), 1);
}
