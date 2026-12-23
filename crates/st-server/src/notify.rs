//! Alert delivery (`secrettrace-server notify`): webhook with an HMAC signature and
//! Telegram.
//!
//! The notifier polls open alerts at or above `ST_NOTIFY_MIN_SEVERITY`, per channel:
//!
//! - an alert is due when it has occurrences the channel has not seen, its last delivery
//!   is older than the repeat interval (so a flood on one canary sends one message per
//!   interval, with the count), and it changed within the last day (enabling the notifier
//!   does not replay old alerts);
//! - due alerts are claimed in `alert_deliveries` (`retry_at` is the lease), so several
//!   notifiers never send the same alert twice at once;
//! - a failure is recorded as a fixed category (`timeout`, `http_500`, …: never a URL, a
//!   token or a response body) and retried with exponential backoff, up to an hour.
//!
//! What leaves the installation: the webhook gets the alert with its masked context (an
//! endpoint you run); Telegram gets only the rule, severity, the secret's or canary's name,
//! counts and a link to the UI: no repository, path, address or user agent.
//!
//! The notifier needs the database (`st_app`) and outbound HTTPS, nothing else: no pepper,
//! no data key, no canary key.

use std::fmt::Write as _;
use std::time::Duration;

use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use secrecy::{ExposeSecret, SecretString};
use serde_json::{Value, json};
use sha2::Sha256;
use sqlx::PgPool;
use uuid::Uuid;

use crate::routes::alerts::AlertSeverity;

/// Telegram's Bot API.
pub const TELEGRAM_API: &str = "https://api.telegram.org";
/// Alerts claimed per channel per poll.
const BATCH: i64 = 20;
/// How long a claim holds before another notifier may take the alert.
const LEASE_SECS: i64 = 120;
/// Longest wait between retries.
const MAX_BACKOFF_SECS: i64 = 3600;
/// Response bytes read (and discarded) per request.
const MAX_RESPONSE_BYTES: u64 = 64 * 1024;

/// A webhook endpoint and the key its signature uses.
pub struct Webhook {
    pub url: String,
    pub secret: SecretString,
}

impl std::fmt::Debug for Webhook {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The URL may carry a path token of the receiving service.
        f.debug_struct("Webhook").finish_non_exhaustive()
    }
}

/// A Telegram bot and the chat it writes to.
pub struct Telegram {
    pub bot_token: SecretString,
    pub chat_id: String,
    /// [`TELEGRAM_API`] (tests point it elsewhere).
    pub api_base: String,
}

impl std::fmt::Debug for Telegram {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Telegram").field("chat_id", &self.chat_id).finish_non_exhaustive()
    }
}

#[derive(Debug)]
pub struct NotifyConfig {
    pub webhook: Option<Webhook>,
    pub telegram: Option<Telegram>,
    /// Alerts below this severity are not delivered.
    pub min_severity: AlertSeverity,
    /// Shortest time between two deliveries of one alert to one channel.
    pub repeat_interval: Duration,
    pub poll_interval: Duration,
    /// Alerts unchanged for longer are not delivered.
    pub max_age: Duration,
    /// The UI's public URL, for links in messages (`ST_PUBLIC_URL`).
    pub public_url: Option<String>,
    pub request_timeout: Duration,
}

impl NotifyConfig {
    /// No channels; defaults for the rest.
    #[must_use]
    pub fn new() -> Self {
        Self {
            webhook: None,
            telegram: None,
            min_severity: AlertSeverity::High,
            repeat_interval: Duration::from_secs(15 * 60),
            poll_interval: Duration::from_secs(10),
            max_age: Duration::from_secs(24 * 3600),
            public_url: None,
            request_timeout: Duration::from_secs(10),
        }
    }

    #[must_use]
    pub fn channels(&self) -> Vec<Channel> {
        let mut out = Vec::new();
        if self.webhook.is_some() {
            out.push(Channel::Webhook);
        }
        if self.telegram.is_some() {
            out.push(Channel::Telegram);
        }
        out
    }
}

impl Default for NotifyConfig {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Channel {
    Webhook,
    Telegram,
}

impl Channel {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Webhook => "webhook",
            Self::Telegram => "telegram",
        }
    }
}

/// One alert as delivered.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct DueAlert {
    pub id: Uuid,
    pub rule: String,
    pub severity: AlertSeverity,
    pub secret_id: Option<Uuid>,
    pub occurrences: i32,
    pub context: Value,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    /// Occurrences this channel has already been told about.
    pub delivered_occurrences: i32,
}

impl DueAlert {
    fn link(&self, public_url: Option<&str>) -> Option<String> {
        let base = public_url?;
        let canary = self.context.get("canary_id").and_then(Value::as_str);
        Some(match (self.rule.as_str(), canary, self.secret_id) {
            ("canary.triggered", Some(id), _) => format!("{base}/canaries/{id}"),
            (_, _, Some(id)) => format!("{base}/secrets/{id}"),
            _ => format!("{base}/"),
        })
    }

    /// The webhook body: the alert with its masked context.
    #[must_use]
    pub fn webhook_payload(&self, delivery_id: Uuid, public_url: Option<&str>) -> Value {
        json!({
            "type": "alert",
            "delivery_id": delivery_id,
            "alert": {
                "id": self.id,
                "rule": self.rule,
                "severity": self.severity.as_str(),
                "secret_id": self.secret_id,
                "occurrences": self.occurrences,
                "new_occurrences": self.occurrences - self.delivered_occurrences,
                "created_at": self.created_at,
                "updated_at": self.updated_at,
                "context": self.context,
                "url": self.link(public_url),
            },
        })
    }

    /// The Telegram text: names and counts only (plain text, no markup).
    #[must_use]
    pub fn telegram_text(&self, public_url: Option<&str>) -> String {
        let s = |key: &str| self.context.get(key).and_then(Value::as_str).map(clean);
        let mut text = String::new();
        let new = self.occurrences - self.delivered_occurrences;
        match self.rule.as_str() {
            "canary.triggered" => {
                let _ = writeln!(text, "SecretTrace [{}]: canary token used", self.severity.as_str());
                let _ = writeln!(text, "Canary: {}", s("name").unwrap_or_default());
                let _ = writeln!(text, "Hits: {} ({new} new)", self.occurrences);
            }
            "secret.violation" => {
                let _ =
                    writeln!(text, "SecretTrace [{}]: secret found outside its allowed places", self.severity.as_str());
                let _ = writeln!(text, "Secret: {}", s("secret").unwrap_or_default());
                if let Some(owner) = s("owner") {
                    let _ = writeln!(text, "Owner: {owner}");
                }
                let _ = writeln!(text, "New locations: {new} ({} in total for this alert)", self.occurrences);
            }
            other => {
                let _ = writeln!(text, "SecretTrace [{}]: {}", self.severity.as_str(), clean(other));
                let _ = writeln!(text, "Occurrences: {} ({new} new)", self.occurrences);
            }
        }
        if let Some(link) = self.link(public_url) {
            text.push_str(&link);
        }
        text.trim_end().to_owned()
    }
}

/// User-set names into one short line.
fn clean(s: &str) -> String {
    s.chars().map(|c| if c.is_control() { ' ' } else { c }).take(200).collect()
}

/// `v1=<hex HMAC-SHA256(secret, "<timestamp>.<body>")>`: what the receiver recomputes.
#[must_use]
pub fn signature(secret: &SecretString, timestamp: i64, body: &[u8]) -> String {
    let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(secret.expose_secret().as_bytes()) else {
        unreachable!("HMAC-SHA256 accepts any key length")
    };
    mac.update(timestamp.to_string().as_bytes());
    mac.update(b".");
    mac.update(body);
    format!("v1={}", hex::encode(mac.finalize().into_bytes()))
}

fn agent(timeout: Duration) -> ureq::Agent {
    ureq::Agent::config_builder()
        .timeout_global(Some(timeout))
        .http_status_as_error(false)
        // A redirect would send the body (and the bot token's path) somewhere else.
        .max_redirects(0)
        .user_agent("secrettrace-notifier")
        .build()
        .into()
}

/// A failure as a fixed category: never the error text, which may hold the URL.
fn category(e: &ureq::Error) -> &'static str {
    match e {
        ureq::Error::Timeout(_) => "timeout",
        ureq::Error::HostNotFound => "dns",
        ureq::Error::ConnectionFailed => "connect",
        ureq::Error::Tls(_) | ureq::Error::Rustls(_) => "tls",
        ureq::Error::Io(_) => "io",
        _ => "request",
    }
}

fn status_category(code: u16) -> &'static str {
    const NAMED: [(u16, &str); 8] = [
        (400, "http_400"),
        (401, "http_401"),
        (403, "http_403"),
        (404, "http_404"),
        (429, "http_429"),
        (500, "http_500"),
        (502, "http_502"),
        (503, "http_503"),
    ];
    if let Some((_, name)) = NAMED.iter().find(|(c, _)| *c == code) {
        return name;
    }
    match code {
        300..=399 => "http_redirect",
        400..=499 => "http_4xx",
        _ => "http_5xx",
    }
}

fn finish(response: Result<ureq::http::Response<ureq::Body>, ureq::Error>) -> Result<(), &'static str> {
    let mut response = response.map_err(|e| category(&e))?;
    let code = response.status().as_u16();
    // Drain a little so the connection can be reused; the content is never kept.
    let _ = response.body_mut().with_config().limit(MAX_RESPONSE_BYTES).read_to_vec();
    if (200..300).contains(&code) { Ok(()) } else { Err(status_category(code)) }
}

/// Send one alert to one channel (blocking: run it on a blocking thread).
pub fn send(config: &NotifyConfig, channel: Channel, alert: &DueAlert) -> Result<(), &'static str> {
    let agent = agent(config.request_timeout);
    let public_url = config.public_url.as_deref();
    match channel {
        Channel::Webhook => {
            let hook = config.webhook.as_ref().ok_or("not_configured")?;
            let delivery_id = Uuid::new_v4();
            let body = serde_json::to_vec(&alert.webhook_payload(delivery_id, public_url)).map_err(|_| "encode")?;
            let timestamp = Utc::now().timestamp();
            finish(
                agent
                    .post(&hook.url)
                    .header("content-type", "application/json")
                    .header("x-secrettrace-event", "alert")
                    .header("x-secrettrace-delivery", delivery_id.to_string())
                    .header("x-secrettrace-timestamp", timestamp.to_string())
                    .header("x-secrettrace-signature", signature(&hook.secret, timestamp, &body))
                    .send(&body[..]),
            )
        }
        Channel::Telegram => {
            let tg = config.telegram.as_ref().ok_or("not_configured")?;
            let url = format!("{}/bot{}/sendMessage", tg.api_base, tg.bot_token.expose_secret());
            let body = json!({
                "chat_id": tg.chat_id,
                "text": alert.telegram_text(public_url),
                "disable_web_page_preview": true,
            });
            let body = serde_json::to_vec(&body).map_err(|_| "encode")?;
            finish(agent.post(&url).header("content-type", "application/json").send(&body[..]))
        }
    }
}

/// Claim the alerts due on `channel` (sets the lease) and return them.
pub async fn claim(pool: &PgPool, config: &NotifyConfig, channel: Channel) -> Result<Vec<DueAlert>, sqlx::Error> {
    let repeat = i64::try_from(config.repeat_interval.as_secs()).unwrap_or(i64::MAX);
    let max_age = i64::try_from(config.max_age.as_secs()).unwrap_or(i64::MAX);
    sqlx::query_as(
        "WITH due AS (
             SELECT a.id FROM alerts a
             LEFT JOIN alert_deliveries d ON d.alert_id = a.id AND d.channel = $1
             WHERE a.status = 'open' AND a.severity >= $2
               AND a.updated_at > now() - $4 * interval '1 second'
               AND a.occurrences > COALESCE(d.delivered_occurrences, 0)
               AND (d.delivered_at IS NULL OR d.delivered_at <= now() - $3 * interval '1 second')
               AND (d.retry_at IS NULL OR d.retry_at <= now())
             ORDER BY a.updated_at
             LIMIT $5
         ),
         claimed AS (
             INSERT INTO alert_deliveries (alert_id, channel, retry_at)
             SELECT id, $1, now() + $6 * interval '1 second' FROM due
             ON CONFLICT (alert_id, channel) DO UPDATE SET retry_at = EXCLUDED.retry_at
                 WHERE alert_deliveries.retry_at IS NULL OR alert_deliveries.retry_at <= now()
             RETURNING alert_id, delivered_occurrences
         )
         SELECT a.id, a.rule, a.severity, a.secret_id, a.occurrences, a.context, a.created_at, a.updated_at,
                c.delivered_occurrences
         FROM claimed c JOIN alerts a ON a.id = c.alert_id
         ORDER BY a.updated_at",
    )
    .bind(channel.as_str())
    .bind(config.min_severity)
    .bind(repeat)
    .bind(max_age)
    .bind(BATCH)
    .bind(LEASE_SECS)
    .fetch_all(pool)
    .await
}

/// Record the outcome of one delivery.
pub async fn record(
    pool: &PgPool,
    channel: Channel,
    alert: &DueAlert,
    outcome: Result<(), &'static str>,
) -> Result<(), sqlx::Error> {
    match outcome {
        Ok(()) => {
            sqlx::query(
                "UPDATE alert_deliveries SET delivered_occurrences = $3, delivered_at = now(), attempts = 0,
                        retry_at = NULL, last_error = NULL
                 WHERE alert_id = $1 AND channel = $2",
            )
            .bind(alert.id)
            .bind(channel.as_str())
            .bind(alert.occurrences)
            .execute(pool)
            .await?;
        }
        Err(category) => {
            // 30 s, 1 min, 2 min, … up to an hour.
            sqlx::query(
                "UPDATE alert_deliveries SET attempts = attempts + 1, last_error = $3,
                        retry_at = now() + LEAST(30 * power(2, LEAST(attempts, 12)), $4) * interval '1 second'
                 WHERE alert_id = $1 AND channel = $2",
            )
            .bind(alert.id)
            .bind(channel.as_str())
            .bind(category)
            .bind(MAX_BACKOFF_SECS)
            .execute(pool)
            .await?;
            tracing::warn!(alert_id = %alert.id, channel = channel.as_str(), error = category, "alert delivery failed");
        }
    }
    Ok(())
}

/// Deliver everything due on `channel`. Returns how many were delivered.
pub async fn deliver_due(
    pool: &PgPool,
    config: &std::sync::Arc<NotifyConfig>,
    channel: Channel,
) -> Result<usize, sqlx::Error> {
    let due = claim(pool, config, channel).await?;
    let mut delivered = 0;
    for alert in due {
        let (cfg, a) = (config.clone(), alert.clone());
        let outcome = tokio::task::spawn_blocking(move || send(&cfg, channel, &a)).await.unwrap_or(Err("panic"));
        if outcome.is_ok() {
            delivered += 1;
            tracing::info!(alert_id = %alert.id, rule = %alert.rule, channel = channel.as_str(), "alert delivered");
        }
        record(pool, channel, &alert, outcome).await?;
    }
    Ok(delivered)
}

/// The notifier loop, until `shutdown` resolves.
pub async fn run(
    pool: PgPool,
    config: NotifyConfig,
    shutdown: impl std::future::Future<Output = ()>,
) -> Result<(), sqlx::Error> {
    let channels = config.channels();
    tokio::pin!(shutdown);
    if channels.is_empty() {
        tracing::info!(
            "notifications disabled (set ST_NOTIFY_WEBHOOK_URL or ST_NOTIFY_TELEGRAM_BOT_TOKEN and ST_NOTIFY_TELEGRAM_CHAT_ID)"
        );
        shutdown.await;
        return Ok(());
    }
    let names: Vec<&str> = channels.iter().map(|c| c.as_str()).collect();
    tracing::info!(channels = ?names, min_severity = config.min_severity.as_str(), "notifier started");
    let config = std::sync::Arc::new(config);
    let mut tick = tokio::time::interval(config.poll_interval);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            () = &mut shutdown => break,
            _ = tick.tick() => {
                for &channel in &channels {
                    if let Err(e) = deliver_due(&pool, &config, channel).await {
                        tracing::error!(error = %e, channel = channel.as_str(), "cannot deliver alerts");
                    }
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn alert(rule: &str, context: Value) -> DueAlert {
        DueAlert {
            id: Uuid::nil(),
            rule: rule.into(),
            severity: AlertSeverity::Critical,
            secret_id: Some(Uuid::from_u128(7)),
            occurrences: 5,
            context,
            created_at: DateTime::from_timestamp(0, 0).unwrap(),
            updated_at: DateTime::from_timestamp(0, 0).unwrap(),
            delivered_occurrences: 2,
        }
    }

    #[test]
    fn signature_is_hmac_of_timestamp_and_body() {
        let secret = SecretString::from("k".repeat(32));
        let sig = signature(&secret, 1_700_000_000, b"{}");
        assert!(sig.starts_with("v1=") && sig.len() == 3 + 64, "{sig}");
        assert_eq!(sig, signature(&secret, 1_700_000_000, b"{}"));
        assert_ne!(sig, signature(&secret, 1_700_000_001, b"{}"));
        assert_ne!(sig, signature(&SecretString::from("x".repeat(32)), 1_700_000_000, b"{}"));
    }

    #[test]
    fn telegram_text_keeps_places_out() {
        let ctx = json!({ "canary_id": Uuid::from_u128(9), "name": "deploy\nenv", "ip": "203.0.113.9",
                          "user_agent": "curl", "path": "/v1/{token}" });
        let text = alert("canary.triggered", ctx).telegram_text(Some("https://st.example.com"));
        assert!(text.contains("Canary: deploy env"), "{text}");
        assert!(text.contains("Hits: 5 (3 new)"), "{text}");
        assert!(text.ends_with(&format!("https://st.example.com/canaries/{}", Uuid::from_u128(9))), "{text}");
        for leak in ["203.0.113.9", "curl", "/v1/"] {
            assert!(!text.contains(leak), "{leak} in {text}");
        }
        let ctx = json!({ "secret": "prod-db", "owner": "platform", "uri": "https://git.example/x", "path": "a/.env" });
        let text = alert("secret.violation", ctx).telegram_text(None);
        assert!(text.contains("Secret: prod-db") && text.contains("New locations: 3"), "{text}");
        assert!(!text.contains("git.example") && !text.contains(".env"), "{text}");
    }

    #[test]
    fn webhook_payload_has_counts_and_link() {
        let p = alert("secret.violation", json!({ "path": "a/.env" }))
            .webhook_payload(Uuid::from_u128(1), Some("https://st.example.com"));
        assert_eq!(p["alert"]["new_occurrences"], 3);
        assert_eq!(p["alert"]["context"]["path"], "a/.env");
        assert_eq!(p["alert"]["url"], format!("https://st.example.com/secrets/{}", Uuid::from_u128(7)));
    }

    #[test]
    fn debug_hides_secrets() {
        let c = NotifyConfig {
            webhook: Some(Webhook { url: "https://hooks.example/T0k3n".into(), secret: SecretString::from("s3cr3t") }),
            telegram: Some(Telegram {
                bot_token: SecretString::from("123:ABC"),
                chat_id: "-100".into(),
                api_base: TELEGRAM_API.into(),
            }),
            ..NotifyConfig::new()
        };
        let d = format!("{c:?}");
        for s in ["T0k3n", "s3cr3t", "123:ABC"] {
            assert!(!d.contains(s), "{d}");
        }
    }
}
