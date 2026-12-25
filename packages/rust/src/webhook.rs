use std::time::SystemTime;

use aws_lc_rs::hmac;
use base64::{Engine, engine::general_purpose::STANDARD};
use http::HeaderMap;
use serde::Deserialize;
use serde_json::{Map, Value};

use crate::{
    error::{Result, invalid},
    remote::now,
};

const WEBHOOK_AGE: u64 = 300; // seconds

/// Something that happened in your organization.
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct Event {
    /// The same each time an event is sent again: handle each one once.
    #[serde(skip)]
    pub id: String,
    /// The action, as the audit log names it: `member.joined`.
    #[serde(rename = "type")]
    pub kind: String,
    /// When it happened, as RFC 3339 writes it.
    pub timestamp: String,
    /// What it was about.
    #[serde(default)]
    pub data: Map<String, Value>,
}

/// Reads a message sent to one of your webhooks. `secret` is the `whsec_...`
/// shown when it was made, and `body` the raw one, before any JSON parser: the
/// signature is over its bytes. Answer 400 to an error.
pub fn read_webhook(secret: &str, headers: &HeaderMap, body: &[u8]) -> Result<Event> {
    let key = STANDARD
        .decode(secret.trim_start_matches("whsec_"))
        .ok()
        .filter(|key| !key.is_empty())
        .ok_or_else(|| invalid("the webhook secret is not one of Mandra's"))?;
    let header = |name| {
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
    };
    let (id, at) = (header("webhook-id"), header("webhook-timestamp"));
    let seconds = at.parse::<u64>().ok().filter(|_| !id.is_empty());
    let seconds = seconds.ok_or_else(|| invalid("not a webhook message"))?;
    let today = now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    if today.abs_diff(seconds) > WEBHOOK_AGE {
        return Err(invalid("the message is too old"));
    }
    let key = hmac::Key::new(hmac::HMAC_SHA256, &key);
    let signed = [id.as_bytes(), b".", at.as_bytes(), b".", body].concat();
    // Two signatures come while a secret is being replaced.
    let good = header("webhook-signature")
        .split_ascii_whitespace()
        .filter_map(|s| STANDARD.decode(s.strip_prefix("v1,")?).ok())
        .any(|tag| hmac::verify(&key, &signed, &tag).is_ok());
    if !good {
        return Err(invalid("the message is not signed with this secret"));
    }
    let mut event: Event = serde_json::from_slice(body).map_err(|e| invalid(e.to_string()))?;
    event.id = id.to_owned();
    Ok(event)
}
