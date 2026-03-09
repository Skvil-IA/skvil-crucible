/// Best-effort callback notification after job completion.
///
/// When a submitter provides a `callback_url`, the worker POSTs the analysis
/// result there once the job finishes.  Failures are logged but never propagate
/// — they must not block job processing.
///
/// Security:
///   - URL is validated against SSRF (no internal IPs / metadata endpoints).
///   - The shared secret is NEVER sent as a header. Instead, we send
///     `X-Crucible-Signature: sha256=HMAC(secret, body)` so receivers can
///     verify authenticity without the secret ever leaving the server.
///   - Requests have a 10 s timeout to prevent slow-loris worker stalls.
use reqwest::Client;
use std::time::Duration;

use crate::models::CallbackPayload;

/// Request timeout for callback delivery.
const CALLBACK_TIMEOUT: Duration = Duration::from_secs(10);

/// Validate that a callback URL does not target internal/metadata endpoints.
fn is_safe_callback_url(url: &str) -> bool {
    let parsed = match url::Url::parse(url) {
        Ok(u) => u,
        Err(_) => return false,
    };

    // Must be HTTPS
    if parsed.scheme() != "https" {
        return false;
    }

    let host = match parsed.host_str() {
        Some(h) => h.to_lowercase(),
        None => return false,
    };

    // Block localhost variants
    if host == "localhost"
        || host == "127.0.0.1"
        || host == "::1"
        || host == "[::1]"
        || host == "0.0.0.0"
    {
        return false;
    }

    // Block AWS/GCP/Azure metadata endpoints
    if host == "169.254.169.254" || host == "metadata.google.internal" {
        return false;
    }

    // Block private IP ranges (10.x, 172.16-31.x, 192.168.x)
    if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
        if ip.is_private() || ip.is_loopback() || ip.is_link_local() {
            return false;
        }
        // 169.254.x.x link-local
        if ip.octets()[0] == 169 && ip.octets()[1] == 254 {
            return false;
        }
    }

    true
}

/// Compute HMAC-SHA256 signature: `sha256=hex(HMAC(secret, body))`.
fn compute_signature(secret: &str, body: &[u8]) -> String {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;

    type HmacSha256 = Hmac<Sha256>;
    let mut mac =
        HmacSha256::new_from_slice(secret.as_bytes()).expect("HMAC accepts any key length");
    mac.update(body);
    let result = mac.finalize();
    format!("sha256={}", hex::encode(result.into_bytes()))
}

pub async fn notify(
    client: &Client,
    callback_url: &str,
    callback_secret: Option<&str>,
    payload: &CallbackPayload,
) {
    // SSRF protection: reject internal/metadata URLs
    if !is_safe_callback_url(callback_url) {
        tracing::warn!(
            url = %callback_url,
            "callback rejected: URL targets internal or non-HTTPS endpoint"
        );
        return;
    }

    let body = match serde_json::to_vec(payload) {
        Ok(b) => b,
        Err(e) => {
            tracing::warn!("callback payload serialization failed: {e}");
            return;
        }
    };

    let mut req = client
        .post(callback_url)
        .header("Content-Type", "application/json")
        .body(body.clone())
        .timeout(CALLBACK_TIMEOUT);

    // HMAC signature instead of raw secret — the secret never leaves the server
    if let Some(secret) = callback_secret {
        let signature = compute_signature(secret, &body);
        req = req.header("X-Crucible-Signature", signature);
    }

    match req.send().await {
        Ok(resp) if resp.status().is_success() => {
            tracing::info!(
                url = %callback_url,
                scan_id = ?payload.scan_id,
                "callback delivered"
            );
        }
        Ok(resp) => {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            tracing::warn!(
                url = %callback_url,
                %status,
                body = %body,
                "callback rejected by receiver"
            );
        }
        Err(e) => {
            tracing::warn!(url = %callback_url, "callback failed: {e:#}");
        }
    }
}
