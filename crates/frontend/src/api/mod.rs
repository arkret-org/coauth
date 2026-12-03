pub mod types;

use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::config::api_base_url;

fn make_client() -> Client {
    Client::new()
}

/// Try to extract an error message from a non-2xx response body.
async fn extract_error(response: reqwest::Response) -> String {
    let status = response.status();
    if status == reqwest::StatusCode::UNAUTHORIZED
        && response
            .url()
            .query_pairs()
            .any(|(key, _)| key == "principal_id")
    {
        return crate::translations::t("ui-session-account-mismatch");
    }
    match response.json::<Value>().await {
        Ok(body) => {
            if let Some(err) = body.get("error").and_then(|v| v.as_str()) {
                err.to_owned()
            } else {
                format!("Request failed ({status})")
            }
        }
        Err(_) => format!("Request failed ({status})"),
    }
}

/// Execute a GET request to the REST API.
pub async fn api_get<T: for<'de> Deserialize<'de>>(path: &str) -> Result<T, String> {
    let url = format!("{}{}", api_base_url(), path);
    let client = make_client();

    let response = client
        .get(&url)
        .timeout(std::time::Duration::from_secs(
            match path.split('?').next().unwrap_or(path) {
                "/account/auth/providers" | "/self/viewer" | "/site-config" => 5,
                _ => 15,
            },
        ))
        .send()
        .await
        .map_err(|e| format!("API request failed: {e}"))?;

    if !response.status().is_success() {
        return Err(extract_error(response).await);
    }

    response
        .json()
        .await
        .map_err(|e| format!("Failed to parse API response: {e}"))
}

/// Execute a POST request to the REST API.
pub async fn api_post<T: for<'de> Deserialize<'de>>(
    path: &str,
    body: impl Serialize,
) -> Result<T, String> {
    let url = format!("{}{}", api_base_url(), path);
    let client = make_client();

    let response = client
        .post(&url)
        .timeout(std::time::Duration::from_secs(60))
        .header("Content-Type", "application/json")
        .json(&body)
        .send()
        .await
        .map_err(|e| format!("API request failed: {e}"))?;

    if !response.status().is_success() {
        return Err(extract_error(response).await);
    }

    response
        .json()
        .await
        .map_err(|e| format!("Failed to parse API response: {e}"))
}

/// Execute a PUT request to the REST API.
pub async fn api_put<T: for<'de> Deserialize<'de>>(path: &str, body: Value) -> Result<T, String> {
    let url = format!("{}{}", api_base_url(), path);
    let client = make_client();

    let response = client
        .put(&url)
        .timeout(std::time::Duration::from_secs(60))
        .header("Content-Type", "application/json")
        .json(&body)
        .send()
        .await
        .map_err(|e| format!("API request failed: {e}"))?;

    if !response.status().is_success() {
        return Err(extract_error(response).await);
    }

    response
        .json()
        .await
        .map_err(|e| format!("Failed to parse API response: {e}"))
}

/// Execute a PATCH request to the REST API.
pub async fn api_patch<T: for<'de> Deserialize<'de>>(path: &str, body: Value) -> Result<T, String> {
    let url = format!("{}{}", api_base_url(), path);
    let client = make_client();

    let response = client
        .patch(&url)
        .timeout(std::time::Duration::from_secs(60))
        .header("Content-Type", "application/json")
        .json(&body)
        .send()
        .await
        .map_err(|e| format!("API request failed: {e}"))?;

    if !response.status().is_success() {
        return Err(extract_error(response).await);
    }

    response
        .json()
        .await
        .map_err(|e| format!("Failed to parse API response: {e}"))
}

/// Execute a DELETE request to the REST API.
pub async fn api_delete<T: for<'de> Deserialize<'de>>(path: &str) -> Result<T, String> {
    let url = format!("{}{}", api_base_url(), path);
    let client = make_client();

    let response = client
        .delete(&url)
        .timeout(std::time::Duration::from_secs(60))
        .send()
        .await
        .map_err(|e| format!("API request failed: {e}"))?;

    if !response.status().is_success() {
        return Err(extract_error(response).await);
    }

    response
        .json()
        .await
        .map_err(|e| format!("Failed to parse API response: {e}"))
}
