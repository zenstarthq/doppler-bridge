use axum::{
    body::Bytes,
    extract::State,
    http::{header::AUTHORIZATION, HeaderMap, StatusCode},
    middleware::{self, Next},
    routing::post,
    Router,
};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use clap::{Parser, ValueEnum};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::{collections::HashMap, sync::Arc, time::Duration};
use tracing::{debug, error, info, warn};

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone)]
enum AuthType {
    Basic { username: String, password: String },
    Bearer { token: String },
}

#[derive(Debug, Clone, ValueEnum)]
enum AuthTypeKind {
    Basic,
    Bearer,
}

/// Doppler Bridge - Bridge to Doppler Webhooks and Dokploy
#[derive(Parser, Debug)]
#[command(author, version, about, long_about = None)]
struct Args {
    /// Port to listen on for incoming webhooks
    #[arg(short, long, env = "PORT", default_value_t = 3000)]
    port: u16,

    /// Host of dokploy
    #[arg(short = 'H', long, env = "DOKPLOY_HOST")]
    dokploy_host: String,

    /// API token to access Dokploy
    #[arg(long, env = "DOKPLOY_API_TOKEN")]
    dokploy_token: String,

    /// Application ID for Dokploy
    #[arg(short = 'a', long, env = "DOKPLOY_APPLICATION_ID")]
    dokploy_application_id: String,

    /// Doppler API Token
    #[arg(long, env = "DOPPLER_TOKEN")]
    doppler_token: String,

    /// Optional secret for checking Doppler Signature
    #[arg(long, env = "DOPPLER_SECRET")]
    doppler_secret: Option<String>,

    /// Authentication type for webhook endpoint
    #[arg(long, value_enum, env = "AUTH_TYPE")]
    auth_type: Option<AuthTypeKind>,

    /// Username for basic auth
    #[arg(long, required_if_eq("auth_type", "basic"))]
    auth_username: Option<String>,

    /// Password (basic auth) or token (bearer auth)
    #[arg(long, env = "AUTH_SECRET")]
    auth_secret: Option<String>,
}

impl Args {
    fn auth(&self) -> Option<AuthType> {
        match (&self.auth_type, &self.auth_secret) {
            (Some(AuthTypeKind::Basic), Some(secret)) => Some(AuthType::Basic {
                username: self.auth_username.clone().unwrap(),
                password: secret.clone(),
            }),
            (Some(AuthTypeKind::Bearer), Some(secret)) => Some(AuthType::Bearer {
                token: secret.clone(),
            }),
            // Default to bearer if secret is provided without type
            (None, Some(secret)) => Some(AuthType::Bearer {
                token: secret.clone(),
            }),
            _ => None,
        }
    }
}

#[derive(Debug, Deserialize)]
struct DopplerWebhook {
    #[serde(rename = "type")]
    event_type: String,
    config: ConfigInfo,
    project: ProjectInfo,
    workplace: WorkplaceInfo,
    diff: SecretsDiff,
}

#[derive(Debug, Deserialize)]
struct ConfigInfo {
    name: String,
    environment: String,
    project: String,
}

#[derive(Debug, Deserialize)]
struct ProjectInfo {
    id: String,
    name: String,
    description: Option<String>,
}

#[derive(Debug, Deserialize)]
struct WorkplaceInfo {
    id: String,
    name: String,
}

#[derive(Debug, Deserialize)]
struct SecretsDiff {
    added: Vec<String>,
    removed: Vec<String>,
    updated: Vec<String>,
}

#[derive(Clone)]
struct AppState {
    doppler_secret: Option<String>,
    doppler_token: String,
    dokploy_host: String,
    dokploy_token: String,
    dokploy_application_id: String,
    http_client: reqwest::Client,
    auth: Option<Arc<AuthType>>,
}

/// Request body for Dokploy saveEnvironment endpoint
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct SaveEnvironmentRequest {
    application_id: String,
    env: String,
}

/// Middleware to verify authentication on incoming requests
async fn auth_middleware(
    State(state): State<AppState>,
    request: axum::extract::Request,
    next: Next,
) -> Result<axum::response::Response, StatusCode> {
    // Skip auth check if no auth is configured
    let Some(ref auth) = state.auth else {
        return Ok(next.run(request).await);
    };

    let auth_header = request
        .headers()
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok());

    let authenticated = match (&**auth, auth_header) {
        (AuthType::Bearer { token }, Some(header)) => {
            header == format!("Bearer {}", token) || header == token.as_str()
        }
        (AuthType::Basic { username, password }, Some(header)) => {
            if let Some(encoded) = header.strip_prefix("Basic ") {
                if let Ok(decoded) = BASE64.decode(encoded) {
                    if let Ok(credentials) = String::from_utf8(decoded) {
                        let expected = format!("{}:{}", username, password);
                        credentials == expected
                    } else {
                        false
                    }
                } else {
                    false
                }
            } else {
                false
            }
        }
        _ => false,
    };

    if authenticated {
        Ok(next.run(request).await)
    } else {
        warn!("Unauthorized request - invalid or missing credentials");
        Err(StatusCode::UNAUTHORIZED)
    }
}

async fn fetch_doppler_secrets(
    client: &reqwest::Client,
    token: &str,
    project: &str,
    config: &str,
) -> Result<HashMap<String, String>, String> {
    let url = format!(
        "https://api.doppler.com/v3/configs/config/secrets/download?project={}&config={}&format=json",
        project, config
    );

    debug!(url = %url, project = %project, config = %config, "Fetching secrets from Doppler API");

    let response = client
        .get(&url)
        .bearer_auth(token)
        .send()
        .await
        .map_err(|e| {
            if e.is_timeout() {
                error!(error = %e, url = %url, "Timeout while fetching secrets from Doppler");
                format!("Timeout fetching secrets from Doppler: {}", e)
            } else if e.is_connect() {
                error!(error = %e, url = %url, "Connection error while fetching secrets from Doppler");
                format!("Connection error fetching secrets from Doppler: {}", e)
            } else {
                error!(error = %e, url = %url, "Failed to fetch secrets from Doppler");
                format!("Failed to fetch secrets from Doppler: {}", e)
            }
        })?;

    let status = response.status();
    debug!(status = %status, "Received response from Doppler API");

    if !status.is_success() {
        let error_body = response.text().await.unwrap_or_default();
        error!(status = %status, body = %error_body, "Doppler API returned error");
        return Err(format!("Doppler API returned error: {} - {}", status, error_body));
    }

    response
        .json::<HashMap<String, String>>()
        .await
        .map_err(|e| {
            error!(error = %e, "Failed to parse Doppler secrets response");
            format!("Failed to parse Doppler secrets response: {}", e)
        })
}

/// Convert secrets HashMap to .env format string
fn secrets_to_env_string(secrets: &HashMap<String, String>) -> String {
    secrets
        .iter()
        .map(|(key, value)| {
            // Escape double quotes and wrap value in quotes if it contains special characters
            let escaped_value = value.replace('\\', "\\\\").replace('"', "\\\"");
            if value.contains(' ') || value.contains('\n') || value.contains('"') {
                format!("{}=\"{}\"", key, escaped_value)
            } else {
                format!("{}={}", key, value)
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Update environment variables in Dokploy
async fn update_dokploy_environment(
    client: &reqwest::Client,
    host: &str,
    token: &str,
    application_id: &str,
    env_string: &str,
) -> Result<(), String> {
    let url = format!("{}/api/application.saveEnvironment", host.trim_end_matches('/'));

    debug!(url = %url, application_id = %application_id, "Updating Dokploy environment");

    let request_body = SaveEnvironmentRequest {
        application_id: application_id.to_string(),
        env: env_string.to_string(),
    };

    let response = client
        .post(&url)
        .header("x-api-key", token)
        .json(&request_body)
        .send()
        .await
        .map_err(|e| {
            if e.is_timeout() {
                error!(error = %e, url = %url, "Timeout while updating Dokploy environment");
                format!("Timeout updating Dokploy environment: {}", e)
            } else if e.is_connect() {
                error!(error = %e, url = %url, "Connection error while updating Dokploy environment");
                format!("Connection error updating Dokploy environment: {}", e)
            } else {
                error!(error = %e, url = %url, "Failed to update Dokploy environment");
                format!("Failed to update Dokploy environment: {}", e)
            }
        })?;

    let status = response.status();
    debug!(status = %status, "Received response from Dokploy saveEnvironment API");

    if !status.is_success() {
        let error_body = response.text().await.unwrap_or_default();
        error!(status = %status, body = %error_body, "Dokploy saveEnvironment API returned error");
        return Err(format!("Dokploy API returned error: {} - {}", status, error_body));
    }

    Ok(())
}

/// Request body for Dokploy redeploy endpoint
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct RedeployRequest {
    application_id: String,
}

/// Redeploy application in Dokploy
async fn redeploy_dokploy_application(
    client: &reqwest::Client,
    host: &str,
    token: &str,
    application_id: &str,
) -> Result<(), String> {
    let url = format!("{}/api/application.redeploy", host.trim_end_matches('/'));

    debug!(url = %url, application_id = %application_id, "Triggering Dokploy redeploy");

    let request_body = RedeployRequest {
        application_id: application_id.to_string(),
    };

    let response = client
        .post(&url)
        .header("x-api-key", token)
        .json(&request_body)
        .send()
        .await
        .map_err(|e| {
            if e.is_timeout() {
                error!(error = %e, url = %url, "Timeout while triggering Dokploy redeploy");
                format!("Timeout triggering Dokploy redeploy: {}", e)
            } else if e.is_connect() {
                error!(error = %e, url = %url, "Connection error while triggering Dokploy redeploy");
                format!("Connection error triggering Dokploy redeploy: {}", e)
            } else {
                error!(error = %e, url = %url, "Failed to redeploy Dokploy application");
                format!("Failed to redeploy Dokploy application: {}", e)
            }
        })?;

    let status = response.status();
    debug!(status = %status, "Received response from Dokploy redeploy API");

    if !status.is_success() {
        let error_body = response.text().await.unwrap_or_default();
        error!(status = %status, body = %error_body, "Dokploy redeploy API returned error");
        return Err(format!("Dokploy redeploy API returned error: {} - {}", status, error_body));
    }

    Ok(())
}

fn verify_signature(secret: &str, body: &[u8], signature: &str) -> bool {
    let Some(hex_sig) = signature.strip_prefix("sha256=") else {
        return false;
    };

    let Ok(expected) = hex::decode(hex_sig) else {
        return false;
    };

    let Ok(mut mac) = HmacSha256::new_from_slice(secret.as_bytes()) else {
        return false;
    };

    mac.update(body);
    mac.verify_slice(&expected).is_ok()
}

async fn webhook_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> StatusCode {
    if let Some(ref secret) = state.doppler_secret {
        let signature = headers
            .get("x-doppler-signature")
            .and_then(|v| v.to_str().ok());

        match signature {
            Some(sig) if verify_signature(secret, &body, sig) => {
                info!("Webhook signature verified");
            }
            Some(_) => {
                warn!("Invalid webhook signature");
                return StatusCode::UNAUTHORIZED;
            }
            None => {
                warn!("Missing webhook signature header");
                return StatusCode::UNAUTHORIZED;
            }
        }
    }

    let payload: DopplerWebhook = match serde_json::from_slice(&body) {
        Ok(p) => p,
        Err(e) => {
            error!("Failed to parse webhook payload: {}", e);
            return StatusCode::BAD_REQUEST;
        }
    };

    info!(
        event_type = %payload.event_type,
        project = %payload.project.name,
        config = %payload.config.name,
        environment = %payload.config.environment,
        added = ?payload.diff.added,
        removed = ?payload.diff.removed,
        updated = ?payload.diff.updated,
        "Received Doppler webhook"
    );

    // Fetch secrets from Doppler
    let secrets = match fetch_doppler_secrets(
        &state.http_client,
        &state.doppler_token,
        &payload.config.project,
        &payload.config.name,
    )
    .await
    {
        Ok(s) => s,
        Err(e) => {
            error!("Failed to fetch secrets from Doppler: {}", e);
            return StatusCode::INTERNAL_SERVER_ERROR;
        }
    };

    info!(secret_count = secrets.len(), "Fetched secrets from Doppler");

    // Convert to env string format
    let env_string = secrets_to_env_string(&secrets);

    // Update Dokploy environment
    if let Err(e) = update_dokploy_environment(
        &state.http_client,
        &state.dokploy_host,
        &state.dokploy_token,
        &state.dokploy_application_id,
        &env_string,
    )
    .await
    {
        error!("Failed to update Dokploy environment: {}", e);
        return StatusCode::INTERNAL_SERVER_ERROR;
    }

    info!(
        application_id = %state.dokploy_application_id,
        "Successfully updated Dokploy environment"
    );

    // Redeploy the application
    if let Err(e) = redeploy_dokploy_application(
        &state.http_client,
        &state.dokploy_host,
        &state.dokploy_token,
        &state.dokploy_application_id,
    )
    .await
    {
        error!("Failed to redeploy Dokploy application: {}", e);
        return StatusCode::INTERNAL_SERVER_ERROR;
    }

    info!(
        application_id = %state.dokploy_application_id,
        "Successfully triggered Dokploy redeploy"
    );

    StatusCode::OK
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt::init();

    let args = Args::parse();

    let http_client = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .connect_timeout(Duration::from_secs(10))
        .build()
        .expect("Failed to create HTTP client");

    info!("HTTP client configured with 30s request timeout, 10s connect timeout");
    let auth = args.auth().map(Arc::new);

    if auth.is_none() {
        warn!("No authentication configured - webhook endpoint is unprotected");
    }

    let state = AppState {
        doppler_secret: args.doppler_secret,
        doppler_token: args.doppler_token,
        dokploy_host: args.dokploy_host,
        dokploy_token: args.dokploy_token,
        dokploy_application_id: args.dokploy_application_id,
        http_client,
        auth,
    };

    let app = Router::new()
        .route("/webhook", post(webhook_handler))
        .layer(middleware::from_fn_with_state(state.clone(), auth_middleware))
        .with_state(state);

    let addr = format!("0.0.0.0:{}", args.port);
    info!("Starting server on {}", addr);

    let listener = tokio::net::TcpListener::bind(&addr).await.unwrap();
    axum::serve(listener, app).await.unwrap();
}
