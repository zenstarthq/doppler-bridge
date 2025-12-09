use axum::{
    body::Bytes,
    extract::State,
    http::{HeaderMap, StatusCode},
    routing::post,
    Router,
};
use clap::{Parser, ValueEnum};
use hmac::{Hmac, Mac};
use serde::Deserialize;
use sha2::Sha256;
use std::sync::Arc;
use tracing::{error, info, warn};

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug)]
enum AuthType {
    BasicAuth { username: String, password: String },
    BearerAuth { token: String },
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
    #[arg(env = "DOKPLOY_API_TOKEN")]
    dokploy_token: String,

    /// ProjectID for Dokploy
    #[arg(short = 'P', long)]
    dokploy_project_id: String,

    /// Optional secret for checking Doppler Signature
    #[arg(env = "DOPPLER_SECRET")]
    doppler_secret: Option<String>,

    /// Authentication type for Dokploy API
    #[arg(long, value_enum, default_value_t = AuthTypeKind::Bearer)]
    auth_type: AuthTypeKind,

    /// Username for basic auth
    #[arg(long, required_if_eq("auth_type", "basic"))]
    auth_username: Option<String>,

    /// Password (basic auth) or token (bearer auth)
    #[arg(long, env = "AUTH_SECRET")]
    auth_secret: String,
}

impl Args {
    fn auth(&self) -> AuthType {
        match self.auth_type {
            AuthTypeKind::Basic => AuthType::BasicAuth {
                username: self.auth_username.clone().unwrap(),
                password: self.auth_secret.clone(),
            },
            AuthTypeKind::Bearer => AuthType::BearerAuth {
                token: self.auth_secret.clone(),
            },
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
    dokploy_host: String,
    dokploy_project_id: String,
    auth: Arc<AuthType>,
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

    // TODO: Update environment variables and trigger Dokploy deployment here

    StatusCode::OK
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt::init();

    let args = Args::parse();

    let state = AppState {
        doppler_secret: args.doppler_secret.clone(),
        dokploy_host: args.dokploy_host.clone(),
        dokploy_project_id: args.dokploy_project_id.clone(),
        auth: Arc::new(args.auth()),
    };

    let app = Router::new()
        .route("/webhook", post(webhook_handler))
        .with_state(state);

    let addr = format!("0.0.0.0:{}", args.port);
    info!("Starting server on {}", addr);

    let listener = tokio::net::TcpListener::bind(&addr).await.unwrap();
    axum::serve(listener, app).await.unwrap();
}
