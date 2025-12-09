use clap::{Parser, ValueEnum};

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
    // Host of dokploy
    #[arg(short, long, env = "DOKPLOY_HOST")]
    dokploy_host: String,

    // API token to access Dokploy
    #[arg(env = "DOKPLOY_API_TOKEN")]
    dokploy_token: String,

    // ProjectID for Dokploy
    #[arg(short, long)]
    dokploy_project_id: String,

    // Optional secret for checking Doppler Signature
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

fn main() {
    let args = Args::parse();
    println!("{:?}", args);
}
