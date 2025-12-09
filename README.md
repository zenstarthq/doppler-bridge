# Doppler Bridge

A lightweight bridge service that syncs secrets from [Doppler](https://doppler.com) to [Dokploy](https://dokploy.com) applications. When secrets change in Doppler, this service automatically updates the environment variables in your Dokploy application and triggers a redeploy.

## How It Works

1. Doppler sends a webhook when secrets are updated
2. Doppler Bridge validates the request (auth + optional signature verification)
3. Fetches the latest secrets from Doppler API
4. Updates the environment variables in Dokploy
5. Triggers a redeploy of the application

## Installation

```bash
cargo build --release
```

The binary will be at `target/release/doppler-bridge`.

## Configuration

### Environment Variables

| Variable | Required | Description |
|----------|----------|-------------|
| `PORT` | No | Port to listen on (default: 3000) |
| `DOKPLOY_HOST` | Yes | Your Dokploy instance URL (e.g., `https://dokploy.example.com`) |
| `DOKPLOY_API_TOKEN` | Yes | API token for Dokploy |
| `DOKPLOY_APPLICATION_ID` | Yes | The application ID to update |
| `DOPPLER_TOKEN` | Yes | Doppler service token for fetching secrets |
| `DOPPLER_SECRET` | No | Webhook signing secret for signature verification |
| `AUTH_SECRET` | No | Password (basic auth) or token (bearer auth) for webhook authentication |

### CLI Arguments

```
doppler-bridge [OPTIONS]

Options:
  -p, --port <PORT>                          Port to listen on [env: PORT] [default: 3000]
  -H, --dokploy-host <DOKPLOY_HOST>          Host of Dokploy [env: DOKPLOY_HOST]
  -a, --dokploy-application-id <ID>          Application ID for Dokploy [env: DOKPLOY_APPLICATION_ID]
      --auth-type <AUTH_TYPE>                Authentication type [default: bearer] [possible values: basic, bearer]
      --auth-username <AUTH_USERNAME>        Username for basic auth (required if auth-type=basic)
      --auth-secret <AUTH_SECRET>            Password or token for authentication [env: AUTH_SECRET]
  -h, --help                                 Print help
  -V, --version                              Print version
```

## Getting Tokens

### Dokploy API Token

1. Log into your Dokploy dashboard
2. Go to **Settings** > **API Tokens** (or Profile > API)
3. Click **Generate Token**
4. Copy the token and set it as `DOKPLOY_API_TOKEN`

### Dokploy Application ID

1. In your Dokploy dashboard, navigate to your application
2. The application ID is in the URL: `https://dokploy.example.com/project/<project-id>/services/application/<application-id>`
3. Alternatively, check the application settings page

### Doppler Service Token

**Via CLI:**

```bash
# Get token for current project/config
doppler configs tokens create --name "doppler-bridge" --plain

# Or for a specific project and config
doppler configs tokens create --project your-project --config prd --name "doppler-bridge" --plain
```

**Via Dashboard:**

1. Log into the [Doppler Dashboard](https://dashboard.doppler.com)
2. Select your project and config (environment)
3. Go to **Access** > **Service Tokens**
4. Click **Generate** and select read access
5. Copy the token and set it as `DOPPLER_TOKEN`

### Doppler Webhook Secret (Optional)

1. In Doppler, go to **Integrations** > **Webhooks**
2. When creating/editing a webhook, you can set a **Signing Secret**
3. Copy this secret and set it as `DOPPLER_SECRET`

## Setting Up the Doppler Webhook

1. In Doppler, go to **Integrations** > **Webhooks**
2. Click **Add Webhook**
3. Configure the webhook:
   - **URL**: `https://your-bridge-host.com/webhook`
   - **Authentication**:
     - For Bearer auth: Add header `Authorization: Bearer <your-auth-secret>`
     - For Basic auth: Add header `Authorization: Basic <base64(username:password)>`
   - **Signing Secret** (optional): Set a secret for signature verification
4. Select the projects/configs to trigger on
5. Save the webhook

## Running

### Basic Example (Bearer Auth)

```bash
export DOKPLOY_HOST="https://dokploy.example.com"
export DOKPLOY_API_TOKEN="your-dokploy-token"
export DOKPLOY_APPLICATION_ID="your-app-id"
export DOPPLER_TOKEN="dp.st.xxx"
export AUTH_SECRET="your-webhook-secret"

./doppler-bridge
```

### With Basic Auth

```bash
./doppler-bridge \
  --dokploy-host "https://dokploy.example.com" \
  --dokploy-application-id "your-app-id" \
  --auth-type basic \
  --auth-username "webhook" \
  --auth-secret "password123"
```

### With Doppler Signature Verification

```bash
export DOPPLER_SECRET="whsec_xxx"  # From Doppler webhook settings
./doppler-bridge
```

## Docker

```dockerfile
FROM rust:1.83 AS builder
WORKDIR /app
COPY . .
RUN cargo build --release

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=builder /app/target/release/doppler-bridge /usr/local/bin/
ENTRYPOINT ["doppler-bridge"]
```

```bash
docker build -t doppler-bridge .
docker run -p 3000:3000 \
  -e DOKPLOY_HOST="https://dokploy.example.com" \
  -e DOKPLOY_API_TOKEN="xxx" \
  -e DOKPLOY_APPLICATION_ID="xxx" \
  -e DOPPLER_TOKEN="xxx" \
  -e AUTH_SECRET="xxx" \
  doppler-bridge
```

## License

MIT
