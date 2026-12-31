//! VirusTotal MCP HTTP Server with OAuth 2.1 Authentication
//!
//! This example demonstrates how to run the VirusTotal MCP server with OAuth 2.1
//! authentication support, providing secure access through the OAuth 2.1 authorization
//! flow with PKCE (Proof Key for Code Exchange).
//!
//! # Features
//!
//! - **OAuth 2.1 Flow**: Complete authorization code flow with PKCE
//! - **Session Management**: Secure session handling with CSRF protection
//! - **Token Management**: Access token and refresh token support
//! - **MCP Inspector Compatible**: Works with MCP Inspector and other OAuth-capable clients
//!
//! # Usage
//!
//! ```bash
//! # Set required environment variables
//! export VIRUSTOTAL_API_KEY="your_virustotal_api_key"
//! export HTTP_ADDR="127.0.0.1:3000"
//! export OAUTH_CLIENT_ID="virustotal-mcp-client"
//! export OAUTH_AUTH_SERVER_URL="http://localhost:8080"
//! export OAUTH_REDIRECT_URI="http://127.0.0.1:3000/oauth/callback"
//!
//! # Run the server
//! cargo run --example mcp_http_server_oauth --features mcp-oauth
//! ```
//!
//! # OAuth Flow
//!
//! 1. Start authorization: GET /oauth/authorize, on the same host as `OAUTH_REDIRECT_URI`,
//!    because the sign-in cookie belongs to that host
//! 2. User is redirected to authorization server
//! 3. Authorization server redirects back to the path of `OAUTH_REDIRECT_URI`
//!    (`/oauth/callback` by default) with code
//! 4. Server exchanges code for access token
//! 5. Client uses access token for MCP requests
//!
//! # Environment Variables
//!
//! | Variable | Description | Default |
//! |----------|-------------|---------|
//! | `VIRUSTOTAL_API_KEY` | VirusTotal API key | Required |
//! | `HTTP_ADDR` | Server bind address | `127.0.0.1:3000` |
//! | `OAUTH_CLIENT_ID` | OAuth client ID | `virustotal-mcp-client` |
//! | `OAUTH_CLIENT_SECRET` | OAuth client secret | None (public client) |
//! | `OAUTH_AUTH_SERVER_URL` | Authorization server URL | `http://localhost:8080` |
//! | `OAUTH_REDIRECT_URI` | OAuth redirect URI | `http://<HTTP_ADDR>/oauth/callback` |
//! | `OAUTH_SCOPES` | Comma-separated scopes | `mcp,profile` |

#[cfg(feature = "mcp-oauth")]
use std::{env, net::SocketAddr};
#[cfg(feature = "mcp-oauth")]
use virustotal_rs::{
    ApiTier,
    mcp::{
        oauth::{OAuthConfig, OAuthState},
        transport::ServerConfig,
    },
};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(not(feature = "mcp-oauth"))]
    {
        eprintln!("This example requires the 'mcp-oauth' feature to be enabled.");
        eprintln!("Run with: cargo run --example mcp_http_server_oauth --features mcp-oauth");
        std::process::exit(1);
    }

    #[cfg(feature = "mcp-oauth")]
    run().await
}

#[cfg(feature = "mcp-oauth")]
async fn run() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_target(false)
        .with_thread_ids(true)
        .with_level(true)
        .with_ansi(true)
        .init();

    let api_key = env::var("VIRUSTOTAL_API_KEY")
        .expect("VIRUSTOTAL_API_KEY environment variable is required");

    let http_addr = env::var("HTTP_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:3000".to_string())
        .parse::<SocketAddr>()
        .expect("Invalid HTTP_ADDR format");

    let api_tier = match env::var("VIRUSTOTAL_API_TIER").as_deref() {
        Ok("Premium") => ApiTier::Premium,
        _ => ApiTier::Public,
    };

    let oauth_config = load_oauth_config(http_addr)?;
    let debug = env::var("DEBUG").is_ok();

    println!("{}", startup_text(http_addr, &oauth_config)?);

    let config = ServerConfig::new()
        .api_key(api_key)
        .api_tier(api_tier)
        .http_addr(http_addr)
        .debug(debug)
        .with_oauth(oauth_config);

    if let Err(e) = config.run().await {
        eprintln!("❌ Server error: {}", e);
        std::process::exit(1);
    }
    Ok(())
}

#[cfg(feature = "mcp-oauth")]
fn load_oauth_config(http_addr: SocketAddr) -> Result<OAuthConfig, Box<dyn std::error::Error>> {
    let client_id =
        env::var("OAUTH_CLIENT_ID").unwrap_or_else(|_| "virustotal-mcp-client".to_string());
    let auth_server_url =
        env::var("OAUTH_AUTH_SERVER_URL").unwrap_or_else(|_| "http://localhost:8080".to_string());

    let mut oauth_config = OAuthConfig::new(client_id, auth_server_url);

    if let Ok(client_secret) = env::var("OAUTH_CLIENT_SECRET") {
        oauth_config = oauth_config.with_client_secret(client_secret);
    }

    if let Ok(redirect_uri) = env::var("OAUTH_REDIRECT_URI") {
        oauth_config = oauth_config.with_redirect_uri(redirect_uri);
    } else {
        oauth_config =
            oauth_config.with_redirect_uri(format!("http://{}/oauth/callback", http_addr));
    }

    if let Some(scopes) = OAuthConfig::scopes_from_env() {
        oauth_config = oauth_config.with_scopes(scopes);
    }

    Ok(oauth_config)
}

/// Describe the settings, the routes that the server registers and the sign-in steps.
#[cfg(feature = "mcp-oauth")]
fn startup_text(
    http_addr: SocketAddr,
    oauth_config: &OAuthConfig,
) -> Result<String, Box<dyn std::error::Error>> {
    // The server answers the callback on this path, so ask the same code for it.
    let state = OAuthState::new(oauth_config.clone())?;
    let callback_path = state.callback_path();
    // The sign-in cookie is only sent back to the host that set it, so start there.
    let sign_in_origin = url::Url::parse(&oauth_config.redirect_uri)?
        .origin()
        .ascii_serialization();
    let client_id = &oauth_config.client_id;
    let auth_server = &oauth_config.auth_server_url;
    let redirect_uri = &oauth_config.redirect_uri;
    let scopes = oauth_config.scopes.join(", ");
    let pkce = if oauth_config.use_pkce {
        "Enabled"
    } else {
        "Disabled"
    };

    Ok(format!(
        "\
🚀 Starting VirusTotal MCP Server with OAuth 2.1 Authentication
📍 Server Address: {http_addr}
🔐 OAuth Client ID: {client_id}
🔗 Auth Server: {auth_server}
↩️  Redirect URI: {redirect_uri}
🎯 Scopes: {scopes}
🔒 PKCE: {pkce}

📋 Available endpoints:
  GET  /health              - Health check
  GET  /oauth/authorize     - Start OAuth flow
  GET  {callback_path:<20} - OAuth callback
  POST /                    - MCP requests (requires auth)

🔧 Example OAuth flow:
  1. GET {sign_in_origin}/oauth/authorize
  2. Complete authorization on auth server
  3. Use returned access token for MCP requests
"
    ))
}

#[cfg(all(test, feature = "mcp-oauth"))]
mod tests {
    use super::*;

    /// Return the startup text for one redirect URI.
    fn text_for(redirect_uri: &str) -> String {
        let config =
            OAuthConfig::new("client", "http://localhost:8080").with_redirect_uri(redirect_uri);
        startup_text("127.0.0.1:3000".parse().unwrap(), &config).unwrap()
    }

    #[test]
    fn lists_the_default_callback_path() {
        let text = text_for("http://127.0.0.1:3000/oauth/callback");
        assert!(text.contains("  GET  /oauth/callback      - OAuth callback\n"));
        assert!(text.contains("  1. GET http://127.0.0.1:3000/oauth/authorize\n"));
    }

    #[test]
    fn lists_a_custom_callback_path_instead_of_the_default() {
        let text = text_for("https://mcp.example.com/callback?tenant=a");
        assert!(text.contains("  GET  /callback            - OAuth callback\n"));
        assert!(!text.contains("/oauth/callback"));
        assert!(text.contains("  1. GET https://mcp.example.com/oauth/authorize\n"));
    }
}
