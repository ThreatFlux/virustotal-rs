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
//! | `OAUTH_AUTH_SERVER_URL` | Authorization server URL, see below | `http://localhost:8080` |
//! | `OAUTH_REDIRECT_URI` | OAuth redirect URI, see below | `http://<HTTP_ADDR>/oauth/callback` |
//! | `OAUTH_SCOPES` | Comma-separated scopes | `mcp,profile` |
//!
//! Both URLs need `https`, except on `localhost` or a loopback address, where `http` works
//! too. So set `OAUTH_REDIRECT_URI` if `HTTP_ADDR` isn't a loopback address.
//!
//! The redirect URI, for example `https://app.example.com/oauth/callback`:
//!
//! - is a full URL with its scheme and host;
//! - has a path of its own, not `/`, `/health` or `/oauth/authorize`;
//! - has no part of the path that starts with `:` or `*`; and
//! - has no fragment, so not `https://app.example.com/oauth/callback#done`.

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

    let redirect_uri = env::var("OAUTH_REDIRECT_URI")
        .unwrap_or_else(|_| format!("http://{http_addr}/oauth/callback"));
    let routes = routes_text(&redirect_uri)?;
    let oauth_config = load_oauth_config(redirect_uri)?;
    // The server builds the same state, so settings that it refuses print no instructions.
    OAuthState::new(oauth_config.clone())
        .map_err(|error| format!("OAUTH_AUTH_SERVER_URL: {error}"))?;
    let debug = env::var("DEBUG").is_ok();

    print_config(http_addr, &oauth_config);
    println!("{routes}");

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
fn load_oauth_config(redirect_uri: String) -> Result<OAuthConfig, Box<dyn std::error::Error>> {
    let client_id =
        env::var("OAUTH_CLIENT_ID").unwrap_or_else(|_| "virustotal-mcp-client".to_string());
    let auth_server_url =
        env::var("OAUTH_AUTH_SERVER_URL").unwrap_or_else(|_| "http://localhost:8080".to_string());

    let mut oauth_config =
        OAuthConfig::new(client_id, auth_server_url).with_redirect_uri(redirect_uri);

    if let Ok(client_secret) = env::var("OAUTH_CLIENT_SECRET") {
        oauth_config = oauth_config.with_client_secret(client_secret);
    }

    if let Some(scopes) = OAuthConfig::scopes_from_env() {
        oauth_config = oauth_config.with_scopes(scopes);
    }

    Ok(oauth_config)
}

#[cfg(feature = "mcp-oauth")]
fn print_config(http_addr: SocketAddr, oauth_config: &OAuthConfig) {
    println!("🚀 Starting VirusTotal MCP Server with OAuth 2.1 Authentication");
    println!("📍 Server Address: {}", http_addr);
    println!("🔐 OAuth Client ID: {}", oauth_config.client_id);
    println!("🔗 Auth Server: {}", oauth_config.auth_server_url);
    println!("↩️  Redirect URI: {}", oauth_config.redirect_uri);
    println!("🎯 Scopes: {}", oauth_config.scopes.join(", "));
    println!(
        "🔒 PKCE: {}",
        if oauth_config.use_pkce {
            "Enabled"
        } else {
            "Disabled"
        }
    );
    println!();
}

/// List the routes that the server registers and the sign-in steps for one redirect URI.
#[cfg(feature = "mcp-oauth")]
fn routes_text(redirect_uri: &str) -> Result<String, Box<dyn std::error::Error>> {
    // The server applies the same check when it starts.
    let redirect = OAuthConfig::http_callback(redirect_uri)
        .map_err(|error| format!("OAUTH_REDIRECT_URI: {error}"))?;
    // The server answers the callback on the redirect URI's path.
    let callback_path = redirect.path();
    // The sign-in cookie is only sent back to the host that set it, so start there.
    let origin = redirect.origin().ascii_serialization();

    Ok(format!(
        "\
📋 Available endpoints:
  GET  /health              - Health check
  GET  /oauth/authorize     - Start OAuth flow
  GET  {callback_path:<20} - OAuth callback
  POST /                    - MCP requests (requires auth)

🔧 Example OAuth flow:
  1. GET {origin}/oauth/authorize
  2. Complete authorization on auth server
  3. Use returned access token for MCP requests
"
    ))
}

#[cfg(all(test, feature = "mcp-oauth"))]
mod tests {
    use super::*;

    /// The text must list the callback path that the server really registers.
    fn lists_registered_callback(redirect_uri: &str) -> bool {
        let config = OAuthConfig::default().with_redirect_uri(redirect_uri);
        let state = OAuthState::new(config).unwrap();
        let line = format!("  GET  {:<20} - OAuth callback\n", state.callback_path());
        routes_text(redirect_uri).unwrap().contains(&line)
    }

    #[test]
    fn lists_the_default_callback_path() {
        let uri = "http://127.0.0.1:3000/oauth/callback";
        assert!(lists_registered_callback(uri));
        let text = routes_text(uri).unwrap();
        assert!(text.contains("  GET  /oauth/callback      - OAuth callback\n"));
        assert!(text.contains("  1. GET http://127.0.0.1:3000/oauth/authorize\n"));
    }

    #[test]
    fn lists_a_custom_callback_path_instead_of_the_default() {
        let uri = "https://mcp.example.com/callback?tenant=a";
        assert!(lists_registered_callback(uri));
        let text = routes_text(uri).unwrap();
        assert!(text.contains("  GET  /callback            - OAuth callback\n"));
        assert!(!text.contains("/oauth/callback"));
        assert!(text.contains("  1. GET https://mcp.example.com/oauth/authorize\n"));
    }

    #[test]
    fn refuses_a_redirect_uri_that_is_not_a_full_web_address() {
        for uri in [
            "localhost:3000/oauth/callback",
            "127.0.0.1:3000/oauth/callback",
            "/oauth/callback",
            "oauth/callback",
            "ftp://localhost/oauth/callback",
            "http://",
            "",
        ] {
            let error = routes_text(uri).unwrap_err().to_string();
            assert!(error.starts_with("OAUTH_REDIRECT_URI: "), "{uri}");
            assert!(error.contains("full http or https URL"), "{uri}");
        }
    }

    #[test]
    fn allows_plain_http_only_on_this_machine() {
        for uri in [
            "https://mcp.example.com/callback",
            "http://localhost:3000/callback",
            "http://127.0.0.1:3000/callback",
            "http://[::1]:3000/callback",
        ] {
            assert!(lists_registered_callback(uri), "{uri}");
        }
        for uri in [
            "http://mcp.example.com/callback",
            "http://192.168.1.2:3000/callback",
            "http://0.0.0.0:3000/oauth/callback",
        ] {
            let error = routes_text(uri).unwrap_err().to_string();
            assert!(error.starts_with("OAUTH_REDIRECT_URI: "), "{uri}");
            assert!(error.contains("requires HTTPS"), "{uri}");
        }
    }

    #[test]
    fn refuses_a_callback_on_a_path_that_the_server_uses() {
        for path in ["", "/", "/health", "/oauth/authorize"] {
            let error = routes_text(&format!("https://mcp.example.com{path}")).unwrap_err();
            assert!(error.to_string().contains("path of its own"), "{path}");
        }
    }
}
