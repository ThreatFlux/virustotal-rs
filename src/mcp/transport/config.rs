use super::{http::run_http_server_with_auth, stdio::run_stdio_server};
use crate::mcp::McpResult;
#[cfg(feature = "mcp-jwt")]
use crate::mcp::auth::JwtConfig;
#[cfg(feature = "mcp-oauth")]
use crate::mcp::oauth::OAuthConfig;
use std::net::SocketAddr;

/// Configuration for the MCP server
#[derive(Debug, Clone)]
pub struct ServerConfig {
    /// API key for `VirusTotal`
    pub api_key: String,
    /// API tier (Public, Premium, etc.)
    pub api_tier: crate::ApiTier,
    /// Server address for HTTP mode (optional)
    pub http_addr: Option<SocketAddr>,
    /// Web pages that may use the HTTP server, such as `https://app.example.com`.
    /// With a sign-in, pages on `localhost` and the loopback addresses `127.0.0.0/8` and
    /// `[::1]` may too. A page on a LAN address must be listed, also when this machine
    /// serves it. Without a sign-in, list every origin whose pages may read replies,
    /// `http://localhost:6274` included.
    pub allowed_origins: Vec<String>,
    /// Enable debug logging
    pub debug: bool,
    /// JWT authentication configuration (optional)
    #[cfg(feature = "mcp-jwt")]
    pub jwt_config: Option<JwtConfig>,
    /// OAuth 2.1 authentication configuration (optional)
    #[cfg(feature = "mcp-oauth")]
    pub oauth_config: Option<OAuthConfig>,
}

impl Default for ServerConfig {
    /// Initialize the established local defaults without enabling optional authentication.
    fn default() -> Self {
        Self {
            api_key: String::new(),
            api_tier: crate::ApiTier::Public,
            http_addr: None,
            allowed_origins: Vec::new(),
            debug: false,
            #[cfg(feature = "mcp-jwt")]
            jwt_config: None,
            #[cfg(feature = "mcp-oauth")]
            oauth_config: None,
        }
    }
}

impl ServerConfig {
    /// Create a new server configuration
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the API key
    pub fn api_key(mut self, key: impl Into<String>) -> Self {
        self.api_key = key.into();
        self
    }

    /// Set the API tier
    pub fn api_tier(mut self, tier: crate::ApiTier) -> Self {
        self.api_tier = tier;
        self
    }

    /// Set HTTP server address (enables HTTP mode)
    pub fn http_addr(mut self, addr: SocketAddr) -> Self {
        self.http_addr = Some(addr);
        self
    }

    /// Let a web page use the HTTP server, by its origin (`https://app.example.com`)
    pub fn allow_origin(mut self, origin: impl Into<String>) -> Self {
        self.allowed_origins.push(origin.into());
        self
    }

    /// Enable debug logging
    pub fn debug(mut self, enabled: bool) -> Self {
        self.debug = enabled;
        self
    }

    /// Enable JWT authentication with configuration
    #[cfg(feature = "mcp-jwt")]
    pub fn with_jwt(mut self, config: JwtConfig) -> Self {
        self.jwt_config = Some(config);
        self
    }

    /// Enable JWT authentication with default configuration
    #[cfg(feature = "mcp-jwt")]
    pub fn enable_jwt(mut self) -> Self {
        self.jwt_config = Some(JwtConfig::default());
        self
    }

    /// Enable JWT authentication with custom secret
    #[cfg(feature = "mcp-jwt")]
    pub fn with_jwt_secret(mut self, secret: impl Into<String>) -> Self {
        self.jwt_config = Some(JwtConfig::new(secret));
        self
    }

    /// Enable OAuth 2.1 authentication with configuration
    #[cfg(feature = "mcp-oauth")]
    pub fn with_oauth(mut self, config: OAuthConfig) -> Self {
        self.oauth_config = Some(config);
        self
    }

    /// Enable OAuth 2.1 authentication with default configuration
    #[cfg(feature = "mcp-oauth")]
    pub fn enable_oauth(mut self) -> Self {
        self.oauth_config = Some(OAuthConfig::default());
        self
    }

    /// Enable OAuth 2.1 authentication with custom client configuration
    #[cfg(feature = "mcp-oauth")]
    pub fn with_oauth_client(
        mut self,
        client_id: impl Into<String>,
        auth_server_url: impl Into<String>,
    ) -> Self {
        self.oauth_config = Some(OAuthConfig::new(client_id, auth_server_url));
        self
    }

    /// Build and run the MCP server
    pub async fn run(self) -> McpResult<()> {
        // Initialize logging
        self.init_logging();

        // Create `VirusTotal` client
        let client = self.create_client()?;

        // Run server in appropriate mode
        match self.http_addr {
            Some(addr) => self.run_http_server(client, addr).await,
            None => run_stdio_server(client).await,
        }
    }

    /// Create VirusTotal client from configuration
    fn create_client(&self) -> McpResult<crate::Client> {
        crate::ClientBuilder::new()
            .api_key(self.api_key.clone())
            .tier(self.api_tier)
            .build()
            .map_err(crate::mcp::convert_vt_error)
    }

    /// Run HTTP server with authentication configuration
    async fn run_http_server(self, client: crate::Client, addr: SocketAddr) -> McpResult<()> {
        // Check for OAuth configuration first (takes precedence)
        if let Some(result) = self.try_run_oauth_server(&client, addr).await {
            return result;
        }

        // Check for JWT configuration
        if let Some(result) = self.try_run_jwt_server(&client, addr).await {
            return result;
        }

        // No authentication - basic server
        run_http_server_with_auth(client, addr, None, None, &self.allowed_origins).await
    }

    /// Try to run OAuth server if configuration is available
    #[cfg(feature = "mcp-oauth")]
    async fn try_run_oauth_server(
        &self,
        client: &crate::Client,
        addr: SocketAddr,
    ) -> Option<McpResult<()>> {
        if let Some(oauth_config) = &self.oauth_config {
            self.log_oauth_info();
            return Some(
                run_http_server_with_auth(
                    client.clone(),
                    addr,
                    None,
                    Some(oauth_config.clone()),
                    &self.allowed_origins,
                )
                .await,
            );
        }
        None
    }

    /// Try to run OAuth server if configuration is available (no-op when feature disabled)
    #[cfg(not(feature = "mcp-oauth"))]
    async fn try_run_oauth_server(
        &self,
        _client: &crate::Client,
        _addr: SocketAddr,
    ) -> Option<McpResult<()>> {
        None
    }

    /// Try to run JWT server if configuration is available
    #[cfg(feature = "mcp-jwt")]
    async fn try_run_jwt_server(
        &self,
        client: &crate::Client,
        addr: SocketAddr,
    ) -> Option<McpResult<()>> {
        if let Some(jwt_config) = &self.jwt_config {
            self.log_jwt_info();
            return Some(
                run_http_server_with_auth(
                    client.clone(),
                    addr,
                    Some(jwt_config.clone()),
                    None,
                    &self.allowed_origins,
                )
                .await,
            );
        }
        None
    }

    /// Try to run JWT server if configuration is available (no-op when feature disabled)
    #[cfg(not(feature = "mcp-jwt"))]
    async fn try_run_jwt_server(
        &self,
        _client: &crate::Client,
        _addr: SocketAddr,
    ) -> Option<McpResult<()>> {
        None
    }

    /// Log OAuth configuration information
    #[cfg(feature = "mcp-oauth")]
    fn log_oauth_info(&self) {
        tracing::info!("OAuth 2.1 Authentication enabled");
        tracing::info!("Authorization endpoint: /oauth/authorize");
        tracing::info!("Callback endpoint: configured redirect URI path");
    }

    /// Log authentication availability without minting or exposing credentials.
    #[cfg(feature = "mcp-jwt")]
    fn log_jwt_info(&self) {
        tracing::info!("JWT Authentication enabled");
        tracing::info!("Use POST /auth/token with explicitly configured credentials");
    }

    /// Initialize tracing/logging
    fn init_logging(&self) {
        use tracing_subscriber::{EnvFilter, layer::SubscriberExt, util::SubscriberInitExt};

        let level = if self.debug {
            tracing::Level::DEBUG
        } else {
            tracing::Level::INFO
        };

        let _ = tracing_subscriber::registry()
            .with(
                tracing_subscriber::fmt::layer()
                    .with_writer(std::io::stderr)
                    .with_target(false)
                    .with_thread_ids(true)
                    .with_level(true)
                    .with_ansi(true),
            )
            .with(EnvFilter::from_default_env().add_directive(level.into()))
            .try_init();
    }
}

/// Helper function to create and run a server with minimal configuration
pub async fn run_server_simple(api_key: String, stdio: bool) -> McpResult<()> {
    let config = ServerConfig::new()
        .api_key(api_key)
        .api_tier(crate::ApiTier::Public)
        .debug(false);

    let config = if !stdio {
        // Default to localhost:3000 for HTTP mode
        config.http_addr("127.0.0.1:3000".parse().unwrap())
    } else {
        config
    };

    config.run().await
}

/// Helper function to run server with environment variables
pub async fn run_server_from_env() -> McpResult<()> {
    server_config_from_env()?.run().await
}

/// Build the server configuration from explicit environment settings.
pub fn server_config_from_env() -> McpResult<ServerConfig> {
    validate_requested_auth_features(
        std::env::var_os("ENABLE_JWT").is_some(),
        std::env::var_os("ENABLE_OAUTH").is_some(),
    )?;
    let api_key = std::env::var("VIRUSTOTAL_API_KEY")
        .map_err(|_| anyhow::anyhow!("VIRUSTOTAL_API_KEY environment variable is required"))?;

    let mut config = ServerConfig::new()
        .api_key(api_key)
        .api_tier(api_tier_from_env())
        .debug(std::env::var("DEBUG").is_ok());

    config = apply_http_addr_from_env(config)?;
    let origins = std::env::var("MCP_ALLOWED_ORIGINS").unwrap_or_default();
    config.allowed_origins = split_origins(&origins);

    #[cfg(feature = "mcp-oauth")]
    {
        config = apply_oauth_from_env(config)?;
    }

    #[cfg(feature = "mcp-jwt")]
    {
        config = apply_jwt_from_env(config)?;
    }

    Ok(config)
}

/// Reject requested authentication modes missing from the compiled binary.
fn validate_requested_auth_features(jwt: bool, oauth: bool) -> McpResult<()> {
    if jwt && !cfg!(feature = "mcp-jwt") {
        anyhow::bail!("ENABLE_JWT requires a binary built with the mcp-jwt feature");
    }
    if oauth && !cfg!(feature = "mcp-oauth") {
        anyhow::bail!("ENABLE_OAUTH requires a binary built with the mcp-oauth feature");
    }
    Ok(())
}

/// Read the tier setting through the shared compatibility parser.
fn api_tier_from_env() -> crate::ApiTier {
    api_tier_from_value(std::env::var("VIRUSTOTAL_API_TIER").ok().as_deref())
}

/// Accept the binary's historical premium spellings and default to the public tier.
fn api_tier_from_value(value: Option<&str>) -> crate::ApiTier {
    match value {
        Some("Premium" | "premium") => crate::ApiTier::Premium,
        _ => crate::ApiTier::Public,
    }
}

/// Parse an explicit HTTP bind address and propagate invalid configuration.
fn apply_http_addr_from_env(mut config: ServerConfig) -> McpResult<ServerConfig> {
    if let Ok(addr_str) = std::env::var("HTTP_ADDR") {
        let addr: SocketAddr = addr_str
            .parse()
            .map_err(|e| anyhow::anyhow!("Invalid HTTP_ADDR: {}", e))?;
        config = config.http_addr(addr);
    }
    Ok(config)
}

/// Read a comma-separated list. The server checks each entry when it starts.
fn split_origins(value: &str) -> Vec<String> {
    let origins = value.split(',').map(str::trim);
    origins
        .filter(|origin| !origin.is_empty())
        .map(str::to_owned)
        .collect()
}

#[cfg(feature = "mcp-oauth")]
/// Enable OAuth with the configured provider, redirect URI, client, and scopes.
fn apply_oauth_from_env(mut config: ServerConfig) -> McpResult<ServerConfig> {
    if std::env::var_os("ENABLE_OAUTH").is_some() {
        let client_id = std::env::var("OAUTH_CLIENT_ID")
            .unwrap_or_else(|_| "virustotal-mcp-client".to_string());
        let auth_server_url = required_oauth_setting(
            std::env::var("OAUTH_AUTH_SERVER_URL").ok(),
            "OAUTH_AUTH_SERVER_URL",
        )?;
        let redirect_uri = required_oauth_setting(
            std::env::var("OAUTH_REDIRECT_URI").ok(),
            "OAUTH_REDIRECT_URI",
        )?;
        let mut oauth_config =
            OAuthConfig::new(client_id, auth_server_url).with_redirect_uri(redirect_uri);

        if let Ok(client_secret) = std::env::var("OAUTH_CLIENT_SECRET") {
            oauth_config = oauth_config.with_client_secret(client_secret);
        }

        if let Some(scopes) = OAuthConfig::scopes_from_env() {
            oauth_config = oauth_config.with_scopes(scopes);
        }

        config = config.with_oauth(oauth_config);
    }
    Ok(config)
}

#[cfg(feature = "mcp-oauth")]
/// Environment-backed OAuth startup requires explicit, nonempty endpoints rather than local defaults.
fn required_oauth_setting(value: Option<String>, name: &str) -> McpResult<String> {
    value
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| {
            anyhow::anyhow!("{name} is required and must not be empty when ENABLE_OAUTH is set")
        })
}

#[cfg(feature = "mcp-jwt")]
/// Require a nonempty signing secret before enabling JWT authentication.
fn apply_jwt_from_env(mut config: ServerConfig) -> McpResult<ServerConfig> {
    if std::env::var_os("ENABLE_JWT").is_some() {
        let secret = std::env::var("JWT_SECRET")
            .map_err(|_| anyhow::anyhow!("JWT_SECRET is required when ENABLE_JWT is set"))?;
        if secret.trim().is_empty() {
            anyhow::bail!("JWT_SECRET must not be empty when ENABLE_JWT is set");
        }
        let mut jwt_config = JwtConfig::new(secret);

        if let Ok(exp_str) = std::env::var("JWT_EXPIRY_SECONDS")
            && let Ok(exp) = exp_str.parse::<u64>()
        {
            jwt_config = jwt_config.with_expiration(exp);
        }

        config = config.with_jwt(jwt_config);
    }
    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    #[test]
    /// Reject authentication requests unavailable in each compiled feature combination.
    fn requested_auth_modes_require_compiled_features() {
        assert!(validate_requested_auth_features(false, false).is_ok());
        assert_eq!(
            validate_requested_auth_features(true, false).is_ok(),
            cfg!(feature = "mcp-jwt")
        );
        assert_eq!(
            validate_requested_auth_features(false, true).is_ok(),
            cfg!(feature = "mcp-oauth")
        );
        assert_eq!(
            validate_requested_auth_features(true, true).is_ok(),
            cfg!(feature = "mcp-jwt") && cfg!(feature = "mcp-oauth")
        );
    }

    #[test]
    /// Keep existing tier spellings compatible with the environment-backed startup path.
    fn api_tier_preserves_binary_environment_compatibility() {
        assert_eq!(
            api_tier_from_value(Some("Premium")),
            crate::ApiTier::Premium
        );
        assert_eq!(
            api_tier_from_value(Some("premium")),
            crate::ApiTier::Premium
        );
        for value in [None, Some("Public"), Some("public"), Some("unknown")] {
            assert_eq!(api_tier_from_value(value), crate::ApiTier::Public);
        }
    }

    /// Missing and blank OAuth environment settings fail without mutating process-global state.
    #[cfg(feature = "mcp-oauth")]
    #[test]
    fn oauth_environment_requires_explicit_provider_and_callback_settings() {
        for name in ["OAUTH_AUTH_SERVER_URL", "OAUTH_REDIRECT_URI"] {
            for value in [None, Some(String::new()), Some("  ".to_string())] {
                let error = required_oauth_setting(value, name).unwrap_err().to_string();
                assert!(error.contains(name));
                assert!(error.contains("ENABLE_OAUTH"));
            }
        }
        assert_eq!(
            required_oauth_setting(
                Some("https://auth.example.com".into()),
                "OAUTH_AUTH_SERVER_URL"
            )
            .unwrap(),
            "https://auth.example.com"
        );
        assert_eq!(
            required_oauth_setting(
                Some("http://127.0.0.1:8080/callback".into()),
                "OAUTH_REDIRECT_URI"
            )
            .unwrap(),
            "http://127.0.0.1:8080/callback"
        );
    }

    #[test]
    fn allowed_origins_come_from_a_comma_separated_list() {
        assert!(split_origins(" , ").is_empty());
        let origins = split_origins("https://a.example, https://b.example:8443 ,");
        assert_eq!(origins, ["https://a.example", "https://b.example:8443"]);
    }

    /// A mistyped origin stops the server instead of being ignored.
    #[tokio::test]
    async fn an_invalid_allowed_origin_stops_startup() {
        let config = ServerConfig::new()
            .api_key("fixture-api-key")
            .http_addr("127.0.0.1:0".parse().unwrap())
            .allow_origin("*");
        let error = config.run().await.unwrap_err().to_string();
        assert!(error.contains("Invalid allowed origin"), "{error}");
    }

    #[test]
    /// Verify the server builder preserves explicitly supplied settings.
    fn test_server_config_builder() {
        let config = ServerConfig::new()
            .api_key("test_key")
            .api_tier(crate::ApiTier::Premium)
            .http_addr(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 3000))
            .debug(true);

        assert_eq!(config.api_key, "test_key");
        assert_eq!(config.api_tier, crate::ApiTier::Premium);
        assert_eq!(
            config.http_addr,
            Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 3000))
        );
        assert!(config.debug);
    }

    #[test]
    /// Verify default server configuration retains the documented local behavior.
    fn test_default_config() {
        let config = ServerConfig::default();
        assert!(config.api_key.is_empty());
        assert_eq!(config.api_tier, crate::ApiTier::Public);
        assert!(config.http_addr.is_none());
        assert!(!config.debug);
    }
}
