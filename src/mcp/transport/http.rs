use crate::Client;
use crate::mcp::McpResult;
use crate::mcp::server::VtMcpServer;
use std::net::SocketAddr;

#[cfg(feature = "mcp-jwt")]
use crate::mcp::auth::{JwtAuthLayer, JwtClaims, JwtConfig, JwtManager};
#[cfg(feature = "mcp-oauth")]
use crate::mcp::oauth::{OAuthClaims, OAuthConfig, OAuthError, OAuthState};
#[cfg(feature = "axum")]
use tower_http::cors::{AllowHeaders, AllowOrigin, CorsLayer};

#[cfg(feature = "axum")]
use axum::{
    Router,
    routing::{get, post},
};

use super::common::{MirroredHeaders, Reply, handle_message, parse_error};
use super::origin::AllowedOrigins;

#[cfg(feature = "mcp-jwt")]
type MaybeJwtConfig = JwtConfig;
#[cfg(not(feature = "mcp-jwt"))]
type MaybeJwtConfig = ();
#[cfg(feature = "mcp-oauth")]
type MaybeOAuthConfig = OAuthConfig;
#[cfg(not(feature = "mcp-oauth"))]
type MaybeOAuthConfig = ();

/// Simple HTTP MCP server
pub async fn run_http_server(client: Client, addr: SocketAddr) -> McpResult<()> {
    run_http_server_with_config(client, addr, None).await
}

/// HTTP MCP server with optional authentication
pub async fn run_http_server_with_config(
    client: Client,
    addr: SocketAddr,
    jwt_config: Option<MaybeJwtConfig>,
) -> McpResult<()> {
    run_http_server_with_auth(client, addr, jwt_config, None, &[]).await
}

/// HTTP MCP server with OAuth authentication
#[cfg(feature = "mcp-oauth")]
pub async fn run_http_server_with_oauth(
    client: Client,
    addr: SocketAddr,
    oauth_config: OAuthConfig,
) -> McpResult<()> {
    run_http_server_with_auth(client, addr, None, Some(oauth_config), &[]).await
}

/// HTTP MCP server with both JWT and OAuth support
///
/// Web pages on `localhost` or a loopback address, and those in `allowed_origins` may send requests.
pub(super) async fn run_http_server_with_auth(
    client: Client,
    addr: SocketAddr,
    jwt_config: Option<MaybeJwtConfig>,
    oauth_config: Option<MaybeOAuthConfig>,
    allowed_origins: &[String],
) -> McpResult<()> {
    let origins = AllowedOrigins::new(allowed_origins)?;
    tracing::info!(
        "Starting `VirusTotal` MCP server with HTTP transport on {}",
        addr
    );

    #[cfg(not(feature = "mcp-jwt"))]
    let _ = jwt_config;
    #[cfg(not(feature = "mcp-oauth"))]
    let _ = oauth_config;

    let server = VtMcpServer::new(client);

    #[cfg(feature = "axum")]
    return configure_and_serve(server, addr, jwt_config, oauth_config, origins).await;

    #[cfg(not(feature = "axum"))]
    let _ = origins;
    #[cfg(not(feature = "axum"))]
    Err(anyhow::anyhow!(
        "HTTP server requires axum feature to be enabled",
    ))
}
#[cfg(feature = "axum")]
/// Select the configured authentication router and start the HTTP listener.
async fn configure_and_serve(
    server: VtMcpServer,
    addr: SocketAddr,
    _jwt_config: Option<MaybeJwtConfig>,
    _oauth_config: Option<MaybeOAuthConfig>,
    origins: AllowedOrigins,
) -> McpResult<()> {
    #[cfg(feature = "mcp-oauth")]
    if let Some(config) = _oauth_config {
        tracing::info!("Enabling OAuth 2.1 authentication for HTTP server");
        // Only the server needs this. A standalone OAuth client may use other redirect URIs.
        OAuthConfig::http_callback(&config.redirect_uri)?;
        let oauth_state = OAuthState::new(config)?;
        let app = oauth_router(server, oauth_state, origins);
        return serve_router(app, addr).await;
    }

    #[cfg(feature = "mcp-jwt")]
    if let Some(config) = _jwt_config.clone() {
        tracing::info!("Enabling JWT authentication for HTTP server");
        let jwt_manager = JwtManager::new(config.clone());
        let app = jwt_router(server, jwt_manager.clone(), origins);
        return serve_router(app, addr).await;
    }

    let app = plain_router(server, origins);
    serve_router(app, addr).await
}

#[cfg(feature = "axum")]
/// Construct the shared health and MCP routes for the selected authentication state.
fn base_router<S>(root: axum::routing::MethodRouter<S>) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    configure_core_routes(root)
}

#[cfg(feature = "axum")]
/// Expose health without authentication while delegating MCP authentication to its handler.
fn configure_core_routes<S>(root: axum::routing::MethodRouter<S>) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    Router::new()
        .route("/", root)
        .route("/health", get(health_check))
}

#[cfg(all(feature = "axum", feature = "mcp-oauth"))]
/// Construct the HTTP router with OAuth state and its authorization endpoints.
fn oauth_router(
    server: VtMcpServer,
    oauth_state: OAuthState,
    origins: AllowedOrigins,
) -> axum::Router {
    let app = configure_oauth_routes(server, oauth_state).layer(local_and_listed(&origins));
    check_origin(app, origins)
}

#[cfg(all(feature = "axum", feature = "mcp-oauth"))]
/// Register the configured callback path and install state for OAuth claims extraction.
fn configure_oauth_routes(server: VtMcpServer, oauth_state: OAuthState) -> axum::Router {
    base_router(post(handle_http_request_oauth))
        .route("/oauth/authorize", get(oauth_authorize))
        .route(oauth_state.callback_path(), get(oauth_callback))
        .layer(axum::Extension(oauth_state.clone()))
        .with_state((server, oauth_state))
}

#[cfg(all(feature = "axum", feature = "mcp-jwt"))]
/// Construct the JWT-authenticated MCP router.
fn jwt_router(
    server: VtMcpServer,
    jwt_manager: JwtManager,
    origins: AllowedOrigins,
) -> axum::Router {
    let app = configure_jwt_routes(server, jwt_manager).layer(local_and_listed(&origins));
    check_origin(app, origins)
}

#[cfg(all(feature = "axum", feature = "mcp-jwt"))]
/// Register token endpoints and install JWT validation middleware.
fn configure_jwt_routes(server: VtMcpServer, jwt_manager: JwtManager) -> axum::Router {
    base_router(post(handle_http_request_jwt))
        .route("/auth/token", post(generate_token))
        .route("/auth/refresh", post(refresh_token))
        .with_state((server, jwt_manager.clone()))
        .layer(JwtAuthLayer::new(jwt_manager))
}

#[cfg(feature = "axum")]
/// Construct the explicitly unauthenticated MCP router.
fn plain_router(server: VtMcpServer, origins: AllowedOrigins) -> axum::Router {
    // Without a sign-in, a page on `localhost` isn't enough: only listed sites may read
    // replies.
    let listed = origins.clone();
    let app = configure_plain_routes(server).layer(cors(move |origin| listed.lists(origin)));
    check_origin(app, origins)
}

#[cfg(feature = "axum")]
/// Refuse requests from web pages that aren't allowed, before anything else runs.
fn check_origin(app: axum::Router, origins: AllowedOrigins) -> axum::Router {
    app.layer(axum::middleware::from_fn(
        move |request: axum::extract::Request, next: axum::middleware::Next| {
            let allowed = request
                .headers()
                .get_all(axum::http::header::ORIGIN)
                .iter()
                .all(|origin| origins.allows(origin.as_bytes()));
            async move {
                if allowed {
                    next.run(request).await
                } else {
                    use axum::response::IntoResponse;
                    axum::http::StatusCode::FORBIDDEN.into_response()
                }
            }
        },
    ))
}

#[cfg(any(feature = "mcp-jwt", feature = "mcp-oauth"))]
/// Let every allowed page read replies, because it still has to sign in.
fn local_and_listed(origins: &AllowedOrigins) -> CorsLayer {
    let origins = origins.clone();
    cors(move |origin| origins.allows(origin))
}

#[cfg(feature = "axum")]
/// Let some web pages read the replies to their requests.
fn cors(may_read: impl Fn(&[u8]) -> bool + Clone + Send + Sync + 'static) -> CorsLayer {
    use axum::http::Method;
    CorsLayer::new()
        .allow_origin(AllowOrigin::predicate(move |origin, _| {
            may_read(origin.as_bytes())
        }))
        .allow_methods([Method::GET, Method::POST])
        .allow_headers(AllowHeaders::mirror_request())
}

#[cfg(feature = "axum")]
/// Register MCP requests without optional authentication middleware.
fn configure_plain_routes(server: VtMcpServer) -> axum::Router {
    base_router(post(handle_http_request)).with_state(server)
}

#[cfg(feature = "axum")]
/// Bind the selected socket and serve until shutdown or a listener error.
async fn serve_router(app: axum::Router, addr: SocketAddr) -> McpResult<()> {
    let listener = tokio::net::TcpListener::bind(addr).await?;
    tracing::info!("HTTP server listening on {}", addr);
    Ok(axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await?)
}

#[cfg(feature = "axum")]
type RpcBody = Result<axum::Json<serde_json::Value>, axum::extract::rejection::JsonRejection>;

#[cfg(feature = "axum")]
/// Answer one JSON-RPC message. A notification is accepted without a body.
async fn process_request(
    server: &VtMcpServer,
    headers: &axum::http::HeaderMap,
    body: RpcBody,
) -> axum::response::Response {
    use axum::{http::StatusCode, response::IntoResponse};

    let header = |name: &str| {
        let value = headers.get(name)?;
        // Keep a value that isn't text, so that it counts as wrong and not as absent.
        Some(String::from_utf8_lossy(value.as_bytes()).into_owned())
    };
    let reply = match body {
        Ok(axum::Json(message)) => {
            let headers = MirroredHeaders {
                version: header("mcp-protocol-version"),
                method: header("mcp-method"),
                name: header("mcp-name"),
            };
            handle_message(server, message, Some(&headers)).await
        }
        Err(rejection) => Some(parse_error(rejection.status().as_u16())),
    };
    match reply {
        Some(Reply { status, body }) => {
            let status = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
            (status, axum::Json(body)).into_response()
        }
        None => StatusCode::ACCEPTED.into_response(),
    }
}

#[cfg(feature = "axum")]
/// Process JSON-RPC for the unauthenticated transport.
async fn handle_http_request(
    axum::extract::State(server): axum::extract::State<VtMcpServer>,
    headers: axum::http::HeaderMap,
    body: RpcBody,
) -> axum::response::Response {
    process_request(&server, &headers, body).await
}

#[cfg(all(feature = "axum", feature = "mcp-jwt"))]
/// Process JSON-RPC only after the JWT claims extractor succeeds.
async fn handle_http_request_jwt(
    axum::extract::State((server, _)): axum::extract::State<(VtMcpServer, JwtManager)>,
    _claims: JwtClaims,
    headers: axum::http::HeaderMap,
    body: RpcBody,
) -> axum::response::Response {
    process_request(&server, &headers, body).await
}

#[cfg(all(feature = "axum", feature = "mcp-oauth"))]
/// Process JSON-RPC only after the OAuth bearer-token extractor succeeds.
async fn handle_http_request_oauth(
    axum::extract::State((server, _)): axum::extract::State<(VtMcpServer, OAuthState)>,
    _claims: OAuthClaims,
    headers: axum::http::HeaderMap,
    body: RpcBody,
) -> axum::response::Response {
    process_request(&server, &headers, body).await
}

#[cfg(feature = "axum")]
/// Return a lightweight liveness response without upstream API traffic.
async fn health_check() -> &'static str {
    "`VirusTotal` MCP Server is healthy"
}

#[cfg(all(feature = "axum", feature = "mcp-jwt"))]
/// Issue a token only for explicitly configured credentials and an allowed role.
async fn generate_token(
    axum::extract::State((_, jwt_manager)): axum::extract::State<(VtMcpServer, JwtManager)>,
    axum::Json(request): axum::Json<TokenRequest>,
) -> Result<axum::Json<TokenResponse>, axum::http::StatusCode> {
    let expected_user = std::env::var("MCP_AUTH_USERNAME").ok();
    let expected_password = std::env::var("MCP_AUTH_PASSWORD").ok();
    if !password_credentials_match(
        &request,
        expected_user.as_deref(),
        expected_password.as_deref(),
    ) {
        return Err(axum::http::StatusCode::UNAUTHORIZED);
    }
    match std::env::var("MCP_AUTH_ROLE")
        .as_deref()
        .unwrap_or("readonly")
    {
        "admin" => issue_token(&jwt_manager, &request.username, "admin", |m, u| {
            m.generate_admin_token(u)
        }),
        "readonly" => issue_token(&jwt_manager, &request.username, "readonly", |m, u| {
            m.generate_readonly_token(u)
        }),
        _ => Err(axum::http::StatusCode::INTERNAL_SERVER_ERROR),
    }
}

#[cfg(all(feature = "axum", feature = "mcp-jwt"))]
/// Hash both credential pairs to fixed widths before constant-time comparison.
fn password_credentials_match(
    request: &TokenRequest,
    username: Option<&str>,
    password: Option<&str>,
) -> bool {
    use sha2::{Digest, Sha256};
    use subtle::ConstantTimeEq;

    let (Some(username), Some(password)) = (username, password) else {
        return false;
    };
    if username.is_empty() || password.is_empty() {
        return false;
    }
    bool::from(
        Sha256::digest(request.username.as_bytes()).ct_eq(&Sha256::digest(username.as_bytes()))
            & Sha256::digest(request.password.as_bytes())
                .ct_eq(&Sha256::digest(password.as_bytes())),
    )
}

#[cfg(all(feature = "axum", feature = "mcp-jwt"))]
/// Refresh the authenticated JWT while preserving its subject, role, and permissions.
async fn refresh_token(
    axum::extract::State((_, jwt_manager)): axum::extract::State<(VtMcpServer, JwtManager)>,
    jwt_claims: JwtClaims,
) -> Result<axum::Json<TokenResponse>, axum::http::StatusCode> {
    match jwt_manager.generate_token_with_permissions(
        &jwt_claims.0.sub,
        &jwt_claims.0.role,
        jwt_claims.0.permissions,
    ) {
        Ok(token) => {
            tracing::info!("Refreshed token for user: {}", jwt_claims.0.sub);
            Ok(token_response(token, jwt_manager.expiration_seconds()))
        }
        Err(e) => {
            tracing::error!("Failed to refresh token: {}", e);
            Err(axum::http::StatusCode::INTERNAL_SERVER_ERROR)
        }
    }
}

#[cfg(all(feature = "axum", feature = "mcp-jwt"))]
#[derive(serde::Deserialize)]
struct TokenRequest {
    username: String,
    password: String,
}

#[cfg(all(feature = "axum", feature = "mcp-jwt"))]
#[derive(serde::Serialize)]
struct TokenResponse {
    access_token: String,
    token_type: String,
    expires_in: u64,
}

#[cfg(all(feature = "axum", feature = "mcp-jwt"))]
/// Wrap a newly issued JWT in the existing response schema.
fn token_response(token: String, expires_in: u64) -> axum::Json<TokenResponse> {
    axum::Json(TokenResponse {
        access_token: token,
        token_type: "Bearer".to_string(),
        expires_in,
    })
}

#[cfg(all(feature = "axum", feature = "mcp-jwt"))]
/// Generate the configured role's token without writing it to logs.
fn issue_token<F>(
    jwt_manager: &JwtManager,
    username: &str,
    role: &str,
    generate: F,
) -> Result<axum::Json<TokenResponse>, axum::http::StatusCode>
where
    F: Fn(&JwtManager, &str) -> anyhow::Result<String>,
{
    match generate(jwt_manager, username) {
        Ok(token) => {
            tracing::info!("Generated {} token for user: {}", role, username);
            Ok(token_response(token, jwt_manager.expiration_seconds()))
        }
        Err(e) => {
            tracing::error!("Failed to generate token: {}", e);
            Err(axum::http::StatusCode::INTERNAL_SERVER_ERROR)
        }
    }
}

// OAuth 2.1 endpoint handlers
#[cfg(all(feature = "axum", feature = "mcp-oauth"))]
/// Start PKCE authorization and bind the pending session to the initiating browser.
async fn oauth_authorize(
    axum::extract::ConnectInfo(peer): axum::extract::ConnectInfo<SocketAddr>,
    axum::extract::State((_, oauth_state)): axum::extract::State<(VtMcpServer, OAuthState)>,
) -> Result<axum::response::Response, OAuthError> {
    use axum::response::IntoResponse;

    if !oauth_state.allow_authorization(peer.ip()) {
        return Ok((
            axum::http::StatusCode::TOO_MANY_REQUESTS,
            [(axum::http::header::RETRY_AFTER, "2")],
            axum::Json(serde_json::json!({"error": "Too many authorization requests"})),
        )
            .into_response());
    }
    let (auth_url, session_id) = oauth_state.start_authorization().map_err(|_| {
        OAuthError::AuthorizationFailed("Could not start authorization".to_string())
    })?;
    let mut response = axum::response::Redirect::to(&auth_url).into_response();
    set_oauth_response_headers(&mut response, &oauth_state.session_cookie(&session_id))?;
    Ok(response)
}

/// Complete a browser-bound, single-use authorization code exchange.
#[cfg(all(feature = "axum", feature = "mcp-oauth"))]
async fn oauth_callback(
    axum::extract::State((_, oauth_state)): axum::extract::State<(VtMcpServer, OAuthState)>,
    axum::extract::Query(params): axum::extract::Query<crate::mcp::oauth::CallbackParams>,
    headers: axum::http::HeaderMap,
) -> Result<axum::response::Response, OAuthError> {
    use axum::response::IntoResponse;

    let invalid = || OAuthError::AuthorizationFailed("Invalid authorization callback".to_string());
    if params.error.is_some() {
        return Err(invalid());
    }
    let code = params
        .code
        .filter(|value| !value.is_empty())
        .ok_or_else(invalid)?;
    let state = params
        .state
        .filter(|value| !value.is_empty())
        .ok_or_else(invalid)?;
    let session_id = headers
        .get(axum::http::header::COOKIE)
        .and_then(|value| value.to_str().ok())
        .and_then(|cookies| {
            cookies
                .split(';')
                .find_map(|cookie| cookie.trim().strip_prefix("mcp_oauth_session="))
        })
        .filter(|value| uuid::Uuid::parse_str(value).is_ok())
        .ok_or_else(invalid)?;
    let credentials = oauth_state
        .handle_callback(code, state, session_id.to_string())
        .await
        .map_err(|_| {
            OAuthError::AuthorizationFailed("Authorization callback failed".to_string())
        })?;
    let accepted = oauth_state
        .get_credentials_for_token(&credentials.access_token)
        .ok_or_else(invalid)?;
    let mut response = axum::Json(accepted).into_response();
    set_oauth_response_headers(&mut response, &oauth_state.clear_session_cookie())?;
    Ok(response)
}

/// Prevent caching and referrer leakage of authorization responses and bind the session cookie.
#[cfg(all(feature = "axum", feature = "mcp-oauth"))]
fn set_oauth_response_headers(
    response: &mut axum::response::Response,
    cookie: &str,
) -> Result<(), OAuthError> {
    use axum::http::{HeaderValue, header};

    let cookie = HeaderValue::from_str(cookie).map_err(|_| {
        OAuthError::AuthorizationFailed("Invalid callback cookie configuration".to_string())
    })?;
    let headers = response.headers_mut();
    headers.insert(header::SET_COOKIE, cookie);
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    Ok(())
}

#[cfg(all(test, feature = "axum", feature = "mcp-jwt"))]
mod password_auth_tests {
    use super::{TokenRequest, password_credentials_match};

    #[test]
    /// Reject demo logins and absent or empty issuer credentials.
    fn password_login_has_no_demo_or_empty_credential_fallback() {
        let request = TokenRequest {
            username: "admin".to_string(),
            password: "admin123".to_string(),
        };
        assert!(!password_credentials_match(&request, None, None));
        assert!(!password_credentials_match(&request, Some(""), Some("")));
        assert!(!password_credentials_match(
            &request,
            Some("fixture-user"),
            Some("fixture-password"),
        ));
    }

    #[test]
    /// Accept the configured pair and reject differing usernames and passwords.
    fn password_login_accepts_only_the_configured_credentials() {
        let request = TokenRequest {
            username: "fixture-user".to_string(),
            password: "fixture-password".to_string(),
        };
        assert!(password_credentials_match(
            &request,
            Some("fixture-user"),
            Some("fixture-password"),
        ));
        assert!(!password_credentials_match(
            &request,
            Some("fixture-user"),
            Some("incorrect-password"),
        ));
        assert!(!password_credentials_match(
            &request,
            Some("incorrect-user"),
            Some("fixture-password"),
        ));
    }
    /// Issuance and refresh advertise the same custom lifetime that appears in signed JWT claims.
    #[tokio::test]
    async fn configured_jwt_lifetime_is_reported_on_issuance_and_refresh() {
        use axum::{
            body::{Body, to_bytes},
            http::{Request, StatusCode},
        };
        use tower::ServiceExt;
        let manager = super::JwtManager::new(
            super::JwtConfig::new("fixture-signing-secret").with_expiration(90),
        );
        let issued = super::issue_token(&manager, "fixture-user", "readonly", |manager, user| {
            manager.generate_readonly_token(user)
        })
        .unwrap()
        .0;
        assert_eq!(issued.expires_in, 90);
        let claims = manager.validate_token(&issued.access_token).unwrap();
        assert_eq!(claims.exp - claims.iat, issued.expires_in as usize);
        let server = crate::mcp::server::VtMcpServer::new(
            crate::ClientBuilder::new()
                .api_key("fixture-api-key")
                .build()
                .unwrap(),
        );
        let app = super::jwt_router(server, manager.clone(), super::AllowedOrigins::default());
        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/auth/refresh")
                    .header("authorization", format!("Bearer {}", issued.access_token))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let refreshed: serde_json::Value =
            serde_json::from_slice(&to_bytes(response.into_body(), 8192).await.unwrap()).unwrap();
        assert_eq!(refreshed["expires_in"], 90);
        let claims = manager
            .validate_token(refreshed["access_token"].as_str().unwrap())
            .unwrap();
        assert_eq!(claims.exp - claims.iat, 90);
    }
}

#[cfg(all(test, feature = "mcp-oauth"))]
mod oauth_http_tests {
    use super::*;
    use axum::{
        body::{Body, to_bytes},
        http::{Request, StatusCode, header},
    };
    use tower::ServiceExt;
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{method, path},
    };

    /// Send a fixture HTTP request through the actual OAuth router and claims extractor.
    async fn send(
        app: &Router,
        uri: &str,
        cookie: Option<&str>,
        token: Option<&str>,
    ) -> axum::response::Response {
        let mut builder = Request::builder()
            .uri(uri)
            .extension(axum::extract::ConnectInfo(
                "127.0.0.1:12345".parse::<SocketAddr>().unwrap(),
            ));
        if let Some(cookie) = cookie {
            builder = builder.header(header::COOKIE, cookie);
        }
        if let Some(token) = token {
            builder = builder
                .method("POST")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header(header::CONTENT_TYPE, "application/json");
        }
        let body = if token.is_some() {
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}"#
        } else {
            ""
        };
        app.clone()
            .oneshot(builder.body(Body::from(body)).unwrap())
            .await
            .unwrap()
    }

    type AuthorizationQuery = std::collections::HashMap<String, String>;

    /// Construct the actual HTTP router for an isolated identity provider.
    fn router_for_provider(provider: &MockServer) -> Router {
        let config = OAuthConfig::new("fixture-client", provider.uri())
            .with_redirect_uri("http://127.0.0.1:8080/custom/callback?tenant=fixture");
        let state = OAuthState::new(config).unwrap();
        let server = VtMcpServer::new(
            crate::ClientBuilder::new()
                .api_key("fixture-api-key")
                .build()
                .unwrap(),
        );
        oauth_router(server, state, AllowedOrigins::default())
    }

    /// Run an isolated provider expecting exactly one authorization-code exchange.
    async fn fixture() -> (Router, MockServer) {
        let provider = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/oauth/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "fixture-access-token", "token_type": "Bearer", "expires_in": 3600
            })))
            .expect(1)
            .mount(&provider)
            .await;
        (router_for_provider(&provider), provider)
    }

    /// Start authorization and retain the browser cookie and identity-provider query.
    async fn begin(app: &Router) -> (String, AuthorizationQuery) {
        let auth = send(app, "/oauth/authorize", None, None).await;
        assert_eq!(auth.status(), StatusCode::SEE_OTHER);
        assert_eq!(auth.headers()[header::CACHE_CONTROL], "no-store");
        let cookie = auth.headers()[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string();
        let location = url::Url::parse(auth.headers()[header::LOCATION].to_str().unwrap()).unwrap();
        (cookie, location.query_pairs().into_owned().collect())
    }

    /// Reject missing browser binding, incorrect state, provider errors, and invalid tokens.
    async fn assert_invalid_callbacks(app: &Router, callback: &str, cookie: &str) {
        for (uri, binding) in [
            (callback, None),
            (
                "/custom/callback?code=fixture-code&state=wrong",
                Some(cookie),
            ),
            ("/custom/callback?error=access_denied", Some(cookie)),
        ] {
            assert_eq!(
                send(app, uri, binding, None).await.status(),
                StatusCode::BAD_REQUEST
            );
        }
        assert_eq!(
            send(app, "/", None, Some("invalid-token")).await.status(),
            StatusCode::UNAUTHORIZED
        );
    }

    /// Require a successful non-cacheable callback to authorize the MCP tools list.
    async fn assert_authorized_callback(app: &Router, callback: &str, cookie: &str) {
        let response = send(app, callback, Some(cookie), None).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        assert_eq!(response.headers()[header::REFERRER_POLICY], "no-referrer");
        assert!(
            response.headers()[header::SET_COOKIE]
                .to_str()
                .unwrap()
                .contains("Max-Age=0")
        );
        let credentials: serde_json::Value =
            serde_json::from_slice(&to_bytes(response.into_body(), 8192).await.unwrap()).unwrap();
        assert_eq!(credentials["scope"], "mcp profile");
        let authorized = send(app, "/", None, credentials["access_token"].as_str()).await;
        assert_eq!(authorized.status(), StatusCode::OK);
        let result: serde_json::Value =
            serde_json::from_slice(&to_bytes(authorized.into_body(), 65536).await.unwrap())
                .unwrap();
        assert!(
            result["result"]["tools"]
                .as_array()
                .is_some_and(|tools| !tools.is_empty())
        );
    }

    /// Prove the provider received the original redirect URI and correct PKCE verifier.
    async fn assert_pkce(provider: &MockServer, query: &AuthorizationQuery) {
        let requests = provider.received_requests().await.unwrap();
        let form: AuthorizationQuery = url::form_urlencoded::parse(&requests[0].body)
            .into_owned()
            .collect();
        assert_eq!(form["grant_type"], "authorization_code");
        assert_eq!(form["redirect_uri"], query["redirect_uri"]);
        use base64::Engine;
        use sha2::{Digest, Sha256};
        let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(Sha256::digest(form["code_verifier"].as_bytes()));
        assert_eq!(challenge, query["code_challenge"]);
    }

    /// Complete token exchange while requiring cookie, CSRF, PKCE, and one-time session binding.
    #[tokio::test]
    async fn oauth_callback_authenticates_and_rejects_unbound_or_replayed_callbacks() {
        let (app, provider) = fixture().await;
        let (cookie, query) = begin(&app).await;
        let callback = format!(
            "/custom/callback?code=fixture-code&state={}",
            query["state"]
        );
        assert_invalid_callbacks(&app, &callback, &cookie).await;
        assert_authorized_callback(&app, &callback, &cookie).await;
        assert_eq!(
            send(&app, &callback, Some(&cookie), None).await.status(),
            StatusCode::BAD_REQUEST
        );
        assert_pkce(&provider, &query).await;
    }
    /// HTTP callbacks require transport encryption except on explicit loopback hosts.
    #[test]
    fn public_oauth_callbacks_require_https() {
        for uri in [
            "https://app.example.com/callback",
            "http://localhost:8080/callback",
            "http://127.0.0.1:8080/callback",
            "http://127.0.0.2:8080/callback",
            "http://[::1]:8080/callback",
        ] {
            assert!(OAuthConfig::http_callback(uri).is_ok(), "{uri}");
        }
        for uri in [
            "http://app.example.com/callback",
            "http://localhost.example.com/callback",
            "http://192.168.1.2/callback",
            "http://[2001:db8::1]/callback",
        ] {
            let error = OAuthConfig::http_callback(uri).unwrap_err().to_string();
            assert!(error.contains("requires HTTPS"), "{uri}: {error}");
        }
        for uri in [
            "localhost:8080/callback",
            "/callback",
            "ftp://localhost/callback",
            "",
        ] {
            let error = OAuthConfig::http_callback(uri).unwrap_err().to_string();
            assert!(error.contains("full http or https URL"), "{uri}: {error}");
        }
        for uri in [
            "https://app.example.com",
            "https://app.example.com/health",
            "https://app.example.com/oauth/authorize",
            "https://app.example.com/oauth/callback#done",
        ] {
            let error = OAuthConfig::http_callback(uri).unwrap_err().to_string();
            assert!(error.contains("path of its own"), "{uri}: {error}");
        }
        for path in ["/:cb", "/*cb", "/oauth/:cb", "/oauth/*"] {
            let uri = format!("https://app.example.com{path}");
            let error = OAuthConfig::http_callback(&uri).unwrap_err().to_string();
            assert!(error.contains("starts with : or *"), "{uri}: {error}");
        }
    }

    /// The router must be able to register every callback path that the check accepts.
    #[test]
    fn accepted_callback_paths_can_be_registered() {
        for path in [
            "/callback",
            "/a:b/c*d",
            "/{cb}",
            "/{*cb}",
            "//",
            "/a/../b",
            "/é ü",
        ] {
            let uri = format!("https://app.example.com{path}");
            let callback = OAuthConfig::http_callback(&uri).unwrap();
            let state = OAuthState::new(OAuthConfig::default().with_redirect_uri(uri)).unwrap();
            assert_eq!(state.callback_path(), callback.path());
            let server = VtMcpServer::new(
                crate::ClientBuilder::new()
                    .api_key("fixture-api-key")
                    .build()
                    .unwrap(),
            );
            drop(oauth_router(server, state, AllowedOrigins::default()));
        }
    }

    /// Explicitly reduced or case-mismatched scopes must never authorize a provider token.
    #[tokio::test]
    async fn oauth_callback_enforces_requested_scopes_before_storing_credentials() {
        for scope in ["profile", "", "MCP profile", "mcp profile extra"] {
            let provider = MockServer::start().await;
            Mock::given(method("POST"))
                .and(path("/oauth/token"))
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "access_token": "scope-token", "token_type": "Bearer", "scope": scope
                })))
                .expect(1)
                .mount(&provider)
                .await;
            let app = router_for_provider(&provider);
            let (cookie, query) = begin(&app).await;
            let callback = format!("/custom/callback?code=scope-code&state={}", query["state"]);
            let accepted = scope == "mcp profile extra";
            let expected = if accepted {
                StatusCode::OK
            } else {
                StatusCode::BAD_REQUEST
            };
            assert_eq!(
                send(&app, &callback, Some(&cookie), None).await.status(),
                expected
            );
            let bearer_status = if accepted {
                StatusCode::OK
            } else {
                StatusCode::UNAUTHORIZED
            };
            assert_eq!(
                send(&app, "/", None, Some("scope-token")).await.status(),
                bearer_status
            );
            assert_eq!(
                send(&app, &callback, Some(&cookie), None).await.status(),
                StatusCode::BAD_REQUEST
            );
        }
    }

    /// Completing another browser login must not revoke an existing client's valid bearer token.
    #[tokio::test]
    async fn oauth_clients_remain_authorized_after_another_client_logs_in() {
        use wiremock::matchers::body_string_contains;
        let provider = MockServer::start().await;
        let app = router_for_provider(&provider);
        let clients = [
            ("first-client", "fixture-first-token"),
            ("second-client", "fixture-second-token"),
        ];
        for (code, token) in clients {
            Mock::given(method("POST"))
                .and(path("/oauth/token"))
                .and(body_string_contains(format!("code={code}")))
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "access_token": token, "token_type": "Bearer", "expires_in": 3600
                })))
                .expect(1)
                .mount(&provider)
                .await;
            let (cookie, query) = begin(&app).await;
            let callback = format!("/custom/callback?code={code}&state={}", query["state"]);
            assert_eq!(
                send(&app, &callback, Some(&cookie), None).await.status(),
                StatusCode::OK
            );
        }
        for (_, token) in clients {
            assert_eq!(
                send(&app, "/", None, Some(token)).await.status(),
                StatusCode::OK
            );
        }
    }
    /// A spoofed forwarding header cannot bypass peer quotas or consume another peer's budget.
    #[tokio::test]
    async fn anonymous_authorization_flood_is_limited_without_starving_other_peers() {
        let provider = MockServer::start().await;
        let app = router_for_provider(&provider);
        let mut limited = false;
        for index in 0..100 {
            let request = Request::builder()
                .uri("/oauth/authorize")
                .header("x-forwarded-for", format!("192.0.2.{index}"))
                .extension(axum::extract::ConnectInfo(
                    "127.0.0.1:12345".parse::<SocketAddr>().unwrap(),
                ))
                .body(Body::empty())
                .unwrap();
            let response = app.clone().oneshot(request).await.unwrap();
            if response.status() == StatusCode::TOO_MANY_REQUESTS {
                assert_eq!(response.headers()[header::RETRY_AFTER], "2");
                limited = true;
                break;
            }
            assert_eq!(response.status(), StatusCode::SEE_OTHER);
        }
        assert!(limited, "anonymous requests bypassed the per-peer budget");
        let other = Request::builder()
            .uri("/oauth/authorize")
            .extension(axum::extract::ConnectInfo(
                "192.0.2.200:12345".parse::<SocketAddr>().unwrap(),
            ))
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            app.oneshot(other).await.unwrap().status(),
            StatusCode::SEE_OTHER
        );
    }
}

#[cfg(all(test, feature = "axum", feature = "tower"))]
mod transport_tests {
    use super::*;
    use axum::{
        body::{Body, to_bytes},
        http::{Request, StatusCode},
        response::Response,
    };
    use serde_json::{Value as JsonValue, json};
    use tower::ServiceExt;

    fn server() -> VtMcpServer {
        VtMcpServer::new(
            crate::ClientBuilder::new()
                .api_key("fixture-api-key")
                .build()
                .unwrap(),
        )
    }

    fn app() -> Router {
        let origins = AllowedOrigins::new(&["https://app.example.com".to_string()]).unwrap();
        plain_router(server(), origins)
    }

    async fn post_to(app: Router, headers: &[(&str, &str)], body: &JsonValue) -> Response {
        let mut request = Request::builder()
            .method("POST")
            .uri("/")
            .header("content-type", "application/json");
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        let request = request.body(Body::from(body.to_string())).unwrap();
        app.oneshot(request).await.unwrap()
    }

    async fn json_body(response: Response) -> JsonValue {
        let body = to_bytes(response.into_body(), 65536).await.unwrap();
        serde_json::from_slice(&body).unwrap()
    }

    fn list() -> JsonValue {
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    }

    fn current(method: &str) -> JsonValue {
        json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": {"_meta": {
            "io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientCapabilities": {}
        }}})
    }

    #[tokio::test]
    async fn pages_from_other_sites_are_refused() {
        for (origin, status) in [
            ("https://evil.example", StatusCode::FORBIDDEN),
            ("null", StatusCode::FORBIDDEN),
            ("http://localhost:6274", StatusCode::OK),
            ("https://app.example.com", StatusCode::OK),
        ] {
            let response = post_to(app(), &[("origin", origin)], &list()).await;
            assert_eq!(response.status(), status, "{origin}");
        }
        assert_eq!(post_to(app(), &[], &list()).await.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn notifications_are_accepted_without_a_body() {
        let message = json!({"jsonrpc": "2.0", "method": "notifications/initialized"});
        let response = post_to(app(), &[], &message).await;
        assert_eq!(response.status(), StatusCode::ACCEPTED);
        let body = to_bytes(response.into_body(), 1024).await.unwrap();
        assert!(body.is_empty());
    }

    #[tokio::test]
    async fn current_clients_are_served_and_checked() {
        let headers = [
            ("mcp-protocol-version", "2026-07-28"),
            ("mcp-method", "server/discover"),
        ];
        let response = post_to(app(), &headers, &current("server/discover")).await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = json_body(response).await;
        assert_eq!(body["result"]["supportedVersions"][0], "2026-07-28");

        let response = post_to(app(), &headers, &current("tools/list")).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(json_body(response).await["error"]["code"], -32020);

        let headers = [
            ("mcp-protocol-version", "2026-07-28"),
            ("mcp-method", "ping"),
        ];
        let response = post_to(app(), &headers, &current("ping")).await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        assert_eq!(json_body(response).await["error"]["code"], -32601);
    }

    #[tokio::test]
    async fn only_post_reaches_the_endpoint_and_its_body_must_be_json() {
        for method in ["GET", "DELETE"] {
            let request = Request::builder().method(method).uri("/");
            let response = app()
                .oneshot(request.body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
        }
        let request = Request::builder()
            .method("POST")
            .uri("/")
            .header("content-type", "application/json");
        let response = app().oneshot(request.body(Body::from("{")).unwrap()).await;
        let response = response.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(json_body(response).await["error"]["code"], -32700);
    }

    /// The new protocol has no handshake, so no request may slip past sign-in.
    #[cfg(feature = "mcp-jwt")]
    #[tokio::test]
    async fn every_method_needs_a_valid_token_when_sign_in_is_on() {
        let manager = JwtManager::new(JwtConfig::new("fixture-signing-secret"));
        let token = manager.generate_readonly_token("fixture-user").unwrap();
        let app = jwt_router(server(), manager, AllowedOrigins::default());
        let discover = [
            ("mcp-protocol-version", "2026-07-28"),
            ("mcp-method", "server/discover"),
        ];
        let notification = json!({"jsonrpc": "2.0", "method": "notifications/initialized"});
        let initialize = json!({"jsonrpc": "2.0", "id": 1, "method": "initialize"});
        for message in [current("server/discover"), notification, initialize, list()] {
            let response = post_to(app.clone(), &discover, &message).await;
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{message}");
        }

        let bearer = format!("Bearer {token}");
        let signed_in = [discover[0], discover[1], ("authorization", bearer.as_str())];
        let response = post_to(app.clone(), &signed_in, &current("server/discover")).await;
        assert_eq!(response.status(), StatusCode::OK);

        let elsewhere = [("origin", "https://evil.example"), signed_in[2]];
        let response = post_to(app, &elsewhere, &list()).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    fn preflight(origin: &str) -> Request<Body> {
        Request::builder()
            .method("OPTIONS")
            .uri("/")
            .header("origin", origin)
            .header("access-control-request-method", "POST")
            .header("access-control-request-headers", "authorization")
            .body(Body::empty())
            .unwrap()
    }

    #[tokio::test]
    async fn without_a_sign_in_only_listed_pages_may_read_replies() {
        let site = "https://app.example.com";
        let origins = AllowedOrigins::new(&[site.to_string()]).unwrap();
        let app = plain_router(server(), origins);
        let allowed = app.clone().oneshot(preflight(site)).await.unwrap();
        assert_eq!(allowed.status(), StatusCode::OK);
        assert_eq!(allowed.headers()["access-control-allow-origin"], site);
        let reply = post_to(app.clone(), &[("origin", site)], &list()).await;
        assert_eq!(reply.status(), StatusCode::OK);
        assert_eq!(reply.headers()["access-control-allow-origin"], site);

        let local = app.clone().oneshot(preflight("http://localhost:6274"));
        let local = local.await.unwrap();
        assert!(!local.headers().contains_key("access-control-allow-origin"));
        let other = [("origin", "https://evil.example")];
        let refused = post_to(app.clone(), &other, &list()).await;
        assert_eq!(refused.status(), StatusCode::FORBIDDEN);
        let refused = app.oneshot(preflight("https://evil.example"));
        assert_eq!(refused.await.unwrap().status(), StatusCode::FORBIDDEN);
    }

    #[cfg(feature = "mcp-jwt")]
    #[tokio::test]
    async fn only_allowed_pages_may_read_replies() {
        let manager = JwtManager::new(JwtConfig::new("fixture-signing-secret"));
        let app = jwt_router(server(), manager, AllowedOrigins::default());
        let local = app.clone().oneshot(preflight("http://localhost:6274"));
        let local = local.await.unwrap();
        let headers = local.headers();
        assert_eq!(
            headers["access-control-allow-origin"],
            "http://localhost:6274"
        );
        assert_eq!(headers["access-control-allow-headers"], "authorization");
        let other = app
            .oneshot(preflight("https://evil.example"))
            .await
            .unwrap();
        assert_eq!(other.status(), StatusCode::FORBIDDEN);
        assert!(!other.headers().contains_key("access-control-allow-origin"));
    }
}
