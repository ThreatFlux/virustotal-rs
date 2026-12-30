//! JSON-RPC handling shared by the stdio and HTTP transports.
//!
//! The server speaks two generations of the protocol. Since 2026-07-28 every request
//! carries its version and client capabilities in `_meta`, and there is no handshake.
//! Earlier versions open with `initialize`. The request itself shows which one applies.

use crate::mcp::server::VtMcpServer;
use serde_json::{Value as JsonValue, json};

/// Version that carries its metadata on each request.
const CURRENT_VERSION: &str = "2026-07-28";
/// Versions that open with `initialize`, newest first.
const HANDSHAKE_VERSIONS: [&str; 3] = ["2025-11-25", "2025-06-18", "2024-11-05"];

const META_VERSION: &str = "io.modelcontextprotocol/protocolVersion";
const META_CLIENT_CAPABILITIES: &str = "io.modelcontextprotocol/clientCapabilities";
const META_SERVER_INFO: &str = "io.modelcontextprotocol/serverInfo";

/// The tools only change with a new release of the server.
const CACHE_TTL_MS: u64 = 3_600_000;

const PARSE_ERROR: i64 = -32700;
const INVALID_REQUEST: i64 = -32600;
const METHOD_NOT_FOUND: i64 = -32601;
const INVALID_PARAMS: i64 = -32602;
const TOOL_FAILED: i64 = -1;
const HEADER_MISMATCH: i64 = -32020;
const UNSUPPORTED_VERSION: i64 = -32022;

/// Request fields that the HTTP transport repeats in headers.
#[derive(Debug, Default)]
pub(super) struct MirroredHeaders {
    pub version: Option<String>,
    pub method: Option<String>,
    pub name: Option<String>,
}

/// A JSON-RPC response and the HTTP status that goes with it.
#[derive(Debug)]
pub(super) struct Reply {
    pub status: u16,
    pub body: JsonValue,
}

struct RpcError {
    status: u16,
    code: i64,
    message: String,
    data: Option<JsonValue>,
}

impl RpcError {
    fn new(status: u16, code: i64, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
            data: None,
        }
    }

    fn reply(self, id: Option<&JsonValue>) -> Reply {
        let mut body = json!({
            "jsonrpc": "2.0",
            "error": {"code": self.code, "message": self.message}
        });
        // Without a readable id the member is left out: MCP doesn't allow a null one.
        if let Some(id) = id {
            body["id"] = id.clone();
        }
        if let Some(data) = self.data {
            body["error"]["data"] = data;
        }
        Reply {
            status: self.status,
            body,
        }
    }
}

/// Reply to input that isn't JSON.
pub(super) fn parse_error(status: u16) -> Reply {
    RpcError::new(status, PARSE_ERROR, "Parse error").reply(None)
}

/// Handle one message. A notification gets no reply.
///
/// `headers` is present on HTTP only, where they must agree with the body.
pub(super) async fn handle_message(
    server: &VtMcpServer,
    message: JsonValue,
    headers: Option<&MirroredHeaders>,
) -> Option<Reply> {
    let id = message.get("id");
    let Some(method) = message.get("method").and_then(JsonValue::as_str) else {
        let is_response = message.get("result").is_some() || message.get("error").is_some();
        // This server sends no requests, so a response answers nothing and needs no reply.
        return (!is_response).then(|| {
            RpcError::new(400, INVALID_REQUEST, "Invalid request").reply(id.filter(|id| valid(id)))
        });
    };
    let id = id?;
    if !valid(id) || message.get("jsonrpc").and_then(JsonValue::as_str) != Some("2.0") {
        let error = RpcError::new(400, INVALID_REQUEST, "Invalid request");
        return Some(error.reply(Some(id).filter(|id| valid(id))));
    }

    let params = message.get("params");
    let outcome = match generation(method, params, headers) {
        Ok(Generation::PerRequest) => per_request(server, method, params).await,
        Ok(Generation::Handshake) => handshake(server, method, params).await,
        Err(error) => Err(error),
    };
    Some(match outcome {
        Ok(result) => Reply {
            status: 200,
            body: json!({"jsonrpc": "2.0", "id": id, "result": result}),
        },
        Err(error) => error.reply(Some(id)),
    })
}

/// A request id is a string or an integer.
fn valid(id: &JsonValue) -> bool {
    id.is_string() || id.is_i64() || id.is_u64()
}

enum Generation {
    PerRequest,
    Handshake,
}

fn generation(
    method: &str,
    params: Option<&JsonValue>,
    headers: Option<&MirroredHeaders>,
) -> Result<Generation, RpcError> {
    let meta = params.and_then(|params| params.get("_meta"));
    let in_body = match meta.and_then(|meta| meta.get(META_VERSION)) {
        Some(version) => Some(version.as_str().ok_or_else(|| missing(META_VERSION))?),
        None => None,
    };
    let in_header = headers.and_then(|headers| headers.version.as_deref());
    if let (Some(body), Some(header)) = (in_body, in_header)
        && body != header
    {
        return Err(header_mismatch("MCP-Protocol-Version"));
    }
    let version = in_body.or(in_header);

    if let Some(version) = version
        && version != CURRENT_VERSION
    {
        return earlier_generation(version, in_body.is_none());
    }
    if version.is_none() && method != "server/discover" {
        return Ok(Generation::Handshake);
    }
    if in_body.is_none() {
        return Err(missing(META_VERSION));
    }
    if !meta.is_some_and(|meta| meta[META_CLIENT_CAPABILITIES].is_object()) {
        return Err(missing(META_CLIENT_CAPABILITIES));
    }
    if let Some(headers) = headers {
        check_headers(headers, method, params)?;
    }
    Ok(Generation::PerRequest)
}

/// Accept a version that opens with `initialize`.
fn earlier_generation(version: &str, only_in_header: bool) -> Result<Generation, RpcError> {
    // A version from the header alone names an earlier session, which this stateless
    // server serves without one.
    if HANDSHAKE_VERSIONS.contains(&version) || (only_in_header && version == "2025-03-26") {
        return Ok(Generation::Handshake);
    }
    let mut error = RpcError::new(400, UNSUPPORTED_VERSION, "Unsupported protocol version");
    error.data = Some(json!({"supported": supported_versions(), "requested": version}));
    Err(error)
}

fn missing(key: &str) -> RpcError {
    RpcError::new(
        400,
        INVALID_PARAMS,
        format!("Missing or invalid _meta field: {key}"),
    )
}

fn header_mismatch(header: &str) -> RpcError {
    let message = format!("Header mismatch: {header} is missing or differs from the body");
    RpcError::new(400, HEADER_MISMATCH, message)
}

/// Refuse a request whose headers and body disagree, because a proxy may have
/// decided on the headers.
fn check_headers(
    headers: &MirroredHeaders,
    method: &str,
    params: Option<&JsonValue>,
) -> Result<(), RpcError> {
    if headers.version.as_deref() != Some(CURRENT_VERSION) {
        return Err(header_mismatch("MCP-Protocol-Version"));
    }
    if headers.method.as_deref() != Some(method) {
        return Err(header_mismatch("Mcp-Method"));
    }
    if method == "tools/call" {
        let name = params
            .and_then(|params| params.get("name"))
            .and_then(JsonValue::as_str);
        let header = headers.name.as_deref().and_then(decode_header);
        if name.is_none() || header.as_deref() != name {
            return Err(header_mismatch("Mcp-Name"));
        }
    }
    Ok(())
}

/// Header values outside plain ASCII arrive as `=?base64?...?=`.
fn decode_header(value: &str) -> Option<String> {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    let encoded = value
        .strip_prefix("=?base64?")
        .and_then(|value| value.strip_suffix("?="));
    match encoded {
        Some(encoded) => String::from_utf8(STANDARD.decode(encoded).ok()?).ok(),
        None => Some(value.to_owned()),
    }
}

fn supported_versions() -> Vec<&'static str> {
    std::iter::once(CURRENT_VERSION)
        .chain(HANDSHAKE_VERSIONS)
        .collect()
}

/// Serve a request of the 2026-07-28 protocol.
async fn per_request(
    server: &VtMcpServer,
    method: &str,
    params: Option<&JsonValue>,
) -> Result<JsonValue, RpcError> {
    let mut result = match method {
        "server/discover" => cacheable(json!({
            "supportedVersions": supported_versions(),
            "capabilities": server.get_server_capabilities()
        })),
        "tools/list" => cacheable(json!({"tools": server.list_tools()})),
        "tools/call" => match call_tool(server, params).await? {
            Ok(content) => content,
            Err(failure) => json!({
                "content": [{"type": "text", "text": failure.to_string()}],
                "isError": true
            }),
        },
        _ => return Err(method_not_found(404, method)),
    };
    result["resultType"] = json!("complete");
    result["_meta"] = json!({META_SERVER_INFO: server.get_server_info()});
    Ok(result)
}

/// Let the client keep a result, but no shared cache: a server with sign-in answers
/// signed-in users only.
fn cacheable(mut result: JsonValue) -> JsonValue {
    result["ttlMs"] = json!(CACHE_TTL_MS);
    result["cacheScope"] = json!("private");
    result
}

/// Serve a request of a protocol version that opens with `initialize`.
async fn handshake(
    server: &VtMcpServer,
    method: &str,
    params: Option<&JsonValue>,
) -> Result<JsonValue, RpcError> {
    match method {
        "initialize" => {
            let requested = params
                .and_then(|params| params.get("protocolVersion"))
                .and_then(JsonValue::as_str);
            // A client knows its own version and earlier ones, so never offer a later one.
            let [newest, .., oldest] = HANDSHAKE_VERSIONS;
            let version = match requested {
                Some(requested) => HANDSHAKE_VERSIONS
                    .into_iter()
                    .find(|version| *version <= requested)
                    .unwrap_or(oldest),
                None => newest,
            };
            Ok(json!({
                "protocolVersion": version,
                "capabilities": server.get_server_capabilities(),
                "serverInfo": server.get_server_info()
            }))
        }
        "ping" => Ok(json!({})),
        "tools/list" => Ok(json!({"tools": server.list_tools()})),
        "tools/call" => call_tool(server, params)
            .await?
            .map_err(|failure| RpcError::new(200, TOOL_FAILED, failure.to_string())),
        _ => Err(method_not_found(200, method)),
    }
}

fn method_not_found(status: u16, method: &str) -> RpcError {
    RpcError::new(
        status,
        METHOD_NOT_FOUND,
        format!("Method not found: {method}"),
    )
}

/// The outer error is a malformed call. The inner one is a tool that ran and failed.
async fn call_tool(
    server: &VtMcpServer,
    params: Option<&JsonValue>,
) -> Result<anyhow::Result<JsonValue>, RpcError> {
    let name = params
        .and_then(|params| params.get("name"))
        .and_then(JsonValue::as_str)
        .ok_or_else(|| RpcError::new(200, INVALID_PARAMS, "Invalid params"))?;
    if !server.list_tools().iter().any(|tool| tool["name"] == name) {
        let message = format!("Unknown tool: {name}");
        return Err(RpcError::new(200, INVALID_PARAMS, message));
    }
    let arguments = params.map_or(&JsonValue::Null, |params| &params["arguments"]);
    Ok(server
        .handle_tool_call(name, arguments)
        .await
        .map(|result| {
            let text = serde_json::to_string_pretty(&result).unwrap_or_else(|_| result.to_string());
            json!({"content": [{"type": "text", "text": text}]})
        }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn server() -> VtMcpServer {
        VtMcpServer::new(
            crate::ClientBuilder::new()
                .api_key("fixture-api-key")
                .base_url("http://127.0.0.1:9/")
                .build()
                .unwrap(),
        )
    }

    async fn send(message: JsonValue) -> Option<Reply> {
        handle_message(&server(), message, None).await
    }

    fn request(method: &str, version: &str) -> JsonValue {
        json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": {"_meta": {
            META_VERSION: version,
            "io.modelcontextprotocol/clientInfo": {"name": "ExampleClient", "version": "1.0.0"},
            META_CLIENT_CAPABILITIES: {}
        }}})
    }

    #[tokio::test]
    async fn discover_describes_the_server() {
        let reply = send(request("server/discover", CURRENT_VERSION))
            .await
            .unwrap();
        let result = &reply.body["result"];
        assert_eq!(result["resultType"], "complete");
        assert_eq!(result["supportedVersions"][0], CURRENT_VERSION);
        assert!(result["capabilities"]["tools"].is_object());
        assert_eq!(result["cacheScope"], "private");
        assert!(result["ttlMs"].is_u64());
        let info = &result["_meta"][META_SERVER_INFO];
        assert_eq!(info["version"], env!("CARGO_PKG_VERSION"));
    }

    #[tokio::test]
    async fn tools_are_listed_without_a_handshake() {
        let reply = send(request("tools/list", CURRENT_VERSION)).await.unwrap();
        assert_eq!(reply.body["result"]["tools"].as_array().unwrap().len(), 5);
        assert_eq!(reply.body["result"]["resultType"], "complete");
    }

    #[tokio::test]
    async fn unknown_versions_are_refused_with_the_supported_ones() {
        let reply = send(request("tools/list", "1900-01-01")).await.unwrap();
        assert_eq!(reply.status, 400);
        assert_eq!(reply.body["error"]["code"], -32022);
        assert_eq!(reply.body["error"]["data"]["requested"], "1900-01-01");
        let supported = &reply.body["error"]["data"]["supported"];
        assert!(
            supported
                .as_array()
                .unwrap()
                .contains(&json!(CURRENT_VERSION))
        );
    }

    #[tokio::test]
    async fn required_metadata_must_be_present() {
        let mut no_capabilities = request("tools/list", CURRENT_VERSION);
        let meta = no_capabilities["params"]["_meta"].as_object_mut().unwrap();
        meta.remove(META_CLIENT_CAPABILITIES);
        let no_version = json!({"jsonrpc": "2.0", "id": 1, "method": "server/discover"});
        for message in [no_capabilities, no_version] {
            let reply = send(message).await.unwrap();
            assert_eq!(
                (reply.status, &reply.body["error"]["code"]),
                (400, &json!(-32602))
            );
        }
    }

    #[tokio::test]
    async fn methods_removed_from_the_current_protocol_are_unknown() {
        for method in ["ping", "initialize", "resources/list"] {
            let reply = send(request(method, CURRENT_VERSION)).await.unwrap();
            assert_eq!(
                (reply.status, &reply.body["error"]["code"]),
                (404, &json!(-32601))
            );
        }
    }

    #[tokio::test]
    async fn initialize_agrees_on_a_version_both_sides_know() {
        for (requested, agreed) in [
            ("2024-11-05", "2024-11-05"),
            ("2025-11-25", "2025-11-25"),
            ("2025-03-26", "2024-11-05"),
            ("2024-10-07", "2024-11-05"),
            ("2099-01-01", "2025-11-25"),
        ] {
            let message = json!({"jsonrpc": "2.0", "id": "a", "method": "initialize",
                "params": {"protocolVersion": requested, "capabilities": {}}});
            let body = send(message).await.unwrap().body;
            assert_eq!(body["id"], "a");
            assert_eq!(body["result"]["protocolVersion"], agreed);
            let version = &body["result"]["serverInfo"]["version"];
            assert_eq!(version, env!("CARGO_PKG_VERSION"));
        }
    }

    #[tokio::test]
    async fn clients_of_earlier_versions_are_still_served() {
        let ping = json!({"jsonrpc": "2.0", "id": 7, "method": "ping"});
        let reply = send(ping).await.unwrap().body;
        assert_eq!(reply, json!({"jsonrpc": "2.0", "id": 7, "result": {}}));
        let list = json!({"jsonrpc": "2.0", "id": 8, "method": "tools/list"});
        let reply = send(list).await.unwrap().body;
        assert_eq!(reply["result"]["tools"].as_array().unwrap().len(), 5);
        let unknown = json!({"jsonrpc": "2.0", "id": 9, "method": "prompts/list"});
        assert_eq!(send(unknown).await.unwrap().body["error"]["code"], -32601);
    }

    #[tokio::test]
    async fn notifications_and_responses_get_no_reply() {
        for message in [
            json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
            json!({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {}}),
            json!({"jsonrpc": "2.0", "method": "made/up"}),
            json!({"jsonrpc": "2.0", "id": 1, "result": {}}),
        ] {
            assert!(send(message).await.is_none());
        }
    }

    #[tokio::test]
    async fn malformed_requests_are_answered_without_a_null_id() {
        for message in [
            json!([]),
            json!({}),
            json!({"jsonrpc": "2.0", "id": null, "method": "tools/list"}),
            json!({"jsonrpc": "2.0", "id": 1.5, "method": "tools/list"}),
        ] {
            let body = send(message).await.unwrap().body;
            assert_eq!(body["error"]["code"], -32600);
            assert!(body.get("id").is_none());
        }
    }

    #[tokio::test]
    async fn a_failed_tool_is_reported_to_the_model() {
        let mut call = request("tools/call", CURRENT_VERSION);
        call["params"]["name"] = json!("get_domain_report");
        call["params"]["arguments"] = json!({"domain": "example.com"});
        let result = send(call).await.unwrap().body["result"].clone();
        assert_eq!(result["isError"], true);
        assert!(!result["content"][0]["text"].as_str().unwrap().is_empty());

        let mut unknown = request("tools/call", CURRENT_VERSION);
        unknown["params"]["name"] = json!("delete_everything");
        assert_eq!(send(unknown).await.unwrap().body["error"]["code"], -32602);
    }

    #[tokio::test]
    async fn headers_must_agree_with_the_body() {
        let good = || MirroredHeaders {
            version: Some(CURRENT_VERSION.into()),
            method: Some("tools/call".into()),
            name: Some("=?base64?Z2V0X2RvbWFpbl9yZXBvcnQ=?=".into()),
        };
        let mut call = request("tools/call", CURRENT_VERSION);
        call["params"]["name"] = json!("get_domain_report");
        call["params"]["arguments"] = json!({});
        let server = server();
        let reply = handle_message(&server, call.clone(), Some(&good())).await;
        assert_eq!(reply.unwrap().status, 200);

        let mut wrong = [good(), good(), good(), good(), good()];
        wrong[0].version = None;
        wrong[1].version = Some("2025-11-25".into());
        wrong[2].method = Some("tools/list".into());
        wrong[3].name = None;
        wrong[4].name = Some("get_file_report".into());
        for headers in &wrong {
            let reply = handle_message(&server, call.clone(), Some(headers)).await;
            let reply = reply.unwrap();
            assert_eq!(reply.status, 400, "{headers:?}");
            assert_eq!(reply.body["error"]["code"], -32020, "{headers:?}");
        }
    }
}
