//! MCP Server implementation for `VirusTotal` SDK
//!
//! This module provides a simple MCP server for threat intelligence queries.

use crate::Client;
use crate::mcp::search::vti_search;
use crate::mcp::{McpResult, convert_vt_error};
use serde::Serialize;
use serde_json::{Map, Value as JsonValue, json};
use std::future::Future;

/// `VirusTotal` MCP Server implementation
#[derive(Clone)]
pub struct VtMcpServer {
    client: Client,
}

impl VtMcpServer {
    /// Create a new `VirusTotal` MCP server instance
    pub fn new(client: Client) -> Self {
        Self { client }
    }

    /// Handle a tool call request
    pub async fn handle_tool_call(
        &self,
        tool_name: &str,
        arguments: &JsonValue,
    ) -> McpResult<JsonValue> {
        match tool_name {
            "vti_search" => self.handle_vti_search(arguments).await,
            "get_file_report" => self.handle_get_file_report(arguments).await,
            "get_url_report" => self.handle_get_url_report(arguments).await,
            "get_ip_report" => self.handle_get_ip_report(arguments).await,
            "get_domain_report" => self.handle_get_domain_report(arguments).await,
            _ => Err(anyhow::anyhow!("Unknown tool: {}", tool_name)),
        }
    }

    /// Get server information
    pub fn get_server_info(&self) -> JsonValue {
        json!({
            "name": "virustotal-sdk",
            "version": env!("CARGO_PKG_VERSION"),
            "description": "`VirusTotal` threat intelligence MCP server"
        })
    }

    /// Get server capabilities
    pub fn get_server_capabilities(&self) -> JsonValue {
        json!({
            "tools": {
                "listChanged": false
            }
        })
    }

    /// List available tools
    pub fn list_tools(&self) -> Vec<JsonValue> {
        const TOOLS: &[(&str, &str, &str, &str)] = &[
            (
                "vti_search",
                "Search `VirusTotal` for threat intelligence on any indicator (hash, IP, domain, or URL). Automatically detects indicator type and returns comprehensive threat analysis.",
                "indicator",
                "The indicator to search for (file hash, IP address, domain, or URL)",
            ),
            (
                "get_file_report",
                "Get detailed file analysis report from `VirusTotal` using a file hash (MD5, SHA1, SHA256, or SHA512).",
                "hash",
                "File hash (MD5, SHA1, SHA256, or SHA512)",
            ),
            (
                "get_url_report",
                "Get detailed URL analysis report from `VirusTotal` for a specific URL.",
                "url",
                "The URL to analyze",
            ),
            (
                "get_ip_report",
                "Get detailed IP address analysis report from `VirusTotal`.",
                "ip",
                "IP address (IPv4 or IPv6)",
            ),
            (
                "get_domain_report",
                "Get detailed domain analysis report from `VirusTotal`.",
                "domain",
                "Domain name to analyze",
            ),
        ];

        TOOLS
            .iter()
            .map(|(name, desc, field, field_desc)| Self::make_tool(name, desc, field, field_desc))
            .collect()
    }

    fn make_tool(name: &str, description: &str, field: &str, field_desc: &str) -> JsonValue {
        let mut properties = Map::new();
        properties.insert(
            field.to_string(),
            json!({
                "type": "string",
                "description": field_desc
            }),
        );
        json!({
            "name": name,
            "description": description,
            "inputSchema": {
                "type": "object",
                "properties": properties,
                "required": [field]
            }
        })
    }

    async fn fetch_report<F, Fut, T>(
        &self,
        arguments: &JsonValue,
        field: &str,
        fetcher: F,
    ) -> McpResult<JsonValue>
    where
        F: Fn(Client, String) -> Fut,
        Fut: Future<Output = McpResult<T>>,
        T: Serialize,
    {
        let value = arguments[field]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("Missing required parameter: {}", field))?
            .to_string();

        let data = fetcher(self.client.clone(), value).await?;
        Ok(serde_json::to_value(data)?)
    }

    /// Handle vti_search tool call
    async fn handle_vti_search(&self, arguments: &JsonValue) -> McpResult<JsonValue> {
        let indicator = arguments["indicator"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("Missing required parameter: indicator"))?;
        let result = vti_search(&self.client, indicator.to_string()).await?;
        Ok(serde_json::to_value(result)?)
    }

    /// Handle get_file_report tool call
    async fn handle_get_file_report(&self, arguments: &JsonValue) -> McpResult<JsonValue> {
        self.fetch_report(arguments, "hash", |c, hash| async move {
            c.files().get(&hash).await.map_err(convert_vt_error)
        })
        .await
    }

    /// Handle get_url_report tool call
    async fn handle_get_url_report(&self, arguments: &JsonValue) -> McpResult<JsonValue> {
        self.fetch_report(arguments, "url", |c, url| async move {
            c.urls().get_by_url(&url).await.map_err(convert_vt_error)
        })
        .await
    }

    /// Handle get_ip_report tool call
    async fn handle_get_ip_report(&self, arguments: &JsonValue) -> McpResult<JsonValue> {
        self.fetch_report(arguments, "ip", |c, ip| async move {
            c.ip_addresses().get(&ip).await.map_err(convert_vt_error)
        })
        .await
    }

    /// Handle get_domain_report tool call
    async fn handle_get_domain_report(&self, arguments: &JsonValue) -> McpResult<JsonValue> {
        self.fetch_report(arguments, "domain", |c, d| async move {
            c.domains().get(&d).await.map_err(convert_vt_error)
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ApiTier, ClientBuilder};

    /// VirusTotal takes a URL's id as unpadded URL-safe base64.
    #[tokio::test]
    async fn urls_are_looked_up_by_their_unpadded_id() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let api = MockServer::start().await;
        let report = json!({"data": {
            "type": "url", "id": "u1", "attributes": {"last_final_url": "https://a.example/"}
        }});
        Mock::given(method("GET"))
            .and(path("/urls/aHR0cHM6Ly9hLmV4YW1wbGUvP3E9fn5-Pz8_"))
            .respond_with(ResponseTemplate::new(200).set_body_json(report))
            .expect(2)
            .mount(&api)
            .await;
        let client = ClientBuilder::new()
            .api_key("test_key")
            .tier(ApiTier::Premium)
            .base_url(format!("{}/", api.uri()))
            .build()
            .unwrap();
        let server = VtMcpServer::new(client);
        let url = "https://a.example/?q=~~~???";
        for (tool, field) in [("get_url_report", "url"), ("vti_search", "indicator")] {
            let found = server.handle_tool_call(tool, &json!({field: url})).await;
            assert!(found.is_ok(), "{tool}: {found:?}");
        }
    }

    #[tokio::test]
    async fn test_server_creation() {
        let client = ClientBuilder::new()
            .api_key("test_key")
            .tier(ApiTier::Public)
            .build()
            .unwrap();

        let server = VtMcpServer::new(client);

        // Test server info
        let info = server.get_server_info();
        assert!(info["name"].as_str().unwrap() == "virustotal-sdk");
        assert!(info["version"].as_str().unwrap() == env!("CARGO_PKG_VERSION"));

        // Test capabilities
        let capabilities = server.get_server_capabilities();
        assert!(capabilities["tools"].is_object());

        // Test tools list
        let tools = server.list_tools();
        assert_eq!(tools.len(), 5);

        let tool_names: Vec<String> = tools
            .iter()
            .map(|t| t["name"].as_str().unwrap().to_string())
            .collect();
        assert!(tool_names.contains(&"vti_search".to_string()));
        assert!(tool_names.contains(&"get_file_report".to_string()));
        assert!(tool_names.contains(&"get_url_report".to_string()));
        assert!(tool_names.contains(&"get_ip_report".to_string()));
        assert!(tool_names.contains(&"get_domain_report".to_string()));
    }
}
