use crate::Client;
use crate::mcp::McpResult;
use crate::mcp::server::VtMcpServer;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt, BufReader};

use super::common::{handle_message, parse_error};

/// Simple STDIO MCP server
pub async fn run_stdio_server(client: Client) -> McpResult<()> {
    tracing::info!("Starting `VirusTotal` MCP server with STDIO transport");

    let server = VtMcpServer::new(client);
    serve(
        &server,
        BufReader::new(tokio::io::stdin()),
        tokio::io::stdout(),
    )
    .await
}

/// Answer one JSON-RPC message per line until the input closes.
///
/// Nothing else may be written: the client reads every line as a message.
async fn serve(
    server: &VtMcpServer,
    mut input: impl AsyncBufRead + Unpin,
    mut output: impl AsyncWrite + Unpin,
) -> McpResult<()> {
    let mut line = String::new();
    loop {
        line.clear();
        match input.read_line(&mut line).await {
            Ok(0) => break, // EOF
            Ok(_) => {}
            Err(e) => {
                tracing::error!("Error reading from stdin: {}", e);
                break;
            }
        }
        if line.trim().is_empty() {
            continue;
        }
        let reply = match serde_json::from_str(line.trim()) {
            Ok(message) => handle_message(server, message, None).await,
            Err(_) => Some(parse_error(400)),
        };
        if let Some(reply) = reply {
            output
                .write_all(format!("{}\n", reply.body).as_bytes())
                .await?;
            output.flush().await?;
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value as JsonValue;

    async fn exchange(input: &str) -> Vec<JsonValue> {
        let client = crate::ClientBuilder::new()
            .api_key("fixture-api-key")
            .build()
            .unwrap();
        let mut output = Vec::new();
        serve(&VtMcpServer::new(client), input.as_bytes(), &mut output)
            .await
            .unwrap();
        let output = String::from_utf8(output).unwrap();
        output
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    #[tokio::test]
    async fn nothing_is_written_before_the_first_request() {
        assert!(exchange("").await.is_empty());
        assert!(exchange("\n  \n").await.is_empty());
    }

    #[tokio::test]
    async fn a_handshake_gets_one_line_per_request() {
        let replies = exchange(concat!(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}"#,
            "\n",
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
            "\n",
        ))
        .await;
        assert_eq!(replies.len(), 2);
        assert_eq!(replies[0]["id"], 1);
        assert_eq!(replies[0]["result"]["protocolVersion"], "2025-06-18");
        assert_eq!(replies[1]["id"], 2);
    }

    #[tokio::test]
    async fn broken_json_is_reported_and_the_session_goes_on() {
        let replies = exchange("{\n{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"ping\"}\n").await;
        assert_eq!(replies[0]["error"]["code"], -32700);
        assert_eq!(replies[1]["id"], 3);
    }
}
