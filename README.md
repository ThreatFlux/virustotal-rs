<div align="center">

# virustotal-rs

[![CI](https://github.com/ThreatFlux/virustotal-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/ThreatFlux/virustotal-rs/actions/workflows/ci.yml)
[![Security](https://github.com/ThreatFlux/virustotal-rs/actions/workflows/security.yml/badge.svg)](https://github.com/ThreatFlux/virustotal-rs/actions/workflows/security.yml)
[![Crates.io](https://img.shields.io/crates/v/virustotal-rs.svg)](https://crates.io/crates/virustotal-rs)
[![Documentation](https://docs.rs/virustotal-rs/badge.svg)](https://docs.rs/virustotal-rs)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)
[![Rust](https://img.shields.io/badge/rust-1.97.1%2B-orange.svg)](https://www.rust-lang.org)

**Async Rust SDK for the VirusTotal API v3, with optional CLI and MCP server support.**

[Quick start](#quick-start) · [API coverage](docs/api-coverage.md) · [Configuration](docs/configuration.md) · [Examples](#examples) · [Contributing](CONTRIBUTING.md)

</div>

> [!IMPORTANT]
> This is an independent, community-maintained project. It is not affiliated with, endorsed by, or maintained by VirusTotal or Google.

## Table of contents

- [Why virustotal-rs?](#why-virustotal-rs)
- [Installation](#installation)
- [Quick start](#quick-start)
- [Feature flags](#feature-flags)
- [Operational expectations](#operational-expectations)
- [Examples](#examples)
- [Optional binaries](#optional-binaries)
- [Google Threat Intelligence](#google-threat-intelligence)
- [Documentation](#documentation)
- [Development](#development)
- [Support and security](#support-and-security)
- [License](#license)

## Why virustotal-rs?

- Async API v3 client built on `reqwest`, `tokio`, and strongly typed resource models.
- Resource clients for files, URLs, domains, IP addresses, comments, votes, search, collections, graphs, hunting, feeds, and private APIs.
- No default features: the core SDK stays small unless you opt into the CLI or MCP server.
- Typed API, transport, parsing, authentication, quota, and local rate-limit errors.
- Maintained feature-matrix, MSRV, examples, rustdoc, security, and cross-platform CI checks.

See the [source-derived API coverage guide](docs/api-coverage.md) for the complete resource-client inventory and account-access notes.

## Installation

Add the latest published release and a Tokio runtime:

```bash
cargo add virustotal-rs
cargo add tokio --features macros,rt-multi-thread
```

Enable an optional component only when you need it:

```bash
cargo add virustotal-rs --features cli
cargo add virustotal-rs --features mcp
```

The `main` branch can be ahead of the newest crates.io release. To test unreleased code explicitly:

```bash
cargo add virustotal-rs --git https://github.com/ThreatFlux/virustotal-rs.git
```

Consumers require Rust 1.97.1 or newer. Development and CI use stable Rust 1.101.0. <!-- docs-msrv:1.97.1 -->

## Quick start

After adding the dependencies above, save the following complete, read-only
program as `src/main.rs` in your application:

<!-- quickstart:start -->
```rust
use virustotal_rs::{ApiTier, ClientBuilder};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let api_key = std::env::var("VIRUSTOTAL_API_KEY")?;
    let hash = std::env::var("VT_FILE_HASH")
        .unwrap_or_else(|_| "44d88612fea8a8f36de82e1278abb02f".to_owned());

    let client = ClientBuilder::new()
        .api_key(api_key)
        .tier(ApiTier::Public)
        .build()?;

    let report = client.files().get(&hash).await?;
    println!(
        "{}: {:?}",
        report.object.id, report.object.attributes.type_description
    );

    Ok(())
}
```
<!-- quickstart:end -->

Set a [VirusTotal API key](https://docs.virustotal.com/reference/authentication),
then run the consumer application:

```bash
export VIRUSTOTAL_API_KEY="your-api-key"
cargo run
```

From a clone of this repository, run the synchronized example with:

```bash
cargo run --example quickstart
```

`VT_FILE_HASH` is optional; the application and example otherwise look up the
standard EICAR test-file hash.

Use `ApiTier::Premium` only when your account has the corresponding privileges. The tier controls this SDK's local throttling; it does not grant VirusTotal access or override account quotas.

## Feature flags

The contract check keeps this table aligned with `Cargo.toml`.

<!-- feature-flags:start -->
| Feature | Default | Purpose |
| --- | --- | --- |
| `default` | Yes | Empty feature set; core async SDK only |
| `gti` | No | Adds licensed Google Threat Intelligence clients: collections, hourly feeds, threat profiles, reports, vulnerabilities, and bulk indicator summaries |
| `cli` | No | Enables the `vt-cli` download workflow and its dependencies |
| `elasticsearch` | No | Empty compatibility alias; REST indexing helpers and examples require `cli` |
| `mcp` | No | Enables the MCP server runtime and transports |
| `mcp-jwt` | No | Adds JWT authentication and enables `mcp` |
| `mcp-oauth` | No | Adds OAuth 2.1 authentication and enables `mcp` |
| `oauth2` | No | Empty compatibility alias, still implied by `mcp-oauth` |
| `serde_with` | No | Empty compatibility alias, still implied by `mcp-jwt` |
<!-- feature-flags:end -->

## Operational expectations

- The client sends the API key in the `x-apikey` header over HTTPS, matching [VirusTotal authentication guidance](https://docs.virustotal.com/reference/authentication). Never log, commit, or expose the key.
- `ApiTier::Public` enforces an in-process limit of 4 requests per minute and 500 requests per client day. `ApiTier::Premium` disables that local limiter, but VirusTotal's [account quotas](https://docs.virustotal.com/docs/consumption-quotas-handled) remain authoritative.
- Core client requests use a 30-second timeout, or 15 minutes for an upload over 32 MB, and are not retried automatically. Use `RetryUtils::retry_request` deliberately for idempotent operations.
- A custom base URL receives your API key. Configure only a trusted HTTPS endpoint whose base path ends in `/`, such as the default `https://www.virustotal.com/api/v3/`.
- Uploads, URL submissions, comments, votes, and lifecycle APIs mutate remote state. Review the example before running it and confirm that your use complies with the [VirusTotal API terms and access rules](https://docs.virustotal.com/reference/getting-started).
- Private scanning and advanced intelligence APIs require separate account privileges. Consult VirusTotal's [private scanning documentation](https://docs.virustotal.com/docs/private-scanning) before sending sensitive content.

Read [configuration and runtime behavior](docs/configuration.md) before deploying the SDK.

## Examples

All examples are compile-checked by CI. Many integration examples call live endpoints or mutate remote state, so inspect them before execution.

Examples read the key from different variables. The table names the one that each
file listed there needs; for the others, look for `API_KEY` in the source.

| Start here | What it demonstrates | Key variable and access |
| --- | --- | --- |
| [`quickstart.rs`](examples/quickstart.rs) | Build a public-tier client and fetch one file report | `VIRUSTOTAL_API_KEY` |
| [`test_file.rs`](examples/test_file.rs) | Detailed file metadata and analysis output | `VTI_API_KEY` |
| [`test_urls.rs`](examples/test_urls.rs) | URL scan, report, relationships, comments, and votes | `VT_API_KEY`; mutates state |
| [`test_collections.rs`](examples/test_collections.rs) | Collection lifecycle and indicators | `VT_API_KEY`; privilege-dependent; mutates state |
| [`test_livehunt.rs`](examples/test_livehunt.rs) | Livehunt rulesets, notifications, and permissions | `VT_API_KEY`; premium/privileged |
| [`test_private_files.rs`](examples/test_private_files.rs) | Private-file operations | `VT_PRIVATE_API_KEY`; Private Scanning license |
| [`mcp_stdio_server.rs`](examples/mcp_stdio_server.rs) | Embedded MCP server over stdio | `VIRUSTOTAL_API_KEY`; `mcp` feature |
| [`download_hashes_from_file.rs`](examples/download_hashes_from_file.rs) | Files or JSON reports for a list of hashes, such as [`sample_hashes.txt`](examples/sample_hashes.txt) | `VTI_API_KEY`; downloads need a premium key |

The [`examples/`](examples/) directory contains additional focused coverage for graphs, feeds, behaviors, Retrohunt, Sigma, YARA, users, groups, private URLs, and iterator utilities.

## Optional binaries

### CLI

The `vt-cli` binary is currently focused on download workflows and uses `VTI_API_KEY` (or `--api-key`):

```bash
cargo run --locked --features cli --bin vt-cli -- --help
cargo run --locked --features cli --bin vt-cli -- download --help
```

### MCP server

The MCP server uses `VIRUSTOTAL_API_KEY`. HTTP is the default transport; set `SERVER_MODE=stdio` for stdio:

```bash
VIRUSTOTAL_API_KEY="your-api-key" \
  cargo run --locked --features mcp --bin mcp_server

SERVER_MODE=stdio VIRUSTOTAL_API_KEY="your-api-key" \
  cargo run --locked --features mcp --bin mcp_server
```

Use `mcp-jwt` or `mcp-oauth` instead of `mcp` to compile the corresponding authentication layer, then turn it on when you start the server. JWT needs `ENABLE_JWT` and `JWT_SECRET`, and `MCP_AUTH_USERNAME` and `MCP_AUTH_PASSWORD` for the login that hands out tokens. OAuth needs `ENABLE_OAUTH`, `OAUTH_AUTH_SERVER_URL`, and `OAUTH_REDIRECT_URI`.

The server speaks MCP `2026-07-28` and still accepts clients that open with `initialize`. Over HTTP it refuses requests that a web page on another site makes. To let a site's pages use the server, list it in `MCP_ALLOWED_ORIGINS`, for example `https://app.example.com`. The server asks for a sign-in only when it is built with `mcp-jwt` or `mcp-oauth` and started with these settings. Without a sign-in, every page on a listed site can use your API key.

The [configuration guide](docs/configuration.md#mcp-server) lists every variable and what each sign-in checks.

### MCP container image

`ghcr.io/threatflux/virustotal-rs-mcp` holds the MCP server for `linux/amd64` and `linux/arm64`, built with both sign-in features:

```bash
docker run --rm -p 127.0.0.1:8080:8080 -e VIRUSTOTAL_API_KEY \
  ghcr.io/threatflux/virustotal-rs-mcp:latest
```

The container listens on all of its interfaces and starts without a sign-in unless you set `ENABLE_JWT` or `ENABLE_OAUTH`. Anyone who can reach the port can then use your API key, so publish it on loopback only, as above, or turn a sign-in on.

| Tag | Content |
| --- | --- |
| `X.Y.Z`, `vX.Y.Z` | One release |
| `latest` | The newest tested build of `main`, which can hold unreleased changes |
| Full commit SHA | The build of that commit |

Use only these tags from `0.5.2` on. `main`, `0`, `0.3`, `0.4`, and the `0.3.x` and `0.4.x` versions are an earlier Debian-based image that is no longer updated.

## Google Threat Intelligence

Enable the `gti` feature for licensed collection search, batch downloads,
streaming hourly IOC deltas, threat profiles, reports, vulnerabilities, and bulk
indicator summaries. Supply an integration name and version. See the
[Google TIP integration guide](https://gtidocs.virustotal.com/docs/tip-integration-guide).

```rust,no_run
use virustotal_rs::{ApiTier, Client, gti::IocKind};

# async fn example() -> Result<(), Box<dyn std::error::Error>> {
let client = Client::new(std::env::var("VIRUSTOTAL_API_KEY")?.into(), ApiTier::Premium)?;
let gti = client.gti("ExampleTIP/1.0")?;
let reports = gti.collections("collection_type:report", None).await?;
for report in reports.data {
    // Choose smaller pages for indicators with large attributes.
    let page = gti.batch_with_limit(&report.id, IocKind::Domain, None, None, Some(100)).await?;
    println!("{} domains on the first page", page.data.len());
}
# Ok(())
# }
```

`gti.threat_profiles()`, `gti.reports()`, and `gti.vulnerabilities()` cover those
resources, and `gti.mitre_tree(id)` and `gti.subscribe(id, preferences)` work for any
threat. `gti.summarize(&iocs)` looks up as many as 1,000 indicators at once. VirusTotal
adds the indicators you send to its dataset, where the community can see them.

To get GTI's verdict (`gti_assessment`) on ordinary file, URL, domain, and IP address
reports, name your tool with `ClientBuilder::tool("ExampleTIP/1.0")`.

Follow each page's `meta.cursor` until absent. For hourly packages use
`gti.deltas(utc_hour, kind)` and read `next_indicator()` until it returns
`None`. For these packages the timeout covers connection, response headers and each
active chunk read. It does not run while the consumer processes records.
It still limits the total request duration for JSON pages.
Checkpoint only after durable writes. Keep the newest modification timestamp
per indicator and reconcile its curated relationships.

## Documentation

- [API reference](https://docs.rs/virustotal-rs)
- [API coverage](docs/api-coverage.md)
- [Configuration and runtime behavior](docs/configuration.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Changelog](CHANGELOG.md)
- [VirusTotal API v3 reference](https://docs.virustotal.com/reference/overview)

## Development

```bash
make docs-contract
make fmt-check
make clippy
make test
make ci-local
```

The repository pins stable Rust 1.101.0 in `rust-toolchain.toml`; consumers retain an MSRV of 1.97.1. See [CONTRIBUTING.md](CONTRIBUTING.md) for the validation matrix and pull-request expectations.

## Support and security

- Use [GitHub issues](https://github.com/ThreatFlux/virustotal-rs/issues) for reproducible SDK bugs, feature requests, and questions.
- Report vulnerabilities privately according to [SECURITY.md](SECURITY.md).
- For API access, quota, policy, or service issues, contact VirusTotal through its official support channels.

## License

Licensed under either the [MIT License](LICENSE) or the
[Apache License 2.0](LICENSE-APACHE), at your option.

---

<div align="center">

Built and maintained by [ThreatFlux](https://github.com/ThreatFlux)

</div>
