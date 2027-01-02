# Architecture

## Overview

`virustotal-rs` is an async Rust SDK for the VirusTotal API v3. The repository ships three related surfaces:

- A reusable library crate covering the public VirusTotal resources and helper utilities
- An optional CLI (`vt-cli`) behind the `cli` feature
- An optional MCP server (`mcp_server`) behind the `mcp`, `mcp-jwt`, and `mcp-oauth` feature flags

## Component Map

```mermaid
flowchart TB
    subgraph Core["Core SDK"]
        Client[client.rs]
        Auth[auth.rs]
        Errors[error/]
        URLs[url_utils/]
    end

    subgraph ResourceClients["VirusTotal resource modules"]
        Files[files.rs + files/]
        URLsMod[urls.rs]
        Domains[domains.rs]
        IPs[ip_addresses.rs]
        Comments[comments.rs]
        Search[search.rs]
        Premium[premium modules]
    end

    subgraph Shared["Shared helpers"]
        Iter[iterator_utils/]
        Display[display/]
        TestUtils[test_utils/]
        Common[common.rs]
    end

    subgraph Optional["Optional surfaces"]
        CLI[cli/ + src/bin/vt-cli.rs]
        MCP[mcp/ + src/bin/mcp_server.rs]
    end

    Client --> Auth
    Client --> URLs
    Client --> Errors
    ResourceClients --> Client
    ResourceClients --> Shared
    CLI --> ResourceClients
    MCP --> ResourceClients
```

## Key Modules

### Core request stack

- `src/client.rs` owns the HTTP client, request execution, and shared configuration.
- `src/sharing.rs` holds the viewer and editor access that graphs, private scans, saved searches, and threat profiles have in common.
- `src/pagination.rs` shares cursor encoding, cycle detection, and finite page/item budgets between collection iterators.
- `src/auth.rs` and `src/rate_limit.rs` encapsulate API tier handling and throttling.
- `src/error/` maps HTTP and validation failures into a typed error surface.
- `src/url_utils/` centralizes endpoint construction and path/query validation.

### VirusTotal resource clients

The top-level resource modules (`analysis`, `files`, `urls`, `domains`, `ip_addresses`, `comments`, `search`, `collections`, `livehunt`, `retrohunt`, `graphs`, and others) each expose a focused client plus the types required to deserialize that API family. `src/gti/` holds the Google Threat Intelligence clients behind the `gti` feature.

### Shared developer ergonomics

- `src/iterator_utils/` contains collection iterator adapters and convenience traits.
- `src/display/` provides formatting helpers for CLI and example output.
- `src/test_utils/` provides builders, fixtures, and mock-client helpers used by the test suite.

### Optional CLI and MCP layers

- `src/cli/` and `src/bin/vt-cli.rs` wrap the SDK for command-line usage. Only Download is currently exposed by the binary; the other command modules remain dormant. `src/cli/elasticsearch.rs` supplies stable HTTP operations for the optional indexing examples.
- `src/mcp/` and `src/bin/mcp_server.rs` expose the SDK through Model Context Protocol transports, including optional JWT and OAuth flows.
- `src/mcp/oauth_protocol/` is an adapted copy of the public `oauth2` 5.0.0 crate, because that release still depends on Chrono, which the SDK avoids. `third_party/oauth2/` keeps the original archive, the licenses, and a hash of every adapted file. `tests/maintained_time_custody.rs` compares them, so update `SOURCE.json` with any change there. Go back to the crate once a stable release drops Chrono and supports the current `reqwest`. `.github/vendored-crates.toml` records those conditions, and the weekly `vendored-crates.yml` workflow opens an issue when they hold.
- `Dockerfile` builds the MCP server and `tini` as static musl binaries on a distroless base, so the image ships no shared libraries, shell, or package manager.

## Design Notes

- Feature flags keep operational dependencies out of the default library install.
- The library crate is the source of truth; CLI and MCP layers should stay thin adapters over the reusable client modules.
- The repository keeps a large example set for end-to-end scenarios, but the main correctness signal is the Rust test suite and CI feature-matrix coverage.
