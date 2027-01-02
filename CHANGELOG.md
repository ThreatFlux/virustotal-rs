# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Some versions have no section here. [GitHub Releases](https://github.com/ThreatFlux/virustotal-rs/releases)
has their notes.

## [Unreleased]

### Removed

- The MCP server images older than `0.5.2` are deleted from `ghcr.io/threatflux/virustotal-rs-mcp`, with the tags `main`, `0`, `0.3`, `0.4`, `0.3.x` and `0.4.x`. Use `latest` or a version from `0.5.2` on.

## [1.0.1] - 2026-12-30

### Security

- The API key no longer follows a redirect to another host. VirusTotal redirects some downloads to a storage host, and ZIP files, private files, sandbox recordings, feed batches and collection exports sent the key along. Custom headers, apart from the user agent, stay behind as well. `files().download()` never sent the key to the signed address of a file, and now leaves the same headers out there too. A write that is redirected to another host is now refused instead of repeated there. Uploads, and the lookup of a one-time upload URL, keep their rule from 1.0.0: they and the key may also go to VirusTotal over HTTPS, and nowhere else outside the configured service.
- `Client::get()` and the other calls that take an endpoint refuse a whole address outside the configured service, instead of sending it the API key. To read another address without the key, use `http_client()`.

### Changed

- The lowest accepted versions of `async-compression`, `futures-util`, `reqwest`, `serde_json`, `thiserror` and `uuid` are the current stable releases.

### Fixed

- The `mcp_stdio_server` example writes its log to stderr. It went to stdout, between the JSON-RPC messages.
- The `oauth_client_test` example starts with `/health`. It requested `/oauth/metadata`, which the server does not have, and stopped there.

## [1.0.0] - 2026-12-29

Upgrading from 0.6? [`docs/upgrading.md`](https://github.com/ThreatFlux/virustotal-rs/blob/main/docs/upgrading.md) lists what can stop your code from compiling.

### Security

- `groups().is_administrator()` returned `true` for every reply that parsed, so a user who is not an administrator passed the check. It now returns the boolean the API sends, `is_member()` does the same, and both return an error when the lookup fails.

- Uploads, and the lookup of a one-time upload URL, go only to the configured service or VirusTotal, also after a redirect. Transport errors no longer show the request address, and redirects no longer pass it on as a referrer, because it can hold an archive password or a signature.

- The MCP server refuses HTTP requests from web pages on other sites, which stops DNS rebinding against a local server. Its JWT and OAuth routes no longer allow every origin. Set `MCP_ALLOWED_ORIGINS` or `ServerConfig::allow_origin()` for a site that needs to use the server. A server without a sign-in lets only listed sites read its replies.

### Fixed

- The MCP server writes nothing before the first request on stdio, never answers a notification, reports its real version, and looks URLs up by the right id.
- `CreateGraphRequest::with_visibility(GraphVisibility::Private)` now sends `private: true`, the attribute the API reads. Before, it sent only an undocumented `visibility`, so check the visibility of graphs created with earlier versions. A visibility that is neither `private` nor `public`, or that contradicts `private`, is refused.
- Graph sharing uses the documented `relationships/editors` and `relationships/viewers` paths, and removing access sends one request per user.
- A vote, a graph update, and other writes no longer fail after they went through because the reply has no link or id.
- Relationships that point to one object, such as `owner`, read as a list of one instead of failing, in the relationship calls and in their iterators.
- GTI calls that return JSON stop at the client's timeout.
- Ascending sorts and cursors are encoded in every list call, and `collections().list()` works with only a limit or cursor.
- `livehunt().delete_all_rulesets()` works. It confirms with your username and returns the background operation.
- `private_urls().get_relationship_descriptors()` asks for descriptors instead of full objects.
- Single-object replies are read from their `data` envelope in graphs, collections, Livehunt, Retrohunt, ZIP files, the IoC stream, crowdsourced YARA rules, threat actors, references, URLs, and private files. These calls failed to parse real replies before.
- Private uploads over 32 MB no longer panic. `upload_file()` requests a one-time upload URL for them, and sends the password of a protected archive with that request. `upload_large_file()` sends a file to a URL that you requested with `create_upload_url()`.
- Report types decode the documented payloads: domain DNS records, URL redirects and trackers, private URL fields, Sigma summaries, sandbox verdicts, IDS alerts, popular threat categories, Retrohunt progress and dates, and sandbox behavior.
- Waiting for a Retrohunt job or ZIP file no longer loops without a pause on a zero interval or an unknown status.

### Added

- MCP `2026-07-28`: per-request metadata, `server/discover`, and header checks over HTTP. Clients of `2025-11-25`, `2025-06-18`, and `2024-11-05` still connect with `initialize`, and `ping` works.
- `graphs()`: nodes, links, and `private` on create and update, `grant_graph_access()`, `revoke_graph_access()`, `check_graph_access()` for users and groups, and `get_graph_owner()`.
- `private_files()` and `private_urls()`: `grant_access()` and `revoke_access()`, and objects related to a private analysis or behavior report.
- `saved_searches()`: list, create, change, delete, and share saved Intelligence searches.
- `ports()`: ports, services, scan history, and products found on a host. `resolutions()` and `submissions()` read those objects by id.
- `ClientBuilder::tool()` and `Client::with_tool()` name your integration on every request, which GTI needs before it adds a verdict. File, URL, domain, and IP address reports have a typed `gti_assessment`, and files have `crowdsourced_ai_results`.
- `urls()` and `analyses()`: signed addresses for the screenshot and page of a URL analysis, and `analyses()` reads the strings and content that it downloaded.
- `code_insight()`: an AI explanation of disassembled or decompiled code.
- `users()` and `groups()`: API usage. `users().get_overall_quotas()`, and for group administrators quota consumers, member roles and limits, service accounts, and the activity log.
- `gti` feature: threat profiles, reports, vulnerabilities, MITRE ATT&CK trees, subscriptions, and `summarize()` for up to 1,000 indicators.
- `operations().get()` for background jobs, and `livehunt().get_relationship()`.

### Deprecated

- `threat_actors()`: VirusTotal replaced it with collections. Use `collections()` with the filter `collection_type:threat-actor`.
- `livehunt()` notification lists: use `ioc_stream()`.
- Graph request `with_description()`, `with_graph_type()`, and `with_tags()`: the graphs API has no such attributes.

### Changed

- **Breaking:** several report types changed because the old ones could not hold what the API sends. The upgrade guide lists every change and what to use instead.

## [0.5.8] - 2026-11-18

### Changed

- Replace owned Chrono clocks/calendar formatting with maintained Jiff, keeping
  UTC date displays and numeric API fields. RFC3339 clock strings use UTC `Z`.
- Preserve MCP OAuth support with a source-inventoried internal adaptation of
  public oauth2 5.0.0 using maintained time and the current reqwest transport;
  retain upstream licenses, original archive and native protocol regressions.
- Upgrade jsonwebtoken to 12.0.0, reject empty signing secrets during token
  operations, and remove unused serde_with and its optional Chrono lock edge.

## [0.5.2] - 2026-11-12

### Security

These changes affect the optional MCP server only. The API client is not affected.

- The JWT token route (`mcp-jwt` feature) no longer accepts the built-in `admin` and `user` demo logins. Password login now works only with `MCP_AUTH_USERNAME` and `MCP_AUTH_PASSWORD` set.
- `mcp_server` now applies the JWT and OAuth settings from its environment in HTTP mode. Earlier versions served every request without a sign-in, even when built with `mcp-jwt` or `mcp-oauth`.
- Starting the server with JWT no longer writes a valid admin token to the log. If you ran an earlier version with your own signing secret, change that secret after upgrading: a token that was already issued stays valid until it expires.

## [0.5.1] - 2026-10-06

This is the first crates.io release since 0.4.7: v0.5.0 was published on GitHub only, so 0.5.1 also carries every 0.5.0 change listed below.

### Maintenance

- Publish to crates.io through trusted publishing (OIDC) instead of a stored registry token, and add dry-run modes to the release workflows.
- Build release binaries for Linux (x86_64 glibc and musl, arm64), macOS (arm64, x86_64), and Windows with SHA-256 checksums and a CycloneDX SBOM.
- Use this changelog's section for the version as the GitHub Release notes.
- Stop the `test_users_groups` example from printing the first characters of the API key.

## [0.5.0] - 2026-10-05

### Added

- Current public analysis reports with nullable engine verdicts, preserved extension fields, item relationships, and bounded completion polling.
- Extensible heterogeneous search pages and iterators, with encoded intelligence-search cursors and explicit page limits.
- Single-object URL network-location and last-serving-IP relationship helpers.
- Configurable positive page/item bounds on core and enhanced collection iterators.

### Fixed

- Decode `in-progress` analyses, empty queued statistics, and search results according to their object discriminator.
- Preserve query filters and encode opaque cursors during pagination; continue through empty pages, reject zero page sizes, and report cursor cycles or exhausted bounds.
- Apply enhanced custom headers and user agents across every HTTP request format and preserve them when changing timeout.
- Redact API-key debug output and mark credential headers sensitive; reject conflicting credential and routing headers.

### Maintenance

- Update development Rust to the latest stable 1.99.0 while preserving consumer MSRV 1.97.1.
- Refresh stable crates, locked transitive dependencies, SHA-pinned GitHub Actions, and pinned local/hosted development tools.
- Replace the alpha-only Elasticsearch Rust client in optional CLI examples with stable reqwest REST operations, including authentication, encoded paths, NDJSON, and HTTP-status checks.

### Changed

- Reworked end-user documentation around verified installation, API coverage, configuration, account boundaries, and operational safety.
- Added an executable quickstart and a CI-enforced documentation contract for MSRV, features, local links, and mirrored code.
- Clarified that compatibility retry and custom-limiter settings on `EnhancedClientBuilder` remain standalone utilities.

## [0.4.7] - 2026-08-01

### Changed

- Modernized GitHub Actions to current SHA-pinned stable releases and removed deprecated release patterns.
- Rolled up April 2026 Dependabot security and maintenance updates for `openssl`, `rustls-webpki`, `rand`, and the release/docs/security GitHub Actions workflows.
- Updated direct dependencies and aligned local tooling with the maintained Rust 1.97.1 baseline.
- Refreshed the Cargo lockfile to the latest compatible dependency releases.
- Updated the CI, release, documentation, and security workflows to current action releases.
- Reworked repository documentation to match ThreatFlux project standards and reflect the actual SDK, CLI, and MCP surfaces.
