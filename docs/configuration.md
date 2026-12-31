# Configuration and runtime behavior

This guide documents behavior implemented on the current `main` branch. Published releases can differ; use the version selector on [docs.rs](https://docs.rs/virustotal-rs) when working from crates.io.

## Credentials

VirusTotal API v3 authenticates with an API key in the `x-apikey` header. Keep the key out of source control, logs, panic messages, issue reports, and shell history. VirusTotal's [authentication guide](https://docs.virustotal.com/reference/authentication) treats the key as carrying all of the user's privileges.

The core `ClientBuilder` accepts a key explicitly and does not read the environment:

```rust,no_run
use virustotal_rs::{ApiTier, ClientBuilder};

let client = ClientBuilder::new()
    .api_key(std::env::var("VIRUSTOTAL_API_KEY")?)
    .tier(ApiTier::Public)
    .build()?;
# Ok::<(), Box<dyn std::error::Error>>(())
```

Environment helpers and binaries use these variables:

| Consumer | Variable order or requirement |
| --- | --- |
| `ClientUtils::from_common_env()` | First present: `VIRUSTOTAL_API_KEY`, `VT_API_KEY`, `VTI_API_KEY` |
| `ClientUtils::from_private_env()` | First present: `VT_PRIVATE_API_KEY`, `VIRUSTOTAL_PRIVATE_API_KEY` |
| `vt-cli` | `--api-key`, then `VTI_API_KEY` |
| `mcp_server` | Requires `VIRUSTOTAL_API_KEY`; see [MCP server](#mcp-server) for the rest |

Use `VIRUSTOTAL_API_KEY` for new library integrations. The additional names exist for compatibility with existing applications and examples.

## Client builders

`ClientBuilder` is the recommended production entry point.

| Setting | Default | Applied by `ClientBuilder` | Applied by `EnhancedClientBuilder` |
| --- | --- | --- | --- |
| API key | Required | Yes | Yes |
| API tier | `Public` | Yes | Yes |
| Timeout | 30 seconds | Yes | Yes |
| Base URL | `https://www.virustotal.com/api/v3/` | Yes | Yes |
| Retry configuration | No automatic retries | Not available | **Stored, but not applied by `build()`** |
| Custom rate limiter | Tier-derived core limiter | Not available | **Stored, but not applied by `build()`** |
| Custom headers | `Accept` and `x-apikey` per request | Not available | Applied to JSON, form, multipart, raw, and delete requests |
| Custom user agent | `virustotal-rs/<crate-version>` | Not available | Applied to every request; overrides a custom `User-Agent` header |

The retry and limiter compatibility setters remain callable, but `retry_config`, `advanced_retry_config`, and `rate_limiter` do not change the returned `Client`. Use the standalone retry and limiter utilities explicitly.

`header`, `headers`, and `user_agent` apply to every HTTP request format. Invalid single-header syntax is ignored for compatibility; invalid user-agent values fail at build time. Headers cannot override `x-apikey`, `Authorization`, `Host`, or `Content-Length`. API-key debug output is redacted and shared client/HeaderUtils credential headers are marked sensitive. Public file uploads use the shared multipart transport, including API errors and local throttling. A later `Client::with_timeout` preserves these settings.

`with_tier_detection()` is applied, but it guesses from API-key format and length. It is not an account lookup and cannot establish actual privileges. Prefer `.tier(ApiTier::Public)` or `.tier(ApiTier::Premium)` explicitly.

## Base URL and timeout

The default timeout covers each HTTP request and is 30 seconds. Both builders accept a `Duration` override. It includes the time to send an upload. Without an override, a file over 32 MB gets 15 minutes instead.

Uploads, and the lookup of a one-time upload URL, go only to the configured service or to VirusTotal over HTTPS. A redirect or an upload address that points anywhere else is refused, and nothing is sent there. Transport errors leave out the address, and redirects don't pass it on as a referrer, because it can hold a password or a signature. Error text that the service sends is passed on as it is.

The base URL is joined with relative endpoint paths. A custom URL should therefore:

- use HTTPS;
- point to a trusted service;
- include the required API version path; and
- end with `/` so URL joining preserves the final path segment.

The SDK sends `x-apikey` to the configured service. Never use an untrusted proxy or an accidental non-production host with a real key.

- **Endpoints.** Calls such as `Client::get()` accept a path or a whole URL. A URL outside the configured service is refused before anything is sent. Moving up from HTTP to HTTPS on the same host is allowed when both ports are the defaults. To read another address without the key, use `http_client()`.
- **Redirected API requests.** When an authenticated read redirects to a different origin, the SDK drops the API key and custom headers except the user agent. It refuses a write redirected to a different origin. An HTTP upgrade on the same host keeps the key only when both ports are the defaults (HTTP 80 to HTTPS 443). A change to another port counts as a different origin.
- **Uploads.** Uploads and one-time URL lookups can also send the key to VirusTotal over HTTPS as described above.
- **Signed file downloads.** `files().download()` uses the API key to look up a signed URL. The separate request to that URL never carries the key. Custom headers, apart from the user agent, go along only while the URL is on the configured service. Requests that you send through `http_client()` yourself always carry them.
- **Google Threat Intelligence.** The GTI client disables automatic redirects. For example, `threat_profiles().download()` returns an error if the server redirects it.

## Rate limits and quotas

Each core `Client` owns an in-memory limiter selected by `ApiTier`:

- `Public` allows 4 requests per minute and tracks up to 500 requests over a 24-hour period beginning when that limiter is created.
- `Premium` has no client-side throttle.

The limiter is not shared between clients, processes, containers, or hosts, and its daily window is not synchronized to VirusTotal's reset schedule. It is a guardrail, not a distributed quota manager. VirusTotal's server-side [per-minute, daily, and monthly quotas](https://docs.virustotal.com/docs/consumption-quotas-handled) remain authoritative and can return `TooManyRequests` or `QuotaExceeded`.

## Retries and errors

Core client methods make one HTTP attempt. They do not retry automatically.

`RetryUtils::retry_request` is an opt-in helper that retries SDK errors classified as `TooManyRequests`, `TransientError`, or `DeadlineExceeded` according to a `RetryConfig`. Apply it only when replaying the operation is safe. Reads are usually better candidates than uploads, scans, comments, votes, or lifecycle mutations.

```rust,no_run
use std::time::Duration;
use virustotal_rs::{RetryConfig, client_utils::RetryUtils};
# use virustotal_rs::{ApiTier, ClientBuilder};
# async fn example() -> Result<(), Box<dyn std::error::Error>> {
# let client = ClientBuilder::new().api_key("redacted").tier(ApiTier::Public).build()?;

let config = RetryConfig::new(3, Duration::from_secs(1));
let files = client.files();
let report = RetryUtils::retry_request(
    || files.get("44d88612fea8a8f36de82e1278abb02f"),
    &config,
)
.await?;
# let _ = report;
# Ok(())
# }
```

Match typed `Error` variants when an application needs different handling for authentication, authorization, quota, validation, transport, or parsing failures. Avoid retrying non-retryable 4xx errors.

## Data handling

Public file/URL submission and private scanning have different visibility and licensing properties. Confirm the destination and account entitlement before uploading files or submitting URLs. Review VirusTotal's [getting-started guidance](https://docs.virustotal.com/reference/getting-started) and [Private Scanning documentation](https://docs.virustotal.com/docs/private-scanning); the SDK cannot determine whether content is safe or authorized to share.

## Collection pagination

Core and enhanced collection iterators preserve existing query parameters and encode opaque cursors as query values. An empty page with a continuation cursor does not complete collection. Empty or missing cursors terminate iteration; server-provided next URLs are not followed.

Both iterators default to 1,000 pages and 1,000,000 items. Use `with_bounds` with positive `NonZeroUsize` limits for a different budget. Repeated cursors, cycles, and exhausted bounds return errors instead of silently returning partial results. A manual `next_batch` caller receives the current distinct page before a repeated cursor is reported on the next call. Page size zero is rejected before any request. These bounds limit collection across pages, not the byte size of a single HTTP response.

## MCP server

`mcp_server` reads these variables when it starts. A missing required value, an
unknown `SERVER_MODE`, or an invalid `HTTP_ADDR` stops it before it listens.

| Variable | Default | Meaning |
| --- | --- | --- |
| `VIRUSTOTAL_API_KEY` | Required | Key for every VirusTotal request |
| `VIRUSTOTAL_API_TIER` | Public | `Premium` or `premium` turns off the local rate limiter |
| `SERVER_MODE` | `http` | `http` or `stdio` |
| `HTTP_ADDR` | `127.0.0.1:8080`; `0.0.0.0:8080` in the container image | Listen address |
| `MCP_ALLOWED_ORIGINS` | None | Comma-separated web origins whose pages may use the HTTP server |
| `LOG_LEVEL` | `info` | Level of the log on stderr |

The sign-ins below apply to HTTP only. `ENABLE_JWT` and `ENABLE_OAUTH` count as on
with any value, also `false`; leave them unset to turn a sign-in off. The server
refuses to start if the binary lacks the matching feature. If both are set, OAuth is
used. `GET /health` never needs a sign-in, so an orchestrator can probe it.

### JWT

Needs the `mcp-jwt` feature.

| Variable | Default | Meaning |
| --- | --- | --- |
| `ENABLE_JWT` | Unset | Require a bearer token |
| `JWT_SECRET` | Required | HMAC signing secret |
| `JWT_EXPIRY_SECONDS` | `86400` | Lifetime of issued tokens |
| `MCP_AUTH_USERNAME`, `MCP_AUTH_PASSWORD` | None | Login for `POST /auth/token`, which refuses every request unless both are set |
| `MCP_AUTH_ROLE` | `readonly` | Role in the tokens that this login gets: `readonly` or `admin` |

`POST /auth/refresh` exchanges a valid token for a new one with the same user and role,
without the login. So a change to the login or role doesn't affect tokens that are
already out. To revoke those, change `JWT_SECRET` and restart the server.

### OAuth

Needs the `mcp-oauth` feature. A browser signs in at `GET /oauth/authorize`, and the
callback returns the provider's credentials as JSON. Use the access token as the
bearer token for MCP requests.

| Variable | Default | Meaning |
| --- | --- | --- |
| `ENABLE_OAUTH` | Unset | Require a bearer token from the provider |
| `OAUTH_AUTH_SERVER_URL` | Required | Base URL of the provider |
| `OAUTH_REDIRECT_URI` | Required | Callback URL that you registered with the provider. The server answers on its path |
| `OAUTH_CLIENT_ID` | `virustotal-mcp-client` | Client ID |
| `OAUTH_CLIENT_SECRET` | None | Client secret, if the provider needs one |
| `OAUTH_SCOPES` | `mcp,profile` | Comma-separated scopes. A grant that lacks one is refused |
| `SSL_CERT_FILE` | None; set in the container image | PEM file with more certificate authorities to trust for the provider |

- The provider and callback URLs need HTTPS, except on loopback hosts.
- The callback URL is a full URL, for example `https://app.example.com/oauth/callback`. It
  needs a path of its own, not `/`, `/health` or `/oauth/authorize`, and no part of the
  path may start with `:` or `*`. It must have no fragment, so
  `https://app.example.com/oauth/callback#done` is refused.
- A sign-in has to start on the same host as `OAUTH_REDIRECT_URI`, because its cookie is
  only sent back to that host. `localhost` and `127.0.0.1` count as different hosts.
- A started sign-in is valid for ten minutes and for one callback.
- Each client may start 30 sign-ins at once. That budget refills at 30 per minute. The
  client is known by its network address: an IPv4 address counts by itself, also when it
  arrives as IPv4-mapped IPv6, and all IPv6 addresses in one /64 count together. So
  `2001:db8:1:2::1` and `2001:db8:1:2::ffff` share a budget, `2001:db8:1:3::1` has its
  own, and `::ffff:192.0.2.1` is the same client as `192.0.2.1`.
- Forwarding headers are ignored, so all clients behind a reverse proxy share the
  proxy's budget.
- A token without `expires_in` is accepted for one hour.
