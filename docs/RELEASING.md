# Releasing

## Automated Release Path

Routine releases are driven by [Conventional Commits](https://www.conventionalcommits.org/).
Add user-visible changes to the `[Unreleased]` section of `CHANGELOG.md` as you
go. The release pull request moves them into a dated `## [X.Y.Z] - YYYY-MM-DD`
section, so the GitHub Release carries the curated notes.

When either the `CI` or `Security` workflow finishes on `main`, or when triggered
manually, `auto-release.yml` calls the pinned ThreatFlux reusable release workflow:

1. Looks at commits since the last tag
2. Chooses a patch, minor, or major bump
3. Verifies the latest `CI` and `Security` runs for the target `main` commit succeeded
4. Opens or updates a release pull request from `automation/release` that bumps
   the version in `Cargo.toml` and `Cargo.lock`, dates the `CHANGELOG.md` section
   and shows `vt-cli --version` before and after the bump in a comment
5. Once that pull request is merged and `CI` and `Security` pass on `main`,
   creates the `v*` tag and a draft GitHub Release

The release pull request and tag are created as the `threatflux-automation` GitHub App
(organization variable `TF_AUTOMATION_APP_ID` and secret
`TF_AUTOMATION_APP_PRIVATE_KEY`). Unlike a `GITHUB_TOKEN` push, an App push
starts workflows: the pull request gets the usual checks, and the tag starts
`release.yml` and `docker.yml` through their `push: tags` triggers. The reusable workflow
dispatches `release.yml` itself only when no App is configured and it releases
with `GITHUB_TOKEN`; if the App token cannot be minted, the run fails instead.

`release.yml` also accepts maintainer-created tags and:

1. Validates that the tag matches the `Cargo.toml` version, and never moves an existing tag
2. Builds `vt-cli` and `mcp_server` for Linux (x86_64 glibc and musl, arm64),
   macOS (arm64, x86_64), and Windows (x86_64), each with a SHA-256 checksum
3. Generates a CycloneDX SBOM
4. Creates or updates the draft GitHub Release and uploads the archives, checksums, and SBOM.
   The notes are the `## [X.Y.Z]` section of `CHANGELOG.md`, which replaces the
   commit list auto-release writes (it only lists `feat`, `fix`, and breaking
   commits). Without a section, existing notes with content are kept and an
   empty or heading-only body is replaced with the commits since the last tag.
5. Publishes the crate to crates.io through
   [trusted publishing](https://crates.io/docs/trusted-publishing)
6. Publishes the draft GitHub Release

`docker.yml` builds, tests, and scans the MCP server image for each platform and
pushes it to `ghcr.io/threatflux/virustotal-rs-mcp`. The `latest` tag follows `main`.

### crates.io trusted publishing

crates.io trusts the `ThreatFlux/virustotal-rs` repository, the `release.yml`
workflow, and the `crates-io` environment. The publish job requests an OIDC token
(`id-token: write`), and `rust-lang/crates-io-auth-action` exchanges it for a
short-lived publish token that is revoked when the job ends. No registry token is
stored in the repository or the organization. Renaming `release.yml` or the
publish job's environment breaks publishing until the trusted publisher on
crates.io is updated to match.

The publish job checks crates.io first and skips a version that is already
published, so a re-run after a partial failure is safe. A publish failure fails
the workflow run. Prereleases (a version with a suffix such as `1.2.3-rc.1`, or
the `prerelease` input) are not published.

### Dry runs

`auto-release.yml` and `release.yml` can be rehearsed from the Actions tab or the CLI without
creating a commit, tag, release, or crates.io version:

```bash
# Report the version auto-release would cut next
gh workflow run auto-release.yml -f version_bump=auto -f dry_run=true

# Build every target, generate the SBOM, and run `cargo publish --dry-run`
gh workflow run release.yml -f version=X.Y.Z -f dry_run=true
```

A release dry run warns instead of failing when `version` differs from
`Cargo.toml`; it packages and verifies the `Cargo.toml` version.

There is one versioning owner: the reusable auto-release workflow. Implementation
PRs leave the current package version in place and use Conventional Commits to
select the next release. Do not add a second automatic versioning path or publish
a crate while validating an implementation. `cargo publish --dry-run` verifies
packaging without uploading it.

## Manual Release

Use this when you need a hotfix, a prerelease, or a release from a specific ref.

### Pre-flight

1. Ensure the branch is green:
   ```bash
   make ci-local
   ```
2. Update [CHANGELOG.md](../CHANGELOG.md).
3. Bump the version in `Cargo.toml`.
4. Commit the release prep:
   ```bash
   git add Cargo.toml Cargo.lock CHANGELOG.md
   git commit -m "chore: release vX.Y.Z"
   ```

### Trigger the workflow

```bash
gh workflow run release.yml \
  -f version=X.Y.Z \
  -f prerelease=false
```

`release.yml` builds the commit it runs on: the pushed tag, or the head of the
branch or tag chosen with `--ref` (default: `main`). To release from a release
branch, dispatch on that branch with `--ref`. A dispatch tags that commit unless
the tag already exists, in which case the tag must point at the same commit.

## Credentials

| Credential | Purpose |
|------------|---------|
| `GITHUB_TOKEN` | Release tag, GitHub Release, and release assets |
| crates.io trusted publishing (OIDC) | crates.io publishing; no stored secret |

## Rollback

Published tags, GitHub Releases, and crates.io versions are not deleted or
moved; a bad release is superseded.

1. Yank the crate version if it must not be used:
   ```bash
   cargo yank --version X.Y.Z
   ```
2. Mark the GitHub Release as a prerelease or edit its notes to point at the fix.
3. Fix the issue and publish the next patch release.
