# Upgrading from 0.6 to 1.0

Several types described replies that VirusTotal doesn't send, so real reports
failed to parse or lost data. Version 1.0 follows the documented objects. This
page lists each change that can stop code written for 0.6 from compiling.

## Changed field types

| Field | Before | Now |
| --- | --- | --- |
| `FileAttributes.sigma_analysis_summary` | `SigmaAnalysis` | `HashMap<String, SigmaAnalysis>`, one entry per ruleset. The totals are in `sigma_analysis_stats` |
| `UrlAttributes.trackers` | `HashMap<String, TrackerInfo>` | `HashMap<String, Vec<TrackerInfo>>` |
| `PrivateUrlAttributes.html_meta` | `HashMap<String, String>` | `HashMap<String, Vec<String>>` |
| `RetrohuntJobAttributes.progress` | `u8` | `f64` |

### Sandbox behavior: `file_behaviours()`

| `FileBehaviourAttributes` field | Now |
| --- | --- |
| `command_executions`, `processes_created`, `processes_terminated`, `files_opened`, `files_written`, `files_deleted`, `registry_keys_opened`, `registry_keys_deleted`, `ja3_digests`, `modules_loaded`, `mutexes_created`, `mutexes_opened`, and the five `services_*` lists | `Vec<String>`. The API sends the command, path, key, or name itself |
| `verdicts` | `Vec<String>` |
| `sigma_analysis_summary` | removed; read `sigma_analysis_results` |

### Sandbox behavior: `files()` and `private_files()`

| Field | Now |
| --- | --- |
| `FileBehaviorAttributes.files_copied` | `Vec<FileCopy>` with `source` and `destination` |
| `FileBehaviorAttributes.ja3_digests` | `Vec<String>` |
| `FileBehaviorSummary.files_dropped` | `Vec<FileDrop>` |
| `FileBehaviorSummary.files_copied`, `files_moved` | `Vec<FileCopy>` with `source` and `destination` |
| `FileBehaviorSummary.registry_keys_set` | `Vec<RegistryKeySet>` with `key` and `value` |
| `FileBehaviorSummary.ja3_digests` | `Vec<String>` |
| `SigmaAnalysisResult.match_context` | `Vec<SigmaMatchContext>` |

## Changed or removed fields

| Before | Now |
| --- | --- |
| `CrowdsourcedId.rule_name` | `rule_msg`, with `rule_id` and `rule_source` |
| `AlertContext.ip` | `src_ip`, `src_port`, `dest_ip`, `dest_port`, `protocol` |
| `EcKey.key_size`, `pub_x`, `pub_y` | `oid` and `public_key` |
| `pid`, `process_name`, `time`, `size`, traffic byte counts, `ProcessTreeNode.parent_process_id`, `RegistryOperation.data`, `HttpConversation.user_agent`, and `MitreAttackTechnique.name` on the `file_behaviours` types | removed; the API doesn't send them |

## Removed types

`CommandExecution`, `CreatedProcess`, `TerminatedProcess`, `FileOperation`,
`ModuleOperation`, `MutexOperation`, `ServiceOperation`, both `Ja3Digest` types,
and `file_behaviours::SigmaAnalysisSummary` are gone. The API sends strings or a
different shape in their place.

## Changed return type

`private_files().get_behaviors()` returns `Collection<PrivateFileBehavior>`. Read
`behavior.object.id` and `behavior.object.attributes` where you read
`behavior.data` before.

## New fields and variants

Response structs gained fields for data that was dropped before. Code that builds
one of them with a full struct literal, usually a test, must set the new fields or
end with `..Default::default()` where the type has a default. This includes
`context_attributes` on `PrivateFile` and `PrivateUrl`, and `gti_assessment` on file,
URL, domain, and IP address attributes.

The same goes for two kinds of input:

- `ServerConfig` has `allowed_origins`, the sites whose pages may use the HTTP server.
  Add `allowed_origins: Vec::new()` to a full literal, or start from the default:

  ```rust,ignore
  let config = ServerConfig { api_key, ..ServerConfig::default() };
  let config = ServerConfig::new().allow_origin("https://app.example.com");
  ```

- The attributes for creating and updating a graph have `private`, `nodes`, and
  `links`. The `new()` functions and the `with_*` methods set them for you.

These enums have new variants. Add an arm if you match one without a wildcard:

| Enum | New variants |
| --- | --- |
| `AnalysisStatus`, `JobStatus`, `ZipFileStatus` | `Unknown`, for a status that VirusTotal adds later |
| `GraphOrder` | `Owner`, `ViewsCount`, and `CommentsCount`, each with `Asc` and `Desc` |

## Deprecated calls

A build that treats warnings as errors stops on these. They still compile
otherwise.

- `threat_actors()`: use `collections()` with the filter
  `collection_type:threat-actor`.
- The Livehunt notification lists: use `ioc_stream()`.
- The graph setters `with_description()`, `with_graph_type()`, and `with_tags()`:
  the graphs API has no such attributes, so they have no documented effect. Name a
  graph with `CreateGraphRequest::new()` or `UpdateGraphRequest::with_name()`.
