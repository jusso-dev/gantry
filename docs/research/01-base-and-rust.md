# Gantry Research Specification 01: `assemblyline-base` & `assemblyline-rust`

> **Scope:** Exhaustive file-by-file and line-by-line research of `_upstream/assemblyline/assemblyline-base/` (Python v4.0.0, commit `34cddbd`) and `_upstream/assemblyline-rust/` (Rust workspace v4.8.0.stable4, commit `606847c`), plus `SandboxOntology` in `_upstream/assemblyline/assemblyline-v4-service/assemblyline_v4_service/common/dynamic_service_helper.py`.
>
> **Important Version Delta:** The vendored Python `assemblyline-base` submodule is Assemblyline **4.0.0** (`FRAMEWORK_VERSION=4, SYSTEM_VERSION=0`), whereas `assemblyline-rust` tracks Assemblyline **4.5–4.8** (`4.8.0.stable4`). Consequently, newer models (`Badlist`, `Apikey`, `Retrohunt`, `RetrohuntHit`), newer `BodyFormat` variants (`IMAGE`, `MULTI`, `ORDERED_KEY_VALUE`, `TIMELINE`, `SANDBOX`), `PromoteTo`, `File.tlsh`/`uri_info`/`comments`, `Alert.detailed`/`events`/`submission_relations`, `User.roles`/`UserRole` (37 granular RBAC roles), TLP:CLEAR 2.0 classification defaults, and YARA/Magika file identification live in `assemblyline-rust`, while `Signature`, `UserSettings`, `UserFavorites`, `SubmissionSummary`, `SubmissionTree`, `CachedFile`, `TCSignature`, `VM`, and the full ODM/UI/Core message catalog live in `assemblyline-base`. Both are documented and reconciled below so **Gantry** targets the full modern Assemblyline 4.8 feature set without legacy blind spots.

---

## 1. Complete File-by-File Inventory & Gap Analysis

### 1.1 `_upstream/assemblyline/assemblyline-base/assemblyline/` (138 files)

#### Root & Cachestore
| File | Purpose |
|---|---|
| `__init__.py` | Package root marker. |
| `cachestore/__init__.py` | `CacheStore(component, config, datastore)`: stores transient artifacts in `config.filestore.cache` under `{component}_{cache_key}` (validated by `^[a-zA-Z0-9][a-zA-Z0-9_.]*$`) and records TTL (`expiry_ts`, default 3600s) in datastore `cached_file`. |

#### `common/` (46 files)
| File | Purpose |
|---|---|
| `common/__init__.py` | Package marker. |
| `common/attack_map.py` | Auto-generated MITRE ATT&CK lookup tables (21,939 LOC): `attack_map` (techniques/sub-techniques), `software_map` (S-IDs → implant name + technique IDs), `group_map` (G-IDs → threat actor name), `revoke_map` (deprecated ID → replacement ID). |
| `common/backupmanager.py` | Datastore snapshot/backup & restore orchestration helper for Elasticsearch repositories. |
| `common/banner.py` | ASCII startup banner printer for CLI/core components. |
| `common/bundling.py` | Submission export/import `.al_bundle` (tar/gzip) packaging submissions, results, files, errors, and binary blobs. |
| `common/caching.py` | Thread-safe `TimeExpiredCache`, LRU `SizeExpiredCache`, and `generate_conf_key(service_tool_version, task)` (MD5 → first 16 hex chars → Base62). |
| `common/chunk.py` | Sequence chunking helpers (`chunk`, `chunked_list`). |
| `common/classification.py` | Full markings engine (`Classification`, `InvalidClassification`, `InvalidDefinition`): levels, required tokens, groups, subgroups, `normalize_classification`, `min_classification`, `max_classification`, `is_accessible`, `is_valid`, `intersect_user_classification`, `build_user_classification`, `get_access_control_parts`. |
| `common/classification.yml` | Default v4.0 TLP classification definition (`TLP:WHITE`, `TLP:GREEN`, `TLP:AMBER`, `CMR`, `CSE`, `IR`, `CCCS`, `enforce: false`). |
| `common/codec.py` | CaRT encode/decode stream wrappers (`encode_file`, `decode_file`) for safe malware file transport. |
| `common/comms.py` | Internal service/component messaging helpers. |
| `common/compat_tag_map.py` | Legacy Assemblyline v3 → v4 tag type translation map. |
| `common/constants.py` | Queue/hash names (`SUBMISSION_QUEUE`, `DISPATCH_TASK_HASH`, `DISPATCH_RUNNING_TASK_HASH`, `SCALER_TIMEOUT_QUEUE`, `SERVICE_STATE_HASH`), `ServiceStatus` enum, `DEFAULT_SERVICE_ACCEPTS` (`".*"`), `DEFAULT_SERVICE_REJECTS` (`"empty|metadata/.*"`), `PRIORITIES` & `PRIORITY_RANGES` (0..2000), `PRIORITY_THRESHOLDS` (`high: 100`, `critical: 500`), `RECOGNIZED_TYPES` (139 types), `RULE_PATH`. |
| `common/context.py` | Execution context utilities. |
| `common/custom.magic` | Custom `libmagic` signature rules emitting `custom: <al_type>` labels (CaRT, RTF, Flash, OneNote, VBE, Android DEX/XML/res, game/resource formats, SQLite, WSF, quarantine, Sysmon, etc.). |
| `common/dict_utils.py` | `recursive_update`, `flatten`, `unflatten`, `get_recursive_delta`, `strip_nulls` utilities used across ODM, config, and datastore. |
| `common/digests.py` | Single-pass streaming (`DEFAULT_BLOCKSIZE=65536`) file hasher computing `md5`, `sha1`, `sha256`, `size`, `entropy` (via `BufferedCalculator`), and invoking `on_first_block` callback. |
| `common/entropy.py` | Shannon entropy (`calculate_entropy`, `calculate_partition_entropy` with 50 partitions, `BufferedCalculator` backed by Cython `frequency.pyx`). |
| `common/exceptions.py` | `ChainException`, `@Chain`, `@ChainAll`, `NonRecoverableError`, `RecoverableError`, `get_stacktrace_info`. |
| `common/forge.py` | Service locator / singleton factory: `get_classification`, `get_config` (YAML + `${ENV}` template substitution via `string.Template`), `get_constants`, `get_datastore`, `get_cachestore`, `get_filestore`, `get_metrics_sink`, `get_service_queue`, `get_tag_safelister`, `CachedObject` proxy. |
| `common/frequency.pyx` | Cython byte-histogram accumulator (`counts(bytes, len, dict)`) accelerating `BufferedCalculator`. |
| `common/heuristics.py` | `HeuristicHandler` & `Heuristic`: resolves heuristic definitions, computes signature/frequency/max-capped scores, maps ATT&CK/software/group/revoked IDs, emits attribution tags, zeroes score when all signatures are safelisted. |
| `common/hexdump.py` | Classic hex+ASCII dump formatter. |
| `common/identify.py` | v4.0 file identification pipeline: libmagic + `custom.magic`, `trusted_mimes`, `tl_patterns`/`sl_patterns`, OLE CLSID GUIDs, `zip_ident`, `cart_ident`, `dos_ident`, regex-based `_guess_language` (`STRONG_INDICATORS`/`WEAK_INDICATORS`), `msoffcrypto` encrypted Office check, `ssdeep`. |
| `common/importing.py` | Dynamic dotted-path Python symbol loader (`load_module_by_path`). |
| `common/iprange.py` | IPv4 CIDR/range matching helpers. |
| `common/isotime.py` | UTC ISO-8601 (`%Y-%m-%dT%H:%M:%S.%fZ`) ↔ epoch/local conversion helpers (`now`, `now_as_iso`, `epoch_to_iso`, `iso_to_epoch`, `trunc_day`, `format_time`). |
| `common/log.py` | Structured/JSON/syslog/file logging initialization (`init_logging`). |
| `common/logformat.py` | Log format strings (`AL_LOG_FORMAT`, `AL_JSON_FORMAT`, syslog format). |
| `common/memory_zip.py` | In-memory ZIP archive helper. |
| `common/metrics.py` | `MetricsFactory`: thread-safe metric counter batching and periodic export to Redis pubsub. |
| `common/net.py` | Hostname, IP, valid domain/TLD checking utilities. |
| `common/net_static.py` | Static IANA TLD list (`TLDS`) used for domain validation. |
| `common/null.py` | No-op default callbacks (`always_false`, `whitelist`) for ingester hooks. |
| `common/path.py` | Path sanitization (`strip_path_inclusion`, `modulepath`) to prevent directory traversal. |
| `common/random_user.py` | Generates random usernames/adjectives for OAuth randomized UIDs. |
| `common/security.py` | Password hashing (`passlib` BCrypt), verification, password strength policy checks, HOTP/TOTP (RFC 4226/6238, SHA-1, 30s window, 6 digits, Base32 25-byte secret), unbiased random password generator. |
| `common/signaturing.py` | Legacy dict-matching rule evaluator (`in`, `not in`, `regexp`) used by `ingester.get_whitelist_verdict`. |
| `common/str_utils.py` | Bidirectional Unicode control removal/wrapping (`U+202A..U+202E`, `U+200E..U+200F`), strict UTF-8 escaping (`safe_str`, `escape_str`, `dotdump`), `chardet`-based `translate_str`, `NamedConstants`, `StringTable`. |
| `common/tag_safelist.yml` | Default exact-match & regex tag safelist (localhost, private RFC1918/loopback IPs, Microsoft/OpenXML/Android/Adobe/VeriSign schema domains & URIs). |
| `common/tagging.py` | `TagSafelister` (combines datastore `type:tag` safelist + YAML `match`/`regex`), `tag_list_to_dict`, `tag_dict_to_list`. |
| `common/uid.py` | `get_random_id()` (UUIDv4 int → Base62), `get_id_from_data(data, prefix, length)` (SHA-256 truncated to 8/16/32/64 hex → Base62). |
| `common/version.py` | Version constants (`FRAMEWORK_VERSION=4, SYSTEM_VERSION=0, BUILD_MINOR=0`). |

#### `odm/` (45 files)
| Path | Purpose |
|---|---|
| `odm/__init__.py` | Re-exports all ODM field types, regexes, `@model`, `Model`, `construct_safe`. |
| `odm/base.py` | Core Object-Document Model engine (1,054 LOC): field descriptors (`Any`, `Date`, `Boolean`, `Keyword`, `ValidatedKeyword`, `IP`, `Domain`, `Email`, `URI`, `URIPath`, `MAC`, `PhoneNumber`, `SSDeepHash`, `SHA1`, `SHA256`, `MD5`, `Platform`, `Processor`, `Enum`, `UUID`, `Text`, `IndexText`, `Integer`, `Float`, `Classification`, `ClassificationObject`, `ClassificationString`, `List`, `Mapping`, `FlattenedObject`, `FlattenedListObject`, `Compound`, `Optional`), field masks, `flat_fields`, `as_primitives(hidden_fields=...)`, `construct_safe` (drops invalid subfields gracefully). |
| `odm/common.py` | Shared `Resources` (`cpu_usage`, `disk_usage_free`, `disk_usage_percent`, `mem_usage`) and `HostInfo` (`host`, `ip`, `mac_address`) models for heartbeats. |
| `odm/models/*.py` (24 files) | Datastore schemas: `alert.py`, `cached_file.py`, `config.py` (972 LOC global system configuration), `emptyresult.py`, `error.py`, `file.py`, `filescore.py`, `heuristic.py`, `result.py`, `safelist.py`, `service.py`, `service_delta.py`, `signature.py`, `statistics.py`, `submission.py`, `submission_summary.py`, `submission_tree.py`, `tagging.py`, `tc_signature.py`, `user.py`, `user_favorites.py`, `user_settings.py`, `vm.py`, `workflow.py`. |
| `odm/messages/*.py` (15 files) | Redis pubsub / queue message envelopes (`msg`, `msg_loader`, `msg_type`, `sender`): `alert.py`, `dispatching.py` (`WatchQueueMessage`, `DispatcherCommandMessage`), `metrics.py`, `submission.py` (`SubmissionMessage`), `task.py` (`TaskMessage`), plus 10 component heartbeats (`alerter`, `archive`, `dispatcher`, `expiry`, `ingest`, `scaler`, `scaler_status`, `service`, `service_timing`, `watcher`). |
| `odm/randomizer.py` & `odm/random_data/*` | Synthetic test data generator for every ODM model + sample YARA/Suricata rules. |

#### `datastore/`, `datasource/`, `filestore/`, `remote/`, `run/` (45 files)
| Path | Purpose |
|---|---|
| `datastore/__init__.py`, `exceptions.py` | Abstract `Collection` interface (`UPDATE_SET`, `UPDATE_INC`, `UPDATE_APPEND`, etc.), `SearchException`, `MultiKeyError`, `VersionConflictException`. |
| `datastore/helper.py` | `AssemblylineDatastore` (1,087 LOC): registers all 20 collections, implements `delete_submission_tree` / `delete_submission_tree_bulk` (with reference-counted file/result cleanup & classification recalculation), `get_or_create_file_tree`, `get_summary_from_keys`, `create_empty_result_from_key`, `get_multiple_results`, `save_or_freshen_file`. |
| `datastore/stores/es_store.py` | Elasticsearch 7 backend: connection retry, PIT/scroll `stream_search`, Lucene query execution with automatic classification access-control filter injection, facets, histograms, bulk plans, ILM hot/archive rollover. |
| `datastore/support/elasticsearch/build.py` & `schemas.py` | Translates ODM models to ES mappings/dynamic templates (`__text__`, `__access_*__`, `ignore_above: 8191`, `text_fuzzy` analyzer for SSDEEP, `lowercase_normalizer` for hashes). |
| `datastore/bench/*` | ES read/write/search benchmark harnesses. |
| `datasource/{common,al,alert}.py` | External enrichment datasource abstraction + built-in `AL` and `Alert` lookup adapters. |
| `filestore/__init__.py` & `transport/{base,local,s3,azure,ftp,sftp,http}.py` | Multi-transport `FileStore` with `normalize_srl_path` 4-level sharding (`a/b/c/d/<sha256>`), location slicing (`all`, `any`, `near`, `far`), and 6 storage backends. |
| `remote/datatypes/*` (13 files) | Redis wrappers (`get_client`, `retry_call`): `Counters`, `ExportingCounter`, `Hash`/`ExpiringHash`, `Lock` (Lua `SETNX` + `BLPOP` wakeup), `Set`/`ExpiringSet`, `UserQuotaTracker` (Lua sorted-set sliding window), `NamedQueue`, `PriorityQueue` / `UniquePriorityQueue`, `MultiQueue`, `CommsQueue` (PubSub), `DispatchQueue`. |
| `run/{cli,pubsub_reader,setup_elastic,suricata_importer,yara_importer}.py` | Admin CLI utilities for Elastic initialization, pubsub tailing, and bulk YARA/Suricata rule import. |

---

### 1.2 `_upstream/assemblyline-rust/` (7 Workspace Crates)

| Crate | Files | Purpose & Implementation Status |
|---|---|---|
| `assemblyline-markings` (`v0.2.1`) | `lib.rs`, `config.rs`, `classification.rs` (1,787 LOC), `errors.rs` | Complete, production-grade Rust port of `classification.py` + `classification.yml` (upgraded to TLP:CLEAR 2.0 + `dynamic_groups_type` + `is_hidden`). Zero Python deps. Uses `serde_yaml`, `serde_json`, `itertools`. |
| `assemblyline-models` (`v1.0.0`) | `lib.rs`, `config.rs`, `meta.rs`, `serialize.rs`, `datastore/*.rs` (17 models), `messages/*.rs` (7 msgs), `types/*.rs` (12 validated types) | Production-grade Rust port of AL 4.8 ODM models + `ElasticMeta` mapping generator via `struct-metadata` (tested for byte-for-byte parity with Python `build_mapping`). Includes `Badlist`, `Apikey`, `Retrohunt`, `RetrohuntHit`, 216-entry `Tagging` table, `ExpandingClassification<const USER: bool>`, interned `ServiceName`/`ServiceVersion`, Base62 `Sid(u128)`, validated `MD5`/`Sha1`/`Sha256`/`SSDeepHash`/`JA4`/`Domain`/`Email`/`Uri`/`IpAddr`. |
| `assemblyline-filestore` (`v0.2`) | `lib.rs`, `filestore.rs`, `errors.rs`, `transport/{mod,local,s3,azure,ftp,sftp,utils/*}.rs` | Async (`tokio`) multi-transport filestore with writable + `read_only` fallback pool, `normalize_srl_path`, streaming downloads (`mpsc::Receiver<Result<Bytes>>`), hard-link optimization on `LocalTransport`, `safe_path` traversal protection. |
| `redis-objects` (`v2.0`) | `lib.rs`, `queue.rs`, `hashmap.rs`, `set.rs`, `pubsub.rs`, `counters.rs`, `quota.rs` | Async `bb8`+`redis` port of `remote/datatypes`: `Queue`, `PriorityQueue`, `MultiQueue`, `Hashmap`, `Set`, `Publisher`/listeners, `AutoExportingMetrics`, `UserQuotaTracker`, exponential backoff retry macros + Redis 7.0 sub-ms blocking timeout floor (`MIN_BLOCKING_TIMEOUT = 0.01`). |
| `assemblyline-client` | `lib.rs`, `connection.rs`, `types.rs`, `bin/ingest.rs`, `modules/{alert,bundle,error,file,help,ingest,submit,search/*}.rs` | Async HTTP REST client for AL UI API v4 + `ingest` CLI binary. |
| `environment_template` | `lib.rs` | `${VAR}` environment substitution parser for YAML config loading. |
| `assemblyline-server` (`v0.2.34`) | `main.rs`, `config.rs`, `constants.rs`, `http.rs`, `cachestore.rs`, `archive.rs`, `services.rs`, `submit.rs`, `string_utils.rs`, `common/*`, `identify/*`, `elastic/*`, `dispatcher/*`, `ingester/*`, `plumber/*`, `postprocessing/*`, `service_api/*`, `validate_classification/*` | Implements 4 core daemons + 1 CLI (`ingester`, `dispatcher`, `plumber`, `service_server`, `validate_classification`) using `poem` HTTP server, raw `reqwest`-based Elasticsearch client (`elastic/`), full YARA + libmagic + Magika + PyO3(`msoffcrypto`) file identifier (`identify/`), `HeuristicHandler`, `TagSafelister`, `SafelistClient`, `BadlistClient`, `TaskingClient`. |

#### Critical Gaps in `assemblyline-rust` (What CybercentreCanada Has NOT Ported Yet)
1. **Missing Datastore Models in `assemblyline-models`:** `Signature`, `UserSettings`, `UserFavorites`, `SubmissionSummary`, `SubmissionTree`, `CachedFile`, `Ontology` (`Assemblyline Result Ontology`), `TCSignature`, `VM`.
2. **Missing Collections in `assemblyline-server/src/elastic/mod.rs`:** `Elastic` only wires 13 of 24+ collections (`apikey`, `file`, `submission`, `user`, `error`, `safelist`, `badlist`, `heuristic`, `result`, `emptyresult`, `filescore`, `service`, `service_delta`). It omits `alert`, `workflow`, `signature`, `cached_file`, `submission_tree`, `submission_summary`, `user_avatar`, `user_favorites`, `user_settings`, `retrohunt`, `retrohunt_hit`.
3. **Missing Server Components:** UI REST API v4 (`assemblyline-ui`), WebSocket/Socket.IO live feed, Alerter (alert creation + workflow execution), Expiry/garbage collector, Scaler, Service Updater, ArchiveManager, Retrohunt worker, and MCP server.
4. **Heavy External & FFI Dependencies in `assemblyline-server`:** Pulls in `pyo3` (embedded Python interpreter **solely** to call `msoffcrypto` for Office encryption checks!), `magic` (libmagic C FFI), `yara` (libyara C FFI), `magika` + `ort` (ONNX Runtime binaries), `openssl`, plus external Elasticsearch + 3 Redis instances. **Gantry** can replace all of these with clean, pure-Rust standalone crates!

---

## 2. Exact Field-by-Field Schemas for Every Core ODM Model

> **Conventions:**
> - **Indexed / Stored** reflects Elasticsearch ODM metadata (`index`, `store`, `copyto="__text__"`).
> - **`ExpandingClassification`** serializes flat into `classification: String` + hidden access fields `__access_lvl__: i32`, `__access_req__: Vec<String>`, `__access_grp1__: Vec<String>`, `__access_grp2__: Vec<String>`.
> - **Version column:** `4.0+` = present in both `assemblyline-base` and `assemblyline-rust`; `4.8` = added in `assemblyline-rust` (`assemblyline-models`); `4.0 only` = present in `assemblyline-base` only (removed/superseded in 4.8).

### 2.1 `Submission` & `SubmissionParams`

#### `Submission` (Collection: `submission`, doc ID = `sid`, default `index=true, store=true`)
| Field | Type (Rust / ODM) | Default | Index / Store / CopyTo | Ver | Notes |
|---|---|---|---|---|---|
| `sid` | `Sid` (Base62 UUIDv4) | auto | `index=T, store=T, __text__` | 4.0+ | Primary submission identifier. |
| `classification` | `ExpandingClassification` | required | `index=T, store=T` + `__access_*__` | 4.0+ | Max classification across submission & results. |
| `state` | `SubmissionState` (`failed`\|`submitted`\|`completed`) | required | `index=T, store=T` | 4.0+ | Lowercase enum. |
| `files` | `Vec<SubmissionFile>` | required | `index=T, store=F` | 4.0+ | Submitted root files (`name: String [__text__]`, `size: Option<u64>`, `sha256: Sha256 [__text__]`). |
| `file_count` | `i32` | required | `index=T, store=T` | 4.0+ | Total unique files analyzed in submission. |
| `max_score` | `i32` | required | `index=T, store=T` | 4.0+ | Maximum file score across all files in submission. |
| `error_count` | `i32` | required | `index=T, store=T` | 4.0+ | Total errors in submission. |
| `errors` | `Vec<String>` | `[]` | `index=T, store=F` | 4.0+ | List of error keys (`{sha256}.{svc}.v{ver}.c{cfg}.e{code}`). |
| `results` | `Vec<Wildcard>` | `[]` | `index=T, store=F` | 4.0+ | List of result keys (`{sha256}.{svc}.v{ver}.c{cfg}[.e]`). |
| `metadata` | `HashMap<String, Wildcard>` (`FlattenedObject`) | `{}` | `index=T, store=F, __text__` | 4.0+ | Arbitrary flat submission metadata. |
| `params` | `SubmissionParams` | required | compound | 4.0+ | See table below. |
| `times` | `Times` (`submitted: DateTime<Utc>` [def NOW], `completed: Option<DateTime<Utc>>` [store=F]) | `{}` | `index=T, store=T` | 4.0+ | Submission start/end timestamps. |
| `verdict` | `Verdict` (`malicious: Vec<String>`, `non_malicious: Vec<String>`) | `{}` | `index=T, store=F` | 4.0+ | Analyst verdict user votes. |
| `archive_ts` | `Option<DateTime<Utc>>` | `None` | `index=T, store=F` | 4.0+ | Archiving timestamp. |
| `archived` | `bool` | `false` | `index=T, store=T` | 4.8 | Present in malware archive. |
| `expiry_ts` | `Option<DateTime<Utc>>` | `None` | `index=T, store=F` | 4.0+ | Expiration timestamp (`None` = never expires). |
| `to_be_deleted` | `bool` | `false` | `index=T, store=T` | 4.8 | Deferred deletion flag while in-flight. |
| `from_archive` | `bool` | `false` | `index=F, store=T` | 4.8 | Transient marker when loaded from archive index. |
| `scan_key` | `Option<String>` | `None` | `index=F, store=F` | 4.0+ | Deduplication `FileScore` key (`{md5}v0`). |
| `tracing_events` | `Vec<TraceEvent>` | `[]` | `index=F, store=F` | 4.8 | Dispatch log (`timestamp`, `event_type`, `service`, `file`, `message`). |

#### `SubmissionParams` (Embedded in `Submission.params`, default `index=true, store=false`)
| Field | Type | Default | Index / Store / CopyTo | Ver | Notes |
|---|---|---|---|---|---|
| `classification` | `ClassificationString` | `UNRESTRICTED` | `index=T, store=F` | 4.0+ | Original submission classification. |
| `deep_scan` | `bool` | `false` | `index=T, store=F` | 4.0+ | Deep analysis mode (included in cache key). |
| `description` | `Option<Text>` | `None` | `index=T, store=T, __text__` | 4.0+ | Human description. |
| `filetype_override` | `Option<String>` | `None` | `index=T, store=F` | 4.8 | Force specific AL file type instead of auto-identify. |
| `generate_alert` | `bool` | `false` | `index=T, store=F` | 4.0+ | Trigger alerter on completion. |
| `groups` | `Vec<UpperString>` | `["USERS"]` (4.0) / `[]` (4.8) | `index=T, store=F` | 4.0+ | Groups associated with submission. |
| `ignore_cache` | `bool` | `false` | `index=T, store=F` | 4.0+ | Bypass service result cache. |
| `ignore_recursion_prevention` | `bool` | `false` | `index=T, store=F` | 4.8 | Renamed from `ignore_dynamic_recursion_prevention` (4.0). |
| `ignore_filtering` | `bool` | `false` | `index=T, store=F` | 4.0+ | Bypass filtering/safelist services. |
| `ignore_size` | `bool` | `false` | `index=T, store=F` | 4.0+ | Bypass max file size limits. |
| `never_drop` | `bool` | `false` | `index=T, store=F` | 4.0+ | Exempt from ingester sampling/dropping. |
| `malicious` | `bool` | `false` | `index=T, store=F` | 4.0+ | User hint that file is known malicious. |
| `max_extracted` | `i32` | `500` (4.0) / `100` (4.8) | `index=T, store=F` | 4.0+ | Max extracted files per submission. |
| `max_supplementary` | `i32` | `500` (4.0) / `100` (4.8) | `index=T, store=F` | 4.0+ | Max supplementary files per submission. |
| `priority` | `u16` | `1000` | `index=T, store=F` | 4.0+ | Queue priority (0–2000). |
| `profile` | `bool` | `false` | `index=T, store=F` | 4.0 only | Replaced by `trace` in 4.8. |
| `trace` | `bool` | `false` | `index=T, store=F` | 4.8 | Collect `tracing_events` during dispatch. |
| `psid` | `Option<Sid>` | `None` | `index=T, store=F` | 4.0+ | Parent submission ID (for resubmissions/extended scans). |
| `quota_item` | `bool` | `false` | `index=T, store=F` | 4.0+ | Counts against user's concurrent submission quota. |
| `services` | `ServiceSelection` | `{}` | `index=F, store=F` | 4.0+ | `selected: Vec<ServiceName>`, `excluded: Vec<ServiceName>`, `resubmit: Vec<ServiceName>`, `rescan: Vec<ServiceName>` (4.8), `runtime_excluded` (4.0 only). |
| `service_spec` | `HashMap<ServiceName, JsonMap>` | `{}` | `index=F, store=F` | 4.0+ | Per-service submission param overrides. |
| `submitter` | `String` | `"USER"` | `index=T, store=T, __text__` | 4.0+ | Submitting username. |
| `ttl` | `i32` | `0` (4.0) / `30` (4.8) | `index=T, store=F` | 4.0+ | Time-to-live in days (`0` = no expiry). |
| `type` (`submission_type`) | `String` | `"USER"` | `index=T, store=F` | 4.0+ | E.g. `USER`, `INGEST`, `ALERT`. |
| `initial_data` | `Option<Text>` | `None` | `index=F, store=F` | 4.0+ | JSON string initializing `temporary_submission_data`. |
| `auto_archive` | `bool` | `false` | `index=T, store=F` | 4.8 | Auto-archive on completion. |
| `delete_after_archive` | `bool` | `false` | `index=T, store=F` | 4.8 | Remove from hot storage after archiving. |
| `use_archive_alternate_dtl` | `bool` | `false` | `index=T, store=F` | 4.8 | Use alternate archive DTL. |

**`create_filescore_key(sha256, services)` formula:** Collects `classification`, `deep_scan`, `ignore_cache`, `ignore_recursion_prevention`, `ignore_filtering`, `ignore_size`, `max_extracted`, `max_supplementary`, sorted `service_spec`, `sha256`, `services`, joins as `"{k}: {v}"` separated by `", "`, hashes with MD5 hex, and appends `"v0"`.

---

### 2.2 `SubmissionSummary` & `SubmissionTree` (Cache Models, 4.0+)

#### `SubmissionSummary` (Collection: `submission_summary`, doc ID = `{sid}_{normalized_c12n_stripped}`, default `index=false, store=false`)
| Field | Type | Default | Index / Store | Notes |
|---|---|---|---|---|
| `classification` | `ExpandingClassification` | `UNRESTRICTED` | `index=F, store=F` | Max classification of cached summary. |
| `filtered` | `bool` | `false` | `index=F, store=F` | True if any section/file was hidden by caller's clearance. |
| `expiry_ts` | `DateTime<Utc>` | required | `index=T, store=F` | Expiry timestamp for cache cleanup. |
| `tags` | `Text` | required | `index=F, store=F` | JSON-serialized summary tags list. |
| `attack_matrix` | `Text` | required | `index=F, store=F` | JSON-serialized ATT&CK matrix summary. |
| `heuristics` | `Text` | required | `index=F, store=F` | JSON-serialized `{info, safe, suspicious, malicious}` buckets. |

#### `SubmissionTree` (Collection: `submission_tree`, doc ID = `{sid}_{normalized_c12n_stripped}`, default `index=true, store=false`)
| Field | Type | Default | Index / Store | Notes |
|---|---|---|---|---|
| `classification` | `ExpandingClassification` | `UNRESTRICTED` | `index=T, store=F` | Max classification of cached tree. |
| `filtered` | `bool` | `false` | `index=T, store=F` | True if files were filtered by user clearance. |
| `expiry_ts` | `DateTime<Utc>` | required | `index=T, store=F` | Expiry timestamp. |
| `tree` | `Text` | required | `index=F, store=F` | JSON-serialized nested file tree `{sha256: {name, type, sha256, size, children, truncated, score}}`. |

---

### 2.3 `File` (Collection: `file`, doc ID = `sha256`, default `index=true, store=true`)

| Field | Type | Default | Index / Store / CopyTo | Ver | Notes |
|---|---|---|---|---|---|
| `sha256` | `Sha256` (`^[a-f0-9]{64}$`) | required | `index=T, store=T, __text__` | 4.0+ | Primary key; lowercase normalized. |
| `sha1` | `Sha1` (`^[a-f0-9]{40}$`) | required | `index=T, store=T, __text__` | 4.0+ | Lowercase normalized. |
| `md5` | `MD5` (`^[a-f0-9]{32}$`) | required | `index=T, store=T, __text__` | 4.0+ | Lowercase normalized. |
| `ssdeep` | `SSDeepHash` (`^\d{1,18}:[A-Za-z0-9/+]{0,64}:[A-Za-z0-9/+]{0,64}$`) | required | `index=T, store=F` (`text_fuzzy`) | 4.0+ | Fuzzy hash; analyzed on `:` delimiters for fuzzy search. |
| `tlsh` | `Option<String>` | `None` | `index=T, store=T, __text__` | 4.8 | Trend Micro Locality Sensitive Hash. |
| `size` | `u64` (`long`) | required | `index=T, store=T` | 4.0+ | Byte length. |
| `type` (`file_type`) | `String` | required | `index=T, store=T, __text__` | 4.0+ | Assemblyline taxonomy type (e.g., `executable/windows/pe32`). |
| `magic` | `String` | required | `index=T, store=F` | 4.0+ | Primary `libmagic` description string. |
| `mime` | `Option<String>` | `None` | `index=T, store=F` | 4.0+ | Primary `libmagic` MIME string. |
| `entropy` | `f32` | required | `index=T, store=T` | 4.0+ | Shannon entropy `[0.0, 8.0]`. |
| `ascii` | `String` | required | `index=F, store=F` | 4.0+ | Dotted printable ASCII of first 64 bytes. |
| `hex` | `String` | required | `index=F, store=F` | 4.0+ | Lowercase hex dump of first 64 bytes. |
| `classification` | `ExpandingClassification` | required | `index=T, store=T` + `__access_*__` | 4.0+ | Minimum classification among all submissions referencing this file (recalculated on freshen/delete). |
| `seen` | `Seen` (`count: u64=1`, `first: DateTime=NOW`, `last: DateTime=NOW`) | `{}` | `index=T, store=T` | 4.0+ | Observation counters & timestamps. |
| `archive_ts` | `Option<DateTime<Utc>>` | `None` | `index=T, store=F` | 4.0+ | Archiving timestamp. |
| `expiry_ts` | `Option<DateTime<Utc>>` | `None` | `index=T, store=F` | 4.0+ | Expiration timestamp (extended to `max(existing, new)` on freshen). |
| `is_section_image` | `bool` | `false` | `index=T, store=T` | 4.8 | File is an image embedded in a ResultSection. |
| `is_supplementary` | `bool` | `false` | `index=T, store=T` | 4.8 | Generated as supplementary artifact by a service. |
| `labels` | `Vec<String>` | `[]` | `index=T, store=T, __text__` | 4.8 | Flat list of file labels (malware archive). |
| `label_categories` | `LabelCategories` (`info`, `technique`, `attribution`: `Vec<String>`) | `{}` | `index=T, store=T` | 4.8 | Categorized archive labels. |
| `uri_info` | `Option<URIInfo>` | `None` | `index=T, store=T` | 4.8 | Parsed URL fields (`uri`, `scheme`, `netloc`, `path`, `params`, `query`, `fragment`, `username`, `password`, `hostname`, `port: Option<u16>`). |
| `comments` | `Vec<Comment>` | `[]` | `index=T, store=F` | 4.8 | `Comment { cid, uname, date, text, reactions: Vec<Reaction { icon: ThumbsUp|ThumbsDown|Love|Smile|Surprised|Party, uname }> }`. |
| `from_archive` | `bool` | `false` | `index=F, store=F` | 4.8 | Transient archive indicator. |

---

### 2.4 `Result`, `ResultSection`, `BodyFormat`, `EmptyResult`

#### `Result` (Collection: `result`, doc ID = `build_key()`, default `index=true, store=true`)
| Field | Type | Default | Index / Store / CopyTo | Ver | Notes |
|---|---|---|---|---|---|
| `sha256` | `Sha256` | required | `index=T, store=F` | 4.0+ | File hash analyzed. |
| `classification` | `ExpandingClassification` | required | `index=T, store=T` + `__access_*__` | 4.0+ | Aggregate max classification across sections/files. |
| `created` | `DateTime<Utc>` | `NOW` | `index=T, store=T` | 4.0+ | Creation timestamp. |
| `archive_ts` | `Option<DateTime<Utc>>` | `None` | `index=T, store=F` | 4.0+ | Archiving timestamp. |
| `expiry_ts` | `Option<DateTime<Utc>>` | `None` | `index=T, store=F` | 4.0+ | Expiry timestamp. |
| `response` | `ResponseBody` | required | `index=T, store=T` | 4.0+ | Service execution metadata & output files (see below). |
| `result` | `ResultBody` (`score: i32=0`, `sections: Vec<Section>=[]`) | `{}` | `index=T, store=T` | 4.0+ | Aggregate score (sum of section heuristic scores) + flat depth-indexed section list. |
| `drop_file` | `bool` | `false` | `index=T, store=T` | 4.0+ | If `true`, dispatcher halts remaining stages for this file (used by Filtering/Safelist services). |
| `partial` | `bool` | `false` | `index=T, store=T` | 4.8 | Marks partial result; forces random salt in cache key so it is not cached. |
| `type` (`result_type`) | `Option<String>` | `None` | `index=T, store=T` | 4.8 | File type observed at result creation. |
| `size` | `Option<i32>` | `None` | `index=T, store=T` | 4.8 | File size observed. |
| `from_archive` | `bool` | `false` | `index=F, store=T` | 4.8 | Transient archive indicator. |

**`ResponseBody` subfields:** `milestones: Milestone { service_started, service_completed }` (`index=F, store=F`), `service_name: ServiceName [__text__]`, `service_version: ServiceVersion [store=F]`, `service_tool_version: Option<String> [__text__]`, `supplementary: Vec<ResultFile>`, `extracted: Vec<ResultFile>`, `service_context: Option<String> [index=F, store=F]`, `service_debug_info: Option<String> [index=F, store=F]`.

**`ResultFile` (`extracted`/`supplementary` item):** `name: String [__text__]`, `sha256: Sha256 [__text__]`, `description: Text [__text__]`, `classification: ClassificationString`, plus in 4.8: `is_section_image: bool=false`, `parent_relation: Text="EXTRACTED"`, `allow_dynamic_recursion: bool=false`.

**`Result.is_empty()`:** `extracted.is_empty() && supplementary.is_empty() && sections.is_empty() && score == 0 && !partial`. Empty results are stored in collection `emptyresult` (`EmptyResult { expiry_ts: DateTime<Utc> }`) under key `{result_key}.e` to avoid indexing empty documents!

#### `Section` (`ResultSection`, embedded in `Result.result.sections`, default `index=true, store=false`)
| Field | Type | Default | Index / Store / CopyTo | Ver | Notes |
|---|---|---|---|---|---|
| `title_text` | `Text` | required | `index=T, store=F, __text__` | 4.0+ | Section heading. |
| `body` | `Option<Text>` | `None` | `index=T, store=F, __text__` | 4.0+ | Raw text or JSON-encoded body matching `body_format`. |
| `body_format` | `BodyFormat` | required | `index=F, store=F` | 4.0+ | Rendering format enum (13 variants in 4.8). |
| `body_config` | `Option<HashMap<String, Value>>` | `None` | `index=F, store=F` | 4.8 | Format-specific UI display config (e.g., table column order). |
| `classification` | `ClassificationString` | required | `index=T, store=F` | 4.0+ | Section-level classification. |
| `depth` | `i32` | required | `index=F, store=F` | 4.0+ | Nesting depth (`0` = top-level, `1+` = child). Sections are stored flat in pre-order traversal! |
| `auto_collapse` | `bool` | `false` | `index=T, store=F` | 4.0+ | Collapse by default in UI (overridden if `score >= UserSettings.expand_min_score`). |
| `heuristic` | `Option<ResultHeuristic>` | `None` | `index=T, store=F` | 4.0+ | `{ heur_id [__text__], name [__text__], score: i32, attack: Vec<Attack { attack_id, pattern, categories }>, signature: Vec<ResultSignature { name, frequency: i32=1, safe: bool=false }> }`. |
| `tags` | `Tagging` | `{}` | `index=T, store=F` | 4.0+ | Validated non-safelisted tags. |
| `safelisted_tags` | `HashMap<String, Vec<Keyword>>` (`FlattenedListObject`) | `{}` | `index=T, store=F` | 4.0+ | Tags stripped by `TagSafelister` (keyed by full dotted tag path). |
| `promote_to` | `Option<PromoteTo>` | `None` | `index=T, store=F` | 4.8 | `SCREENSHOT`, `ENTROPY`, or `URI_PARAMS` — promotes section to file-level UI summary widgets. |

#### `BodyFormat` Enum (`SCREAMING_SNAKE_CASE`)
| Variant | Serialized Value | Ver | Body Payload Convention |
|---|---|---|---|
| `Text` | `"TEXT"` | 4.0+ | Plain monospace/prose string. |
| `MemoryDump` | `"MEMORY_DUMP"` | 4.0+ | Pre-formatted hex/memory dump text. |
| `GraphData` | `"GRAPH_DATA"` | 4.0+ | JSON chart spec (`type: "colormap"`, `data: { domain, values }`). |
| `Url` | `"URL"` | 4.0+ | JSON `{ name?, url }` or array of link objects. |
| `Json` | `"JSON"` | 4.0+ | Arbitrary JSON object/array rendered as collapsible tree. |
| `KeyValue` | `"KEY_VALUE"` | 4.0+ | JSON flat `{ key: value }` map. |
| `ProcessTree` | `"PROCESS_TREE"` | 4.0+ | JSON array of nested process nodes (`process_pid`, `process_name`, `command_line`, `signatures`, `children`). |
| `Table` | `"TABLE"` | 4.0+ | JSON array of uniform row objects `[{ col: val }]` (column order in `body_config.column_order`). |
| `Image` | `"IMAGE"` | 4.8 | JSON array of `{ img: { sha256, name, description }, thumb: { sha256, name, description } }`. |
| `Multi` | `"MULTI"` | 4.8 | JSON array of `[body_format, body_data]` tuples rendered sequentially. |
| `OrderedKeyValue` | `"ORDERED_KEY_VALUE"` | 4.8 | JSON array of `[key, value]` 2-element pairs preserving display order. |
| `Timeline` | `"TIMELINE"` | 4.8 | JSON array of chronological timeline node objects. |
| `Sandbox` | `"SANDBOX"` | 4.8 | JSON structured dynamic sandbox summary. |

*(Note: `DIVIDER` exists in `assemblyline-v4-service` SDK as a UI helper; check `04-service-sdk.md` for SDK-side serialization.)*

---

### 2.5 `Heuristic`, `Signature`, & `TCSignature`

#### `Heuristic` (Collection: `heuristic`, doc ID = `heur_id`, default `index=true, store=true`)
| Field | Type | Default | Index / Store / CopyTo | Notes |
|---|---|---|---|---|
| `heur_id` | `String` | required | `index=T, store=T, __text__` | Namespaced `{SERVICE_UPPER}.{local_id}` (e.g., `EXTRACT.1`, `YARA.2`). |
| `name` | `String` | required | `index=T, store=T, __text__` | Short display name. |
| `description` | `Text` | required | `index=T, store=T, __text__` | Full explanation of what the heuristic detects. |
| `filetype` | `String` | required | `index=T, store=T, __text__` | Target file type regex or `"*"`. |
| `score` | `i32` | required | `index=T, store=T` | Base/default score (negative = safe, 0 = info, positive = suspicious/malicious). |
| `max_score` | `Option<i32>` | `None` | `index=T, store=T` | Optional upper cap on heuristic total score. |
| `signature_score_map` | `HashMap<String, i32>` | `{}` | `index=T, store=T` | Per-signature score overrides (highest precedence). |
| `attack_id` | `Vec<String>` | `[]` | `index=T, store=T, __text__` | Default MITRE ATT&CK technique/software/group IDs. |
| `classification` | `ExpandingClassification` | `UNRESTRICTED` | `index=T, store=T` + `__access_*__` | Classification of the heuristic definition. |
| `stats` | `Statistics` | `{}` | `index=T, store=T` | `{ count: i32, min: i32, max: i32, avg: i32, sum: i32, first_hit: Option<DateTime>, last_hit: Option<DateTime> }`. |

#### `Signature` (Collection: `signature`, doc ID = `{type}_{source}_{signature_id}`, 4.0+, default `index=true, store=true`)
| Field | Type | Default | Index / Store / CopyTo | Notes |
|---|---|---|---|---|
| `signature_id` | `Option<String>` | `None` | `index=T, store=T` | Rule ID within its source. |
| `name` | `String` | required | `index=T, store=T, __text__` | Rule name (e.g. YARA rule identifier). |
| `type` | `String` | required | `index=T, store=T, __text__` | Engine type (`yara`, `suricata`, `clamav`, etc.). |
| `source` | `String` | required | `index=T, store=T` | Feed/source name. |
| `status` | `RuleStatus` | required | `index=T, store=T, __text__` | `DEPLOYED` \| `NOISY` \| `DISABLED` \| `STAGING` \| `TESTING` \| `INVALID`. |
| `data` | `Text` | required | `index=F, store=F` | Raw rule body text. |
| `revision` | `String` | `"1"` | `index=T, store=T` | Revision identifier. |
| `order` | `i32` | `1` | `index=T, store=F` | Rule evaluation order. |
| `classification` | `ExpandingClassification` | `UNRESTRICTED` | `index=T, store=T` + `__access_*__` | Rule classification. |
| `last_modified` | `DateTime<Utc>` | `NOW` | `index=T, store=T` | Last modification timestamp. |
| `state_change_date` | `Option<DateTime<Utc>>` | `None` | `index=T, store=F` | Timestamp of last status transition. |
| `state_change_user` | `Option<String>` | `None` | `index=T, store=F` | Analyst who changed status. |
| `stats` | `Statistics` | `{}` | `index=T, store=T` | Hit count/score statistics. |

*(Legacy `TCSignature` in 4.0: `al_score: OK|NULL|LOW|MED|HIGH|VHIGH|SURE`, `al_status: DEPLOYED|DISABLED|STAGING|TESTING`, `callback`, `classification`, `comment`, `implant_family`, `last_modified`, `name`, `threat_actor`, `values`.)*

---

### 2.6 `Alert` & `Workflow`

#### `Alert` (Collection: `alert`, doc ID = `alert_id`, default `index=true, store=true`)
| Field | Type | Default | Index / Store / CopyTo | Ver | Notes |
|---|---|---|---|---|---|
| `alert_id` | `String` | required | `index=T, store=T, __text__` | 4.0+ | Unique alert identifier. |
| `sid` | `String` / `Sid` | required | `index=T, store=F` | 4.0+ | Associated submission ID. |
| `type` (`alert_type`) | `String` | required | `index=T, store=T` | 4.0+ | Alert source/type (matches submission type). |
| `classification` | `ExpandingClassification` | required | `index=T, store=T` + `__access_*__` | 4.0+ | Alert classification. |
| `al` | `ALResults` | required | `index=T, store=F` | 4.0+ | See subfields below. |
| `file` | `AlertFile` | required | `index=T, store=T` | 4.0+ | `md5`, `sha1`, `sha256`, `name`, `size`, `type` (`file_type`), + `screenshots: Vec<Screenshot { name, description, img: Sha256, thumb: Sha256 }>` (4.8). |
| `attack` | `AlertAttack` | required | `index=T, store=F` | 4.0+ | `pattern: Vec<String>`, `category: Vec<String>`. |
| `heuristic` | `AlertHeuristic` | required | `index=T, store=F` | 4.0+ | `name: Vec<String>`. |
| `extended_scan` | `ExtendedScanValues` | required | `index=T, store=F` | 4.0+ | `submitted` \| `skipped` \| `incomplete` \| `completed` (`complete` in Rust enum!). |
| `filtered` | `bool` | `false` | `index=T, store=T` | 4.0+ | Alert data filtered by classification. |
| `label` | `Vec<String>` | `[]` | `index=T, store=T, __text__` | 4.0+ | Applied triage/workflow labels. |
| `metadata` | `HashMap<String, Wildcard>` | `{}` | `index=T, store=F, __text__` | 4.0+ | Submission metadata snapshot. |
| `owner` | `Option<String>` | `None` | `index=T, store=T` | 4.0+ | Assigned analyst username. |
| `priority` | `Option<Priorities>` | `None` | `index=T, store=T` | 4.0+ | `LOW` \| `MEDIUM` \| `HIGH` \| `CRITICAL`. |
| `status` | `Option<Statuses>` | `None` | `index=T, store=T` | 4.0+ | `MALICIOUS` \| `NON-MALICIOUS` \| `ASSESS` \| `TRIAGE`. |
| `verdict` | `Verdict` | `{}` | `index=T, store=F` | 4.0+ | `malicious: Vec<String>`, `non_malicious: Vec<String>`. |
| `ts` | `DateTime<Utc>` | required | `index=T, store=T` | 4.0+ | Original file submission timestamp. |
| `reporting_ts` | `DateTime<Utc>` | required | `index=T, store=T` | 4.0+ | Alert creation timestamp. |
| `archive_ts` | `Option<DateTime<Utc>>` | `None` | `index=T, store=F` | 4.0+ | Archiving timestamp. |
| `expiry_ts` | `Option<DateTime<Utc>>` | `None` | `index=T, store=F` | 4.0+ | Expiry timestamp. |
| `submission_relations` | `Vec<Relationship { child: Uuid, parent: Option<Uuid> }>` | `[]` | `index=T, store=T` | 4.8 | Parent/child submission hierarchy linked to alert. |
| `events` | `Vec<Event>` | `[]` | `index=T, store=F` | 4.8 | Audit trail (`entity_type: user|workflow`, `entity_id`, `entity_name`, `ts`, `labels`, `labels_removed`, `status`, `priority`). |
| `workflows_completed` | `bool` | `false` | `index=T, store=T` | 4.8 | Whether workflows have finished running on this alert. |

**`ALResults` subfields:** `score: i32 [store=T]`, `request_end_time: DateTime<Utc> [index=F]`, `attrib`, `av [store=T]`, `behavior`, `yara` (`Vec<String> [__text__]`), `domain [__text__]`, `domain_dynamic`, `domain_static` (`Vec<Domain>`), `ip [__text__]`, `ip_dynamic`, `ip_static` (`Vec<IpAddr>`), plus in 4.8: `uri [__text__]`, `uri_dynamic`, `uri_static` (`Vec<Uri>`), and `detailed: DetailedResults` (10 lists of `DetailedItem { type, value, verdict: safe|info|suspicious|malicious, subtype: Option<EXP|CFG|OB|IMP|TA> }` for `attack_pattern`, `attack_category`, `attrib`, `av`, `behavior`, `domain`, `heuristic`, `ip`, `uri`, `yara`).

#### `Workflow` (Collection: `workflow`, doc ID = `workflow_id`, default `index=true, store=true`)
| Field | Type | Default | Index / Store / CopyTo | Ver | Notes |
|---|---|---|---|---|---|
| `workflow_id` | `Option<Uuid>` | auto | `index=T, store=T` | 4.0+ | Primary identifier. |
| `name` | `String` | required | `index=T, store=T, __text__` | 4.0+ | Workflow name. |
| `query` | `String` | required | `index=T, store=T` | 4.0+ | Lucene/search query matched against alerts. |
| `classification` | `ExpandingClassification` | `UNRESTRICTED` | `index=T, store=T, __text__` | 4.0+ | Workflow classification. |
| `labels` | `Vec<String>` | `[]` | `index=T, store=T, __text__` | 4.0+ | Labels applied on match. |
| `priority` | `Option<Priorities>` | `None` | `index=T, store=T, __text__` | 4.0+ | `LOW` \| `MEDIUM` \| `HIGH` \| `CRITICAL`. |
| `status` | `Option<Statuses>` | `None` | `index=T, store=T, __text__` | 4.0+ | `MALICIOUS` \| `NON-MALICIOUS` \| `ASSESS` \| `TRIAGE`. |
| `enabled` | `bool` | `true` | `index=T, store=T` | 4.8 | Active toggle. |
| `origin` | `Option<String>` | `None` | `index=T, store=T` | 4.8 | Originating system/deployment. |
| `creator` | `String` | required | `index=T, store=T` | 4.0+ | Creator username. |
| `edited_by` | `String` | required | `index=T, store=T` | 4.0+ | Last editor username. |
| `creation_date` | `DateTime<Utc>` | `NOW` | `index=T, store=T` | 4.0+ | Creation timestamp. |
| `last_edit` | `DateTime<Utc>` | `NOW` | `index=T, store=T` | 4.0+ | Last edit timestamp. |
| `first_seen` | `Option<DateTime<Utc>>` | `None` | `index=T, store=T` | 4.8 | First alert match timestamp. |
| `last_seen` | `Option<DateTime<Utc>>` | `None` | `index=T, store=T` | 4.0+ | Most recent alert match timestamp. |
| `hit_count` | `i32` | `0` | `index=T, store=T` | 4.0+ | Total alert matches. |

---

### 2.7 `Badlist` & `Safelist`

#### `Badlist` (Collection: `badlist`, 4.8, doc ID = best hash `sha256 > sha1 > md5 > tlsh > ssdeep`, default `index=true, store=true`)
| Field | Type | Default | Index / Store / CopyTo | Notes |
|---|---|---|---|---|
| `type` (`hash_type`) | `BadhashTypes` (`file` \| `tag`) | required | `index=T, store=T` | Distinguishes file-hash vs tag badlist entry. |
| `hashes` | `BadlistHashes` (`md5`, `sha1`, `sha256`, `ssdeep`, `tlsh`: all `Option`, `[__text__]`) | `{}` | `index=T, store=T` | For `type=tag`, `hashes.sha256 = sha256("{tag.type}: {tag.value}")`. |
| `classification` | `ExpandingClassification` | required | `index=T, store=T` + `__access_*__` | Computed `max_classification` across all `sources`. |
| `enabled` | `bool` | `true` | `index=T, store=T` | Active flag. |
| `sources` | `Vec<Source>` | required | `index=T, store=F` | `Source { classification, name [store=T], reason: Vec<String>, type: user|external }`. |
| `attribution` | `Option<Attribution>` | `None` | `index=T, store=F` | `actor`, `campaign`, `category`, `exploit`, `implant`, `family`, `network` (each `Option<Vec<UpperString>> [__text__]`). |
| `file` | `Option<FileInfo>` | `None` | `index=T, store=F` | `name: Vec<String> [store=T, __text__]`, `size: Option<i64>`, `type: Option<String>`. |
| `tag` | `Option<Tag>` | `None` | `index=T, store=T` | `type: String`, `value: String [__text__]`. |
| `added` | `DateTime<Utc>` | `NOW` | `index=T, store=T` | Initial creation timestamp. |
| `updated` | `DateTime<Utc>` | `NOW` | `index=T, store=T` | Last merge/update timestamp. |
| `expiry_ts` | `Option<DateTime<Utc>>` | `None` | `index=T, store=T` | Optional expiry (default `badlisted_tag_dtl` days for tags). |

#### `Safelist` (Collection: `safelist`, 4.0+, doc ID = best hash, default `index=true, store=true`)
| Field | Type | Default | Index / Store / CopyTo | Notes |
|---|---|---|---|---|
| `type` | `SafehashTypes` (`file` \| `tag` \| `signature`) | required | `index=T, store=T` | Entry category. |
| `hashes` | `SafelistHashes` (`md5`, `sha1`, `sha256`: all `Option`, `[__text__]`) | `{}` | `index=T, store=T` | For `tag`: `sha256("{tag.type}: {tag.value}")`; for `signature`: `sha256("signature: {sig.name}")`. |
| `classification` | `ExpandingClassification` | required | `index=T, store=T` + `__access_*__` | Computed `max_classification` across all `sources`. |
| `enabled` | `bool` | `true` | `index=T, store=T` | Active flag. |
| `sources` | `Vec<Source>` | required | `index=T, store=F` | Same structure as `Badlist.sources`. |
| `file` | `Option<FileInfo>` | `None` | `index=T, store=F` | `name: Vec<String>`, `size: Option<u64>`, `type: Option<String>`. |
| `tag` | `Option<Tag>` | `None` | `index=T, store=T` | `type: String`, `value: String [__text__]`. |
| `signature` | `Option<Signature>` | `None` | `index=T, store=T` | `name: String [__text__]`. |
| `added` | `DateTime<Utc>` | `NOW` | `index=T, store=T` | Creation timestamp. |
| `updated` | `DateTime<Utc>` | `NOW` | `index=T, store=T` | Last update timestamp. |
| `expiry_ts` | `Option<DateTime<Utc>>` | `None` | `index=T, store=T` | Added in 4.8. |

---

### 2.8 `Service` & `ServiceDelta`

#### `Service` (Collection: `service`, doc ID = `{name}_{version}`; overrides in `service_delta`, doc ID = `{name}`; default `index=true, store=false`)
| Field | Type | Default | Index / Store / CopyTo | Ver | Notes |
|---|---|---|---|---|---|
| `name` | `ServiceName` | required | `index=T, store=T, __text__` | 4.0+ | Alphanumeric, `_`, `-`, space. |
| `version` | `ServiceVersion` | required | `index=T, store=T` | 4.0+ | Semver-like string (`stable` stripped on registration). |
| `enabled` | `bool` | `false` | `index=T, store=T` | 4.0+ | Service active toggle. |
| `category` | `ServiceName` | `"Static Analysis"` | `index=T, store=T, __text__` | 4.0+ | `Antivirus`, `Dynamic Analysis`, `External`, `Extraction`, `Filtering`, `Networking`, `Static Analysis`. |
| `stage` | `String` | `"CORE"` | `index=T, store=T, __text__` | 4.0+ | Execution stage order: `FILTER` → `EXTRACT` → `CORE` → `SECONDARY` → `POST`. |
| `description` | `Text` | `"NA"` | `index=T, store=T, __text__` | 4.0+ | Service summary. |
| `accepts` | `String` (regex) | `".*"` | `index=T, store=T` | 4.0+ | Regex matched against `file.type`. |
| `rejects` | `Option<String>` (regex) | `"empty\|metadata/.*"` | `index=T, store=T` | 4.0+ | Regex rejecting `file.type`. |
| `classification` | `String` | `UNRESTRICTED` | `index=T, store=F` | 4.8 | Classification of service itself. |
| `default_result_classification` | `ClassificationString` | `UNRESTRICTED` | `index=T, store=F` | 4.0+ | Floor classification applied to results emitted by service. |
| `timeout` | `i32` | `60` | `index=T, store=F` | 4.0+ | Per-task timeout in seconds. |
| `disable_cache` | `bool` | `false` | `index=T, store=F` | 4.0+ | Disable result caching for this service. |
| `is_external` | `bool` | `false` | `index=T, store=F` | 4.0+ | Sends data outside Assemblyline. |
| `privileged` | `bool` | `false` | `index=T, store=F` | 4.8 | Direct core infra access vs service-server API. |
| `licence_count` | `u32` | `0` | `index=T, store=F` | 4.0+ | Max concurrent instances (`0` = unlimited). |
| `min_instances` | `Option<u32>` | `None` | `index=T, store=F` | 4.8 | Scaler override. |
| `max_queue_length` | `u32` | `0` | `index=T, store=F` | 4.8 | Drop tasks above threshold (`0` = unlimited). |
| `uses_tags` / `uses_tag_scores` / `uses_temp_submission_data` / `uses_metadata` | `bool` | `false` | `index=T, store=F` | 4.8 | Controls what submission context dispatcher attaches to `Task`. |
| `monitored_keys` | `Vec<String>` | `[]` | `index=T, store=F` | 4.8 | Temporary data keys watched for partial-result re-execution. |
| `recursion_prevention` | `Vec<ServiceName>` | `[]` | `index=T, store=F` | 4.8 | Service names/categories skipped on extracted children. |
| `config` | `JsonMap` | `{}` | `index=F, store=F` | 4.0+ | Admin-configured static service settings. |
| `submission_params` | `Vec<ServiceSubmissionParam>` | `[]` | `index=F, store=F` | 4.0+ | `{ name, type: str|int|list|bool, default, value, list: Vec<Value>, hide: bool }`. |
| `docker_config` | `DockerConfig` | required | `index=F, store=F` | 4.0+ | `image`, `cpu_cores=1.0`, `ram_mb=512`, `ram_mb_min=256`, `allow_internet_access`, `command`, `environment`, `ports`, `registry_username`, `registry_password`, `registry_type: docker|harbor`, `service_account` (4.8), `labels` (4.8). |
| `dependencies` | `HashMap<String, DependencyConfig>` | `{}` | `index=F, store=F` | 4.0+ | `{ container: DockerConfig, volumes: HashMap<String, PersistentVolume>, run_as_core: bool }`. |
| `auto_update` | `Option<bool>` | `None` | `index=T, store=F` | 4.8 | Auto-update toggle. |
| `update_channel` | `ChannelKinds` | `stable` | `index=T, store=F` | 4.0+ | `stable` \| `rc` \| `beta` \| `dev`. |
| `update_config` | `Option<UpdateConfig>` | `None` | `index=F, store=F` | 4.0+ | `generates_signatures [index=T]`, `sources: Vec<UpdateSource>`, `update_interval_seconds`, `wait_for_update`, `signature_delimiter: new_line|double_new_line|pipe|comma|space|none|file|custom`, `custom_delimiter`, `default_pattern=".*"`. |

**`ServiceDelta`:** Mirrors every field of `Service` as `Option<T>` (except `version: ServiceVersion`, which pins the active version). Resolved at runtime via `recursive_update(service[name_version], service_delta[name])`.

---

### 2.9 `Error` (Collection: `error`, doc ID = `build_key()`, default `index=true, store=true`)

| Field | Type | Default | Index / Store / CopyTo | Ver | Notes |
|---|---|---|---|---|---|
| `sha256` | `Sha256` | required | `index=T, store=T, __text__` | 4.0+ | Target file SHA-256. |
| `created` | `DateTime<Utc>` | `NOW` | `index=T, store=T` | 4.0+ | Creation timestamp. |
| `archive_ts` | `Option<DateTime<Utc>>` | `None` | `index=T, store=F` | 4.0+ | Archiving timestamp. |
| `expiry_ts` | `Option<DateTime<Utc>>` | `None` | `index=T, store=F` | 4.0+ | Expiry timestamp. |
| `type` (`error_type`) | `ErrorTypes` | `EXCEPTION` | `index=T, store=T` | 4.0+ | See numeric code table below. |
| `severity` | `ErrorSeverity` | `error` | `index=T, store=T` | 4.8 | `error` \| `warning`. |
| `response` | `ErrorResponse` | required | `index=T, store=T` | 4.0+ | `message: Text [__text__]`, `service_name [__text__]`, `service_version`, `service_tool_version [__text__]`, `service_debug_info`, `status: FAIL_NONRECOVERABLE \| FAIL_RECOVERABLE`. |

**`ErrorTypes` & Key Suffixes:**
`UNKNOWN=0`, `EXCEPTION=1`, `MAX DEPTH REACHED=10`, `MAX FILES REACHED=11`, `MAX RETRY REACHED=12`, `SERVICE BUSY=20`, `SERVICE DOWN=21`, `TASK PRE-EMPTED=30`.
Key format: `{sha256}.{service_name.replace('.','_')}.v{version.replace('.','_')}.c{conf_key}.e{code}` (plus `.{random_u64}` for `build_unique_key`).

---

### 2.10 `User`, `UserSettings`, `UserFavorites`, & `ApiKey`

#### `User` (Collection: `user`, doc ID = `uname`, default `index=true, store=true`)
| Field | Type | Default | Index / Store / CopyTo | Ver | Notes |
|---|---|---|---|---|---|
| `uname` | `String` | required | `index=T, store=T, __text__` | 4.0+ | Primary username key. |
| `name` | `String` | required | `index=T, store=T, __text__` | 4.0+ | Display full name. |
| `password` | `String` | required | `index=F, store=F` | 4.0+ | BCrypt hash (or Argon2id in Gantry with BCrypt compatibility). |
| `email` | `Option<Email>` | `None` | `index=T, store=T, __text__` | 4.0+ | Validated lowercase email. |
| `classification` | `ExpandingClassification<true>` | `UNRESTRICTED` | `index=T, store=T, __text__` | 4.0+ | User clearance (`USER=true` skips auto-select!). |
| `is_active` | `bool` | `true` | `index=T, store=T` | 4.0+ | Account enabled flag. |
| `type` (`user_types`) | `Vec<UserType>` | `["user"]` | `index=T, store=T` | 4.0+ | 4.0: `admin`, `user`, `signature_manager`, `signature_importer`. 4.8 adds: `viewer`, `submitter`, `custom`. |
| `roles` | `Vec<UserRole>` | `[]` | `index=T, store=T` | 4.8 | 37 granular RBAC roles (`alert_manage`, `alert_view`, `apikey_access`, `bundle_download`, `file_detail`, `file_download`, `file_purge`, `heuristic_view`, `obo_access`, `replay_trigger`, `safelist_view`, `safelist_manage`, `signature_download`, `signature_view`, `submission_create`, `submission_delete`, `submission_manage`, `submission_view`, `workflow_manage`, `workflow_view`, `administration`, `replay_system`, `signature_import`, `signature_manage`, `archive_view`, `archive_manage`, `archive_trigger`, `archive_download`, `self_manage`, `retrohunt_view`, `retrohunt_run`, `external_query`, `badlist_view`, `badlist_manage`, `archive_comment`, `assistant_use`, `submission_customize`). If empty, expanded from `user_types` via `load_roles()`. |
| `groups` | `Vec<UpperString>` | `["USERS"]` (4.0) / `[]` (4.8) | `index=T, store=T, __text__` | 4.0+ | Submission/classification groups. |
| `organization` | `Option<Text>` | `None` | `index=T, store=T` | 4.8 | User organization. |
| `dn` | `Option<String>` | `None` | `index=T, store=F, __text__` | 4.0+ | LDAP Distinguished Name. |
| `identity_id` | `Option<String>` | `None` | `index=T, store=F, __text__` | 4.8 | External IdP / OIDC subject ID. |
| `api_quota` | `Option<u64>` | `10` (4.0) / `None` (4.8) | `index=T, store=F` | 4.0+ | Concurrent API request limit (`0`/`None` = unlimited). |
| `api_daily_quota` | `Option<u64>` | `None` | `index=T, store=F` | 4.8 | Daily API request cap. |
| `submission_quota` | `Option<u64>` | `5` (4.0) / `None` (4.8) | `index=T, store=F` | 4.0+ | Concurrent submission limit. |
| `submission_async_quota` | `Option<u64>` | `None` | `index=T, store=F` | 4.8 | Concurrent async submission limit. |
| `submission_daily_quota` | `Option<u64>` | `None` | `index=T, store=F` | 4.8 | Daily submission cap. |
| `agrees_with_tos` | `Option<DateTime<Utc>>` | `None` | `index=F, store=F` | 4.0+ | ToS acceptance timestamp. |
| `can_impersonate` | `bool` | `false` | `index=F, store=F` | 4.0+ | OBO impersonation permission. |
| `otp_sk` | `Option<String>` | `None` | `index=F, store=F` | 4.0+ | Base32 TOTP secret key. |
| `security_tokens` | `HashMap<String, String>` | `{}` | `index=F, store=F` | 4.0+ | WebAuthn/FIDO2 credentials. |
| `apps` | `HashMap<String, Apps>` | `{}` | `index=F, store=F` | 4.0+ | OBO apps `{ client_id, netloc, scope: r|w|rw|c, server, roles: Vec<UserRole> }`. |
| `apikeys` | `HashMap<String, EmbeddedApiKey>` | `{}` | `index=F, store=F` | 4.0 only | Embedded `{ acl: [R|W|E], password }` — migrated to top-level `apikey` collection in 4.8! |

#### `ApiKey` (Collection: `apikey`, 4.8, doc ID = `{key_name}+{uname}`, default `index=true, store=true`)
| Field | Type | Default | Index / Store / CopyTo | Notes |
|---|---|---|---|---|
| `key_name` | `String` | required | `index=T, store=T, __text__` | Forbidden chars: `[+@!#$%^&*()<>?/\|}{~:]`. |
| `uname` | `String` | required | `index=T, store=T, __text__` | Owner username. |
| `password` | `String` | required | `index=T, store=T` | BCrypt hash of API key secret. |
| `acl` | `Vec<AclCategory>` (`R`\|`W`\|`E`\|`C`) | required | `index=T, store=T` | Coarse ACL buckets mapped to `UserRole` sets via `load_roles_from_acls()`. |
| `roles` | `Vec<UserRole>` | `[]` | `index=T, store=T` | Explicit fine-grained roles (overrides `acl` when non-empty). |
| `creation_date` | `DateTime<Utc>` | `NOW` | `index=T, store=T` | Key creation timestamp. |
| `expiry_ts` | `Option<DateTime<Utc>>` | `None` | `index=T, store=T` | Optional expiration timestamp. |
| `last_used` | `Option<DateTime<Utc>>` | `None` | `index=T, store=T` | Last authenticated request timestamp. |

#### `UserSettings` (Collection: `user_settings`, doc ID = `uname`, 4.0+, `index=false, store=false`)
| Field | Type | Default | Notes |
|---|---|---|---|
| `classification` | `ClassificationString` | `UNRESTRICTED` | Default submission classification. |
| `deep_scan` | `bool` | `false` | Default deep scan toggle. |
| `description` | `String` | `""` | Default submission description. |
| `download_encoding` | `cart` \| `raw` | `"cart"` | Default file download encoding. |
| `expand_min_score` | `i32` | `500` | Auto-expand result sections with score ≥ threshold. |
| `ignore_cache` | `bool` | `false` | Default ignore cache toggle. |
| `ignore_dynamic_recursion_prevention` | `bool` | `false` | Default ignore recursion prevention toggle. |
| `ignore_filtering` | `bool` | `false` | Default ignore filtering toggle. |
| `malicious` | `bool` | `false` | Default malicious hint toggle. |
| `priority` | `i32` | `1000` | Default submission priority. |
| `profile` | `bool` | `false` | Default profiling/tracing toggle. |
| `service_spec` | `HashMap<String, JsonMap>` | `{}` | Default per-service parameters. |
| `services` | `ServiceSelection` | `{}` | Default selected/excluded services. |
| `submission_view` | `report` \| `details` | `"report"` | Default submission UI view. |
| `ttl` | `i32` | `30` | Default submission TTL in days. |

*(Companion `UserFavorites` collection, doc ID = `uname`: `alert`, `error`, `search`, `signature`, `submission` — each `Vec<Favorite { created_by, classification, name, query }>`.)*

---

### 2.11 `Retrohunt` & `RetrohuntHit` (4.8)

#### `Retrohunt` (Collection: `retrohunt`, doc ID = `key`, default `index=true, store=true`)
| Field | Type | Index / Store / CopyTo | Notes |
|---|---|---|---|
| `key` | `String` | `index=T, store=T` | Unique job ID. |
| `indices` | `IndexCategory` (`hot=1` \| `archive=2` \| `hot_and_archive=3`) | `index=T, store=T` | Target corpus. |
| `classification` | `ExpandingClassification` | `index=T, store=T` + `__access_*__` | Job classification. |
| `search_classification` | `ClassificationString` | `index=T, store=T` | Max classification of files searched. |
| `creator` | `String` | `index=T, store=T, __text__` | Submitting analyst. |
| `description` | `Text` | `index=T, store=T, __text__` | Human job description. |
| `yara_signature` | `String` | `index=T, store=F, __text__` | Original YARA rule text. |
| `raw_query` | `String` | `index=T, store=F` | Pre-filter query derived from YARA strings. |
| `start_group` / `end_group` | `u32` | `index=T, store=T` | Expiry day-group scan bounds. |
| `created_time` / `started_time` | `DateTime<Utc>` | `index=T, store=T` | Creation & execution start times. |
| `completed_time` / `expiry_ts` | `Option<DateTime<Utc>>` | `index=T, store=F` | Completion & expiry timestamps. |
| `errors` / `warnings` | `Vec<String>` | `index=T, store=F` | Execution diagnostics. |
| `finished` / `truncated` | `bool` | `index=T, store=T` | Completion & hit-cap flags. |

#### `RetrohuntHit` (Collection: `retrohunt_hit`, doc ID = `key`, default `index=true, store=true`)
Fields: `key: String`, `classification: ExpandingClassification`, `sha256: Sha256`, `expiry_ts: Option<DateTime<Utc>> [store=F]`, `search: String` (parent retrohunt `key`).

---

### 2.12 `Ontology` (Status Across Upstream Repos)

- **In `assemblyline-base` (4.0.0) & `assemblyline-rust` (4.8.0):** There is **no** `odm/models/ontology` module in either vendored tree! However, `assemblyline-server/src/identify/default.magic` line 150 explicitly detects AL 4.4+ JSON ontology supplementary files:
  `0 string {"odm_type": "Assemblyline Result Ontology"  custom: assemblyline/ontology`
- **In `assemblyline-v4-service/assemblyline_v4_service/common/dynamic_service_helper.py`:** Defines `SandboxOntology` (built on `Events`), modeling:
  - `ProcessEvent`: `{ pid: int, ppid: int, image: str, command_line: str, timestamp: float, guid: str }`
  - `NetworkEvent`: `{ protocol: str, src_ip: str, src_port: int, domain: str, dest_ip: str, dest_port: int, pid: int, image: str, timestamp: float, guid: str }`
  - `Artifact`: `{ name: str, path: str, description: str, to_be_extracted: bool }`
  - `Signature`: `{ pid: int, name: str, score: int }`
- **Gantry Recommendation:** Define a clean, versioned `OntologyRecord` struct in `gantry-models` carrying `odm_type = "Assemblyline Result Ontology"`, `odm_version`, `classification`, `file` (hashes/size/type), `service` (`name`, `version`, `tool_version`), `submission` (`sid`, `source_system`, `metadata`), `results` (`score`, `tags`, `heuristics`, `processes`, `network`, `signatures`, `artifacts`), serialized as supplementary JSON files typed `assemblyline/ontology`.

---

### 2.13 `Tagging` (216 Validated Tag Paths in AL 4.8)

In Python 4.0 (`odm/models/tagging.py`), `Tagging` was modeled as ~45 deeply nested `Model` classes. In `assemblyline-rust` (`assemblyline-models/src/datastore/tagging.rs`), CybercentreCanada replaced that entire hierarchy with a **single transparent `Tagging(JsonMap)`** backed by a compile-time static registry **`ALL_VALID_TAGS: [TagInformation; 216]`** and **19 typed `TagProcessor` validators**.

#### `TagProcessor` Validation & Normalization Rules
| Processor | Normalization / Validation Rule | ES Mapping |
|---|---|---|
| `String` | Non-empty string | `keyword` (`__text__`) |
| `Uppercase` / `Lowercase` | Case-folds string | `keyword` (`lowercase_normalizer` for Lowercase) |
| `Domain` | Unicode NFKC + IDNA Punycode + valid IANA TLD check + lowercase | `keyword` (`__text__`) |
| `IpAddress` | Valid IPv4/IPv6 (`std::net::IpAddr`), canonicalized | `ip` (`__text__`) |
| `Uri` | Full URI validation, lowercases scheme/authority | `keyword` (`__text__`) |
| `UriPath` | Matches `^[/?#]\S*$` | `keyword` (`__text__`) |
| `UNCPath` | Valid `\\host\share\...` UNC path | `keyword` (`__text__`) |
| `EmailAddress` | Valid local@domain, lowercased | `keyword` (`__text__`) |
| `Mac` | `xx:xx:xx:xx:xx:xx` or `xx-xx-xx-xx-xx-xx`, lowercased | `keyword` (`__text__`) |
| `PhoneNumber` | North American / E.164 pattern | `keyword` (`__text__`) |
| `Sha256` / `Sha1` / `MD5` | Exact 64 / 40 / 32 hex chars, lowercased | `keyword` (`lowercase_normalizer`) |
| `SSDeepHash` | `^\d{1,18}:[A-Za-z0-9/+]{0,64}:[A-Za-z0-9/+]{0,64}$` | `text` (`text_fuzzy`) |
| `JA4` | Valid JA4 TLS fingerprint format (lowercased) | `keyword` (`__text__`) |
| `RuleMapping` | `HashMap<String, Vec<String>>` (used for `file.rule.<service>`) | dynamic nested mapping |
| `U16` / `I32` | Valid integer in range (`network.port` = `u16`, `file.swf.header.frame.count` = `i32`) | `integer` |

#### Top-Level Tagging Namespaces (12 Root Categories, 216 Leaf Paths)
| Namespace | Count | Representative Leaf Paths & Processors |
|---|---|---|
| `attribution.*` | 7 | `actor`, `campaign`, `category`, `exploit`, `implant`, `family`, `network` (all `Uppercase`). |
| `av.*` | 2 | `heuristic`, `virus_name`. |
| `cert.*` | 12 | `extended_key_usage`, `issuer`, `key_usage`, `owner`, `serial_no`, `signature_algo`, `subject`, `subject_alt_name`, `thumbprint`, `valid.{start,end}`, `version`. |
| `code.*` | 1 | `code.sha256` (`Sha256`). |
| `dynamic.*` | 23 | `autorun_location`, `dos_device`, `mutex`, `registry_key`, `processtree_id`, `process.{command_line,file_name,file_path,module_name,module_path,shortcut}`, `signature.{category,family,name}`, `ssdeep.{cls_ids,dynamic_classes,regkeys}` (`SSDeepHash`), `window.{cls_ids,dynamic_classes,regkeys}`, `operating_system.{platform,version,processor}`. |
| `info.*` | 2 | `phone_number` (`PhoneNumber`), `password`. |
| `file.*` | 127 | `ancestry`, `behavior`, `compiler`, `config`, `date.{creation,last_modified}`, `elf.{libraries,interpreter,sections.name,segments.type,notes.{name,type,type_core}}`, `lib`, `lsh`, `name.{anomaly,extracted}`, `path`, `rule` (`RuleMapping`), `string.{api,blacklisted,decoded,extracted}`, `apk.*` (11), `jar.*` (3), `img.*` (9), `ole.*` (16), `pe.*` (23 incl. `imphash`, `gimphash`, `authenticode`, `rich_header`, `debug.guid`, `sections`, `imports`, `exports`), `pdf.*` (5), `plist.*` (25), `powershell.cmdlet`, `shortcut.*` (6), `swf.*` (5). |
| `network.*` | 28 | `attack`, `dynamic.{domain,ip,unc_path,uri,uri_path}`, `static.{domain,ip,unc_path,uri,uri_path}`, `email.{address,date,subject,msg_id}`, `mac_address`, `port` (`U16`), `protocol`, `signature.{signature_id,message}`, `tls.{ja3_hash,ja3_string,ja3s_hash,ja3s_string,ja4_hash,ja4s_hash,sni}`, `user_agent`. |
| `source` | 1 | `source`. |
| `technique.*` | 12 | `comms_routine`, `config`, `crypto`, `exploit`, `keylogger`, `macro`, `masking_algo`, `obfuscation`, `packer`, `persistence`, `shellcode`, `string`. |
| `vector` | 1 | `vector`. |

Invalid or unknown tags emitted by services are **not fatal**: `load_tags_from_object()` separates valid `FlatTags` from rejected `(key, value)` pairs, which are recorded as a recoverable `Warning` error (`"The following tags were rejected: ..."`).

#### Auxiliary Datastore & Message Models
- **`FileScore` (`filescore`):** `{ psid: Option<Sid>, expiry_ts: DateTime, score: i32, errors: i32, sid: Sid, time: f32 }` (key = `SubmissionParams.create_filescore_key()`).
- **`CachedFile` (`cached_file`):** `{ component: String, expiry_ts: DateTime }`.
- **`Task` (`odm/messages/task.py` & `messages/task.rs`):** `{ task_id: u64, dispatcher, dispatcher_address, sid, metadata, min_classification, fileinfo: FileInfo, filename, service_name, service_config, depth: u32, max_files: i32, ttl: i32, tags: Vec<TagItem>, temporary_submission_data: Vec<DataItem>, deep_scan, ignore_cache, ignore_recursion_prevention, ignore_filtering, priority, safelist_config }`. Key = `{sid}_{service_name}_{sha256}`.

---

## 3. Classification & Markings Engine Semantics

### 3.1 Constants & Invariants
| Constant | Value | Meaning |
|---|---|---|
| `MIN_LVL` / `MAX_LVL` | `1` / `10000` | Valid configured level range (higher = more restricted). |
| `NULL_LVL` / `NULL_CLASSIFICATION` | `0` / `"NULL"` | Reserved internal level when definition fails or empty. |
| `INVALID_LVL` / `INVALID_CLASSIFICATION` / `INVALID_SHORT_CLASSIFICATION` | `10001` / `"INVALID"` / `"INV"` | Reserved sentinel; rejected in user YAML definitions. |
| Empty group sentinel | `"__EMPTY__"` | Stored in `__access_grp1__` / `__access_grp2__` when no groups/subgroups apply. |

### 3.2 YAML Schema (`ClassificationConfig`)
```yaml
enforce: false                 # When false, all operations return UNRESTRICTED and is_accessible() returns true
dynamic_groups: false          # Allow arbitrary group tokens outside static groups[]
dynamic_groups_type: email     # email | group | all (4.8)
levels:
  - lvl: 100                   # Unique int in [1, 10000]
    name: TLP:CLEAR            # Long canonical name (stored uppercase)
    short_name: TLP:C          # Short canonical name (stored uppercase)
    aliases: [UNRESTRICTED, UNCLASSIFIED, U, TLP:W, TLP:WHITE]
    css: { color: default }    # UI badge theme: default|primary|secondary|success|info|warning|error
    description: "..."
    is_hidden: false           # Optional (4.8): hide from UI picker
required:                      # CONJUNCTIVE (AND): user must hold ALL required markings
  - name: COMMERCIAL
    short_name: CMR
    aliases: []
    description: "..."
    require_lvl: 100           # Optional: forces effective level >= require_lvl
    is_required_group: false   # Optional: render inside dissemination/groups segment
    is_hidden: false
groups:                        # DISJUNCTIVE (OR): if non-empty, user must hold >= 1 group
  - name: CSE
    short_name: CSE
    aliases: []                # Multi-group alias (same alias on multiple groups) expands on parse & contracts in short format!
    auto_select: true          # Automatically added whenever ANY group is present (unless skip_auto_select=true)
    solitary_display_name: null # Replaces "REL TO <grp>" when this is the sole group
    description: "..."
    is_hidden: false
subgroups:                     # DISJUNCTIVE (OR): if non-empty, user must hold >= 1 subgroup
  - name: CCCS
    short_name: CCCS
    aliases: []
    auto_select: false
    require_group: CSE         # Auto-adds group CSE when subgroup CCCS is present
    limited_to_group: null     # Rejects classification if any group other than this one is present
    description: "..."
    is_hidden: false
restricted: TLP:A+S//CMR       # Default maximally restricted marking (TLP:A//CMR in 4.0)
unrestricted: TLP:C            # Default minimally restricted marking (TLP:W in 4.0)
```
Default 4.8 TLP 2.0 levels: `TLP:CLEAR` (`TLP:C`, lvl 100, `default`), `TLP:GREEN` (`TLP:G`, lvl 110, `success`), `TLP:AMBER` (`TLP:A`, lvl 120, `warning`), `TLP:AMBER+STRICT` (`TLP:A+S`, lvl 125, `warning`, alias `RESTRICTED`).

### 3.3 Parsing & 7-Step Normalization Algorithm
A classification string has up to 3 `//`-delimited segments: `<LEVEL>[//<REQUIRED_1>/<REQUIRED_2>][//<REQ_GRP>/<REL TO G1, G2>/<SUBGRP_1>/<SUBGRP_2>]`.

1. **Parse (`get_classification_parts`):**
   - Trim & uppercase. Split once on `"//"` → look up `<LEVEL>` in `levels_scores_map` (names, short_names, aliases).
   - Split remainder on `'/'` → tokens matching `access_req` go to `required`; remaining tokens go to group parser.
   - Tokens starting with `"REL "` strip `"REL TO "` / `"REL "` and split by `','` then `'/'` → resolve against `groups` / `groups_aliases` (unknowns become dynamic groups if `dynamic_groups && get_dynamic_groups`, else error).
   - Non-`REL` tokens resolve against `subgroups`, `subgroups_aliases`, or unambiguous solitary group aliases.
   - Enforce subgroup constraints: apply `require_group` (adds group to `g1_set`), then verify `limited_to_group` (errors if `g1_set` contains any other group).
   - Apply `auto_select` to non-empty `groups`/`subgroups` unless `skip_auto_select == true` (always `true` for user classifications!).
2. **Format (`get_normalized_classification_text`):**
   - **Step 1:** Effective level = `max(lvl_idx, max(r.require_lvl for r in req))`. Render long `name` or short `short_name`.
   - **Step 2:** Partition `req` into normal `req` vs `req_grp` (`is_required_group == true`). Append `"//" + req.join("/")`, then `"//" + sorted(req_grp).join("/")`.
   - **Step 3–5:** Apply subgroup auto-select, subgroup `require_group`/`limited_to_group`, and group auto-select (sorted & deduplicated).
   - **Step 6–7 (Groups segment):** Separator is `"/"` if `req_grp` is non-empty, else `"//"`. Delimiter is `"REL TO "` (long) or `"REL "` (short). If `groups.len() == 1` and `solitary_display_name` is set, output `solitary_display_name` without `REL`. If `groups.len() > 1` in short format and an alias in `groups_aliases` matches the exact `group_set`, replace `groups` with `[alias]`. Output `group_delim + groups.join(", ")`.
   - **Subgroups segment:** Separator is `"/"` if `groups` or `req_grp` is non-empty, else `"//"`. Output `sorted(subgroups).join("/")`.

### 3.4 Lattice Operations & Access-Control Math
Let $c = (L, R, G_1, G_2)$ where $L \in \mathbb{Z}$, $R$ = required set, $G_1$ = group set, $G_2$ = subgroup set. When `enforce == false`, all combinators return `UNRESTRICTED` and `is_accessible` returns `true`.

| Operation | Level $L$ | Required $R$ | Groups $G_1$ (and identically Subgroups $G_2$) |
|---|---|---|---|
| **`is_accessible(u, d)`** | $u.L \ge d.L$ | $d.R \subseteq u.R$ | $(d.G = \emptyset) \lor (u.G \cap d.G \neq \emptyset)$ |
| **`max(a, b)`** *(most restrictive)* | $\max(a.L, b.L)$ | $a.R \cup b.R$ | If $a.G \neq \emptyset \land b.G \neq \emptyset$: $a.G \cap b.G$ (**Error `InvalidClassification` if $\emptyset$!**); else $a.G \cup b.G$ |
| **`min(a, b)`** *(least restrictive)* | $\min(a.L, b.L)$ | $a.R \cap b.R$ | If $a.G = \emptyset \lor b.G = \emptyset$: $\emptyset$; else $a.G \cup b.G$ |
| **`intersect_user(u1, u2)`** *(max both see)* | $\min(u_1.L, u_2.L)$ | $u_1.R \cap u_2.R$ | $u_1.G \cap u_2.G$ (`skip_auto_select=true`) |
| **`build_user(u1, u2)`** *(privilege union)* | $\max(u_1.L, u_2.L)$ | $u_1.R \cup u_2.R$ | $u_1.G \cup u_2.G$ (`skip_auto_select=true`) |

### 3.5 Datastore Row-Level Security Expansion
Every top-level document with `ExpandingClassification` stores 4 indexed access-control fields computed from short names (`get_access_control_parts`):
- `__access_lvl__`: `i32`
- `__access_req__`: `Vec<String>` (short names of required markings)
- `__access_grp1__`: `Vec<String>` (short names of groups, or `["__EMPTY__"]` if unrestricted by group)
- `__access_grp2__`: `Vec<String>` (short names of subgroups, or `["__EMPTY__"]` if unrestricted by subgroup)

A query for user $u = (L_u, R_u, G_{1u}, G_{2u})$ filters documents where:
```
__access_lvl__ <= L_u
AND NOT (__access_req__ contains any token outside R_u)
AND (__access_grp1__ contains "__EMPTY__" OR __access_grp1__ intersects G_1u)
AND (__access_grp2__ contains "__EMPTY__" OR __access_grp2__ intersects G_2u)
```

---

## 4. File Identification Pipeline

### 4.1 Single-Pass Streaming Digests & Entropy (`digests.rs`, `entropy.rs`)
Files are read once in `DEFAULT_BLOCKSIZE = 65536` (64 KiB) chunks (`get_digests_for_file_blocking`), simultaneously feeding:
1. **Cryptographic hashes:** `MD5` (32 hex), `SHA-1` (40 hex), `SHA-256` (64 hex).
2. **Fuzzy hashes** (unless `skip_fuzzy_hashes=true`):
   - **SSDEEP** (context-triggered piecewise hash via `ffuzzy` / `ssdeep::Generator` with `set_fixed_input_size(file_len)`).
   - **TLSH** (Trend Micro LSH via `tlsh2::TlshDefaultBuilder`; returns `None` for files < 50 bytes or low variance).
3. **Shannon Entropy (`BufferedCalculator`):** Exact 256-bucket `u64` byte frequency array:
   $$H = -\sum_{b=0}^{255,\, p(b)>0} p(b)\,\log_2 p(b) \in [0.0, 8.0]$$
   Normalized so `-0.0` becomes `0.0`. Partition entropy (`calculate_partition_entropy`) divides into `num_partitions = 50` blocks (floor `MIN_PARTITION_SIZE = 256` bytes).
4. **Header preview:** First $\min(64, \text{len})$ bytes captured as `hex` (lowercase hex) and `ascii` (`dotdump`: bytes in `0x20..=0x7E` kept, all others replaced by `'.'`).

### 4.2 Multi-Stage Type Resolution Waterfall (`identify/mod.rs` — Modern AL 4.8 Pipeline)

```
File on disk
  │
  ├─ 1. size == 0 ──────────────────────────────────────────────► "empty"
  │
  ├─ 2. libmagic (default.magic + /usr/share/file/magic.mgc)
  │     Flags: CONTINUE | RAW  (labels) and CONTINUE | RAW | MIME (mimes)
  │     Special-word promotion: "OLE 2 Compound Document : Microsoft Word Document",
  │                             "Lotus 1-2-3 WorKsheet" moved to labels[0].
  │     ├─ Priority 1: label starts with "custom: " ────────────► strip prefix & ", ..." suffix
  │     ├─ Priority 2: mime (or before ';') in TRUSTED_MIMES (148 entries) ─► mapped type
  │     ├─ Priority 3: label matches MAGIC_PATTERNS (103 case-insensitive regexes) ─► mapped type
  │     └─ Priority 4: still "unknown" & mime starts with "text/" ─► "text/plain"
  │
  ├─ 3. OLE CLSID Refinement (if type == "document/office/unknown")
  │     Find UTF-16LE "Root Entry" in first block; read 16-byte LE UUID at offset + 0x50.
  │     ├─ Non-zero UUID in OLE_CLSID_GUIDs (28 GUIDs) ─────────► word/excel/powerpoint/visio/msi/email/pdf/...
  │     └─ All-zero UUID & UTF-16LE "Details" within +0x100 ────► "quarantine/mcafee"
  │
  ├─ 4. Structural Format Refiners
  │     ├─ archive/zip | java/jar | document/office/unknown ────► zip_ident():
  │     │     META-INF/ + AndroidManifest.xml + classes.dex ────► "android/apk"
  │     │     Payload/*.app/Info.plist ─────────────────────────► "ios/ipa"
  │     │     META-INF/ OR (0 < tot < 2*(classes+jars)) ────────► "java/jar"
  │     │     (docProps/ | _rels/) & [Content_Types].xml:
  │     │       word/ → word | xl/ → excel | ppt/ → powerpoint |
  │     │       (.nuspec & .psmdcp) → archive/zip | else → office/unknown
  │     │     else ─────────────────────────────────────────────► "archive/zip"
  │     ├─ archive/cart ────────────────────────────────────────► cart_ident(): unpack CaRT header → metadata.al.type (or "corrupted/cart")
  │     ├─ executable/windows/dos ──────────────────────────────► dos_ident(): verify "MZ", seek e_lfanew (0x3C), verify "PE\0\0",
  │     │     Machine 0x014C (32) / 0x8664 (64), Characteristics & 0x2000 (dll) / 0x0002 (pe) ─► executable/windows/{pe|dll}{32|64}
  │     └─ uri ─────────────────────────────────────────────────► uri_ident(): YAML parse `uri` field → populate FileIdentity.uri_info → "uri/{scheme}"
  │
  ├─ 5. Unknown / Text Fallbacks (if type contains "unknown" OR type == "text/plain")
  │     ├─ CSV check (magic=="CSV text" or mime in text/csv, application/csv) via dialect sniffer ─► "text/csv"
  │     ├─ COFF check (mime=="application/x-coff" & magic starts with "Intel i386"|"Intel 80386") ─► "executable/linux/coff32"
  │     ├─ JSON check (type=="text/plain" & valid JSON parse) ──► "text/json"
  │     ├─ YARA scan (default.yara, 52 rules, FAST_MODE, 60s timeout, externals: mime, magic, type)
  │     │     Sort matches by meta.score descending; pick highest-scoring rule with meta.type
  │     ├─ Still unknown/text/plain & size >= 200: Google Magika ML MIME ─► TRUSTED_MIMES lookup
  │     └─ Last resort: untrusted_mimes(libmagic mime) else untrusted_mimes(magika mime)
  │           (application/javascript → code/javascript, application/x-powershell → code/ps1,
  │            text/x-java → code/java, text/html → code/html, text/x-c++ → code/c++, text/x-c → code/c)
  │
  └─ 6. Post-Classification Encryption / Container Inspection
        ├─ Office (word|excel|powerpoint|unknown): check OLE/OOXML encryption ─► "document/office/passwordprotected"
        └─ document/pdf: streaming 1 MiB block scan (23-byte overlap):
              /Encrypt (takes precedence) ──────────────────────► "document/pdf/passwordprotected"
              /Type/Catalog/Collection ─────────────────────────► "document/pdf/portfolio"
```

*(Note: In v4.0 Python, stage 5 used regex `STRONG_INDICATORS` (+15 each, shebang = +45) + `WEAK_INDICATORS` (+1 each) with `MINIMUM_GUESS_SCORE = 20` instead of YARA/Magika, and filtered final types through `constants.RECOGNIZED_TYPES`. AL 4.8 replaced regex language guessing with `default.yara` + hot-reloadable custom magic/patterns/mimes/yara via `CacheStore` + Redis `system.identify` channel.)*

### 4.3 Assemblyline File Type Taxonomy
All types follow `<category>/<subcategory>[/<detail>]`:
- **`executable/*`**: `windows/{pe32,pe64,dll32,dll64,pe,dos,com,coff,ia/{pe64,dll64},arm/{pe64,dll64}}`, `linux/{elf32,elf64,pie32,pie64,so32,so64,coff32,coff64,ia/coff64,misp/ecoff,a.out}`, `mach-o`, `web/wasm`, `android/oat`.
- **`document/*`**: `pdf`, `pdf/{passwordprotected,portfolio}`, `ps`, `epub`, `mobi`, `email`, `installer/windows`, `lotus/spreadsheet`, `office/{word,excel,powerpoint,rtf,ole,onenote,visio,mhtml,email,equation,hwp,package,paintbrush,passwordprotected,recoverystore,wordperfect,wordpro,unknown}`, `odt/{text,spreadsheet,presentation,graphics,formula,chart,web}`.
- **`archive/*`**: `zip`, `7-zip`, `rar`, `tar`, `gzip`, `bzip2`, `xz`, `lzma`, `zstd`, `zpaq`, `cabinet`, `chm`, `cpio`, `ar`, `ace`, `arc`, `arj`, `asar`, `cart`, `dmg`, `iso`, `lzh`, `lzip`, `mpq`, `nsis`, `squashfs`, `szdd`, `tnef`, `udf`, `uue`, `vhd`, `vmdk`, `xxe`, `zlib`, `audiovisual/flash`.
- **`code/*`**: `python`, `javascript`, `jscript`, `vbs`, `vbe`, `ps1`, `batch`, `shell`, `html`, `html/component`, `hta`, `xml`, `xml/msbuild`, `sgml`, `css`, `c`, `c++`, `h`, `csharp`, `java`, `jsp`, `php`, `perl`, `ruby`, `go`, `rust`, `lua`, `lisp`, `sql`, `markdown`, `wsf`, `wsc`, `autorun`, `applescript`, `applescript/compiled`, `a3x`, `au3`, `clickonce`, `ducky`, `gles`, `glsl`, `ida`, `idl`, `protobuf`, `xfa`, `pdfjs`, `animation/ccb`.
- **`text/*`**: `plain`, `json`, `csv`, `ini`, `calendar`, `rdp`, `troff`, `windows/registry`.
- **`image/*`**: `png`, `jpg`, `gif`, `bmp`, `tiff`, `webp`, `svg`, `icon`, `cursor`, `emf`, `wmf`, `tga`, `tim`.
- **`audio/*`, `video/*`, `audiovisual/*`**: `audio/{mp2,mp3,mp4,wav,ogg,s3m,midi,fsb,afs}`, `video/{mp4,avi,divx,quicktime,asf}`, `audiovisual/flash`.
- **`android/*`, `ios/*`, `java/*`, `application/*`**: `android/{apk,dex,resource,xml}`, `ios/ipa`, `java/{jar,class,manifest,signature,jbdiff}`, `application/{torrent,mozilla/extension,chrome/extension}`.
- **`network/*`, `shortcut/*`, `metadata/*`, `db/*`, `pgp/*`, `gpg/*`, `quarantine/*`, `resource/*`, `uri/*`, `assemblyline/*`, special**: `network/{tcpdump,tnef,sff}`, `shortcut/{windows,web}`, `metadata/{sysmon/evt,sysmon/xml,minidump,memorydump,iccprofile}`, `db/{sqlite,dbf,odt}`, `pgp/{pubkey,privkey,encrypted,message,symmetric}`, `gpg/symmetric`, `quarantine/{ahnlab,avast,avira,mcafee,windowsdefender}`, `resource/{pyc,mo,msvc,yara/v3,pickle/v2..v5,font/*,texture/*,map/warcraft3}`, `uri/{http,https,...}`, `assemblyline/ontology`, `certificate/rsa`, `corrupted/cart`, `empty`, `unknown`.

---

## 5. Heuristics, Scoring, Safelisting/Badlisting Math, & ATT&CK Rules

### 5.1 Heuristic Scoring Formula (`common/heuristics.py` & `common/heuristics.rs`)
Every heuristic emitted by a service is namespaced to `{service_name.to_uppercase()}.{local_heur_id}` and validated against the datastore `heuristic` collection (invalid IDs are dropped, not fatal).

1. **Raw Heuristic Score:**
   - **If `signatures` map `{sig_name: frequency}` is non-empty:**
     $$\text{score} = \sum_{(\text{sig},\, f) \in \text{signatures}} f \times \text{resolve\_score}(\text{sig})$$
     where score precedence is:
     `definition.signature_score_map[sig]` $\succ$ `service_heuristic.score_map[sig]` $\succ$ `definition.score`.
   - **Otherwise (no signatures):**
     $$\text{score} = \text{definition.score} \times \max(1, \text{frequency})$$
     *(Note: Rust uses `definition.score * srv.frequency` where `srv.frequency` defaults to `1`.)*
2. **Upper Cap:**
   If `definition.max_score` is set: $\text{score} = \min(\text{score}, \text{definition.max\_score})$.
3. **Signature Safelist Zeroization:**
   Each signature's `safe` flag is checked against cached datastore `safelist` entries matching `type:signature AND enabled:true` (refreshed every 300s).
   **Rule:** If `signatures` is non-empty AND **every** signature has `safe == true` (`all(s.safe)`), then `heuristic.score = 0`.
4. **Tag Safelist Zeroization (`tasking.rs` lines 1043–1048):**
   All section tags are filtered through `TagSafelister` (splitting into `tags` vs `safelisted_tags`).
   **Rule:** If `section.zeroize_on_tag_safe == true` AND `tags.is_empty()` AND `!safelisted_tags.is_empty()`, then `result.score -= heuristic.score` and `heuristic.score = 0`.
5. **Result, File, & Submission Aggregation:**
   - **Result score:** $\text{Result.result.score} = \sum_{s \in \text{sections}} s.\text{heuristic.score}$ (can be negative for safe verdicts, e.g., `-1000`).
   - **File score (in a submission):** $\text{FileScore}(h) = \sum_{r \in \text{results}(h)} r.\text{result.score}$.
   - **Submission `max_score`:** $\max_{h \in \text{submission files}} \text{FileScore}(h)$.
6. **Verdict Thresholds:**
   - In `datastore/helper.py` (`get_summary_from_keys`): `< 0` → `safe`, `0..299` → `info`, `300..999` → `suspicious`, `>= 1000` → `malicious`.
   - In `constants.py` (`PRIORITY_THRESHOLDS` for re-ingestion): `>= 100` → `high`, `>= 500` → `critical`.
   - Standard UI verdict scale: `< 0` safe, `0..99` non-malicious/info, `100..499` suspicious, `>= 500` malicious, `>= 1000` highly malicious.

### 5.2 ATT&CK Mapping & Automatic Attribution Tagging
During `Heuristic` resolution, each `attack_id` supplied by the service (or heuristic definition) is resolved through `attack_map.json` (embedded via `include_str!` in Rust):
1. **Revocation rewrite:** If `attack_id` exists in `revoke_map`, replace it with `revoke_map[attack_id]`.
2. **Technique lookup (`attack_map`):** Emits `Attack { attack_id, pattern: name, categories }`.
3. **Software lookup (`software_map`, S-IDs):**
   - Keeps the software ID as an `Attack { attack_id, pattern: name, categories: ["software"] }` (4.8).
   - If `software.type == "malware"` and `name` is non-empty, **auto-emits tag** `("attribution.implant", name.to_uppercase())`.
   - Expands every related technique in `software.attack_ids` (applying `revoke_map` fallback) into the section's `attack` list!
4. **Group lookup (`group_map`, G-IDs):**
   - Keeps the group ID as an `Attack { attack_id, pattern: name, categories: ["group"] }` (4.8).
   - If `name` is non-empty, **auto-emits tag** `("attribution.actor", name.to_uppercase())`.
5. Deduplicate and sort `attack_ids`. Unknown IDs are logged and ignored.

### 5.3 Safelist & Badlist Keying, Matching, & Merging Rules
- **Deterministic Document Key (`qhash`):**
  - `type == "tag"`: `sha256(f"{tag.type}: {tag.value}".encode("utf-8"))` (note the `": "` colon-space!).
  - `type == "signature"` (safelist only): `sha256(f"signature: {signature.name}".encode("utf-8"))`.
  - `type == "file"`: first non-empty hash in precedence order **`sha256` > `sha1` > `md5` > `tlsh` > `ssdeep`**.
- **Tag Safelister (`TagSafelister`):** Checks 3 layers in order: (1) datastore `safelist` (`type:tag AND enabled:true`, refreshed every 300s, lookup key `"{tag_type}__{tag_value}"`), (2) `tag_safelist.yml` exact string `match[tag_type]`, (3) `tag_safelist.yml` regexes compiled as **`^(?:{pattern})$`** (full-string anchored in Rust!).
- **Badlist Lookup (`BadlistClient`):**
  - Direct hash lookup: `badlist.get_if_exists(qhash)`.
  - Batch tag lookup (`exists_tags`): hashes every `(tag_type, tag_value)` via `sha256("{type}: {value}")` and queries in chunks of `CHUNK_SIZE = 1000`.
  - Fuzzy similarity: exact `hashes.tlsh:{tlsh}` and SSDEEP chunk fuzzy search `hashes.ssdeep:{middle_chunk}~` (extracts 2nd `:`-delimited field, escaping `/`).
- **Upsert Merge Rules (optimistic concurrency via ES `primary_term` / `sequence_number`):**
  - Reject if `new.type != old.type`.
  - Sources merged by `source.name` (reject if `old_src.type != new_src.type`; deduplicate `reason` list; user source must match `user.uname`; `external` source requires `UserRole::SignatureImport`).
  - Document `classification = fold(max_classification, all sources[].classification)`.
  - `expiry_ts`: if either is `None`, result is `None` (never expires); else `max(old, new)`.
  - `hashes`, `attribution` fields, and `file.name` are unioned and deduplicated.

---

## 6. Filestore Sharding, Datastore Architecture, & Gantry Rust Crate Design

### 6.1 Filestore Sharding & Transport Semantics
- **4-Level Hex Prefix Sharding (`normalize_srl_path`):**
  For any 64-character SHA-256 (without `'/'`):
  ```
  <sha256>  ──►  {s[0]}/{s[1]}/{s[2]}/{s[3]}/{sha256}
  Example:  cb3f7b19...  ──►  c/b/3/f/cb3f7b19...
  ```
  Produces $16^4 = 65,536$ leaf buckets to prevent directory inode bottlenecks on POSIX/object stores. Non-64-char keys (e.g., cache keys like `system_custom_yara`) or keys containing `'/'` are stored directly relative to `base` (with `safe_path::scoped_join` traversal protection).
- **Transports & Multi-Pool Semantics:** URL-configured (`file://`, `s3://`, `azure://`, `ftp://`, `ftps://`, `sftp://`, `http://` in Python). Rust `FileStore` supports `read_only=true` query param: writes (`put`, `upload`, `delete`) target writable transports only; reads (`exists`, `get`, `download`, `stream`) iterate all transports with fallback. `LocalTransport` attempts `tokio::fs::hard_link` first on `upload`/`download` for zero-copy I/O and falls back to copy; atomic writes in Python write to a random sibling temp file and rename.
- **CacheStore:** Wraps a dedicated cache `FileStore` + datastore `cached_file` TTL index, prefixing keys with `{component}_{cache_key}`.

### 6.2 Datastore Collections, Keys, & Index Mappings
| Collection | Doc ID / Key Format | Hot+Archive? | Access-Controlled? | In `assemblyline-rust` `Elastic`? |
|---|---|---|---|---|
| `submission` | `sid` (Base62 UUIDv4) | Yes | Yes | Yes |
| `file` | `sha256` (64-hex) | Yes | Yes | Yes |
| `result` | `{sha256}.{svc}.v{ver}.c{conf_key}` | Yes | Yes | Yes |
| `emptyresult` | `{sha256}.{svc}.v{ver}.c{conf_key}.e` | No | No | Yes |
| `error` | `{sha256}.{svc}.v{ver}.c{conf_key}.e{code}` | Yes | No | Yes |
| `filescore` | `{md5(hashed_params+sha256+services)}v0` | No | No | Yes |
| `service` | `{name}_{version}` | No | No | Yes |
| `service_delta` | `{name}` | No | No | Yes |
| `heuristic` | `{SERVICE_UPPER}.{local_id}` | No | Yes | Yes |
| `safelist` | `sha256` (or best hash / tag-hash / sig-hash) | No | Yes | Yes |
| `badlist` | `sha256` (or best hash / tag-hash) | No | Yes | Yes |
| `user` | `uname` | No | Yes (`USER=true`) | Yes |
| `apikey` | `{key_name}+{uname}` | No | No | Yes |
| `alert` | `alert_id` | Yes | Yes | **No** (model only) |
| `workflow` | `workflow_id` | No | Yes | **No** (model only) |
| `signature` | `{type}_{source}_{signature_id}` | No | Yes | **No** |
| `retrohunt` / `retrohunt_hit` | `key` | No | Yes | **No** (model only) |
| `submission_tree` / `submission_summary` | `{sid}_{short_c12n_stripped}` | No | Yes | **No** |
| `cached_file` | `{component}_{cache_key}` | No | No | **No** |
| `user_settings` / `user_favorites` / `user_avatar` | `uname` | No | No | **No** |

**`generate_conf_key(tool_ver, task, partial, force_ignore_cache)`:**
Hashes `"{tool_ver}_{sorted_service_config_json}_{submission_params_json}_{salt}"` with MD5, takes first 8 bytes as big-endian `u64`, and encodes in Base62. `submission_params_json` includes `deep_scan`, `ignore_filtering`, `max_files`, `min_classification`. `salt` is `"None"` normally, or a random `u128` when `ignore_cache || force_ignore_cache || partial` (preventing cache poisoning). Returns `"0"` when `task` is `None`.

**Search/Index Analyzers:**
- `__text__`: catch-all full-text field populated via `copy_to: "__text__"` from hashes, filenames, titles, bodies, tags, heuristics, ATT&CK IDs, messages, and metadata.
- `text_fuzzy`: pattern tokenizer on `\s*:\s*` (`lowercase: false`) for SSDEEP chunk search.
- `lowercase_normalizer`: applied to MD5/SHA-1/SHA-256 and lowercase tags.
- `ignore_above: 8191`: applied to all `keyword` fields.

---

### 6.3 Concrete Rust Crate Design Recommendations for Gantry

For **Gantry** (a standalone Rust + React rewrite requiring **zero** external Elasticsearch, Redis, Python/PyO3, libmagic, libyara, or ONNX dependencies to boot), structure the foundation into four focused workspace crates:

#### 1. `gantry-markings`
- **Base on:** `assemblyline-markings` design (`ClassificationConfig`, `ClassificationParser`, `ParsedClassification`, `NormalizeOptions`, `NameString`, `Errors`).
- **Keep verbatim:** The exact 4-part lattice math (`is_accessible`, `min`, `max`, `intersect_user_classification`, `build_user_classification`), 7-step formatter, `require_lvl`, `is_required_group`, `auto_select`, `skip_auto_select`, `require_group`, `limited_to_group`, `solitary_display_name`, multi-group short aliases, and TLP:CLEAR 2.0 default YAML.
- **Improvements over upstream:**
  - **Eliminate global `Mutex<ClassificationMode>`:** Pass `Arc<ClassificationParser>` explicitly (or via Axum state / `ClassificationContext`) instead of panicking on uninitialized global state during serialization! Keep `ExpandingClassification` as a pure data struct with explicit `::parse(str, &parser)` and `::access_parts()`.
  - Add `access_filter_sql(&self, user_c12n: &str)` and `access_filter_tantivy(&self, user_c12n: &str)` helpers directly on `ClassificationParser` so SQLite and Tantivy queries share one canonical enforcement rule.
  - Expose `get_parsed_definition_json()` matching the AL UI `/api/v4/help/classification_definition/` payload so the React classification picker works out of the box.

#### 2. `gantry-models`
- **Base on:** `assemblyline-models` (all 17 AL 4.8 models) **plus** the missing models (`Signature`, `UserSettings`, `UserFavorites`, `SubmissionSummary`, `SubmissionTree`, `CachedFile`, `OntologyRecord`, and API response envelope `ApiResponse<T>`).
- **Keep:**
  - Strong validated newtypes: `Sha256`, `Sha1`, `MD5`, `SSDeepHash`, `Sid` (Base62 `u128`), `Domain`, `Email`, `Uri`, `JA4`, `ServiceName`, `ServiceVersion`.
  - The static 216-entry `ALL_VALID_TAGS` table + `TagProcessor` validation pipeline (`load_tags_from_object` → `(FlatTags, dropped)`) and `Tagging` container — vastly cleaner and faster than 45 nested structs.
  - Exact JSON wire compatibility with Assemblyline v4.8 REST APIs (`BodyFormat`, `PromoteTo`, `ErrorTypes`, `UserRole` all 37 roles, `AclCategory`, `ResultKeyBuilder`, `generate_conf_key`).
- **Improvements over upstream:**
  - Drop `struct-metadata` / `ElasticMeta` coupling (or keep behind an optional feature) in favor of clean `serde` + optional `ts-rs` or OpenAPI (`utoipa`) derives so TypeScript types stay in sync with the React frontend.
  - Fix minor upstream quirks: align `ExtendedScanValues::Completed` (`"completed"` in AL Python/UI vs `"complete"` typo in `assemblyline-models/src/datastore/alert.rs:21`), and keep `ignore_recursion_prevention` with `#[serde(alias = "ignore_dynamic_recursion_prevention")]` for backward compatibility.
  - Embed `attack_map.json` + `HeuristicHandler` + `TagSafelister` in `gantry-models` (or a `heuristics` submodule) so both native Rust services and the server share identical scoring, zeroization, and ATT&CK expansion logic.

#### 3. `gantry-identify`
- **Goal:** Pure-Rust, zero-FFI, zero-Python replacement for `assemblyline-server/src/identify/` — fast, deterministic, single binary!
- **Streaming Digests (`digests.rs`):** Keep the exact single-pass 64 KiB streaming architecture using pure-Rust crates: `md-5`, `sha1`, `sha2`, `ffuzzy` (pure-Rust SSDEEP), `tlsh2` (pure-Rust TLSH), and our `BufferedCalculator` Shannon entropy + 64-byte hex/dotdump preview.
- **Pure-Rust Identification Pipeline (no `libmagic`, no `libyara` C, no `pyo3`, no `ort`):**
  1. **Magic byte & header matcher:** Pure-Rust signature matcher covering `default.magic` + standard binary/archive/image/document/media headers (`infer` crate + custom table for CaRT, PE/ELF/Mach-O/WASM, OLE2/CDFV2, PDF, RTF, OneNote, VBE, Flash, Android DEX/XML, SQLite, LNK, EVTX, Minidump, Pickle, NSIS, DMG, ASAR, UUE/XXE, `assemblyline/ontology`, `# Assemblyline URI file\n`).
  2. **Structural refiners (all pure Rust):**
     - `zip_ident` via `zip` crate (APK, IPA, JAR, Word/Excel/PowerPoint OOXML, NuPkg, ZIP).
     - `ole_clsid_ident` (scan for UTF-16LE `"Root Entry"` + `0x50` LE UUID against all 28 `OLE_CLSID_GUIDs` + McAfee `.bup` check) **AND** pure-Rust Office encryption check (parse OLE2 `EncryptedPackage` / `EncryptionInfo` streams via `cfb` crate + Word `FIB` `fEncrypted` bit + Excel `FILEPASS` record — completely eliminating `pyo3` + `msoffcrypto`!).
     - `dos_ident` (pure-Rust MZ/PE32/PE64/DLL32/DLL64/ARM64/IA64 header parser).
     - `elf_ident` & `macho_ident` (pure-Rust ELF 32/64 exe/PIE/SO & Mach-O header inspection).
     - `pdf_ident` (streaming 1 MiB + 23B overlap scan for `/Encrypt` and `/Type/Catalog/Collection`).
     - `cart_ident` (pure-Rust `cart_container` or small CaRT v1 header reader) and `uri_ident` (`serde_yaml` + `url`).
  3. **Text & Script Classifier:**
     - Valid JSON (`serde_json`), CSV dialect sniffer, XML/HTML/HTA/Email/Sysmon/Registry headers, shebangs (`#!/usr/bin/env ...`).
     - Pure-Rust compiled rule engine using `yara-x` (VirusTotal's pure-Rust YARA engine, supporting `default.yara` directly with zero C deps!) OR a fast `regex`/`aho-corasick` port of the 52 `default.yara` scoring rules (note: `yara-x` also powers Gantry's built-in `YaraScanner` service and Retrohunt!).

#### 4. `gantry-store`
- **Goal:** Unified standalone persistence crate replacing Elasticsearch + 3 Redis instances + multi-transport FileStore with an embedded, single-node-first architecture (while keeping clean traits for future distributed backends).
- **Trait-Based Storage Layers:**
  1. **`FileStore` trait + `LocalFileStore` (+ optional `S3FileStore`):**
     - Preserves exact 4-level SHA-256 sharding (`a/b/c/d/<sha256>`), `safe_path` traversal guards, hard-link optimization, atomic write-temp-then-rename (`tempfile::NamedTempFile::persist`), and streaming `AsyncRead` / `Bytes` APIs.
     - Dedicated `CacheStore` wrapper (`{component}_{cache_key}` + TTL row in `cached_files` table).
  2. **`MetadataStore` (SQLite via `sqlx` / `rusqlite` in WAL mode):**
     - Normalized primary tables for all 22 collections (`submissions`, `files`, `results`, `empty_results`, `errors`, `file_scores`, `alerts`, `workflows`, `services`, `service_deltas`, `heuristics`, `signatures`, `badlist`, `safelist`, `users`, `apikeys`, `user_settings`, `user_favorites`, `retrohunts`, `retrohunt_hits`, `cached_files`, `submission_cache`), storing canonical JSON document payload alongside indexed scalar columns (`id`, `classification`, `access_lvl`, `access_req`, `access_grp1`, `access_grp2`, `expiry_ts`, `created_ts`, `max_score`, `state`, `type`, `enabled`, `sha256`, `sid`, etc.) for sub-millisecond point lookups, transactional updates, optimistic versioning (`version` column replacing ES `primary_term`/`seq_no`), reference-counted `delete_submission_tree`, and expiry sweeps.
  3. **`SearchIndex` (Embedded `tantivy`):**
     - Replaces Elasticsearch Lucene queries, `__text__` full-text search, field-scoped queries (`file.sha256:...`, `result.score:>=500`, `al.domain:...`), SSDEEP `text_fuzzy` tokenizer, facets/aggregations, and classification row-level security filtering (`__access_lvl__`, `__access_req__`, `__access_grp1__`, `__access_grp2__`).
     - Supports Assemblyline Lucene query syntax directly via Tantivy's `QueryParser` + custom field mapping layer matching AL field names.
  4. **`RuntimeState` (In-process `tokio` + `dashmap` replacing `redis-objects`):**
     - Priority task queues (`BinaryHeap` + `tokio::sync::Notify`), pubsub event bus (`tokio::sync::broadcast` for live WebSocket submission updates, service/heuristic reloads, metrics), sliding-window `UserQuotaTracker`, and `ServiceStatus` table — all in-memory with zero external Redis required (and SQLite-backed durability for queued submissions across restarts).
