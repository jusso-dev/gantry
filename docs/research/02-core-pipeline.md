# Gantry Research 02 — Core Pipeline Specification (`assemblyline-core` & `assemblyline-server`)

> **Scope:** Exhaustive file-by-file and line-by-line analysis of `_upstream/assemblyline/assemblyline-core/assemblyline_core/` (37 Python files, 8,593 LOC), cross-checked against `_upstream/assemblyline-rust/assemblyline-server/src/` (12,134+ LOC across dispatcher, ingester, plumber, postprocessing, service_api, services, submit, archive, heuristics) and supporting model/helper definitions in `_upstream/assemblyline/assemblyline-base/` and `assemblyline-ui/`.
>
> **Goal:** Capture every invariant, edge case, formula, key schema, state transition, and concurrency pattern required to re-architect the entire Assemblyline core pipeline into **Gantry**'s standalone single-binary Rust Tokio runtime (`gantry-core`).

---

## 1. Complete File-by-File Inventory

### 1.1 Upstream Python `assemblyline-core` (`assemblyline_core/`)

| File Path | LOC | Component / Classes & Functions | Line-Level Mechanics |
|---|---:|---|---|
| `assemblyline_core/__init__.py` | 0 | Package marker | Empty. |
| `assemblyline_core/server_base.py` | 272 | `ServerBase`, `ServiceStage`, `CoreBase`, `ThreadedCoreBase`, `get_service_stage_hash` | `ServerBase` (L28–153): Runs workload on a worker thread so the main thread catches `SIGINT`/`SIGTERM`; installs a hard-exit daemon (`__stop`, L62–72) that calls `exit(1)` and then `ctypes.string_at(0)` segfault after `SHUTDOWN_SECONDS_LIMIT=10s`. Throttled heartbeat file `os.utime` (`HEARTBEAT_TIME_LIMIT=3s`, L125–153). `ServiceStage` (L159–169): `IntEnum` `Off=0`, `Update=1`, `Running=2`, `Paused=3` stored in Redis hash `service-stage` (`get_service_stage_hash`, L173–175). `CoreBase` (L178–214): Initializes datastore, volatile & persistent Redis clients, `CachedObject` `service_info`, and `is_service_running()`. `ThreadedCoreBase` (L216–272): Supervisor loop `maintain_threads()` (L246–272) polls every 2s, restarts crashed threads wrapped with `log_crashes()`, touches heartbeat file, joins all threads on `stopping` event. |
| `assemblyline_core/submission_client.py` | 169 | `SubmissionClient`, `SubmissionException`, `assert_valid_sha256` | Prepares & dispatches submissions (L48–169). `_ready_file()` (L138–169): runs `identify.fileinfo()`, rejects empty files, invokes `decode_file()` (e.g. CaRT unpacking) merging extracted metadata/classification, uploads to filestore, calls `datastore.save_or_freshen_file()`, unlinks temp extracted file in `finally`. `submit()` (L66–136): enforces `max_file_size` unless `ignore_size`, clears `runtime_excluded`, builds `Submission` ODM with `archive_ts`, `expiry_ts`, optional `verdict.malicious` hint when `ui.allow_malicious_hinting && params.malicious`, saves to datastore, pushes to `DispatchClient.dispatch_submission()`. |
| `assemblyline_core/ingester/__init__.py` | 1 | Re-exports | Exports `INGEST_QUEUE_NAME`, `drop_chance`. |
| `assemblyline_core/ingester/__main__.py` | 5 | CLI entrypoint | Runs `Ingester().serve_forever()`. |
| `assemblyline_core/ingester/constants.py` | 8 | Queue constants & `drop_chance()` | `COMPLETE_QUEUE_NAME = 'm-complete'`, `INGEST_QUEUE_NAME = 'm-ingest'`, `drop_chance(length, maximum) = tanh((length - maximum) / maximum * 2.0)`. |
| `assemblyline_core/ingester/ingester.py` | 904 | `IngestTask`, `Ingester`, `must_drop`, `should_resubmit`, `determine_resubmit_selected` | 5 supervised threads (L221–228): `Ingest` (`handle_ingest`, L230–287), `Submit` (`handle_submit`, L288–429), `Complete` (`handle_complete`, L430–453), `Retries` (`handle_retries`, L454–476), `Timeouts` (`handle_timeouts`, L477–520). Implements 2-tier `FileScore` cache (`check`, L623–660), priority/age decay (`ingest`, L536–621), probabilistic load-shedding (`drop`, L779–803), whitelist verdict caching (`is_whitelisted`, L813–834), atomic deduplication via `m-scanning-table` + `w-m-<scan_key>` `MultiQueue` (L363–371, L685–746), retry backoff (`_retry_delay=240s`, `_max_retries=10`, L845–863), extended-scan resubmission & alert emission (`finalize`, L864–904), and threshold-gated notification queues `nq-<name>` (`send_notification`, L748–772). |
| `assemblyline_core/dispatching/__init__.py` | 0 | Package marker | Empty. |
| `assemblyline_core/dispatching/__main__.py` | 5 | CLI entrypoint | Runs `Dispatcher().serve_forever()`. |
| `assemblyline_core/dispatching/schedules.py` | 114 | `Scheduler`, `SKIP_SERVICE_SETUP` | Builds stage-indexed schedule `List[Dict[str, Service]]` (L29–62). Expands categories recursively with cycle guard (`expand_categories`, L64–95; note subtle Python bug on L88 `seen_categories.update(name)` iterates characters instead of `add(name)`—fixed in Rust). Filters by `selected - excluded - runtime_excluded`, then matches `accepts` and `!rejects` regexes (`re.match`). Only loads services where `enabled && (stage == ServiceStage.Running || SKIP_SERVICE_SETUP)` (L109–114). |
| `assemblyline_core/dispatching/timeout.py` | 58 | `TimeoutItem`, `TimeoutTable` | Lazy-deletion min-heap (`PriorityQueue[TimeoutItem]`) paired with `event_data: Dict[KeyType, TimeoutItem]`. `set()` overwrites map pointer and appends new heap entry; `clear()` pops map entry; `timeouts()` pops expired or stale entries until head is both active and unexpired (L40–58). |
| `assemblyline_core/dispatching/client.py` | 270 | `DispatchClient`, `RetryRequestWork` | Edge interface used by UI, SubmissionClient, Plumber, and Service Server. `dispatch_submission()` (L82–95) pushes to `dispatch-submission-queue`. `request_work()` (L121–174) pops `service-queue-<svc>`, verifies dispatcher liveness (`is_dispatcher`, L71–80), atomically registers `dispatch-active-tasks` hash, pushes tuple to `dispatcher-start-events-<id>`. `service_finished()` (L176–216) pops running task, saves `emptyresult` or `result` (under distributed Redis `Lock("lock-<key>", 5)` keeping `max(expiry_ts)`), notifies watchers, pushes to `dispatcher-results-<id>`. `service_failed()` (L218–243) saves `FAIL_NONRECOVERABLE` errors + notifies watchers, pushes to `dispatcher-results-<id>`. `setup_watch_queue()` & `outstanding_services()` send `DispatcherCommandMessage` to `dispatcher-commands-<id>`. |
| `assemblyline_core/dispatching/dispatcher.py` | 1,310 | `Action`, `DispatchAction`, `ResultSummary`, `SubmissionTask`, `Dispatcher` | 8+N threads (L220–244): `Pull Submissions`, `Pull Service Start`, `Pull Service Result`, `Process Timeouts`, `Guard Work`, `Work Thief`, `Commands`, `Global Timeout Backstop`, plus `RESULT_THREADS` (default 2) `Service Update Worker` threads sharded by `sum(ord(c) for c in sid) % RESULT_THREADS` (L209–210) with `MAX_RESULT_BUFFER=64` semaphore backpressure. Implements stage-by-stage DAG dispatch (`dispatch_file`, L354–513), full submission convergence check (`check_submission`, L516–611), result ingestion & extracted file recursion (`process_service_result`, L818–934), service error handling & retry preemption (`process_service_error`, L945–950; `retry_error`, L694–726), container timeout kills (`timeout_service`, L1013–1042), work-stealing fault tolerance (`work_guard` L1044–1075, `work_thief` L1076–1109, `steal_work` L1110–1141), live watch queues (`setup_watch_queue` L1170–1189, `list_outstanding` L1192–1201), and 10-minute orphan/dead-task recovery (`timeout_backstop` L1203–1288, `recover_submission` L1290–1310). |
| `assemblyline_core/alerter/__init__.py` | 0 | Package marker | Empty. |
| `assemblyline_core/alerter/run_alerter.py` | 85 | `Alerter`, `ALERT_QUEUE_NAME`, `MAX_RETRIES` | Single-loop `ServerBase` popping `m-alert` (`timeout=1s`, L46–80). Invokes pluggable `forge.get_process_alert_message()`. On any exception, increments `alert['alert_retries']` and re-pushes to `m-alert` up to `MAX_RETRIES=10` (suppressing traceback noise for `'Submission not finalized'` race conditions, L70). |
| `assemblyline_core/alerter/processing.py` | 354 | `process_alert_message`, `get_summary`, `parse_submission_record`, `get_alert_update_parts`, `perform_alert_update`, `save_alert`, `generate_alert_id` | Loads completed submission (L51–61), computes summary via `datastore.get_summary_from_keys()` filtered by submitter classification (L64–127), maps attribution tags via `TAG_MAP` (`EXP`, `CFG`, `OB`, `IMP`, `TA`) and reclassifies specific AV strings via `AV_TO_BEAVIOR` into `file.behavior` (L24–40, L114–122). Caches computed alert parts per `sid` for 24h in `TimeExpiredCache` (L10–14, L249–301). Determines `extended_scan` (`completed` vs `incomplete`) by diffing parent vs child error prefixes (L148–160). On `psid` update, acquires Redis `Lock("alert-update-<id>", 5)`, preserves original `ts`, verifies `constant_alert_fields`, unions `AL_FIELDS` sets, saves, and publishes `AlertCreated`/`AlertUpdated` to `CommsQueue('alerts')` (L190–245). |
| `assemblyline_core/workflow/__init__.py` | 0 | Package marker | Empty. |
| `assemblyline_core/workflow/run_workflow.py` | 181 | `WorkflowManager` | Runs every 30s (`time.sleep(30)`, L175). Tracks `start_ts` initialized to `now/d-1d` (L21). Queries latest alert `reporting_ts >= start_ts`; if unchanged, skips. Otherwise builds ordered workflow list: synthetic `DEFAULT` (`NOT status:*` -> `TRIAGE`), then `status:MALICIOUS`, `status:NON-MALICIOUS`, `status:ASSESS`, then unlabeled workflows (`-status:["" TO *]`) (L71–91). Applies each via `datastore.alert.update_by_query()` with time-window `fq` and anti-overwrite exclusion filter `NOT (...)`, then increments `hit_count` and sets `last_seen` on non-default workflows (L106–170). |
| `assemblyline_core/expiry/__init__.py` | 0 | Package marker | Empty. |
| `assemblyline_core/expiry/run_expiry.py` | 194 | `ExpiryManager`, `EXPIRY_SIZE=10000` | Auto-discovers all datastore models with `expiry_ts` and `archive_ts` attributes (L38–42). `run_expiry_once()` (L59–135): pre-dates heartbeat by +5min per collection; builds `expiry_ts:[* TO now-delayH]` (or `/d` if `batch_delete`); if `delete_storage` and collection is `file` or `cached_file`, deletes backing blobs via `ThreadPoolExecutor(workers)` in sorted `(expiry_ts asc, id asc)` batches of up to 10,000 before `delete_by_query(max_docs=...)`. `run_archive_once()` (L137–172): when `datastore.ilm.enabled`, calls `collection.archive("archive_ts:[* TO now]")`. Tight-loops without sleeping if any collection hit `EXPIRY_SIZE` (L186–189). |
| `assemblyline_core/plumber/__init__.py` | 0 | Package marker | Empty. |
| `assemblyline_core/plumber/run_plumber.py` | 73 | `Plumber` | Polls every `delay=60s`. Enumerates all `service-queue-*` keys in Redis and compares against datastore `list_all_services()`. For any deleted, disabled, or non-`ServiceStage.Running` service, drains the queue non-blockingly via `dispatch_client.request_work('plumber', ...)` and reports `TASK PRE-EMPTED` (`FAIL_NONRECOVERABLE`) via `service_failed()` (L42–66). |
| `assemblyline_core/metrics/__init__.py` | 0 | Package marker | Empty. |
| `assemblyline_core/metrics/metrics_server.py` | 397 | `StatisticsAggregator`, `MetricsServer`, `HeartbeatManager`, `cleanup_metrics` | Three `ServerBase` daemons in one file. `StatisticsAggregator` (L53–115): computes heuristic & signature stats once daily via `APScheduler`. `MetricsServer` (L117–243): subscribes to pubsub `assemblyline_metrics`, sums counters (overwriting `NON_AGGREGATED=['scaler','scaler_status']`), flushes every 60s to ES `al_metrics_<type>[_ds]`, converting `.t`/`.c` timer pairs into average + `_count` and expanding dotted keys (`cleanup_metrics`). `HeartbeatManager` (L246–397): listens to `assemblyline_metrics`, maintains per-`(name, type, host)` rolling 60s window (`window_size = 60 / export_interval`, `ttl = export_interval * 2`), seeds all enabled services with zero counters, aggregates across hosts, and emits heartbeats via `HeartbeatFormatter` every `export_interval`. |
| `assemblyline_core/metrics/heartbeat_formatter.py` | 271 | `HeartbeatFormatter`, `get_working_and_idle` | Publishes typed heartbeat messages (`DispatcherMessage`, `IngestMessage`, `AlerterMessage`, `ExpiryMessage`, `ArchiveMessage`, `ScalerMessage`, `ScalerStatusMessage`, `ServiceMessage`) onto `CommsQueue('status')`. Computes live queue lengths, ingester `processing_chance = 1 - drop_chance(...)`, dispatcher per-instance inflight/queues, service busy/idle counts from `service-stasis-table`, and background-polled expiry backlog counts every `export_interval * 4` (L91–107). |
| `assemblyline_core/metrics/es_metrics.py` | 604 | `ESMetricsServer` | Polls input Elasticsearch every `10s` (`nodes.stats`, `cluster.stats`, `cluster.health`, `indices.stats`, `cat.indices`, `cat.shards`), computes per-second rates/latencies/GC/cgroup deltas against prior snapshot, bulk-indexes into `al_metrics_es_{cluster,nodes,indices}[_ds]`. |
| `assemblyline_core/metrics/helper.py` | 203 | `ilm_policy_exists`, `create_ilm_policy`, `ensure_indexes`, `with_retries` | Manages ES ILM policies (`hot`->`warm`->`cold`->optional `delete`), legacy index templates vs ES >=7.9 data stream component templates (`_ds`), and retry wrapper with linear backoff up to 10s for 409/429/503/connection errors. |
| `assemblyline_core/metrics/run_heartbeat_manager.py` | 8 | CLI entrypoint | Runs `HeartbeatManager().serve_forever()`. |
| `assemblyline_core/metrics/run_metrics_aggregator.py` | 8 | CLI entrypoint | Runs `MetricsServer().serve_forever()`. |
| `assemblyline_core/metrics/run_statistics_aggregator.py` | 8 | CLI entrypoint | Runs `StatisticsAggregator().serve_forever()`. |
| `assemblyline_core/scaler/__init__.py` | 0 | Package marker | Empty. |
| `assemblyline_core/scaler/run_scaler.py` | 7 | CLI entrypoint | Runs `ScalerServer().serve_forever()`. |
| `assemblyline_core/scaler/collection.py` | 58 | `Collection`, `Row` | Per-service host duty-cycle buffer (`ttl = 1.5 * period`). `read()` prunes expired hosts and returns `{instances, duty_cycle = sum(busy) / (instances * period)}`. |
| `assemblyline_core/scaler/scaler_server.py` | 675 | `Pool`, `ServiceProfile`, `ScalerServer` | 6 supervised threads (L307–315): `Log Container Events` (2s), `Process Timeouts` (blocks on `scaler-timeout-queue`, ThreadPool(10) killing timed-out containers), `Service Configuration Sync` (30s, manages `ServiceStage` `Off -> Update/Running` + dependencies + config-hash restarts), `Service Adjuster` (5s, 3-phase bin-packing: shrink first -> satisfy `min_instances` -> round-robin least-running scale-up within free CPU/RAM), `Import Metrics` (0.5s, reads `service-stasis-table` & batch `pq_length`, updates `ServiceProfile` pressure integrator), `Export Metrics` (exports `scaler_status` & `scaler` metrics). Disables a service after `MAXIMUM_SERVICE_ERRORS=5` errors within `ERROR_EXPIRY_TIME=3600s` (L531–553). |
| `assemblyline_core/scaler/controllers/__init__.py` | 2 | Re-exports | Exports `DockerController`, `KubernetesController`. |
| `assemblyline_core/scaler/controllers/interface.py` | 66 | `ControllerInterface`, `ServiceControlError` | Abstract orchestrator interface (`add_profile`, `cpu_info`, `memory_info`, `get_target`/`set_target`, `restart`, `stop_container`, `start_stateful_container`, `stop_containers`, `prepare_network`, `new_events`). |
| `assemblyline_core/scaler/controllers/docker_ctl.py` | 388 | `DockerController` | Standalone non-Swarm Docker backend. Creates per-service internal bridge `service-net-<name>` attached to `service-server`, optional `external` network when `allow_internet_access=True`, mounts read-only update dir at `/mount/updates/`, enforces `cpu_period=100000` / `cpu_quota` / `mem_limit`, accounts for host CPU/RAM reservations (`0.3` cores, `500` MB) and overallocation multipliers, prunes dead containers/volumes on scale changes. |
| `assemblyline_core/scaler/controllers/kubernetes_ctl.py` | 751 | `KubernetesController`, `TypelessWatch`, `parse_cpu`, `parse_memory`, `create_docker_auth_config` | Kubernetes backend using 4 watch threads (`_monitor_node_pool`, `_monitor_pods`, `_monitor_quotas`, `_monitor_deployments`) to compute free CPU/RAM from ResourceQuotas or node allocatable capacity (estimating unrestricted pods via median usage). Manages Deployments, PVCs, registry pull Secrets, and 3 `NetworkPolicy` objects per service (`allow-<svc>-to-dep`, `allow-dep-from-<svc>`, optional `allow-<svc>-outgoing`). |
| `assemblyline_core/updater/__init__.py` | 0 | Package marker | Empty. |
| `assemblyline_core/updater/helper.py` | 147 | `ContainerRegistry`, `DockerRegistry`, `HarborRegistry`, `get_latest_tag_for_service` | Queries DockerHub, Docker Registry v2, or Harbor v2 API for tags matching `{FRAMEWORK_VERSION}.{SYSTEM_VERSION}.\d+.{update_channel}\d+` and returns the highest semantic version tag. |
| `assemblyline_core/updater/url_update.py` | 176 | `url_update` | Standalone updater runner executed inside update containers. Reads `UPDATE_CONFIGURATION_PATH` YAML, performs HTTP `HEAD` (`Last-Modified`) and `GET` (`If-Modified-Since`) with optional basic auth/custom headers/CA cert, validates via `test_func`, compares SHA-256 against `previous_hash`, writes `response.yaml` with updated JSON hash map. |
| `assemblyline_core/updater/run_updater.py` | 821 | `DockerUpdateInterface`, `KubernetesUpdateInterface`, `ServiceUpdater`, `temporary_api_key` | Single-threaded `sched.scheduler` orchestrating 4 periodic tasks: `sync_services` (30s, transitions `ServiceStage.Update -> Running` once first update hash exists), `update_services` (60s, spawns per-service thread running `do_file_update` with ephemeral bcrypt API key for `update_service_account`, retains latest `UPDATE_FOLDER_LIMIT=5` timestamped folders, restarts service on hash change), `container_versions` (5m, populates Redis `service-tags`), `container_updates` (60s, consumes Redis `container-update` hash, launches `REGISTER_ONLY=true` container to register new service version and bumps `service_delta.version`). |

> **Note on `replay`, `vacuum`, `watchlist`, and `service_server` in the upstream checkout:**
> - **Not present in this `assemblyline-core` snapshot (v4.0/v4.1):** Standalone `replay/`, `vacuum/`, and `watchlist/` packages were added in later Assemblyline 4.x releases (4.2–4.5) or separate repositories. Specifically:
>   - **Watchlist / Watch Queue:** In `assemblyline-core`, live submission progress watching lives inside `dispatching/dispatcher.py` (`setup_watch_queue`, L1170–1189) and `dispatching/client.py` (`setup_watch_queue`, L245–270) via Redis `ExpiringSet('dispatch-watcher-list-<sid>')` and ephemeral `NamedQueue`s.
>   - **Service Server / Tasking:** The HTTP service-server protocol & tasking engine is implemented in full in `_upstream/assemblyline-rust/assemblyline-server/src/service_api/` (`helpers/tasking.rs`, `v1/task.rs`, `v1/service.rs`, `v1/file.rs`, `v1/safelist.rs`, `v1/badlist.rs`), while the service-side client lives in `_upstream/assemblyline/assemblyline-service-client/assemblyline_service_client/task_handler.py`.
>   - **Replay & Vacuum:** Covered in Section 5 based on Assemblyline 4.x architecture and how Gantry integrates their exact responsibilities natively.

### 1.2 Upstream Rust `assemblyline-server` Cross-Reference (`assemblyline-rust/assemblyline-server/src/`)

The newer Rust rewrite in `_upstream/assemblyline-rust/assemblyline-server/src/` targets Assemblyline 4.6–4.8 and introduces major concurrency and feature upgrades over the older Python `assemblyline-core` snapshot:

| Rust File | LOC | Key Upgrades & Invariants Over Python `assemblyline-core` |
|---|---:|---|
| `main.rs` | 485 | Single binary with Clap subcommands (`ingester`, `dispatcher`, `plumber`, `service-api`, `validate-classification`). Shared `Core` struct holds `running: Arc<Flag>`, `enabled: Arc<Flag>`, `Arc<Config>`, `Arc<ClassificationParser>`, `Arc<Elastic>`, 3 `RedisObjects` pools, `Arc<FileStore>`, `Arc<Identify>`, `ServiceHelper`. |
| `core_util.rs` & `core_dispatcher.rs` | 162 | Live component pause/resume via Redis pubsub `system.<component>.active` + hash `system["<component>.active"]`. Typed helpers for dispatcher instance directory and service queues. |
| `services.rs` | 654 | Event-driven `ServiceHelper`: subscribes to Redis `changes.services.*` + 10-minute full refresh fallback; `Arc<RwLock<ServiceInfo>>` with per-classification `access_cache`; compiled `RegexCache`; `build_schedule()` adds `rescan` union, classification access filtering, and `file_depth > 0` `Safelist` skip optimization unless `enforce_safelist_service || deep_scan || ignore_filtering`. Fixes Python's `seen_categories.update(name)` bug. |
| `submit.rs` | 366 | `SubmitManager`: enforces `max_dtl` cap on `params.ttl` (0 becomes `max_dtl` if `max_dtl > 0`), supports `submit_prepared()` and `submit_bundle()` (re-injecting pre-existing `file_infos`, `file_tree`, `results`, `errors` for rescan/replay). |
| `dispatcher/mod.rs` | 2,837 | **Per-submission actor model**: spawns a dedicated Tokio task (`submission_worker`) with its own `mpsc::UnboundedReceiver<DispatchAction>` per active `Sid`. Eliminates cross-submission lock contention. Adds: soft shutdown (`finalizing` flag + `dispatchers-directory-finalizing`), RAII `QuotaGuard`, `TemporaryFileData` (`Union`/`Overwrite`/local) + `monitored_keys` partial-result redispatch, `AncestoryEntry` chains, per-ancestor recursion prevention (`_forbidden_services` + `_parent_map` + `dynamic_recursion_bypass`), `filetype_override`, `bad-sid-hash` cancellation (`to_be_deleted`), `task_id` nonce validation on `Start`, 500ms `QUEUE_CHECK_INTERVAL` debounce, `trace_event!` instrumentation, and inline `postprocess_worker` invocation. |
| `dispatcher/http.rs` & `client.rs` | 710 | Direct mTLS/HTTPS RPC (`POST /start`, `/result`, `/error`, `GET /alive`) between `ServiceAPI`/`Plumber` and the owning `Dispatcher` instance (eliminating Redis round-trip bottlenecks for start/result), with `410 GONE` dead-dispatcher fast-fail and optimistic-concurrency `Version::Create` conflict retry (regenerating cache-busted key on collision). |
| `ingester/mod.rs` | 1,250 | Multi-worker async Tokio tasks (`INGESTER_INGEST_THREADS=2`, `COMPLETE_THREADS=2`, `SUBMIT_THREADS=8`). Adds in-memory zero-Redis-hop `queue_bypass: Mutex<VecDeque<oneshot::Sender<Box<IngestTask>>>>` between ingest and submitters (3/4 submitters pull Redis non-blocking then wait on `queue_bypass`, 1/4 block on Redis). Adds `always_create_submission` cloning on cache hit, 80% `max_inflight` gate before dropping in `submit_once`, `handle_missing` 2-round orphan detector (5m/15m), `async_submission_tracker` quota release, and `postprocess_worker.process_cachehit()`. |
| `postprocessing/mod.rs` | 486 | Replaces hardcoded ingester alert/resubmit logic with dynamic Lucene-like `SubmissionFilter` rules hot-reloaded via `system.postprocess` pubsub. Distinguishes `run_on_cache` (must pass `cache_safe` AST check—no tag/result fields) vs `run_on_completed`. Supports 4 actions: `raise_alert`, `archive_submission`, `resubmit` (with probabilistic `random_below`), and concurrent retrying `webhooks` (exponential backoff from 5ms to 60s). |
| `archive.rs` | 91 | `ArchiveManager`: verifies submission ran `archiver.minimum_required_services`; if yes pushes `("submission", sid, delete_after)` to `archive_queue`; if no auto-resubmits with union of services and `auto_archive=true`. |
| `plumber/mod.rs` | 591 | Expanded far beyond Python: (1) purges disabled/deleted/non-Running service queues, (2) per-service `watch_service` tasks enforce `service.max_queue_length` by popping **lowest-priority** tasks (`low_priority=true`) and failing them with `TASK PRE-EMPTED`, (3) reaps stale `nq-*` notification queues older than `notification_queue_max_age`, (4) cleans old Elasticsearch tasks, (5) strips deprecated `privileged: true` service flags, (6) migrates legacy embedded user API keys. |
| `service_api/helpers/tasking.rs` & `v1/task.rs` | 1,516 | Complete Service Server task lifecycle: `GET /api/v1/task/` loops on cache hits until miss or timeout, verifies target + all extracted/supplementary files exist in both datastore & filestore before returning cache hit, freshening expiries; `POST /api/v1/task/` verifies uploaded files (`missing_files` protocol), scores heuristics via `HeuristicHandler`, applies `TagSafelister` + `zeroize_on_tag_safe`, converts rejected tags/warnings into `extra_errors`, computes `result_key`, notifies dispatcher. |
| `common/heuristics.rs` | 289 | Authoritative heuristic scoring engine: validates `heur_id`, resolves revoked MITRE ATT&CK IDs + software/group auto-tags (`attribution.implant`, `attribution.actor`), computes signature or frequency scores capped by `definition.max_score`, zeroizes heuristic score if all triggered signatures are safelisted (background-refreshed every 300s). |

---

## 2. Ingester State Machine

The Ingester sits at the entry of the bulk/asynchronous submission pipeline (`m-ingest` -> `m-unique` -> `m-scanning-table` -> `Dispatcher` -> `m-complete`). Interactive UI submissions bypass `m-ingest` and go straight through `SubmissionClient`/`SubmitManager` -> `Dispatcher`, whereas bulk/API ingest traffic flows through the full deduplicating, load-shedding, caching state machine below.

### 2.1 High-Level State Diagram

```mermaid
stateDiagram-v2
    [*] --> Received: Pop m-ingest / retry
    Received --> Rejected: Invalid SHA256 or Size > max_file_size (without ignore_size/never_drop)
    Received --> MetadataSanitized: Strip metadata values > max_metadata_length;\nResolve submitter groups (1h cache)
    MetadataSanitized --> PriorityAssigned: Compute filescore scan_key;\nCheck 2-tier FileScore cache;\nAssign priority & age decay (/10 if expired)

    PriorityAssigned --> CacheHitFinalized: Fresh FileScore hit (not stale/expired)
    PriorityAssigned --> Dropped: Drop check fails (priority<=1 or tanh(len, sampling_at) or size==0)
    PriorityAssigned --> Whitelisted: Whitelist verdict hit (Python)
    PriorityAssigned --> QueuedUnique: Push to queue_bypass (Rust) or m-unique PriorityQueue

    QueuedUnique --> SubmitPopped: inflight < max_inflight;\nPop highest priority from m-unique / queue_bypass
    SubmitPopped --> Dropped: Re-check drop (Rust: only if inflight >= 80% max_inflight)
    SubmitPopped --> CacheHitFinalized: Re-check FileScore cache (miss -> hit while queued)
    SubmitPopped --> MergedDuplicate: Atomic HSETNX m-scanning-table[scan_key] == false;\nPush to MultiQueue w-m-<scan_key>
    SubmitPopped --> Scanning: Atomic HSETNX m-scanning-table[scan_key] == true;\nSubmit to Dispatcher & push m-timeout (+2d)

    Scanning --> RetryScheduled: Submit error (recoverable) & retries <= 10 & not expired;\nPop m-scanning-table; Push m-retry (+4m)
    Scanning --> DroppedError: CorruptedFileStore or retries > 10 or expired;\nDelete w-m-<scan_key>
    Scanning --> TimedOut: m-timeout fires (+2d);\nPop m-scanning-table & drain w-m-<scan_key>
    Scanning --> MissingRecovered: Rust handle_missing (not in dispatcher after 2 rounds);\nComplete if DB=completed else re-submit
    Scanning --> Completed: Pop m-complete from Dispatcher;\nPop m-scanning-table; Save FileScore (local+DB);\nFinalize primary + drain & finalize all w-m-<scan_key> dups

    RetryScheduled --> Received: m-retry due -> re-ingest
    CacheHitFinalized --> ExtendedResubmit: Post-processing / should_resubmit triggers extended scan
    Completed --> ExtendedResubmit: Post-processing / should_resubmit triggers extended scan
    ExtendedResubmit --> QueuedUnique: psid=sid, new sid, scan_key=None, selected|=resubmit
    CacheHitFinalized --> [*]: Notify nq-<queue> (if score >= threshold) & release async quota
    Completed --> [*]: Notify nq-<queue> & release async quota
    Dropped --> [*]: Notify drop + save/freshen stub file (24h TTL)
    Whitelisted --> [*]: Notify drop + cache sha256 whitelist reason
```

### 2.2 File Intake, Identification & Metadata Preparation

1. **File preparation (`submission_client.py:138-169`, `submit.rs:329-366`):**
   - `identify.fileinfo(local_path)` computes `md5`, `sha1`, `sha256`, `size`, `magic`, `mime`, `ssdeep`, `tlsh`, `type` (YARA + libmagic + custom heuristics).
   - Rejects empty files (`size == 0` -> `SubmissionException`).
   - Runs `decode_file()` (unwraps CaRT containers, returning `(extracted_path, inner_fileinfo, al_meta)`).
   - Merges CaRT `classification` via `Classification.max_classification(meta_c12n, original_c12n)` (validating legality) and flattens `al_meta` into `submission.metadata`.
   - Uploads blob to `filestore` under `sha256` and calls `datastore.save_or_freshen_file(sha256, fileinfo, expiry, classification)`.
   - Unlinks any temporary decoded file in `finally`.
2. **Ingest intake (`ingester.py:254-272, 536-569`; `ingester/mod.rs:654-700`):**
   - Publishes `SubmissionIngested` event to `CommsQueue('submissions')` (`traffic_queue`).
   - Validates all `files[i].sha256` are 64-char hex strings (enforced statically via `Sha256` newtype in Rust).
   - Removes any `submission.metadata[k]` whose serialized length exceeds `config.submission.max_metadata_length` (default `4096` bytes).
   - Rejects files where `file_size > config.submission.max_file_size` (default `100 MiB = 104,857,600`) unless `params.ignore_size || params.never_drop`.
   - Populates `params.groups` from `datastore.user.get(submitter)` (cached in-memory, flushed on the top of each UTC hour `now / 3600`). In Rust, filters user groups to those present in `params.classification`.

### 2.3 Filescore Cache Key (`scan_key`) & 2-Tier Cache Semantics

- **Key generation (`assemblyline/odm/models/submission.py:28-37, 73-95`):**
  - `_KEY_HASHED_FIELDS`: `classification`, `deep_scan`, `ignore_cache`, `ignore_dynamic_recursion_prevention`, `ignore_filtering`, `ignore_size`, `max_extracted`, `max_supplementary`.
  - Plus `service_spec` (sorted `(service, sorted(kv))`), `sha256`, and `services` (`params.services.selected`).
  - Formatted as `', '.join(f"{k}: {data[k]}" for k in sorted(data.keys()))`, hashed with MD5, and suffixed with `v0`: `<md5_hex>v0`.
  - Stamped lazily into `submission.scan_key` so retries and completion use the exact same key.
- **2-Tier Lookup (`ingester.py:623-660`, `ingester/mod.rs:977-1024`):**
  1. Check local in-memory `cache[scan_key]` (`cache_hit_local`).
  2. On miss, query `datastore.filescore.get(scan_key)` (`cache_hit` / `cache_miss`) and populate local cache.
  3. Evaluate age `delta = now - result.time` against error-sensitive thresholds (`config.py:388-391`):
     - **Expired** (`errors > 0`: `>= incomplete_expire_after_seconds` [3600s / 1h]; `errors == 0`: `>= expire_after` [15d]): evict from local cache AND delete from datastore; return `(None, None, None, key)`.
     - **Stale** (`errors > 0`: `>= incomplete_stale_after_seconds` [1800s / 30m]; `errors == 0`: `>= stale_after_seconds` [1d]): do **not** treat as cache hit, so file will be re-scanned, **but** in Python return `(None, None, result.score, key)` so previous score still informs priority assignment!
     - **Fresh**: return `(psid, sid, score, key)` -> triggers immediate `finalize()` (and in Rust, if `always_create_submission` is enabled, clones the cached `Submission` doc under `sid = task.ingest_id`, `psid = previous`, new metadata/classification/TTL/timestamps, and saves it).

### 2.4 Priority Assignment, Load-Shedding & Whitelist Checks

- **Priority buckets (`constants.py:48-74`):**
  - `low`: `(0, 100]`, `medium`: `(100, 200]`, `high`: `(200, 300]`, `critical`: `(300, 400]`, `user-low`: `(400, 500]`, `user-medium`: `(500, 1000]`, `user-high`: `(1000, 1500]`, `MAX_PRIORITY = 2000`.
  - If `priority < 0` (auto-priority in Python): default `medium (200)`; if prior `score` exists from cache/stale check, map via `PRIORITY_THRESHOLDS` (`>=500 -> critical`, `>=100 -> high`, else `low`); else if `is_low_priority(task)` -> `low`.
  - **Age decay:** If `priority > 0` and `(now - submission.time) >= expire_after`, reduce `priority = max(1, priority / 10)`.
- **Probabilistic Load Shedding (`constants.py:7-8`, `ingester.py:53-73, 779-803`, `ingester/mod.rs:871-903, 1238-1246`):**
  - Drop if `priority <= 1` (`_MIN_PRIORITY`), OR `file_size == 0`, OR `file_size > max_file_size && !ignore_size`.
  - Otherwise find priority level bucket `[low, high]` and `threshold = sampling_at[level]` (defaults: `low: 10M, medium: 2M, high: 1M, critical: 500k`), query `length = unique_queue.count(low, high)`, and drop with probability:
    $$P(\text{drop}) = \max\!\left(0,\; \tanh\!\left(\frac{\text{length} - \text{maximum}}{\text{maximum}} \times 2.0\right)\right)$$
    - `<= 1.0x`: 0%, `1.5x`: 76%, `2.0x`: 96%, `3.0x`: 99.9%.
  - **Override:** `params.never_drop == true` ALWAYS prevents dropping.
  - **Rust optimization (`ingester/mod.rs:443`):** During `submit_once`, `drop_task` is only re-evaluated when `scanning.length() >= 0.8 * max_inflight`.
  - **Drop side effects (`_notify_drop`):** Releases `async_submission_tracker` quota (Rust), sends notification with `failure = "Skipped"`, and calls `save_or_freshen_file(sha256, {sha256}, now + 86400s, classification)` so a minimal stub record exists for 24h.
- **Whitelist check (Python `ingester.py:813-834`):** Evaluates pluggable `get_whitelist_verdict(whitelist, task)` with an in-memory `whitelisted[sha256]` cache; on hit, drops with reason and increments `whitelisted`. (Disabled/replaced by safelist service & post-processing in Rust.)

### 2.5 Deduplication, Retry, Timeout & Missing-Submission Recovery

1. **In-flight deduplication (`ingester.py:363-371, 685-746`; `ingester/mod.rs:478-484, 799-869`):**
   - Capacity gate: submit workers pause `100ms` whenever `m-scanning-table.length() >= max_inflight` (default `500`).
   - Atomic claim: `scanning.add(scan_key, task)` (Redis `HSETNX`).
   - If `false`: another worker is already scanning the identical `(file, params)` -> push `task` onto `MultiQueue` `w-m-<scan_key>` and return.
   - On completion (`m-complete` message from Dispatcher):
     - Atomically `scanning.pop(scan_key)`. If `None`, log `"Submission completed twice"` and ignore.
     - Persist `FileScore` (`expiry_ts = now + cache_dtl` [default 2 days], `errors`, `psid`, `score`, `sid`, `time`) to both local cache and datastore.
     - Call `finalize()` on the primary task.
     - **Critical invariant (L737–744 / L848–866):** Drain the **entire** `w-m-<scan_key>` queue into an in-memory `Vec`/`list` **before** calling `finalize()` on any duplicate—because `finalize()` can trigger resubmission/re-pushing, which would cause an infinite loop if draining and finalizing were interleaved.
2. **Retry & Backoff (`ingester.py:390-420, 845-863`; `ingester/mod.rs:498-509, 1127-1144`):**
   - On `submit()` error: pop `scan_key` from `m-scanning-table`.
   - `CorruptedFileStoreException` is non-retryable (Python).
   - Otherwise increment `task.retries`. If `retries > 10` (`_MAX_RETRIES`) or `(now - task.ingest_time) >= expire_after`, delete `w-m-<scan_key>` and drop.
   - Else push onto `m-retry` sorted set scored by `now + 240s` (`_retry_delay`). `handle_retries` dequeues due items every 3s (in batches of 100) and re-ingests them.
3. **2-Day Timeout Watchdog (`ingester.py:477-520, 842`; `ingester/mod.rs:530-572, 1122`):**
   - Every submitted task pushes `scan_key` to `m-timeout` scored by `now + 2 days`.
   - When due, pops `m-scanning-table[scan_key]` and drains `w-m-<scan_key>`; if anything was still present, logs timeout error and increments `timed_out`.
4. **Rust `handle_missing` Reconciler (`ingester/mod.rs:584-642`):**
   - Solves lost Redis messages during container restarts/scaling.
   - Compares `m-scanning-table` against `dispatch-submission-queue` + every dispatcher's `dispatcher-tasks-assigned-to-*`.
   - For any task unknown to all dispatchers:
     - If `datastore.submission[sid].state == Completed`, immediately calls `self.completed(from_db)`.
     - Else uses a **two-round confirmation** (`last_round` set): if still missing on the next scan (sleeps 5m if suspects exist, 15m if clean), re-submits it to the dispatcher.

### 2.6 Extended Scan Resubmission, Post-Processing & Notifications

- **Python (`ingester.py:76-108, 864-904`):**
  - `resubmit_selected = determine_resubmit_selected(selected, resubmit_to)` returns `sorted(selected | resubmit_to)` if `resubmit_to` is not already a subset of `selected`.
  - `should_resubmit(score)`: `False` if `score < 0`; `True` if `score > 400`; otherwise probability:
    $$P(\text{resubmit}) = 10^{-(500 - \text{score})/100}$$
    (`400 -> 10%`, `300 -> 1%`, `200 -> 0.1%`, `100 -> 0.01%`, `0 -> 0.001%`).
  - If resubmitting: sets `task.extended_scan = 'submitted'`, `psid = None` for the initial alert/notification, then mutates `psid = sid`, `sid = None`, `scan_key = None`, `resubmit = []`, `selected = resubmit_selected` and pushes back into `m-unique`.
  - Alert check (`is_alert`): `params.generate_alert && score >= PRIORITY_THRESHOLDS['critical']` (500) -> pushes `task` to `m-alert`.
- **Rust Post-Processing Engine (`postprocessing/mod.rs`):**
  - Generalizes alerting, resubmission, archiving, and webhooks into dynamic YAML/Redis rules (`config_data["postprocess_actions"]`, hot-reloaded on pubsub `system.postprocess`).
  - Each `PostprocessAction` has a Lucene-like `filter` compiled into an AST (`SubmissionFilter`) and flags `run_on_cache` / `run_on_completed`.
  - **Cache-safety invariant (`L180-187`):** Rules enabled for `run_on_cache` MUST pass `operation.cache_safe().can_run()` (cannot reference tags or per-file results not available on a `FileScore` hit).
  - Matching rules union: `raise_alert` (gated by `params.generate_alert`), `archive_submission` (OR `params.auto_archive` -> `ArchiveManager`), `resubmit.additional_services` (gated by optional `random_below` using $10^{-(\text{shift}-\text{score})/100}$), and `webhooks` (concurrent HTTP calls with exponential backoff 5ms -> 60s up to `hook.retries`).
- **Notifications (`ingester.py:748-772`, `ingester/mod.rs:1065-1099`):**
  - If `submission.notification.queue` is set and `(threshold is None || score is None || score >= threshold)`, stamps `notify_time` (Rust) and pushes `IngestTask` onto Redis queue `nq-<queue>` (Rust scopes per submitter/queue via `core.notification_queue()`).

---

## 3. Dispatcher State Machine & DAG Scheduler

The Dispatcher orchestrates the multi-stage, recursive analysis DAG for every file in a submission from `state = 'submitted'` to `state = 'completed'`.

### 3.1 Stage Ordering & Service Selection (`schedules.py`, `services.rs:154-258`)

- **Canonical stage order (`config.py:683-689`):**
  ```
  FILTER (0) -> EXTRACT (1) -> CORE (2) -> SECONDARY (3) -> POST (4)
  ```
  Configurable via `config.services.stages`; any unknown stage in Rust falls back to the last stage (`stages.len() - 1`).
- **Schedule construction (`build_schedule(params, file_type, file_depth, runtime_excluded, submitter_c12n)`):**
  1. Start from all currently `enabled` services (Python also requires `ServiceStage.Running || SKIP_SERVICE_SETUP`).
  2. Filter by submitter classification accessibility (`classification.is_accessible(submitter_c12n, service.classification)` — cached per `user_c12n` in Rust `ServiceInfo.access_cache`).
  3. Expand category names recursively into service names with cycle detection (`expand_categories`).
  4. Compute candidate set:
     - `selected = all_enabled` if `params.services.selected` is empty, else `expand(params.services.selected)`.
     - Union `expand(params.services.rescan)` into `selected` (Rust).
     - **Safelist optimization (Rust `services.rs:188-193`):** If `config.services.safelist.enabled && !enforce_safelist_service && file_depth > 0 && !(deep_scan || ignore_filtering)`, remove `"Safelist"` from `selected` (extracted files skip the Safelist service when inline safelisting is active).
     - Subtract `expand(params.services.excluded)` and `expand(runtime_excluded)`.
  5. For each remaining service, match `file_type` against regexes (default `accepts = ".*"`, `rejects = "empty|metadata/.*"`):
     - `accepted = accepts.is_empty() || regex(accepts).is_match(file_type)`
     - `rejected = rejects.is_some_and(|r| !r.is_empty() && regex(r).is_match(file_type))`
     - If `accepted && !rejected`, insert into `schedule[stage_index(service.stage)]`.
- **Execution semantics:**
  - All services within the **same stage** run **concurrently** in parallel.
  - Stage $N+1$ for a given file does **not** begin until every service in stage $N$ for that file has either a `ResultSummary` or a `FAIL_NONRECOVERABLE` error.
  - **File drop (`drop_file == true`):** If any completed service in stage $N$ returns `drop_file = true` and `!submission.params.ignore_filtering`, all subsequent stages ($> N$) are **cleared** from `task.file_schedules[sha256]` (other services already in stage $N$ still finish).

### 3.2 Dispatcher Execution & Lifecycle State Machine

```mermaid
stateDiagram-v2
    [*] --> Assigned: Pop dispatch-submission-queue;\nHSETNX dispatch-active-submissions[sid] = instance_id;\nSave dispatcher-tasks-assigned-to-<id>[sid]
    Assigned --> ActiveWorker: Publish SubmissionStarted;\nInit root file (depth=0, ancestry=ROOT, initial_data);\nSpawn per-submission actor (Rust) / enqueue DispatchFile

    state ActiveWorker {
        [*] --> DispatchFile
        DispatchFile --> FileMissingError: File not in datastore -> drop file + FAIL_NONRECOVERABLE
        DispatchFile --> StageEvaluated: Build/load schedule;\nWalk stages, stop at first stage with unfinished services;\nClear remaining stages if any result.drop && !ignore_filtering
        StageEvaluated --> EnqueueServices: Outstanding services exist
        StageEvaluated --> FileComplete: No outstanding services;\nIf no global queued/running -> CheckSubmission

        EnqueueServices --> PreemptedError: attempts > 3 -> save TASK PRE-EMPTED error + notify watchers
        EnqueueServices --> WaitingService: Push ServiceTask to service-queue-<svc> (priority);\nRecord queue_keys[(sha, svc)]
        WaitingService --> RunningService: Receive Start (HTTP /start or start_queue);\nVerify task_id nonce; Set timeout (service.timeout + 5s)

        RunningService --> ServiceTimedOut: Timeout fires -> kill container via scaler-timeout-queue;\nEmit fail_recoverable metric; Re-dispatch file
        RunningService --> ResultProcessed: Receive ServiceResult (HTTP /result or result_queue)
        RunningService --> ErrorProcessed: Receive ServiceError (HTTP /error or result_queue)

        ErrorProcessed --> DispatchFile: If FAIL_NONRECOVERABLE record service_errors;\nElse append service_logs; Re-dispatch file
        ResultProcessed --> ExtractedQueued: For each extracted child:\nIf new_depth >= max_extraction_depth -> MAX DEPTH REACHED;\nElif active_files.len() > max_extracted -> MAX FILES REACHED;\nElse inherit temp_data/ancestry & enqueue DispatchFile(child)
        ResultProcessed --> PartialRedispatch: If monitored temp_data changed -> reset schedule & re-dispatch monitored services
        ResultProcessed --> DispatchFile: If no other running/queued service for sha256 -> advance stage

        FileComplete --> CheckSubmission
        CheckSubmission --> DispatchFile: pending_files (depth < max_extraction_depth) found
        CheckSubmission --> WaitingService: processing_files still queued/running
        CheckSubmission --> Finalized: All reachable files finished/dropped/errored
    }

    ActiveWorker --> Finalized: 20m SUBMISSION_TOTAL_TIMEOUT -> CheckSubmission converges
    Finalized --> [*]: Compute max_score = max(file_scores);\nSave Submission(state=completed, results, errors, file_count);\nPush completed_queue; Send Watch STOP;\nRun PostProcessing; Publish SubmissionCompleted;\nRelease QuotaGuard; Delete Redis tracking keys
```

### 3.3 Task Key Generation & Result Cache Lookups

Every service execution result and error is content-addressed by a deterministic key so identical `(file, service, version, tool_version, effective_config)` pairs are deduplicated and served from cache:

1. **Config hash (`assemblyline/common/caching.py:127-152`):**
   - Given `service_tool_version` and `task`:
     - `service_config = json.dumps(sorted(task.service_config.items()))` (effective params: service manifest defaults overlaid with `submission.params.service_spec[service_name]`).
     - `submission_params = json.dumps(sorted({"deep_scan": task.deep_scan, "max_files": task.max_files, "min_classification": task.min_classification.value}.items()))`.
     - `ignore_salt = get_random_id()` if `task.ignore_cache` else `None` (cache-busting!).
     - If all 4 inputs are `None`, returns `"0"`.
     - Otherwise: `partial_md5 = md5(str(f"{tool}_{cfg}_{sub}_{salt}".encode()).encode()).hexdigest()[:16]` -> converted to base62 string (`baseconv.base62.encode(int(partial_md5, 16))`).
2. **Result key (`result.py:90-112`):**
   ```
   <sha256>.<service_name_dots_to_underscores>.v<service_version_dots_to_underscores>.c<conf_key>[.e]
   ```
   - `.e` suffix is appended iff `result.is_empty()` (`extracted == [] && supplementary == [] && sections == [] && score == 0`). Empty results are stored in a lightweight `emptyresult` table containing only `{expiry_ts}` (TTL = `emptyresult_dtl` or `archive_ts`) to avoid bloating the main `result` index.
3. **Error key (`error.py:37-45`):**
   ```
   <sha256>.<service_name_dots_to_underscores>.v<service_version_dots_to_underscores>.c<conf_key>.e<ERROR_TYPE_INT>
   ```
   (Plus unique random salt for `extra_errors` in Rust via `build_unique_key`).
4. **Result cache lookup & integrity verification (`tasking.rs:582-726`):**
   - Executed by the Service Server (`TaskingClient::get_task`) **after** popping work from `service-queue-<svc>` and **before** handing the task to a worker container!
   - Skipped if `task.ignore_cache || service.disable_cache` (`cache_skipped` metric).
   - Looks up `result_key` in `datastore.result`:
     - **Hit:** Extends `result.expiry_ts = max(existing, now + task.ttl)`. Verifies target file exists in **both** `datastore.file` AND `filestore` (if missing -> emits `TASK PRE-EMPTED` unrecoverable error!). Concurrently verifies **every** `extracted` and `supplementary` file in the cached result exists in both datastore and filestore; if **any** child blob is missing, treats as a **cache miss** so the service re-extracts it! Otherwise freshens all referenced files' expiry & classification, calls `dispatch_client.service_finished()`, increments `cache_hit`, and loops to pull the next task for the worker.
     - **Miss:** Checks `emptyresult` for `<result_key>.e`; if found, synthesizes an empty `Result` via `create_empty_result_from_key()`, calls `service_finished()`, and loops. (Poisoned JSON records are auto-deleted and treated as miss.)
   - **Optimistic concurrency on save (`dispatcher/client.rs:103-125`):** Uses `Version::Create` when persisting new results (or the fetched `Version` on cache hit); on ES version conflict, regenerates `result_key` with `ignore_cache(true)` (random salt) and retries so two concurrent workers never silently overwrite each other's result.

### 3.4 Limits, Recursion, Ancestry, Recursion Prevention & Monitored Temporary Data

1. **Depth & Extracted File Limits (`dispatcher.py:864-924`, `dispatcher/mod.rs:2540-2615`):**
   - Root file has `depth = 0`. Extracted children get `new_depth = file_depth[parent] + 1` via `setdefault`/`or_insert` (preserving shallowest first-seen depth).
   - **Depth check:** `if new_depth < config.submission.max_extraction_depth` (default `6`, so valid depths are `0..=5`):
     - Skip if child already in `dropped_files` or `active_files`.
     - **Max extracted check:** `if active_files.len() > submission.params.max_extracted` (default `500` UI / `100` ingest): add to `dropped_files`, persist `Error(type='MAX FILES REACHED', status='FAIL_NONRECOVERABLE')` in `extra_errors`, notify watchers.
     - Otherwise insert into `active_files`, inherit `temporary_data` & `ancestry`, enqueue `DispatchFile(sid, child_sha)`.
   - **Exceeded depth (`new_depth >= depth_limit`):** Add to `dropped_files` (Rust), persist `Error(type='MAX DEPTH REACHED', status='FAIL_NONRECOVERABLE')` in `extra_errors`, notify watchers.
2. **Dynamic Recursion Prevention (Python vs. Rust):**
   - *Python (coarse):* If `!ignore_dynamic_recursion_prevention` and `service.category == "Dynamic Analysis"`, appends `service_name` to `submission.params.services.runtime_excluded` globally for the entire submission (L842–845).
   - *Rust (exact DAG-ancestor scoping, `dispatcher/mod.rs:476-526, 1810-1813, 1989-1993`):* Each service declares `service.recursion_prevention: Vec<ServiceName|Category>`. When dispatched on `sha256`, `task.forbid_for_children(sha256, prevented_svc)` records forbidden services on that node; `register_children` maintains `_parent_map[child] -> parents`. Before building a child's schedule, unless `ignore_recursion_prevention` or `child ∈ dynamic_recursion_bypass` (set by `extracted.allow_dynamic_recursion`), `find_recursion_excluded_services(child)` walks `all_ancestors(child)` and collects every ancestor's forbidden services. Works even under out-of-order replay!
3. **Ancestry Tracking (Rust `dispatcher/mod.rs:161-167, 1558-1562, 1969-1974, 2579-2598`):**
   - Maintains `file_ancestry[sha256]: Vec<Vec<AncestoryEntry>>` (all paths from `ROOT` to `sha256` with `{type, parent_relation, sha256}`). Injected into `temporary_submission_data` under key `"ancestry"` for services with `uses_temp_submission_data = true`.
4. **Shared Temporary Data & Partial Result Re-dispatch (Rust `dispatcher/mod.rs:171-180, 528-620, 668-759, 1943-1980, 2453-2462, 2513-2527`):**
   - `TemporaryFileData` supports three key semantics configured in `config.submission.temporary_keys`:
     - `Union`: submission-wide shared JSON array (deduplicated append across all files in submission, e.g. discovered archive `passwords`).
     - `Overwrite`: submission-wide shared scalar/object overwrite.
     - `None` (default): file-local copy inherited by children (`parent.child()`).
   - Values exceeding `max_temp_data_length` are discarded (estimated fast without serialization via `estimate_size()`).
   - **Monitored Keys (`service.monitored_keys`):** When a service runs, Dispatcher snapshots the values of its monitored keys into `MonitorTask`. If the service returns `result.partial = true` (e.g., Extract couldn't decrypt a ZIP yet) and later **any** service on **any** file updates a monitored key (e.g., another file yields a password into `passwords`), `temporary_data_changed()` resets that `(sha256, service)`'s partial result, attempts counter, and schedule, and immediately re-dispatches it! When a non-partial result arrives, `clear_monitoring_entry()` finalizes it.

### 3.5 Score Calculation (`common/heuristics.rs`, `tasking.rs:942-1048`, `dispatcher.py:569, 608`)

Scoring happens at three strictly layered levels:

1. **Section Heuristic Score (`heuristics.rs:195-288`):**
   - Look up `definition` in datastore `heuristics` by `<SERVICE_UPPER>.<heur_id>` (missing -> `InvalidHeuristicException`, heuristic dropped from section).
   - Validate & canonicalize `attack_ids` via `revoke_map`; expand software/group ATT&CK IDs into `attack` entries and auto-generate `attribution.implant` / `attribution.actor` tags.
   - Compute raw score:
     - If `srv.signatures` is non-empty:
       $$\text{score} = \sum_{(sig, freq)} \left(\text{def.signature\_score\_map}[sig] \;\Vert\; \text{srv.score\_map}[sig] \;\Vert\; \text{def.score}\right) \times freq$$
     - Else: $\text{score} = \text{def.score} \times \text{srv.frequency}$.
   - Cap by `definition.max_score` if configured: `score = min(score, max_score)`.
   - **Signature Safelist Zeroization (`heuristics.rs:151-168`):** Mark each signature `safe = true` if present in active safelist (`type:signature AND enabled:true`). If `signatures` is non-empty and **all** signatures are `safe`, set `heuristic.score = 0`.
2. **Result Score (`tasking.rs:942-1048`):**
   - Sum all section heuristic scores into `result.result.score`.
   - Run `TagSafelister.get_validated_tag_map(tags)` on every section, moving safelisted tags into `section.safelisted_tags`.
   - **Tag Safelist Zeroization (`L1043-1048`):** If `section.zeroize_on_tag_safe && tags.is_empty() && !safelisted_tags.is_empty()`, subtract `heuristic.score` from `result.result.score` and set `heuristic.score = 0`.
3. **File & Submission Score (`dispatcher.py:569, 608`; `dispatcher/mod.rs:2183, 2257`):**
   - Per-file score: $\text{file\_score}[\text{sha}] = \sum_{\text{svc}} \text{result}[\text{sha}, \text{svc}].\text{score}$ (across all completed non-error services for that file).
   - Submission score: $\text{max\_score} = \max_{\text{sha} \in \text{checked}} \text{file\_score}[\text{sha}]$ (or `0` if no results).

### 3.6 Error Handling, Timeouts & Fault Tolerance

- **Recoverable vs. Non-Recoverable (`dispatcher.py:458-461, 694-726, 945-950`; `dispatcher/mod.rs:1903-1908, 2389-2427, 2662-2675`):**
  - `FAIL_NONRECOVERABLE`: Saved to `datastore.error`, recorded in `task.service_errors[(sha, svc)] = error_key`, pushed as `FAIL` to watch queues, service considered terminal so next stage can proceed.
  - `FAIL_RECOVERABLE` (or service timeout): **Not** recorded in `service_errors`; logs appended to `task.service_logs` (Rust); `dispatch_file()` immediately re-enqueues the task.
  - **Max attempts = 3:** On the 4th attempt (`service_attempts[(sha, svc)] > 3`), Dispatcher synthesizes a `FAIL_NONRECOVERABLE` error of type `TASK PRE-EMPTED` (attaching accumulated `service_logs` in Rust), saves it, records `service_errors`, emits `fail_nonrecoverable=1` metric, and notifies watchers.
- **Service Timeouts:**
  - Started when `Start` arrives (`service.timeout + 5s` grace).
  - On expiry: removes from `running_services`, re-dispatches file, pushes `KillContainerCommand{service, container: worker_id}` to `scaler-timeout-queue`, and emits `fail_recoverable=1`.
- **Submission Total Timeout (`SUBMISSION_TOTAL_TIMEOUT = 20m`):**
  - Reset on every incoming result; if 20 minutes pass without progress, fires `Check(sid)` to inspect every file/stage and re-dispatch any stuck/dropped tasks.
- **Multi-Dispatcher Fault Tolerance:**
  - `work_guard` updates `dispatchers-directory[instance_id]` every `GUARD_TIMEOUT / 8 = 15s`; if elapsed gap exceeds `GUARD_TIMEOUT = 120s`, dispatcher self-terminates so it won't split-brain with a work thief.
  - `work_thief` checks every `30s`; if the oldest dispatcher heartbeat is `> 120s` stale, `steal_work()` pops each entry from `dispatcher-tasks-assigned-to-<dead>`, pops `dispatch-active-submissions[sid]`, and `unpop()`s (pushes to front of) `dispatch-submission-queue`.
  - `timeout_backstop` runs every `10m`: kills orphaned `dispatch-active-tasks` belonging to dead dispatchers, scans `state: submitted` submissions in datastore missing from `dispatch-active-submissions` (when queue < 500), and recovers submissions assigned to dead dispatchers via `conditional_remove`.

### 3.7 Finalization, Summary, File Tree & Live Progress Events

- **Submission Finalization (`dispatcher.py:628-693`, `dispatcher/mod.rs:2287-2386`):**
  - Writes `submission.{classification, error_count, errors, file_count, results, max_score, state='completed', times.completed}` to datastore.
  - Pushes completed `Submission` to `task.completed_queue` (e.g. `m-complete` for Ingester).
  - Pushes `WatchQueueMessage{status: STOP}` to every watcher in `dispatch-watcher-list-<sid>`, then deletes the watcher set.
  - Unless `to_be_deleted`: runs `postprocess_worker.process(submission, nested_tags, auto_archive)` (Rust) and publishes `SubmissionCompleted` to `CommsQueue('submissions')`.
  - Removes `sid` from `active_submissions`, `submissions_assignments`, and local `tasks`/`process_queues`; releases `QuotaGuard` (`UserQuotaTracker.end()`).
- **Summary Construction (`assemblyline/datastore/helper.py:738-862`):**
  - Filters out empty result keys (`.e`), `multiget`s remaining results and referenced `file` docs (tolerating `MultiKeyError` partial outputs).
  - Enforces classification accessibility (`is_accessible(user_c12n, section.c12n)` and `file.c12n`); sets `filtered = True` if anything hidden; tracks `max_classification`.
  - Categorizes section heuristics by score into 4 buckets: `< 0` (`safe`), `0..299` (`info`), `300..999` (`suspicious`), `>= 1000` (`malicious`).
  - Deduplicates `heuristics`, `attack_matrix`, `tags` (flattened), and `safelisted_tags` per `(id/type/value, result_key)`.
- **File Tree Construction (`assemblyline/datastore/helper.py:540-735`):**
  - Cached in `submission_tree` collection under key `<sid>` (or `<sid>_<normalized_c12n>`), validated by `_is_valid_tree(tree, num_files, max_score)`.
  - Loads all non-`.e` results to aggregate per-file `scores[sha256]` and parent->children extraction edges `files[sha256]`.
  - Recursively builds tree from `submission.files` up to `max_depth + 1`:
    - Prevents cycles via `parents_p` path check (`new_child not in parents_p`).
    - Deduplicates repeated subtrees across the submission via `tree_cache`: if a child SHA-256 was already expanded elsewhere in the tree, sets `truncated = True` instead of re-expanding (preventing exponential tree blowup in fork-bomb archives!).
    - Merges multiple filenames for the same SHA-256 into `name: List[str]`.
    - Only caches in `submission_tree` if `!partial` (`state == 'completed'` and no missing/forbidden files).
- **Live Progress Events (`dispatcher.py:1143-1201`, `client.py:245-270`, `dispatcher/mod.rs:1294-1338`):**
  - Client calls `setup_watch_queue(sid)` -> sends `CREATE_WATCH(sid, reply_queue)` to owning dispatcher's command queue.
  - Dispatcher creates ephemeral 30s TTL queue, immediately sends `{"status": "START"}`, adds queue to `dispatch-watcher-list-<sid>`, replays all existing `service_results` (`{"status": "OK", "cache_key": key}`) and `service_errors` (`{"status": "FAIL", "cache_key": key}`), or immediately sends `{"status": "STOP"}` if submission already finished.
  - As subsequent results/errors arrive, `DispatchClient` pushes `OK`/`FAIL` to all watchers; `_cleanup_submission` sends `STOP`.
  - `LIST_OUTSTANDING` returns `{service_name: queued_count + running_count}` via a one-shot reply queue.

---

## 4. Alerter & Workflow Engine

### 4.1 Alerter (`alerter/run_alerter.py`, `alerter/processing.py`)

- **Queue & Reliability (`run_alerter.py:46-80`):**
  - Pops tasks from persistent Redis `m-alert`.
  - Retries up to `MAX_RETRIES = 10` on failure (re-pushing to `m-alert`). Specifically tolerates transient `"Submission not finalized"` errors when an alert arrives slightly before ES indexes the completed submission.
- **Alert ID & Base Fields (`processing.py:130-135, 315-354`):**
  - `alert_id = alert_data['ingest_id'] or psid or sid` — critically, an extended-scan resubmission carries the **same** `ingest_id`, causing it to **update** the original alert in place!
  - Extracts optional `metadata.pop('type')` and `metadata.pop('ts')` overrides (falling back to `submission.params.type` and `submission.time`).
  - Sets `expiry_ts = now + config.core.alerter.alert_ttl` (default `90 days`) and `archive_ts = now + ilm.days_until_archive`.
- **Extended Metadata Extraction (`processing.py:64-127, 249-301`):**
  - Resolves `user_classification` from submitter's user record (default `UNRESTRICTED`).
  - Checks 24-hour in-memory `TimeExpiredCache` keyed by `sid` (avoids recomputing summaries when duplicate ingests share the same `sid`).
  - Calls `datastore.get_summary_from_keys(submission.results, user_classification)` and extracts:
    - **IOCs (`al.*`):** `av` (`av.virus_name`), `behavior` (`file.behavior`), `domain` (`static ∪ dynamic`), `domain_static`, `domain_dynamic`, `ip` (`static ∪ dynamic`), `ip_static`, `ip_dynamic`, `yara` (`file.rule.yara`), `attrib` (remapped via `TAG_MAP`: `attribution.exploit -> [EXP]`, `file.config`/`technique.config -> [CFG]`, `technique.obfuscation -> [OB]`, `attribution.family`/`attribution.implant -> [IMP]`, `attribution.actor -> [TA]`).
    - **AV-to-Behavior reclassification (`L34-40, 119-121`):** Specific non-malware AV strings (`Corrupted executable file`, `Encrypted container deleted[;]`, `Password-protected`, `Malformed container violation`) are moved from `av.virus_name` to `file.behavior`.
    - **Safelisted tags (`L105-106`):** Explicitly skipped from alert summaries.
    - **ATT&CK (`attack.*`):** `pattern` and `category` sets.
    - **Heuristics (`heuristic.name`):** All triggered heuristic names.
    - **File & Verdict:** Root file's `md5`, `sha1`, `sha256`, `size`, `type`, `name`; `verdict.{malicious, non_malicious}` copied from submission; `classification = max(submission.c12n, summary.c12n)`; `filtered = summary.filtered`.
    - **`extended_scan` status (`L147-160`):** When `psid` is present, compares `(sha256, service)` error key prefixes (`key[:key.rfind('.')]`) between parent submission `psid` and new submission `sid`. If `new_errors - parent_errors` is non-empty -> `'incomplete'`, else `'completed'`.
- **Create vs. Update & Locking (`processing.py:190-245`):**
  - If `psid` is set, calls `perform_alert_update()` under distributed Redis `Lock("alert-update-<alert_id>", 5)`:
    - Loads existing alert (`force_archive_access=True`); if missing (`KeyError`), falls back to creating a new alert.
    - Preserves original `alert['ts'] = old_alert['ts']`.
    - Asserts `constant_alert_fields` (`["alert_id", "file", "ts"]`) have not changed (`ValueError` otherwise).
    - Deep-merges alert and **set-unions** all 10 `AL_FIELDS` (`attrib`, `av`, `behavior`, `domain*`, `ip*`, `yara`) so no IOCs discovered in the initial scan are lost.
  - Publishes `AlertCreated` or `AlertUpdated` to `CommsQueue('alerts')`.
- **Alert Grouping & Visibility Delay (`assemblyline_ui/api/v4/alert.py:263-264, 288-390`):**
  - Alerts are hidden from default UI queries for `config.core.alerter.delay` (default `300s` / 5 minutes, bypassed with `no_delay`) to give extended scans and workflows time to settle before analysts triage them.
  - `/api/v4/alert/grouped/<field>/` (default `file.sha256`; allowed `filtering_group_fields = [file.name, status, priority]`, `non_filtering_group_fields = [file.md5, file.sha1, file.sha256]`) aggregates alerts by `<field>`, returning the newest representative alert per group + `group_count` + `hint_owner = true` if another alert with the same hash already has an `owner`.

### 4.2 Workflow Engine (`workflow/run_workflow.py`, `api/v4/workflow.py`)

- **Evaluation Loop (`run_workflow.py:21, 61-177`):**
  - Polls every `30s`, advancing a high-water mark `start_ts` (initialized to `now/d - 1d`, i.e., start of yesterday, to catch recent alerts on restart).
  - Fetches `end_ts = max(reporting_ts)` for `reporting_ts:[start_ts TO *]`. If `start_ts == end_ts`, skips the cycle.
- **Strict Precedence Order (`L71-91`):**
  1. Synthetic `DEFAULT` workflow: `query = "NOT status:*"` -> sets `status = "TRIAGE"`.
  2. Workflows with `status:MALICIOUS` (highest triage precedence).
  3. Workflows with `status:NON-MALICIOUS`.
  4. Workflows with `status:ASSESS`.
  5. Workflows with no status (`-status:["" TO *]`, i.e., label/priority-only workflows).
- **Non-Destructive Mutation & Anti-Clobber Filter (`L127-145`):**
  - Scoped to `reporting_ts:[start_ts TO end_ts]`.
  - Builds atomic update operations:
    - `labels`: `UPDATE_APPEND` each label; adds `label:"<lbl>"` to `fq_items`.
    - `priority`: `UPDATE_SET` priority; adds `priority:*` to `fq_items` (never overwrites an already-set priority).
    - `status`: `UPDATE_SET` status; adds `(status:MALICIOUS OR status:NON-MALICIOUS OR status:ASSESS)` to `fq_items` (allows transitioning out of `TRIAGE`, but **never** overwrites a decided `MALICIOUS`/`NON-MALICIOUS`/`ASSESS` status).
  - Appends exclusion filter `NOT (fq_item_1 AND fq_item_2 AND ...)`, ensuring idempotency and preserving earlier higher-precedence workflow or analyst decisions.
  - Executes `datastore.alert.update_by_query(workflow.query, operations, filters=fq)`.
  - On `count > 0` (and `workflow_id != "DEFAULT"`), increments `workflow.hit_count += count` and sets `workflow.last_seen = now_as_iso()`.
- **Retroactive Execution:**
  - In the upstream v4.0/4.1 snapshot, `WorkflowManager` only evaluates the sliding window `[start_ts, end_ts]` (starting from `now/d - 1d` on boot), while `PUT /api/v4/workflow/` and `POST /api/v4/workflow/<id>/` validate queries via `verify_query()` without automatically re-running across history; analysts apply retroactive label/priority/status/ownership mutations via `/api/v4/alert/{label,priority,status,ownership}/batch/?q=...`.
  - **In Gantry:** We should explicitly support **first-class retroactive workflow execution** (`POST /api/v1/workflows/{id}/run` with optional `since`/`until` range and `dry_run` preview) reusing the exact same non-destructive `WorkflowEvaluator` + `hit_count` tracking, while also supporting instant event-driven evaluation on alert creation/update (eliminating the 30s polling latency!).

---

## 5. Auxiliary Core Daemons & Mapping to Gantry's Single-Binary Tokio Runtime

| Upstream Daemon | Upstream Exact Responsibility | Upstream Dependencies | Mapping in Gantry (`gantry-core` Single Binary) |
|---|---|---|---|
| **Expiry** (`expiry/run_expiry.py`) | Periodically deletes documents past `expiry_ts - delay` across all expirable collections (batches of 10k), concurrently deletes backing blobs from `filestore`/`cachestore` before DB deletion, and optionally archives docs past `archive_ts`. | ES + S3/FileStore + Redis metrics | **`ExpiryTask` (Tokio background task):** Single async loop with configurable interval + `batch_delete` mode. Uses SQLite/Postgres `DELETE ... RETURNING` / indexed `expiry_ts <= $1 LIMIT 10000` + `futures::stream::buffer_unordered(workers)` to delete blobs from Gantry's `BlobStore` (`local`/`s3`) **only after** verifying zero remaining references (or deleting blob then DB row in exact upstream order). Tight-loops while batch hits limit. |
| **Metrics & Statistics** (`metrics/metrics_server.py`, `es_metrics.py`) | `MetricsServer` aggregates 60s pubsub counters + `.t`/`.c` timers into ES `al_metrics_*`; `ESMetricsServer` scrapes ES cluster/node/index stats every 10s; `StatisticsAggregator` computes daily signature & heuristic hit stats (`min`, `max`, `avg`, `count`, `first_hit`, `last_hit`). | Redis pubsub + separate Metrics ES cluster | **`MetricsRegistry` + `StatsAggregatorTask`:** Replace Redis pubsub + external ES metrics cluster with lock-free in-process atomics (`metrics` / `prometheus` crate) exposing `/metrics` (OpenMetrics) + lightweight ring-buffer/SQLite time-series table for the Gantry UI dashboard. `StatsAggregatorTask` runs daily SQL aggregation queries directly over results/heuristics/signatures. |
| **Heartbeat** (`metrics/heartbeat_formatter.py`, `metrics_server.py:HeartbeatManager`) | Aggregates 60s rolling-window counters across hosts every `export_interval` (5s), enriches with live queue depths, `processing_chance`, inflight counts, busy/idle worker counts, and expiry backlog; publishes to `CommsQueue('status')` for WebSocket UI push. | Redis pubsub + Redis hashes + ES queries | **`HeartbeatTask` (Tokio `interval(5s)`):** Reads live queue/actor metrics directly from in-process `Arc<PipelineMetrics>` & `ServiceRegistry` (zero network round-trips!), broadcasts strongly typed `SystemHeartbeat` events over a `tokio::sync::broadcast::Sender<SystemEvent>` directly to SSE/WebSocket UI clients. |
| **Scaler** (`scaler/scaler_server.py`, `docker_ctl.py`, `kubernetes_ctl.py`) | Manages `ServiceStage` (`Off -> Update -> Running`), starts/stops dependency containers, auto-scales service containers via pressure integrator ($\Delta p = \Delta t \sqrt{\text{backlog}/B} \pm \text{duty\_cycle} - \text{leak}$), enforces CPU/RAM budgets, kills timed-out containers from `scaler-timeout-queue`, disables services after 5 errors/hr. | Docker socket / K8s API + Redis `service-stasis-table` & `scaler-timeout-queue` | **`Orchestrator` trait + `ScalerTask`:** Pluggable `ServiceRuntime` trait with `InProcessRuntime` (native Rust analyzers!), `DockerRuntime` (via `bollard`), and optional `KubernetesRuntime` (`kube-rs`). Same pressure-based autoscaler runs as an optional Tokio task when external container services are enabled; native Rust services scale effortlessly via Tokio `Semaphore` worker pools with zero container overhead. |
| **Updater** (`updater/run_updater.py`, `helper.py`, `url_update.py`) | Polls container registries (DockerHub/Registry v2/Harbor) for new service image tags every 5m, runs `REGISTER_ONLY` updates, and executes scheduled signature/rule update jobs (`url_update` HTTP `HEAD`/`If-Modified-Since` + SHA-256 diff, retains last 5 timestamped dirs, restarts service on change). | Docker/K8s + Redis hashes + shared PVC/volume + ephemeral API keys | **`UpdaterTask` (Tokio scheduler):** Built-in native Rust `reqwest` fetcher (`url_update` natively in-process—no container spawn needed for YARA/ClamAV/rule feeds!) with `ETag`/`If-Modified-Since`/SHA-256 verification, atomic directory swap keeping last 5 versions, hot-reloading native analyzers via `watch` channel or restarting container services via `ServiceRuntime`. Optional OCI registry tag polling via `oci-distribution`. |
| **Plumber** (`plumber/run_plumber.py`, Rust `plumber/mod.rs`) | Reaps tasks from disabled/deleted/non-Running service queues (`TASK PRE-EMPTED`), enforces `service.max_queue_length` by preempting **lowest-priority** tasks, deletes abandoned `nq-*` notification queues past `notification_queue_max_age`, cleans stale ES tasks. | Redis + ES + `DispatchClient` | **`PlumberTask` (event-driven + 60s sweep):** Subscribes to `ServiceRegistry` change broadcast; immediately drains & preempts tasks for any disabled/removed service channel. Enforces `max_queue_length` inline on enqueue or via low-priority eviction on the in-memory/durable `PriorityQueue`. Cleans expired notification queue rows via periodic SQL DELETE. |
| **Vacuum** *(AL 4.x ecosystem)* | In Assemblyline 4.x, `assemblyline-core/vacuum` (`assemblyline-vacuum`) is a high-volume edge ingestion daemon that continuously watches an object-store/S3/directory dropbox ("vacuum" bucket), reads file metadata + blobs, applies allow/block/safelist filters, and streams submissions into the Ingester (`m-ingest`) while cleaning processed objects. | S3/MinIO + Redis `m-ingest` | **`VacuumTask` (optional Tokio watcher):** Watches configured local directories (`notify` crate) or S3 prefixes, streams files directly into `IngesterHandle::ingest()` (bypassing HTTP overhead), with optional delete-after-ingest and dead-letter quarantine. |
| **Replay** *(AL 4.x ecosystem)* | In Assemblyline 4.x, `assemblyline-core/replay` (`creator` + `loader`) exports completed submissions/alerts/bundles from an air-gapped or high-side cluster (`replay_creator` querying `metadata.replay` / alerts / submissions into CaRT/tar bundles) and imports/re-submits them on a target cluster (`replay_loader` using `submit_bundle`). | ES + FileStore + bundle dir/S3 | **`BundleService` + optional `ReplayTask`:** Clean export/import of `.gantry.bundle` (compressed JSON manifest + content-addressed blobs) supporting both one-shot CLI/API export-import and continuous directory/S3 replay sync, feeding directly into `SubmitManager::submit_bundle()` to preserve existing results/file tree and run `rescan` services. |

---

## 6. Rust Trait & State-Machine Architecture for `gantry-core`

In upstream Assemblyline, the core pipeline requires **3 Redis instances** (volatile, persistent, metrics), **Elasticsearch**, **12+ separate OS processes/containers**, and complex distributed lock/work-stealing protocols (`work_guard`, `work_thief`, `timeout_backstop`, `handle_missing`) primarily to cope with multi-process state fragmentation.

In **Gantry**, collapsing the core pipeline into a **single Tokio binary** (`gantry-core`) eliminates 90% of distributed-systems failure modes while preserving 100% of Assemblyline's semantic guarantees and keeping a clean seam for external container services (via Assemblyline v4 Service API compatibility) alongside native Rust services.

### 6.1 Crate & Module Layout

```text
crates/gantry-core/src/
├── lib.rs
├── config.rs             // Strongly-typed PipelineConfig (stages, limits, thresholds, TTLs)
├── traits.rs             // Core storage, blob, queue, runtime, and analyzer traits
├── keys.rs               // Deterministic filescore_key, result_key, error_key, conf_key
├── scoring.rs            // HeuristicHandler, TagSafelister, ATT&CK expansion, score math
├── submit.rs             // SubmitManager (identify, CaRT decode, blob upload, bundle submit)
├── ingester/
│   ├── mod.rs            // Ingester actor + multi-worker submit pool + tanh load-shedder
│   ├── cache.rs          // 2-tier FileScore cache (moka/DashMap + Store) w/ stale vs expired
│   └── dedup.rs          // In-flight scan_key registry & duplicate waiter fan-out
├── dispatcher/
│   ├── mod.rs            // Dispatcher coordinator + active submission table + graceful drain
│   ├── actor.rs          // Per-submission SubmissionActor (owns SubmissionTask exclusively!)
│   ├── scheduler.rs      // Stage DAG scheduler (FILTER->EXTRACT->CORE->SECONDARY->POST)
│   ├── temp_data.rs      // TemporaryFileData (Union/Overwrite/Local) + MonitorTask redispatch
│   └── tree.rs           // Submission summary & cycle/truncation-safe file tree builder
├── service_bus/
│   ├── mod.rs            // Unified ServiceBroker: in-process PriorityQueues + ALv4 Service API
│   ├── tasking.rs        // Result cache check, blob freshening, heuristic/tag post-processing
│   └── registry.rs       // Live ServiceRegistry (ArcSwap<HashMap> + broadcast changes)
├── postprocess/
│   ├── mod.rs            // ActionWorker (cache-safe vs completed rules, archive, resubmit, webhooks)
│   └── filter.rs         // Lucene-subset query parser & AST evaluator (shared w/ Workflows)
├── alerter/
│   ├── mod.rs            // AlertEngine (IOC extraction, TAG_MAP, AV_TO_BEAVIOR, atomic merge)
│   └── workflow.rs       // Event-driven + retroactive WorkflowEngine (strict status precedence)
└── daemons/
    ├── expiry.rs         // Batched expiry + reference-safe blob deletion
    ├── plumber.rs        // Disabled-service queue drain + max_queue_length low-prio eviction
    ├── scaler.rs         // Optional pressure-based container autoscaler (Docker/K8s)
    ├── updater.rs        // Native signature/rule fetcher + OCI tag checker
    ├── heartbeat.rs      // 5s SystemHeartbeat broadcaster + OpenMetrics exporter
    └── vacuum.rs         // Optional dropbox folder/S3 watcher + bundle replay
```

### 6.2 Core Trait Abstractions (`traits.rs`)

```rust
use async_trait::async_trait;
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::broadcast;

/// Content-addressed binary storage (local FS, S3, or in-memory for tests).
#[async_trait]
pub trait BlobStore: Send + Sync + 'static {
    async fn put_if_absent(&self, sha256: &Sha256, bytes: bytes::Bytes) -> Result<()>;
    async fn get(&self, sha256: &Sha256) -> Result<Option<bytes::Bytes>>;
    async fn exists(&self, sha256: &Sha256) -> Result<bool>;
    async fn delete(&self, sha256: &Sha256) -> Result<()>;
}

/// Durable metadata & document store (SQLite for single-node, PostgreSQL for scale).
#[async_trait]
pub trait MetadataStore: Send + Sync + 'static {
    // Submissions & Files
    async fn save_submission(&self, sub: &Submission) -> Result<()>;
    async fn get_submission(&self, sid: Sid) -> Result<Option<Submission>>;
    async fn list_incomplete_submissions(&self) -> Result<Vec<Submission>>; // crash recovery on boot
    async fn save_or_freshen_file(&self, file: &FileRecord) -> Result<()>;
    async fn get_file(&self, sha256: &Sha256) -> Result<Option<FileRecord>>;
    async fn get_files_batch(&self, hashes: &[Sha256]) -> Result<HashMap<Sha256, FileRecord>>;

    // Results & Errors (optimistic concurrency via create_only flag)
    async fn save_result_if_absent(&self, key: &str, result: &AnalysisResult) -> Result<SaveOutcome>;
    async fn freshen_result_expiry(&self, key: &str, expiry_ts: Option<DateTime<Utc>>) -> Result<()>;
    async fn get_result(&self, key: &str) -> Result<Option<AnalysisResult>>;
    async fn save_empty_result(&self, key: &str, expiry_ts: DateTime<Utc>) -> Result<()>;
    async fn has_empty_result(&self, key: &str) -> Result<bool>;
    async fn save_error(&self, key: &str, error: &ServiceErrorRecord) -> Result<()>;

    // FileScore cache (Ingester)
    async fn get_filescore(&self, scan_key: &str) -> Result<Option<FileScore>>;
    async fn save_filescore(&self, scan_key: &str, fs: &FileScore) -> Result<()>;
    async fn delete_filescore(&self, scan_key: &str) -> Result<()>;

    // Services, Heuristics, Safelist, Alerts, Workflows
    async fn list_services(&self) -> Result<Vec<ServiceManifest>>;
    async fn list_heuristics(&self) -> Result<Vec<HeuristicDef>>;
    async fn list_safelist_signatures(&self) -> Result<HashSet<String>>;
    async fn upsert_alert(&self, alert: &Alert, merge_if_exists: bool) -> Result<AlertOutcome>;
    async fn list_workflows(&self) -> Result<Vec<Workflow>>;
    async fn apply_workflow_atomic(&self, wf: &Workflow, window: TimeWindow) -> Result<u64>;

    // Expiry
    async fn delete_expired_batch(&self, collection: Collection, before: DateTime<Utc>, limit: usize) -> Result<Vec<String>>;
}

/// Native in-process Rust analyzer (zero HTTP/container overhead).
#[async_trait]
pub trait NativeService: Send + Sync + 'static {
    fn manifest(&self) -> &ServiceManifest;
    fn tool_version(&self) -> Option<String> { None }
    async fn execute(&self, ctx: &ServiceContext, task: &ServiceTask) -> Result<RawServiceOutput>;
}

/// Optional container orchestrator for legacy Assemblyline v4 Docker/K8s services.
#[async_trait]
pub trait ContainerRuntime: Send + Sync + 'static {
    async fn set_replicas(&self, service: &ServiceName, replicas: u32) -> Result<()>;
    async fn kill_worker(&self, service: &ServiceName, worker_id: &str) -> Result<()>;
    async fn cluster_capacity(&self) -> Result<ClusterCapacity>;
}
```

### 6.3 Concurrency Patterns & Invariants for `gantry-core`

Adopting the strongest patterns from `assemblyline-rust/assemblyline-server` while removing Redis/ES friction:

1. **Per-Submission Actor Isolation (`dispatcher/actor.rs`):**
   - Each active submission runs in its own `tokio::spawn` actor owning `SubmissionTask` exclusively (zero mutexes on hot path!).
   - The `Dispatcher` holds only `active: DashMap<Sid, mpsc::UnboundedSender<DispatchAction>>` plus a `Semaphore` bounded to `config.dispatcher.max_inflight` (replacing `submissions_assignments.length()` polling!).
   - Every `SubmissionActor` runs a single `tokio::select!` loop over:
     - `internal_queue` (drained first for synchronous stage progression & recursion),
     - `inbox.recv()` (`Start`, `Result`, `Error`, `Cancel`, `WatchSubscribe`, `ListOutstanding`),
     - `service_deadlines` (`tokio_util::time::DelayQueue<(Sha256, ServiceName, u64)>` — replaces O(N) polling every 1s with O(log N) exact timer wheel!),
     - `submission_idle_timer` (20-minute `Sleep` reset on every result -> triggers `check_submission()`).
2. **Stale-Task & Race Immunity (`task_id: u64` Nonce):**
   - Every dispatched `ServiceTask` carries a random `u64` `task_id`.
   - `Start(task_id)` verifies `queue_keys[(sha, svc)].task_id == task_id`; mismatched or already-finished tasks are rejected immediately (`400`/`410`), preventing zombie workers from clobbering retried attempts.
3. **Crash Recovery Without Work-Stealing Complexity:**
   - Because Gantry is a single binary backed by ACID SQLite/Postgres, `work_guard`, `work_thief`, and `timeout_backstop` collapse into **one startup routine**: on boot, `Dispatcher::recover_incomplete()` queries `SELECT * FROM submissions WHERE state = 'submitted'`, reloads any already-saved results/errors for each `sid`, and spawns their `SubmissionActor`s cleanly.
4. **Zero-Hop In-Process Service Queues + ALv4 External Service Parity:**
   - Each service has an in-memory priority queue (`BinaryHeap` / `BTreeMap<(Reverse<i32>, u64), ServiceTask>` wrapped in a `tokio::sync::Notify`) supporting both:
     - `pop_highest()` for workers (native Tokio worker tasks OR external ALv4 HTTP `GET /api/v1/task/` long-pollers),
     - `pop_lowest()` for `Plumber` when `len > service.max_queue_length`,
     - `remove(queue_key)` for clean cancellation and graceful shutdown.
   - Native Rust analyzers run directly off the same `TaskingClient` cache-check -> execute -> heuristic-score -> safelist -> `dispatch.service_finished()` pipeline as external Docker/K8s services, guaranteeing identical caching, scoring, and UI rendering.
5. **Typed In-Process Event Bus (`SystemEvent`):**
   - Replace Redis `CommsQueue` (`submissions`, `alerts`, `status`) and `dispatch-watcher-list-<sid>` with:
     - Global `broadcast::Sender<SystemEvent>` (`SubmissionIngested`, `SubmissionStarted`, `SubmissionCompleted`, `AlertCreated`, `AlertUpdated`, `SystemHeartbeat`).
     - Per-submission `broadcast::Sender<WatchEvent>` (`Ok(result_key)`, `Fail(error_key)`, `Stop`) owned by `SubmissionActor`, allowing WebSocket/SSE clients to attach mid-flight by replaying current `service_results`/`service_errors` before streaming live updates—zero Redis TTL races!
6. **Lock-Free Ingester Deduplication & Backpressure:**
   - `InFlightTable`: `DashMap<ScanKey, InFlightEntry>` where `InFlightEntry` holds `{ primary: IngestTask, duplicates: Vec<IngestTask>, submitted_at: Instant }`.
   - Atomic entry API (`entry(scan_key)`) guarantees single-flight deduplication without Redis `HSETNX` races or `MultiQueue` infinite-loop hazards: on completion, `in_flight.remove(&scan_key)` atomically extracts `(primary, duplicates)` in one step before invoking `finalize()`.
   - Persist pending `m-unique` / `m-retry` tasks in a lightweight SQLite/Postgres queue table with an in-memory `oneshot` fast-path (`queue_bypass`, borrowed directly from Rust `ingester/mod.rs:1173-1216`) so normal throughput never hits disk wait latency while surviving process restarts.
7. **Graceful Two-Phase Shutdown (`CancellationToken`):**
   - `soft_shutdown: CancellationToken` stops `Ingester`, `Vacuum`, and `Dispatcher` from claiming new submissions, while active `SubmissionActor`s drain up to `shutdown_grace` (default 60s).
   - `hard_shutdown: CancellationToken` removes remaining queued tasks from service queues, flushes metrics, and exits cleanly with RAII `QuotaGuard` cleanup.

### 6.4 Core State Machine Enums (Concrete Rust Sketch)

```rust
/// Authoritative lifecycle of a single (file, service) execution inside SubmissionActor.
#[derive(Debug, Clone)]
pub enum ServiceExecState {
    /// Waiting in service priority queue; carries nonce + queue handle for O(1) cancel.
    Queued { task_id: u64, queue_key: QueueKey, attempts: u8, enqueued_at: Instant },
    /// Claimed by a worker; deadline tracked in actor's DelayQueue.
    Running { task_id: u64, worker_id: String, attempts: u8, started_at: Instant },
    /// Completed with a partial result; monitored_keys may trigger transition back to Queued.
    Partial { summary: ResultSummary, attempts: u8, monitored_snapshot: HashMap<String, Option<Value>> },
    /// Terminal success.
    Completed(ResultSummary),
    /// Terminal non-recoverable error (or preempted after >3 attempts).
    Failed { error_key: String },
}

/// Authoritative lifecycle of an IngestTask in Gantry's Ingester.
#[derive(Debug)]
pub enum IngestDecision {
    Rejected { reason: String },
    Dropped { reason: String },              // tanh load-shedding or size/priority
    CacheHit { filescore: FileScore },       // fresh FileScore (optional clone if always_create_submission)
    MergedDuplicate { scan_key: String },    // attached to active InFlightEntry
    Submitted { sid: Sid, scan_key: String },// handed to Dispatcher
}

/// Unified post-processing outcome evaluated on both cache hits (cache_safe rules) and completions.
#[derive(Debug, Default)]
pub struct PostProcessPlan {
    pub raise_alert: bool,
    pub archive_submission: bool,
    pub resubmit_services: Option<Vec<ServiceName>>,
    pub webhooks: Vec<WebhookConfig>,
}
```

### 6.5 Summary of Critical Behavioral Invariants to Preserve

1. **Exact stage barrier:** Stage $N+1$ never starts for `sha256` until every service in stage $N$ is `Completed` or `Failed`; `drop_file == true && !ignore_filtering` truncates all stages $> N$ while allowing peers in stage $N$ to finish.
2. **Exact key determinism:** `create_filescore_key`, `Result.build_key` (with `.e` for empty results and random salt on `ignore_cache`), and `Error.build_key` must remain deterministic and collision-safe (with version-conflict cache-busting fallback).
3. **Cache hit integrity:** Never serve a cached `Result` unless the target file AND every `extracted`/`supplementary` child blob still exist in both metadata and blob storage.
4. **Depth & extraction bounds:** `new_depth < max_extraction_depth` (0-indexed) and `active_files.len() <= max_extracted`; violations emit explicit `MAX DEPTH REACHED` / `MAX FILES REACHED` errors rather than failing silently.
5. **Scoring fidelity:** `signature_score_map > srv.score_map > def.score`, capped by `def.max_score`; zeroize heuristic if all signatures safelisted OR (`zeroize_on_tag_safe` and all tags safelisted); submission `max_score = max(sum_per_file)`.
6. **Alert update atomicity:** Extended scans sharing `ingest_id` update the existing alert under per-`alert_id` exclusion, preserving original `ts`, asserting immutable `constant_alert_fields`, and set-unioning all 10 `AL_FIELDS`.
7. **Workflow non-clobbering:** Workflows evaluate in strict precedence (`DEFAULT -> MALICIOUS -> NON-MALICIOUS -> ASSESS -> unlabeled`) and never overwrite an already-decided status (`MALICIOUS`/`NON-MALICIOUS`/`ASSESS`) or priority.
8. **File tree safety:** Always guard against extraction cycles (`parents` path set) and fork-bomb fan-out (`tree_cache` -> `truncated: true`), and never cache partial/filtered trees under the unfiltered key.
