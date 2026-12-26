// Strict TypeScript interfaces mirroring gantry-models & gantry/docs/api-contract.md

export interface ApiEnvelope<T> {
  api_response: T;
  api_error_message: string;
  api_server_version: string;
  api_status_code: number;
}

export type VerdictKey = 'safe' | 'info' | 'suspicious' | 'malicious' | 'highly_malicious';

export type SubmissionState = 'submitted' | 'completed' | 'error';

export type BodyFormat =
  | 'TEXT'
  | 'MEMORY_DUMP'
  | 'GRAPH_DATA'
  | 'URL'
  | 'JSON'
  | 'KEY_VALUE'
  | 'PROCESS_TREE'
  | 'TABLE'
  | 'IMAGE'
  | 'MULTI'
  | 'ORDERED_KEY_VALUE'
  | 'TIMELINE'
  | 'DIVIDER'
  | 'HEX'
  | string;

export type ServiceStage = 'FILTER' | 'EXTRACT' | 'CORE' | 'SECONDARY' | 'POST';

export type SignatureStatus = 'DEPLOYED' | 'NOISY' | 'DISABLED';

export type AlertPriority = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';

export type AlertStatus = 'MALICIOUS' | 'NON-MALICIOUS' | 'ASSESS' | 'TRIAGED';

export interface ClassificationDefinition {
  enforce?: boolean;
  unrestricted?: string;
  restricted?: string;
  levels?: Array<{
    lvl: number;
    short_name: string;
    name: string;
    aliases?: string[];
    is_hidden?: boolean;
    /** Whether Gantry refuses to look anything so marked up with outside services. */
    outbound_blocked?: boolean;
    styles?: { color?: string; banner?: string };
  }>;
  levels_map?: Record<string, number>;
  [key: string]: unknown;
}

export interface ApiKeyRecord {
  name?: string;
  acl: string[];
  created?: string;
  last_used?: string;
}

export interface UserSettings {
  classification?: string;
  deep_scan?: boolean;
  ignore_cache?: boolean;
  ignore_filtering?: boolean;
  generate_alert?: boolean;
  priority?: number;
  ttl?: number;
  max_extracted?: number;
  max_supplementary?: number;
  theme?: 'dark' | 'light';
  expand_min_score?: number;
  submission_view?: 'details' | 'report';
  [key: string]: unknown;
}

export interface WhoAmIResponse {
  username: string;
  name: string;
  email?: string;
  classification: string;
  roles: string[];
  is_admin: boolean;
  is_active: boolean;
  settings?: UserSettings;
  classification_definition?: ClassificationDefinition;
  system_config?: Record<string, unknown>;
  no_auth?: boolean;
  /** Seconds without activity before the server ends the session. 0 means no limit. */
  session_idle_secs?: number;
  /** Nothing else works until the password has been changed. */
  password_change_due?: boolean;
  /** They may administer or review, but the server wants a second factor for that. */
  second_factor_missing?: boolean;
  /** Whether they sign in through an identity provider. */
  single_sign_on?: boolean;
  /** Whether the server enforces the strict password rule (`GANTRY_ISM_PASSWORD_POLICY`). */
  ism_password_policy?: boolean;
}

export interface SsoProviderSummary {
  id: string;
  name: string;
  kind: string;
}

export interface LoginResponse {
  username: string;
  privileges: string[];
  session_duration: number;
}

export interface User {
  username: string;
  name: string;
  email?: string;
  classification: string;
  roles: string[];
  is_admin: boolean;
  is_active: boolean;
  api_keys?: Record<string, ApiKeyRecord>;
  settings?: UserSettings;
  groups?: string[];
  created?: string;
  last_login?: string;
  /** Only in the list of users. */
  mfa_enabled?: boolean;
  /** Only in the list of users: whether they sign in through an identity provider. */
  single_sign_on?: boolean;
}

export interface SubmissionFile {
  name: string;
  sha256: string;
  size: number;
}

export interface SubmissionParams {
  classification: string;
  description: string;
  submitter?: string;
  groups?: string[];
  priority: number;
  ttl: number;
  max_extracted?: number;
  max_supplementary?: number;
  max_depth?: number;
  deep_scan: boolean;
  ignore_cache: boolean;
  ignore_filtering?: boolean;
  generate_alert?: boolean;
  services?: {
    selected?: string[];
    excluded?: string[];
    resubmit?: string[];
  };
  service_spec?: Record<string, Record<string, unknown>>;
  [key: string]: unknown;
}

export interface SubmissionTimes {
  submitted: string;
  completed?: string | null;
}

export interface Submission {
  sid: string;
  classification: string;
  state: SubmissionState;
  max_score: number;
  verdict?: VerdictKey | { malicious?: string[]; non_malicious?: string[] };
  file_count: number;
  error_count: number;
  files: SubmissionFile[];
  params: SubmissionParams;
  times: SubmissionTimes;
  results?: string[];
  errors?: string[];
  metadata?: Record<string, string>;
  expiry_ts?: string;
  from_archive?: boolean;
}

export interface FileInfo {
  sha256: string;
  sha1?: string;
  md5?: string;
  ssdeep?: string;
  tlsh?: string;
  size: number;
  file_type?: string;
  type?: string;
  mime?: string;
  magic?: string;
  entropy?: number;
  ascii?: string;
  hex?: string;
  seen_first?: string;
  seen_last?: string;
  seen_count?: number;
  seen?: { first?: string; last?: string; count?: number };
  classification?: string;
  expiry_ts?: string;
  is_section_image?: boolean;
}

export interface ExtractedFile {
  sha256: string;
  name: string;
  description?: string;
  classification?: string;
  is_section_image?: boolean;
}

export interface SectionHeuristic {
  heur_id: string;
  name: string;
  score: number;
  signatures?: Record<string, number>;
  attack_ids?: string[];
  attack?: Array<{ attack_id: string; pattern: string; categories: string[] }>;
  description?: string;
}

export interface ResultSection {
  title_text: string;
  body?: string | null;
  body_format: BodyFormat;
  classification?: string;
  depth?: number;
  heuristic?: SectionHeuristic | null;
  tags?: Record<string, string[]>;
  auto_collapse?: boolean;
  promote_to?: string | null;
  subsections?: ResultSection[];
}

export interface AnalysisResult {
  key?: string;
  sha256: string;
  service_name: string;
  service_version?: string;
  service_tool_version?: string;
  classification?: string;
  created?: string;
  expiry_ts?: string;
  score: number;
  sections: ResultSection[];
  extracted?: ExtractedFile[];
  supplementary?: ExtractedFile[];
  drop_file?: boolean;
  temp_submission_data?: Record<string, unknown>;
  result?: {
    score: number;
    sections: ResultSection[];
  };
  response?: {
    service_name: string;
    service_version?: string;
    service_tool_version?: string;
    extracted?: ExtractedFile[];
    supplementary?: ExtractedFile[];
  };
}

export interface AnalysisError {
  key?: string;
  sha256: string;
  service_name: string;
  service_version?: string;
  created?: string;
  error_type?: string;
  message: string;
  recoverable?: boolean;
  classification?: string;
  response?: {
    service_name: string;
    service_version?: string;
    message: string;
    status?: string;
  };
}

export interface FileTreeNode {
  sha256: string;
  name: string[] | string;
  type?: string;
  file_type?: string;
  size: number;
  score: number;
  truncated?: boolean;
  children?: FileTreeNode[] | Record<string, FileTreeNode>;
}

export interface SummaryAttackItem {
  attack_id: string;
  name?: string;
  pattern?: string;
  tactics?: string[];
  categories?: string[];
}

export interface SummaryHeuristicItem {
  heur_id: string;
  name: string;
  score: number;
  service_name?: string;
  attack_ids?: string[];
}

export interface SubmissionSummary {
  attack_matrix?: Record<string, Array<[string, string, string] | SummaryAttackItem>> | SummaryAttackItem[];
  attacks?: SummaryAttackItem[];
  heuristics?:
    | Record<string, Array<[string, string] | SummaryHeuristicItem>>
    | SummaryHeuristicItem[];
  tags?: Record<string, Record<string, Array<[string, string, boolean?] | string>>> | Record<string, string[]>;
  map?: Record<string, string[]>;
  classification?: string;
  filtered?: boolean;
  partial?: boolean;
}

export interface SubmissionFull {
  submission: Submission;
  files: Record<string, FileInfo>;
  results: Record<string, AnalysisResult>;
  errors: Record<string, AnalysisError>;
  file_tree: FileTreeNode[];
  summary: SubmissionSummary;
}

export interface FileHexLine {
  offset: number | string;
  hex: string;
  ascii: string;
}

export interface FileHexResponse {
  sha256: string;
  offset: number;
  length: number;
  total_size: number;
  hex_lines: FileHexLine[];
}

export interface FileStringItem {
  offset: number;
  encoding: string;
  value: string;
}

export interface FileStringsResponse {
  sha256: string;
  strings: FileStringItem[];
}

export interface AlertFile {
  name: string;
  sha256: string;
  sha1?: string;
  md5?: string;
  size: number;
  type?: string;
  file_type?: string;
}

export interface AlertAlMetadata {
  attrib?: string[];
  av?: string[];
  behavior?: string[];
  domain?: string[];
  domain_dynamic?: string[];
  domain_static?: string[];
  ip?: string[];
  ip_dynamic?: string[];
  ip_static?: string[];
  uri?: string[];
  uri_dynamic?: string[];
  uri_static?: string[];
  yara?: string[];
  attack?: string[];
  request_end_time?: string;
  score?: number;
  detailed?: Record<string, unknown>;
}

export interface AlertEvent {
  entity_type?: string;
  entity_id?: string;
  entity_name?: string;
  ts: string;
  labels?: string[];
  labels_removed?: string[];
  status?: string;
  priority?: string;
  action?: string;
  details?: string;
}

export interface Alert {
  alert_id: string;
  sid: string;
  ts: string;
  reporting_ts: string;
  expiry_ts?: string;
  classification: string;
  file: AlertFile;
  score?: number;
  verdict?: VerdictKey | { malicious?: string[]; non_malicious?: string[] };
  verdict_malicious?: string[];
  verdict_non_malicious?: string[];
  priority?: AlertPriority | null;
  status?: AlertStatus | null;
  owner?: string | null;
  labels: string[];
  al?: AlertAlMetadata;
  attack_patterns?: string[];
  attack_categories?: string[];
  heuristics?: string[];
  extended_scan?: string;
  workflows_completed?: boolean;
  events?: AlertEvent[];
  metadata?: Record<string, string>;
}

export interface AlertStatistics {
  total: number;
  by_status: Record<string, number>;
  by_priority: Record<string, number>;
  by_verdict: Record<string, number>;
  top_labels?: Array<{ label: string; count: number }> | Record<string, number>;
  top_signatures?: Array<{ name: string; count: number }> | Record<string, number>;
}

export interface ServiceParam {
  name: string;
  type: 'bool' | 'int' | 'str' | 'list' | string;
  default: unknown;
  value: unknown;
  list?: string[];
  hide?: boolean;
}

export interface ServiceStats {
  runs?: number;
  total_runs?: number;
  errors?: number;
  avg_duration_ms?: number;
  last_run?: string;
}

export interface ServiceSpec {
  name: string;
  version: string;
  description: string;
  category: string;
  stage: ServiceStage;
  enabled: boolean;
  is_external?: boolean;
  accepts: string;
  rejects?: string;
  timeout: number;
  default_result_classification?: string;
  submission_params?: ServiceParam[];
  config?: Record<string, unknown>;
  heuristics?: Heuristic[];
  stats?: ServiceStats;
}

export interface HeuristicStats {
  count?: number;
  min?: number;
  avg?: number;
  max?: number;
  first_hit?: string;
  last_hit?: string;
}

export interface Heuristic {
  heur_id: string;
  name: string;
  description: string;
  filetype: string;
  score: number;
  max_score?: number | null;
  signature_score_map?: Record<string, number>;
  attack_id?: string[];
  classification?: string;
  service_name?: string;
  stats?: HeuristicStats;
}

export interface Signature {
  id: string;
  signature_id?: string;
  name: string;
  source: string;
  sig_type?: string;
  type?: string;
  data: string;
  status: SignatureStatus;
  classification?: string;
  author?: string;
  description?: string;
  last_modified?: string;
  order?: number;
  stats?: HeuristicStats;
}

export interface ListSource {
  name: string;
  type: 'user' | 'external' | string;
  reason?: string[];
  classification?: string;
}

export interface ListEntry {
  id: string;
  entry_type?: 'file' | 'tag' | 'signature';
  type?: 'file' | 'tag' | 'signature';
  hashes?: {
    sha256?: string;
    sha1?: string;
    md5?: string;
    ssdeep?: string;
    tlsh?: string;
  };
  tag?: {
    type: string;
    value: string;
  };
  signature?: {
    name: string;
  };
  classification?: string;
  enabled: boolean;
  added?: string;
  updated?: string;
  expiry_ts?: string;
  sources?: ListSource[];
}

export interface Workflow {
  workflow_id: string;
  id?: string;
  name: string;
  query: string;
  classification?: string;
  creator?: string;
  creation_date?: string;
  last_edit?: string;
  edited_by?: string;
  labels: string[];
  priority?: AlertPriority | '' | null;
  status?: AlertStatus | '' | null;
  enabled: boolean;
  hit_count?: number;
  first_seen?: string;
  last_seen?: string;
  origin?: string;
}

export interface PaginatedResponse<T> {
  items: T[];
  total: number;
  offset?: number;
  rows?: number;
  facets?: Record<string, Record<string, number> | Array<{ value: string; count: number }>>;
}

export interface SystemStatusResponse {
  status: string;
  version: string;
  uptime_secs: number;
  sandbox_mode?: string;
  seccomp_supported?: boolean;
  /** Audit log entries that could not be written since start-up. Administrators only. */
  audit_write_failures?: number;
  /** Whether the newest entry could be written. */
  audit_log_works?: boolean;
  metrics?: Record<string, unknown>;
  services_summary?: Array<{
    name: string;
    stage: string;
    category?: string;
    enabled: boolean;
    version?: string;
    is_external?: boolean;
    runs?: number;
    errors?: number;
  }>;
  queue_depth: number;
  storage_bytes: number;
  counts: Record<string, number>;
}

export interface SubmissionWsEvent {
  type: 'start' | 'result' | 'error' | 'file_extracted' | 'completed';
  sid: string;
  sha256?: string;
  service?: string;
  score?: number;
  key?: string;
  submission?: Submission;
}

export interface GlobalWsEvent {
  type: 'submission_created' | 'submission_completed' | 'alert_created' | 'alert_updated' | 'heartbeat';
  payload?: unknown;
}

export interface DisarmedElement {
  code: string;
  location: string;
  description: string;
  severity: 'high' | 'medium' | 'low' | string;
}

export interface CdrReport {
  supported: boolean;
  modified: boolean;
  disallowed?: boolean;
  engine: string;
  sanitized_filename: string;
  mime: string;
  original_size: number;
  sanitized_size: number;
  disarmed_items: DisarmedElement[];
}

export type PolicyAction = 'sanitise' | 'allow' | 'disallow';

export interface CdrCatalogueEntry {
  id: number;
  code: string;
  category: string;
  risk_level: string;
  description: string;
}

export interface PdfPolicy {
  javascript: PolicyAction;
  actions: PolicyAction;
  acroform: PolicyAction;
  embedded_files: PolicyAction;
  external_links: PolicyAction;
  metadata: PolicyAction;
  internal_hyperlinks?: PolicyAction;
  embedded_images?: PolicyAction;
  digital_signatures?: PolicyAction;
  value_outside_reasonable_limits?: PolicyAction;
}

export interface OoxmlPolicy {
  macros: PolicyAction;
  activex: PolicyAction;
  embedded_files: PolicyAction;
  external_links: PolicyAction;
  dde: PolicyAction;
  dde_connections?: PolicyAction;
  metadata: PolicyAction;
  internal_hyperlinks?: PolicyAction;
  embedded_images?: PolicyAction;
  review_comments?: PolicyAction;
  tracked_changes?: PolicyAction;
  hidden_data?: PolicyAction;
  digital_signatures?: PolicyAction;
  field_codes?: PolicyAction;
  embedded_fonts?: PolicyAction;
}

export interface HtmlSvgPolicy {
  scripts: PolicyAction;
  embedded_objects: PolicyAction;
  event_handlers: PolicyAction;
  external_uris: PolicyAction;
  xml_entities: PolicyAction;
}

export interface ImagePolicy {
  metadata: PolicyAction;
  trailing_data: PolicyAction;
  qr_codes: PolicyAction;
}

export interface TextPolicy {
  hidden_ai_instructions: PolicyAction;
  security_labels: PolicyAction;
}

export interface MediaPolicy {
  metadata: PolicyAction;
  other_tracks: PolicyAction;
}

export interface ModelPolicy {
  pickles: PolicyAction;
  chat_templates: PolicyAction;
  metadata: PolicyAction;
}

export type ArchiveDisallowedAction = PolicyAction;

export interface ArchivePolicy {
  recursive: boolean;
  recursive_cdr?: boolean;
  max_depth: number;
  max_files: number;
  executables: PolicyAction;
  strip_executables?: PolicyAction;
  on_disallowed_member: ArchiveDisallowedAction;
  unsafe_entry_paths: PolicyAction;
  max_uncompressed_bytes: number;
  max_nested_archives: number;
  write_manifest: boolean;
  write_placeholders: boolean;
}

export interface CdrSysPolicy {
  max_input_bytes: number;
  max_stream_bytes: number;
  max_object_count: number;
  max_expansion_ratio: number;
  timeout_secs: number;
  icap_malware_scan: boolean;
}

export interface CdrPolicy {
  schema_version?: number;
  name: string;
  description?: string;
  builtin?: boolean;
  is_builtin?: boolean;
  pdf: PdfPolicy;
  ooxml: OoxmlPolicy;
  html_svg: HtmlSvgPolicy;
  images: ImagePolicy;
  image?: ImagePolicy;
  text: TextPolicy;
  model: ModelPolicy;
  media: MediaPolicy;
  archive: ArchivePolicy;
  sys: CdrSysPolicy;
  updated_at?: string;
}

/** One time that a file went out. */
export interface Passage {
  at: string;
  channel: string;
  sha256: string;
  clean_sha256: string | null;
  name: string;
  sender: string;
  receiver: string;
  classification: string;
  transfer_id: string | null;
  /** What the receiver has of the malicious file. */
  received: 'as_it_was' | 'still_inside' | 'cleaned' | 'unknown';
}

/** Somebody who got a file, and the worst that they got. */
export interface Receiver {
  name: string;
  times: number;
  received: Passage['received'];
}

/** Who got a file, as far as the caller may see that. */
export interface WhoGotIt {
  receivers: Receiver[];
  /** The latest times that it went out. */
  passages: Passage[];
  times: number;
  withheld: number;
}

/** A file that went out and is known as malicious now. */
export interface LookBackFinding extends WhoGotIt {
  id: string;
  outer_sha256: string;
  outer_name: string;
  sha256: string;
  name: string;
  why: string;
  found_at: string;
  classification: string;
  is_closed: boolean;
  reviews: Array<{ at: string; by: string; is_closed: boolean; note: string | null }>;
}

/** How many deliveries are on record, and how long each is kept. */
export interface LookBackRecord {
  passages: number;
  since: string | null;
  days: number;
}

export interface LookBackOverview {
  items: LookBackFinding[];
  open: number;
  withheld_open: number;
  record: LookBackRecord;
}

export interface HuntString {
  id: string;
  offset: number;
  snippet: string;
  before: string;
  after: string;
}

/** What a person sees of a file, as an assistant gets it. */
export interface TextOfFile {
  name: string;
  sha256: string;
  marking: string | null;
  text: string;
  characters: number;
  offset: number;
  next_offset: number | null;
  /** Passages in the text that tell an AI what to do. */
  orders: string[];
  redacted: Array<{ what: string; count: number }>;
  /** What the file holds and nobody sees. */
  left_out: Array<{ what: string; words: number }>;
  /** What a person may see and the text does not have. */
  not_read: string[];
}

export type SecondLook = 'marking' | 'word' | 'sensitive';

/** What is in the file of a transfer, as it would leave. */
export interface TransferContent {
  sha256: string;
  size: number;
  /** Whether this is the cleaned file, or the one that was sent. */
  is_cleaned: boolean;
  /** `file` is where a file of an archive starts. */
  pieces: Array<{ text: string; kind?: SecondLook | 'file'; what?: string }>;
  characters: number;
  offset: number;
  next_offset: number | null;
  found: Array<{ kind: SecondLook | 'file'; what: string; count: number }>;
  labels: string[];
  orders: string[];
  /** Text in this file that nobody sees. */
  hidden: string[];
  /** Text in the file that was sent that nobody saw. */
  hidden_before: string[];
  not_read: string[];
  /** Whether the policy names words that the caller may not know. */
  words_withheld: boolean;
  /** The pictures in the file, once the last part of the text is there. */
  pictures: Array<{ place: string; address: string }>;
}

/** How often a file went out, on its own or in others, by what the receivers got of it. */
export interface WentOut {
  sha256: string;
  with_it: number;
  unknown: number;
  without_it: number;
}

export interface HuntMatch {
  sha256: string;
  name: string;
  size: number;
  classification: string;
  at: string;
  /** `inside` is the file in the archive or document that matched. */
  rules: Array<{ name: string; inside?: string; inside_sha256?: string; strings: HuntString[] }>;
  sid: string | null;
  transfer_id: string | null;
  /** How often what matched went out. Only for reviewers, once the hunt is over. */
  went_out?: WentOut;
  transfer_status?: string;
}

/** A search with YARA rules through stored files. */
export interface Hunt {
  id: string;
  name: string;
  rule: string;
  days: number;
  by: string;
  started_at: string;
  finished_at: string | null;
  is_running: boolean;
  is_stopped: boolean;
  error: string | null;
  files: number;
  seen: number;
  is_capped: boolean;
  /** Files whose contents are not stored any more. */
  gone: number;
  /** Files that are too large or damaged. */
  unread: number;
  /** Files that were searched only in part. */
  unsure: number;
  bytes: number;
  found: number;
}

export interface HuntAndMatches extends Hunt {
  items: HuntMatch[];
  /** Matches that the caller may not see. */
  withheld: number;
}

export interface LookBackAnswer {
  items: Record<string, Array<WhoGotIt & { sha256: string; name: string; outer_name: string }>>;
  asked: number;
  not_hashes: string[];
  record: LookBackRecord;
}

export type StorageKind = 's3' | 'azure_blob';
export type StoreAction = 'report' | 'quarantine' | 'delete';
export type StorageVerdict = 'malicious' | 'spill' | 'suspicious' | 'not-scanned' | 'clean';
/** What to show of a store. Files that were moved, deleted, or removed are only in `put-away`. */
export type StorageFilter = StorageVerdict | 'put-away';

/** A bucket or container whose files are scanned where they are. */
export interface StorageSettings {
  name: string;
  kind: StorageKind;
  endpoint: string;
  bucket: string;
  region?: string | null;
  path: string;
  access_id?: string | null;
  secret_env?: string | null;
  classification: string;
  interval_minutes: number;
  rescan_days: number;
  write_tags: boolean;
  on_malware: StoreAction;
  on_spill: StoreAction;
  quarantine_path: string;
}

export interface StorageOverview extends StorageSettings {
  id: string;
  updated_at: string;
  is_running: boolean;
  /** Files that the caller may see. */
  files: number;
  counts: Record<StorageFilter, number>;
  /** Files that are marked higher than the caller's clearance. */
  withheld: number;
  run?: {
    number: number;
    started_at: string;
    finished_at?: string;
    seen: number;
    scanned: number;
    unchanged: number;
    found: number;
    not_scanned: number;
    is_stopped: boolean;
    error?: string;
  };
}

export interface StorageObject {
  key: string;
  size: number | null;
  sha256: string | null;
  verdict: 'safe' | 'info' | 'suspicious' | 'malicious' | 'highly_malicious' | null;
  score: number;
  heuristics: Record<string, string>;
  marking: string | null;
  is_spill: boolean;
  classification: string;
  action: string | null;
  detail: string | null;
  sid: string | null;
  scanned_at: string;
}

export interface StorageObjectList {
  items: StorageObject[];
  total: number;
  withheld: number;
}

export type CdrOutcome = 'clean' | 'sanitised' | 'disallowed' | 'unsupported';

export interface CdrReportItem {
  item_id?: number;
  code: string;
  category?: string;
  location: string;
  description: string;
  severity?: 'high' | 'medium' | 'low' | 'info' | string;
  risk_level?: 'high' | 'medium' | 'low' | 'info' | string;
  action?: PolicyAction | string;
  action_taken?: PolicyAction | string;
  count?: number;
  instance_count?: number;
}

export interface ArchiveManifestEntry {
  filename?: string;
  path?: string;
  original_filename?: string | null;
  original_path?: string | null;
  file_type?: string;
  engine?: string;
  outcome?: CdrOutcome | string;
  reason?: string;
  placeholder?: string;
  size?: number;
  original_size?: number;
  sanitized_size?: number;
}

export interface ArchiveManifest {
  rebuilt: ArchiveManifestEntry[];
  failed: ArchiveManifestEntry[];
}

export interface ArchiveMemberReport {
  path: string;
  file_type?: string;
  mime?: string;
  engine?: string;
  outcome: CdrOutcome;
  original_size: number;
  sanitized_size: number;
  sanitisation_count?: number;
  sanitised_count?: number;
  remedy_count?: number;
  issue_count?: number;
  sanitisation_items?: CdrReportItem[];
  remedy_items?: CdrReportItem[];
  issue_items?: CdrReportItem[];
  action_taken?: string;
}

export interface CdrAnalysisReport {
  policy_name: string;
  applied_policy_source?: string;
  outcome: CdrOutcome;
  result_code?: number;
  result_label?: string;
  engine: string;
  filename: string;
  original_filename?: string;
  sanitized_filename: string;
  file_type?: string;
  file_type_detection_method?: string;
  complexity_level?: number;
  mime: string;
  original_size: number;
  sanitized_size: number;
  original_sha256: string;
  sanitized_sha256?: string | null;
  processing_time_ms: number;
  elapsed_ms?: number;
  modified?: boolean;
  supported?: boolean;
  sanitisation_items: CdrReportItem[];
  allowed_items?: CdrReportItem[];
  remedy_items: CdrReportItem[];
  issue_items: CdrReportItem[];
  content_items: CdrReportItem[];
  archive_members?: ArchiveMemberReport[];
  archive_manifest?: ArchiveManifest | null;
}

export interface CdrProtectResponse {
  report: CdrAnalysisReport;
  sanitized_base64?: string | null;
  xml_report: string;
}

export interface SmtpStatus {
  enabled: boolean;
  bind: string | null;
  upstream: string | null;
  /** Whether senders encrypt. */
  tls: 'required' | 'offered' | 'off';
  /** Whether mail is only passed on encrypted. */
  upstream_tls: boolean;
  messages_total: number;
  /** Includes those that had something removed. */
  messages_forwarded: number;
  messages_sanitised: number;
  messages_quarantined: number;
  errors_total: number;
}

export interface IcapStatus {
  enabled: boolean;
  bind: string | null;
  requests_total: number;
  clean_count: number;
  sanitised_count: number;
  disallowed_count: number;
  malware_blocked_count: number;
  scan_incomplete_count: number;
  upload_blocked_count: number;
  /** Null when uploads are not checked for markings, caveats, dirty words, or DLP. */
  upload_policy: { policy: string; target_classification: string } | null;
  errors_count: number;
  default_policy: string;
}

export interface MdeLocalHealth {
  configured: boolean;
  command: string | null;
  healthy: boolean;
  licensed: boolean | null;
  real_time_protection_enabled: boolean | null;
  engine_version: string | null;
  definitions_version: string | null;
  definitions_status: string | null;
  definitions_updated: string | null;
  error: string | null;
}

export interface MdeCloudStatus {
  configured: boolean;
  api_url: string;
  tenant_id_hint: string | null;
}

export interface MdeSystemStatus {
  local: MdeLocalHealth;
  cloud: MdeCloudStatus;
  indicator_sinks_count: number;
  indicator_sinks_enabled: number;
}

export type AvEngineStatus = 'healthy' | 'configured' | 'unreachable' | 'unconfigured';

export interface AvEngineSummaryItem {
  id: string;
  service_name: string;
  display_name: string;
  category: string;
  mode: string;
  configured: boolean;
  reachable: boolean | null;
  fail_closed: boolean;
  status: AvEngineStatus;
  detail: string;
  env_hint: string;
  testable: boolean;
}

export interface AvHealthResponse {
  status: 'ok' | 'degraded_fail_closed' | string;
  checked_at: string;
  summary: {
    total_engines: number;
    configured_engines: number;
    active_healthy_engines: number;
    degraded_engines: number;
  };
  engines: AvEngineSummaryItem[];
}

export interface AvTestResponse {
  engine: string;
  configured: boolean;
  ok: boolean;
  latency_ms: number;
  message: string;
  details?: Record<string, unknown>;
}

export type SinkKind =
  | 'cef_syslog'
  | 'splunk_hec'
  | 'sentinel_webhook'
  | 'elastic_ecs'
  | 'generic_webhook'
  | 'mde_indicators'
  | string;

export interface SinkStatus {
  id: string;
  name: string;
  kind: SinkKind;
  target: string;
  min_score: number;
  enabled: boolean;
  audit_events?: boolean;
  sent_count: number;
  error_count: number;
  waiting_count?: number;
  withheld_count?: number;
  last_sent?: string | null;
  last_error?: string | null;
}

export interface AddSinkPayload {
  name: string;
  kind: SinkKind;
  target: string;
  min_score?: number;
  enabled?: boolean;
  audit_events?: boolean;
  host?: string;
  port?: number;
  protocol?: 'udp' | 'tcp' | 'tls';
  ca_cert_pem?: string;
  tls_server_name?: string;
  hec_token?: string;
  url?: string;
  bearer_token?: string;
  secret_header?: string;
  index?: string;
  ndjson_path?: string;
  api_key?: string;
  tenant_id?: string;
  client_id?: string;
  client_secret_env?: string;
  client_secret?: string;
  api_url?: string;
  token_url?: string;
  action?: 'Audit' | 'Warn' | 'Block' | 'BlockAndRemediate';
  expiration_days?: number;
}

export interface AuditLogEntry {
  id: number;
  ts: string;
  actor: string;
  action: string;
  target: string;
  outcome: string;
  detail: Record<string, unknown>;
}

/** What became of a file from a drive. */
export type DriveFileState = 'released' | 'held' | 'rejected' | 'left_out' | 'not_checked' | 'gone';

export interface DriveFile {
  /** Where it was on the drive. */
  path: string;
  size: number;
  transfer_id: string | null;
  /** Without a transfer: why it was left out, or could not be checked. */
  why: string;
  /** Where its cleaned copy belongs on the other drive. */
  copy_to: string | null;
  copied_at: string | null;
  copied_sha256: string | null;
  state: DriveFileState;
}

/** Files that somebody took from a drive, and the counts of what became of them. */
export interface DriveImport {
  id: string;
  label: string;
  reason: string;
  username: string;
  policy_name: string;
  profile_name: string;
  source_domain: string;
  target_domain: string;
  classification: string;
  target_classification: string;
  started_at: string;
  copied_at: string | null;
  counts: Record<'files' | 'copied' | DriveFileState, number>;
}

export interface DriveImportAndFiles extends DriveImport {
  files: DriveFile[];
}

/** The three files that go into `folder` on the other drive. */
export interface SignedDriveList {
  folder: string;
  sums: string;
  signature_b64: string;
  about: string;
}
