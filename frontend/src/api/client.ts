import type {
  AddSinkPayload,
  Alert,
  AlertPriority,
  AlertStatistics,
  AlertStatus,
  AnalysisError,
  AnalysisResult,
  ApiEnvelope,
  AuditLogEntry,
  AvHealthResponse,
  AvTestResponse,
  CdrCatalogueEntry,
  CdrPolicy,
  CdrProtectResponse,
  CdrReport,
  FileHexResponse,
  FileInfo,
  FileStringsResponse,
  Heuristic,
  IcapStatus,
  SmtpStatus,
  ListEntry,
  LoginResponse,
  MdeSystemStatus,
  PaginatedResponse,
  ServiceSpec,
  Signature,
  SignatureStatus,
  SinkStatus,
  SsoProviderSummary,
  Submission,
  SubmissionFull,
  SubmissionParams,
  SystemStatusResponse,
  User,
  UserSettings,
  WhoAmIResponse,
  Workflow,
} from './types';

import { describeActivity } from '../lib/activity';
import { setLargestFile, whyTooLarge } from '../lib/largestFile';

/** Fired when the server says a request needs a sign-in, so the app can check whether the session ended. */
export const SIGN_IN_NEEDED_EVENT = 'gantry:sign-in-needed';

export class ApiError extends Error {
  public readonly statusCode: number;
  public readonly raw?: unknown;
  /** How long the server asks to wait before the next request. */
  public retryAfterSecs?: number;

  constructor(statusCode: number, message: string, raw?: unknown) {
    super(message);
    this.name = 'ApiError';
    this.statusCode = statusCode;
    this.raw = raw;
  }
}

export interface RequestOptions {
  method?: 'GET' | 'POST' | 'PUT' | 'DELETE' | 'PATCH';
  body?: unknown;
  headers?: Record<string, string>;
  signal?: AbortSignal;
  /** Set on a request that only tells the server somebody is at the screen. */
  reportsInput?: boolean;
}

function getXsrfToken(): string {
  if (typeof document === 'undefined') return '';
  const match = document.cookie.match(/(?:^|;\s*)XSRF-TOKEN=([^;]+)/);
  return match ? decodeURIComponent(match[1]) : '';
}

export function buildQuery(params: Record<string, string | number | boolean | undefined | null>): string {
  const qs = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== null && v !== '') {
      qs.set(k, String(v));
    }
  }
  const str = qs.toString();
  return str ? `?${str}` : '';
}

export async function apiRequest<T>(url: string, opts: RequestOptions = {}): Promise<T> {
  const { method = 'GET', body, headers: extraHeaders, signal } = opts;

  const activity = describeActivity(opts.reportsInput);
  const headers: Record<string, string> = {
    ...activity.headers,
    ...(extraHeaders ?? {}),
  };

  const xsrf = getXsrfToken();
  if (xsrf) {
    headers['X-XSRF-TOKEN'] = xsrf;
  }

  let payload: BodyInit | undefined;
  if (body !== undefined && body !== null) {
        if (body instanceof FormData) {
      const problem = whyTooLarge(body);
      if (problem) throw new ApiError(413, problem);
      payload = body;
    } else if (typeof body === 'string') {
      headers['Content-Type'] = headers['Content-Type'] ?? 'text/plain';
      payload = body;
    } else {
      headers['Content-Type'] = headers['Content-Type'] ?? 'application/json';
      payload = JSON.stringify(body);
    }
  }

  let res: Response;
  try {
    res = await fetch(url, {
      method,
      credentials: 'same-origin',
      headers,
      body: payload,
      signal,
    });
  } catch (err) {
    throw new ApiError(0, err instanceof Error ? err.message : 'Network error — unable to reach Gantry server');
  }

  if (res.ok) activity.succeeded();
  if (res.status === 401 && !url.includes('/auth/login')) {
    window.dispatchEvent(new Event(SIGN_IN_NEEDED_EVENT));
  }

  let envelope: ApiEnvelope<T> | null = null;
  const contentType = res.headers.get('content-type') ?? '';
  if (contentType.includes('application/json')) {
    try {
      envelope = (await res.json()) as ApiEnvelope<T>;
    } catch {
      envelope = null;
    }
  }

  if (envelope && typeof envelope === 'object' && 'api_status_code' in envelope) {
    const code = envelope.api_status_code || res.status;
    if (code < 200 || code >= 300) {
      const error = new ApiError(
        code,
        envelope.api_error_message || `Request failed (${code})`,
        envelope
      );
      error.retryAfterSecs = Number(res.headers.get('retry-after')) || undefined;
      throw error;
    }
    return envelope.api_response;
  }

  if (!res.ok) {
    throw new ApiError(res.status, `HTTP ${res.status} ${res.statusText}`);
  }

  return (envelope as unknown as T) ?? (undefined as unknown as T);
}

// ============================================================================
// Domain API Clients (100% aligned with gantry/docs/api-contract.md)
// ============================================================================

export const authApi = {
    whoami: async () => {
    const me = await apiRequest<WhoAmIResponse>('/api/v4/user/whoami/');
    setLargestFile(me.system_config?.max_file_size);
    return me;
  },
  mfaStatus: () => apiRequest<{ enabled: boolean }>('/api/v4/auth/mfa/status'),
  login: (
    user: string,
    password: string,
    mfa?: { totp_code?: string; recovery_code?: string }
  ) => {
    const body: Record<string, string> = { user, password };
    if (mfa?.totp_code) {
      body.totp_code = mfa.totp_code;
    }
    if (mfa?.recovery_code) {
      body.recovery_code = mfa.recovery_code;
    }
    return apiRequest<LoginResponse>('/api/v4/auth/login/', {
      method: 'POST',
      body,
    });
  },
  logout: () => apiRequest<unknown>('/api/v4/auth/logout/', { method: 'POST' }),
  /** Tell the server that somebody is at the screen, though nothing they did sent a request. */
  reportInput: () =>
    apiRequest<WhoAmIResponse>('/api/v4/user/whoami/', { reportsInput: true }),
  ssoProviders: async () => {
    const res = await apiRequest<{ items: SsoProviderSummary[] }>('/api/v4/auth/sso/providers');
    return res.items ?? [];
  },
  startSso: (id: string) =>
    apiRequest<{ authorize_url: string }>(`/api/v4/auth/oidc/${encodeURIComponent(id)}/authorize`),
  createApiKey: (name: string, acl: string[]) =>
    apiRequest<{ apikey: string; name: string; acl: string[] }>('/api/v4/auth/apikey/', {
      method: 'POST',
      body: { name, acl },
    }),
  deleteApiKey: (name: string) =>
    apiRequest<{ success: boolean }>(`/api/v4/auth/apikey/${encodeURIComponent(name)}/`, {
      method: 'DELETE',
    }),
};

export const submissionApi = {
  submitFiles: (files: File[], params: Partial<SubmissionParams>, filePassword?: string) => {
    const fd = new FormData();
    for (const file of files) {
      fd.append('bin', file, file.name);
    }
    fd.append('json', JSON.stringify(params));
    if (filePassword && filePassword.trim().length > 0) {
      fd.append('password', filePassword.trim());
    }
    return apiRequest<Submission>('/api/v4/submit/', {
      method: 'POST',
      body: fd,
    });
  },
  submitPayload: (payload: {
    sha256?: string;
    url?: string;
    content?: string;
    name?: string;
    params?: Partial<SubmissionParams>;
  }) =>
    apiRequest<Submission>('/api/v4/submit/', {
      method: 'POST',
      body: payload,
    }),
  list: (params: { query?: string; offset?: number; rows?: number; sort?: string } = {}) =>
    apiRequest<PaginatedResponse<Submission>>(`/api/v4/submission/${buildQuery(params)}`),
  get: (sid: string) => apiRequest<Submission>(`/api/v4/submission/${encodeURIComponent(sid)}/`),
  getFull: (sid: string) => apiRequest<SubmissionFull>(`/api/v4/submission/full/${encodeURIComponent(sid)}/`),
  resubmit: (sid: string) =>
    apiRequest<Submission>(`/api/v4/submission/${encodeURIComponent(sid)}/resubmit/`, {
      method: 'POST',
    }),
  delete: (sid: string) =>
    apiRequest<{ success: boolean; files_deleted: number; files_kept: number }>(
      `/api/v4/submission/${encodeURIComponent(sid)}/`,
      { method: 'DELETE' }
    ),
  getOntology: (sid: string) =>
    apiRequest<unknown[]>(`/api/v4/ontology/submission/${encodeURIComponent(sid)}/`),
};

export const fileApi = {
  info: (sha256: string) => apiRequest<FileInfo>(`/api/v4/file/info/${encodeURIComponent(sha256)}/`),
  result: (sha256: string) =>
    apiRequest<{
      file_info: FileInfo;
      results: AnalysisResult[];
      errors: AnalysisError[];
      heuristics?: unknown;
      tags?: unknown;
      childrens?: unknown[];
      parents?: unknown[];
    }>(`/api/v4/file/result/${encodeURIComponent(sha256)}/`),
  hex: (sha256: string, offset = 0, length = 4096) =>
    apiRequest<FileHexResponse>(
      `/api/v4/file/hex/${encodeURIComponent(sha256)}/${buildQuery({ offset, length })}`
    ),
  strings: (sha256: string, min_len = 4, limit = 500) =>
    apiRequest<FileStringsResponse>(
      `/api/v4/file/strings/${encodeURIComponent(sha256)}/${buildQuery({ min_len, limit })}`
    ),
  downloadUrl: (sha256: string, encoding: 'raw' | 'zip' | 'cart' = 'raw', name?: string) =>
    `/api/v4/file/download/${encodeURIComponent(sha256)}/${buildQuery({ encoding, name })}`,
  disarmInfo: (sha256: string, name?: string) =>
    apiRequest<CdrReport>(
      `/api/v4/file/disarm/${encodeURIComponent(sha256)}/info/${buildQuery({ name })}`
    ),
  disarmDownloadUrl: (sha256: string, name?: string) =>
    `/api/v4/file/disarm/${encodeURIComponent(sha256)}/${buildQuery({ name })}`,
  hashSearch: (hash: string) =>
    apiRequest<{
      sha256: string;
      files: FileInfo[];
      badlist: ListEntry[];
      safelist: ListEntry[];
      submissions: Submission[];
    }>(`/api/v4/hash_search/${encodeURIComponent(hash)}/`),
};

export const alertApi = {
  list: (
    params: {
      q?: string;
      offset?: number;
      rows?: number;
      sort?: string;
      status?: string;
      priority?: string;
      label?: string;
      verdict?: string;
    } = {}
  ) => apiRequest<PaginatedResponse<Alert>>(`/api/v4/alert/${buildQuery(params)}`),
  get: (alertId: string) => apiRequest<Alert>(`/api/v4/alert/${encodeURIComponent(alertId)}/`),
  statistics: () => apiRequest<AlertStatistics>('/api/v4/alert/statistics/'),
  addLabels: (alertId: string, labels: string[]) =>
    apiRequest<{ success: boolean }>(`/api/v4/alert/label/${encodeURIComponent(alertId)}/`, {
      method: 'POST',
      body: { labels },
    }),
  removeLabel: (alertId: string, label: string) =>
    apiRequest<{ success: boolean }>(
      `/api/v4/alert/label/${encodeURIComponent(alertId)}/${encodeURIComponent(label)}/`,
      { method: 'DELETE' }
    ),
  setPriority: (alertId: string, priority: AlertPriority) =>
    apiRequest<{ success: boolean }>(`/api/v4/alert/priority/${encodeURIComponent(alertId)}/`, {
      method: 'POST',
      body: { priority },
    }),
  setStatus: (alertId: string, status: AlertStatus) =>
    apiRequest<{ success: boolean }>(`/api/v4/alert/status/${encodeURIComponent(alertId)}/`, {
      method: 'POST',
      body: { status },
    }),
  setVerdict: (alertId: string, verdict: 'malicious' | 'non_malicious') =>
    apiRequest<{ success: boolean }>(
      `/api/v4/alert/verdict/${encodeURIComponent(alertId)}/${encodeURIComponent(verdict)}/`,
      { method: 'PUT' }
    ),
  claimOwnership: (alertId: string) =>
    apiRequest<{ success: boolean; owner: string }>(
      `/api/v4/alert/ownership/${encodeURIComponent(alertId)}/`,
      { method: 'POST' }
    ),
  batch: (alert_ids: string[], action: string, value?: unknown) =>
    apiRequest<{ updated: number }>('/api/v4/alert/batch/', {
      method: 'POST',
      body: { alert_ids, action, value },
    }),
};

export const searchApi = {
  search: <T = Record<string, unknown>>(
    index: string,
    params: { query?: string; offset?: number; rows?: number; sort?: string } = {}
  ) =>
    apiRequest<PaginatedResponse<T>>(
      `/api/v4/search/${encodeURIComponent(index)}/${buildQuery(params)}`
    ),
  fields: () => apiRequest<Record<string, unknown>>('/api/v4/search/fields/'),
};

export const serviceApi = {
  all: () => apiRequest<ServiceSpec[]>('/api/v4/service/all/'),
  get: (name: string) => apiRequest<ServiceSpec>(`/api/v4/service/${encodeURIComponent(name)}/`),
  update: (name: string, patch: Partial<ServiceSpec>) =>
    apiRequest<{ success: boolean }>(`/api/v4/service/${encodeURIComponent(name)}/`, {
      method: 'PUT',
      body: patch,
    }),
  constants: () =>
    apiRequest<{ stages: string[]; categories: string[]; accepted_formats?: string[] }>(
      '/api/v4/service/constants/'
    ),
};

export const signatureApi = {
  list: (params: { query?: string; offset?: number; rows?: number } = {}) =>
    apiRequest<PaginatedResponse<Signature>>(`/api/v4/signature/${buildQuery(params)}`),
  get: (id: string) => apiRequest<Signature>(`/api/v4/signature/${encodeURIComponent(id)}/`),
  create: (sig: Partial<Signature>) =>
    apiRequest<{ id: string }>('/api/v4/signature/', {
      method: 'POST',
      body: sig,
    }),
  update: (id: string, sig: Partial<Signature>) =>
    apiRequest<{ success: boolean }>(`/api/v4/signature/${encodeURIComponent(id)}/`, {
      method: 'PUT',
      body: sig,
    }),
  changeStatus: (id: string, status: SignatureStatus) =>
    apiRequest<{ success: boolean }>(
      `/api/v4/signature/change_status/${encodeURIComponent(id)}/${encodeURIComponent(status)}/`,
      { method: 'PUT' }
    ),
  delete: (id: string) =>
    apiRequest<{ success: boolean }>(`/api/v4/signature/${encodeURIComponent(id)}/`, {
      method: 'DELETE',
    }),
};

export const heuristicApi = {
  list: (params: { query?: string; offset?: number; rows?: number } = {}) =>
    apiRequest<PaginatedResponse<Heuristic>>(`/api/v4/heuristic/${buildQuery(params)}`),
  get: (id: string) => apiRequest<Heuristic>(`/api/v4/heuristic/${encodeURIComponent(id)}/`),
};

export const listApi = {
  list: (kind: 'badlist' | 'safelist', params: { query?: string; offset?: number; rows?: number } = {}) =>
    apiRequest<PaginatedResponse<ListEntry>>(`/api/v4/${kind}/${buildQuery(params)}`),
  add: (kind: 'badlist' | 'safelist', entry: Record<string, unknown>) =>
    apiRequest<{ hash?: string; id?: string; success: boolean }>(`/api/v4/${kind}/`, {
      method: 'POST',
      body: entry,
    }),
  setEnabled: (kind: 'badlist' | 'safelist', id: string, enabled: boolean) =>
    apiRequest<{ success: boolean }>(`/api/v4/${kind}/enable/${encodeURIComponent(id)}/`, {
      method: 'PUT',
      body: { enabled },
    }),
  delete: (kind: 'badlist' | 'safelist', id: string) =>
    apiRequest<{ success: boolean }>(`/api/v4/${kind}/${encodeURIComponent(id)}/`, {
      method: 'DELETE',
    }),
};

export const workflowApi = {
  list: () => apiRequest<PaginatedResponse<Workflow>>('/api/v4/workflow/'),
  get: (id: string) => apiRequest<Workflow>(`/api/v4/workflow/${encodeURIComponent(id)}/`),
  create: (workflow: Partial<Workflow>) =>
    apiRequest<{ workflow_id: string }>('/api/v4/workflow/', {
      method: 'POST',
      body: workflow,
    }),
  update: (id: string, workflow: Partial<Workflow>) =>
    apiRequest<{ success: boolean }>(`/api/v4/workflow/${encodeURIComponent(id)}/`, {
      method: 'PUT',
      body: workflow,
    }),
  delete: (id: string) =>
    apiRequest<{ success: boolean }>(`/api/v4/workflow/${encodeURIComponent(id)}/`, {
      method: 'DELETE',
    }),
  run: (id: string) =>
    apiRequest<{ matched: number; updated: number }>(
      `/api/v4/workflow/${encodeURIComponent(id)}/run/`,
      { method: 'POST' }
    ),
};

export const userApi = {
  list: () => apiRequest<PaginatedResponse<User>>('/api/v4/user/list/'),
  get: (username: string) => apiRequest<User>(`/api/v4/user/${encodeURIComponent(username)}/`),
  save: (
    username: string,
    data: Partial<User> & { password?: string; current_password?: string; create_only?: boolean; must_change_password?: boolean }
  ) =>
    apiRequest<{ success: boolean }>(`/api/v4/user/${encodeURIComponent(username)}/`, {
      method: 'POST',
      body: data,
    }),
  delete: (username: string) =>
    apiRequest<{ success: boolean }>(`/api/v4/user/${encodeURIComponent(username)}/`, {
      method: 'DELETE',
    }),
  resetMfa: (username: string) =>
    apiRequest<{ success: boolean }>(`/api/v4/user/${encodeURIComponent(username)}/mfa/`, {
      method: 'DELETE',
    }),
  getSettings: (username: string) =>
    apiRequest<UserSettings>(`/api/v4/user/settings/${encodeURIComponent(username)}/`),
  saveSettings: (username: string, settings: UserSettings) =>
    apiRequest<{ success: boolean }>(`/api/v4/user/settings/${encodeURIComponent(username)}/`, {
      method: 'POST',
      body: settings,
    }),
};

export const cdrApi = {
  listPolicies: () => apiRequest<CdrPolicy[]>('/api/v4/cdr/policy/'),
  getPolicy: (name: string) =>
    apiRequest<CdrPolicy>(`/api/v4/cdr/policy/${encodeURIComponent(name)}/`),
  savePolicy: (name: string, policy: CdrPolicy) =>
    apiRequest<CdrPolicy>(`/api/v4/cdr/policy/${encodeURIComponent(name)}/`, {
      method: 'PUT',
      body: policy,
    }),
  deletePolicy: (name: string) =>
    apiRequest<{ success: boolean }>(`/api/v4/cdr/policy/${encodeURIComponent(name)}/`, {
      method: 'DELETE',
    }),
  resetPolicy: (name: string) =>
    apiRequest<CdrPolicy>(`/api/v4/cdr/policy/${encodeURIComponent(name)}/reset/`, {
      method: 'POST',
    }),
  catalogue: () => apiRequest<CdrCatalogueEntry[]>('/api/v4/cdr/catalogue/'),
  protectFile: (file: File, policy = 'default', filePassword?: string) => {
    const fd = new FormData();
    fd.append('bin', file, file.name);
    if (filePassword && filePassword.trim().length > 0) {
      fd.append('password', filePassword.trim());
    }
    return apiRequest<CdrProtectResponse>(
      `/api/v4/cdr/protect/${buildQuery({ policy, format: 'json' })}`,
      {
        method: 'POST',
        body: fd,
      }
    );
  },
};

export const systemApi = {
  status: () => apiRequest<SystemStatusResponse>('/api/v4/system/status/'),
  icap: () => apiRequest<IcapStatus>('/api/v4/system/icap/'),
  smtp: () => apiRequest<SmtpStatus>('/api/v4/system/smtp/'),
  mde: () => apiRequest<MdeSystemStatus>('/api/v4/system/mde/'),
  avHealth: () => apiRequest<AvHealthResponse>('/api/v4/av/health'),
  avTest: (engine: string) =>
    apiRequest<AvTestResponse>('/api/v4/av/test', {
      method: 'POST',
      body: { engine },
    }),
  classification: () => apiRequest<Record<string, unknown>>('/api/v4/system/classification/'),
  configuration: () => apiRequest<Record<string, unknown>>('/api/v4/help/configuration/'),
  sinks: () => apiRequest<SinkStatus[]>('/api/v4/system/sinks/'),
  addSink: (payload: AddSinkPayload) =>
    apiRequest<SinkStatus>('/api/v4/system/sinks/', {
      method: 'POST',
      body: payload,
    }),
  deleteSink: (id: string) =>
    apiRequest<{ success: boolean }>(`/api/v4/system/sinks/${encodeURIComponent(id)}/`, {
      method: 'DELETE',
    }),
  testSink: (id: string) =>
    apiRequest<{ success: boolean; message: string }>(
      `/api/v4/system/sinks/${encodeURIComponent(id)}/test/`,
      { method: 'POST' }
    ),
  audit: (params?: { limit?: number; offset?: number; action?: string }) =>
    apiRequest<{ items: AuditLogEntry[]; total: number }>(
      '/api/v4/system/audit/' + buildQuery(params ?? {})
    ),
};
