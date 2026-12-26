import React, { useCallback, useEffect, useState } from 'react';
import { Pencil, Plus, Trash2, X } from 'lucide-react';
import { apiRequest } from '../api/client';
import { useToast } from '../context/ToastContext';
import { useConfirm } from '../hooks/useConfirm';
import { idOfName } from '../lib/format';
import { asBoolean, asNullableString, asRecord, asString, asStringArray, extractRawList } from '../lib/records';
import { CheckField, Field } from './Field';
import { Modal } from './Modal';

interface OidcProviderConfig {
  id: string;
  name: string;
  kind: string;
  enabled: boolean;
  issuer_url: string;
  client_id: string;
  /** Not returned by the server. Left empty, the saved name is kept. */
  client_secret_env: string;
  redirect_uri: string;
  scopes: string[];
  group_claim: string;
  allow_jit_provisioning: boolean;
  enforces_mfa: boolean;
  allowed_tenant_ids: string[];
  authorization_endpoint: string | null;
  token_endpoint: string | null;
  jwks_uri: string | null;
  userinfo_endpoint: string | null;
  role_mappings: Record<string, string[]>;
  clearance_mappings: Record<string, string>;
}

interface KeyValueMappingRow {
  group: string;
  value: string;
}

const DEFAULT_OIDC_SCOPES = ['openid', 'profile', 'email'];

function makeEmptyOidcDraft(): OidcProviderConfig {
  const origin = typeof window !== 'undefined' ? window.location.origin : 'https://gantry.local';
  return {
    id: '',
    name: '',
    kind: 'oidc',
    enabled: true,
    issuer_url: '',
    client_id: '',
    client_secret_env: '',
    redirect_uri: `${origin}/api/v4/auth/oidc/callback`,
    scopes: DEFAULT_OIDC_SCOPES,
    group_claim: 'groups',
    allow_jit_provisioning: false,
    enforces_mfa: false,
    allowed_tenant_ids: [],
    authorization_endpoint: null,
    token_endpoint: null,
    jwks_uri: null,
    userinfo_endpoint: null,
    role_mappings: {},
    clearance_mappings: {},
  };
}

function normalizeRoleMappings(raw: unknown): Record<string, string[]> {
  const obj = asRecord(raw);
  const out: Record<string, string[]> = {};
  for (const [k, v] of Object.entries(obj)) {
    if (Array.isArray(v)) {
      out[k] = v.map(String).filter(Boolean);
    } else if (typeof v === 'string' && v.trim()) {
      out[k] = v
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
    }
  }
  return out;
}

function normalizeClearanceMappings(raw: unknown): Record<string, string> {
  const obj = asRecord(raw);
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(obj)) {
    if (typeof v === 'string' && v.trim()) {
      out[k] = v.trim();
    }
  }
  return out;
}

function normalizeOidcProvider(raw: unknown): OidcProviderConfig {
  const o = asRecord(raw);
  const scopes = asStringArray(o.scopes);
  const origin = typeof window !== 'undefined' ? window.location.origin : 'https://gantry.local';
  return {
    id: asString(o.id, ''),
    name: asString(o.name, asString(o.id, 'OIDC Provider')),
    kind: asString(o.kind, 'oidc').toLowerCase(),
    enabled: asBoolean(o.enabled, true),
    issuer_url: asString(o.issuer_url, ''),
    client_id: asString(o.client_id, ''),
    client_secret_env: asString(o.client_secret_env, ''),
    redirect_uri: asString(o.redirect_uri, `${origin}/api/v4/auth/oidc/callback`),
    scopes: scopes.length > 0 ? scopes : DEFAULT_OIDC_SCOPES,
    group_claim: asString(o.group_claim, 'groups'),
    allow_jit_provisioning: asBoolean(o.allow_jit_provisioning, false),
    enforces_mfa: asBoolean(o.enforces_mfa, false),
    allowed_tenant_ids: asStringArray(o.allowed_tenant_ids),
    authorization_endpoint: asNullableString(o.authorization_endpoint),
    token_endpoint: asNullableString(o.token_endpoint),
    jwks_uri: asNullableString(o.jwks_uri),
    userinfo_endpoint: asNullableString(o.userinfo_endpoint),
    role_mappings: normalizeRoleMappings(o.role_mappings),
    clearance_mappings: normalizeClearanceMappings(o.clearance_mappings),
  };
}

function roleMappingsToRows(map: Record<string, string[]>): KeyValueMappingRow[] {
  return Object.entries(map).map(([group, roles]) => ({
    group,
    value: roles.join(', '),
  }));
}

function rowsToRoleMappings(rows: KeyValueMappingRow[]): Record<string, string[]> {
  const out: Record<string, string[]> = {};
  for (const row of rows) {
    const g = row.group.trim();
    if (!g) continue;
    const roles = row.value
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    if (roles.length > 0) {
      out[g] = roles;
    }
  }
  return out;
}

function clearanceMappingsToRows(map: Record<string, string>): KeyValueMappingRow[] {
  return Object.entries(map).map(([group, value]) => ({ group, value }));
}

function rowsToClearanceMappings(rows: KeyValueMappingRow[]): Record<string, string> {
  const out: Record<string, string> = {};
  for (const row of rows) {
    const g = row.group.trim();
    const v = row.value.trim();
    if (g && v) out[g] = v;
  }
  return out;
}

function MappingRowsEditor({
  title,
  valuePlaceholder,
  rows,
  onChange,
}: {
  title: string;
  valuePlaceholder: string;
  rows: KeyValueMappingRow[];
  onChange: (next: KeyValueMappingRow[]) => void;
}) {
  const updateRow = (index: number, field: 'group' | 'value', val: string) => {
    const next = rows.map((r, i) => (i === index ? { ...r, [field]: val } : r));
    onChange(next);
  };

  const removeRow = (index: number) => {
    onChange(rows.filter((_, i) => i !== index));
  };

  const addRow = () => {
    onChange([...rows, { group: '', value: '' }]);
  };

  return (
    <div className="space-y-1.5">
      <div className="flex items-center justify-between gap-2">
        <span className="text-xs font-medium text-[var(--color-ink-2)]">{title}</span>
        <button type="button" onClick={addRow} className="g-btn-ghost h-6 px-2 text-[11px]">
          <Plus className="w-3 h-3" strokeWidth={1.75} />
          Add group
        </button>
      </div>
      {rows.length > 0 && (
        <div className="space-y-1.5">
          {rows.map((row, idx) => (
            <div key={idx} className="grid grid-cols-[1fr_1fr_auto] gap-1.5 items-center">
              <input
                type="text"
                value={row.group}
                onChange={(e) => updateRow(idx, 'group', e.target.value)}
                placeholder="Group"
                aria-label="Group"
                className="g-input text-xs"
              />
              <input
                type="text"
                value={row.value}
                onChange={(e) => updateRow(idx, 'value', e.target.value)}
                placeholder={valuePlaceholder}
                aria-label={title}
                className="g-input text-xs"
              />
              <button
                type="button"
                onClick={() => removeRow(idx)}
                className="g-btn-ghost h-8! w-8! p-0!"
                aria-label="Remove group"
              >
                <X className="w-3.5 h-3.5" strokeWidth={1.75} />
              </button>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

/** The identity providers that people can sign in with. */
export function SingleSignOn() {
  const toast = useToast();
  const { confirm, confirmDialog } = useConfirm();
  const [ssoProviders, setSsoProviders] = useState<OidcProviderConfig[]>([]);
  const [loadingSso, setLoadingSso] = useState(false);
  const [ssoDraft, setSsoDraft] = useState<OidcProviderConfig>(() => makeEmptyOidcDraft());
  // The ID of the provider in the dialog, or `''` for a new one.
  const [editing, setEditing] = useState<string | null>(null);
  const change = (values: Partial<OidcProviderConfig>) => setSsoDraft((draft) => ({ ...draft, ...values }));
  const [ssoScopesText, setSsoScopesText] = useState(DEFAULT_OIDC_SCOPES.join(', '));
  const [ssoTenantsText, setSsoTenantsText] = useState('');
  const [ssoRoleRows, setSsoRoleRows] = useState<KeyValueMappingRow[]>([]);
  const [ssoClearanceRows, setSsoClearanceRows] = useState<KeyValueMappingRow[]>([]);
  const [savingSso, setSavingSso] = useState(false);
  const [deletingSsoId, setDeletingSsoId] = useState<string | null>(null);

  const [error, setError] = useState<string | null>(null);

  const loadSsoProviders = useCallback(async () => {
    setLoadingSso(true);
    try {
      const raw = await apiRequest<unknown>('/api/v4/auth/sso/providers');
      setSsoProviders(extractRawList(raw).map(normalizeOidcProvider));
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'The providers could not be loaded');
    } finally {
      setLoadingSso(false);
    }
  }, []);

  useEffect(() => {
    void loadSsoProviders();
  }, [loadSsoProviders]);

  const edit = (provider: OidcProviderConfig) => {
    setEditing(provider.id);
    setSsoDraft({ ...provider, kind: provider.kind === 'oauth2' ? 'oauth2' : 'oidc' });
    setSsoScopesText(provider.scopes.join(', '));
    setSsoTenantsText(provider.allowed_tenant_ids.join(', '));
    setSsoRoleRows(roleMappingsToRows(provider.role_mappings));
    setSsoClearanceRows(clearanceMappingsToRows(provider.clearance_mappings));
  };

  const add = () => {
    setEditing('');
    setSsoDraft(makeEmptyOidcDraft());
    setSsoScopesText(DEFAULT_OIDC_SCOPES.join(', '));
    setSsoTenantsText('');
    setSsoRoleRows([]);
    setSsoClearanceRows([]);
  };

  const handleSaveSsoProvider = async (e: React.FormEvent) => {
    e.preventDefault();
    const cleanId = editing || idOfName(ssoDraft.name);
    if (!cleanId) {
      toast.error('The name needs a letter or a digit.');
      return;
    }
    if (!editing && ssoProviders.some((provider) => provider.id.toLowerCase() === cleanId)) {
      toast.error('There is a provider with this name already.');
      return;
    }

    setSavingSso(true);
    try {
      const scopes = ssoScopesText
        .split(/[,\s]+/)
        .map((s) => s.trim())
        .filter(Boolean);

      const { client_secret_env: secretEnv, ...draft } = ssoDraft;
      const payload = {
        ...draft,
        ...(secretEnv.trim() ? { client_secret_env: secretEnv.trim() } : {}),
        id: cleanId,
        name: ssoDraft.name.trim() || cleanId,
        scopes: scopes.length > 0 ? scopes : DEFAULT_OIDC_SCOPES,
        allowed_tenant_ids: ssoTenantsText.split(/[,\s]+/).filter(Boolean),
        role_mappings: rowsToRoleMappings(ssoRoleRows),
        clearance_mappings: rowsToClearanceMappings(ssoClearanceRows),
      };

      await apiRequest<unknown>(`/api/v4/auth/sso/providers/${encodeURIComponent(cleanId)}`, {
        method: 'PUT',
        body: payload,
      });
      toast.success(`Saved ${payload.name}`);
      setEditing(null);
      await loadSsoProviders();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'The provider could not be saved');
    } finally {
      setSavingSso(false);
    }
  };

  const handleDeleteSsoProvider = async (provider: OidcProviderConfig) => {
    const isSure = await confirm({
      title: 'Delete this provider?',
      confirmLabel: 'Delete provider',
      message: (
        <>
          Nobody can sign in through <strong>{provider.name || provider.id}</strong> any more. Make sure
          that an administrator can sign in with a password.
        </>
      ),
    });
    if (!isSure) return;
    setDeletingSsoId(provider.id);
    try {
      await apiRequest<unknown>(`/api/v4/auth/sso/providers/${encodeURIComponent(provider.id)}`, {
        method: 'DELETE',
      });
      toast.success(`Deleted ${provider.name || provider.id}`);
      await loadSsoProviders();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'The provider could not be deleted');
    } finally {
      setDeletingSsoId(null);
    }
  };

  // One address for people of many tenants. Then the server asks which of them may come in.
  const isForManyTenants =
    /common|organizations|\{tenantid\}/i.test(ssoDraft.issuer_url) || ssoTenantsText !== '';

  return (
    <div className="space-y-4">
      {confirmDialog}
      {error && (
        <div className="flex items-center justify-between gap-2 rounded-[var(--radius-sm)] border border-[var(--verdict-critical-rule)] bg-[var(--verdict-critical-bg)] px-3.5 py-2.5 text-xs text-[var(--verdict-critical)]">
          <span>{error}</span>
          <button type="button" onClick={() => void loadSsoProviders()} className="g-btn-secondary h-7 px-2 text-[11px]">
            Try again
          </button>
        </div>
      )}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <p className="text-xs text-[var(--color-muted)]">
          People can sign in with Entra ID, Okta, Keycloak, or any other provider that has OpenID Connect.
        </p>
        <button type="button" onClick={add} className="g-btn-primary">
          <Plus className="w-3.5 h-3.5" strokeWidth={1.75} />
          Add provider
        </button>
      </div>

      {ssoProviders.length === 0 ? (
        <p className="g-surface px-4 py-10 text-center text-xs text-[var(--color-muted)]">
          {loadingSso ? 'Loading…' : 'Everybody signs in with a Gantry password.'}
        </p>
      ) : (
        <div className="g-surface overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full min-w-[640px] text-xs text-left border-collapse">
              <thead>
                <tr className="border-b border-[var(--color-rule)] text-[11px] font-medium text-[var(--color-muted)]">
                  <th className="px-4 py-2.5 font-medium">Name</th>
                  <th className="px-4 py-2.5 font-medium">Issuer</th>
                  <th className="px-4 py-2.5 font-medium">New accounts</th>
                  <th className="px-4 py-2.5 font-medium">Second factor</th>
                  <th className="px-4 py-2.5">
                    <span className="sr-only">Actions</span>
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--color-rule)]">
                {ssoProviders.map((provider) => (
                  <tr key={provider.id} className="g-row-hover">
                    <td className="px-4 py-2.5">
                      <span className="font-semibold text-[var(--color-ink)]">{provider.name}</span>
                      {provider.kind === 'saml' ? (
                        <span className="block text-[11px] text-[var(--verdict-critical)]">
                          SAML does not work any more
                        </span>
                      ) : (
                        !provider.enabled && (
                          <span className="block text-[11px] text-[var(--color-muted)]">Off</span>
                        )
                      )}
                    </td>
                    <td className="px-4 py-2.5 text-[var(--color-ink-2)] break-all">{provider.issuer_url}</td>
                    <td className="px-4 py-2.5 text-[var(--color-ink-2)]">
                      {provider.allow_jit_provisioning ? 'Made at first sign-in' : 'Not made'}
                    </td>
                    <td className="px-4 py-2.5 text-[var(--color-ink-2)]">
                      {provider.enforces_mfa ? 'Trusted' : 'If the provider says so'}
                    </td>
                    <td className="px-4 py-2.5 text-right whitespace-nowrap">
                      <button
                        type="button"
                        onClick={() => edit(provider)}
                        className="g-btn-ghost h-7! w-7! p-0!"
                        title="Edit"
                        aria-label={`Edit ${provider.name}`}
                      >
                        <Pencil className="w-3.5 h-3.5" strokeWidth={1.75} />
                      </button>
                      <button
                        type="button"
                        onClick={() => void handleDeleteSsoProvider(provider)}
                        disabled={deletingSsoId === provider.id}
                        className="g-btn-ghost h-7! w-7! p-0! hover:text-[var(--verdict-critical)]! hover:bg-[var(--verdict-critical-bg)]!"
                        title="Delete"
                        aria-label={`Delete ${provider.name}`}
                      >
                        <Trash2 className="w-3.5 h-3.5" strokeWidth={1.75} />
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      <Modal
        open={editing !== null}
        onClose={() => setEditing(null)}
        title={editing ? `Edit ${ssoDraft.name}` : 'Add provider'}
        footer={
          <>
            <button type="button" onClick={() => setEditing(null)} className="g-btn-secondary">
              Cancel
            </button>
            <button type="submit" form="provider-form" disabled={savingSso} className="g-btn-primary">
              {savingSso ? 'Saving…' : 'Save'}
            </button>
          </>
        }
      >
        <form id="provider-form" onSubmit={(e) => void handleSaveSsoProvider(e)} className="space-y-4">
          <Field label="Name" hint="The button on the sign-in page has this name.">
            <input
              type="text"
              required
              value={ssoDraft.name}
              onChange={(e) => change({ name: e.target.value })}
              className="g-input text-xs"
            />
          </Field>
          <Field label="Issuer URL">
            <input
              type="url"
              required
              value={ssoDraft.issuer_url}
              onChange={(e) => change({ issuer_url: e.target.value })}
              placeholder="https://login.microsoftonline.com/<tenant ID>/v2.0"
              className="g-input text-xs"
            />
          </Field>
          {isForManyTenants && (
            <Field
              label="Entra tenants that may sign in"
              hint="Their IDs, with commas between them. This address is for people of every tenant, so without this nobody can sign in."
            >
              <input
                type="text"
                value={ssoTenantsText}
                onChange={(e) => setSsoTenantsText(e.target.value)}
                className="g-input text-xs"
              />
            </Field>
          )}
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <Field label="Client ID">
              <input
                type="text"
                required
                value={ssoDraft.client_id}
                onChange={(e) => change({ client_id: e.target.value })}
                className="g-input text-xs"
              />
            </Field>
            <Field
              label="Variable with the client secret"
              hint={editing ? 'Leave this empty to keep the one it has.' : 'An environment variable of the server.'}
            >
              <input
                type="text"
                value={ssoDraft.client_secret_env}
                onChange={(e) => change({ client_secret_env: e.target.value })}
                placeholder="GANTRY_OIDC_CLIENT_SECRET"
                className="g-input text-xs"
              />
            </Field>
          </div>

          <CheckField
            label="Create an account when someone first signs in"
            hint="It gets the lowest clearance unless a group says otherwise. While this is off, only people who have used this provider before can sign in with it."
            checked={ssoDraft.allow_jit_provisioning}
            onChange={(allow_jit_provisioning) => change({ allow_jit_provisioning })}
          />
          <CheckField
            label="This provider always asks for a second factor"
            hint="Tick this only if it does so for everyone: Gantry cannot check, and will trust every sign-in. Entra ID needs it, because it does not tell Gantry about the second factor."
            checked={ssoDraft.enforces_mfa}
            onChange={(enforces_mfa) => change({ enforces_mfa })}
          />
          <CheckField
            label="People can sign in with this provider"
            checked={ssoDraft.enabled}
            onChange={(enabled) => change({ enabled })}
          />

          <details>
            <summary className="text-xs text-[var(--color-ink-2)] cursor-pointer hover:text-[var(--color-ink)]">
              Roles and clearance from groups
            </summary>
            <div className="mt-4 space-y-4">
              <MappingRowsEditor
                title="Roles"
                valuePlaceholder="approver, admin"
                rows={ssoRoleRows}
                onChange={setSsoRoleRows}
              />
              <MappingRowsEditor
                title="Clearance"
                valuePlaceholder="SECRET"
                rows={ssoClearanceRows}
                onChange={setSsoClearanceRows}
              />
              <Field label="Claim that has the groups">
                <input
                  type="text"
                  value={ssoDraft.group_claim}
                  onChange={(e) => change({ group_claim: e.target.value })}
                  placeholder="groups"
                  className="g-input text-xs"
                />
              </Field>
            </div>
          </details>
          <details>
            <summary className="text-xs text-[var(--color-ink-2)] cursor-pointer hover:text-[var(--color-ink)]">
              More settings
            </summary>
            <div className="mt-4 space-y-4">
              <Field label="Redirect URI" hint="Give this address to the provider too.">
                <input
                  type="url"
                  value={ssoDraft.redirect_uri}
                  onChange={(e) => change({ redirect_uri: e.target.value })}
                  className="g-input text-xs"
                />
              </Field>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <Field label="Protocol">
                  <select
                    value={ssoDraft.kind}
                    onChange={(e) => change({ kind: e.target.value })}
                    className="g-input text-xs"
                  >
                    <option value="oidc">OpenID Connect</option>
                    <option value="oauth2">OAuth 2.0</option>
                  </select>
                </Field>
                <Field label="Scopes">
                  <input
                    type="text"
                    value={ssoScopesText}
                    onChange={(e) => setSsoScopesText(e.target.value)}
                    className="g-input text-xs"
                  />
                </Field>
              </div>
            </div>
          </details>
        </form>
      </Modal>
    </div>
  );
}
