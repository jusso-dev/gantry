import { useRef, useState } from 'react';
import type { FormEvent } from 'react';
import { Plus } from 'lucide-react';
import { apiRequest } from '../api/client';
import { useToast } from '../context/ToastContext';
import type { DlpAction, DlpCustomRule, DlpPolicy, DlpSeverity } from '../lib/dlpPolicy';
import { useConfirm } from '../hooks/useConfirm';
import { CheckField, Field, FormError, Section } from './Field';
import { Modal } from './Modal';

const ACTIONS: Array<{ value: DlpAction; label: string }> = [
  { value: 'allow', label: 'Allow: do not look for it' },
  { value: 'detect', label: 'Detect: report it' },
  { value: 'redact', label: 'Redact: replace it' },
  { value: 'block', label: 'Block: refuse the file' },
];

const KINDS = [
  {
    key: 'secrets_action',
    label: 'Keys and tokens',
    hint: 'Private keys, and keys and tokens of AWS, GitHub, Google Cloud, Slack, and Stripe. Not passwords.',
  },
  { key: 'financial_action', label: 'Card and bank numbers', hint: 'Card numbers, IBANs, BSBs, ABNs, and ACNs.' },
  {
    key: 'gov_id_action',
    label: 'Government IDs',
    hint: 'Tax file, Medicare, and Australian passport numbers, and US social security numbers.',
  },
  { key: 'pii_action', label: 'Personal data', hint: 'Email addresses and phone numbers.' },
] as const;

const SEVERITIES: DlpSeverity[] = ['low', 'medium', 'high', 'critical'];

type Draft = DlpCustomRule & { key: number };

/** A Gatekeeper profile that uses a DLP policy, and what it makes of it. */
export interface DlpUse {
  profile: string;
  mode: string;
}

const MODES: Record<string, string> = {
  policy: 'does what this policy says',
  detect: 'only reports what this policy would block',
  redact: 'redacts everything that is found',
  block: 'blocks everything that is found',
  off: 'has DLP turned off',
};

let nextKey = 0;
const toDrafts = (rules: DlpCustomRule[]): Draft[] => rules.map((r) => ({ ...r, key: nextKey++ }));

/** An ID for a rule called `name` that is not in `used`. Findings and SIEM events have it. */
function idFor(name: string, used: Set<string>): string {
  const base =
    'CUSTOM-' +
    (name
      .toUpperCase()
      .replace(/[^A-Z0-9]+/g, '-')
      .replace(/^-+|-+$/g, '')
      .slice(0, 48) || 'RULE');
  let id = base;
  for (let n = 2; used.has(id.toLowerCase()); n += 1) id = `${base}-${n}`;
  used.add(id.toLowerCase());
  return id;
}

/** Change `policy`, or make a new one that starts as a copy of one of `policies`. */
export function DlpPolicyDialog({
  policy,
  policies,
  uses,
  onClose,
  onSaved,
}: {
  policy: DlpPolicy | null;
  policies: DlpPolicy[];
  /** Where `policy` is used. */
  uses: DlpUse[];
  onClose: () => void;
  onSaved: (name: string) => void;
}) {
  const toast = useToast();
  const [draft, setDraft] = useState<DlpPolicy>(
    () => policy ?? { ...policies[0], name: '', description: '' }
  );
  const [copied, setCopied] = useState(policies[0]?.name ?? '');
  const [rules, setRules] = useState<Draft[]>(() => toDrafts(draft.custom_rules));
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  /** The rule whose pattern the server refused. */
  const [wrongRule, setWrongRule] = useState<{ key: number; why: string } | null>(null);
  const [isChanged, setIsChanged] = useState(false);
  const [addedRule, setAddedRule] = useState<number | null>(null);
  const addRuleButton = useRef<HTMLButtonElement>(null);
  const { confirm, confirmDialog } = useConfirm();

  const set = <K extends keyof DlpPolicy>(key: K, value: DlpPolicy[K]) => {
    if (key !== 'name' && key !== 'description') setIsChanged(true);
    setDraft((before) => ({ ...before, [key]: value }));
  };
  const changeRules = (change: (before: Draft[]) => Draft[]) => {
    setIsChanged(true);
    setWrongRule(null);
    setRules(change);
  };
  const setRule = (key: number, change: Partial<DlpCustomRule>) =>
    changeRules((before) => before.map((r) => (r.key === key ? { ...r, ...change } : r)));

  const copyFrom = async (name: string) => {
    const source = policies.find((p) => p.name === name);
    if (!source) return;
    const isSure =
      !isChanged ||
      (await confirm({
        title: 'Replace what you entered?',
        confirmLabel: 'Replace',
        message: (
          <>
            Everything but the name and description becomes as it is in <strong>{name}</strong>.
          </>
        ),
      }));
    if (!isSure) return;
    setIsChanged(false);
    setCopied(name);
    setDraft((before) => ({ ...source, name: before.name, description: before.description }));
    setRules(toDrafts(source.custom_rules));
  };

  const redacts =
    KINDS.some(({ key }) => draft[key] === 'redact') || rules.some((r) => r.action === 'redact');

  const save = async (event: FormEvent) => {
    event.preventDefault();
    const name = draft.name.trim().toLowerCase();
    setError(null);
    setWrongRule(null);
    if (!policy && policies.some((p) => p.name === name)) {
      setError(`There is a policy called ${name} already.`);
      return;
    }
    const used = new Set(rules.filter((r) => r.id).map((r) => r.id.toLowerCase()));
    setSaving(true);
    try {
      await apiRequest<unknown>(`/api/v4/dlp/policy/${encodeURIComponent(name)}`, {
        method: 'PUT',
        body: {
          ...draft,
          name,
          custom_rules: rules.map(({ key: _, ...rule }) => ({
            ...rule,
            id: rule.id || idFor(rule.name, used),
          })),
        },
      });
      toast.success(policy ? `Saved ${name}` : `Created ${name}`);
      onSaved(name);
      onClose();
    } catch (err) {
      const why = err instanceof Error ? err.message : 'The policy could not be saved';
      // The server names the rule that it does not take.
      const wrong = rules.find((r) => why.includes(`the rule '${r.name.trim()}' cannot be used: `));
      if (wrong) setWrongRule({ key: wrong.key, why: why.replace(/^.*cannot be used: /, '') });
      else setError(why);
    } finally {
      setSaving(false);
    }
  };

  return (
    <>
      <Modal
        open
        onClose={onClose}
        hasUnsaved={isChanged ? 'always' : 'typed'}
        title={policy ? `Edit ${policy.name}` : 'New DLP policy'}
        maxWidth="max-w-2xl"
        footer={
          <>
            <button type="button" onClick={onClose} className="g-btn-secondary">
              Cancel
            </button>
            <button type="submit" form="dlp-policy" disabled={saving} className="g-btn-primary">
              {saving ? 'Saving…' : policy ? 'Save' : 'Create policy'}
            </button>
          </>
        }
      >
        <form id="dlp-policy" onSubmit={(e) => void save(e)} className="space-y-5">
          <div className="space-y-3">
            {!policy && (
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <Field label="Name" hint="Letters, digits, - and _. It cannot be changed later.">
                  <input
                    type="text"
                    required
                    maxLength={64}
                    pattern="[A-Za-z0-9_\-]+"
                    title="Letters, digits, - and _"
                    autoComplete="off"
                    value={draft.name}
                    onChange={(e) => set('name', e.target.value)}
                    placeholder="cabinet-papers"
                    className="g-input font-mono"
                  />
                </Field>
                <Field label="Start with the settings of">
                  <select
                    value={copied}
                    onChange={(e) => void copyFrom(e.target.value)}
                    className="g-input"
                  >
                    {policies.map((p) => (
                      <option key={p.name} value={p.name}>
                        {p.name}
                      </option>
                    ))}
                  </select>
                </Field>
              </div>
            )}
            <Field label="Description">
              <textarea
                rows={2}
                value={draft.description}
                onChange={(e) => set('description', e.target.value)}
                className="g-textarea"
              />
            </Field>
            <div className="text-xs text-[var(--color-ink-2)] space-y-1">
              {uses.length === 0 ? (
                <p>
                  No Gatekeeper profile uses this policy, so it has no effect yet. Choose it in a profile on
                  the Profiles tab.
                </p>
              ) : (
                <>
                  <p>Used by these Gatekeeper profiles, whose DLP setting comes first:</p>
                  <ul className="list-disc pl-4">
                    {uses.map(({ profile, mode }) => (
                      <li key={profile}>
                        <strong>{profile}</strong> {MODES[mode] ?? mode}
                      </li>
                    ))}
                  </ul>
                </>
              )}
            </div>
            <CheckField
              label="This policy is on"
              hint="While it is off, nothing is looked for where it is used."
              checked={draft.enabled}
              onChange={(v) => set('enabled', v)}
            />
          </div>

          <Section title="What Gantry knows by itself">
            <p className="text-[11px] text-[var(--color-muted)]">
              Directional policies can hold a file for anything that is found, also if it is only reported.
            </p>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              {KINDS.map(({ key, label, hint }) => (
                <Field key={key} label={label} hint={hint}>
                  <select
                    value={draft[key]}
                    onChange={(e) => set(key, e.target.value as DlpAction)}
                    className="g-input"
                  >
                    {ACTIONS.map((a) => (
                      <option key={a.value} value={a.value}>
                        {a.label}
                      </option>
                    ))}
                  </select>
                </Field>
              ))}
            </div>
            {redacts && (
              <Field label="Replace it with">
                <input
                  type="text"
                  maxLength={64}
                  value={draft.redaction_marker}
                  onChange={(e) => set('redaction_marker', e.target.value)}
                  placeholder="[REDACTED]"
                  className="g-input font-mono sm:max-w-xs"
                />
              </Field>
            )}
          </Section>

          <Section title="Own rules">
            <p className="text-[11px] text-[var(--color-muted)]">
              Each looks for a pattern, written as a regular expression. For example,{' '}
              <code className="font-mono">CAB-\d&#123;4,6&#125;</code> finds CAB-20417, and{' '}
              <code className="font-mono">(?i)\bproject wattle\b</code> finds these words in upper or lower
              case.
            </p>
            {rules.map((rule, index) => (
              <div
                key={rule.key}
                role="group"
                aria-label={`Rule ${index + 1}`}
                className="rounded-[var(--radius-sm)] border border-[var(--color-rule)] p-3 space-y-3"
              >
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <Field label="What it finds" compact>
                    <input
                      type="text"
                      required
                      autoFocus={rule.key === addedRule}
                      value={rule.name}
                      onChange={(e) => setRule(rule.key, { name: e.target.value })}
                      placeholder="Cabinet docket"
                      className="g-input"
                    />
                  </Field>
                  <Field
                    label="Pattern"
                    error={wrongRule?.key === rule.key ? wrongRule.why : undefined}
                    compact
                  >
                    <input
                      type="text"
                      required
                      spellCheck={false}
                      autoComplete="off"
                      value={rule.pattern}
                      onChange={(e) => setRule(rule.key, { pattern: e.target.value })}
                      placeholder="CAB-\d{4,6}"
                      className="g-input font-mono"
                    />
                  </Field>
                  <Field label="What happens" compact>
                    <select
                      value={rule.action}
                      onChange={(e) => setRule(rule.key, { action: e.target.value as DlpAction })}
                      className="g-input"
                    >
                      {ACTIONS.map((a) => (
                        <option key={a.value} value={a.value}>
                          {a.value === 'allow' ? 'Off' : a.label}
                        </option>
                      ))}
                    </select>
                  </Field>
                  <Field label="Severity" compact>
                    <select
                      value={rule.severity}
                      onChange={(e) => setRule(rule.key, { severity: e.target.value as DlpSeverity })}
                      className="g-input"
                    >
                      {SEVERITIES.map((severity) => (
                        <option key={severity} value={severity}>
                          {severity[0].toUpperCase() + severity.slice(1)}
                        </option>
                      ))}
                    </select>
                  </Field>
                </div>
                <div className="flex items-center justify-between gap-3">
                  <span className="text-[11px] font-mono text-[var(--color-muted)] truncate">
                    {rule.id}
                  </span>
                  <button
                    type="button"
                    aria-label={`Remove rule ${rule.name || index + 1}`}
                    onClick={() => {
                      changeRules((before) => before.filter((r) => r.key !== rule.key));
                      addRuleButton.current?.focus();
                    }}
                    className="g-btn-ghost h-7 px-2 text-[11px]"
                  >
                    Remove
                  </button>
                </div>
              </div>
            ))}
            {rules.length < 64 && (
              <button
                type="button"
                ref={addRuleButton}
                onClick={() => {
                  const key = nextKey++;
                  setAddedRule(key);
                  changeRules((before) => [
                    ...before,
                    {
                      key,
                      id: '',
                      name: '',
                      pattern: '',
                      category: 'custom',
                      severity: 'high',
                      action: 'block',
                    },
                  ]);
                }}
                className="g-btn-secondary h-8 text-xs"
              >
                <Plus className="w-3.5 h-3.5" strokeWidth={1.75} />
                Add rule
              </button>
            )}
          </Section>
          <FormError>{error}</FormError>
        </form>
      </Modal>
      {confirmDialog}
    </>
  );
}
