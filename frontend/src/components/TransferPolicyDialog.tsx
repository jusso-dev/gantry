import { useState } from 'react';
import type { FormEvent, ReactNode } from 'react';
import { Plus, X } from 'lucide-react';
import { apiRequest } from '../api/client';
import { useToast } from '../context/ToastContext';
import { linesOf } from '../lib/records';
import { ONE_WAY_POLICY, readTransferPolicy } from '../lib/transferPolicy';
import type { TransferPolicy } from '../lib/transferPolicy';
import { CheckField, Field } from './Field';
import { Modal } from './Modal';
import { NumberInput } from './NumberInput';

interface Label {
  key: number;
  label: string;
  marking: string;
}

let nextKey = 0;
const toLabels = (map: Record<string, string>): Label[] =>
  Object.entries(map).map(([label, marking]) => ({ key: nextKey++, label, marking }));

function Section({ title, children }: { title: string; children: ReactNode }) {
  return (
    <fieldset className="border-t border-[var(--color-rule)] pt-4 space-y-3">
      <legend className="float-left w-full mb-3 text-xs font-semibold text-[var(--color-ink)]">
        {title}
      </legend>
      <div className="clear-both space-y-3">{children}</div>
    </fieldset>
  );
}

/** Change `policy`, or make a new one that starts as a copy of one of `policies`. */
export function TransferPolicyDialog({
  policy,
  policies,
  markings,
  onClose,
  onSaved,
}: {
  policy: TransferPolicy | null;
  policies: TransferPolicy[];
  /** The markings of this deployment, lowest first. */
  markings: string[];
  onClose: () => void;
  onSaved: (saved: TransferPolicy) => void;
}) {
  const toast = useToast();
  const [draft, setDraft] = useState<TransferPolicy>(
    () => policy ?? { ...(policies[0] ?? readTransferPolicy({})), name: '', description: '' }
  );
  const [copied, setCopied] = useState(policies[0]?.name ?? '');
  const [words, setWords] = useState(draft.dirty_words.join('\n'));
  const [caveats, setCaveats] = useState(draft.blocked_caveats.join('\n'));
  const [passwords, setPasswords] = useState(draft.decryption_passwords.join('\n'));
  const [showPasswords, setShowPasswords] = useState(false);
  const [labels, setLabels] = useState<Label[]>(() => toLabels(draft.mip_label_map));
  const [saving, setSaving] = useState(false);

  const set = <K extends keyof TransferPolicy>(key: K, value: TransferPolicy[K]) =>
    setDraft((before) => ({ ...before, [key]: value }));
  const setLabel = (key: number, change: Partial<Label>) =>
    setLabels((before) => before.map((l) => (l.key === key ? { ...l, ...change } : l)));

  const copyFrom = (name: string) => {
    const source = policies.find((p) => p.name === name);
    if (!source) return;
    setCopied(name);
    setDraft((before) => ({ ...source, name: before.name, description: before.description }));
    setWords(source.dirty_words.join('\n'));
    setCaveats(source.blocked_caveats.join('\n'));
    setPasswords(source.decryption_passwords.join('\n'));
    setLabels(toLabels(source.mip_label_map));
  };

  const isOneWay = policy?.name === ONE_WAY_POLICY;
  const passwordCount = linesOf(passwords).length;
  // A marking with a caveat or group cannot be chosen here, but must not be lost either.
  const choices = (marking: string) =>
    marking === '' || markings.includes(marking) ? markings : [marking, ...markings];

  const save = async (event: FormEvent) => {
    event.preventDefault();
    const name = draft.name.trim().toLowerCase();
    if (!policy && policies.some((p) => p.name === name)) {
      toast.error(`There is a policy called ${name} already.`);
      return;
    }
    const used = labels.filter((l) => l.label.trim() !== '');
    const incomplete = used.find((l) => l.marking === '');
    if (incomplete) {
      toast.error(`Choose the marking for the label "${incomplete.label.trim()}".`);
      return;
    }
    setSaving(true);
    try {
      const saved = await apiRequest<unknown>(`/api/v4/transfer/policy/${encodeURIComponent(name)}`, {
        method: 'PUT',
        body: {
          ...draft,
          name,
          dirty_words: linesOf(words),
          blocked_caveats: linesOf(caveats),
          decryption_passwords: linesOf(passwords),
          mip_label_map: Object.fromEntries(used.map((l) => [l.label.trim(), l.marking])),
        },
      });
      toast.success(policy ? `Saved ${name}` : `Created ${name}`);
      onSaved(readTransferPolicy(saved));
      onClose();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'The policy could not be saved');
    } finally {
      setSaving(false);
    }
  };

  return (
    <Modal
      open
      onClose={onClose}
      title={policy ? `Edit ${policy.name}` : 'New transfer policy'}
      maxWidth="max-w-2xl"
      footer={
        <>
          <button type="button" onClick={onClose} className="g-btn-secondary">
            Cancel
          </button>
          <button type="submit" form="transfer-policy" disabled={saving} className="g-btn-primary">
            {saving ? 'Saving…' : policy ? 'Save' : 'Create policy'}
          </button>
        </>
      }
    >
      <form id="transfer-policy" onSubmit={(e) => void save(e)} className="space-y-5">
        <div className="space-y-3">
          {policy ? (
            <p className="text-xs text-[var(--color-muted)]">
              Changes also count for transfers that are waiting for approval.
            </p>
          ) : (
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
                  placeholder="partner-exchange"
                  className="g-input font-mono"
                />
              </Field>
              <Field label="Start with the settings of">
                <select value={copied} onChange={(e) => copyFrom(e.target.value)} className="g-input">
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
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <Field label="From" hint="Suggested in the transfer form. It limits nothing.">
              <input
                type="text"
                value={draft.source_domain}
                onChange={(e) => set('source_domain', e.target.value)}
                className="g-input"
              />
            </Field>
            <Field label="To" hint="Suggested in the transfer form. It limits nothing.">
              <input
                type="text"
                value={draft.target_domain}
                onChange={(e) => set('target_domain', e.target.value)}
                className="g-input"
              />
            </Field>
          </div>
        </div>

        <Section title="Which way files may go">
          <CheckField
            label="To a system with a higher classification"
            checked={draft.allow_low_to_high}
            onChange={(v) => set('allow_low_to_high', v)}
          />
          <CheckField
            label="To a system with a lower classification"
            hint={
              isOneWay
                ? 'This policy is for one direction. Make a new one if files have to go down.'
                : undefined
            }
            disabled={isOneWay}
            checked={draft.allow_high_to_low}
            onChange={(v) => set('allow_high_to_low', v)}
          />
          <CheckField
            label="To a system with the same classification"
            checked={draft.allow_lateral}
            onChange={(v) => set('allow_lateral', v)}
          />
          <Field
            label="Highest classification of the destination"
            hint="Transfers to anything higher are refused."
          >
            <select
              value={draft.max_target_classification}
              onChange={(e) => set('max_target_classification', e.target.value)}
              className="g-input sm:max-w-xs"
            >
              <option value="">No limit</option>
              {choices(draft.max_target_classification).map((marking) => (
                <option key={marking} value={marking}>
                  {marking}
                </option>
              ))}
            </select>
          </Field>
        </Section>

        <Section title="Approval">
          <CheckField
            label="Files that go to a lower classification need approval"
            checked={draft.require_human_approval_high_to_low}
            onChange={(v) => set('require_human_approval_high_to_low', v)}
          />
          <CheckField
            label="Files that go to a higher classification need approval"
            checked={draft.require_human_approval_low_to_high}
            onChange={(v) => set('require_human_approval_low_to_high', v)}
          />
          <Field
            label="People who have to approve"
            hint="Each has to be somebody else, and nobody can approve their own transfer. This also counts for files that are held for another reason."
          >
            <NumberInput
              min={1}
              max={10}
              value={draft.required_approvals}
              onChange={(v) => set('required_approvals', v)}
              className="g-input w-24!"
            />
          </Field>
          <CheckField
            label="Administrators may release files that failed a check"
            hint={
              isOneWay
                ? 'This policy does not allow it.'
                : 'They have to give a reason, and it is recorded as an urgent override.'
            }
            disabled={isOneWay}
            checked={draft.allow_urgent_override}
            onChange={(v) => set('allow_urgent_override', v)}
          />
        </Section>

        <Section title="What has to be true of a file">
          <CheckField
            label="It was cleaned"
            hint="Active content such as macros and scripts is taken out before release."
            checked={draft.require_cdr_before_release}
            onChange={(v) => set('require_cdr_before_release', v)}
          />
          <CheckField
            label="It has no sensitive data"
            hint="What counts as such is set in the DLP policy of the Gatekeeper profile."
            checked={draft.require_dlp_clean}
            onChange={(v) => set('require_dlp_clean', v)}
          />
          <CheckField
            label="It is not marked higher than declared, or than the destination allows"
            hint="Markings are looked for in the text, properties, and Purview labels of the file."
            checked={draft.enforce_content_marking_match}
            onChange={(v) => set('enforce_content_marking_match', v)}
          />
        </Section>

        <Section title="What holds a file for review">
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <Field
              label="Words and phrases"
              hint="One on each line, such as project names. Whole words, in upper or lower case."
            >
              <textarea
                rows={5}
                spellCheck={false}
                value={words}
                onChange={(e) => setWords(e.target.value)}
                className="g-textarea"
              />
            </Field>
            <Field label="Caveats" hint="One on each line, such as AUSTEO or REL TO.">
              <textarea
                rows={5}
                spellCheck={false}
                value={caveats}
                onChange={(e) => setCaveats(e.target.value)}
                className="g-textarea font-mono"
              />
            </Field>
          </div>
          <Field label="Files that Purview encrypted" hint="Gantry cannot look into them.">
            <select
              value={draft.rms_encrypted_policy}
              onChange={(e) => set('rms_encrypted_policy', e.target.value === 'block' ? 'block' : 'hold')}
              className="g-input sm:max-w-xs"
            >
              <option value="hold">Hold for review</option>
              <option value="block">Refuse</option>
            </select>
          </Field>
        </Section>

        <Section title="Purview sensitivity labels">
          <p className="text-[11px] text-[var(--color-muted)]">
            Say which marking a label stands for. A label is held if it is not listed here and its name has no
            marking in it.
          </p>
          {labels.map((l, index) => (
            <div key={l.key} className="flex items-center gap-2">
              <input
                type="text"
                aria-label={`Name or ID of label ${index + 1}`}
                placeholder="Name or ID"
                value={l.label}
                onChange={(e) => setLabel(l.key, { label: e.target.value })}
                className="g-input flex-1 min-w-0"
              />
              <select
                aria-label={`Marking of label ${index + 1}`}
                value={l.marking}
                onChange={(e) => setLabel(l.key, { marking: e.target.value })}
                className="g-input w-48!"
              >
                <option value="">Choose a marking</option>
                {choices(l.marking).map((marking) => (
                  <option key={marking} value={marking}>
                    {marking}
                  </option>
                ))}
              </select>
              <button
                type="button"
                aria-label={`Remove label ${l.label || index + 1}`}
                onClick={() => setLabels((before) => before.filter((other) => other.key !== l.key))}
                className="g-btn-ghost h-8 w-8 p-0! shrink-0"
              >
                <X className="w-3.5 h-3.5" strokeWidth={1.75} />
              </button>
            </div>
          ))}
          <button
            type="button"
            onClick={() => setLabels((before) => [...before, { key: nextKey++, label: '', marking: '' }])}
            className="g-btn-secondary h-8 text-xs"
          >
            <Plus className="w-3.5 h-3.5" strokeWidth={1.75} />
            Add label
          </button>
        </Section>

        <Section title="Locked files">
          {showPasswords ? (
            <Field
              label="Passwords to try"
              hint="One on each line. Gantry tries them on locked archives, PDF, and Office files."
            >
              <textarea
                rows={4}
                spellCheck={false}
                autoComplete="off"
                value={passwords}
                onChange={(e) => setPasswords(e.target.value)}
                className="g-textarea font-mono"
              />
            </Field>
          ) : (
            <div className="flex items-center justify-between gap-3 text-xs text-[var(--color-ink-2)]">
              <span>
                {passwordCount === 0
                  ? 'No passwords to try. Locked files need the password from whoever sends them.'
                  : passwordCount === 1
                    ? '1 password to try on locked files.'
                    : `${passwordCount} passwords to try on locked files.`}
              </span>
              <button
                type="button"
                onClick={() => setShowPasswords(true)}
                className="g-btn-secondary h-8 text-xs shrink-0"
              >
                {passwordCount === 0 ? 'Add passwords' : 'Show and change'}
              </button>
            </div>
          )}
        </Section>
      </form>
    </Modal>
  );
}
