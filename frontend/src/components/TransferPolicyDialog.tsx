import { useRef, useState } from 'react';
import type { FormEvent } from 'react';
import { Plus, X } from 'lucide-react';
import { apiRequest } from '../api/client';
import { useToast } from '../context/ToastContext';
import { linesOf } from '../lib/records';
import { ONE_WAY_POLICY, readTransferPolicy } from '../lib/transferPolicy';
import type { TransferPolicy } from '../lib/transferPolicy';
import { useConfirm } from '../hooks/useConfirm';
import { CheckField, Field, FormError, Section } from './Field';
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

/** As many as Gantry tries on one file. */
const MAX_PASSWORDS = 32;

/** What `after` no longer protects against, compared with `before`. */
function weakened(before: TransferPolicy, after: TransferPolicy): string[] {
  const lost: string[] = [];
  const off = (key: keyof TransferPolicy) => before[key] === true && after[key] === false;
  const on = (key: keyof TransferPolicy) => before[key] === false && after[key] === true;
  if (on('allow_high_to_low')) lost.push('Files may go to a lower classification.');
  if (off('require_human_approval_high_to_low'))
    lost.push('Files that go to a lower classification no longer need approval.');
  if (after.required_approvals < before.required_approvals)
    lost.push(
      `${after.required_approvals} instead of ${before.required_approvals} people have to approve.`
    );
  if (off('require_look_before_approval'))
    lost.push('Reviewers may approve a file without looking at its content.');
  if (on('allow_urgent_override')) lost.push('Administrators may release files against this policy.');
  if (off('require_cdr_before_release')) lost.push('Files are released without being cleaned.');
  if (off('require_dlp_clean')) lost.push('Files with sensitive data are no longer held.');
  if (off('enforce_content_marking_match')) lost.push('Files that are marked too high are no longer held.');
  return lost;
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
    () =>
      policy ?? {
        ...(policies[0] ?? readTransferPolicy({})),
        name: '',
        description: '',
        // Those are for the partners of the other policy.
        decryption_passwords: [],
      }
  );
  const [copied, setCopied] = useState(policies[0]?.name ?? '');
  const [words, setWords] = useState(draft.dirty_words.join('\n'));
  const [caveats, setCaveats] = useState(draft.blocked_caveats.join('\n'));
  const [passwords, setPasswords] = useState(draft.decryption_passwords.join('\n'));
  const [showPasswords, setShowPasswords] = useState(false);
  const [labels, setLabels] = useState<Label[]>(() => toLabels(draft.mip_label_map));
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  /** The label that something is wrong with. */
  const [wrongLabel, setWrongLabel] = useState<{ key: number; why: string } | null>(null);
  /** Whether settings were changed that starting from another policy would replace. */
  const [isChanged, setIsChanged] = useState(false);
  const [addedLabel, setAddedLabel] = useState<number | null>(null);
  const addLabelButton = useRef<HTMLButtonElement>(null);
  const { confirm, confirmDialog } = useConfirm();

  const set = <K extends keyof TransferPolicy>(key: K, value: TransferPolicy[K]) => {
    if (key !== 'name' && key !== 'description') setIsChanged(true);
    setDraft((before) => ({ ...before, [key]: value }));
  };
  const changeLabels = (change: (before: Label[]) => Label[]) => {
    setIsChanged(true);
    setWrongLabel(null);
    setLabels(change);
  };
  const setLabel = (key: number, change: Partial<Label>) =>
    changeLabels((before) => before.map((l) => (l.key === key ? { ...l, ...change } : l)));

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
    setWords(source.dirty_words.join('\n'));
    setCaveats(source.blocked_caveats.join('\n'));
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
    setError(null);
    setWrongLabel(null);
    if (!policy && policies.some((p) => p.name === name)) {
      setError(`There is a policy called ${name} already.`);
      return;
    }
    const used = labels
      .map((l) => ({ ...l, label: l.label.trim() }))
      .filter((l) => l.label !== '' || l.marking !== '');
    for (const [index, l] of used.entries()) {
      const isTwice = used.slice(0, index).some((o) => o.label.toLowerCase() === l.label.toLowerCase());
      const why =
        l.label === ''
          ? 'Enter the name or ID of this label.'
          : l.marking === ''
            ? `Choose the marking for the label "${l.label}".`
            : isTwice
              ? `"${l.label}" is listed twice.`
              : null;
      if (why) {
        setWrongLabel({ key: l.key, why });
        return;
      }
    }
    if (linesOf(passwords).length > MAX_PASSWORDS) {
      setError(`Gantry tries ${MAX_PASSWORDS} passwords on a file. Remove some.`);
      return;
    }
    const body: TransferPolicy = {
      ...draft,
      name,
      dirty_words: linesOf(words),
      blocked_caveats: linesOf(caveats),
      decryption_passwords: linesOf(passwords),
      mip_label_map: Object.fromEntries(used.map((l) => [l.label, l.marking])),
    };
    const lost = policy ? weakened(policy, body) : [];
    if (
      lost.length > 0 &&
      !(await confirm({
        title: 'Make this policy weaker?',
        confirmLabel: 'Save anyway',
        message: (
          <ul className="list-disc pl-4 space-y-1">
            {lost.map((what) => (
              <li key={what}>{what}</li>
            ))}
          </ul>
        ),
      }))
    ) {
      return;
    }
    setSaving(true);
    try {
      const saved = await apiRequest<unknown>(`/api/v4/transfer/policy/${encodeURIComponent(name)}`, {
        method: 'PUT',
        body,
      });
      toast.success(policy ? `Saved ${name}` : `Created ${name}`);
      onSaved(readTransferPolicy(saved));
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'The policy could not be saved');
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
        title={policy ? `Edit ${policy.name}` : 'New directional policy'}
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
                Directions, the highest classification, and more approvals also count for transfers that are
                waiting. Words, caveats, labels, and passwords count only for new ones.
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
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <Field label="Source domain" hint="Suggested in the transfer form. It limits nothing.">
                <input
                  type="text"
                  value={draft.source_domain}
                  onChange={(e) => set('source_domain', e.target.value)}
                  className="g-input"
                />
              </Field>
              <Field label="Target domain" hint="Suggested in the transfer form. It limits nothing.">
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
              hint="Transfers to anything higher are held. Only an administrator can release them, if that is allowed below."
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
              label="Reviewers have to look at the content first"
              hint="They can approve a file only after Gantry showed them all of its text, as it would leave. When they looked is recorded with their decision."
              checked={draft.require_look_before_approval}
              onChange={(v) => set('require_look_before_approval', v)}
            />
            <CheckField
              label="Administrators may release files against this policy"
              hint={
                isOneWay
                  ? 'This policy does not allow it.'
                  : 'That covers failed checks, the highest classification, and directions that are off, except to a lower classification. They have to give a reason, and it is recorded as an urgent override.'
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
              hint="Anything that the DLP policy finds holds the file, even if that policy only reports or redacts it. Only an administrator can then release it, if that is allowed above."
              checked={draft.require_dlp_clean}
              onChange={(v) => set('require_dlp_clean', v)}
            />
            <CheckField
              label="It is not marked higher than declared, or than the destination allows"
              hint="Markings are looked for in the text, properties, and security labels of the file."
              checked={draft.enforce_content_marking_match}
              onChange={(v) => set('enforce_content_marking_match', v)}
            />
          </Section>

          <Section title="What holds a file for review">
            <p className="text-[11px] text-[var(--color-muted)]">
              Only an administrator can release these files, and only if that is allowed under Approval.
            </p>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <Field
                label="Words and phrases"
                hint="One on each line, such as project names. Whole words, in upper or lower case."
              >
                <textarea
                  rows={5}
                  spellCheck={false}
                  value={words}
                  onChange={(e) => {
                    setIsChanged(true);
                    setWords(e.target.value);
                  }}
                  className="g-textarea"
                />
              </Field>
              <Field label="Caveats" hint="One on each line, such as AUSTEO or REL TO.">
                <textarea
                  rows={5}
                  spellCheck={false}
                  value={caveats}
                  onChange={(e) => {
                    setIsChanged(true);
                    setCaveats(e.target.value);
                  }}
                  className="g-textarea font-mono"
                />
              </Field>
            </div>
            <Field
              label="Files that Purview encrypted"
              hint="Gantry cannot look into them, so nobody can release them."
            >
              <select
                value={draft.rms_encrypted_policy}
                onChange={(e) => set('rms_encrypted_policy', e.target.value === 'block' ? 'block' : 'hold')}
                className="g-input sm:max-w-xs"
              >
                <option value="hold">Hold: it can be rejected, not released</option>
                <option value="block">Refuse at once</option>
              </select>
            </Field>
          </Section>

          <Section title="Security labels">
            <p className="text-[11px] text-[var(--color-muted)]">
              Say which marking a label stands for: one of Microsoft Purview, by name or ID, or one of
              NATO or another partner (STANAG 4774), such as NATO RESTRICTED. A file is held if its
              label is not listed here and does not say which marking it is.
            </p>
            {labels.map((l, index) => (
              <div key={l.key}>
                <div className="flex flex-wrap sm:flex-nowrap items-center gap-2">
                  <input
                    type="text"
                    autoFocus={l.key === addedLabel}
                    aria-label={`Name or ID of label ${index + 1}`}
                    aria-invalid={wrongLabel?.key === l.key || undefined}
                    placeholder="Name or ID"
                    value={l.label}
                    onChange={(e) => setLabel(l.key, { label: e.target.value })}
                    className="g-input basis-full sm:basis-0 sm:flex-1 min-w-0"
                  />
                  <select
                    aria-label={`Marking of label ${index + 1}`}
                    value={l.marking}
                    onChange={(e) => setLabel(l.key, { marking: e.target.value })}
                    className="g-input flex-1 sm:flex-none sm:w-52!"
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
                    onClick={() => {
                      changeLabels((before) => before.filter((other) => other.key !== l.key));
                      addLabelButton.current?.focus();
                    }}
                    className="g-btn-ghost h-9 w-9 p-0! shrink-0"
                  >
                    <X className="w-3.5 h-3.5" strokeWidth={1.75} />
                  </button>
                </div>
                {wrongLabel?.key === l.key && (
                  <p
                    role="alert"
                    ref={(shown) => shown?.scrollIntoView({ block: 'nearest' })}
                    className="mt-1 text-[11px] text-[var(--verdict-critical)]"
                  >
                    {wrongLabel.why}
                  </p>
                )}
              </div>
            ))}
            <button
              type="button"
              ref={addLabelButton}
              onClick={() => {
                const key = nextKey++;
                setAddedLabel(key);
                changeLabels((before) => [...before, { key, label: '', marking: '' }]);
              }}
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
                hint={`One on each line, at most ${MAX_PASSWORDS}. Gantry tries them on locked ZIP, 7z, and PDF files (on 7z only the first 8). Locked Office files cannot be opened.`}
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
                    ? 'No passwords to try. Locked ZIP, 7z, and PDF files need the password from whoever sends them.'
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
          <FormError>{error}</FormError>
        </form>
      </Modal>
      {confirmDialog}
    </>
  );
}
