import type { User } from '../api/types';

export const ADMIN_ROLE = 'administration';

/** The roles that give somebody rights. The others that an account can have are labels. */
export const TRANSFER_ROLES = [
  {
    role: 'approver',
    label: 'Approver',
    hint: 'Approves or rejects transfers that somebody else submitted.',
  },
  {
    role: 'auditor',
    label: 'Auditor',
    hint: 'Sees all transfers. With the highest clearance, also the audit log. Cannot approve.',
  },
];

export const hasRole = (roles: string[] | undefined, role: string) =>
  (roles ?? []).some((r) => r.trim().toLowerCase() === role);

/** What somebody may do, in words. */
export function rolesInWords(user: Pick<User, 'is_admin' | 'roles'> | null | undefined): string {
  const names = TRANSFER_ROLES.filter(({ role }) => hasRole(user?.roles, role)).map((r) => r.label);
  if (user?.is_admin) names.unshift('Administrator');
  return names.join(', ') || 'Analyst';
}

/** What the server asks of a new password. */
export const passwordRule = (isStrict: boolean | undefined) =>
  isStrict
    ? 'At least 14 characters, or at least 10 with three of these: upper case, lower case, digits, symbols.'
    : 'At least 8 characters. A few unrelated words are easy to remember and hard to guess.';
