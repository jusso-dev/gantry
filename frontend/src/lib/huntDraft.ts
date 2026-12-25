import type { SignatureStatus } from '../api/types';

/** The fields of a signature that somebody was writing, so that trying its rules loses nothing. */
export interface SignatureDraft {
  /** `null` for one that is not saved yet. */
  id: string | null;
  name: string;
  source: string;
  status: SignatureStatus;
  description: string;
}

/** What goes from the Signatures page to Hunt, and back. */
export interface RuleHandover {
  rule: string;
  signature?: SignatureDraft;
}

export interface HuntDraft extends RuleHandover {
  days: number;
}

const keyFor = (username: string) => `gantry-hunt-${username}`;

/** The rules that somebody was typing in this tab. */
export function readHuntDraft(username: string): Partial<HuntDraft> {
  try {
    return JSON.parse(sessionStorage.getItem(keyFor(username)) ?? '{}') as Partial<HuntDraft>;
  } catch {
    return {};
  }
}

export function keepHuntDraft(username: string, draft: HuntDraft): void {
  try {
    sessionStorage.setItem(keyFor(username), JSON.stringify(draft));
  } catch {
    // Without storage, the draft only lasts as long as the page.
  }
}
