import { useCallback, useState } from 'react';
import type { ReactNode } from 'react';
import { ConfirmModal } from '../components/Modal';

interface Question {
  title: string;
  message: ReactNode;
  confirmLabel: string;
  variant?: 'danger' | 'primary';
}

/**
 * Asks before something that cannot be undone. Render `confirmDialog`, and call
 * `if (!(await confirm({ … }))) return;`.
 */
export function useConfirm() {
  const [pending, setPending] = useState<(Question & { answer: (yes: boolean) => void }) | null>(null);

  const confirm = useCallback(
    (question: Question) =>
      new Promise<boolean>((resolve) => {
        setPending({ ...question, answer: resolve });
      }),
    []
  );

  const answer = (yes: boolean) => {
    pending?.answer(yes);
    setPending(null);
  };

  const confirmDialog = (
    <ConfirmModal
      open={pending !== null}
      onClose={() => answer(false)}
      onConfirm={() => answer(true)}
      title={pending?.title ?? ''}
      message={pending?.message}
      confirmLabel={pending?.confirmLabel}
      variant={pending?.variant}
    />
  );
  return { confirm, confirmDialog };
}
