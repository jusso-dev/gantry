import { useEffect, useRef } from 'react';
import type { GlobalWsEvent } from '../api/types';

const MIN_INTERVAL_MS = 2000;

/**
 * Reloads when something of `kind` happens on the server, or anything at all. When a lot happens at once, for example
 * while many files are submitted, once every two seconds.
 */
export function useLiveReload(kind: 'submission' | 'alert' | 'any', reload: () => unknown) {
  const latest = useRef(reload);
  useEffect(() => {
    latest.current = reload;
  });

  useEffect(() => {
    let last = 0;
    let timer: number | undefined;
    const onEvent = (e: Event) => {
      const type = (e as CustomEvent<GlobalWsEvent>).detail?.type ?? 'heartbeat';
      const matters = kind === 'any' ? type !== 'heartbeat' : type.startsWith(kind);
      if (!matters || timer !== undefined) return;
      timer = window.setTimeout(
        () => {
          timer = undefined;
          last = Date.now();
          void latest.current();
        },
        Math.max(0, last + MIN_INTERVAL_MS - Date.now())
      );
    };
    window.addEventListener('gantry:ws-event', onEvent);
    return () => {
      window.removeEventListener('gantry:ws-event', onEvent);
      window.clearTimeout(timer);
    };
  }, [kind]);
}
