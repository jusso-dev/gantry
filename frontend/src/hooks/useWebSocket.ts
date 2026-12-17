import { useEffect, useRef, useState } from 'react';

export type WsStatus = 'idle' | 'connecting' | 'open' | 'reconnecting' | 'closed';

export function useWebSocket<TEvent>(
  path: string | null,
  onEvent: (event: TEvent) => void
): { status: WsStatus } {
  const [status, setStatus] = useState<WsStatus>(path ? 'connecting' : 'idle');
  const onEventRef = useRef(onEvent);
  onEventRef.current = onEvent;

  useEffect(() => {
    if (!path) {
      setStatus('idle');
      return;
    }

    let closedByUser = false;
    let ws: WebSocket | null = null;
    let retryTimer: number | null = null;
    let attempt = 0;

    const connect = () => {
      if (closedByUser) return;
      setStatus(attempt === 0 ? 'connecting' : 'reconnecting');

      const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
      const url = path.startsWith('ws') ? path : `${proto}//${window.location.host}${path}`;

      try {
        ws = new WebSocket(url);
      } catch {
        scheduleRetry();
        return;
      }

      ws.onopen = () => {
        attempt = 0;
        setStatus('open');
      };

      ws.onmessage = (evt) => {
        try {
          const parsed = JSON.parse(evt.data as string) as TEvent;
          onEventRef.current(parsed);
        } catch {
          // ignore malformed frames
        }
      };

      ws.onerror = () => {
        // onclose will handle reconnect
      };

      ws.onclose = () => {
        if (closedByUser) {
          setStatus('closed');
          return;
        }
        scheduleRetry();
      };
    };

    const scheduleRetry = () => {
      if (closedByUser) return;
      attempt += 1;
      const base = Math.min(1000 * Math.pow(2, attempt - 1), 15000);
      const jitter = Math.floor(Math.random() * 500);
      setStatus('reconnecting');
      retryTimer = window.setTimeout(connect, base + jitter);
    };

    connect();

    return () => {
      closedByUser = true;
      if (retryTimer !== null) window.clearTimeout(retryTimer);
      if (ws) {
        try {
          ws.close();
        } catch {
          // ignore
        }
      }
    };
  }, [path]);

  return { status };
}
