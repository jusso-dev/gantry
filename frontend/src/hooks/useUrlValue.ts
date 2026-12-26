import { useCallback } from 'react';
import { useSearchParams } from 'react-router-dom';

/** A tab or a filter that is kept in the address, so that a link shows the same and a reload keeps it. */
export function useUrlValue(key: string, initial = ''): [string, (value: string) => void] {
  const [params, setParams] = useSearchParams();
  const set = useCallback(
    (value: string) =>
      setParams(
        (before) => {
          const after = new URLSearchParams(before);
          if (value === initial) after.delete(key);
          else after.set(key, value);
          return after;
        },
        { replace: true }
      ),
    [setParams, key, initial]
  );
  return [params.get(key) ?? initial, set];
}
