import React, { createContext, useCallback, useContext, useMemo, useState } from 'react';

interface HighlightContextValue {
  highlightedKeys: Set<string>;
  toggleHighlight: (key: string) => void;
  clearHighlights: () => void;
  isHighlighted: (key: string) => boolean;
  hasHighlights: boolean;
}

const HighlightContext = createContext<HighlightContextValue | null>(null);

export function HighlightProvider({
  children,
  highlightMap,
}: {
  children: React.ReactNode;
  highlightMap?: Record<string, string[]>;
}) {
  const [selected, setSelected] = useState<Set<string>>(() => new Set());

  const toggleHighlight = useCallback((key: string) => {
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });
  }, []);

  const clearHighlights = useCallback(() => {
    setSelected(new Set());
  }, []);

  const highlightedKeys = useMemo(() => {
    const expanded = new Set<string>(selected);
    if (highlightMap) {
      for (const k of selected) {
        const linked = highlightMap[k];
        if (linked) {
          for (const item of linked) expanded.add(item);
        }
      }
    }
    return expanded;
  }, [selected, highlightMap]);

  const isHighlighted = useCallback((key: string) => highlightedKeys.has(key), [highlightedKeys]);

  return (
    <HighlightContext.Provider
      value={{
        highlightedKeys,
        toggleHighlight,
        clearHighlights,
        isHighlighted,
        hasHighlights: selected.size > 0,
      }}
    >
      {children}
    </HighlightContext.Provider>
  );
}

export function useHighlight(): HighlightContextValue {
  const ctx = useContext(HighlightContext);
  if (!ctx) {
    return {
      highlightedKeys: new Set(),
      toggleHighlight: () => {},
      clearHighlights: () => {},
      isHighlighted: () => false,
      hasHighlights: false,
    };
  }
  return ctx;
}
