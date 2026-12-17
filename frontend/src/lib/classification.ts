export const TLP_OPTIONS = [
  'TLP:CLEAR',
  'TLP:GREEN',
  'TLP:AMBER',
  'TLP:AMBER+STRICT',
  'TLP:RED',
] as const;

export interface TlpStyle {
  label: string;
  bannerClass: string;
  pillClass: string;
  dotClass: string;
  tokenVar: string;
}

export function getTlpStyle(classification?: string | null): TlpStyle {
  const norm = (classification || 'TLP:CLEAR').toUpperCase();

  if (norm.includes('RED') || norm.includes('SECRET')) {
    return {
      label: classification || 'TLP:RED',
      bannerClass:
        'bg-[var(--color-paper-2)] text-[var(--tlp-red)] border-t-2 border-t-[var(--tlp-red)] border-b border-b-[var(--color-rule)]',
      pillClass:
        'bg-[var(--color-paper-2)] text-[var(--tlp-red)] border-[var(--color-rule-strong)]',
      dotClass: 'bg-[var(--tlp-red)]',
      tokenVar: 'var(--tlp-red)',
    };
  }
  if (norm.includes('AMBER') || norm.includes('RESTRICTED')) {
    return {
      label: classification || 'TLP:AMBER',
      bannerClass:
        'bg-[var(--color-paper-2)] text-[var(--tlp-amber)] border-t-2 border-t-[var(--tlp-amber)] border-b border-b-[var(--color-rule)]',
      pillClass:
        'bg-[var(--color-paper-2)] text-[var(--tlp-amber)] border-[var(--color-rule-strong)]',
      dotClass: 'bg-[var(--tlp-amber)]',
      tokenVar: 'var(--tlp-amber)',
    };
  }
  if (norm.includes('GREEN')) {
    return {
      label: classification || 'TLP:GREEN',
      bannerClass:
        'bg-[var(--color-paper-2)] text-[var(--tlp-green)] border-t-2 border-t-[var(--tlp-green)] border-b border-b-[var(--color-rule)]',
      pillClass:
        'bg-[var(--color-paper-2)] text-[var(--tlp-green)] border-[var(--color-rule-strong)]',
      dotClass: 'bg-[var(--tlp-green)]',
      tokenVar: 'var(--tlp-green)',
    };
  }
  return {
    label: classification || 'TLP:CLEAR',
    bannerClass:
      'bg-[var(--color-paper-2)] text-[var(--tlp-clear)] border-t-2 border-t-[var(--tlp-clear)] border-b border-b-[var(--color-rule)]',
    pillClass:
      'bg-[var(--color-paper-2)] text-[var(--tlp-clear)] border-[var(--color-rule-strong)]',
    dotClass: 'bg-[var(--tlp-clear)]',
    tokenVar: 'var(--tlp-clear)',
  };
}
