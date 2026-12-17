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
}

export function getTlpStyle(classification?: string | null): TlpStyle {
  const norm = (classification || 'TLP:CLEAR').toUpperCase();

  if (norm.includes('RED') || norm.includes('SECRET')) {
    return {
      label: classification || 'TLP:RED',
      bannerClass: 'bg-red-700 text-white border-b border-red-800',
      pillClass:
        'bg-red-100 text-red-800 border-red-300 dark:bg-red-950/80 dark:text-red-300 dark:border-red-800',
      dotClass: 'bg-red-500',
    };
  }
  if (norm.includes('AMBER') || norm.includes('RESTRICTED')) {
    return {
      label: classification || 'TLP:AMBER',
      bannerClass: 'bg-amber-500 text-slate-950 border-b border-amber-600',
      pillClass:
        'bg-amber-100 text-amber-900 border-amber-300 dark:bg-amber-950/80 dark:text-amber-300 dark:border-amber-800',
      dotClass: 'bg-amber-500',
    };
  }
  if (norm.includes('GREEN')) {
    return {
      label: classification || 'TLP:GREEN',
      bannerClass: 'bg-emerald-700 text-white border-b border-emerald-800',
      pillClass:
        'bg-emerald-100 text-emerald-800 border-emerald-300 dark:bg-emerald-950/80 dark:text-emerald-300 dark:border-emerald-800',
      dotClass: 'bg-emerald-500',
    };
  }
  return {
    label: classification || 'TLP:CLEAR',
    bannerClass:
      'bg-slate-200 text-slate-800 border-b border-slate-300 dark:bg-slate-900 dark:text-slate-200 dark:border-slate-800',
    pillClass:
      'bg-slate-100 text-slate-700 border-slate-300 dark:bg-slate-800 dark:text-slate-300 dark:border-slate-700',
    dotClass: 'bg-slate-400',
  };
}
