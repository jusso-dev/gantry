import type { ClassificationDefinition } from '../api/types';

const TLP_OPTIONS = ['TLP:CLEAR', 'TLP:GREEN', 'TLP:AMBER', 'TLP:AMBER+STRICT', 'TLP:RED'];

export interface ClassificationChoices {
  /** The deployment's markings, lowest first. */
  options: string[];
  /** The marking for something that has no restrictions. */
  unrestricted: string;
  /** Whether Gantry keeps anything with this marking away from outside services. */
  staysInside: (marking: string) => boolean;
}

/** The markings this deployment uses. TLP until the server has said which ones they are. */
export function classificationChoices(
  definition?: ClassificationDefinition | null,
): ClassificationChoices {
  const levels = Array.isArray(definition?.levels) ? definition.levels : [];
  const shown = levels.filter((level) => !level.is_hidden);
  const names = [...shown]
    .sort((a, b) => a.lvl - b.lvl)
    .map((level) => level.name || level.short_name)
    .filter((name) => typeof name === 'string' && name.trim().length > 0);
  const options = names.length > 0 ? Array.from(new Set(names)) : TLP_OPTIONS;
  const unrestricted = definition?.unrestricted?.trim();
  return {
    options,
    unrestricted: unrestricted && options.includes(unrestricted) ? unrestricted : options[0],
    staysInside: (marking) =>
      levels.some((level) => (level.name || level.short_name) === marking && level.outbound_blocked),
  };
}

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
