export interface DocStep {
  title: string;
  body: string;
  actionLabel?: string;
  actionTo?: string;
  code?: {
    label?: string;
    language?: string;
    content: string;
  };
}

export interface DocTable {
  headers: string[];
  rows: Array<{
    cells: string[];
    actionLabel?: string;
    actionTo?: string;
  }>;
}

export interface DocCallout {
  tone: 'info' | 'warn' | 'tip';
  title: string;
  body: string;
}

export interface DocSection {
  id: string;
  heading: string;
  paragraphs?: string[];
  bullets?: string[];
  steps?: DocStep[];
  table?: DocTable;
  callout?: DocCallout;
  code?: {
    label?: string;
    language?: string;
    content: string;
  };
  diagram?: 'architecture' | 'verdicts';
}

export type DocGroup =
  | 'Start here'
  | 'How-to guides'
  | 'Administration & integrations'
  | 'Console reference'
  | 'Reference';

export interface DocPage {
  slug: string;
  group: DocGroup;
  title: string;
  summary: string;
  primaryAction?: {
    label: string;
    to: string;
  };
  sections: DocSection[];
}
