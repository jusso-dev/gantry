import type { DocGroup, DocPage } from './types';
import { PAGES as START_PAGES } from './pages/start';
import { PAGES as ANALYSE_PAGES } from './pages/howtoAnalyse';
import { PAGES as GATEKEEPER_PAGES } from './pages/howtoGatekeeper';
import { PAGES as TRANSFER_PAGES } from './pages/howtoTransfers';
import { PAGES as DRIVE_PAGES } from './pages/howtoDrives';
import { PAGES as AI_MODEL_PAGES } from './pages/howtoAiModels';
import { PAGES as AI_TEXT_PAGES } from './pages/howtoAiText';
import { PAGES as HUNT_PAGES } from './pages/howtoHunt';
import { PAGES as LOOK_BACK_PAGES } from './pages/howtoLookBack';
import { PAGES as STORAGE_PAGES } from './pages/howtoStorage';
import { PAGES as ADMIN_PAGES } from './pages/admin';
import { PAGES as CONSOLE_SYSTEM_PAGES } from './pages/consoleSystem';
import { PAGES as CONSOLE_DETECTION_PAGES } from './pages/consoleDetection';
import { PAGES as CONFIGURATION_PAGES } from './pages/configuration';
import { PAGES as API_DETECTION_PAGES } from './pages/apiDetection';
import { PAGES as GLOSSARY_PAGES } from './pages/glossary';

export type { DocCallout, DocGroup, DocPage, DocSection, DocStep, DocTable } from './types';
export { GITHUB_URL } from './pages/start';

export const DOC_GROUPS: DocGroup[] = [
  'Start here',
  'How-to guides',
  'Administration & integrations',
  'Console reference',
  'Reference',
];

const ALL_PAGES: DocPage[] = [
  ...START_PAGES,
  ...ANALYSE_PAGES,
  ...GATEKEEPER_PAGES,
  ...TRANSFER_PAGES,
  ...DRIVE_PAGES,
  ...STORAGE_PAGES,
  ...HUNT_PAGES,
  ...AI_MODEL_PAGES,
  ...AI_TEXT_PAGES,
  ...LOOK_BACK_PAGES,
  ...ADMIN_PAGES,
  ...CONSOLE_SYSTEM_PAGES,
  ...CONSOLE_DETECTION_PAGES,
  ...CONFIGURATION_PAGES,
  ...API_DETECTION_PAGES,
  ...GLOSSARY_PAGES,
];

// Console reference pages follow the console's navigation rail; pages not listed keep source order.
const CONSOLE_ORDER = [
  'console-navigation',
  'console-sign-in',
  'console-overview',
  'console-clean-file',
  'console-gatekeeper',
  'console-transfers',
  'console-transfers-identity',
  'console-public-share',
  'console-policies',
  'console-submit',
  'console-submissions',
  'console-submission-detail',
  'console-alerts',
  'console-search',
  'console-services',
  'console-signatures',
  'console-heuristics',
  'console-workflows',
  'console-lists',
  'console-status',
  'console-users',
  'console-account',
  'console-knowledge-centre',
];

function orderWithinGroup(pages: DocPage[]): DocPage[] {
  const rank = (p: DocPage) => {
    const i = CONSOLE_ORDER.indexOf(p.slug);
    return i === -1 ? CONSOLE_ORDER.length : i;
  };
  return [...pages].sort((a, b) => rank(a) - rank(b));
}

// Pages are grouped (stable within a group) so sidebar order and Previous/Next agree.
export const DOC_PAGES: DocPage[] = DOC_GROUPS.flatMap((group) => {
  const pages = ALL_PAGES.filter((p) => p.group === group);
  return group === 'Console reference' ? orderWithinGroup(pages) : pages;
});

export function findDocPage(slug?: string): DocPage {
  if (!slug) return DOC_PAGES[0];
  return DOC_PAGES.find((p) => p.slug === slug) ?? DOC_PAGES[0];
}
