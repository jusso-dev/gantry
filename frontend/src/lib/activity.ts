/**
 * Tells requests a person caused apart from those an open page makes by itself, such as the
 * 10-second refresh on the status page. The server ends a session after a period without the first
 * kind, so an unattended screen is signed out even while it keeps refreshing.
 */

const INPUT_EVENTS = ['pointerdown', 'pointermove', 'keydown', 'wheel', 'touchstart'] as const;

/** A request this soon after a click or key press is taken to be caused by it. */
const CAUSED_BY_INPUT_MS = 5_000;

let lastInputAt = Date.now();
let lastReportedAt = 0;

function onInput() {
  lastInputAt = Date.now();
}

export function trackInput(): () => void {
  const options = { capture: true, passive: true };
  for (const name of INPUT_EVENTS) window.addEventListener(name, onInput, options);
  return () => {
    for (const name of INPUT_EVENTS) window.removeEventListener(name, onInput, options);
  };
}

export function msSinceInput(): number {
  return Date.now() - lastInputAt;
}

/** Headers that say whether a person caused the request being sent now. */
export function activityHeaders(): Record<string, string> {
  if (msSinceInput() > CAUSED_BY_INPUT_MS) return { 'X-Gantry-Background': '1' };
  lastReportedAt = Date.now();
  return {};
}

/** Whether there has been input, such as typing in a form, that no request has told the server about. */
export function hasUnreportedInput(): boolean {
  return lastInputAt > lastReportedAt;
}

/** Headers for a request whose only purpose is to report that input. */
export function reportInputHeaders(): Record<string, string> {
  lastReportedAt = Date.now();
  return {};
}
