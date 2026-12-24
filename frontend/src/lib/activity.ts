/**
 * Tells requests a person caused apart from those an open page makes by itself, such as the
 * 10-second refresh on the status page. The server ends a session after a period without the first
 * kind, so an unattended screen is signed out even while it keeps refreshing.
 */

const INPUT_EVENTS = ['pointerdown', 'pointermove', 'keydown', 'wheel', 'touchstart'] as const;

/** A request this soon after a click or key press is taken to be caused by it. */
const CAUSED_BY_INPUT_MS = 5_000;

let lastInputAt = Date.now();
/** The latest input that the server knows about. */
let reportedInputAt = 0;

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

/** Whether there has been input, such as typing in a form, that no request has told the server about. */
export function hasUnreportedInput(): boolean {
  return lastInputAt > reportedInputAt;
}

/**
 * Describe a request that is about to be sent. `reportsInput` is for one whose only purpose is to
 * say that there was input some seconds ago. Call `succeeded` once the server has accepted it.
 */
export function describeActivity(reportsInput = false): {
  headers: Record<string, string>;
  succeeded: () => void;
} {
  if (!reportsInput && msSinceInput() > CAUSED_BY_INPUT_MS) {
    return { headers: { 'X-Gantry-Background': '1' }, succeeded: () => undefined };
  }
  const inputAt = lastInputAt;
  return {
    headers: {},
    succeeded: () => {
      reportedInputAt = Math.max(reportedInputAt, inputAt);
    },
  };
}
