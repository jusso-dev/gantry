/** Read values whose type the server decides, without trusting that it is the one expected. */

export function asRecord(val: unknown): Record<string, unknown> {
  return val && typeof val === 'object' && !Array.isArray(val)
    ? (val as Record<string, unknown>)
    : {};
}

export function asString(val: unknown, fallback = ''): string {
  return typeof val === 'string' ? val : fallback;
}

export function asNullableString(val: unknown): string | null {
  return typeof val === 'string' && val.trim().length > 0 ? val : null;
}

export function asNumber(val: unknown, fallback = 0): number {
  return typeof val === 'number' && !Number.isNaN(val) ? val : fallback;
}

export function asBoolean(val: unknown, fallback = false): boolean {
  return typeof val === 'boolean' ? val : fallback;
}

export function asStringArray(val: unknown): string[] {
  if (!Array.isArray(val)) return [];
  return val.map((item) => String(item)).filter((item) => item.length > 0);
}

/** One entry for each line of `text` that has something in it. */
export function linesOf(text: string): string[] {
  const lines = text.split('\n').map((line) => line.trim());
  return [...new Set(lines.filter((line) => line !== ''))];
}

/** The items of a list, however the server wrapped it. */
export function extractRawList(raw: unknown): unknown[] {
  if (Array.isArray(raw)) return raw;
  const obj = asRecord(raw);
  if (Array.isArray(obj.items)) return obj.items;
  if (Array.isArray(obj.providers)) return obj.providers;
  if (Array.isArray(obj.connectors)) return obj.connectors;
  if (Array.isArray(obj.policies)) return obj.policies;
  if (Array.isArray(obj.shares)) return obj.shares;
  if (Array.isArray(obj.profiles)) return obj.profiles;
  return [];
}
