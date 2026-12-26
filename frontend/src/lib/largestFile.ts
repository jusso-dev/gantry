/** The largest file that the server takes, once it has said so. */
let largest = Infinity;

export function setLargestFile(bytes: unknown): void {
  if (typeof bytes === 'number' && bytes > 0) largest = bytes;
}

/**
 * Why the server would not take these files, or null if it would. It stops reading when there is
 * too much, and to a browser that looks like a network that went away.
 */
export function whyTooLarge(form: FormData): string | null {
  const files = [...form.values()].filter((value) => value instanceof File);
  const most = `${Math.floor(largest / (1024 * 1024))} MB`;
  const tooLarge = files.find((file) => file.size > largest);
  if (tooLarge) return `“${tooLarge.name}” is too large. This server takes files of up to ${most}.`;
  const total = files.reduce((sum, file) => sum + file.size, 0);
  return total > largest ? `These files are too large together. Send up to ${most} at a time.` : null;
}
