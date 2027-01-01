/**
 * Applies text typed in the Config view: parses it, then hands the payload to the page's `apply`,
 * which puts it on the canvas or says why it cannot. Returns why the text does not apply, or null
 * once it has. Typing and a restored draft both go through it, so restored text that does not
 * apply blocks Save as typed text does.
 */
export function applyConfigText(
  text: string,
  apply: ((payload: unknown) => string | null) | undefined
): string | null {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch (err) {
    return (err as Error | undefined)?.message || 'Invalid JSON';
  }
  return apply ? apply(parsed) : null;
}
