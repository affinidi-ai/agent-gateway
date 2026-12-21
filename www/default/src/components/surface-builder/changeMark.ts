const SVG_NS = 'http://www.w3.org/2000/svg';
export const CHANGE_MARK_CLASS = 'node-change-mark';

/** Where the mark sits on a node of radius `radius`: its top-left, across from the review badge. */
export const changeMarkTransform = (radius: number) =>
  `translate(${-radius * 0.75}, ${-radius * 0.75})`;

/**
 * Adds, moves or removes the mark of an element with unsaved changes on a canvas node group, so
 * it matches `changed`. Used by the full canvas rebuild, the lightweight update and the page's
 * change list, so the mark follows edits, Undo, a save and a variant switch.
 */
export function syncChangeMark(group: Element | null, changed: boolean, radius: number): void {
  if (!group) return;
  const existing = Array.from(group.children).find(c => c.classList.contains(CHANGE_MARK_CLASS));
  if (!changed) {
    existing?.remove();
    return;
  }
  if (existing) {
    existing.setAttribute('transform', changeMarkTransform(radius));
    return;
  }
  const mark = document.createElementNS(SVG_NS, 'g');
  mark.setAttribute('class', CHANGE_MARK_CLASS);
  mark.setAttribute('data-testid', 'surface-node-change-mark');
  mark.setAttribute('transform', changeMarkTransform(radius));
  mark.setAttribute('pointer-events', 'none');
  mark.setAttribute('aria-hidden', 'true');
  const dot = document.createElementNS(SVG_NS, 'circle');
  dot.setAttribute('r', '5');
  mark.appendChild(dot);
  group.appendChild(mark);
}
