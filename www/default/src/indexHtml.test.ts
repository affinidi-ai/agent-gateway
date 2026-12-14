import { readFileSync } from 'fs';
import { join } from 'path';

const page = readFileSync(join(__dirname, '..', 'public', 'index.html'), 'utf8');

describe('the dashboard page', () => {
  it('loads no stylesheet, script or font from another origin', () => {
    expect(page.match(/(?:href|src)=["'](?:https?:)?\/\/[^"']+["']/g) ?? []).toEqual([]);
  });
});
