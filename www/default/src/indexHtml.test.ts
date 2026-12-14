import { readdirSync, readFileSync } from 'fs';
import { join, relative } from 'path';

const root = join(__dirname, '..');
const page = readFileSync(join(root, 'public', 'index.html'), 'utf8');

const OTHER_ORIGIN = /^(?:[a-z][a-z0-9+.-]*:)?\/\//i;

/**
 * The URLs in `html` that name another origin: an `href`, `src` or `srcset` value, quoted or
 * not, in any case and with spaces around `=`, or a CSS `url()` or `@import`.
 */
function otherOriginReferences(html: string): string[] {
  const urls: string[] = [];
  const attribute = /\b(href|src|srcset)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))/gi;
  for (const [, name, double, single, bare] of Array.from(html.matchAll(attribute))) {
    const value = (double ?? single ?? bare).trim();
    if (name.toLowerCase() === 'srcset') {
      urls.push(...value.split(',').map(candidate => candidate.trim().split(/\s+/)[0]));
    } else {
      urls.push(value);
    }
  }
  const css = /(?:url\(\s*["']?|@import\s+["'])([^"')\s]+)/gi;
  for (const [, url] of Array.from(html.matchAll(css))) {
    urls.push(url);
  }
  return urls.filter(url => OTHER_ORIGIN.test(url));
}

/** Every source file under `dir`, with its path. */
function sourceFiles(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap(entry => {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) return sourceFiles(path);
    return /\.(?:[jt]sx?|css|html)$/.test(entry.name) ? [path] : [];
  });
}

describe('the dashboard page', () => {
  it('loads no stylesheet, script or font from another origin', () => {
    expect(otherOriginReferences(page)).toEqual([]);
  });

  it.each([
    '<link href="https://cdn.example/a.css">',
    '<script src="//cdn.example/a.js"></script>',
    '<LINK HREF = "https://cdn.example/a.css">',
    "<link href='https://cdn.example/a.css'>",
    '<img src=https://cdn.example/a.png>',
    '<img srcset="/dashboard/a.png 1x, https://cdn.example/b.png 2x">',
    '<style>@import url(https://cdn.example/a.css);</style>',
    '<style>@import "//cdn.example/a.css";</style>',
    '<div style="background: url(\'https://cdn.example/a.png\')"></div>',
  ])('finds the other origin in %s', html => {
    expect(otherOriginReferences(html)).toHaveLength(1);
  });

  it.each([
    '<link href="/dashboard/vendor/sb-admin-2/sb-admin-2.min.css" rel="stylesheet">',
    '<img src="images/logo.png" srcset="/images/logo.png 1x, /images/logo@2x.png 2x">',
    '<a href="#main">',
    '<style>@import url(/dashboard/vendor/a.css);</style>',
  ])('finds no other origin in %s', html => {
    expect(otherOriginReferences(html)).toEqual([]);
  });

  it('uses none of the SB Admin 2 classes that load remote images', () => {
    const remoteImageClasses = /\bbg-(?:login|register|password)-image\b/;
    const users = [join(root, 'public', 'index.html'), ...sourceFiles(join(root, 'src'))]
      .filter(path => path !== __filename)
      .filter(path => remoteImageClasses.test(readFileSync(path, 'utf8')))
      .map(path => relative(root, path));

    expect(users).toEqual([]);
  });
});
