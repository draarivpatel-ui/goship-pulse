import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, statSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { basename, dirname, join, resolve } from 'node:path';

const here = dirname(fileURLToPath(import.meta.url));
const root = ['test', 'tests'].includes(basename(here)) ? resolve(here, '..') : here;
const repo = 'goship-pulse';
const preview = 'docs/og-preview.png';
const image = `https://aariv.xyz/${repo}/${preview}`;

// Returns the content of the first tag whose property or name is `key`.
function tagContent(html, key) {
  for (const tag of html.matchAll(/<meta\s[^>]*>/gi)) {
    const attrs = Object.fromEntries(
      [...tag[0].matchAll(/([a-z:-]+)="([^"]*)"/gi)].map((m) => [m[1].toLowerCase(), m[2]])
    );
    if (attrs.property === key || attrs.name === key) return attrs.content;
  }
  return undefined;
}

test('social preview card points at the committed 1200x630 PNG', () => {
  const html = readFileSync(join(root, 'index.html'), 'utf8');
  assert.equal(tagContent(html, 'og:image'), image);
  assert.equal(tagContent(html, 'twitter:image'), image);
  assert.equal(tagContent(html, 'twitter:card'), 'summary_large_image');
  assert.equal(tagContent(html, 'og:image:width'), '1200');
  assert.equal(tagContent(html, 'og:image:height'), '630');
  // Pages publishes the repository root, so the URL path must equal the committed file path.
  assert.equal(new URL(image).pathname, `/${repo}/${preview}`);

  const file = join(root, preview);
  assert.ok(statSync(file).size > 1000, 'committed preview image is present and not a stub');
  const png = readFileSync(file);
  assert.equal(png.subarray(0, 8).toString('hex'), '89504e470d0a1a0a', 'png signature');
  assert.equal(png.toString('ascii', 12, 16), 'IHDR', 'first chunk is IHDR');
  assert.equal(png.readUInt32BE(16), 1200, 'width');
  assert.equal(png.readUInt32BE(20), 630, 'height');
  assert.equal(png.toString('ascii', png.length - 8, png.length - 4), 'IEND', 'png is complete');
});
