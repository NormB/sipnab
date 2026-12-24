// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

// The recording-law notice, where a reader meets it, over the BUILT site.
//
// tests/recording_law_notice_test.rs holds the templates: the notice is first
// in the home page, the strip is in the base template outside every block, the
// callout is one shortcode. A template can satisfy all of that and still put
// the words below the first screen, behind the sticky navigation bar, or at a
// size a phone wraps past the fold. Only a browser lays the page out, so this
// file measures where the words land:
//
// - at 1280x720 and at 390x844 the whole home-page notice is inside the first
//   screen, above the hero, with its heading, its label and the sentence that
//   says who is responsible;
// - the strip sits directly under the navigation bar on every kind of page;
// - every HTML page the build wrote carries the strip;
// - a docs page that turns on call audio shows the callout on its first
//   screen.

const fs = require('fs');
const path = require('path');
const { test, expect } = require('@playwright/test');

const PUBLIC_DIR = path.join(__dirname, '..', '..', 'website', 'public');

const VIEWPORTS = [
  { width: 1280, height: 720 },
  { width: 390, height: 844 },
];

// One page of each template that extends base.html.
const PAGES = ['/', '/download/', '/analyze/', '/docs/', '/docs/install/', '/notes/', '/standards/', '/docs/recording-law/'];

const STRIP_TEXT =
  'Important: Capturing or recording calls is regulated. You are responsible for determining that yours is lawful: Recording law by jurisdiction.';

function htmlFiles(dir) {
  return fs.readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) return htmlFiles(full);
    return entry.name.endsWith('.html') ? [full] : [];
  });
}

for (const viewport of VIEWPORTS) {
  test.describe(`at ${viewport.width}x${viewport.height}`, () => {
    test.use({ viewport });

    test('the home page shows the whole notice on the first screen, above the hero', async ({ page }) => {
      await page.goto('/');
      const note = page.getByRole('note', { name: 'Check the law before you capture calls' });
      await expect(note).toBeVisible();
      await expect(note.getByRole('heading', { name: 'Check the law before you capture calls' })).toBeVisible();
      await expect(note.locator('.legal-note-label')).toBeVisible();
      await expect(note.locator('.legal-note-label')).toHaveText(/Important$/);
      await expect(note).toContainText('You are responsible for determining that your capture is lawful before you start.');
      await expect(note).toContainText('It is not legal advice.');
      await expect(note.getByRole('link', { name: 'Laws on capturing and recording calls' })).toHaveAttribute(
        'href',
        /\/docs\/recording-law\/$/,
      );
      await expect(note.locator('button, script, input')).toHaveCount(0);

      // No scrolling has happened: page coordinates are screen coordinates.
      expect(await page.evaluate(() => window.scrollY)).toBe(0);
      const box = await note.boundingBox();
      const nav = await page.locator('#topnav').boundingBox();
      const hero = await page.locator('.hero').boundingBox();
      expect(box.y).toBeGreaterThanOrEqual(nav.y + nav.height - 1);
      expect(box.y + box.height).toBeLessThanOrEqual(viewport.height);
      expect(box.y + box.height).toBeLessThanOrEqual(hero.y + 1);
      // As wide as the page's content: its edges are the bar's.
      const bar = await page.locator('.nav-inner').evaluate((e) => {
        const r = e.getBoundingClientRect();
        const s = getComputedStyle(e);
        return { left: r.left + parseFloat(s.paddingLeft), right: r.right - parseFloat(s.paddingRight) };
      });
      expect(box.x).toBeLessThanOrEqual(bar.left + 1);
      expect(box.x + box.width).toBeGreaterThanOrEqual(bar.right - 1);
    });

    for (const url of PAGES) {
      test(`${url} carries the strip directly under the navigation bar`, async ({ page }) => {
        await page.goto(url);
        const strip = page.getByRole('note', { name: 'Recording law notice' });
        await expect(strip).toBeVisible();
        expect((await strip.innerText()).replace(/\s+/g, ' ').trim()).toBe(STRIP_TEXT);
        await expect(strip.getByRole('link', { name: 'Recording law by jurisdiction' })).toHaveAttribute(
          'href',
          /\/docs\/recording-law\/$/,
        );
        const box = await strip.boundingBox();
        const nav = await page.locator('#topnav').boundingBox();
        expect(Math.abs(box.y - (nav.y + nav.height))).toBeLessThanOrEqual(1);
        expect(box.y + box.height).toBeLessThanOrEqual(viewport.height / 2);
      });
    }

    test('a docs page that turns on call audio shows the callout on its first screen', async ({ page }) => {
      for (const url of ['/docs/vcon/', '/docs/tls-capture/', '/docs/install/']) {
        await page.goto(url);
        const callout = page.locator('.doc-body').getByRole('note', { name: 'Check the law before you capture calls' });
        await expect(callout, url).toBeVisible();
        await expect(callout).toContainText('You are responsible for determining that yours is lawful before you start');
        const box = await callout.boundingBox();
        expect(box.y + box.height, `${url}: the callout ends below the first screen`).toBeLessThanOrEqual(viewport.height);
        // Nothing of the page's own text comes before it in the body.
        expect(await page.locator('.doc-body > :first-child').getAttribute('class')).toBe('law-callout');
      }
    });
  });
}

test('the navigation bar links the page of laws', async ({ page }) => {
  await page.setViewportSize({ width: 1280, height: 720 });
  await page.goto('/');
  const link = page.locator('#nav-links > a', { hasText: 'Recording law' });
  await expect(link).toBeVisible();
  await link.click();
  await expect(page).toHaveURL(/\/docs\/recording-law\/$/);
  await expect(page.locator('h1')).toHaveText('Laws on capturing and recording calls');
  await expect(page.locator('#nav-links > a[aria-current="page"]')).toHaveText('Recording law');
});

// Every page, not a sample: read from the files the server above serves. A
// page Zola writes as a redirect to another page has no body of its own.
test('every HTML page the build wrote carries the strip', () => {
  test.skip(!fs.existsSync(PUBLIC_DIR), 'no local build to read (SIPNAB_E2E_BASE_URL names a remote site)');
  const pages = htmlFiles(PUBLIC_DIR).filter((file) => !/http-equiv="refresh"/i.test(fs.readFileSync(file, 'utf8')));
  expect(pages.length).toBeGreaterThan(100);
  const missing = pages.filter((file) => {
    const html = fs.readFileSync(file, 'utf8');
    return (html.match(/<aside class="?law-strip"? role="?note"?/g) || []).length !== 1
      || !html.includes('Capturing or recording calls is regulated.')
      || !/docs\/recording-law\/"?>Recording law by jurisdiction<\/a>/.test(html);
  });
  expect(missing.map((file) => path.relative(PUBLIC_DIR, file))).toEqual([]);
});
