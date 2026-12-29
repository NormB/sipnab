// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

// Smoke tests over the BUILT site.
//
// The bar here is deliberately not "the page returned 200". A Zola build that
// renders an empty template returns 200 for every route, so a status-code suite
// stays green through exactly the failure it was added to catch. Each test
// below asserts something the page must CONTAIN to be useful.

const { test, expect } = require('@playwright/test');
const fs = require('fs');
const path = require('path');

// The site as the build wrote it, for the test that reads every page.
const PUBLIC_DIR = path.join(__dirname, '..', '..', 'website', 'public');

/** Every .html file under `dir`, at any depth. */
function htmlFiles(dir) {
  return fs.readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) return htmlFiles(full);
    return entry.name.endsWith('.html') ? [full] : [];
  });
}

test.describe('homepage', () => {
  test('states what sipnab is and offers a download', async ({ page }) => {
    await page.goto('/');
    // The tagline, not the <title>: a title survives a template that renders
    // nothing else.
    await expect(page.locator('body')).toContainText(/SIP/i);
    const download = page.locator('a[href*="/download"]').first();
    await expect(download).toBeVisible();
  });

  test('advertises a version that looks like a release', async ({ page }) => {
    await page.goto('/');
    // Pinning the SHAPE, not the number. A test pinned to 0.5.130 fails on
    // every release and gets updated without being read, which trains people
    // to update it without reading it.
    //
    // The badge, not the body text. This read `/\b0\.\d+\.\d+\b/` over the
    // whole page, and the homepage writes every version as `v0.5.x` -- there
    // is no word boundary between the `v` and the `0`, so it could never match,
    // and no workflow ran it to find that out.
    await expect(page.locator('.hero-facts .version-badge')).toHaveText(/^v\d+\.\d+\.\d+$/);
  });

  // The bar's entries, the hero's command and the footer's groups all have to
  // fit the narrowest screen WCAG 1.4.10 names, and one row where the bar shows.
  test('the homepage never scrolls sideways, and the bar is one row where it shows', async ({ page }) => {
    for (const width of [320, 390, 768, 901, 1100, 1440]) {
      await page.setViewportSize({ width, height: 900 });
      await page.goto('/');
      const over = await page.evaluate(
        () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
      );
      expect(over, `at ${width} px`).toBeLessThanOrEqual(0);
      if (width > 900) {
        const fits = await page.locator('.nav-inner').evaluate((e) => e.scrollWidth <= e.clientWidth);
        expect(fits, `the bar's entries fit at ${width} px`).toBe(true);
        await expect(page.locator('#nav-toggle')).toBeHidden();
      }
    }
  });

  test('on a phone the Docs menu opens in place and the links after it stay in reach', async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 844 });
    await page.goto('/');
    await page.locator('#nav-toggle').click();
    const github = page.locator('#nav-links > a', { hasText: 'GitHub' });
    await expect(github).toBeInViewport();
    await expect(page.locator('.nav-drop-menu')).toBeHidden();
    await page.locator('#nav-drop-btn').click();
    await expect(page.locator('.nav-drop-menu')).toBeVisible();
    await github.scrollIntoViewIfNeeded();
    await expect(github).toBeInViewport();
    await page.locator('#nav-drop-btn').click();
    await expect(page.locator('.nav-drop-menu')).toBeHidden();
  });

  test('every download link points at a real release asset host', async ({ page }) => {
    await page.goto('/download/');
    const hrefs = await page.locator('a[href*="releases/download"]').evaluateAll(
      (as) => as.map((a) => a.getAttribute('href')),
    );
    expect(hrefs.length).toBeGreaterThan(0);
    for (const href of hrefs) {
      expect(href).toMatch(/^https:\/\/github\.com\/NormB\/sipnab\/releases\/download\/v\d/);
    }
  });
});

// Content that exists only once a script has run is content a reader may
// never see. The homepage hid its capability cards and stat tiles at opacity 0
// until an IntersectionObserver saw them scroll into view. A full-page
// screenshot never scrolls, a reader who jumps past a section never triggers
// it, and while a deploy's new inline-script hash is not yet in the CDN's CSP
// the script does not run at all. Each of those left "What you can do with it"
// and "Measured, not promised" as headings over blank space.
test.describe('tour content does not wait on a script', () => {
  const SELECTORS = ['.feature-card', '.arch-item', '.notes-card', '.comparison-table'];

  async function opacities(page) {
    return page.evaluate((sels) => sels.flatMap((s) => [...document.querySelectorAll(s)].map(
      (e) => `${s} ${getComputedStyle(e).opacity}`,
    )), SELECTORS);
  }

  test('every card and tile is opaque on load, without scrolling', async ({ page }) => {
    await page.goto('/tour/');
    const all = await opacities(page);
    expect(all.length, 'found no cards or tiles at all').toBeGreaterThan(8);
    expect(all.filter((o) => !o.endsWith(' 1'))).toEqual([]);
  });

  test('every card and tile is opaque with scripting off', async ({ browser }) => {
    const context = await browser.newContext({ javaScriptEnabled: false });
    const page = await context.newPage();
    await page.goto('/tour/');
    const all = await opacities(page);
    expect(all.length, 'found no cards or tiles at all').toBeGreaterThan(8);
    expect(all.filter((o) => !o.endsWith(' 1'))).toEqual([]);
    await context.close();
  });

  // Scripting on, but the page's inline script refused, which is what a
  // browser does between a deploy and the CSP job that pins the new hash.
  // Refused the way the browser refuses it: a policy with no inline hash.
  // The first version cut the <script> elements out with a regex, which
  // CodeQL (js/bad-tag-filter) rightly calls an incomplete HTML filter, and
  // which tested a page with no script rather than a page whose script the
  // browser would not run.
  test('every card and tile is opaque when the inline script is blocked', async ({ page }) => {
    await page.route('**/tour/', async (route) => {
      const res = await route.fetch();
      await route.fulfill({
        response: res,
        headers: { ...res.headers(), 'content-security-policy': "script-src 'self'" },
      });
    });
    const refused = [];
    page.on('console', (msg) => {
      if (msg.type() === 'error' && /Content Security Policy/i.test(msg.text())) refused.push(msg.text());
    });
    await page.goto('/tour/');
    expect(refused.length, 'the policy refused no inline script, so this proves nothing').toBeGreaterThan(0);
    const all = await opacities(page);
    expect(all.length, 'found no cards or tiles at all').toBeGreaterThan(8);
    expect(all.filter((o) => !o.endsWith(' 1'))).toEqual([]);
  });
});

test.describe('documentation', () => {
  test('the docs index lists pages and they resolve', async ({ page }) => {
    await page.goto('/docs/');
    const links = page.locator('a[href*="/docs/"]');
    const count = await links.count();
    // A docs index that lists nothing is the failure this catches; the site
    // has dozens of pages, so a handful means the template broke.
    expect(count).toBeGreaterThan(5);
  });

  test('a deep documentation page renders its own content', async ({ page }) => {
    const res = await page.goto('/docs/filter-dsl/');
    expect(res.status()).toBe(200);
    await expect(page.locator('h1, h2').first()).toBeVisible();
    const text = await page.locator('body').innerText();
    expect(text.length).toBeGreaterThan(500);
  });

  // No page says where its source file is or when it last changed. Every
  // docs page once ended with "Edit this page on GitHub" and a "Last changed"
  // line; the footer is gone from all of them. Read from the build itself, so
  // a page no test visits is held to it too.
  test('no built page ends with a source footer', () => {
    test.skip(!fs.existsSync(PUBLIC_DIR), 'no local build to read (SIPNAB_E2E_BASE_URL names a remote site)');
    const pages = htmlFiles(PUBLIC_DIR);
    expect(pages.length).toBeGreaterThan(100);
    const SOURCE_FOOTER = /Edit this page|Last changed|not yet in a release|doc-source|doc-history/i;
    const carrying = pages.filter((file) => SOURCE_FOOTER.test(fs.readFileSync(file, 'utf8')));
    expect(carrying.map((file) => path.relative(PUBLIC_DIR, file))).toEqual([]);
  });

  for (const url of ['/docs/filter-dsl/', '/docs/internals/threading/', '/docs/api-clients/']) {
    test(`${url} ends with the previous and next links, and no source footer`, async ({ page }) => {
      const res = await page.goto(url);
      expect(res.status()).toBe(200);
      await expect(page.locator('footer.doc-source')).toHaveCount(0);
      await expect(page.getByText(/Edit this page|Last changed|not yet in a release/)).toHaveCount(0);
      await expect(page.getByRole('navigation', { name: 'Documentation pages' })).toBeVisible();
    });
  }
});

test.describe('search', () => {
  test('the search control exists and accepts input', async ({ page }) => {
    await page.goto('/');
    // The search field lives inside a modal that the trigger opens. Filling it
    // without opening the modal only ever worked because an unstyled build --
    // one whose CSS the CSP blocked -- left the overlay visible. Open it the
    // way a reader does, so this test fails when the control is really broken
    // rather than passing because the page lost its stylesheet.
    const trigger = page.locator('#search-trigger');
    if ((await trigger.count()) > 0) {
      await trigger.first().click();
    }
    const box = page.locator('input[type="search"], input[id*="search"]').first();
    if ((await box.count()) === 0) {
      test.skip(true, 'no search control on this page');
    }
    await expect(box).toBeVisible();
    await box.fill('dialog');
    await expect(box).toHaveValue('dialog');
  });
});

test.describe('no page ships a broken asset', () => {
  test('the homepage loads every asset it references', async ({ page }) => {
    const failed = [];
    page.on('response', (r) => {
      if (r.status() >= 400) failed.push(`${r.status()} ${r.url()}`);
    });
    await page.goto('/', { waitUntil: 'networkidle' });
    expect(failed, `assets the homepage could not load:\n${failed.join('\n')}`).toEqual([]);
  });
});

// A code block's language badge and copy button sat on top of the command's
// first line. On a phone the command runs wider than the screen, so its end
// scrolled under them: /docs/first-cli-triage/ showed "curl -LO
// https://sipnab.com/demos/sampl" with the rest hidden behind "BASH". And the
// copy button only appeared on hover, which a touch screen never sends.
// /download faded its header, platform tabs and open panel in over 0.6s.
// That is the same pattern that left the homepage blank when its script did
// not run, and it made the first thing a reader sees arrive late.
test('the download page shows its content without an entrance animation', async ({ page }) => {
  await page.goto('/download/', { waitUntil: 'domcontentloaded' });
  const states = await page.evaluate(() => ['.dl-hero', '.dl-tabs', '.dl-panel.active'].map((sel) => {
    const e = document.querySelector(sel);
    if (!e) return `${sel} missing`;
    const cs = getComputedStyle(e);
    return `${sel} opacity=${cs.opacity} animation=${cs.animationName}`;
  }));
  expect(states).toEqual([
    '.dl-hero opacity=1 animation=none',
    '.dl-tabs opacity=1 animation=none',
    '.dl-panel.active opacity=1 animation=none',
  ]);
});

// The Scalar viewer renders the OpenAPI document's own title ("sipnab REST
// API") as a second h1 under the page's "OpenAPI reference", so a screen
// reader's page outline had two top-level headings.
test('the API reference page has one top-level heading', async ({ page }) => {
  await page.goto('/api-reference/');
  await page.waitForSelector('#scalar-app h1', { timeout: 15000 });
  await page.waitForTimeout(500);
  const levels = await page.evaluate(() => [...document.querySelectorAll('h1')].map(
    (h) => h.getAttribute('aria-level') || '1',
  ));
  expect(levels.filter((l) => l === '1')).toEqual(['1']);
});

test.describe('docs code blocks on a phone', () => {
  test('the badge and copy button sit above the code, and the button shows', async ({ browser }) => {
    const context = await browser.newContext({
      viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true,
    });
    const page = await context.newPage();
    await page.goto('/docs/first-cli-triage/');
    const blocks = await page.evaluate(() => [...document.querySelectorAll('.doc-body pre:not(.mermaid):not(.is-output)')]
      .slice(0, 6)
      .map((pre) => {
        const box = pre.getBoundingClientRect();
        const codeTop = box.top + parseFloat(getComputedStyle(pre).paddingTop);
        const btn = pre.querySelector('.doc-copy-btn');
        const b = btn.getBoundingClientRect();
        const badge = getComputedStyle(pre, '::before');
        const badgeBottom = badge.content === 'none' || badge.display === 'none' ? box.top
          : box.top + parseFloat(badge.top || '0') + parseFloat(badge.height || '0');
        return { buttonBottom: b.bottom, badgeBottom, codeTop, opacity: getComputedStyle(btn).opacity };
      }));
    expect(blocks.length, 'no code blocks found').toBeGreaterThan(2);
    for (const b of blocks) {
      expect(b.buttonBottom, 'the copy button overlaps the first line of code').toBeLessThanOrEqual(b.codeTop + 1);
      expect(b.badgeBottom, 'the language badge overlaps the first line of code').toBeLessThanOrEqual(b.codeTop + 1);
      expect(b.opacity, 'the copy button is invisible on a touch screen').toBe('1');
    }
    await context.close();
  });

  test('output is labeled, holds no copy button, and can be scrolled by keyboard', async ({ browser }) => {
    const context = await browser.newContext({ viewport: { width: 390, height: 844 } });
    const page = await context.newPage();
    await page.goto('/docs/first-cli-triage/');
    const blocks = page.locator('.doc-body pre.is-output');
    await expect(blocks.first()).toBeVisible();
    // A ResizeObserver sets the Tab stops, one frame after the page is laid out.
    await expect.poll(() => blocks.evaluateAll((all) => all.filter(
      (pre) => pre.scrollWidth > pre.clientWidth && pre.tabIndex !== 0,
    ).length)).toBe(0);
    const seen = await blocks.evaluateAll((all) => all.map((pre) => ({
      label: getComputedStyle(pre, '::before').content,
      buttons: pre.querySelectorAll('button').length,
      before: pre.dataset.lang,
    })));
    for (const b of seen) {
      expect(b.label).toBe('"Output"');
      expect(b.buttons, 'output has a copy button').toBe(0);
      expect(['text', 'json']).toContain(b.before);
    }
    await context.close();
  });
});
