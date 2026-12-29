// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

// No documentation page scrolls sideways.
//
// A table is as wide as its columns need. Until 0.6.1 a wide one made the
// whole page that wide: /docs/install/ was 326px wider than a 1440px window,
// so the text moved with it. The table now scrolls inside its own box
// (.table-wrapper), which a keyboard can reach.
//
// Every page under /docs/ is measured, from the site's own sitemap, because
// the width comes from the content and not from the template: one page says
// nothing about the next one.

const { test, expect } = require('@playwright/test');

// A desktop window, a tablet and a phone.
const WIDTHS = [1440, 768, 390];

/** The path of every page the site publishes. */
async function sitePages(request) {
  const sitemap = await (await request.get('/sitemap.xml')).text();
  return [...sitemap.matchAll(/<loc>([^<]+)<\/loc>/g)].map((m) => new URL(m[1]).pathname);
}

/** The path of every documentation page. */
async function docsPages(request) {
  return (await sitePages(request)).filter((p) => p.startsWith('/docs/'));
}

/** Opens a page and waits until its fonts and its observers have settled. */
async function open(page, path) {
  await page.goto(path, { waitUntil: 'load' });
  await page.evaluate(async () => {
    await document.fonts.ready;
    // Two frames: one to lay the fonts out, one for the observer.
    await new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)));
  });
}

/**
 * The code blocks and boxes that scroll out of a keyboard's reach,
 * and those that fit and are a Tab stop all the same.
 */
function outOfReach() {
  const faults = [];
  for (const box of document.querySelectorAll('pre:not(.mermaid, #scalar-app *), .dl-term-body code, .dl-table-wrap, [data-name]')) {
    const name = (box.textContent || '').trim().replace(/\s+/g, ' ').slice(0, 40);
    const scrolls = box.scrollWidth > box.clientWidth || box.scrollHeight > box.clientHeight + 1;
    const stop = box.tabIndex === 0;
    if (scrolls && !stop && !box.querySelector('a[href], button')) {
      faults.push(`a block that scrolls is out of reach: ${name}`);
    } else if (!scrolls && stop) {
      faults.push(`a block that fits is a Tab stop: ${name}`);
    } else if (stop && !(box.getAttribute('role') === 'group' && box.getAttribute('aria-label'))) {
      faults.push(`a Tab stop without a role and a name: ${name}`);
    }
  }
  return faults;
}

/** What sticks out of the window, and what is wrong with the tables. */
function measure() {
  const root = document.documentElement;
  const over = root.scrollWidth - root.clientWidth;
  const faults = [];
  if (over > 0) {
    // The elements that reach past the window without a box of their own
    // that scrolls them: where to look.
    const scrolled = (el) => {
      for (let p = el.parentElement; p && p !== document.body; p = p.parentElement) {
        if (getComputedStyle(p).overflowX !== 'visible') return true;
      }
      return false;
    };
    const wide = Array.from(document.body.querySelectorAll('*'))
      .filter((el) => el.getBoundingClientRect().right > root.clientWidth + 0.5 && !scrolled(el))
      .slice(0, 3)
      .map((el) => `<${el.tagName.toLowerCase()} class="${el.className}"> ${(el.textContent || '').trim().slice(0, 40)}`);
    faults.push(`${over}px too wide: ${wide.join(' | ')}`);
  }
  for (const table of document.querySelectorAll('.doc-content table')) {
    const box = table.closest('.table-wrapper');
    const name = (table.textContent || '').trim().replace(/\s+/g, ' ').slice(0, 40);
    if (!box) {
      faults.push(`a table outside .table-wrapper: ${name}`);
    } else if (box.scrollWidth > box.clientWidth !== (box.tabIndex === 0)) {
      faults.push(`a table that ${box.tabIndex === 0 ? 'fits is a Tab stop' : 'scrolls is no Tab stop'}: ${name}`);
    }
  }
  return faults;
}

for (const width of WIDTHS) {
  test(`no documentation page scrolls sideways at ${width}px`, async ({ page, request }) => {
    test.setTimeout(300_000);
    const pages = await docsPages(request);
    // About 100 pages in December 2026: a sitemap that lists almost none
    // would pass by measuring nothing.
    expect(pages.length, 'documentation pages in /sitemap.xml').toBeGreaterThan(80);

    await page.setViewportSize({ width, height: 900 });
    const faults = [];
    for (const path of pages) {
      await open(page, path);
      for (const fault of await page.evaluate(measure)) faults.push(`${path}: ${fault}`);
      for (const fault of await page.evaluate(outOfReach)) faults.push(`${path}: ${fault}`);
    }
    expect(faults, `at ${width}px:\n  ${faults.join('\n  ')}`).toEqual([]);
  });

  test(`a keyboard reaches every block that scrolls outside the documentation at ${width}px`, async ({
    page,
    request,
  }) => {
    test.setTimeout(120_000);
    const pages = (await sitePages(request)).filter((p) => !p.startsWith('/docs/'));
    for (const path of ['/', '/tour/', '/download/']) expect(pages, 'pages in /sitemap.xml').toContain(path);

    await page.setViewportSize({ width, height: 900 });
    const faults = [];
    let stops = 0;
    for (const path of pages) {
      await open(page, path);
      for (const fault of await page.evaluate(outOfReach)) faults.push(`${path}: ${fault}`);
      stops += await page.locator('pre[tabindex="0"]').count();
    }
    expect(faults, `at ${width}px:\n  ${faults.join('\n  ')}`).toEqual([]);
    expect(stops, 'blocks that scroll and are a Tab stop').toBeGreaterThan(0);
  });
}

test('a keyboard scrolls a wide table and the page stays where it is', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 900 });
  await page.goto('/docs/install/', { waitUntil: 'load' });
  const box = page.locator('.table-wrapper[tabindex="0"]').first();
  await expect(box).toHaveAttribute('aria-label', /^Table: ./);

  // Reached with Tab, as a reader reaches it, not with focus().
  for (let i = 0; i < 400; i += 1) {
    await page.keyboard.press('Tab');
    if (await box.evaluate((el) => el === document.activeElement)) break;
  }
  await expect(box).toBeFocused();
  await page.keyboard.press('ArrowRight');
  await expect.poll(() => box.evaluate((el) => el.scrollLeft)).toBeGreaterThan(0);
  expect(await page.evaluate(() => window.scrollX), 'the page itself').toBe(0);
});

test.describe('without JavaScript', () => {
  test.use({ javaScriptEnabled: false });

  test('a wide table still scrolls in its own box', async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 900 });
    await page.goto('/docs/install/', { waitUntil: 'load' });
    const box = page.locator('.table-wrapper').first();
    await expect(box).toHaveCSS('overflow-x', 'auto');
    await expect(box.locator('table')).toHaveCount(1);
  });
});
