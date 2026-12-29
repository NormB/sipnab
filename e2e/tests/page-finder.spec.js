// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

// The field that finds an error message or an option (js/page-finder.js).
//
// The first tests run its ranking over every message of docs/errors.md,
// without a page. The others use the field as a reader does.

const { test, expect } = require('@playwright/test');
const fs = require('fs');
const path = require('path');
const { buildIndex, search, fixedParts } = require('../../website/static/js/page-finder.js');

const REPO = path.resolve(__dirname, '../..');

/** The messages of docs/errors.md: each heading that is one code span. */
function messages() {
  return fs
    .readFileSync(path.join(REPO, 'docs/errors.md'), 'utf8')
    .split('\n')
    .map((line) => /^### (`+)(.+)\1$/.exec(line))
    .filter(Boolean)
    .map((m) => ({ text: m[2].trim() }));
}

/** The message as sipnab prints it: a value for each placeholder. */
function printed(text) {
  return text
    .replace(/\\n/g, '\n')
    .replace(/\{\{/g, '\u0001')
    .replace(/\}\}/g, '\u0002')
    .replace(/\{[^{}]*\}/g, '/srv/x7.dat')
    .replace(/\u0001/g, '{')
    .replace(/\u0002/g, '}');
}

test('every message is found by its printed text', () => {
  const all = messages();
  expect(all.length, 'messages read from docs/errors.md').toBeGreaterThan(700);
  const index = buildIndex(all, true);
  const letters = (entry) => fixedParts(entry.text).join('').replace(/[^a-z0-9]/g, '').length;
  const missed = [];
  for (const entry of all) {
    // `{path}: {e}` has no words of its own, so nothing can find it.
    if (letters(entry) < 8) continue;
    const pasted = `2026-01-02T03:04:05.678901Z  WARN sipnab::app: ${printed(entry.text)}`;
    if (!search(index, pasted).includes(entry)) missed.push(entry.text);
  }
  expect(missed, 'messages that their own text does not find').toEqual([]);
});

test('a few words of a message find it', () => {
  const index = buildIndex(messages(), true);
  const best = (query) => search(index, query).map((e) => e.text);
  expect(best('call-id not found in tracked')[0]).toContain('not found in tracked dialogs');
  expect(best('permission denied on eth0')[0]).toContain('Permission denied on');
  expect(best('')).toEqual([]);
  expect(best('zebra umbrella')).toEqual([]);
});

test('the message page finds a pasted message and leads to it', async ({ page }) => {
  await page.goto('/docs/errors/');
  const field = page.getByLabel('Paste the message that sipnab printed');
  await field.fill("Call-ID 'busy' not found in tracked dialogs");
  const links = page.locator('.page-finder ol a');
  await expect(links.first()).toContainText('not found in tracked dialogs');
  expect(await links.count()).toBeLessThanOrEqual(5);
  await field.press('Enter');
  await expect(page).toHaveURL(/#.+/);
  await field.fill('zebra umbrella');
  await expect(page.locator('.page-finder [role=status]')).toContainText('No match');
});

test('the option page finds an option by its name and by what it does', async ({ page }) => {
  await page.goto('/docs/cli/');
  const field = page.getByLabel('What should sipnab do, or which option do you look for?');
  const first = page.locator('.page-finder ol a').first();
  await field.fill('--call-rep');
  await expect(first).toHaveAttribute('href', '#opt-call-report');
  await field.fill('save packets to a file');
  await expect(first).toHaveAttribute('href', '#opt-output');
  await expect(page.locator('#opt-output')).toBeAttached();
});

test('the table of wishes leads to the row of each option', async ({ page }) => {
  await page.goto('/docs/cli/');
  const link = page.locator('.doc-body a', { hasText: '--problems' }).first();
  await expect(link).toHaveAttribute('href', '#opt-problems');
});

test('a link to an option opens the whole text of its row', async ({ page }) => {
  await page.goto('/docs/cli/#opt-portrange');
  const rest = page.locator('#opt-portrange details');
  await expect(rest).toHaveAttribute('open', '');
  await expect(page.locator('#opt-input details')).not.toHaveAttribute('open', '');
  await page.goto('/docs/cli/#opt-input');
  await expect(page.locator('#opt-input details')).toHaveAttribute('open', '');
});

test('the description of an option is in the window on a phone', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 900 });
  await page.goto('/docs/cli/');
  const outside = await page.evaluate(() => [...document.querySelectorAll('tr[id^="opt-"]')]
    .filter((row) => row.lastElementChild.getBoundingClientRect().right > window.innerWidth)
    .map((row) => row.id));
  expect(outside).toEqual([]);
});
