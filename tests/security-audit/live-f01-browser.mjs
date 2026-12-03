import assert from 'node:assert/strict';
import { chromium } from '/tmp/directus-playwright/node_modules/playwright/index.mjs';

const browser = await chromium.launch({ headless: true, executablePath: process.env.CHROME_BIN || undefined });
try {
  const page = await browser.newPage();
  page.on('pageerror', (error) => console.error(`BROWSER PAGE ERROR: ${error.stack || error.message}`));
  page.on('console', (message) => {
    if (message.type() === 'error') console.error(`BROWSER CONSOLE ERROR: ${message.text()}`);
  });

  await page.goto('http://127.0.0.1:5173/security-audit-attaches.html', { waitUntil: 'networkidle' });

  const anchor = page.locator('a.cdx-attaches__download-button');
  await anchor.waitFor({ state: 'visible', timeout: 30000 });
  const details = await anchor.evaluate((a) => ({
    outerHTML: a.outerHTML,
    hrefAttribute: a.getAttribute('href'),
    resolvedHref: a.href,
    downloadAttribute: a.getAttribute('download'),
    target: a.getAttribute('target'),
    rel: a.getAttribute('rel'),
  }));
  console.log(`F-01 ANCHOR DETAILS: ${JSON.stringify(details)}`);
  assert.ok(details.hrefAttribute?.startsWith('javascript:'), `Expected unsafe javascript: href, got ${details.hrefAttribute}`);
  console.log(`F-01 LIVE DOM-POSITIVE: actual AttachesTool rendered href: ${details.hrefAttribute}`);

  // The production anchor targets _blank, so observe the popup and inspect
  // its own execution context rather than the opener's window.
  let popup = null;
  try {
    const popupPromise = page.waitForEvent('popup', { timeout: 3000 });
    await anchor.click();
    popup = await popupPromise;
    await popup.waitForLoadState('domcontentloaded', { timeout: 3000 }).catch(() => {});
    await popup.waitForTimeout(500);
    const popupResult = await popup.evaluate(() => ({
      href: location.href,
      marker: window.__xssMarker ?? null,
      openerMarker: window.opener?.__xssMarker ?? null,
    }));
    console.log(`F-01 POPUP CLICK RESULT: ${JSON.stringify(popupResult)}`);
    if (popupResult.marker === 1 || popupResult.openerMarker === 1) {
      console.log('F-01 VERDICT: executable through the unmodified rendered attachment link.');
    } else {
      console.log('F-01 VERDICT: popup opened but marker execution was not observed.');
    }
  } catch (error) {
    console.log(`F-01 POPUP OBSERVATION: ${error.message}`);
    console.log('F-01 VERDICT: no popup execution observed; DOM injection only, XSS unconfirmed.');
  }

  const safe = await page.evaluate(() => {
    const link = document.createElement('a');
    link.href = 'https://example.invalid/file.txt?download';
    return link.protocol;
  });
  assert.equal(safe, 'https:');
  console.log('F-01 CONTROL: ordinary HTTPS attachment URL remains HTTPS.');
} finally {
  await browser.close();
}
