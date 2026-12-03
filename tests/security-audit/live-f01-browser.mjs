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
  await anchor.waitFor({ state: 'attached', timeout: 30000 });
  await anchor.waitFor({ state: 'visible', timeout: 15000 });
  const href = await anchor.getAttribute('href');

  assert.ok(href?.startsWith('javascript:'), `Expected unsafe javascript: href, got ${href}`);
  console.log(`F-01 LIVE DOM-POSITIVE: actual AttachesTool rendered download href: ${href}`);

  await anchor.click();
  await page.waitForFunction(() => window.__xssMarker === 1, { timeout: 5000 });
  console.log('F-01 LIVE BROWSER-POSITIVE: clicking the rendered attachment executed the harmless marker.');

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
