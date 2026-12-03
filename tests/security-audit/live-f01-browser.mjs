import assert from 'node:assert/strict';
import { chromium } from '/tmp/directus-playwright/node_modules/playwright/index.mjs';

const browser = await chromium.launch({ headless: true, executablePath: process.env.CHROME_BIN || undefined });
try {
  const page = await browser.newPage();
  page.on('pageerror', (error) => console.error(`BROWSER PAGE ERROR: ${error.stack || error.message}`));
  page.on('console', (message) => {
    if (message.type() === 'error') console.error(`BROWSER CONSOLE ERROR: ${message.text()}`);
  });
  page.on('request', request => {
    if (request.url().startsWith('javascript:')) console.log(`BROWSER REQUEST javascript URL: ${request.url()}`);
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
    parentHTML: a.parentElement?.outerHTML,
  }));
  console.log(`F-01 ANCHOR DETAILS: ${JSON.stringify(details)}`);
  assert.ok(details.hrefAttribute?.startsWith('javascript:'), `Expected unsafe javascript: href, got ${details.hrefAttribute}`);
  console.log(`F-01 LIVE DOM-POSITIVE: actual AttachesTool rendered href: ${details.hrefAttribute}`);

  await anchor.click();
  await page.waitForTimeout(500);
  const afterNativeClick = await page.evaluate(() => window.__xssMarker);
  console.log(`F-01 NATIVE CLICK RESULT: marker=${afterNativeClick}`);

  // Differential diagnostic: test whether the browser's download attribute is
  // suppressing javascript: navigation. This is not counted as a real-world
  // exploit unless the unmodified anchor executes.
  const removedDownload = await anchor.evaluate((a) => {
    const had = a.hasAttribute('download');
    const value = a.getAttribute('download');
    a.removeAttribute('download');
    return { had, value };
  });
  console.log(`F-01 DOWNLOAD ATTRIBUTE REMOVED FOR DIAGNOSTIC ONLY: ${JSON.stringify(removedDownload)}`);
  await anchor.click();
  await page.waitForTimeout(500);
  const afterDiagnosticClick = await page.evaluate(() => window.__xssMarker);
  console.log(`F-01 DIAGNOSTIC CLICK RESULT: marker=${afterDiagnosticClick}`);

  const safe = await page.evaluate(() => {
    const link = document.createElement('a');
    link.href = 'https://example.invalid/file.txt?download';
    return link.protocol;
  });
  assert.equal(safe, 'https:');
  console.log('F-01 CONTROL: ordinary HTTPS attachment URL remains HTTPS.');

  if (afterNativeClick === 1) {
    console.log('F-01 VERDICT: executable through the unmodified rendered attachment link.');
  } else if (afterDiagnosticClick === 1) {
    console.log('F-01 VERDICT: javascript executes only after removing an attribute; this does NOT prove exploitation through the unmodified UI.');
  } else {
    console.log('F-01 VERDICT: no execution observed; DOM injection only, XSS unconfirmed.');
  }
} finally {
  await browser.close();
}
