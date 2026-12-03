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

  // Observe the popup created by the actual production anchor. Keep popup
  // observation isolated so a browser-specific no-popup result never aborts
  // the differential controls below.
  let actualPopup = null;
  try {
    const popupPromise = page.waitForEvent('popup', { timeout: 4000 });
    await anchor.click();
    actualPopup = await popupPromise;
    await actualPopup.waitForTimeout(500);
    const result = await actualPopup.evaluate(() => ({
      href: location.href,
      marker: window.__xssMarker ?? null,
      openerMarker: window.opener?.__xssMarker ?? null,
    }));
    console.log(`F-01 ACTUAL ATTACHMENT POPUP: ${JSON.stringify(result)}`);
    console.log(result.marker === 1 || result.openerMarker === 1
      ? 'F-01 ACTUAL LINK VERDICT: marker executed.'
      : 'F-01 ACTUAL LINK VERDICT: popup opened; marker execution not observed.');
  } catch (error) {
    console.log(`F-01 ACTUAL ATTACHMENT POPUP OBSERVATION: ${error.message}`);
    console.log('F-01 ACTUAL LINK VERDICT: no executable result observed.');
  }

  // Same-context positive control: proves the payload syntax and marker work.
  await page.evaluate(() => {
    const link = document.createElement('a');
    link.id = 'f01-self-control';
    link.href = 'javascript:void(window.__xssSelfControl=1)';
    link.target = '_self';
    link.textContent = 'same-context control';
    link.style.cssText = 'position:fixed;left:8px;top:8px;z-index:99999;padding:12px;background:white;color:black';
    document.body.appendChild(link);
  });
  await page.locator('#f01-self-control').click();
  await page.waitForTimeout(100);
  const selfControl = await page.evaluate(() => ({
    marker: window.__xssSelfControl ?? null,
    href: location.href,
  }));
  console.log(`F-01 SAME-CONTEXT JAVASCRIPT CONTROL: ${JSON.stringify(selfControl)}`);
  assert.equal(selfControl.marker, 1, 'Same-context javascript: control did not execute');

  // A visible _blank control avoids the previous zero-size-anchor ambiguity.
  // The timeout is caught and reported, never allowed to fail the whole job.
  let blankControl = null;
  try {
    await page.evaluate(() => {
      const link = document.createElement('a');
      link.id = 'f01-blank-control';
      link.href = 'javascript:window.__xssBlankControl=1';
      link.target = '_blank';
      link.textContent = 'blank-target control';
      link.style.cssText = 'position:fixed;left:8px;top:56px;z-index:99999;padding:12px;background:white;color:black';
      document.body.appendChild(link);
    });
    const popupPromise = page.waitForEvent('popup', { timeout: 4000 });
    await page.locator('#f01-blank-control').click();
    const controlPopup = await popupPromise;
    await controlPopup.waitForTimeout(500);
    blankControl = await controlPopup.evaluate(() => ({
      href: location.href,
      marker: window.__xssBlankControl ?? null,
      openerMarker: window.opener?.__xssBlankControl ?? null,
    }));
    await controlPopup.close();
  } catch (error) {
    blankControl = { popupObserved: false, error: error.message };
  }
  console.log(`F-01 BLANK-TARGET JAVASCRIPT CONTROL: ${JSON.stringify(blankControl)}`);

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
