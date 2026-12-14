import assert from 'node:assert/strict';
import { createHash, randomUUID } from 'node:crypto';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const require = createRequire(new URL('../sdk/package.json', import.meta.url));
const { chromium } = require('playwright-core');
const { build } = require('esbuild');
const sdk = await readFile(new URL('../sdk/dist/index.iife.js', import.meta.url), 'utf8');
const study = { study: randomUUID(), browser: randomUUID(), round: 1, consent: true,
    build: createHash('sha256').update(sdk).digest('hex') };
const lab = await build({
    stdin: { resolveDir: import.meta.dirname, contents: `
        import * as experiment from '../sdk/src/environment.ts';
        import { capture } from './record.mjs';
        window.measure = async metadata => {
            let parts;
            const sample = await capture(metadata, async () => {
                const result = await OpenFingerprint.collect();
                parts = { ...result.components, ...result.hints };
                return result;
            }, experiment);
            return { parts, full: sample.fingerprint, candidate: sample.normalizedBrowser, unavailable: sample.unavailable };
        };
    ` }, bundle: true, write: false
});
const url = 'https://study.invalid/';
const args = ['--use-gl=angle', '--use-angle=swiftshader', '--enable-unsafe-swiftshader'];
const settings = { viewport: { width: 1100, height: 750 }, screen: { width: 1440, height: 900 } };
async function open(context) {
    await context.route('**/*', route => route.request().url() === url
        ? route.fulfill({ contentType: 'text/html', body: '<!doctype html><body>test' }) : route.abort());
    const page = await context.newPage();
    await page.goto(url);
    // Cold software renderer initialization can outlast the entire collection budget.
    await page.evaluate(() => {
        const gl = document.createElement('canvas').getContext('webgl');
        gl?.getExtension('WEBGL_lose_context')?.loseContext();
    });
    await page.addScriptTag({ content: sdk });
    await page.addScriptTag({ content: lab.outputFiles[0].text });
    return page;
}
async function measure(page) {
    const result = await page.evaluate(metadata => window.measure(metadata), study);
    assert(result.full && result.candidate, `Incomplete collection or mismatched browser hint: ${JSON.stringify(result.unavailable)}`);
    return result;
}
function compare(label, baseline, current, control = false) {
    const changed = Object.keys(baseline.parts).filter(k => baseline.parts[k] !== current.parts[k]);
    const full = baseline.full === current.full, normalized = baseline.candidate === current.candidate;
    console.log(JSON.stringify({ label, changed, full, normalized }));
    if (control) assert(full && normalized, 'Unstable repeat on the same browser and settings');
    if (changed.some(k => k !== 'browser')) assert(!normalized, 'Normalization hid non-browser drift');
}

const reference = process.argv[2] ? { executablePath: process.argv[2] } : { channel: 'chrome' };
const other = await chromium.launch({ ...reference, args });
let previous;
const version = other.version();
try {
    const page = await open(await other.newContext(settings));
    previous = await measure(page);
    compare(`repeat ${version}`, previous, await measure(page), true);
} finally { await other.close(); }

const folder = await mkdtemp(join(tmpdir(), 'ofp-zoom-'));
try {
    // CDP page scale emulates pinch zoom, not the browser's tab zoom.
    await writeFile(join(folder, 'manifest.json'), JSON.stringify({ manifest_version: 3, version: '1',
        name: 'Local zoom control', background: { service_worker: 'zoom.js' } }));
    await writeFile(join(folder, 'zoom.js'), 'chrome.runtime.onInstalled.addListener(() => {});');
    const target = process.argv[3] ? { executablePath: process.argv[3] } : { channel: 'chromium' };
    const context = await chromium.launchPersistentContext('', { ...settings, ...target,
        args: [...args, `--disable-extensions-except=${folder}`, `--load-extension=${folder}`] });
    try {
        const current = context.browser().version();
        assert.notEqual(current, version, 'Use a different reference browser version');
        const page = await open(context);
        const worker = context.serviceWorkers()[0] ?? await context.waitForEvent('serviceworker', { timeout: 5000 });
        const baseline = await measure(page);
        compare(`repeat ${current}`, baseline, await measure(page), true);
        compare(`${version} vs ${current}`, previous, baseline);
        for (const zoom of [1.25, 1.5, 2, 1]) {
            await worker.evaluate(value => chrome.tabs.setZoom(value), zoom);
            await page.waitForFunction(value => Math.abs(devicePixelRatio - value) < 0.01, zoom, { timeout: 3000 });
            compare(`zoom ${zoom}`, baseline, await measure(page));
        }
        const session = await context.newCDPSession(page);
        for (const deviceScaleFactor of [1.25, 1.5, 2, 1]) {
            await session.send('Emulation.setDeviceMetricsOverride', { ...settings.viewport, mobile: false,
                screenWidth: settings.screen.width, screenHeight: settings.screen.height, deviceScaleFactor });
            await page.waitForFunction(value => devicePixelRatio === value, deviceScaleFactor, { timeout: 3000 });
            compare(`display scale ${deviceScaleFactor}`, baseline, await measure(page));
        }
    } finally { await context.close(); }
} finally { await rm(folder, { recursive: true, force: true }); }
