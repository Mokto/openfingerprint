import { readFile, writeFile } from 'node:fs/promises';
import { Resolver } from 'node:dns/promises';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { reviewedDatasets } from './update-domain-data.mjs';

const data = fileURLToPath(new URL('./data/', import.meta.url));
const files = ['reviewed-free-subdomains.json', 'reviewed-domain-disputes.json', 'reviewed-public-mailboxes.json', 'reviewed-relays.json'];
const routed = new Set(['reviewed-public-mailboxes.json', 'reviewed-relays.json']);
const dueDays = 14;

// ponytail: compares the last two labels, so a move between hosts under a multi-label suffix (co.uk) goes unnoticed.
const site = host => host.toLowerCase().replace(/\.$/, '').split('.').slice(-2).join('.');

export function moved(evidence, exchanges) {
    const before = (evidence.split('At review')[1]?.match(/[a-z0-9-]+(?:\.[a-z0-9-]+)+/gi) ?? []).map(site);
    return before.length > 0 && !exchanges.some(host => before.includes(site(host)));
}

async function pool(items, size, work) {
    let next = 0;
    await Promise.all(Array.from({ length: size }, async () => { while (next < items.length) await work(items[next++]); }));
}

async function renew(now, force) {
    const reviewed = await Promise.all(files.map(async file => [file, JSON.parse(await readFile(resolve(data, file), 'utf8'))]));
    const expiry = Math.min(...reviewed.map(([, r]) => r.expires_at_unix));
    if (!force && expiry - now > dueDays * 86400) return `No review expires before ${new Date((now + dueDays * 86400) * 1000).toISOString().slice(0, 10)}.`;

    const blocked = [], broken = [], unrouted = [], movedMx = [];
    const pages = [...new Set(reviewed.flatMap(([, r]) => r.entries.map(e => e.evidence_url)))];
    await pool(pages, 8, async url => {
        try {
            const response = await fetch(url, { redirect: 'follow', signal: AbortSignal.timeout(20000), headers: { 'User-Agent': 'Mozilla/5.0 (compatible; openfingerprint-review/1.0)', Accept: 'text/html,*/*' } });
            await response.body?.cancel();
            if ([401, 403, 429].includes(response.status)) blocked.push(`${url} (HTTP ${response.status})`);
            else if (!response.ok) broken.push(`${url} (HTTP ${response.status})`);
        } catch (error) { broken.push(`${url} (${error.cause?.code ?? error.name})`); }
    });
    const resolvers = ['8.8.8.8', '1.1.1.1'].map(server => {
        const dns = new Resolver({ timeout: 5000, tries: 2 });
        dns.setServers([server]);
        return dns;
    });
    const entries = reviewed.filter(([file]) => routed.has(file)).flatMap(([, r]) => r.entries);
    await pool(entries, 16, async entry => {
        let exchanges = [];
        for (const dns of resolvers) {
            exchanges = await dns.resolveMx(entry.domain).then(records => records.map(r => r.exchange), () => []);
            if (exchanges.length) break;
        }
        if (!exchanges.length) unrouted.push(entry.domain);
        else if (moved(entry.evidence, exchanges)) movedMx.push(`${entry.domain}: now ${exchanges.sort().join(', ')}`);
    });

    for (const [file, r] of reviewed) {
        r.reviewed_at_unix = now;
        r.expires_at_unix = now + 30 * 86400;
        await writeFile(resolve(data, file), JSON.stringify(r, null, 2) + '\n');
    }
    const path = resolve(data, 'domains.json');
    const snapshot = JSON.parse(await readFile(path, 'utf8'));
    const fresh = await reviewedDatasets(snapshot.sources.find(s => s.license === 'CC0-1.0').license_text, now);
    snapshot.sources = snapshot.sources.map(s => fresh.find(f => f.id === s.id) ?? s);
    await writeFile(path, JSON.stringify(snapshot) + '\n');

    const list = (title, items) => items.length ? [`### ${title} (${items.length})`, '', ...items.sort().map(i => `- ${i}`), ''] : [];
    return [
        `The reviewed domain sources expire on ${new Date(expiry * 1000).toISOString().slice(0, 10)}. This renews them for 30 days, to ${new Date((now + 30 * 86400) * 1000).toISOString().slice(0, 10)}.`,
        '',
        `An automated re-check fetched ${pages.length} evidence pages and resolved MX for ${entries.length} mailbox and relay domains. Review anything listed below, fix or remove the affected entries on this branch, then merge. This PR is not merged automatically.`,
        '',
        ...list('Evidence pages that refused the automated check: open them by hand', blocked),
        ...list('Evidence pages that failed to load', broken),
        ...list('Domains without MX records', unrouted),
        ...list('Domains whose MX no longer matches the "At review" text', movedMx),
        blocked.length + broken.length + unrouted.length + movedMx.length ? '' : 'Every page loaded and every MX still matches its evidence.'
    ].join('\n');
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
    console.log(await renew(Math.floor(Date.now() / 1000), process.argv.includes('--force')));
}
