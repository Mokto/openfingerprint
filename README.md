# OpenFingerprint

Signup abuse checks you can read and run yourself: a browser SDK and a Rust API that report
automation, tampering, spoofed browsers, replayed evidence, disposable email domains and
Tor or cloud IPs. Everything is MIT licensed, server side included.

- **Try it:** [live demo](https://openfingerprint.com/demo), no signup.
- **Self-host:** Docker images and a Helm chart, see the [API guide](api/README.md).
- **Hosted:** [openfingerprint.com](https://openfingerprint.com) runs this code, free up to 500 unique visitors a month.

The SDK and API are released independently; [datasets](api/data/README.md) retain their
own licenses. Documentation: [openfingerprint.com/docs](https://openfingerprint.com/docs).

| Component | Purpose | Documentation |
| --- | --- | --- |
| [`sdk/`](sdk/) | Standalone TypeScript browser collector, published as `@openfingerprint/sdk`. | [SDK guide](sdk/README.md) |
| [`api/`](api/) | Rust backend: a public identify listener for browsers and an internal check API for identifications, domains and IPs. | [API guide](api/README.md) |

The SDK has zero runtime dependencies, no telemetry, remote code, WASM or
import-time collection. It hashes identity locally and adds bounded automation,
tampering and spoofing observations. `identify()` posts that evidence over TLS to the
API's public `/v1/identify` listener, which observes the request itself, including the
browser's TLS handshake (JA4), and returns an `identificationId`. Your backend sends that
ID to the API's internal `/v1/check`, which reports an optional reconciled `visitorId`,
automation, tampering and spoofing verdicts, whether the identification was looked up before
(`replayed`) and its age by the API's clock. A script that posts a browser's evidence
from Python, Go, curl or Node shows up as `tls_mismatch`; a real browser driven by
automation does not, which the automation probes cover.

The API's internal listener has no authentication: run it on a private network behind
your backend (see the [security notes](api/README.md#security)); only the identify
listener faces the Internet. Redis holds cached registry answers and hour-long
identifications. Optional PostgreSQL-backed [visitor reconciliation](api/README.md#visitor-reconciliation)
retains server-issued visitor IDs, exact fingerprint aliases and reference hashes until
explicit deletion or an optional [retention](api/README.md#retention-and-holds). A trusted backend can select a per-customer `visitorScope` to keep
matching and visitor IDs separate within a shared deployment. These are pseudonymous
browser groupings, not person or physical-device identities. Open
domain snapshots provide independent disposable, free-subdomain, public-mailbox,
email-relay and scoped referrer-spam evidence, including recently monitored provider
domains, provenance, expiry and exact reviewed disputes, plus typo suggestions for
public mailbox domains. The API looks up each domain's MX hosts to name its mail
provider and detect new domains whose mail is routed to a listed disposable
provider, and the registration date of its registered domain over RDAP. Unlisted data stays
unknown, not clean. IP country estimates use an optional local DB-IP Country Lite
database, with provenance, expiry and automatic refresh in the Helm chart; they
do not establish a person's location. Optional local network snapshots add
Tor-exit, ASN and published cloud-range evidence with independent source expiry.
Only an IP your backend passes is evaluated, and it is not retained. VPN/proxy
classification remains unknown. The API does not run browser probes; the SDK collects
them and posts them to it. See the [data guide](api/data/README.md) for
sources, licensing and refresh without image rebuilds.

**Limits:** a profile hash is not proof of physical-device identity. Devices
can collide; settings, updates and missing signals can split repeat visits.
Identification accuracy comparable to FingerprintJS has not been established.
Hashes are pseudonymous, not anonymous. Review each component's privacy and
security boundaries before use. The [identification study tools](evaluation/README.md)
provide consented, externally labelled capture and offline evaluation; automated
smoke tests do not establish real-device accuracy.

## Install the SDK

```sh
npm install @openfingerprint/sdk
```

```js
import { collect } from '@openfingerprint/sdk';

const result = await collect();
```

Collect only after your application's fraud-prevention disclosure/consent
requirements are satisfied. See the [SDK guide](sdk/README.md) for options,
result schemas, browser limits and test methodology.

## Development

Requires Node 24+, pnpm 12.17.0 and current stable Rust for API development.

```sh
git clone https://github.com/Mokto/openfingerprint.git
cd openfingerprint
pnpm install --frozen-lockfile
pnpm check
pnpm build
pnpm --dir sdk exec playwright-core install chromium firefox webkit
pnpm test
pnpm api:check
```

The root package is private and provides convenience commands. SDK source,
build configuration, browser tests and generated `dist/` live in `sdk/`.
The API owns its Cargo package, Dockerfile, HTTP self-check and data updater in `api/`, plus a Helm chart in `api/chart/`.
API checks require Rust and Node but no JavaScript dependencies or cloud account.
Visitor integration checks additionally require a disposable PostgreSQL database; CI supplies one.
See the [API guide](api/README.md) for configuration and containers.

## Versioning

The SDK, the API and its Helm chart follow [semantic versioning](https://semver.org)
from 1.0.0. The SDK and API are versioned independently; the chart carries the API's
version. Versions describe interfaces, not identification accuracy: see the limits above.

Only a major release can:

- remove or change anything the SDK exports, or the shape of what `collect()`,
  `identify()` and `watch()` return;
- change the bytes a healthy browser's identity hashes are computed from, or a hash
  domain, since every visitor would get a new ID;
- remove or change a field, value, status or error of `/v1/identify`, `/v1/check` or
  `/v1/visitors/delete`, or of the [`openfingerprint.proto`](api/proto/openfingerprint.proto)
  service;
- stop accepting evidence that an SDK of the same major version sends;
- rename or remove an environment variable, command-line flag or chart value.

A minor release can add exports, options, probes, evidence versions, response fields,
checks, routes and chart values. Callers must ignore response fields they don't know.
A minor release can also add, change or retire a visitor-matching rule through a
forward-only [visitor-store migration](api/README.md#forward-migrations-and-later-rules);
its changelog says which visitors get a new ID, and an older API binary can't issue
visitor IDs against a migrated database, so roll forward rather than back. An SDK
release that emits a new evidence version names the API release that accepts it:
upgrade the API first.

A patch release fixes bugs without changing the above, including collection fixes that
leave healthy browsers' hashes byte-identical. Domain and network verdicts change
whenever their datasets refresh, with or without a release. Log and error text, metric names, Redis and PostgreSQL
layouts (handled by migrations) and the `evaluation/` tools are not covered.

## Releases

Release Please tracks each component separately:

- SDK: `sdk/package.json`, `sdk/CHANGELOG.md`, `sdk-v*` tags, npm.
- API: `api/Cargo.toml`, `api/CHANGELOG.md`, `api-v*` tags, GHCR images and the
  `oci://ghcr.io/mokto/charts/openfingerprint` Helm chart.

Merging a release PR dispatches the corresponding publishing workflow. SDK
publishing checks the tag against `sdk/package.json`, builds and tests the SDK,
verifies package contents and uses npm trusted publishing with provenance.
API publishing builds and smoke-tests Linux AMD64/ARM64 API and domain-updater
images, then publishes the Helm chart pinned to their digests. When the
`DISPATCH_TARGET_K3S`/`DISPATCH_TOKEN_K3S` secrets are set, it then dispatches the K3S
deployment workflow. API releases no longer dispatch deployments to the Ocean cluster;
the unsuffixed `DISPATCH_TARGET`/`DISPATCH_TOKEN` secrets are unused. Publishing never
migrates callers. An SDK release does not release the API, and an API release does
not release the SDK.

`pnpm check` includes a release-wiring regression check. The shared workflow and
release configuration remain at the repository root.

## License

[MIT](LICENSE), copyright 2026 Théo Mathieu. The SDK retains its adapted
FingerprintJS font-preference notices in
[`sdk/THIRD-PARTY-NOTICES`](sdk/THIRD-PARTY-NOTICES) and both emitted bundles.
