# Changelog

## [1.2.1](https://github.com/Mokto/openfingerprint/compare/sdk-v1.2.0...sdk-v1.2.1) (2026-12-28)


### Bug Fixes

* **deps:** update non-major dependencies ([#176](https://github.com/Mokto/openfingerprint/issues/176)) ([729e524](https://github.com/Mokto/openfingerprint/commit/729e52438923e0d0309550a6647fd523e0464aba))

## [1.2.0](https://github.com/Mokto/openfingerprint/compare/sdk-v1.1.1...sdk-v1.2.0) (2026-12-14)


### Features

* add opt-in browser version stability diagnostics ([#171](https://github.com/Mokto/openfingerprint/issues/171)) ([326d042](https://github.com/Mokto/openfingerprint/commit/326d0420f15cf29b0f09348cff3735a247500843))

## [1.1.1](https://github.com/Mokto/openfingerprint/compare/sdk-v1.1.0...sdk-v1.1.1) (2026-12-13)


### Bug Fixes

* link only browser tokens the browser keeps ([#169](https://github.com/Mokto/openfingerprint/issues/169)) ([752f6ad](https://github.com/Mokto/openfingerprint/commit/752f6ad07d338d810f697e03cecc7fce5115c893))

## [1.1.0](https://github.com/Mokto/openfingerprint/compare/sdk-v1.0.0...sdk-v1.1.0) (2026-12-13)


### Features

* keep a visitor's ID across fingerprint changes with a browser token ([#168](https://github.com/Mokto/openfingerprint/issues/168)) ([68a68ec](https://github.com/Mokto/openfingerprint/commit/68a68eccf205538a616be57fe39b6c2649c7513f))


### Bug Fixes

* **deps:** update non-major dependencies ([#151](https://github.com/Mokto/openfingerprint/issues/151)) ([a6c91c9](https://github.com/Mokto/openfingerprint/commit/a6c91c9b4ca39d5339473989afff398c2c5df1d1))

## [1.0.0](https://github.com/Mokto/openfingerprint/compare/sdk-v0.13.4...sdk-v1.0.0) (2026-12-12)


### Features

* declare the SDK, API and Helm chart stable under semantic versioning ([#164](https://github.com/Mokto/openfingerprint/issues/164)) ([c4991d2](https://github.com/Mokto/openfingerprint/commit/c4991d225e71a74f980e7346ff5b12a4a54e1a35))

## [0.13.4](https://github.com/Mokto/openfingerprint/compare/sdk-v0.13.3...sdk-v0.13.4) (2026-12-03)


### Bug Fixes

* **sdk:** resume font slices ahead of queued page tasks ([#153](https://github.com/Mokto/openfingerprint/issues/153)) ([878e3cc](https://github.com/Mokto/openfingerprint/commit/878e3ccd6c29c4551cfcf794b3e0b0a4ff272436))

## [0.13.3](https://github.com/Mokto/openfingerprint/compare/sdk-v0.13.2...sdk-v0.13.3) (2026-11-28)


### Bug Fixes

* **deps:** update non-major dependencies ([#141](https://github.com/Mokto/openfingerprint/issues/141)) ([73e5ffb](https://github.com/Mokto/openfingerprint/commit/73e5ffb756a14b0039b9b9dc201350600e696eb7))
* **sdk:** schedule later font probe slices with scheduler.postTask ([#150](https://github.com/Mokto/openfingerprint/issues/150)) ([e35eea8](https://github.com/Mokto/openfingerprint/commit/e35eea895a564ad3ad3542712d7618496f8a2817))

## [0.13.2](https://github.com/Mokto/openfingerprint/compare/sdk-v0.13.1...sdk-v0.13.2) (2026-11-21)


### Bug Fixes

* **sdk:** stop hashing invalid WebGL reads as GPU evidence ([#146](https://github.com/Mokto/openfingerprint/issues/146)) ([0a01a76](https://github.com/Mokto/openfingerprint/commit/0a01a7616342f2ad6dc53448455df963e04116d8))

## [0.13.1](https://github.com/Mokto/openfingerprint/compare/sdk-v0.13.0...sdk-v0.13.1) (2026-11-17)


### Bug Fixes

* **sdk:** collect environment hints before fonts and expose probe diagnostics in API evidence ([#144](https://github.com/Mokto/openfingerprint/issues/144)) ([696d693](https://github.com/Mokto/openfingerprint/commit/696d693f664a8351a91444cc03574c024ba4faf8))

## [0.13.0](https://github.com/Mokto/openfingerprint/compare/sdk-v0.12.0...sdk-v0.13.0) (2026-11-13)


### ⚠ BREAKING CHANGES

* **api:** identification.fingerprint and evidence.identityGroups are no longer returned over REST, Connect or gRPC; the protobuf fields are reserved.

### Features

* add behavior evidence v2 and click-pattern observability metrics ([#125](https://github.com/Mokto/openfingerprint/issues/125)) ([f36ba75](https://github.com/Mokto/openfingerprint/commit/f36ba75f1730f18cb2ea71d34bcee3c810ea0df1))
* **api:** add durable PostgreSQL visitor reconciliation ([#129](https://github.com/Mokto/openfingerprint/issues/129)) ([e2b41cb](https://github.com/Mokto/openfingerprint/commit/e2b41cb1c860b5977e72f4a1a6b5042e074a57c2))
* **api:** remove fingerprint and identity groups from detailed responses ([#132](https://github.com/Mokto/openfingerprint/issues/132)) ([baefb5b](https://github.com/Mokto/openfingerprint/commit/baefb5b0c879a8833972985242085c6c4b48718f))

## [0.12.0](https://github.com/Mokto/openfingerprint/compare/sdk-v0.11.0...sdk-v0.12.0) (2026-11-11)


### ⚠ BREAKING CHANGES

* removed `signals`, `headers`, standalone `automation` and `event` from /v1/check (proto fields 1 and 5 reserved), `tokenAgeMs` (field 17 reserved), OPENFINGERPRINT_COLLECT_*, /v1/events, OPENFINGERPRINT_REPLAY_WINDOW_SECONDS, the OPENFINGERPRINT_SITES warning, automation evidence versions 1 to 6, the chart's collect.* values and networkPolicy.collectFrom, and in the SDK result.token, collectedAt, storageId, eventId, and the storageKey, onIdentity and endpoint options of collect().

### Features

* make the identify listener mandatory and remove tokens ([#120](https://github.com/Mokto/openfingerprint/issues/120)) ([8c38cf7](https://github.com/Mokto/openfingerprint/commit/8c38cf7b0bb9dbfe08e45ebd58a64c7c860de921))

## [0.11.0](https://github.com/Mokto/openfingerprint/compare/sdk-v0.10.2...sdk-v0.11.0) (2026-11-11)


### Features

* add a spoofing check comparing the SDK token with its request headers ([#108](https://github.com/Mokto/openfingerprint/issues/108)) ([bb80ac4](https://github.com/Mokto/openfingerprint/commit/bb80ac4f19643eac38978a492c6fb4862812d99d))
* add automation evidence version 5 with driver, engine and user-agent-data probes ([#111](https://github.com/Mokto/openfingerprint/issues/111)) ([7021e26](https://github.com/Mokto/openfingerprint/commit/7021e26a07d0eae8e3711e15191f07efa6d6d607))
* add browser collection so the API observes the browser's own request and TLS handshake ([#115](https://github.com/Mokto/openfingerprint/issues/115)) ([a1e76a1](https://github.com/Mokto/openfingerprint/commit/a1e76a1f61fe8ba89539c7d678b99e0014a15ec5))
* add watch() with driver-code traps and behavior counts ([#117](https://github.com/Mokto/openfingerprint/issues/117)) ([747eeb1](https://github.com/Mokto/openfingerprint/commit/747eeb1ce343a631f1965fa3510a1a78a09eb4d6))
* detect Camoufox and Obscura with two new automation probes ([#114](https://github.com/Mokto/openfingerprint/issues/114)) ([1df5b03](https://github.com/Mokto/openfingerprint/commit/1df5b030996c48bee2d2b6b4920cf02e12b80ea9))


### Bug Fixes

* **sdk:** detect CDP Runtime.enable via Error.prepareStackTrace ([#110](https://github.com/Mokto/openfingerprint/issues/110)) ([e8dbba1](https://github.com/Mokto/openfingerprint/commit/e8dbba130ed87f27bf37e0740a3c31876a3bdf31))

## [0.10.2](https://github.com/Mokto/openfingerprint/compare/sdk-v0.10.1...sdk-v0.10.2) (2026-11-10)


### Documentation

* link each synced README to its page on openfingerprint.com ([#99](https://github.com/Mokto/openfingerprint/issues/99)) ([597cbd4](https://github.com/Mokto/openfingerprint/commit/597cbd4de2e0346abecff927a31006267614219c))

## [0.10.1](https://github.com/Mokto/openfingerprint/compare/sdk-v0.10.0...sdk-v0.10.1) (2026-11-09)


### Bug Fixes

* stop flagging a wrapped Function.prototype.toString as automation ([#87](https://github.com/Mokto/openfingerprint/issues/87)) ([3e0d86c](https://github.com/Mokto/openfingerprint/commit/3e0d86cb7c04fd3d2b4beb36a985deb272e51dab))

## [0.10.0](https://github.com/Mokto/openfingerprint/compare/sdk-v0.9.0...sdk-v0.10.0) (2026-11-08)


### ⚠ BREAKING CHANGES

* the API has no authentication and ignores OPENFINGERPRINT_SITES (with a startup warning) and any Authorization header. The routes /v1/challenges, /v1/collect and /v1/events/consume, OPENFINGERPRINT_TRUSTED_PROXIES, OPENFINGERPRINT_COLLECTION_TTL_SECONDS and OPENFINGERPRINT_COLLECTION_CAPACITY are gone, and metrics drop the challenges, collect and consume route labels.

### Features

* remove authentication and challenge-bound collection, add replay and token age signals ([#76](https://github.com/Mokto/openfingerprint/issues/76)) ([f7ce6a6](https://github.com/Mokto/openfingerprint/commit/f7ce6a63a231a7bebb7a17d562b2c0d13661185d))

## [0.9.0](https://github.com/Mokto/openfingerprint/compare/sdk-v0.8.0...sdk-v0.9.0) (2026-11-07)


### ⚠ BREAKING CHANGES

* **api:** compact flat /v1/check response, short IDs and opaque SDK token ([#66](https://github.com/Mokto/openfingerprint/issues/66))

### Features

* **api:** compact flat /v1/check response, short IDs and opaque SDK token ([#66](https://github.com/Mokto/openfingerprint/issues/66)) ([13e522f](https://github.com/Mokto/openfingerprint/commit/13e522fab1c5e9f4193eccc9cb9bebedda0c39b1))

## [0.8.0](https://github.com/Mokto/openfingerprint/compare/sdk-v0.7.0...sdk-v0.8.0) (2026-11-07)


### Features

* add canvas and audio tampering indicators, separate from automation ([#54](https://github.com/Mokto/openfingerprint/issues/54)) ([a22c26f](https://github.com/Mokto/openfingerprint/commit/a22c26f10bd267e821beaaecdbf21316eb137ad2))

## [0.7.0](https://github.com/Mokto/openfingerprint/compare/sdk-v0.6.1...sdk-v0.7.0) (2026-11-07)


### Features

* add challenge-bound collection with Redis-backed single-use events ([#29](https://github.com/Mokto/openfingerprint/issues/29)) ([8846292](https://github.com/Mokto/openfingerprint/commit/88462929fafb089a1b423405ab013d7ab1c58bcc))
* add offline identification accuracy study tools ([#41](https://github.com/Mokto/openfingerprint/issues/41)) ([7e4aa69](https://github.com/Mokto/openfingerprint/commit/7e4aa6923e83df2bd3ad619af2632096ed1a4d55))
* add opt-in automation indicators to the SDK and /v1/check ([#28](https://github.com/Mokto/openfingerprint/issues/28)) ([8dde374](https://github.com/Mokto/openfingerprint/commit/8dde3742e03f929c66a1be51a25bb114c9c42923))
* add opt-in WebRTC address check comparing STUN-reflexive addresses with the request IP ([#46](https://github.com/Mokto/openfingerprint/issues/46)) ([b1dd08e](https://github.com/Mokto/openfingerprint/commit/b1dd08e527e39199e7a3df55f1e5f82bdaf2ed6b))
* add ten automation probes as evidence version 2 in the SDK and /v1/check ([#42](https://github.com/Mokto/openfingerprint/issues/42)) ([9d2de42](https://github.com/Mokto/openfingerprint/commit/9d2de42f9dfc9e8ec3530aeffe1c1c854486d74e))
* **api:** add local network intelligence for collection (Tor, ASN, cloud ranges) ([#31](https://github.com/Mokto/openfingerprint/issues/31)) ([8825dd3](https://github.com/Mokto/openfingerprint/commit/8825dd3f37bc56f0cd82083511397def56809795))

## [0.6.1](https://github.com/Mokto/openfingerprint/compare/sdk-v0.6.0...sdk-v0.6.1) (2026-11-05)


### Bug Fixes

* include MIT notice in SDK bundles and export package.json ([#13](https://github.com/Mokto/openfingerprint/issues/13)) ([8085f7f](https://github.com/Mokto/openfingerprint/commit/8085f7f51d50854735f7f08d2b337b6e36e7f40f))
