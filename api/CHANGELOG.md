# Changelog

## [1.3.1](https://github.com/Mokto/openfingerprint/compare/api-v1.3.0...api-v1.3.1) (2026-12-29)


### Bug Fixes

* **data:** refresh open domain snapshot (2026-12-29) ([#190](https://github.com/Mokto/openfingerprint/issues/190)) ([9af0243](https://github.com/Mokto/openfingerprint/commit/9af02436040cdcce36878e697149f368c3f5d960))

## [1.3.0](https://github.com/Mokto/openfingerprint/compare/api-v1.2.4...api-v1.3.0) (2026-12-28)


### Features

* **api:** add opt-in expiry of unused visitors, with per-visitor holds ([#182](https://github.com/Mokto/openfingerprint/issues/182)) ([cafe8ad](https://github.com/Mokto/openfingerprint/commit/cafe8ad2cdebd8556d934c827af9ae176b157645))


### Bug Fixes

* **data:** refresh open domain snapshot (2026-12-28) ([#185](https://github.com/Mokto/openfingerprint/issues/185)) ([5d36096](https://github.com/Mokto/openfingerprint/commit/5d360969ba16c27b8ea2ec8c6ab27b9c234589cf))
* **data:** renew reviewed domain sources (2026-12-28) ([#186](https://github.com/Mokto/openfingerprint/issues/186)) ([cbdfbb2](https://github.com/Mokto/openfingerprint/commit/cbdfbb2ea55c7e69e1b9a88da6b23d835847050e))
* **deps:** update non-major dependencies ([#176](https://github.com/Mokto/openfingerprint/issues/176)) ([729e524](https://github.com/Mokto/openfingerprint/commit/729e52438923e0d0309550a6647fd523e0464aba))

## [1.2.4](https://github.com/Mokto/openfingerprint/compare/api-v1.2.3...api-v1.2.4) (2026-12-28)


### Bug Fixes

* **api:** stop snapshot reloads from exhausting memory ([#183](https://github.com/Mokto/openfingerprint/issues/183)) ([678ac27](https://github.com/Mokto/openfingerprint/commit/678ac274be7fce3bd0c8b0a723086577ca68bbdb))

## [1.2.3](https://github.com/Mokto/openfingerprint/compare/api-v1.2.2...api-v1.2.3) (2026-12-28)


### Bug Fixes

* **api:** keep resolving visitors while revision 6 is migrated ([#180](https://github.com/Mokto/openfingerprint/issues/180)) ([b2a5ac6](https://github.com/Mokto/openfingerprint/commit/b2a5ac62e921aac5e1719fea25887219c52f075a))

## [1.2.2](https://github.com/Mokto/openfingerprint/compare/api-v1.2.1...api-v1.2.2) (2026-12-22)


### Bug Fixes

* **data:** refresh open domain snapshot (2026-12-21) ([#178](https://github.com/Mokto/openfingerprint/issues/178)) ([4516c0c](https://github.com/Mokto/openfingerprint/commit/4516c0cc7e80003e1ab55c3cbf18f6692955644b))
* **deps:** update connectrpc and buffa to 0.10 ([#177](https://github.com/Mokto/openfingerprint/issues/177)) ([1375abf](https://github.com/Mokto/openfingerprint/commit/1375abff21ec8fd3079234c0c636c5c39171bfda))

## [1.2.1](https://github.com/Mokto/openfingerprint/compare/api-v1.2.0...api-v1.2.1) (2026-12-15)


### Bug Fixes

* **data:** refresh open domain snapshot (2026-12-14) ([#174](https://github.com/Mokto/openfingerprint/issues/174)) ([7145b10](https://github.com/Mokto/openfingerprint/commit/7145b10b5e828a92afa97c381c76270c2234848f))

## [1.2.0](https://github.com/Mokto/openfingerprint/compare/api-v1.1.1...api-v1.2.0) (2026-12-14)


### Features

* add opt-in browser version stability diagnostics ([#171](https://github.com/Mokto/openfingerprint/issues/171)) ([326d042](https://github.com/Mokto/openfingerprint/commit/326d0420f15cf29b0f09348cff3735a247500843))

## [1.1.1](https://github.com/Mokto/openfingerprint/compare/api-v1.1.0...api-v1.1.1) (2026-12-13)


### Bug Fixes

* link only browser tokens the browser keeps ([#169](https://github.com/Mokto/openfingerprint/issues/169)) ([752f6ad](https://github.com/Mokto/openfingerprint/commit/752f6ad07d338d810f697e03cecc7fce5115c893))

## [1.1.0](https://github.com/Mokto/openfingerprint/compare/api-v1.0.0...api-v1.1.0) (2026-12-13)


### Features

* keep a visitor's ID across fingerprint changes with a browser token ([#168](https://github.com/Mokto/openfingerprint/issues/168)) ([68a68ec](https://github.com/Mokto/openfingerprint/commit/68a68eccf205538a616be57fe39b6c2649c7513f))


### Bug Fixes

* **deps:** update non-major dependencies ([#151](https://github.com/Mokto/openfingerprint/issues/151)) ([a6c91c9](https://github.com/Mokto/openfingerprint/commit/a6c91c9b4ca39d5339473989afff398c2c5df1d1))

## [1.0.0](https://github.com/Mokto/openfingerprint/compare/api-v0.26.4...api-v1.0.0) (2026-12-12)


### Features

* declare the SDK, API and Helm chart stable under semantic versioning ([#164](https://github.com/Mokto/openfingerprint/issues/164)) ([c4991d2](https://github.com/Mokto/openfingerprint/commit/c4991d225e71a74f980e7346ff5b12a4a54e1a35))

## [0.26.4](https://github.com/Mokto/openfingerprint/compare/api-v0.26.3...api-v0.26.4) (2026-12-10)


### Bug Fixes

* **data:** keep unexpired sources when an upstream pauses and propose review renewals ([#163](https://github.com/Mokto/openfingerprint/issues/163)) ([2181d94](https://github.com/Mokto/openfingerprint/commit/2181d94e82f4cca02206d8e17c07ad9e8430b6fd))
* **data:** refresh open domain snapshot (2026-12-07) ([#156](https://github.com/Mokto/openfingerprint/issues/156)) ([d974291](https://github.com/Mokto/openfingerprint/commit/d9742913501a4a828aca77516e1e0eace87252bf))

## [0.26.3](https://github.com/Mokto/openfingerprint/compare/api-v0.26.2...api-v0.26.3) (2026-12-10)


### Bug Fixes

* **api:** retire the locale-v1 visitor rule ([#157](https://github.com/Mokto/openfingerprint/issues/157)) ([84178a8](https://github.com/Mokto/openfingerprint/commit/84178a8ba825d5818845c44b3e4975dba55590ff))
* **api:** update serde_json to 1.0.157 for RUSTSEC-2026-0649 and RUSTSEC-2026-0650 ([#158](https://github.com/Mokto/openfingerprint/issues/158)) ([50998bb](https://github.com/Mokto/openfingerprint/commit/50998bb0151146506b4c2ab4d29088ae1d30d610))

## [0.26.2](https://github.com/Mokto/openfingerprint/compare/api-v0.26.1...api-v0.26.2) (2026-11-28)


### Bug Fixes

* **data:** refresh open domain snapshot (2026-11-23) ([#148](https://github.com/Mokto/openfingerprint/issues/148)) ([7302ce5](https://github.com/Mokto/openfingerprint/commit/7302ce5a9b9fd56a845b8fea678dd1d5b3ea00ac))
* **deps:** update non-major dependencies ([#141](https://github.com/Mokto/openfingerprint/issues/141)) ([73e5ffb](https://github.com/Mokto/openfingerprint/commit/73e5ffb756a14b0039b9b9dc201350600e696eb7))
* **sdk:** schedule later font probe slices with scheduler.postTask ([#150](https://github.com/Mokto/openfingerprint/issues/150)) ([e35eea8](https://github.com/Mokto/openfingerprint/commit/e35eea895a564ad3ad3542712d7618496f8a2817))

## [0.26.1](https://github.com/Mokto/openfingerprint/compare/api-v0.26.0...api-v0.26.1) (2026-11-17)


### Bug Fixes

* **data:** refresh open domain snapshot (2026-11-16) ([#142](https://github.com/Mokto/openfingerprint/issues/142)) ([8276e07](https://github.com/Mokto/openfingerprint/commit/8276e07a648ac54d81831e3f49191477110755a0))
* **sdk:** collect environment hints before fonts and expose probe diagnostics in API evidence ([#144](https://github.com/Mokto/openfingerprint/issues/144)) ([696d693](https://github.com/Mokto/openfingerprint/commit/696d693f664a8351a91444cc03574c024ba4faf8))

## [0.26.0](https://github.com/Mokto/openfingerprint/compare/api-v0.25.0...api-v0.26.0) (2026-11-14)


### Features

* **api:** add WhoisXML ipgeo Community VPN ranges as an independent source ([#139](https://github.com/Mokto/openfingerprint/issues/139)) ([2539ff7](https://github.com/Mokto/openfingerprint/commit/2539ff79f361afd2385a7e2bca395dabcb22e2ff))

## [0.25.0](https://github.com/Mokto/openfingerprint/compare/api-v0.24.0...api-v0.25.0) (2026-11-14)


### Features

* **api:** add internal endpoint to delete one visitor from reconciliation ([#137](https://github.com/Mokto/openfingerprint/issues/137)) ([5d2c57b](https://github.com/Mokto/openfingerprint/commit/5d2c57b51c6d1a819e2df75d49455e74f1017ef3))

## [0.24.0](https://github.com/Mokto/openfingerprint/compare/api-v0.23.0...api-v0.24.0) (2026-11-13)


### Features

* **api:** add public provider VPN server lists as independent sources ([#134](https://github.com/Mokto/openfingerprint/issues/134)) ([5cde5d7](https://github.com/Mokto/openfingerprint/commit/5cde5d79f11975583365e26efc73d13bca3f6e9f))
* **api:** add seven more provider VPN server lists as independent sources ([#136](https://github.com/Mokto/openfingerprint/issues/136)) ([9a6ed2a](https://github.com/Mokto/openfingerprint/commit/9a6ed2a74fea426d99ad9a8bff46510c7cb63770))

## [0.23.0](https://github.com/Mokto/openfingerprint/compare/api-v0.22.0...api-v0.23.0) (2026-11-13)


### ⚠ BREAKING CHANGES

* **api:** identification.fingerprint and evidence.identityGroups are no longer returned over REST, Connect or gRPC; the protobuf fields are reserved.
* **api:** compact REST and all RPC check responses no longer return fingerprint. Use visitorId, or request detail:true and read identification.fingerprint. Protobuf field 1 and name fingerprint are reserved.

### Features

* add behavior evidence v2 and click-pattern observability metrics ([#125](https://github.com/Mokto/openfingerprint/issues/125)) ([f36ba75](https://github.com/Mokto/openfingerprint/commit/f36ba75f1730f18cb2ea71d34bcee3c810ea0df1))
* **api:** add customer visitor scopes for separate visitor IDs per customer ([#133](https://github.com/Mokto/openfingerprint/issues/133)) ([140c5e0](https://github.com/Mokto/openfingerprint/commit/140c5e0f4ff19fb08c6f5af0931563cad5924dba))
* **api:** add durable PostgreSQL visitor reconciliation ([#129](https://github.com/Mokto/openfingerprint/issues/129)) ([e2b41cb](https://github.com/Mokto/openfingerprint/commit/e2b41cb1c860b5977e72f4a1a6b5042e074a57c2))
* **api:** add suspiciousClickPattern context flag for repeated mouse clicks ([#128](https://github.com/Mokto/openfingerprint/issues/128)) ([00e5f70](https://github.com/Mokto/openfingerprint/commit/00e5f7081610bcc34237f65d64e7817ff61ce47b))
* **api:** remove fingerprint and identity groups from detailed responses ([#132](https://github.com/Mokto/openfingerprint/issues/132)) ([baefb5b](https://github.com/Mokto/openfingerprint/commit/baefb5b0c879a8833972985242085c6c4b48718f))
* **api:** remove fingerprint from default check responses ([#130](https://github.com/Mokto/openfingerprint/issues/130)) ([8e23b5c](https://github.com/Mokto/openfingerprint/commit/8e23b5c97d0d388468878637df61218e4d45ce0c))

## [0.22.0](https://github.com/Mokto/openfingerprint/compare/api-v0.21.0...api-v0.22.0) (2026-11-12)


### Features

* **api:** expose identification evidence over Connect and gRPC ([#122](https://github.com/Mokto/openfingerprint/issues/122)) ([8c7d58a](https://github.com/Mokto/openfingerprint/commit/8c7d58ae74f0f41bde03a54de52a15cc6ade1a36))

## [0.21.0](https://github.com/Mokto/openfingerprint/compare/api-v0.20.0...api-v0.21.0) (2026-11-11)


### ⚠ BREAKING CHANGES

* removed `signals`, `headers`, standalone `automation` and `event` from /v1/check (proto fields 1 and 5 reserved), `tokenAgeMs` (field 17 reserved), OPENFINGERPRINT_COLLECT_*, /v1/events, OPENFINGERPRINT_REPLAY_WINDOW_SECONDS, the OPENFINGERPRINT_SITES warning, automation evidence versions 1 to 6, the chart's collect.* values and networkPolicy.collectFrom, and in the SDK result.token, collectedAt, storageId, eventId, and the storageKey, onIdentity and endpoint options of collect().

### Features

* make the identify listener mandatory and remove tokens ([#120](https://github.com/Mokto/openfingerprint/issues/120)) ([8c38cf7](https://github.com/Mokto/openfingerprint/commit/8c38cf7b0bb9dbfe08e45ebd58a64c7c860de921))

## [0.20.0](https://github.com/Mokto/openfingerprint/compare/api-v0.19.0...api-v0.20.0) (2026-11-11)


### Features

* **chart:** add the optional browser collection listener ([#118](https://github.com/Mokto/openfingerprint/issues/118)) ([abc2882](https://github.com/Mokto/openfingerprint/commit/abc28828d46b9d39d0192758f09cd3bee726853e))

## [0.19.0](https://github.com/Mokto/openfingerprint/compare/api-v0.18.1...api-v0.19.0) (2026-11-11)


### Features

* add a spoofing check comparing the SDK token with its request headers ([#108](https://github.com/Mokto/openfingerprint/issues/108)) ([bb80ac4](https://github.com/Mokto/openfingerprint/commit/bb80ac4f19643eac38978a492c6fb4862812d99d))
* add automation evidence version 5 with driver, engine and user-agent-data probes ([#111](https://github.com/Mokto/openfingerprint/issues/111)) ([7021e26](https://github.com/Mokto/openfingerprint/commit/7021e26a07d0eae8e3711e15191f07efa6d6d607))
* add browser collection so the API observes the browser's own request and TLS handshake ([#115](https://github.com/Mokto/openfingerprint/issues/115)) ([a1e76a1](https://github.com/Mokto/openfingerprint/commit/a1e76a1f61fe8ba89539c7d678b99e0014a15ec5))
* add watch() with driver-code traps and behavior counts ([#117](https://github.com/Mokto/openfingerprint/issues/117)) ([747eeb1](https://github.com/Mokto/openfingerprint/commit/747eeb1ce343a631f1965fa3510a1a78a09eb4d6))
* detect Camoufox and Obscura with two new automation probes ([#114](https://github.com/Mokto/openfingerprint/issues/114)) ([1df5b03](https://github.com/Mokto/openfingerprint/commit/1df5b030996c48bee2d2b6b4920cf02e12b80ea9))


### Bug Fixes

* **sdk:** detect CDP Runtime.enable via Error.prepareStackTrace ([#110](https://github.com/Mokto/openfingerprint/issues/110)) ([e8dbba1](https://github.com/Mokto/openfingerprint/commit/e8dbba130ed87f27bf37e0740a3c31876a3bdf31))

## [0.18.1](https://github.com/Mokto/openfingerprint/compare/api-v0.18.0...api-v0.18.1) (2026-11-10)


### Bug Fixes

* **api:** accept FakeFilter observation times rounded past the feed timestamp ([#104](https://github.com/Mokto/openfingerprint/issues/104)) ([20c12af](https://github.com/Mokto/openfingerprint/commit/20c12afe095e02d129d15cb316bdfd9ea48eb89b))
* **data:** merge the weekly domain data refresh automatically after CI ([#106](https://github.com/Mokto/openfingerprint/issues/106)) ([4f3f75c](https://github.com/Mokto/openfingerprint/commit/4f3f75cda1bfbb423497adc0aefeaa3f91b7d76d))

## [0.18.0](https://github.com/Mokto/openfingerprint/compare/api-v0.17.0...api-v0.18.0) (2026-11-09)


### Features

* **chart:** add sentry.dsn and sentry.environment values ([#95](https://github.com/Mokto/openfingerprint/issues/95)) ([413edc8](https://github.com/Mokto/openfingerprint/commit/413edc8d46b7cc2b252ca7de81adf1fa215a5fc5))

## [0.17.0](https://github.com/Mokto/openfingerprint/compare/api-v0.16.0...api-v0.17.0) (2026-11-09)


### Features

* **api:** add optional Sentry error reporting ([#89](https://github.com/Mokto/openfingerprint/issues/89)) ([dc68ae3](https://github.com/Mokto/openfingerprint/commit/dc68ae3d2f2c3c402791012a481b594972ec2bc3))


### Bug Fixes

* stop flagging a wrapped Function.prototype.toString as automation ([#87](https://github.com/Mokto/openfingerprint/issues/87)) ([3e0d86c](https://github.com/Mokto/openfingerprint/commit/3e0d86cb7c04fd3d2b4beb36a985deb272e51dab))

## [0.16.0](https://github.com/Mokto/openfingerprint/compare/api-v0.15.0...api-v0.16.0) (2026-11-09)


### Features

* **api:** count automation verdicts and positive probes ([#81](https://github.com/Mokto/openfingerprint/issues/81)) ([19f6477](https://github.com/Mokto/openfingerprint/commit/19f64774fa56f487f395c8b0ba0a5db90c7c1cfd))
* **api:** spread API pods one per node in the Helm chart ([#84](https://github.com/Mokto/openfingerprint/issues/84)) ([8ddeb29](https://github.com/Mokto/openfingerprint/commit/8ddeb29752374c6e691e2e3baa1a9de627199b91))
* **chart:** fill domain data right after install with a post-install hook Job ([#83](https://github.com/Mokto/openfingerprint/issues/83)) ([dd5299e](https://github.com/Mokto/openfingerprint/commit/dd5299ea6be72d2727fd805698b91cbe65d8abf7))

## [0.15.0](https://github.com/Mokto/openfingerprint/compare/api-v0.14.0...api-v0.15.0) (2026-11-09)


### ⚠ BREAKING CHANGES

* **api:** POST /v1/verify answers 404. Send result.token as signals to POST /v1/check and read fingerprint. The metrics route label verify is gone.

### Features

* **api:** remove POST /v1/verify ([#78](https://github.com/Mokto/openfingerprint/issues/78)) ([b146bfc](https://github.com/Mokto/openfingerprint/commit/b146bfcee895188ff024c7965c5d2c12ae409637))


### Bug Fixes

* **api:** return listed vpn, datacenter and proxy as booleans in the compact response ([#80](https://github.com/Mokto/openfingerprint/issues/80)) ([fdfb20e](https://github.com/Mokto/openfingerprint/commit/fdfb20efd8e0a5b32c657da02a5d18597b6a49b4))

## [0.14.0](https://github.com/Mokto/openfingerprint/compare/api-v0.13.0...api-v0.14.0) (2026-11-08)


### ⚠ BREAKING CHANGES

* the API has no authentication and ignores OPENFINGERPRINT_SITES (with a startup warning) and any Authorization header. The routes /v1/challenges, /v1/collect and /v1/events/consume, OPENFINGERPRINT_TRUSTED_PROXIES, OPENFINGERPRINT_COLLECTION_TTL_SECONDS and OPENFINGERPRINT_COLLECTION_CAPACITY are gone, and metrics drop the challenges, collect and consume route labels.

### Features

* remove authentication and challenge-bound collection, add replay and token age signals ([#76](https://github.com/Mokto/openfingerprint/issues/76)) ([f7ce6a6](https://github.com/Mokto/openfingerprint/commit/f7ce6a63a231a7bebb7a17d562b2c0d13661185d))

## [0.13.0](https://github.com/Mokto/openfingerprint/compare/api-v0.12.0...api-v0.13.0) (2026-11-08)


### Features

* **api:** report cheapTld for generic TLDs that registrars sell at teaser prices ([#74](https://github.com/Mokto/openfingerprint/issues/74)) ([711e847](https://github.com/Mokto/openfingerprint/commit/711e8470ec7e421b86d7219f5e72f34644d319a2))

## [0.12.0](https://github.com/Mokto/openfingerprint/compare/api-v0.11.0...api-v0.12.0) (2026-11-08)


### Features

* **api:** infer disposable domains from MX infrastructure that serves throwaway domains ([#69](https://github.com/Mokto/openfingerprint/issues/69)) ([9bf3f05](https://github.com/Mokto/openfingerprint/commit/9bf3f05f59fdee9829c60b4018d4e361639c721d))
* **api:** recognise Mail2World's consumer mail servers as public mailboxes ([#70](https://github.com/Mokto/openfingerprint/issues/70)) ([8c7589c](https://github.com/Mokto/openfingerprint/commit/8c7589cc791ef7e22a3aa91560d4ce9c61434b68))
* **api:** report the SPF policy from the record's all term ([#71](https://github.com/Mokto/openfingerprint/issues/71)) ([6d65005](https://github.com/Mokto/openfingerprint/commit/6d65005a3895a4e8b057f871d2b6758a1d197df2))
* **api:** serve /v1/check over Connect, gRPC and gRPC-Web with reflection ([#73](https://github.com/Mokto/openfingerprint/issues/73)) ([d764b44](https://github.com/Mokto/openfingerprint/commit/d764b446c6df4775feb419b1833d302f334241ef))

## [0.11.0](https://github.com/Mokto/openfingerprint/compare/api-v0.10.1...api-v0.11.0) (2026-11-07)


### ⚠ BREAKING CHANGES

* **api:** compact flat /v1/check response, short IDs and opaque SDK token ([#66](https://github.com/Mokto/openfingerprint/issues/66))

### Features

* **api:** compact flat /v1/check response, short IDs and opaque SDK token ([#66](https://github.com/Mokto/openfingerprint/issues/66)) ([13e522f](https://github.com/Mokto/openfingerprint/commit/13e522fab1c5e9f4193eccc9cb9bebedda0c39b1))
* **api:** serve compact /v1/check verdicts over gRPC ([#68](https://github.com/Mokto/openfingerprint/issues/68)) ([226a288](https://github.com/Mokto/openfingerprint/commit/226a288cbbafe0f4516363a0c255182377217bc4))
* **data:** recognise 305 more personal mailbox domains and email-alias custom domains ([#67](https://github.com/Mokto/openfingerprint/issues/67)) ([22af74b](https://github.com/Mokto/openfingerprint/commit/22af74b8afc21bcd3aa56ef9365047c162902bba))


### Performance Improvements

* **api:** reuse one Redis connection per consumer instead of one per command ([#62](https://github.com/Mokto/openfingerprint/issues/62)) ([0e6dd7f](https://github.com/Mokto/openfingerprint/commit/0e6dd7fc6c558342c26a5d7b4f796dd95ab889dd))
* **api:** write the RDAP cache in the background ([#64](https://github.com/Mokto/openfingerprint/issues/64)) ([9c7172e](https://github.com/Mokto/openfingerprint/commit/9c7172eacf702d95b0d1766c2780813013453853))

## [0.10.1](https://github.com/Mokto/openfingerprint/compare/api-v0.10.0...api-v0.10.1) (2026-11-07)


### Bug Fixes

* **api:** return the role-account field as roleAccount, like other /v1/check keys ([#60](https://github.com/Mokto/openfingerprint/issues/60)) ([81d9f6a](https://github.com/Mokto/openfingerprint/commit/81d9f6af22a9697f1f40e0a755ab22e635437489))

## [0.10.0](https://github.com/Mokto/openfingerprint/compare/api-v0.9.0...api-v0.10.0) (2026-11-07)


### ⚠ BREAKING CHANGES

* **api:** /v1/check response keys are camelCase (mxLookup, mxProviders, publicMailbox, freeSubdomain, registeredAtUnix, countryCode, ruleVersion, unavailableProbes, ...), and did_you_mean is now suggestedDomain. Enumerated values stay snake_case. /v1/verify and the collection envelope are unchanged.

### Features

* add canvas and audio tampering indicators, separate from automation ([#54](https://github.com/Mokto/openfingerprint/issues/54)) ([a22c26f](https://github.com/Mokto/openfingerprint/commit/a22c26f10bd267e821beaaecdbf21316eb137ad2))
* **api:** accept a full email address and report role accounts ([#55](https://github.com/Mokto/openfingerprint/issues/55)) ([676aa4d](https://github.com/Mokto/openfingerprint/commit/676aa4d582e70e2928307fe12f0ceaf92420c569))
* **api:** request and per-step latency histograms for /v1/check ([#57](https://github.com/Mokto/openfingerprint/issues/57)) ([f596b08](https://github.com/Mokto/openfingerprint/commit/f596b0845303a386c2a673a4478f09675dff57f1))
* **api:** return camelCase keys from /v1/check ([#59](https://github.com/Mokto/openfingerprint/issues/59)) ([22ecb56](https://github.com/Mokto/openfingerprint/commit/22ecb568a9ce981ca7231f5d0043b8b3ca284c6d))

## [0.9.0](https://github.com/Mokto/openfingerprint/compare/api-v0.8.0...api-v0.9.0) (2026-11-07)


### Features

* **chart:** per-pod network refresh sidecar ([#50](https://github.com/Mokto/openfingerprint/issues/50)) ([36996e4](https://github.com/Mokto/openfingerprint/commit/36996e43865bba5bd32b9e504590df2dd8b832d5))

## [0.8.0](https://github.com/Mokto/openfingerprint/compare/api-v0.7.0...api-v0.8.0) (2026-11-07)


### Features

* **data:** add domains read directly from live temp-mail services as a disposable source ([#47](https://github.com/Mokto/openfingerprint/issues/47)) ([b95c922](https://github.com/Mokto/openfingerprint/commit/b95c922c8f2939ffe8e844730a9af60f97f6218a))


### Bug Fixes

* **api:** copy every reviewed data file into the updater image ([#49](https://github.com/Mokto/openfingerprint/issues/49)) ([5ee507a](https://github.com/Mokto/openfingerprint/commit/5ee507ac5f9771e91d250f72b20f1e9aa7dcb4eb))

## [0.7.0](https://github.com/Mokto/openfingerprint/compare/api-v0.6.0...api-v0.7.0) (2026-11-07)


### ⚠ BREAKING CHANGES

* **api:** report domain registration dates from RDAP, cached in Redis ([#27](https://github.com/Mokto/openfingerprint/issues/27))
* **api:** /v1/check no longer accepts mx; the API resolves MX itself through OPENFINGERPRINT_DNS (default: system nameserver). The chart's dns.enabled option is removed; the API policy always allows UDP 53 to networkPolicy.dnsTo.
* **api:** remove the in-process per-site rate limiter ([#23](https://github.com/Mokto/openfingerprint/issues/23))

### Features

* add challenge-bound collection with Redis-backed single-use events ([#29](https://github.com/Mokto/openfingerprint/issues/29)) ([8846292](https://github.com/Mokto/openfingerprint/commit/88462929fafb089a1b423405ab013d7ab1c58bcc))
* add opt-in automation indicators to the SDK and /v1/check ([#28](https://github.com/Mokto/openfingerprint/issues/28)) ([8dde374](https://github.com/Mokto/openfingerprint/commit/8dde3742e03f929c66a1be51a25bb114c9c42923))
* add opt-in WebRTC address check comparing STUN-reflexive addresses with the request IP ([#46](https://github.com/Mokto/openfingerprint/issues/46)) ([b1dd08e](https://github.com/Mokto/openfingerprint/commit/b1dd08e527e39199e7a3df55f1e5f82bdaf2ed6b))
* add ten automation probes as evidence version 2 in the SDK and /v1/check ([#42](https://github.com/Mokto/openfingerprint/issues/42)) ([9d2de42](https://github.com/Mokto/openfingerprint/commit/9d2de42f9dfc9e8ec3530aeffe1c1c854486d74e))
* **api:** add IP country lookup from local DB-IP Country Lite data ([#32](https://github.com/Mokto/openfingerprint/issues/32)) ([1175c6e](https://github.com/Mokto/openfingerprint/commit/1175c6ecbe33d8e38f50e63a2304a998a0f30c3f))
* **api:** add local network intelligence for collection (Tor, ASN, cloud ranges) ([#31](https://github.com/Mokto/openfingerprint/issues/31)) ([8825dd3](https://github.com/Mokto/openfingerprint/commit/8825dd3f37bc56f0cd82083511397def56809795))
* **api:** add public mailbox, relay, typo suggestion and MX provider signals ([#30](https://github.com/Mokto/openfingerprint/issues/30)) ([870c987](https://github.com/Mokto/openfingerprint/commit/870c98709f6643e99889f464f4283ea572596806))
* **api:** add VPN, datacenter and open-proxy range evidence to network intelligence ([#45](https://github.com/Mokto/openfingerprint/issues/45)) ([db40f28](https://github.com/Mokto/openfingerprint/commit/db40f2891c68410240bbd4d590fc7c466220484d))
* **api:** always look up MX records in the API and drop the caller mx field ([#25](https://github.com/Mokto/openfingerprint/issues/25)) ([34125dd](https://github.com/Mokto/openfingerprint/commit/34125dd9237fb6264fc3e780f95be65999af1e88))
* **api:** look up registration dates over WHOIS for TLDs without RDAP, and harden registry and MX lookups ([#35](https://github.com/Mokto/openfingerprint/issues/35)) ([b5ad40e](https://github.com/Mokto/openfingerprint/commit/b5ad40e13ad4b8c3f4788576c2f457a589eedd31))
* **api:** recognise seventeen more MX providers, including Proofpoint and Amazon SES ([#40](https://github.com/Mokto/openfingerprint/issues/40)) ([643364b](https://github.com/Mokto/openfingerprint/commit/643364b04e2fc488baf1642172a0612ad20706ad))
* **api:** remove the in-process per-site rate limiter ([#23](https://github.com/Mokto/openfingerprint/issues/23)) ([af21cc1](https://github.com/Mokto/openfingerprint/commit/af21cc10127e9d661496039ccfa541f79e9006eb))
* **api:** report domain registration dates from RDAP, cached in Redis ([#27](https://github.com/Mokto/openfingerprint/issues/27)) ([c16c52c](https://github.com/Mokto/openfingerprint/commit/c16c52c2ae528602ae910e44335febec7dfbe078))
* **api:** report SPF and DMARC status, with TCP for truncated DNS answers ([#44](https://github.com/Mokto/openfingerprint/issues/44)) ([a9fa0df](https://github.com/Mokto/openfingerprint/commit/a9fa0df184d804ed8672b63ff7a48dbbb9f58f99))
* **api:** return partial identity group hashes in signals evidence ([#39](https://github.com/Mokto/openfingerprint/issues/39)) ([df67935](https://github.com/Mokto/openfingerprint/commit/df67935fa2d89ab218d69f96bd5a30974c33b84b))
* **chart:** alert on Redis errors and failing MX or registry lookups ([#37](https://github.com/Mokto/openfingerprint/issues/37)) ([d1c140f](https://github.com/Mokto/openfingerprint/commit/d1c140faa17c4e2705f320b96e3229f4a9b1af22))
* **data:** review eleven more email relay domains ([#38](https://github.com/Mokto/openfingerprint/issues/38)) ([67c9984](https://github.com/Mokto/openfingerprint/commit/67c99843e902e08880e59c7d0767749cee619b20))


### Bug Fixes

* **api:** reject invalid RDAP dates and expire Tor matches per observation ([#36](https://github.com/Mokto/openfingerprint/issues/36)) ([a6e01dd](https://github.com/Mokto/openfingerprint/commit/a6e01ddf598ea67d775f6bfa8b92110b866a0c60))

## [0.6.0](https://github.com/Mokto/openfingerprint/compare/api-v0.5.1...api-v0.6.0) (2026-11-06)


### Features

* **api:** infer disposable domains from MX hosts, looked up by the API or supplied by the caller ([#18](https://github.com/Mokto/openfingerprint/issues/18)) ([9f173c3](https://github.com/Mokto/openfingerprint/commit/9f173c356a3a8b26c9b7bc6aacbd3fe7f1d99140))

## [0.5.1](https://github.com/Mokto/openfingerprint/compare/api-v0.5.0...api-v0.5.1) (2026-11-06)


### Bug Fixes

* **api:** stop repeating the instance label on the chart's Deployment and Service ([#20](https://github.com/Mokto/openfingerprint/issues/20)) ([6770758](https://github.com/Mokto/openfingerprint/commit/6770758402fdc2a34bc6cb3ba17cb02df7d2c273))

## [0.5.0](https://github.com/Mokto/openfingerprint/compare/api-v0.4.0...api-v0.5.0) (2026-11-06)


### ⚠ BREAKING CHANGES

* **api:** Remove collect/check endpoints, visitor observations and tokens, email checks and linking history. Preserve the verify contract and existing server credentials; no signing key is required.

### Features

* **api:** add open-data domain snapshots to /v1/check ([#17](https://github.com/Mokto/openfingerprint/issues/17)) ([86a237f](https://github.com/Mokto/openfingerprint/commit/86a237f5943c9b3ae174007b7456ce2a4b39d123))
* **api:** add stateless /v1/check for signals, domain and IP ([#15](https://github.com/Mokto/openfingerprint/issues/15)) ([2c82ae6](https://github.com/Mokto/openfingerprint/commit/2c82ae604365b91d6048a3294f1d157ea43696aa))
* **api:** reload domain data without restart, add metrics and a Helm chart ([#19](https://github.com/Mokto/openfingerprint/issues/19)) ([85d0e01](https://github.com/Mokto/openfingerprint/commit/85d0e019e4a2a28a7167a27db932fcdba4a9a286))

## [0.4.0](https://github.com/Mokto/openfingerprint/compare/api-v0.3.0...api-v0.4.0) (2026-11-05)


### Features

* make locale identity stable across incognito and DST (schema 5) ([#10](https://github.com/Mokto/openfingerprint/issues/10)) ([41f7f5c](https://github.com/Mokto/openfingerprint/commit/41f7f5c5e15038b96bad0eea70e2dad3625a3bc7))

## [0.3.0](https://github.com/Mokto/openfingerprint/compare/api-v0.2.0...api-v0.3.0) (2026-11-04)


### Features

* **api:** add stateless server profile verification ([#7](https://github.com/Mokto/openfingerprint/issues/7)) ([6f64264](https://github.com/Mokto/openfingerprint/commit/6f642648c92a44a3afece593c928fe04e1f920c4))

## [0.2.0](https://github.com/Mokto/openfingerprint/compare/api-v0.1.0...api-v0.2.0) (2026-11-04)


### Features

* **api:** support HTTPS subdomain origin patterns ([#5](https://github.com/Mokto/openfingerprint/issues/5)) ([03cf530](https://github.com/Mokto/openfingerprint/commit/03cf530c29138b1e495668313038f9b1bb9cebd0))

## 0.1.0 (2026-11-04)


### Features

* **api:** add experimental signup-check API and multi-arch releases ([#3](https://github.com/Mokto/openfingerprint/issues/3)) ([d604d7d](https://github.com/Mokto/openfingerprint/commit/d604d7d826fa97ac450977b680de581fabff4877))
