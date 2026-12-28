use std::{collections::BTreeMap, io::BufReader, sync::Arc, time::Duration};

use axum::{
    Json,
    extract::{FromRequest, Request, State},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use deadpool_postgres::{Manager, Pool};
use rustls::pki_types::CertificateDer;
use serde::{Deserialize, Serialize};
use tokio_postgres::{Config, Transaction, config::SslMode};
use tokio_postgres_rustls::MakeRustlsConnect;

use crate::check::ApiError;

const TIMEOUT: Duration = Duration::from_secs(2);
const MIGRATION_LOCK: i64 = 0x4f46505649534954;
const MIGRATIONS: [&str; 6] = [
    include_str!("../migrations/001_visitors.sql"),
    include_str!("../migrations/002_locale_rule.sql"),
    include_str!("../migrations/003_retire_locale_rule.sql"),
    include_str!("../migrations/004_browser_tokens.sql"),
    include_str!("../migrations/005_normalized_browser.sql"),
    include_str!("../migrations/006_visitor_retention.sql"),
];
const LOCALE_RULE: &str = "locale-v1";
const BROWSER_TOKEN_RULE: &str = "browser-token";
const BROWSER_TOKENS_FROM: i32 = 4;
const RETENTION_FROM: i32 = 6;
const CANDIDATE_LIMIT: usize = 8;

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Profile {
    pub schema_version: i32,
    pub fingerprint: String,
    pub components: BTreeMap<String, String>,
    pub hints: BTreeMap<String, String>,
    pub excluded: Vec<String>,
    pub identity_groups: BTreeMap<String, String>,
    pub locale_signature: Option<String>,
    #[serde(skip)]
    pub normalized_browser_v1: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Decision {
    pub status: String,
    pub rule_version: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub visitor_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
}

impl Decision {
    pub fn unknown(status: &str) -> Self {
        Self {
            status: status.into(),
            rule_version: MIGRATIONS.len() as u32,
            visitor_id: None,
            method: None,
        }
    }
}

pub struct Store {
    pool: Pool,
    namespace: String,
    default_scope: Option<String>,
    require_scope: bool,
    retention_days: Option<i32>,
}

impl Store {
    pub fn from_env() -> Result<Option<Self>, &'static str> {
        let default_scope = match std::env::var("OPENFINGERPRINT_VISITOR_SCOPE") {
            Ok(scope) => Some(scope),
            Err(std::env::VarError::NotPresent) => None,
            Err(_) => return Err("Invalid OPENFINGERPRINT_VISITOR_SCOPE"),
        };
        let require_scope = match std::env::var("OPENFINGERPRINT_VISITOR_REQUIRE_SCOPE").as_deref()
        {
            Ok("true") => true,
            Ok("false") | Err(std::env::VarError::NotPresent) => false,
            _ => return Err("Invalid OPENFINGERPRINT_VISITOR_REQUIRE_SCOPE"),
        };
        let retention_days = match std::env::var("OPENFINGERPRINT_VISITOR_RETENTION_DAYS") {
            Ok(days) => parse_retention(Some(&days))?,
            Err(std::env::VarError::NotPresent) => None,
            Err(_) => return Err("Invalid OPENFINGERPRINT_VISITOR_RETENTION_DAYS"),
        };
        let url = match std::env::var("OPENFINGERPRINT_POSTGRES_URL") {
            Ok(url) => url,
            Err(std::env::VarError::NotPresent) if default_scope.is_some() || require_scope => {
                return Err("Visitor scopes require OPENFINGERPRINT_POSTGRES_URL");
            }
            Err(std::env::VarError::NotPresent) => return Ok(None),
            Err(_) => return Err("Invalid OPENFINGERPRINT_POSTGRES_URL"),
        };
        let namespace = std::env::var("OPENFINGERPRINT_VISITOR_NAMESPACE")
            .map_err(|_| "OPENFINGERPRINT_VISITOR_NAMESPACE is required with PostgreSQL")?;
        let mut config: Config = url
            .parse()
            .map_err(|_| "Invalid OPENFINGERPRINT_POSTGRES_URL")?;
        if let Ok(password) = std::env::var("OPENFINGERPRINT_POSTGRES_PASSWORD") {
            config.password(password);
        }
        if config.get_ssl_mode() == SslMode::Prefer {
            config.ssl_mode(SslMode::Require);
        }
        let mut roots = rustls::RootCertStore::empty();
        for certificate in rustls_native_certs::load_native_certs().certs {
            let _ = roots.add(certificate);
        }
        if let Ok(path) = std::env::var("OPENFINGERPRINT_POSTGRES_CA") {
            let pem = std::fs::File::open(path).map_err(|_| "Cannot read PostgreSQL CA")?;
            use rustls::pki_types::pem::PemObject;
            let certificates: Vec<_> = CertificateDer::pem_reader_iter(BufReader::new(pem))
                .collect::<Result<_, _>>()
                .map_err(|_| "Invalid PostgreSQL CA")?;
            if certificates.is_empty() {
                return Err("Empty PostgreSQL CA");
            }
            for certificate in certificates {
                roots
                    .add(certificate)
                    .map_err(|_| "Invalid PostgreSQL CA")?;
            }
        }
        let mut store = Self::new(config, namespace, roots, default_scope, require_scope)?;
        store.retention_days = retention_days;
        Ok(Some(store))
    }

    pub(crate) fn new(
        config: Config,
        namespace: String,
        roots: rustls::RootCertStore,
        default_scope: Option<String>,
        require_scope: bool,
    ) -> Result<Self, &'static str> {
        if default_scope
            .as_deref()
            .is_some_and(|scope| !valid_scope(scope))
            || (require_scope && default_scope.is_some())
        {
            return Err("Invalid visitor scope configuration");
        }
        if namespace.is_empty()
            || namespace.len() > 64
            || !namespace
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err("Invalid OPENFINGERPRINT_VISITOR_NAMESPACE");
        }
        // ponytail: ring's provider is deprecated; upgrade path in identify.rs.
        #[allow(deprecated)]
        let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map_err(|_| "Invalid PostgreSQL TLS configuration")?
        .with_root_certificates(roots)
        .with_no_client_auth();
        let pool = Pool::builder(Manager::new(config, MakeRustlsConnect::new(tls)))
            .max_size(8)
            .build()
            .map_err(|_| "Invalid PostgreSQL pool")?;
        Ok(Self {
            pool,
            namespace,
            default_scope,
            require_scope,
            retention_days: None,
        })
    }

    pub fn namespace(&self) -> &str {
        &self.namespace
    }

    pub async fn migrate(&self) -> Result<(), &'static str> {
        self.migrate_to(MIGRATIONS.len()).await
    }

    async fn migrate_to(&self, target: usize) -> Result<(), &'static str> {
        let mut client = self
            .pool
            .get()
            .await
            .map_err(|_| "PostgreSQL unavailable")?;
        for version in 1..=target {
            let transaction = client.transaction().await.map_err(|_| "Migration failed")?;
            transaction
                .execute("SELECT pg_advisory_xact_lock($1)", &[&MIGRATION_LOCK])
                .await
                .map_err(|_| "Migration lock unavailable")?;
            transaction.batch_execute("SET LOCAL synchronous_commit = on; CREATE TABLE IF NOT EXISTS of_migrations (version integer PRIMARY KEY, checksum text NOT NULL)")
                .await.map_err(|_| "Migration history unavailable")?;
            let history = transaction
                .query(
                    "SELECT version, checksum FROM of_migrations ORDER BY version",
                    &[],
                )
                .await
                .map_err(|_| "Migration history unavailable")?;
            for (index, row) in history.iter().enumerate() {
                let applied: i32 = row.get(0);
                let checksum: String = row.get(1);
                if applied != index as i32 + 1
                    || index >= MIGRATIONS.len()
                    || checksum != crate::check::sha256(MIGRATIONS[index])
                {
                    return Err("Unsupported or modified visitor migration history");
                }
            }
            if history.len() < version {
                let sql = MIGRATIONS[version - 1];
                transaction
                    .batch_execute(sql)
                    .await
                    .map_err(|_| "Visitor migration failed")?;
                transaction
                    .execute(
                        "INSERT INTO of_migrations (version, checksum) VALUES ($1, $2)",
                        &[&(version as i32), &crate::check::sha256(sql)],
                    )
                    .await
                    .map_err(|_| "Migration history write failed")?;
            }
            transaction
                .commit()
                .await
                .map_err(|_| "Migration commit unavailable")?;
        }
        Ok(())
    }

    pub(crate) fn valid_scope(&self, scope: Option<&str>) -> bool {
        scope.is_none_or(valid_scope) && (!self.require_scope || scope.is_some())
    }

    fn partition(&self, scope: Option<&str>) -> String {
        scope.or(self.default_scope.as_deref()).map_or_else(
            || self.namespace.clone(),
            |scope| {
                format!(
                    "{}:scope:v1:{}",
                    self.namespace,
                    crate::check::sha256(scope)
                )
            },
        )
    }

    pub async fn resolve(
        &self,
        scope: Option<&str>,
        id: &str,
        record: &crate::identify::Record,
    ) -> Decision {
        if !self.valid_scope(scope) {
            return Decision::unknown("invalid_scope");
        }
        let namespace = self.partition(scope);
        if record.namespace.as_deref() != Some(self.namespace()) {
            return Decision::unknown("namespace_mismatch");
        }
        let Some(site) = canonical_site(&record.origin) else {
            return Decision::unknown("invalid_site");
        };
        let expires = record
            .created_at_ms
            .checked_add(crate::identify::TTL_SECONDS * 1000);
        let Some(expires) = expires.and_then(|value| i64::try_from(value).ok()) else {
            return Decision::unknown("invalid_observation_time");
        };
        let mut profile = crate::check::visitor_profile(record.evidence.clone());
        if let Some(profile) = &mut profile
            && let Some(browser) = &record.normalized_browser_v1
            && crate::check::is_hex(browser, 64)
        {
            let mut hints = profile.hints.clone();
            hints.insert("browser".into(), browser.clone());
            profile.normalized_browser_v1 = Some(crate::check::sha256(
                &serde_json::json!([
                    "openfingerprint:evaluation:browser:v1",
                    namespace,
                    site,
                    profile.schema_version,
                    profile.excluded,
                    profile.components,
                    hints
                ])
                .to_string(),
            ));
        }
        match tokio::time::timeout(
            TIMEOUT,
            self.resolve_inner(
                &namespace,
                id,
                &site,
                expires,
                profile.as_ref(),
                &record.browser_tokens,
            ),
        )
        .await
        {
            Ok(Ok(decision)) => decision,
            _ => Decision::unknown("unavailable"),
        }
    }

    async fn resolve_inner(
        &self,
        namespace: &str,
        id: &str,
        site: &str,
        expires: i64,
        profile: Option<&Profile>,
        tokens: &[String],
    ) -> Result<Decision, ()> {
        let mut client = self.pool.get().await.map_err(|_| ())?;
        let transaction = client.transaction().await.map_err(|_| ())?;
        transaction.batch_execute("SET LOCAL statement_timeout = '1500ms'; SET LOCAL lock_timeout = '1000ms'; SET LOCAL synchronous_commit = on")
            .await.map_err(|_| ())?;
        transaction
            .execute(
                "SELECT pg_advisory_xact_lock_shared($1)",
                &[&MIGRATION_LOCK],
            )
            .await
            .map_err(|_| ())?;
        let id_hash = crate::check::sha256(id);
        let mut locks = vec![lock_key(namespace, site, "identification", &id_hash)];
        if let Some(profile) = profile {
            locks.push(lock_key(namespace, site, "exact", &profile.fingerprint));
            if let Some(signature) = &profile.locale_signature {
                locks.push(lock_key(namespace, site, LOCALE_RULE, signature));
            }
            for token in tokens {
                locks.push(lock_key(namespace, site, BROWSER_TOKEN_RULE, token));
            }
        }
        locks.sort_unstable();
        locks.dedup();
        for key in locks {
            transaction
                .execute("SELECT pg_advisory_xact_lock($1)", &[&key])
                .await
                .map_err(|_| ())?;
        }
        let alive: bool = transaction
            .query_one(
                "SELECT to_timestamp($1::double precision / 1000) > clock_timestamp()",
                &[&(expires as f64)],
            )
            .await
            .map_err(|_| ())?
            .get(0);
        if !alive {
            return Ok(Decision::unknown("expired_identification"));
        }
        if let Some(row) = transaction.query_opt("SELECT decision FROM of_resolutions WHERE namespace=$1 AND site=$2 AND identification_hash=$3 AND expires_at > clock_timestamp()",
            &[&namespace, &site, &id_hash]).await.map_err(|_| ())? {
            return serde_json::from_value(row.get(0)).map_err(|_| ());
        }
        let version: i32 = transaction
            .query_one("SELECT COALESCE(MAX(version), 0) FROM of_migrations", &[])
            .await
            .map_err(|_| ())?
            .get(0);
        if version < 1 || version as usize > MIGRATIONS.len() {
            return Err(());
        }
        let mut decision = Decision::unknown("insufficient_evidence");
        decision.rule_version = version as u32;
        if let Some(profile) = profile {
            decision = Self::match_profile(&transaction, namespace, site, profile, tokens, version)
                .await?;
        }
        let value = serde_json::to_value(&decision).map_err(|_| ())?;
        transaction.execute("INSERT INTO of_resolutions (namespace, site, identification_hash, decision, expires_at) VALUES ($1, $2, $3, $4, LEAST(to_timestamp($5::double precision / 1000), now() + interval '1 hour'))",
            &[&namespace, &site, &id_hash, &value, &(expires as f64)]).await.map_err(|_| ())?;
        transaction.commit().await.map_err(|_| ())?;
        Ok(decision)
    }

    async fn match_profile(
        transaction: &Transaction<'_>,
        namespace: &str,
        site: &str,
        profile: &Profile,
        tokens: &[String],
        version: i32,
    ) -> Result<Decision, ()> {
        let tokens = if version >= BROWSER_TOKENS_FROM {
            tokens
        } else {
            &[]
        };
        let mut visitor = None;
        let mut method = "exact";
        let exact = transaction.query_opt("SELECT visitor_id FROM of_fingerprints WHERE namespace=$1 AND site=$2 AND schema_version=$3 AND fingerprint=$4",
            &[&namespace, &site, &profile.schema_version, &profile.fingerprint]).await.map_err(|_| ())?
            .map(|row| row.get::<_, String>(0));
        let linked: Vec<String> = if tokens.is_empty() {
            Vec::new()
        } else {
            transaction.query("SELECT DISTINCT visitor_id FROM of_browser_tokens WHERE namespace=$1 AND site=$2 AND token_hash = ANY($3)",
                &[&namespace, &site, &tokens]).await.map_err(|_| ())?
                .iter().map(|row| row.get(0)).collect()
        };
        if linked.len() > 1 {
            let mut decision = Decision::unknown("ambiguous");
            decision.rule_version = version as u32;
            return Ok(decision);
        }
        if let Some(linked) = linked.into_iter().next() {
            if exact.as_ref() != Some(&linked) {
                method = BROWSER_TOKEN_RULE;
            }
            visitor = Some(linked);
        } else if let Some(exact) = exact {
            visitor = Some(exact);
        } else if version == 2
            && let Some(signature) = &profile.locale_signature
        {
            let candidates = transaction.query("SELECT visitor_id FROM of_rule_indexes WHERE namespace=$1 AND site=$2 AND rule=$3 AND signature=$4 ORDER BY visitor_id LIMIT $5",
                &[&namespace, &site, &LOCALE_RULE, signature, &((CANDIDATE_LIMIT + 1) as i64)]).await.map_err(|_| ())?;
            if candidates.len() > 1 {
                let mut decision = Decision::unknown("ambiguous");
                decision.rule_version = version as u32;
                return Ok(decision);
            }
            if let Some(candidate) = candidates.first() {
                let candidate_id: String = candidate.get(0);
                let row = transaction.query_one("SELECT profile FROM of_visitors WHERE namespace=$1 AND site=$2 AND visitor_id=$3",
                    &[&namespace, &site, &candidate_id]).await.map_err(|_| ())?;
                let reference: Profile = serde_json::from_value(row.get(0)).map_err(|_| ())?;
                if reference.schema_version != profile.schema_version
                    || reference.excluded != profile.excluded
                    || reference.components != profile.components
                    || reference.identity_groups != profile.identity_groups
                    || reference
                        .hints
                        .iter()
                        .filter(|(key, _)| *key != "locale")
                        .ne(profile.hints.iter().filter(|(key, _)| *key != "locale"))
                {
                    return Err(());
                }
                visitor = Some(candidate_id);
                method = LOCALE_RULE;
            }
        }
        let visitor = match visitor {
            Some(visitor) => {
                // Must precede the other writes: the row lock keeps a concurrent expiry off it.
                if version >= RETENTION_FROM {
                    transaction.execute("UPDATE of_visitors SET last_seen_at = now() WHERE namespace=$1 AND site=$2 AND visitor_id=$3 AND last_seen_at < now() - interval '1 day'",
                        &[&namespace, &site, &visitor]).await.map_err(|_| ())?;
                }
                visitor
            }
            None => {
                method = "new";
                let visitor = crate::identify::new_id().ok_or(())?;
                let value = serde_json::to_value(profile).map_err(|_| ())?;
                transaction.execute("INSERT INTO of_visitors (namespace, site, visitor_id, profile) VALUES ($1, $2, $3, $4)",
                    &[&namespace, &site, &visitor, &value]).await.map_err(|_| ())?;
                if version == 2
                    && let Some(signature) = &profile.locale_signature
                {
                    transaction.execute("INSERT INTO of_rule_indexes (namespace, site, rule, signature, visitor_id) VALUES ($1, $2, $3, $4, $5)",
                        &[&namespace, &site, &LOCALE_RULE, signature, &visitor]).await.map_err(|_| ())?;
                }
                visitor
            }
        };
        if version >= 5
            && let Some(signature) = &profile.normalized_browser_v1
        {
            // A token can select a different visitor from the existing exact alias. Never annotate that other visitor.
            transaction.execute("INSERT INTO of_fingerprints (namespace, site, schema_version, fingerprint, visitor_id, normalized_browser_v1)
                VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT (namespace, site, schema_version, fingerprint)
                DO UPDATE SET normalized_browser_v1 = EXCLUDED.normalized_browser_v1
                WHERE of_fingerprints.visitor_id = EXCLUDED.visitor_id AND of_fingerprints.normalized_browser_v1 IS NULL",
                &[&namespace, &site, &profile.schema_version, &profile.fingerprint, &visitor, &signature]).await.map_err(|_| ())?;
        } else {
            transaction.execute("INSERT INTO of_fingerprints (namespace, site, schema_version, fingerprint, visitor_id) VALUES ($1, $2, $3, $4, $5) ON CONFLICT DO NOTHING",
                &[&namespace, &site, &profile.schema_version, &profile.fingerprint, &visitor]).await.map_err(|_| ())?;
        }
        if !tokens.is_empty() {
            transaction.execute("INSERT INTO of_browser_tokens (namespace, site, token_hash, visitor_id) SELECT $1, $2, token, $4 FROM unnest($3::text[]) AS token ON CONFLICT DO NOTHING",
                &[&namespace, &site, &tokens, &visitor]).await.map_err(|_| ())?;
        }
        Ok(Decision {
            status: "resolved".into(),
            rule_version: version as u32,
            visitor_id: Some(visitor),
            method: Some(method.into()),
        })
    }

    /// Deletes one visitor, with its aliases, rule indexes and frozen decisions, from one
    /// customer partition. `Ok(false)` when the partition has no such visitor.
    pub async fn delete_visitor(&self, scope: Option<&str>, visitor: &str) -> Result<bool, ()> {
        if !self.valid_scope(scope) || !crate::identify::valid_id(visitor) {
            return Err(());
        }
        let namespace = self.partition(scope);
        tokio::time::timeout(TIMEOUT, self.delete_inner(&namespace, visitor))
            .await
            .map_err(|_| ())?
    }

    async fn delete_inner(&self, namespace: &str, visitor: &str) -> Result<bool, ()> {
        let mut client = self.pool.get().await.map_err(|_| ())?;
        let transaction = client.transaction().await.map_err(|_| ())?;
        transaction.batch_execute("SET LOCAL statement_timeout = '1500ms'; SET LOCAL lock_timeout = '1000ms'; SET LOCAL synchronous_commit = on")
            .await.map_err(|_| ())?;
        transaction
            .execute(
                "SELECT pg_advisory_xact_lock_shared($1)",
                &[&MIGRATION_LOCK],
            )
            .await
            .map_err(|_| ())?;
        // A concurrent resolve reaches this visitor only through one of its exact aliases, rule
        // signatures or browser tokens, and holds that lock while it adds one or a decision.
        let mut locks = Vec::new();
        for row in transaction.query("SELECT site, fingerprint FROM of_fingerprints WHERE namespace=$1 AND visitor_id=$2",
            &[&namespace, &visitor]).await.map_err(|_| ())? {
            locks.push(lock_key(namespace, row.get(0), "exact", row.get(1)));
        }
        for row in transaction.query("SELECT site, rule, signature FROM of_rule_indexes WHERE namespace=$1 AND visitor_id=$2",
            &[&namespace, &visitor]).await.map_err(|_| ())? {
            locks.push(lock_key(namespace, row.get(0), row.get(1), row.get(2)));
        }
        let version: i32 = transaction
            .query_one("SELECT COALESCE(MAX(version), 0) FROM of_migrations", &[])
            .await
            .map_err(|_| ())?
            .get(0);
        if version >= BROWSER_TOKENS_FROM {
            for row in transaction.query("SELECT site, token_hash FROM of_browser_tokens WHERE namespace=$1 AND visitor_id=$2",
                &[&namespace, &visitor]).await.map_err(|_| ())? {
                locks.push(lock_key(namespace, row.get(0), BROWSER_TOKEN_RULE, row.get(1)));
            }
        }
        locks.sort_unstable();
        locks.dedup();
        for key in locks {
            transaction
                .execute("SELECT pg_advisory_xact_lock($1)", &[&key])
                .await
                .map_err(|_| ())?;
        }
        // ponytail: scans the partition's decisions, which live at most an hour; index
        // decision->>'visitorId' if one partition ever holds millions of them.
        transaction
            .execute(
                "DELETE FROM of_resolutions WHERE namespace=$1 AND decision->>'visitorId'=$2",
                &[&namespace, &visitor],
            )
            .await
            .map_err(|_| ())?;
        let deleted = transaction
            .execute(
                "DELETE FROM of_visitors WHERE namespace=$1 AND visitor_id=$2",
                &[&namespace, &visitor],
            )
            .await
            .map_err(|_| ())?;
        transaction.commit().await.map_err(|_| ())?;
        Ok(deleted > 0)
    }

    /// Exempts one visitor of a customer partition from expiry. `Ok(false)` when the
    /// partition has no such visitor.
    pub async fn hold_visitor(&self, scope: Option<&str>, visitor: &str) -> Result<bool, ()> {
        if !self.valid_scope(scope) || !crate::identify::valid_id(visitor) {
            return Err(());
        }
        let namespace = self.partition(scope);
        tokio::time::timeout(TIMEOUT, self.hold_inner(&namespace, visitor))
            .await
            .map_err(|_| ())?
    }

    async fn hold_inner(&self, namespace: &str, visitor: &str) -> Result<bool, ()> {
        let mut client = self.pool.get().await.map_err(|_| ())?;
        let transaction = client.transaction().await.map_err(|_| ())?;
        transaction.batch_execute("SET LOCAL statement_timeout = '1500ms'; SET LOCAL lock_timeout = '1000ms'; SET LOCAL synchronous_commit = on")
            .await.map_err(|_| ())?;
        let version: i32 = transaction
            .query_one("SELECT COALESCE(MAX(version), 0) FROM of_migrations", &[])
            .await
            .map_err(|_| ())?
            .get(0);
        if version < RETENTION_FROM {
            return Err(());
        }
        let held = transaction
            .execute(
                "UPDATE of_visitors SET held = true WHERE namespace=$1 AND visitor_id=$2",
                &[&namespace, &visitor],
            )
            .await
            .map_err(|_| ())?;
        transaction.commit().await.map_err(|_| ())?;
        Ok(held > 0)
    }

    /// Deletes up to 1,000 unused visitors and returns how many; nothing without a retention.
    pub async fn expire(&self) -> Result<u64, ()> {
        let Some(days) = self.retention_days else {
            return Ok(0);
        };
        tokio::time::timeout(TIMEOUT, async {
            let client = self.pool.get().await.map_err(|_| ())?;
            let version: i32 = client
                .query_one("SELECT COALESCE(MAX(version), 0) FROM of_migrations", &[])
                .await
                .map_err(|_| ())?
                .get(0);
            if version < RETENTION_FROM {
                return Ok(0);
            }
            // FOR UPDATE re-checks the conditions on the latest row, so a touched or held visitor stays.
            client.execute("WITH unused AS MATERIALIZED (SELECT namespace, site, visitor_id FROM of_visitors WHERE NOT held AND last_seen_at < now() - make_interval(days => $1) ORDER BY last_seen_at LIMIT 1000 FOR UPDATE SKIP LOCKED) DELETE FROM of_visitors AS visitor USING unused WHERE visitor.namespace = unused.namespace AND visitor.site = unused.site AND visitor.visitor_id = unused.visitor_id", &[&days])
                .await.map_err(|_| ())
        }).await.map_err(|_| ())?
    }

    pub async fn prune(&self) -> Result<u64, ()> {
        tokio::time::timeout(TIMEOUT, async {
            let client = self.pool.get().await.map_err(|_| ())?;
            client.execute("DELETE FROM of_resolutions WHERE (namespace, site, identification_hash) IN (SELECT namespace, site, identification_hash FROM of_resolutions WHERE expires_at <= now() ORDER BY expires_at LIMIT 1000)", &[])
                .await.map_err(|_| ())
        }).await.map_err(|_| ())?
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct VisitorRequest {
    visitor_id: String,
    visitor_scope: Option<String>,
}

async fn visitor_request(
    state: &crate::check::AppState,
    request: Request,
) -> Result<(&Store, VisitorRequest), ApiError> {
    state.reject_browsers(request.headers())?;
    let Json(input) = Json::<VisitorRequest>::from_request(request, &())
        .await
        .map_err(crate::check::json_error)?;
    let scope = input.visitor_scope.as_deref();
    let Some(store) = &state.visitors else {
        return Err(ApiError(StatusCode::NOT_FOUND, "not_configured"));
    };
    if !store.valid_scope(scope)
        || scope.is_some_and(|scope| !valid_scope(scope))
        || !crate::identify::valid_id(&input.visitor_id)
    {
        return Err(ApiError::invalid());
    }
    Ok((store, input))
}

pub(crate) async fn delete(
    State(state): State<std::sync::Arc<crate::check::AppState>>,
    request: Request,
) -> Result<Response, ApiError> {
    let (store, input) = visitor_request(&state, request).await?;
    let deleted = store
        .delete_visitor(input.visitor_scope.as_deref(), &input.visitor_id)
        .await
        .map_err(|_| ApiError(StatusCode::SERVICE_UNAVAILABLE, "unavailable"))?;
    Ok(Json(serde_json::json!({"deleted": deleted})).into_response())
}

pub(crate) async fn hold(
    State(state): State<std::sync::Arc<crate::check::AppState>>,
    request: Request,
) -> Result<Response, ApiError> {
    let (store, input) = visitor_request(&state, request).await?;
    let held = store
        .hold_visitor(input.visitor_scope.as_deref(), &input.visitor_id)
        .await
        .map_err(|_| ApiError(StatusCode::SERVICE_UNAVAILABLE, "unavailable"))?;
    Ok(Json(serde_json::json!({"held": held})).into_response())
}

fn parse_retention(value: Option<&str>) -> Result<Option<i32>, &'static str> {
    value
        .filter(|days| !days.is_empty())
        .map(|days| {
            days.parse()
                .ok()
                .filter(|days| (30..=3650).contains(days))
                .ok_or("OPENFINGERPRINT_VISITOR_RETENTION_DAYS must be 30-3650")
        })
        .transpose()
}

pub(crate) fn valid_scope(scope: &str) -> bool {
    !scope.is_empty()
        && scope.len() <= 128
        && scope
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

fn lock_key(namespace: &str, site: &str, kind: &str, value: &str) -> i64 {
    let key = crate::check::sha256(&serde_json::json!([namespace, site, kind, value]).to_string());
    u64::from_str_radix(&key[..16], 16).expect("SHA-256 hex") as i64
}

fn canonical_site(origin: &str) -> Option<String> {
    if origin.len() > 512 {
        return None;
    }
    let url = url::Url::parse(origin).ok()?;
    (matches!(url.scheme(), "https" | "http")
        && url.host_str().is_some()
        && url.username().is_empty()
        && url.password().is_none()
        && url.path() == "/"
        && url.query().is_none()
        && url.fragment().is_none())
    .then(|| url.origin().ascii_serialization())
}

#[cfg(test)]
pub(crate) mod tests;
