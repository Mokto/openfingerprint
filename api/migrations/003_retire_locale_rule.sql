DELETE FROM of_resolutions WHERE decision->>'method' = 'locale-v1';
-- Exact and new decisions only add a visitor's own reference fingerprint, so every other
-- alias was added by a locale-v1 decision.
DELETE FROM of_fingerprints AS alias
USING of_visitors AS visitor
WHERE alias.namespace = visitor.namespace
  AND alias.site = visitor.site
  AND alias.visitor_id = visitor.visitor_id
  AND (alias.schema_version, alias.fingerprint) IS DISTINCT FROM
      ((visitor.profile->>'schemaVersion')::integer, visitor.profile->>'fingerprint');
DELETE FROM of_rule_indexes WHERE rule = 'locale-v1';
