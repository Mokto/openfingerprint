ALTER TABLE of_visitors ADD COLUMN last_seen_at timestamptz NOT NULL DEFAULT now();
ALTER TABLE of_visitors ADD COLUMN held boolean NOT NULL DEFAULT false;
CREATE INDEX of_visitors_unused ON of_visitors (last_seen_at) WHERE NOT held;
CREATE INDEX of_fingerprints_visitor ON of_fingerprints (namespace, site, visitor_id);
