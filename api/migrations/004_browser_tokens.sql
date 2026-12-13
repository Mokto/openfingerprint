CREATE TABLE of_browser_tokens (
    namespace text NOT NULL,
    site text NOT NULL,
    token_hash text NOT NULL,
    visitor_id text NOT NULL,
    PRIMARY KEY (namespace, site, token_hash),
    FOREIGN KEY (namespace, site, visitor_id)
        REFERENCES of_visitors ON DELETE CASCADE
);
CREATE INDEX of_browser_tokens_visitor ON of_browser_tokens (namespace, site, visitor_id);
