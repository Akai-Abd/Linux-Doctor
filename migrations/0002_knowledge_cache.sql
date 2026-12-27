-- Reviewed knowledge & signed playbook cache tables (ADR-005, ADR-007, ADR-010).

CREATE TABLE knowledge_cache (
    id TEXT PRIMARY KEY,
    content_type TEXT NOT NULL,
    title TEXT NOT NULL,
    summary TEXT NOT NULL,
    content_json TEXT NOT NULL,
    source_url TEXT,
    review_status TEXT NOT NULL,
    compatibility_json TEXT NOT NULL DEFAULT '{}',
    content_hash TEXT NOT NULL,
    fetched_at INTEGER NOT NULL,
    expires_at INTEGER
);

CREATE INDEX idx_knowledge_type_review
    ON knowledge_cache(content_type, review_status);
CREATE INDEX idx_knowledge_expiry
    ON knowledge_cache(expires_at);

CREATE TABLE playbook_cache (
    id TEXT NOT NULL,
    version TEXT NOT NULL,
    content_json TEXT NOT NULL,
    signature TEXT NOT NULL,
    signer_id TEXT NOT NULL,
    compatible_platforms_json TEXT NOT NULL,
    risk TEXT NOT NULL,
    content_hash TEXT NOT NULL,
    fetched_at INTEGER NOT NULL,
    expires_at INTEGER,
    enabled INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0, 1)),
    PRIMARY KEY (id, version)
);
