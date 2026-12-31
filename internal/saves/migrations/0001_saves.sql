CREATE TABLE IF NOT EXISTS save_slots (
    tenant      TEXT NOT NULL,
    title       TEXT NOT NULL,
    account_id  TEXT NOT NULL,
    slot        TEXT NOT NULL,
    version     INTEGER NOT NULL CHECK (version >= 1),
    sha256      TEXT NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    size        INTEGER NOT NULL CHECK (size >= 0 AND size <= 16777216),
    payload     BYTEA NOT NULL,
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant, title, account_id, slot)
);

CREATE INDEX IF NOT EXISTS save_slots_updated
    ON save_slots (tenant, title, account_id, updated_at DESC);
