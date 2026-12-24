CREATE TABLE IF NOT EXISTS accounts (
    tenant       TEXT NOT NULL,
    account_id   TEXT NOT NULL,
    display_name TEXT NOT NULL DEFAULT '',
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant, account_id)
);
