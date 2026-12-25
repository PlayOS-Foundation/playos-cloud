CREATE TABLE IF NOT EXISTS achievement_defs (
    tenant          TEXT NOT NULL,
    title           TEXT NOT NULL,
    achievement_id  TEXT NOT NULL,
    name            TEXT NOT NULL,
    description     TEXT NOT NULL DEFAULT '',
    icon            TEXT NOT NULL DEFAULT '',
    hidden          BOOLEAN NOT NULL DEFAULT false,
    points          INTEGER NOT NULL DEFAULT 0 CHECK (points >= 0),
    target          DOUBLE PRECISION NOT NULL DEFAULT 1 CHECK (target > 0),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant, title, achievement_id)
);

CREATE TABLE IF NOT EXISTS achievement_progress (
    tenant          TEXT NOT NULL,
    title           TEXT NOT NULL,
    achievement_id  TEXT NOT NULL,
    account_id      TEXT NOT NULL,
    progress        DOUBLE PRECISION NOT NULL DEFAULT 0 CHECK (progress >= 0),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant, title, achievement_id, account_id),
    FOREIGN KEY (tenant, title, achievement_id)
        REFERENCES achievement_defs (tenant, title, achievement_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS achievement_unlocks (
    tenant          TEXT NOT NULL,
    title           TEXT NOT NULL,
    achievement_id  TEXT NOT NULL,
    account_id      TEXT NOT NULL,
    unlocked_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant, title, achievement_id, account_id),
    FOREIGN KEY (tenant, title, achievement_id)
        REFERENCES achievement_defs (tenant, title, achievement_id) ON DELETE CASCADE
);
