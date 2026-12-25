CREATE TABLE IF NOT EXISTS leaderboard_defs (
    tenant       TEXT NOT NULL,
    title        TEXT NOT NULL,
    board_id     TEXT NOT NULL,
    name         TEXT NOT NULL,
    description  TEXT NOT NULL DEFAULT '',
    score_type   TEXT NOT NULL CHECK (score_type IN ('integer', 'decimal', 'duration_ms')),
    "order"      TEXT NOT NULL CHECK ("order" IN ('higher', 'lower')),
    min_value    DOUBLE PRECISION NOT NULL,
    max_value    DOUBLE PRECISION NOT NULL,
    unit         TEXT NOT NULL DEFAULT '',
    visibility   TEXT NOT NULL DEFAULT 'public' CHECK (visibility IN ('public', 'private')),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant, title, board_id),
    CHECK (min_value <= max_value)
);

CREATE TABLE IF NOT EXISTS leaderboard_entries (
    tenant       TEXT NOT NULL,
    title        TEXT NOT NULL,
    board_id     TEXT NOT NULL,
    account_id   TEXT NOT NULL,
    score        DOUBLE PRECISION NOT NULL,
    metadata     JSONB NOT NULL DEFAULT '{}'::jsonb,
    achieved_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant, title, board_id, account_id),
    FOREIGN KEY (tenant, title, board_id)
        REFERENCES leaderboard_defs (tenant, title, board_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS leaderboard_entries_rank_desc
    ON leaderboard_entries (tenant, title, board_id, score DESC, achieved_at ASC, account_id ASC);
CREATE INDEX IF NOT EXISTS leaderboard_entries_rank_asc
    ON leaderboard_entries (tenant, title, board_id, score ASC, achieved_at ASC, account_id ASC);
