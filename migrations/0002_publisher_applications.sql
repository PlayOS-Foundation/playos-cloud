-- Sprint 126: publisher applications, admin decisions and audit trail.
CREATE TABLE IF NOT EXISTS publisher_applications (
    id             BIGSERIAL PRIMARY KEY,
    tenant         TEXT NOT NULL,
    keycloak_sub   TEXT NOT NULL,
    username       TEXT NOT NULL,
    email          TEXT NOT NULL,
    publisher_name TEXT NOT NULL,
    website        TEXT NOT NULL DEFAULT '',
    reason         TEXT NOT NULL,
    status         TEXT NOT NULL DEFAULT 'pending'
                   CHECK (status IN ('pending', 'approved', 'rejected')),
    reject_reason  TEXT NOT NULL DEFAULT '',
    reviewed_by    TEXT NOT NULL DEFAULT '',
    reviewed_at    TIMESTAMPTZ,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX IF NOT EXISTS publisher_applications_pending_uniq
    ON publisher_applications (tenant, keycloak_sub) WHERE status = 'pending';
CREATE INDEX IF NOT EXISTS publisher_applications_status_idx
    ON publisher_applications (tenant, status, created_at DESC);

CREATE TABLE IF NOT EXISTS publisher_application_events (
    id             BIGSERIAL PRIMARY KEY,
    application_id BIGINT NOT NULL REFERENCES publisher_applications(id) ON DELETE CASCADE,
    tenant         TEXT NOT NULL,
    actor_sub      TEXT NOT NULL,
    actor_name     TEXT NOT NULL,
    action         TEXT NOT NULL
                   CHECK (action IN ('submitted', 'approved', 'rejected', 'role_grant_failed')),
    detail         TEXT NOT NULL DEFAULT '',
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS publisher_application_events_app_idx
    ON publisher_application_events (application_id, created_at DESC);
