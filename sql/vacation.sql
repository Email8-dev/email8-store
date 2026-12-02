-- SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
-- SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
-- SPDX-FileCopyrightText: Copyright Contributors to the Email8:Store
-- SPDX-License-Identifier: Apache-2.0

-- ── Vacation response (JMAP VacationResponse, RFC 8621 §8) ───────────────
--
-- The protocol defines exactly ONE VacationResponse per account and fixes
-- its id to the literal string "singleton", so the account id IS the key -
-- there is no separate object id. The row is created on first read
-- (`INSERT ... ON CONFLICT DO NOTHING` in the get handler), which keeps
-- account provisioning unchanged while still always answering a full
-- object: RFC 8621 §8.1 says the object MUST exist with that id, so an
-- empty list would be a protocol violation, not an "unset" state.
CREATE TABLE IF NOT EXISTS email8.vacation_responses (
    env_id        UUID NOT NULL,
    account_id    UUID NOT NULL REFERENCES email8.principals(id) ON DELETE CASCADE,
    is_enabled    BOOLEAN NOT NULL DEFAULT FALSE,
    from_date     TIMESTAMPTZ,
    to_date       TIMESTAMPTZ,
    subject       TEXT,
    text_body     TEXT,
    html_body     TEXT,
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (account_id)
);

-- ── Vacation-response ledger (RFC 3834 §5.2 rate limiting) ───────────────
--
-- One row per (account, sender): an autoresponder must not answer the same
-- sender more than once per `:days` window (RFC 5230 §4.2), or a chatty
-- correspondent collects a reply per message. Separate from
-- `vacation_responses` (the configuration) because this one is written on
-- the delivery hot path, once per answered sender.
CREATE TABLE IF NOT EXISTS email8.vacation_responders (
    env_id        UUID NOT NULL,
    account_id    UUID NOT NULL REFERENCES email8.principals(id) ON DELETE CASCADE,
    sender        TEXT NOT NULL,
    last_sent_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    send_count    INTEGER NOT NULL DEFAULT 1,
    PRIMARY KEY (account_id, sender)
);

-- Tenant isolation: both are account-scoped (store design §5.3 - RLS with
-- FORCE on every tenant table, so the owner is not an implicit exception).
-- The policy mirrors the account-scoped set in init.sql: the owner row, the
-- env admin, or a `holder:view-all` M2M token; the WITH CHECK repeats it
-- because PostgreSQL evaluates the INSERT's column list against it.
DO $$
DECLARE
    t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['vacation_responses', 'vacation_responders'] LOOP
        EXECUTE format('ALTER TABLE email8.%I ENABLE ROW LEVEL SECURITY', t);
        EXECUTE format('ALTER TABLE email8.%I FORCE ROW LEVEL SECURITY', t);
        EXECUTE format('DROP POLICY IF EXISTS %I ON email8.%I', t || '_tenant', t);
        EXECUTE format($f$
            CREATE POLICY %I ON email8.%I FOR ALL USING (
                sentin8_context_initialized()
                AND (
                    sentin8_bypass_rls()
                    OR (env_id = sentin8_current_env_id()
                        AND (
                            account_id = sentin8_current_account_id()
                            OR sentin8_is_env_admin()
                            OR (sentin8_has_scope('holder:view-all')
                                AND sentin8_current_token_tp() = 'm2m')
                        ))
                )
            ) WITH CHECK (
                sentin8_context_initialized()
                AND (
                    sentin8_bypass_rls()
                    OR (env_id = sentin8_current_env_id()
                        AND (
                            account_id = sentin8_current_account_id()
                            OR sentin8_is_env_admin()
                            OR (sentin8_has_scope('holder:view-all')
                                AND sentin8_current_token_tp() = 'm2m')
                        ))
                )
            )$f$,
            t || '_tenant', t);
    END LOOP;
END $$;

-- Service-role grants: the store writes the ledger at delivery time. The
-- shared-schema convention (init.sql) grants this role every table in
-- `email8`, which the new tables are not covered by, so repeat it here.
DO $$
BEGIN
    EXECUTE 'GRANT SELECT, INSERT, UPDATE, DELETE ON email8.vacation_responses, email8.vacation_responders TO email8_store_service';
EXCEPTION WHEN OTHERS THEN
    RAISE NOTICE 'vacation grants skip: %', SQLERRM;
END $$;
