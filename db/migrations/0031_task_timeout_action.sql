-- Per-task timer expiration action: 'timeout' (graceful wrap-up into terminal
-- timeout status, preserving historical behavior) or 'pause' (auto-pause when
-- the countdown expires and clear the one-shot deadline so the operator can
-- resume at any time).

ALTER TABLE tasks
    ADD COLUMN IF NOT EXISTS timeout_action TEXT NOT NULL DEFAULT 'timeout'
    CONSTRAINT tasks_timeout_action_valid CHECK (timeout_action IN ('timeout', 'pause'));
