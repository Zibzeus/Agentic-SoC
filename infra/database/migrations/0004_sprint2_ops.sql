-- Phase 2 Sprint 2: Separation of Duties proposer_id for 4-Eyes anti self-approval
ALTER TABLE approvals
  ADD COLUMN IF NOT EXISTS proposer_id VARCHAR(64);
