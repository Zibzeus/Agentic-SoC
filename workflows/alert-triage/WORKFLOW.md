---
name: alert-triage
version: 1
description: "Rapid L1 triage, verdict memory recall, and kill-chain classification for newly ingested findings."
use_case: "Triggered when a finding arrives from any connected SIEM (OCSF, ECS, Wazuh, Splunk) or webhook source with autonomy >= enrich_triage."
run_kind: compose
trigger_examples:
  - "Triage finding f-20261228-abc123"
objectives:
  - "Recall similar historical verdicts from System of Learning"
  - "Score risk and classify the 7-stage kill-chain position"
  - "Record every decision step in the SHA-256 hash-chained ledger"
phases:
  - id: recall_and_score
    agent: triage
    name: "Recall & Score"
    tools: [get_finding, recall_verdicts]
    approval_required: false
    instructions: |
      Fetch the finding, recall semantically similar prior verdicts, assess severity and
      kill-chain stage, and emit a triage recommendation without executing response actions.
---

# Alert Triage Workflow

Runs automatically when a source's autonomy tier is `enrich_triage` or higher. Can be paused or demoted to `observe` at any time.
