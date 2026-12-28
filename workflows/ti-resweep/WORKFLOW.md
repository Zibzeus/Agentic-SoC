---
name: ti-resweep
version: 1
description: "Retrospective Threat Intel and CISA KEV re-sweep over historical findings."
use_case: "Triggered whenever a new IOC or CISA KEV entry is added to the watchlist."
run_kind: compose
trigger_examples:
  - "Re-sweep history for newly added CVE or C2 IP"
objectives:
  - "Match newly added IOCs/CVEs against previously ingested findings"
  - "Surface retrospective hits for analyst review and ledger auditability"
phases:
  - id: resweep_assess
    agent: threat_intel
    name: "Assess Retrospective Matches"
    tools: [list_findings, ti_lookup_ioc]
    approval_required: false
    instructions: |
      Review matched historical findings, verify context, and flag high-confidence hits for Case escalation.
---

# Retrospective TI Re-Sweep Workflow

Ensures yesterday's clean-looking logs are automatically checked against today's threat intelligence.
