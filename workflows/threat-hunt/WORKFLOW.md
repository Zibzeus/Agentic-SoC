---
name: threat-hunt
version: 1
description: "Hypothesis-driven threat hunt across ingested telemetry and connected SIEM/MCP tools."
use_case: "On-demand hunt for anomalous persistence, lateral movement, or IOC overlaps."
run_kind: hunt
trigger_examples:
  - "Hunt for suspicious PowerShell execution across endpoints"
objectives:
  - "Test hunt hypotheses strictly against recorded telemetry"
  - "Explicitly disclose what this hunt checks and what it cannot see"
phases:
  - id: correlate
    agent: correlator
    name: "Cross-Source Correlation"
    tools: [list_findings, rastrosoc_search_alerts]
    approval_required: false
    instructions: |
      Search findings and connected SIEM telemetry for multi-stage patterns and summarize blind spots.
---

# Threat Hunt Workflow

Phase 1 runs single-pass correlation; Phase 2 adds bounded multi-round Deep Hunt with `$` budget caps.
