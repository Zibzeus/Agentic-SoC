---
name: incident-response
version: 1
description: "Human-approved epistemic investigation, root-cause analysis, and 4-Eyes containment planning."
use_case: "Analyst escalates a device or finding into a Case and launches structured investigation."
run_kind: investigate
trigger_examples:
  - "Run incident response on case case-20261228-001"
objectives:
  - "Establish competing hypotheses with falsification criteria"
  - "Verify claims against collected evidence and list Would Settle It gaps"
  - "Propose HITL/4-Eyes containment actions without autonomous execution"
phases:
  - id: investigate
    agent: investigator
    name: "Epistemic Investigation"
    tools: [get_case, list_findings, recall_verdicts, rastrosoc_search_alerts]
    approval_required: false
    instructions: |
      Build a complete Epistemic Brief with competing hypotheses, falsification criteria,
      claim verification, measured telemetry ('Not recorded' where absent), and Would Settle It gaps.
  - id: contain
    agent: responder
    name: "Propose Containment"
    tools: [get_case, propose_response_action]
    approval_required: true
    instructions: |
      If confirmed malicious, submit containment proposals (e.g. isolate_host, block_ip)
      to the 4-Eyes approval queue. Never execute destructive actions autonomously.
---

# Incident Response Workflow

Separates investigation from containment: all destructive proposals wait for **2 distinct human approvers**.
