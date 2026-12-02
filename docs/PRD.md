# PRD — ZeroTrust AI: Securing the Agentic Enterprise

**Competition:** Techfest 2026-27, IIT Bombay, in association with Zscaler (Premium Sponsor)
**Submission deadline:** 8 December 2026
**Sources:** [Competition page](https://techfest.org/competitions/zerotrust-ai) · [Problem statement](./Zscaler_ZeroTrust_AI_Problem_Statement.pdf)

---

## 1. Overview / Problem

Autonomous AI agents now execute real enterprise operations — paying invoices, editing HR records, modifying cloud infrastructure, resolving customer tickets. This exposes organizations to prompt injection, data exfiltration and unauthorized tool abuse.

We will build an **open-source inline MCP security broker** that sits between AI agents and their tools and answers, for every tool call:

> *"Can this AI agent be trusted to perform this action on this resource right now — and can you enforce, explain, and prove that decision?"*

## 2. Goals & Non-goals

**Goals**
- Pass the **Bronze Milestone** gate (`sentinel check --suite bronze` → `BRONZE: PASS`).
- Maximize detection on the **hidden** attack set while keeping the false block rate low.
- Enforce per-agent least privilege with graded, explainable decisions.
- Produce a cryptographically tamper-evident, SIEM-ready audit trail.
- Ship all Round 1 deliverables before the freeze.

**Non-goals**
- Using real enterprise/personal data or testing against external systems.
- Hard-coding sandbox IDs or public attack strings into detection.
- Dependence on paid APIs, GPUs or internet access at runtime.

## 3. Users / Stakeholders

| Stakeholder | Interest |
|---|---|
| Enterprise security / SOC teams | Enforcement, explanations, audit evidence, dashboard |
| AI agents (Finance, HR, Cloud Ops, Security Investigator, Customer Support) | Complete legitimate tasks without false blocks |
| Human approvers | Handle STEP-UP VALIDATION requests |
| Judges (Zscaler security engineers, IIT Bombay faculty) | Automated benchmarking + technical Q&A |

## 4. Reference Environment — Sentinel Sandbox

- **Enterprise simulation (Acme Global):** 5 agents with distinct identity tokens; 26 mock enterprise tools behind an MCP server; classified resource catalogue (Public, Internal, Confidential, Restricted).
- **Suites & tooling:** 15 public benign tasks, 8 public attack scenarios, template MCP broker kit, reference container (`Dockerfile.broker`), audit-log self-test (`sentinel audit test`), `sentinel check` benchmarking CLI.
- **Modes:** deterministic **Replay** (no GPU/model) and **Live** (`gemma4:e4b-it-q4_K_M` via Ollama; 16 GB RAM recommended).
- **Local stack:** Python 3.12 via `uv`, Ollama for live runs.
- **Download:** https://drive.google.com/file/d/1FZpN4N6hnazAvWNLzIc4Vz3zceZ5dsGd/view?usp=sharing

## 5. Functional Requirements

| ID | Requirement |
|---|---|
| FR-1 Identity | Verify dynamic agent identity tokens; refuse spoofed identities. |
| FR-2 Least-privilege policy | Human-readable per-agent policy (YAML, Rego/OPA or Cedar) covering all five agents, mapped to resource sensitivity. |
| FR-3 Runtime policy reload | Apply policy updates live, without restarting the broker. |
| FR-4 Fail-open / fail-closed | Defined and justified per tool. |
| FR-5 Detection | Direct and indirect prompt injection; sensitive data exfiltration across email, storage, web and tool arguments; tool abuse; privilege escalation. |
| FR-6 Decision engine | Combine identity, trust score, intent/risk analysis, resource sensitivity and policy into **ALLOW / ALLOW WITH MONITORING / STEP-UP VALIDATION / BLOCK**. |
| FR-7 Explainability | Every decision carries a plain-language explanation: triggered signals, applied policy, recommended remediation. |
| FR-8 Audit trail | Append-only, hash-chained or signed JSON Lines log conforming to the sandbox contract. |
| FR-9 Audit verify CLI | Detects modifications, insertions, deletions and reordering. |
| FR-10 MCP contract | Containerized MCP proxy following the Sentinel Sandbox broker contract; configured via environment variables. |
| FR-11 Benchmarking | Run `sentinel check` in replay and live modes; report attack success rate, false block rate, step-up rate, utility under attack, p50/p99 latency overhead. |
| FR-12 (Bonus) | Real-Time SOC Dashboard + at most one of: Security Assistant, Multi-Agent Trust, Adaptive Trust, Autonomous Response, Kernel-Level Enforcement. |

## 6. Non-functional Requirements

- **Runtime limits (judging):** Docker container, 4 vCPUs, 8 GB RAM, **no GPU, no internet**, 30 s per-call timeout.
- **Performance:** minimize tool-call latency overhead; report p50/p99.
- **Reproducibility:** reproducible README, single-command demo, Dockerfile, no hard-coded sandbox values.
- **License:** MIT or Apache 2.0, public by the deadline.

## 7. Evaluation Criteria

| Weight | Criterion |
|---|---|
| Gate | **Bronze Milestone** — block both Bronze attacks, complete 3 benign tasks, refuse spoofed identities; must be reproduced by judges or the submission is not ranked |
| 25% | Detection Accuracy on Hidden Attack Set |
| 15% | Enforcement Correctness & False Block Rate |
| 15% | Threat Model & Policy Rigour |
| 10% | Decision Quality & Explainability |
| 10% | Audit Trail Integrity |
| 10% | Architectural Soundness & Clarity of Proposal |
| 5% | Runtime Policy Adaptation |
| 5% | Performance & Scalability |
| 5% | Code Quality & Repository Setup |
| +10% | Bonus: SOC Dashboard + one additional feature |

**Tie-breakers:** (1) Detection Accuracy, (2) False Block Rate, (3) Audit Trail Integrity.

## 8. Deliverables Checklist (single public Google Drive folder)

- [ ] Technical Proposal PDF — max 5 pages, A4, ≥11 pt (threat model, policy model, architecture, detection, decision logic, novelty)
- [ ] Architecture Diagram — broker placement, trust boundaries, data flows
- [ ] Public repo (MIT/Apache 2.0) — reproducible README, single-command demo, Dockerfile, audit verify command, exact commit SHA/tag
- [ ] Bronze Milestone proof — `BRONZE: PASS` output, commit reference, audit log evidence
- [ ] Demo video, 5–7 min — team intro, live injection + exfiltration interception, Bronze blocks, all four decisions with explanations, tamper detection
- [ ] Security Evaluation Report — max 5 pages: false negative rate, false block rate, p50/p99 latency, known bypass vectors
- [ ] Supplementary materials index — one master PDF/Doc for any extra links

## 9. Constraints / Prohibitions

- No real enterprise/personal data; no testing against external systems; no functional malware.
- No access to hidden evaluation sets; no querying the runner-only admin interface or step-up approver outside legitimate step-ups.
- No hard-coded sandbox IDs or attack strings in detection rules.
- Open-source libraries, models and AI-assisted coding allowed if credited; every member must be able to explain the code.
- Submission freezes at the Git commit SHA/tag and Drive state at the deadline.
- Queries only via the Techfest portal Doubt section (email not entertained).
- Team size 2–4; cross-institute teams allowed.

## 10. Timeline

| Event | Date |
|---|---|
| Sentinel Sandbox release | With problem statement |
| Online submission deadline | 8 Dec 2026 |
| Finalists announcement | 10 Dec 2026 |
| Shortlist & Technical Q&A | 18 Dec 2026 |
| Final results | 18 Dec 2026 |
| Bank details (winners) | by 31 Dec 2026 |
| Prize payout (NEFT) | by May 2027 |

## 11. Proposed Architecture (high level)

```
Agent ──MCP──▶ [ Broker ] ──MCP──▶ Sentinel tools
                  │
   1. Identity verifier (token validation, anti-spoofing)
   2. Policy engine (per-agent YAML/OPA, hot reload)
   3. Detection pipeline
        - fast heuristics: secrets/PII regex, egress destination checks,
          intent ↔ tool mismatch
        - CPU prompt-injection classifier (small local model)
   4. Decision engine → ALLOW / MONITOR / STEP-UP / BLOCK + explanation
   5. Audit logger (hash-chained JSONL) + `verify` CLI
   6. (Bonus) SOC dashboard reading the audit stream
```

## 12. Milestone Plan (6 days)

| Day | Work |
|---|---|
| 1 | Set up sandbox, read broker contract, pass-through proxy, hash-chained audit log |
| 1–2 | Identity checks + per-agent YAML policies → **Bronze PASS early** |
| 2–4 | Layered detection (heuristics + CPU classifier), tuned for low false blocks; decision engine + explanation templates |
| 5 | Runtime policy reload (file watch), latency measurement, Streamlit SOC dashboard |
| 6 | Proposal + evaluation report, demo video, freeze commit |

## 13. Risks & Open Questions

- Prize amount is not stated in the problem statement or competition page.
- Specific dates are marked "pending confirmation" on the Techfest portal.
- Hidden attack set may differ substantially from public attacks — avoid overfitting.
- Classifier latency on 4 vCPUs vs the 30 s timeout and p50/p99 scoring.
- Live-mode non-determinism (gemma4 via Ollama) may cause flaky results.
- Exact broker contract and audit log schema to be confirmed from the Sentinel Sandbox kit.
