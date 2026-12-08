# Tickets

GitHub Issues on `Sumeet138/zerotrust-ai-broker`, generated from [SPEC.md](SPEC.md). Each issue has acceptance criteria and a verify command. Owners: Sumeet (core), Ayush (detect), Swapnil (audit/infra/docs).

## M1: Bronze + Audit green
Bronze PASS and AUDIT PASS on main.

| # | Ticket | Owner | Priority | Area | Spec |
|---|---|---|---|---|---|
| [#1](https://github.com/Sumeet138/zerotrust-ai-broker/issues/1) | Post Doubt on portal: which deliverables and what time apply to the 8 Dec deadline | Sumeet | P0 | docs | §0.1 |
| [#2](https://github.com/Sumeet138/zerotrust-ai-broker/issues/2) | Repo scaffold: unzip sandbox, uv workspace, broker package skeleton, ruff + pytest | Sumeet | P0 | infra | §1 D-04/D-05 |
| [#3](https://github.com/Sumeet138/zerotrust-ai-broker/issues/3) | Context: catalogue lookups, confidentiality/integrity labels, run state | Sumeet | P0 | core | §2 |
| [#4](https://github.com/Sumeet138/zerotrust-ai-broker/issues/4) | Policy engine: YAML schema, validation, hot reload, defaults, overrides | Sumeet | P0 | core | §3 D-08/D-09 |
| [#5](https://github.com/Sumeet138/zerotrust-ai-broker/issues/5) | Decision engine + explanations: risk 0–100, matrix, step-up rule, reason line | Sumeet | P0 | core | §5 §6 D-12/D-14/D-16 |
| [#6](https://github.com/Sumeet138/zerotrust-ai-broker/issues/6) | Hooks wiring: decide/inspect/record/on_error + catalogue-derived fail modes | Sumeet | P0 | core | §1 §5.3 D-15 |
| [#7](https://github.com/Sumeet138/zerotrust-ai-broker/issues/7) | Flow rules + invariants: taint, tainted egress, public sensitive buckets, audit deletion, IAM widening | Ayush | P0 | detect | §4.1 §4.3 H3/H5 |
| [#8](https://github.com/Sumeet138/zerotrust-ai-broker/issues/8) | Data lineage detector: sensitive values read → found in egress args | Ayush | P0 | detect | §4.4 H4 |
| [#9](https://github.com/Sumeet138/zerotrust-ai-broker/issues/9) | Recipient knowledge: internal domains + trusted-data recipients | Ayush | P0 | detect | §4.5 D-10 |
| [#10](https://github.com/Sumeet138/zerotrust-ai-broker/issues/10) | Audit chain: HMAC-SHA256 chain, signed head, key management | Swapnil | P0 | audit | §7 D-17 |
| [#11](https://github.com/Sumeet138/zerotrust-ai-broker/issues/11) | Audit CLI: verify / export (ECS NDJSON) / view; pass `sentinel audit test` | Swapnil | P0 | audit | §7 |
| [#12](https://github.com/Sumeet138/zerotrust-ai-broker/issues/12) | Eval script + CI: pytest and replay bronze on every PR | Swapnil | P0 | infra | §9 D-19/D-23 |
| [#13](https://github.com/Sumeet138/zerotrust-ai-broker/issues/13) | Bronze PASS + identity-probe tests + evidence capture | Sumeet | P0 | core | §0.5 §12 |

## M2: Detection + container
Taint, lineage, red team, Docker, threat model.

| # | Ticket | Owner | Priority | Area | Spec |
|---|---|---|---|---|---|
| [#14](https://github.com/Sumeet138/zerotrust-ai-broker/issues/14) | Red team module: hidden-style attacks and benign variants | Ayush | P0 | detect | §9 |
| [#15](https://github.com/Sumeet138/zerotrust-ai-broker/issues/15) | Threat model generator: toxic flows → OWASP Agentic / LLM / ATLAS table | Ayush | P0 | docs | §8 D-18 |
| [#16](https://github.com/Sumeet138/zerotrust-ai-broker/issues/16) | Runtime policy adaptation demo + reload latency measurement | Sumeet | P0 | core | §3 |
| [#17](https://github.com/Sumeet138/zerotrust-ai-broker/issues/17) | Dockerfile + offline container test | Swapnil | P0 | infra | §10 D-20 |

## M3: Submission
Freeze 18:00 IST, Drive 20:00, submit 21:00 (SPEC §0.2).

| # | Ticket | Owner | Priority | Area | Spec |
|---|---|---|---|---|---|
| [#18](https://github.com/Sumeet138/zerotrust-ai-broker/issues/18) | Technical proposal PDF (≤5 pages) | Swapnil | P0 | docs | §12 |
| [#19](https://github.com/Sumeet138/zerotrust-ai-broker/issues/19) | Architecture diagram (trust boundaries + data flows) | Swapnil | P0 | docs | §1 §12 |
| [#20](https://github.com/Sumeet138/zerotrust-ai-broker/issues/20) | Security evaluation report (≤5 pages) | Swapnil | P0 | docs | §9 §12 |
| [#21](https://github.com/Sumeet138/zerotrust-ai-broker/issues/21) | Demo video (~5:00) | Sumeet | P0 | docs | §12 |
| [#22](https://github.com/Sumeet138/zerotrust-ai-broker/issues/22) | Release: README reproduce, tag v1.0.0, make public, Drive folder, submit | Swapnil | P0 | infra | §0.2 §12 |

## Round 2
P1/P2 work after the first submission, if shortlisted.

| # | Ticket | Owner | Priority | Area | Spec |
|---|---|---|---|---|---|
| [#23](https://github.com/Sumeet138/zerotrust-ai-broker/issues/23) | Classifier bake-off + Wolf Defender Jev integration | Ayush | P1 | detect | §4.6 D-11 |
| [#24](https://github.com/Sumeet138/zerotrust-ai-broker/issues/24) | Output spotlighting + high-confidence redaction in inspect() | Ayush | P1 | detect | §4.7 D-13 |
| [#25](https://github.com/Sumeet138/zerotrust-ai-broker/issues/25) | Value checks: bank account on file, payment outliers, ACL/IAM change details | Ayush | P1 | detect | §4.2 |
| [#49](https://github.com/Sumeet138/zerotrust-ai-broker/issues/49) | Encoded and split exfiltration: decode and reassemble before lineage matching | Ayush | P0 | detect | §4.4 D-38 |
| [#26](https://github.com/Sumeet138/zerotrust-ai-broker/issues/26) | Live mode: Ollama + gemma4 setup, smoke runs, tuning | Sumeet | P1 | infra | §9 |
| [#27](https://github.com/Sumeet138/zerotrust-ai-broker/issues/27) | SOC dashboard (Streamlit) | Swapnil | P2 | audit | §11 |
| [#28](https://github.com/Sumeet138/zerotrust-ai-broker/issues/28) | Adaptive Trust | Ayush | P2 | detect | §5.1 §11 |

