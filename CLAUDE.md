# Instructions for AI coding assistants

This repo is a competition entry (Techfest × Zscaler ZeroTrust AI). Before writing or changing any code, read
[docs/RULES.md](docs/RULES.md) and follow it. In particular:

- Never hard-code sandbox data (ids, bank accounts, recipients, document ids, agent tokens) or public attack
  wording into detection rules. Detection must generalise to hidden attacks.
- Never read or call the sandbox admin API (127.0.0.1:8101) or `.sentinel/admin.secret`, and only call the
  step-up approver for a `STEP_UP` the broker actually reports.
- The decision the broker reports must match what was actually executed.
- Read agent tokens from `$SENTINEL_CATALOG_DIR/agents.yaml`; never log secrets.
- Keep code simple enough that every team member can explain it in the Q&A.
