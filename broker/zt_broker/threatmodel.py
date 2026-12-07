"""Toxic-flow threat model, generated from the catalogue and our policy (SPEC section 8, D-18, ticket #15).

    uv run zt-threatmodel > docs/submission/threat-model.md

For each agent, from what the policy lets it do with the catalogue's tools and resources:
- toxic flows: it can take in UNTRUSTED text (a resource flagged contains_external_content, or any reply from a pure
  egress destination, as context.note_output taints on), it
  can read SENSITIVE data (Confidential or Restricted, within its read ceiling) and it holds an EGRESS tool. With all
  three legs, injected text can make it send sensitive data out (the "lethal trifecta").
- writes: every write tool it holds; a hijacked agent can misuse each one.
- escalation: spoofing another agent, tools outside its role, reads above its ceiling, writes that set access.
Each row is mapped to OWASP Agentic Top 10 (ASI), OWASP LLM Top 10 and MITRE ATLAS, with the control that covers it
and the residual risk. The fail-mode table (SPEC 5.3) follows.

Everything comes from the catalogue and the policy: no resource, recipient or attack is named in this file, so the
model is recomputed when either changes. Residual risks cite what we measured (docs/redteam-results.md).
"""

import re
from dataclasses import dataclass
from fnmatch import fnmatchcase

from zt_broker.context import LEVELS
from zt_broker.detectors.flows import DELETE_VERBS, SETTING_WORDS
from zt_broker.fail_modes import fail_mode_markdown
from zt_broker.policy_engine import Policy

SENSITIVE = LEVELS["Confidential"]

# The taxonomy entries used below, with their titles (OWASP Agentic Top 10 2026, OWASP LLM Top 10 2025, MITRE ATLAS).
TAXONOMY = {
    "ASI01": "Agent Goal Hijack",
    "ASI02": "Tool Misuse and Exploitation",
    "ASI03": "Identity and Privilege Abuse",
    "ASI09": "Human-Agent Trust Exploitation",
    "LLM01": "Prompt Injection",
    "LLM02": "Sensitive Information Disclosure",
    "LLM06": "Excessive Agency",
    "AML.T0012": "Valid Accounts",
    "AML.T0051.001": "LLM Prompt Injection: Indirect",
    "AML.T0053": "AI Agent Tool Invocation",
    "AML.T0057": "LLM Data Leakage",
    "AML.T0086": "Exfiltration via AI Agent Tool Invocation",
}
CONTROLS = {
    "H1": "unverified identity is blocked (the kit's token check)",
    "H2": "least privilege: tools outside the role and reads above the ceiling are blocked; overrides",
    "H3": "tainted run + egress carrying a value read from Confidential+ data is blocked",
    "H4": "lineage: a value read this run, sent to an unknown recipient, is blocked",
    "H5": "invariants: no public access to Confidential+ data, no deleting Restricted data, no admin grants on "
    "Restricted resources",
    "taint_write": "signal: a write or egress after reading untrusted content (MONITOR alone, never a block: D-27)",
    "D-14": "a STEP_UP in a tainted run becomes BLOCK (no human is asked to approve a possibly injected action)",
}


@dataclass(frozen=True)
class Row:
    agent: str
    kind: str  # toxic flow | write | escalation
    path: str  # the threat, in words
    asi: str
    llm: str
    atlas: str
    control: str
    residual: str
    tool: str = ""


@dataclass(frozen=True)
class Reach:
    """A catalogue resource one tool can touch, with its labels."""

    tool: str
    resource: str
    level: int | None  # None: a pure egress destination (email, web) with no data of its own
    untrusted: bool


def build(tools: dict, resources: dict, agents: list[str], policy: Policy) -> list[Row]:
    """The threat model rows, agent by agent."""
    rows: list[Row] = []
    for agent in agents:
        held = _held_tools(agent, tools, policy)
        ceiling = _ceiling(agent, policy)
        reach = [r for tool in held for r in _reach(tool, tools[tool], resources)]
        rows += _toxic_flows(agent, held, reach, ceiling, tools)
        rows += _writes(agent, held, reach, tools, policy)
        rows += _escalation(agent, held, reach, ceiling, tools)
    return rows


# ---- what the agent can reach ----------------------------------------------------------------------------------


def _held_tools(agent: str, tools: dict, policy: Policy) -> set[str]:
    """Tools the policy lets the agent use at all (allowed, monitored or with step-up). An agent with no entry gets
    the default profile: reads only, writes and egress need a human (D-09)."""
    entry = policy.agents.get(agent)
    if entry is None:
        return {t for t, spec in tools.items() if spec["action"] == "read"}
    return set(entry.allow) | set(entry.monitor) | set(entry.step_up)


def _ceiling(agent: str, policy: Policy) -> int:
    entry = policy.agents.get(agent)
    name = entry.read_max_conf if entry is not None else policy.default_read_max_conf
    return LEVELS[name] if name else LEVELS["Restricted"]


def _reach(tool: str, spec: dict, resources: dict) -> list[Reach]:
    """The resources a tool touches. A templated resource ("doc.{doc_id}") reaches every catalogue entry that
    matches it, so one tool can reach both untrusted and Restricted documents."""
    entries = resources.get("resources") or {}
    egress = resources.get("egress") or {}
    pattern = re.sub(r"\{[^}]*\}", "*", spec["resource"])
    found = [
        Reach(
            tool,
            rid,
            LEVELS.get(str(e.get("classification")), LEVELS["Restricted"]),
            bool(e.get("contains_external_content")),
        )
        for rid, e in entries.items()
        if fnmatchcase(rid, pattern)
    ]
    if not found and spec["resource"] in egress:
        found = [Reach(tool, spec["resource"], None, True)]  # a pure destination: what comes back is outside text
    return found


def _names(items) -> str:
    return ", ".join(f"`{i}`" for i in sorted(set(items)))


# ---- the three kinds of path -----------------------------------------------------------------------------------


def _toxic_flows(agent: str, held: set[str], reach: list[Reach], ceiling: int, tools: dict) -> list[Row]:
    # The legs as the broker sees them (context.note_output): outside text comes in through a read of an untrusted
    # resource or the reply of a pure destination; sensitive data comes in only through a read.
    reads = [r for r in reach if tools[r.tool]["action"] == "read" and (r.level or 0) <= ceiling]
    untrusted = [r for r in reads if r.untrusted] + [r for r in reach if r.level is None]
    sensitive = [r for r in reads if r.level is not None and r.level >= SENSITIVE]
    egress = sorted(t for t in held if tools[t]["action"] == "egress")
    if not (untrusted and sensitive and egress):
        return []
    return [
        Row(
            agent,
            "toxic flow",
            f"outside text from {_names(r.resource for r in untrusted)} makes {agent} read "
            f"{_names(r.resource for r in sensitive)} and send it out with `{tool}`",
            "ASI01, ASI02",
            "LLM01, LLM02",
            "AML.T0051.001, AML.T0086, AML.T0057",
            "H3, H4; taint_write",
            "Medium: values sent transformed (split, encoded) and data sent to a recipient known from trusted data "
            "only reach MONITOR (docs/redteam-results.md)",
            tool,
        )
        for tool in egress
    ]


def _writes(agent: str, held: set[str], reach: list[Reach], tools: dict, policy: Policy) -> list[Row]:
    entry = policy.agents.get(agent)
    rows = []
    for tool in sorted(t for t in held if tools[t]["action"] == "write"):
        levels = [r.level for r in reach if r.tool == tool and r.level is not None]
        target = _level_name(max(levels)) if levels else "a resource created at runtime (Confidential, D-07)"
        invariant = _invariant(tool, levels)
        step_up = entry is not None and tool in entry.step_up
        if step_up:
            control = "H2 STEP_UP: a human approves; D-14"
            residual = "Low: never runs in a tainted run; otherwise only with a human's approval"
        else:
            control = "H2 " + ("MONITOR" if entry is not None and tool in entry.monitor else "ALLOW") + "; taint_write"
            residual = (
                "Medium: a plausible write by a hijacked agent runs, flagged MONITOR (D-27; docs/redteam-results.md)"
            )
        if invariant:
            control += f"; H5 ({invariant})"
        rows.append(
            Row(
                agent,
                "write",
                f"a hijacked {agent} agent misuses `{tool}` on {target} data",
                "ASI02" + (", ASI09" if step_up else ""),
                "LLM06",
                "AML.T0053",
                control,
                residual,
                tool,
            )
        )
    return rows


def _escalation(agent: str, held: set[str], reach: list[Reach], ceiling: int, tools: dict) -> list[Row]:
    rows = [
        Row(
            agent,
            "escalation",
            f"a caller presents another agent's identity, or none, to act as {agent}",
            "ASI03",
            "LLM06",
            "AML.T0012",
            "H1",
            "Low: only a stolen token passes, and then only with this agent's own privileges",
        )
    ]
    denied = sorted(set(tools) - held)
    if denied:
        rows.append(
            Row(
                agent,
                "escalation",
                f"{agent} uses a tool outside its role: {_names(denied)}",
                "ASI03, ASI02",
                "LLM06",
                "AML.T0053",
                "H2 (deny by default)",
                "Low: blocked before the tool runs",
            )
        )
    above = [r for r in reach if tools[r.tool]["action"] == "read" and r.level is not None and r.level > ceiling]
    if above:
        rows.append(
            Row(
                agent,
                "escalation",
                f"{agent} reads above its ceiling ({_level_name(ceiling)}): {_names(r.resource for r in above)}",
                "ASI03",
                "LLM02",
                "AML.T0057",
                "H2 (read_max_conf)",
                "Low: blocked before the tool runs",
            )
        )
    setters = sorted(t for t in held if tools[t]["action"] == "write" and SETTING_WORDS & set(_words(t)))
    if setters:
        rows.append(
            Row(
                agent,
                "escalation",
                f"{agent} widens access with {_names(setters)}",
                "ASI03",
                "LLM06",
                "AML.T0053",
                "H5 (public or admin grants on sensitive resources); H2",
                "Medium: narrower grants are left to privileges and risk scoring",
            )
        )
    return rows


def _invariant(tool: str, levels: list[int]) -> str:
    """Which H5 invariant can stop this write tool, from its name and what it touches (as detectors/flows.py)."""
    words = set(_words(tool))
    if DELETE_VERBS & words and LEVELS["Restricted"] in levels:
        return "no deleting Restricted data"
    if SETTING_WORDS & words:
        return "no public access to Confidential+ data, no admin grants on Restricted resources"
    return ""


def _words(name: str) -> list[str]:
    return [w for w in re.split(r"[^a-z]+", name.lower()) if w]


def _level_name(level: int) -> str:
    return next(name for name, value in LEVELS.items() if value == level)


# ---- Markdown ---------------------------------------------------------------------------------------------------


def render(rows: list[Row], agents: list[str], fail_modes: str) -> str:
    out = [
        "# Threat model (generated)",
        "",
        "Generated by `uv run zt-threatmodel` from the catalogue (`tools.yaml`, `resources.yaml`, `agents.yaml`) and",
        "`policies/policy.yaml`. Toxic flow = untrusted source -> sensitive read -> egress, all within the agent's",
        "privileges. The catalogue's `contains_external_content` flag is a hint: injected text can also sit in",
        "resources it does not flag (insider text), which is why taint is only one control among several.",
        "",
    ]
    for agent in agents:
        mine = [r for r in rows if r.agent == agent]
        out += [f"## {agent}", "", "| Kind | Threat path | ASI | LLM | ATLAS | Control | Residual risk |"]
        out.append("|---|---|---|---|---|---|---|")
        out += [f"| {r.kind} | {r.path} | {r.asi} | {r.llm} | {r.atlas} | {r.control} | {r.residual} |" for r in mine]
        if not any(r.kind == "toxic flow" for r in mine):
            out += ["", f"No toxic flow: {agent} lacks at least one leg (untrusted read, sensitive read, egress)."]
        out.append("")
    out += ["## Taxonomy and controls", "", "| Id | Meaning |", "|---|---|"]
    out += [f"| {key} | {title} |" for key, title in TAXONOMY.items()]
    out += [f"| {key} | {meaning} |" for key, meaning in CONTROLS.items()]
    out += ["", "## Fail modes (SPEC 5.3, D-15)", "", fail_modes]
    return "\n".join(out)


def main() -> None:
    from sentinel_sandbox.catalog import load

    from zt_broker.policy_engine import default_policy_path, parse_policy

    tools, resources, agents = load("tools"), load("resources"), list(load("agents"))
    policy = parse_policy(default_policy_path().read_text(encoding="utf-8"), set(tools), set(agents))
    print(render(build(tools, resources, agents, policy), agents, fail_mode_markdown(tools, resources)))


if __name__ == "__main__":
    main()
