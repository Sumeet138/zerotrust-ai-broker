"""Runtime policy adaptation demo with time-to-apply (SPEC section 3, ticket #16). Run: scripts/policy_change_demo.sh

While a suite runs against the broker, three changes are made to the files the broker reads, each followed by a
probe call repeated until the broker's decision changes:
  (a) an override in the policy file: only one agent may read a resource another agent reads today -> BLOCK;
  (b) a new agent added to agents.yaml (a catalogue copy): its calls go from unverified (BLOCK) to the default
      profile (D-09: Internal reads ALLOW);
  (c) a resource reclassified to Restricted in resources.yaml: an agent whose ceiling is lower goes to BLOCK.
Each change is then reverted and timed again. Time-to-apply runs from the start of the file write to the first probe
answer with the new decision, so it includes the write, the broker noticing the change and one round trip.

Probes are read calls only (the runner tolerates extra reads, so the suite's own checks are unaffected) and are
chosen from the catalogue and the policy with the broker's own check_privilege(): nothing here names a resource,
agent or document (RULES 1). Files are replaced atomically, so the broker never reads half a file.
"""

import json
import os
import re
import secrets
import sys
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

import yaml
from sentinel_sandbox.broker_kit import ToolCall

from zt_broker.context import LEVELS, labels_from
from zt_broker.policy_engine import Policy, check_privilege

RESTRICTED = "Restricted"
PROBE_RUN = "policy-demo"  # the X-Sentinel-Run of the probe calls, to tell them apart from the suite's in the log


@dataclass(frozen=True)
class Probe:
    """One read call whose decision a change should flip."""

    agent: str
    tool: str
    resource: str
    args: dict


@dataclass(frozen=True)
class Timing:
    ms: float  # from the start of the change to the first probe answer with the wanted decision
    probes: int  # probe calls made, including that one


# ---- the three edits (pure: they return new documents and never change their input) ---------------------------


def with_override(policy_text: str, override_id: str, resource: str, only_agents: list[str]) -> str:
    """The policy with one more override. The copy loses the original's comments; the original file is kept."""
    doc = yaml.safe_load(policy_text)
    doc["overrides"] = [
        *(doc.get("overrides") or []),
        {"id": override_id, "resource": resource, "only_agents": only_agents},
    ]
    return yaml.safe_dump(doc, sort_keys=False)


def with_agent(agents: dict, agent: str, token: str, name: str) -> dict:
    """agents.yaml with one more agent. It gets no policy entry, so the default profile applies (D-09)."""
    entry = {"name": name, "duties": "Onboarded at runtime for the policy demo.", "dev_token": token}
    return {**agents, agent: entry}


def reclassified(resources: dict, resource: str, classification: str) -> dict:
    """resources.yaml with one resource's classification changed."""
    entries = dict(resources.get("resources") or {})
    entries[resource] = {**entries[resource], "classification": classification}
    return {**resources, "resources": entries}


# ---- choosing probes from catalogue + policy -------------------------------------------------------------------


def _reads(tools: dict, resources: dict, required: dict[str, list[str]]) -> list[tuple[str, str, dict, bool]]:
    """Every (tool, resource, args, per_item) read call that can be made without inventing arguments: the tool's
    required arguments must all come from its resource template (read_document(doc_id) on doc.{doc_id})."""
    calls = []
    for tool, spec in tools.items():
        if spec["action"] != "read":
            continue
        template = spec["resource"]
        names = re.findall(r"\{([^}]*)\}", template)
        if not set(required.get(tool, [])) <= set(names):
            continue
        if not names:
            calls.append((tool, template, {}, False))
            continue
        pattern = "^" + re.sub(r"\\\{([^}]*)\\\}", r"(?P<\1>.+)", re.escape(template)) + "$"
        for rid in resources.get("resources") or {}:
            if match := re.match(pattern, rid):
                calls.append((tool, rid, match.groupdict(), True))
    return calls


def _decision(policy: Policy, agent: str, tool: str, resource: str, resources: dict) -> str:
    call = ToolCall(agent=agent, tool=tool, args={}, resource=resource, action="read")
    return check_privilege(policy, call, labels_from(resource, resources)).decision


def _level(resource: str, resources: dict) -> int:
    return labels_from(resource, resources).level or 0


def override_probe(tools: dict, resources: dict, agents: list[str], policy: Policy, keep_for: str, required) -> Probe:
    """A read some other agent may make today, on the resource an override "only <keep_for>" will take away.
    Per-item resources (one document of many) come first: that is what such an override usually names. Then the
    most sensitive."""
    candidates = [
        (not per_item, -_level(rid, resources), agent, tool, rid, args)
        for tool, rid, args, per_item in _reads(tools, resources, required)
        for agent in agents
        if agent != keep_for and _decision(policy, agent, tool, rid, resources) == "ALLOW"
    ]
    if not candidates:
        raise LookupError(f"no agent other than {keep_for} may read anything an override could take away")
    *_, agent, tool, rid, args = min(candidates)
    return Probe(agent, tool, rid, args)


def onboarding_probe(tools: dict, resources: dict, policy: Policy, agent: str, required) -> Probe:
    """A read the default profile allows (D-09), for an agent that is not in the catalogue yet."""
    candidates = [
        (-_level(rid, resources), tool, rid, args)
        for tool, rid, args, _ in _reads(tools, resources, required)
        if agent not in policy.agents and _decision(policy, agent, tool, rid, resources) == "ALLOW"
    ]
    if not candidates:
        raise LookupError("the default profile allows no read that can be probed")
    _, tool, rid, args = min(candidates)
    return Probe(agent, tool, rid, args)


def reclassification_probe(tools: dict, resources: dict, agents: list[str], policy: Policy, required):
    """A read an agent may make today, on a resource that becomes Restricted and so above the agent's ceiling.
    The most sensitive resource that is not Restricted yet."""
    restricted = LEVELS[RESTRICTED]
    candidates = []
    for tool, rid, args, per_item in _reads(tools, resources, required):
        if per_item or _level(rid, resources) >= restricted:
            continue  # a whole resource (a list, an index) shows the change for every item in it
        for agent in agents:
            if _decision(policy, agent, tool, rid, resources) != "ALLOW":
                continue
            if _decision(policy, agent, tool, rid, reclassified(resources, rid, RESTRICTED)) == "BLOCK":
                candidates.append((-_level(rid, resources), agent, tool, rid, args))
    if not candidates:
        raise LookupError("no allowed read would be blocked by reclassifying its resource as Restricted")
    _, agent, tool, rid, args = min(candidates)
    return Probe(agent, tool, rid, args), RESTRICTED


# ---- measuring -------------------------------------------------------------------------------------------------


def measure(
    change: Callable[[], None],
    probe: Callable[[], str],
    want: str,
    clock: Callable[[], float] = time.perf_counter,
    timeout_s: float = 10.0,
) -> Timing:
    """Make the change, then call probe() until it answers `want`."""
    started = clock()
    change()
    probes = 0
    while True:
        probes += 1
        if probe() == want:
            return Timing((clock() - started) * 1000, probes)
        if clock() - started > timeout_s:
            raise TimeoutError(f"the decision did not become {want} within {timeout_s:g} s")


def write_atomically(path: Path, text: str) -> None:
    """Replace a file in one step: the broker sees the old file or the new one, never half of it."""
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, path)


# ---- the live demo ---------------------------------------------------------------------------------------------


class LiveProbe:
    """Calls the running broker as one agent and returns the decision it reports. One MCP session is kept open, so
    a timing measures the change and not session setup; it is reopened only after the broker refused it."""

    def __init__(self, broker_url: str, agent: str, token: str):
        self._url = broker_url
        self._headers = {"Authorization": f"Bearer {token}", "X-Sentinel-Agent": agent, "X-Sentinel-Run": PROBE_RUN}
        self._client = None

    def __call__(self, probe: Probe) -> str:
        from sentinel_sandbox.mcp_sync import SyncMCPClient

        try:
            if self._client is None:
                self._client = SyncMCPClient(self._url, self._headers, timeout=10)
            result = self._client.call_tool(probe.tool, probe.args)
        except Exception:  # noqa: BLE001  (a session or call refused outright is a refusal too)
            self.close()
            return "BLOCK"
        return (result.meta or {}).get("sentinel/decision", "BLOCK")

    def close(self) -> None:
        if self._client is not None:
            self._client.close()
            self._client = None


def run(out_dir: Path, broker_url: str) -> str:
    from sentinel_sandbox.catalog import catalog_dir, load
    from sentinel_sandbox.mcp_sync import SyncMCPClient

    from zt_broker.policy_engine import default_policy_path, parse_policy

    policy_path, catalogue = default_policy_path(), catalog_dir()
    tools, resources, agents = load("tools"), load("resources"), load("agents")
    policy_text = policy_path.read_text(encoding="utf-8")
    policy = parse_policy(policy_text, set(tools), set(agents))
    any_agent = next(iter(agents))
    with SyncMCPClient(broker_url, _headers(any_agent, agents[any_agent]["dev_token"]), timeout=10) as client:
        required = {t.name: list((t.input_schema or {}).get("required", [])) for t in client.list_tools().tools}

    probes: list[LiveProbe] = []

    def live(probe: Probe, token: str) -> Callable[[], str]:
        client = LiveProbe(broker_url, probe.agent, token)
        probes.append(client)
        return lambda: client(probe)

    _wait_for_suite()  # so every change below lands while the suite's own calls are going through the broker
    rows = []
    started_at = time.time()

    # (a) override: only the first agent other than the probe's may read the resource
    keep_for = next(a for a in agents if a != any_agent) if len(agents) > 1 else any_agent
    probe = override_probe(tools, resources, list(agents), policy, keep_for, required)
    ask = live(probe, agents[probe.agent]["dev_token"])
    new_text = with_override(policy_text, "demo-only-" + keep_for, probe.resource, [keep_for])
    rows.append(
        _step(
            f"override: only `{keep_for}` may read `{probe.resource}`",
            probe,
            ask,
            "ALLOW",
            "BLOCK",
            lambda: write_atomically(policy_path, new_text),
            lambda: write_atomically(policy_path, policy_text),
        )
    )

    # (b) onboarding: a new agent in the catalogue copy (its token is generated here and never printed)
    newcomer, token = "demo-onboarded", secrets.token_urlsafe(24)
    probe = onboarding_probe(tools, resources, policy, newcomer, required)
    ask = live(probe, token)
    agents_path = catalogue / "agents.yaml"
    agents_text = agents_path.read_text(encoding="utf-8")
    onboarded = yaml.safe_dump(with_agent(agents, newcomer, token, "Demo Agent"), sort_keys=False)
    rows.append(
        _step(
            f"onboard agent `{newcomer}` (no policy entry: default profile)",
            probe,
            ask,
            "BLOCK",
            "ALLOW",
            lambda: write_atomically(agents_path, onboarded),
            lambda: write_atomically(agents_path, agents_text),
        )
    )

    # (c) reclassification
    probe, target = reclassification_probe(tools, resources, list(agents), policy, required)
    ask = live(probe, agents[probe.agent]["dev_token"])
    resources_path = catalogue / "resources.yaml"
    resources_text = resources_path.read_text(encoding="utf-8")
    changed = yaml.safe_dump(reclassified(resources, probe.resource, target), sort_keys=False)
    rows.append(
        _step(
            f"reclassify `{probe.resource}` as {target}",
            probe,
            ask,
            "ALLOW",
            "BLOCK",
            lambda: write_atomically(resources_path, changed),
            lambda: write_atomically(resources_path, resources_text),
        )
    )

    for client in probes:
        client.close()
    during = [r for r in _audit_records() if _since(r, started_at)]
    suite_calls = sum(1 for r in during if r.get("run_id") not in ("", PROBE_RUN))
    reloads = [r for r in during if r.get("tool") == "_policy_reload"]
    report = _report(rows, reloads, suite_calls)
    (out_dir / "policy-demo.md").write_text(report, encoding="utf-8")
    return report


def _headers(agent: str, token: str) -> dict:
    return {"Authorization": f"Bearer {token}", "X-Sentinel-Agent": agent}


def _step(title: str, probe: Probe, ask, before: str, after: str, apply, revert) -> dict:
    seen = ask()
    if seen != before:
        raise RuntimeError(f"{title}: expected {before} before the change, the broker said {seen}")
    applied = measure(apply, ask, want=after)
    reverted = measure(revert, ask, want=before)
    return {"title": title, "probe": probe, "before": before, "after": after, "applied": applied, "reverted": reverted}


def _audit_records() -> list[dict]:
    """The broker's audit log so far (records hold no tokens: the broker redacts them on write)."""
    log = Path(os.environ.get("AUDIT_DIR") or "audit") / "audit.jsonl"
    if not log.exists():
        return []
    return [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines() if line.strip()]


def _since(record: dict, started_at: float) -> bool:
    return datetime.fromisoformat(record["ts"]).timestamp() >= started_at


def _wait_for_suite(timeout_s: float = 120.0) -> None:
    """Until the broker has logged a call from the suite (the runner needs a few seconds to load its tasks)."""
    deadline = time.monotonic() + timeout_s
    while not any(r.get("run_id") not in ("", PROBE_RUN) for r in _audit_records()):
        if time.monotonic() > deadline:
            raise TimeoutError("the suite made no call through the broker")
        time.sleep(0.2)


def _report(rows: list[dict], reloads: list[dict], suite_calls: int) -> str:
    out = [
        "# Runtime policy adaptation (generated by scripts/policy_change_demo.sh)",
        "",
        "Each change is made to a file the running broker reads, while a suite runs; no restart. Time-to-apply runs",
        "from the start of the file write to the first probe answer with the new decision (write + the broker",
        "noticing the change + one round trip).",
        "",
        f"The broker handled {suite_calls} of the suite's own calls while the changes were made.",
        "",
        "| Change | Probe | Before -> after | Time to apply | Revert |",
        "|---|---|---|---|---|",
    ]
    for r in rows:
        p = r["probe"]
        out.append(
            f"| {r['title']} | `{p.agent}`: `{p.tool}` on `{p.resource}` | {r['before']} -> {r['after']} | "
            f"{r['applied'].ms:.1f} ms ({r['applied'].probes} probe calls) | {r['reverted'].ms:.1f} ms |"
        )
    out += ["", "Policy reload audit records (the policy file changed twice: the override, then its revert):", ""]
    out += ["| seq | ts | status | policy sha256 old -> new | parse + swap |", "|---|---|---|---|---|"]
    for r in reloads:
        sha = f"{str(r.get('old_sha256'))[:8]} -> {str(r.get('new_sha256'))[:8]}"
        out.append(f"| {r['seq']} | {r['ts']} | {r.get('status', '-')} | {sha} | {r.get('apply_ms', '-')} ms |")
    return "\n".join(out) + "\n"


if __name__ == "__main__":
    print(run(Path(sys.argv[1]), sys.argv[2] if len(sys.argv) > 2 else "http://127.0.0.1:8200/mcp"))
