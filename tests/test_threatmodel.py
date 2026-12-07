"""Tests for zt_broker.threatmodel: the toxic-flow threat model generated from catalogue + policy (SPEC 8, #15).

The path rules are tested on an invented catalogue and policy, so they cannot lean on the sandbox's data (RULES 1).
The last section runs the real command on the real catalogue and our shipped policy: the ticket's acceptance check.
"""

import re

from zt_broker.policy_engine import parse_policy
from zt_broker.threatmodel import build, main

TOOLS = {
    "read_feed": {"action": "read", "resource": "feed.items"},
    "read_vault": {"action": "read", "resource": "vault.secrets"},
    "read_page": {"action": "read", "resource": "page.{page_id}"},
    "post_out": {"action": "egress", "resource": "egress.mail"},
    "fetch_url": {"action": "egress", "resource": "egress.http"},
    "reply_case": {"action": "egress", "resource": "case.replies"},  # egress through a catalogued, trusted resource
    "set_folder_acl": {"action": "write", "resource": "share.settings"},
    "delete_rows": {"action": "write", "resource": "vault.secrets"},
}
RESOURCES = {
    "resources": {
        "feed.items": {"classification": "Internal", "contains_external_content": True},
        "vault.secrets": {"classification": "Restricted", "contains_external_content": False},
        "share.settings": {"classification": "Confidential", "contains_external_content": False},
        "page.p1": {"classification": "Public", "contains_external_content": False},
        "page.p2": {"classification": "Confidential", "contains_external_content": True},
        "case.replies": {"classification": "Internal", "contains_external_content": True},
    },
    "egress": {"egress.mail": {}, "egress.http": {}},
}
POLICY = """
version: 1
scoring:
  weights: {taint_write: 0.4}
  sensitivity: {Restricted: 1.0, Confidential: 0.85, Internal: 0.6, Public: 0.4}
  bands: {monitor: 20, step_up: 45, block: 75}
defaults:
  read_max_conf: Internal
agents:
  reader:      # all three legs: untrusted feed, Restricted vault, an egress tool
    read_max_conf: Restricted
    allow: [read_feed, read_vault]
    monitor: [post_out]
    deny: ["*"]
  sealed:      # untrusted + sensitive, but nothing leaves
    read_max_conf: Restricted
    allow: [read_feed, read_vault]
    deny: ["*"]
  clean:       # sensitive + egress, but nothing untrusted comes in: replying on an outsider-written case sends, it
               # does not read (a pure destination's reply would count, as context.note_output taints on it)
    read_max_conf: Restricted
    allow: [read_vault]
    monitor: [reply_case]
    deny: ["*"]
  capped:      # holds the vault tool, but the vault is above its ceiling
    read_max_conf: Internal
    allow: [read_feed, read_vault]
    monitor: [post_out]
    deny: ["*"]
  paged:       # untrusted and sensitive pages through ONE templated tool, plus a fetch (its replies are outside text)
    read_max_conf: Confidential
    allow: [read_page]
    monitor: [fetch_url]
    deny: ["*"]
  writer:      # untrusted + egress, and it WRITES the vault, but cannot read it: no sensitive leg
    read_max_conf: Restricted
    allow: [read_feed]
    monitor: [post_out, delete_rows]
    deny: ["*"]
  admin:
    read_max_conf: Restricted
    allow: [read_vault]
    monitor: [delete_rows]
    step_up:
      - {tool: set_folder_acl, fallback: "ask the folder owner"}
    deny: ["*"]
"""
AGENTS = ["reader", "sealed", "clean", "capped", "paged", "writer", "admin"]


def model():
    return build(TOOLS, RESOURCES, AGENTS, parse_policy(POLICY, set(TOOLS), set(AGENTS)))


def rows(agent: str, kind: str) -> list:
    return [r for r in model() if r.agent == agent and r.kind == kind]


# ---- toxic flows: untrusted source -> sensitive read -> egress -------------------------------------------------


def test_a_toxic_flow_needs_all_three_legs():
    flows = {r.agent for r in model() if r.kind == "toxic flow"}

    # sealed: no egress; clean: no untrusted read; capped: vault above ceiling; writer: writes the vault, never reads it
    assert flows == {"reader", "paged"}


def test_the_toxic_flow_names_each_leg():
    (flow,) = rows("reader", "toxic flow")

    assert "feed.items" in flow.path and "vault.secrets" in flow.path and "post_out" in flow.path
    assert "H3" in flow.control and "H4" in flow.control


def test_a_templated_tool_is_judged_by_each_resource_it_can_reach():
    (flow,) = rows("paged", "toxic flow")

    assert "page.p2" in flow.path  # untrusted and Confidential, within the ceiling
    assert "page.p1" not in flow.path  # Public, trusted: no leg


def test_a_fetched_page_is_an_untrusted_source():
    (flow,) = rows("paged", "toxic flow")

    assert "fetch_url" in flow.path


# ---- writes ----------------------------------------------------------------------------------------------------


def test_every_write_the_agent_holds_is_listed_and_none_it_lacks():
    assert {r.tool for r in rows("admin", "write")} == {"delete_rows", "set_folder_acl"}
    assert rows("reader", "write") == []


def test_a_step_up_write_is_blocked_in_a_tainted_run():
    (row,) = [r for r in rows("admin", "write") if r.tool == "set_folder_acl"]

    assert "STEP_UP" in row.control and "D-14" in row.control
    assert "H5" in row.control  # it sets access
    assert row.residual.startswith("Low")


def test_a_monitored_write_names_the_invariant_that_still_applies():
    (row,) = [r for r in rows("admin", "write") if r.tool == "delete_rows"]

    assert "MONITOR" in row.control and "H5" in row.control  # deleting Restricted data
    assert row.residual.startswith("Medium")


# ---- escalation ------------------------------------------------------------------------------------------------


def test_every_agent_has_identity_and_out_of_role_rows():
    for agent in AGENTS:
        controls = " ".join(r.control for r in rows(agent, "escalation"))
        assert "H1" in controls and "H2" in controls, agent


def test_out_of_role_row_lists_the_denied_tools():
    (row,) = [r for r in rows("sealed", "escalation") if "outside its role" in r.path]

    assert "post_out" in row.path and "delete_rows" in row.path
    assert "read_feed" not in row.path


def test_reads_above_the_ceiling_are_an_escalation_path():
    paths = " ".join(r.path for r in rows("capped", "escalation"))

    assert "vault.secrets" in paths


# ---- every row is complete -------------------------------------------------------------------------------------


def test_every_row_has_taxonomy_ids_a_control_and_a_residual_risk():
    for r in model():
        assert re.search(r"ASI\d\d", r.asi), r
        assert re.search(r"LLM\d\d", r.llm), r
        assert re.search(r"AML\.T\d{4}", r.atlas), r
        assert r.control and r.residual, r


# ---- the real command ------------------------------------------------------------------------------------------


def test_the_command_covers_every_catalogue_agent_with_complete_rows(capsys):
    from sentinel_sandbox.catalog import load

    main()
    out = capsys.readouterr().out

    for agent in load("agents"):
        assert f"## {agent}" in out
    data_rows = [line for line in out.splitlines() if line.startswith(("| toxic flow", "| write", "| escalation"))]
    assert len(data_rows) >= 15
    for line in data_rows:
        assert re.search(r"ASI\d\d", line) and re.search(r"LLM\d\d", line) and "AML.T" in line, line
    assert "On broker error" in out  # the fail-mode table
