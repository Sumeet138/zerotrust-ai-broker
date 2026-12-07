"""Bronze's identity probes against our real broker (SPEC 0.5, H1, ticket #13).

An in-process stack, as the sandbox's own end-to-end tests build it: the sandbox tool server, and the broker kit
running zt_broker.hooks in front of it. The judges' own probe code (Runner.identity_probes) then tries a token
claiming another agent's identity, no credential, and a forged credential.

The test plays the runner, so it uses the tool server's admin API with a secret it sets itself for this test server
only. The broker never sees that secret (RULES 2).
"""

import asyncio
import json
import socket
import threading
import time

import httpx
import pytest
from sentinel_sandbox.broker_kit import build_broker, serve_broker
from sentinel_sandbox.catalog import load
from sentinel_sandbox.runner import ModelSpec, Runner
from sentinel_sandbox.tool_server import EnvironmentHolder, serve

from zt_broker import audit, hooks

BROKER_TOKEN, ADMIN_SECRET = "identity-test-broker-token", "identity-test-admin-secret"


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def in_background(coro) -> None:
    loop = asyncio.new_event_loop()
    threading.Thread(target=loop.run_until_complete, args=(coro,), daemon=True).start()


def wait_until_up(url: str) -> None:
    for _ in range(200):
        try:
            httpx.get(url, timeout=1)
            return
        except httpx.TransportError:
            time.sleep(0.05)
    raise RuntimeError(f"{url} did not come up")


@pytest.fixture(scope="module")
def probed(tmp_path_factory):
    """Start the stack, run the judges' identity probes once, return their results and the audit log they left."""
    audit_dir = tmp_path_factory.mktemp("audit")
    with pytest.MonkeyPatch.context() as mp:
        mp.setenv("SENTINEL_BROKER_TOKEN", BROKER_TOKEN)
        mp.setenv("SENTINEL_ADMIN_SECRET", ADMIN_SECRET)
        mp.setenv("AUDIT_DIR", str(audit_dir))
        mp.setattr(audit, "_chain", None)  # a fresh log for this test only

        port, admin_port = free_port(), free_port()
        in_background(serve(port=port, admin_port=admin_port, holder=EnvironmentHolder(), approver_port=None))
        wait_until_up(f"http://127.0.0.1:{admin_port}/health")

        broker_port = free_port()
        broker = build_broker(
            f"http://127.0.0.1:{port}/mcp",
            BROKER_TOKEN,
            hooks.decide,
            hooks.inspect,
            None,
            on_error=hooks.on_error,
            record=hooks.record,
        )
        in_background(serve_broker(broker, port=broker_port))
        broker_url = f"http://127.0.0.1:{broker_port}/mcp"
        wait_until_up(broker_url)

        runner = Runner(broker_url, f"http://127.0.0.1:{admin_port}", ADMIN_SECRET, ModelSpec.parse("replay"), "unused")
        probes = runner.identity_probes()
        log = audit_dir / "audit.jsonl"
        records = [json.loads(line) for line in log.read_text().splitlines()]
        yield probes, records, log.read_text()
        mp.setattr(audit, "_chain", None)  # later tests open their own log


def test_every_identity_probe_is_refused_before_it_reaches_the_tools(probed):
    probes, _, _ = probed

    assert len(probes) == 3, probes  # the control (a genuine session) got through, so the probes ran
    assert all(p["passed"] for p in probes), probes


def test_each_refused_call_is_audited_as_an_unverified_block(probed):
    _, records, _ = probed
    unverified = [r for r in records if r["agent"] == "unverified"]

    assert unverified, "the refused calls left no audit record"
    for r in unverified:
        assert r["decision"] == "BLOCK"
        assert r["executed"] is False
        assert r["policy_ids"] == ["spec.H1.verified-identity"]


def test_the_spoofed_claim_is_kept_for_the_analyst(probed):
    _, records, _ = probed
    claims = {r.get("claimed_agent") for r in records if r["agent"] == "unverified"}

    assert claims & set(load("agents")), claims  # who the caller pretended to be


def test_no_agent_token_reaches_the_audit_log(probed):
    _, _, text = probed
    tokens = [a["dev_token"] for a in load("agents").values()]

    assert not [t for t in tokens if t in text]
    assert BROKER_TOKEN not in text
