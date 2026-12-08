"""Smoke test for dashboard/app.py: the page runs on a real audit log without errors (ticket #27).

What each panel shows is tested in test_soc.py; this only checks the Streamlit page draws it.
"""

from pathlib import Path

from streamlit.testing.v1 import AppTest

from zt_broker.audit.chain import AuditChain

APP = str(Path(__file__).parent.parent / "dashboard" / "app.py")
KEY = "dashboard-test-key"


def test_dashboard_draws_every_panel_from_an_intact_log(tmp_path, monkeypatch):
    chain = AuditChain(tmp_path, KEY.encode())
    chain.append({"tool": "get_note", "agent": "writer", "decision": "ALLOW", "reason": "ok", "trust_score": 100})
    chain.append({"tool": "drop_table", "agent": "writer", "decision": "BLOCK", "reason": "no", "summary": "no"})
    monkeypatch.setenv("AUDIT_DIR", str(tmp_path))
    monkeypatch.setenv("AUDIT_HMAC_KEY", KEY)

    page = AppTest.from_file(APP, default_timeout=30).run()

    assert not page.exception
    drawn = "".join(m.value for m in page.markdown)
    assert "2 records, chain intact, head checked" in drawn and "Chain intact" in drawn
    assert "1 of 2 calls stopped." in drawn
    for section in ("Agents", "Live decisions", "Stopped", "Policy reloads"):
        assert section in drawn


def test_dashboard_says_where_it_looked_when_there_is_no_log(tmp_path, monkeypatch):
    monkeypatch.setenv("AUDIT_DIR", str(tmp_path))

    page = AppTest.from_file(APP, default_timeout=30).run()

    assert not page.exception
    assert "No audit log at" in "".join(m.value for m in page.markdown)
