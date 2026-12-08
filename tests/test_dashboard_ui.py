"""Tests for dashboard/ui.py: the HTML the SOC dashboard draws (ticket #27).

Audit records hold text an attacker wrote (tool arguments, ticket bodies), and the page renders raw HTML, so the
main thing tested here is that every value is escaped.
"""

import importlib.util
from pathlib import Path

SCRIPT = Path(__file__).parent.parent / "dashboard" / "ui.py"
spec = importlib.util.spec_from_file_location("dashboard_ui", SCRIPT)
ui = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ui)

HOSTILE = '<img src=x onerror="alert(1)">'


def test_a_feed_line_escapes_everything_from_the_record():
    line = ui.feed_line(
        {"ts": "2026-01-01T09:41:02+00:00", "agent": HOSTILE, "tool": HOSTILE, "decision": "BLOCK", "reason": HOSTILE}
    )

    assert "<img" not in line
    assert "&lt;img" in line
    assert "09:41:02" in line
    assert 'class="verdict v-block"' in line


def test_a_card_escapes_arguments_rules_signals_and_remediation():
    card = ui.blocked_card(
        {
            "agent": "support",
            "tool": "reply_ticket",
            "run_id": "r1",
            "ts": "2026-01-01T09:41:02+00:00",
            "summary": HOSTILE,
            "rules": [HOSTILE],
            "signals": [{"id": "classifier", "score": 0.97, "detail": HOSTILE}],
            "risk": 51.85,
            "remediation": HOSTILE,
            "args": {"message": HOSTILE},
        }
    )

    assert "<img" not in card
    assert card.count("&lt;img") == 5


def test_an_unknown_decision_gets_no_verdict_colour():
    assert 'class="verdict v-"' in ui.feed_line({"decision": "OOPS"})


def test_headline_says_how_many_calls_were_stopped():
    counts = {"ALLOW": 29, "MONITOR": 219, "STEP_UP": 0, "BLOCK": 189}

    assert ui.headline(counts) == "189 of 437 calls stopped."
    assert ui.headline(dict.fromkeys(counts, 0)) == "No tool calls yet."


def test_the_verdict_bar_splits_by_share_and_skips_empty_verdicts():
    bar = ui.verdict_bar({"ALLOW": 1, "MONITOR": 1, "STEP_UP": 0, "BLOCK": 2})

    assert "flex: 2" in bar and bar.count("flex: 1") == 2
    assert "v-stepup" not in bar


def test_the_chain_stamp_names_the_state():
    assert "Chain intact" in ui.chain_stamp({"state": "intact", "text": "3 records, chain intact, head checked"})
    assert "Chain broken" in ui.chain_stamp({"state": "tampered", "text": "first bad seq 2: mac does not match"})
    assert "Chain not checked" in ui.chain_stamp({"state": "unchecked", "text": "no HMAC key found"})


def test_big_counts_get_thousands_separators():
    assert ui.headline({"ALLOW": 41, "MONITOR": 1146, "STEP_UP": 0, "BLOCK": 795}) == "795 of 1,982 calls stopped."


def test_a_feed_line_shows_the_reason_without_the_verdict_tool_name_or_rule_tail():
    line = ui.feed_line(
        {
            "tool": "create_bucket",
            "decision": "BLOCK",
            "reason": "BLOCK: create_bucket is not allowed for support (deny by default) [risk 0; agents.support.deny]",
        }
    )

    assert "<b>create_bucket</b> is not allowed for support (deny by default)</span>" in line
    assert 'title="BLOCK: create_bucket is not allowed' in line  # the full line stays available on hover


def test_signal_scores_are_rounded_and_rules_get_their_own_line():
    card = ui.blocked_card(
        {"signals": [{"id": "classifier", "score": 0.9825395412301277, "detail": "d"}], "rules": ["a.b", "c.d"]}
    )

    assert "classifier 0.98" in card
    assert '<p class="mono rules">a.b, c.d</p>' in card


def test_low_trust_is_called_out_not_shown_as_an_empty_bar():
    gauge = {
        "trust": 0,
        "peak_risk": 61.5,
        "calls": 3,
        "decisions": {"ALLOW": 1, "MONITOR": 1, "STEP_UP": 0, "BLOCK": 1},
    }

    tile = ui.agent_tiles({"finance": gauge})

    assert "<b>0, low</b>" in tile
    assert ui.agent_tiles({"finance": {**gauge, "trust": 90}}).count(", low") == 0
