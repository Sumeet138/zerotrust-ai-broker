"""SOC dashboard for the broker's audit log (SPEC section 11, ticket #27).

    uv run streamlit run dashboard/app.py

Reads $AUDIT_DIR/audit.jsonl (AUDIT_DIR defaults to ./audit, as for the broker and zt-audit) and refreshes every
few seconds while the broker writes. It only reads: the log, and the HMAC key to check the chain the same way
`zt-audit verify` does. Everything shown is computed in zt_broker/soc.py; this file only draws it.
"""

import json
from pathlib import Path

import streamlit as st

from zt_broker import soc
from zt_broker.audit.chain import LOG_NAME, default_audit_dir
from zt_broker.audit.cli import find_key, read_records
from zt_broker.decision import SEVERITY

st.set_page_config(page_title="ZeroTrust AI Broker SOC", layout="wide")
st.title("ZeroTrust AI Broker · SOC")

with st.sidebar:
    log_path = Path(st.text_input("Audit log", str(default_audit_dir() / LOG_NAME)))
    refresh = st.slider("Refresh every (seconds)", 1, 30, 3)
    feed_size = st.slider("Feed size", 10, 500, 50)
    shown = st.multiselect("Decisions in the feed", list(SEVERITY), default=list(SEVERITY))
    st.caption("The HMAC key is found as for `zt-audit verify`: $AUDIT_HMAC_KEY, else $AUDIT_DIR/keys/audit.key.")


def integrity_badge(badge: dict) -> None:
    text = f"Audit chain: {badge['text']}"
    if badge["state"] == "intact":
        st.success(text, icon="✅")
    elif badge["state"] == "tampered":
        st.error(text, icon="🚨")
    else:
        st.warning(text, icon="⚠️")


def gauges(by_agent: dict[str, dict]) -> None:
    st.subheader("Agents: trust and risk")
    if not by_agent:
        st.caption("No agent calls yet.")
        return
    for column, (agent, g) in zip(st.columns(len(by_agent)), sorted(by_agent.items()), strict=True):
        with column, st.container(border=True):
            st.markdown(f"**{agent}**")
            if g["trust"] is None:  # a record written before Adaptive Trust: show nothing rather than guess
                st.caption("trust not recorded")
            else:
                st.progress(g["trust"] / 100, text=f"trust {g['trust']} (as last recorded)")
            st.progress(min(g["peak_risk"], 100) / 100, text=f"peak risk {g['peak_risk']:g}")
            counts = g["decisions"]
            st.caption(f"{g['calls']} calls · " + " · ".join(f"{d} {counts[d]}" for d in SEVERITY))


def blocked(cards: list[dict]) -> None:
    st.subheader("Blocked attacks")
    if not cards:
        st.caption("Nothing blocked yet.")
    for card in cards:
        with st.container(border=True):
            st.markdown(f"🛑 **{card['agent']}** → `{card['tool']}` · run `{card['run_id'] or '-'}` · {card['ts']}")
            st.write(card["summary"])
            if card["rules"]:
                st.caption("Rules: " + ", ".join(card["rules"]))
            for signal in card["signals"]:
                st.caption(f"Signal {signal.get('id')} ({signal.get('score')}): {signal.get('detail')}")
            if card["remediation"]:
                st.info(f"Instead: {card['remediation']}")
            with st.expander("Arguments"):
                st.code(json.dumps(card["args"], indent=2, ensure_ascii=False), language="json")


def feed(records: list[dict]) -> None:
    st.subheader("Live decision feed")
    rows = [
        {
            "seq": r.get("seq"),
            "time": r.get("ts"),
            "decision": r.get("decision"),
            "agent": r.get("agent"),
            "tool": r.get("tool"),
            "risk": r.get("risk_score"),
            "trust": r.get("trust_score"),
            "reason": r.get("reason"),
        }
        for r in soc.calls(records, decisions=shown, limit=feed_size)
    ]
    st.dataframe(rows, hide_index=True, width="stretch")


def timeline(entries: list[dict]) -> None:
    st.subheader("Policy reloads")
    if not entries:
        st.caption("No policy edits since the log began.")
        return
    rows = [
        {
            "time": e["ts"],
            "result": "applied" if e["applied"] else "rejected",
            "policy in force": f"v{e['version']}" if e["version"] is not None else "none",
            "error": e["error"] or "",
        }
        for e in entries
    ]
    st.dataframe(rows, hide_index=True, width="stretch")


@st.fragment(run_every=refresh)
def live() -> None:
    if not log_path.is_file():
        st.warning(f"No audit log at {log_path} yet. Start the broker, or point AUDIT_DIR at its audit directory.")
        return
    records = list(read_records(log_path))
    integrity_badge(soc.integrity(log_path, find_key(None)))
    tool_calls = soc.calls(records)
    total, columns = len(tool_calls), st.columns(len(SEVERITY) + 1)
    columns[0].metric("Tool calls", total)
    for column, decision in zip(columns[1:], SEVERITY, strict=True):
        column.metric(decision, sum(1 for r in tool_calls if r.get("decision") == decision))
    gauges(soc.agent_gauges(records))
    left, right = st.columns([3, 2])
    with left:
        feed(records)
        timeline(soc.reloads(records))
    with right:
        blocked(soc.blocked_cards(records, limit=10))


live()
