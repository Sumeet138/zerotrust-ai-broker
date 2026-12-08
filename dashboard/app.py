"""SOC dashboard for the broker's audit log (SPEC section 11, ticket #27).

    uv run streamlit run dashboard/app.py

Reads $AUDIT_DIR/audit.jsonl (AUDIT_DIR defaults to ./audit, as for the broker and zt-audit) and refreshes every
few seconds while the broker writes. It only reads: the log, and the HMAC key to check the chain the same way
`zt-audit verify` does. What is shown is computed in zt_broker/soc.py; how it looks (the landing page's design,
every value escaped) is in dashboard/ui.py. This file only wires the two together.
"""

from pathlib import Path

import streamlit as st
import ui

from zt_broker import soc
from zt_broker.audit.chain import LOG_NAME, default_audit_dir
from zt_broker.audit.cli import find_key, read_records
from zt_broker.decision import SEVERITY

st.set_page_config(page_title="ZeroTrust AI Broker SOC", layout="wide", initial_sidebar_state="collapsed")
st.markdown(ui.CSS, unsafe_allow_html=True)

with st.sidebar:
    st.markdown("**Settings**")
    log_path = Path(st.text_input("Audit log", str(default_audit_dir() / LOG_NAME)))
    refresh = st.slider("Refresh every (seconds)", 1, 30, 3)
    feed_size = st.slider("Calls in the live feed", 10, 500, 60)
    shown = st.multiselect("Decisions in the live feed", list(SEVERITY), default=list(SEVERITY))
    st.caption("The chain is checked with the key `zt-audit verify` uses: $AUDIT_HMAC_KEY, else $AUDIT_DIR/keys.")


def html(markup: str) -> None:
    st.markdown(markup, unsafe_allow_html=True)  # ui.py escapes every value it puts in markup


@st.fragment(run_every=refresh)
def live() -> None:
    if not log_path.is_file():
        html(ui.masthead({"state": "unchecked", "text": "no audit log yet"}))
        html(
            '<p class="zt zt-empty">No audit log at <span class="mono">'
            + ui.esc(log_path)
            + "</span>. Start the broker, or point AUDIT_DIR at its audit directory (sidebar).</p>"
        )
        return
    records = list(read_records(log_path))
    tool_calls = soc.calls(records)
    counts = {d: sum(1 for r in tool_calls if r.get("decision") == d) for d in SEVERITY}

    html(ui.masthead(soc.integrity(log_path, find_key(None))))
    html(ui.hero(counts))
    html(ui.kicker("Agents", "trust as last recorded, highest risk scored"))
    html(ui.agent_tiles(soc.agent_gauges(records)))

    left, right = st.columns([7, 5], gap="large")
    with left:
        html(ui.kicker("Live decisions", "newest first", "var(--night)"))
        feed = soc.calls(records, decisions=shown, limit=feed_size)
        html(ui.terminal(feed, f"audit.jsonl  {len(records)} records  refreshing every {refresh} s"))
    with right:
        html(ui.kicker("Stopped", "the last 10 blocked calls", "var(--block)"))
        html(ui.cards(soc.blocked_cards(records, limit=10)))

    html(ui.kicker("Policy reloads", "every edit to policy.yaml, in order", "var(--sun)"))
    html(ui.reloads(soc.reloads(records)))


live()
