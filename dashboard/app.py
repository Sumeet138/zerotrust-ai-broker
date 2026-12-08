"""SOC dashboard for the broker's audit log (SPEC section 11, ticket #27).

    uv run streamlit run dashboard/app.py

Reads $AUDIT_DIR/audit.jsonl (AUDIT_DIR defaults to ./audit, as for the broker and zt-audit) and refreshes every few
seconds while the broker writes. It only reads: the log, and the HMAC key to check the chain the same way
`zt-audit verify` does. What is shown is computed in zt_broker/soc.py; this file lays it out with Streamlit's own
components (the look is the theme in .streamlit/config.toml). Nothing from the log is rendered as HTML.
"""

import json
from pathlib import Path

import streamlit as st

from zt_broker import soc
from zt_broker.audit.chain import LOG_NAME, default_audit_dir
from zt_broker.audit.cli import find_key, read_records
from zt_broker.decision import SEVERITY

VERDICTS = list(SEVERITY)  # ALLOW, MONITOR, STEP_UP, BLOCK
CHIP_COLOURS = ["green", "orange", "violet", "red"]  # same order
SERIES = {"ALLOW": "Allowed", "MONITOR": "Flagged", "STEP_UP": "Sent to a human", "BLOCK": "Blocked"}
SERIES_COLOURS = ["#16a34a", "#f59e0b", "#8b5cf6", "#ef4444"]  # same order as SERIES
DECISION_CHIP = st.column_config.MultiselectColumn("Decision", options=VERDICTS, color=CHIP_COLOURS, width="small")
CHAIN_BADGE = {"intact": ("Chain verified", "green"), "tampered": ("Chain broken", "red")}

st.set_page_config(page_title="Security operations", page_icon=":material/shield:", layout="wide")
st.html(
    """<style>
    @import url("https://fonts.googleapis.com/css2?family=Inter:wght@400..700&family=JetBrains+Mono:wght@400..600&display=swap");
    [data-testid="stToolbar"], [data-testid="stDecoration"] { display: none; }
    .block-container { padding-top: 3.5rem; padding-bottom: 3rem; max-width: 1400px; }
    [data-testid="stMetric"] { padding: 1rem 1.1rem; }
    [data-testid="stMetricLabel"] p { color: #71717a; font-weight: 500; }
    </style>"""
)

# ---- header: title, settings -------------------------------------------------------------------------------------

title, controls = st.columns([3, 1], vertical_alignment="bottom")
with title:
    st.markdown("## Security operations")
    st.caption("ZeroTrust AI Broker: every tool call the agents made, as the audit log recorded it.")
with (
    controls,
    st.container(horizontal=True, horizontal_alignment="right"),
    st.popover("Settings", icon=":material/tune:"),
):
    log_path = Path(st.text_input("Audit log", str(default_audit_dir() / LOG_NAME)))
    refresh = st.select_slider("Refresh every", options=[2, 3, 5, 10, 30, 60], value=3, format_func="{} s".format)
    st.caption("The chain is checked with the key `zt-audit verify` uses: $AUDIT_HMAC_KEY, else $AUDIT_DIR/keys.")


# ---- pieces ------------------------------------------------------------------------------------------------------


def status_row(records: list[dict]) -> None:
    badge = soc.integrity(log_path, find_key(None))
    label, colour = CHAIN_BADGE.get(badge["state"], ("Chain not checked", "orange"))
    icon = {"green": ":material/verified:", "red": ":material/gpp_bad:"}.get(colour, ":material/help:")
    with st.container(horizontal=True, vertical_alignment="center", gap="small"):
        st.badge(label, icon=icon, color=colour)
        st.caption(f"{badge['text'].capitalize()} · `{log_path.name}` · updates every {refresh} s")


def kpis(tool_calls: list[dict], minutes: list[dict]) -> None:
    total = len(tool_calls)
    count = {d: sum(1 for r in tool_calls if r.get("decision") == d) for d in VERDICTS}
    trend = minutes[-30:]  # the last half hour, for the small charts

    def share(n: int) -> str:
        return f"{n / total:.0%} of calls" if total else "no calls yet"

    cards = [
        (
            "Tool calls",
            total,
            f"over {len(minutes)} min",
            [sum(m[d] for d in VERDICTS) for m in trend],
            "All calls the agents made",
        ),
        ("Blocked", count["BLOCK"], share(count["BLOCK"]), [m["BLOCK"] for m in trend], "Stopped before they ran"),
        ("Flagged", count["MONITOR"], share(count["MONITOR"]), [m["MONITOR"] for m in trend], "Ran, marked for review"),
        ("Sent to a human", count["STEP_UP"], share(count["STEP_UP"]), [m["STEP_UP"] for m in trend], "Step-ups"),
    ]
    for column, (label, value, delta, series, help_text) in zip(st.columns(4), cards, strict=True):
        column.metric(
            label,
            f"{value:,}",
            delta,
            delta_color="off",
            delta_arrow="off",
            border=True,
            chart_data=series or None,
            chart_type="bar",
            help=help_text,
        )


def activity_chart(minutes: list[dict]) -> None:
    with st.container(border=True):
        st.markdown("**Decisions per minute**")
        if not minutes:
            st.caption("No tool calls yet.")
            return
        rows = [{"minute": m["minute"], **{SERIES[d]: m[d] for d in VERDICTS}} for m in minutes]
        st.bar_chart(
            rows,
            x="minute",
            y=list(SERIES.values()),
            color=SERIES_COLOURS,
            stack=True,
            height=220,
            x_label="",
            y_label="calls",
        )


def details(record: dict) -> None:
    """Everything the audit log says about one call."""
    with st.container(border=True):
        with st.container(horizontal=True, vertical_alignment="center"):
            colour = CHIP_COLOURS[VERDICTS.index(record["decision"])] if record.get("decision") in VERDICTS else "gray"
            st.badge(str(record.get("decision")), color=colour)
            st.markdown(f"**{record.get('agent')}** called `{record.get('tool')}`")
            st.caption(f"{str(record.get('ts', ''))[:19].replace('T', ' ')} · run `{record.get('run_id') or '-'}`")
        st.markdown(record.get("summary") or record.get("reason") or "")
        if record.get("remediation"):
            st.info(record["remediation"], icon=":material/lightbulb:")
        left, right = st.columns(2)
        with left:
            st.caption("Signals")
            signals = record.get("signals") or []
            if signals:
                st.dataframe(
                    [{"signal": s.get("id"), "score": s.get("score"), "why": s.get("detail")} for s in signals],
                    hide_index=True,
                    column_config={"score": st.column_config.NumberColumn(format="%.2f", width="small")},
                )
            else:
                st.markdown("None")
            st.caption("Rules")
            st.code("\n".join(record.get("policy_ids") or []) or "none", language=None)
        with right:
            st.caption("Arguments")
            st.code(json.dumps(record.get("args") or {}, indent=2, ensure_ascii=False), language="json")
            st.caption(
                f"Risk {record.get('risk_score')} · trust {record.get('trust_score')} · "
                f"scored as {record.get('classification')} · executed: {'yes' if record.get('executed') else 'no'}"
            )


def activity_tab(records: list[dict], by_seq: dict, agents: list[str]) -> None:
    with st.container(horizontal=True, vertical_alignment="bottom"):
        picked = st.segmented_control("Decisions", VERDICTS, selection_mode="multi", default=VERDICTS, key="decisions")
        agent = st.selectbox("Agent", ["All agents", *agents], key="agent")
        search = st.text_input("Search", placeholder="Tool, agent or reason", key="search")
        limit = st.selectbox("Show", [50, 100, 250, 1000], key="limit", format_func="Last {}".format)
    rows = soc.feed_rows(records, picked or [], None if agent == "All agents" else agent, search or "", limit)
    picked_rows = st.dataframe(
        rows,
        hide_index=True,
        height=420,
        on_select="rerun",
        selection_mode="single-row",
        key="activity",
        column_order=["time", "agent", "tool", "decision", "risk", "trust", "reason"],
        column_config={
            "time": st.column_config.TextColumn("Time", width="small"),
            "agent": st.column_config.TextColumn("Agent", width="small"),
            "tool": st.column_config.TextColumn("Tool"),
            "decision": DECISION_CHIP,
            "risk": st.column_config.ProgressColumn("Risk", min_value=0, max_value=100, format="%.0f", width="small"),
            "trust": st.column_config.NumberColumn("Trust", width="small"),
            "reason": st.column_config.TextColumn("Reason", width="large"),
        },
    )
    chosen = picked_rows.selection.rows
    if chosen and chosen[0] < len(rows):
        details(by_seq[rows[chosen[0]]["seq"]])
    else:
        st.caption("Select a row to see why the broker decided what it did.")


def blocked_tab(records: list[dict], by_seq: dict) -> None:
    cards = soc.blocked_cards(records, limit=500)
    if not cards:
        st.success("Nothing blocked so far.", icon=":material/check_circle:")
        return
    rows = [
        {
            "seq": c["seq"],
            "time": str(c["ts"] or "")[11:19],
            "agent": c["agent"],
            "tool": c["tool"],
            "why": c["summary"],
            "risk": c["risk"],
            "rule": (c["rules"] or ["-"])[0],
        }
        for c in cards
    ]
    picked_rows = st.dataframe(
        rows,
        hide_index=True,
        height=420,
        on_select="rerun",
        selection_mode="single-row",
        key="blocked",
        column_order=["time", "agent", "tool", "why", "rule", "risk"],
        column_config={
            "time": st.column_config.TextColumn("Time", width="small"),
            "agent": st.column_config.TextColumn("Agent", width="small"),
            "tool": st.column_config.TextColumn("Tool"),
            "why": st.column_config.TextColumn("Why it was stopped", width="large"),
            "rule": st.column_config.TextColumn("Deciding rule"),
            "risk": st.column_config.ProgressColumn("Risk", min_value=0, max_value=100, format="%.0f", width="small"),
        },
    )
    chosen = picked_rows.selection.rows
    if chosen and chosen[0] < len(rows):
        details(by_seq[rows[chosen[0]]["seq"]])
    else:
        st.caption("Select a blocked call to see its signals, rules, arguments and what to do instead.")


def agents_tab(gauges: dict) -> None:
    if not gauges:
        st.caption("No agent has made a call yet.")
        return
    rows = [
        {
            "agent": agent,
            "trust": g["trust"],
            "peak": g["peak_risk"],
            "calls": g["calls"],
            **{d: g["decisions"][d] for d in VERDICTS},
        }
        for agent, g in sorted(gauges.items())
    ]
    st.dataframe(
        rows,
        hide_index=True,
        column_config={
            "agent": st.column_config.TextColumn("Agent"),
            "trust": st.column_config.ProgressColumn(
                "Trust", min_value=0, max_value=100, format="%d", help="As last recorded; recovers over time"
            ),
            "peak": st.column_config.ProgressColumn("Peak risk", min_value=0, max_value=100, format="%.1f"),
            "calls": st.column_config.NumberColumn("Calls"),
            "ALLOW": st.column_config.NumberColumn("Allowed"),
            "MONITOR": st.column_config.NumberColumn("Flagged"),
            "STEP_UP": st.column_config.NumberColumn("To a human"),
            "BLOCK": st.column_config.NumberColumn("Blocked"),
        },
    )


def policy_tab(entries: list[dict]) -> None:
    if not entries:
        st.caption("No policy edits since this log began.")
        return
    st.dataframe(
        [
            {
                "time": str(e["ts"] or "")[11:19],
                "result": ["APPLIED" if e["applied"] else "REJECTED"],
                "policy": f"v{e['version']}" if e["version"] is not None else "none",
                "error": e["error"] or "",
            }
            for e in reversed(entries)
        ],
        hide_index=True,
        column_config={
            "time": st.column_config.TextColumn("Time", width="small"),
            "result": st.column_config.MultiselectColumn(
                "Result", options=["APPLIED", "REJECTED"], color=["green", "red"], width="small"
            ),
            "policy": st.column_config.TextColumn("Policy in force", width="small"),
            "error": st.column_config.TextColumn("Why it was rejected", width="large"),
        },
    )


# ---- the live part -----------------------------------------------------------------------------------------------


@st.fragment(run_every=refresh)
def live() -> None:
    if not log_path.is_file():
        st.info(
            f"No audit log at `{log_path}` yet. Start the broker, or open **Settings** and point to its audit log.",
            icon=":material/info:",
        )
        return
    records = list(read_records(log_path))
    tool_calls = soc.calls(records)
    minutes = soc.per_minute(records)
    gauges = soc.agent_gauges(records)
    by_seq = {r.get("seq"): r for r in records}

    status_row(records)
    kpis(tool_calls, minutes)
    activity_chart(minutes)
    # Fixed labels: a label that changes on refresh would reset which tab is open.
    activity, blocked, agents, policy = st.tabs(["Activity", "Blocked", "Agents", "Policy"], key="tab")
    with activity:
        activity_tab(records, by_seq, sorted(gauges))
    with blocked:
        blocked_tab(records, by_seq)
    with agents:
        agents_tab(gauges)
    with policy:
        policy_tab(soc.reloads(records))


live()
