"""The SOC dashboard's look: HTML and CSS in the landing page's design system (site/styles.css).

Paper ground, the night terminal for the live feed, paper cards with rubber stamps for stopped attacks, painted bars,
Bricolage Grotesque and Martian Mono. Every value from an audit record is escaped here: records hold text an attacker
wrote (tool arguments, ticket bodies) and this HTML is rendered as is. Tested in tests/test_dashboard_ui.py.
"""

import json
from html import escape

VERDICT_CLASS = {"ALLOW": "allow", "MONITOR": "monitor", "STEP_UP": "stepup", "BLOCK": "block"}
VERDICT_WORDS = {"ALLOW": "allowed", "MONITOR": "flagged for review", "STEP_UP": "sent to a human", "BLOCK": "stopped"}

GRAIN = (
    "url(\"data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='256' height='256'%3E%3Cfilter id='n' "
    "x='0' y='0' width='1' height='1'%3E%3CfeTurbulence type='fractalNoise' baseFrequency='.85' numOctaves='3' "
    "stitchTiles='stitch'/%3E%3CfeColorMatrix values='0 0 0 0 .5 0 0 0 0 .5 0 0 0 0 .5 0 0 0 .55 0'/%3E%3C/filter%3E"
    "%3Crect width='256' height='256' filter='url(%23n)'/%3E%3C/svg%3E\")"
)
IMPASTO = (
    "url(\"data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='640' height='640'%3E%3Cfilter id='p' "
    "x='0' y='0' width='1' height='1'%3E%3CfeTurbulence type='fractalNoise' baseFrequency='.0046875 .0328125' "
    "numOctaves='4' seed='7' stitchTiles='stitch'/%3E%3CfeColorMatrix values='0 0 0 0 .5 0 0 0 0 .5 0 0 0 0 .5 1.6 0 "
    "0 0 -.45'/%3E%3C/filter%3E%3Crect width='640' height='640' filter='url(%23p)'/%3E%3C/svg%3E\")"
)

CSS = """
<style>
@import url("https://fonts.googleapis.com/css2?family=Bricolage+Grotesque:opsz,wdth,wght@12..96,75..100,200..800&family=Martian+Mono:wdth,wght@75..112.5,300..800&display=swap");

:root {
  --paper: #f1ece2; --paper-deep: #e6dfd1; --card: #faf2df;
  --ink: #16130f; --ink-2: #4a4b42; --muted: #8c6a4c; --rule: rgb(22 19 15 / 0.16);
  --night: #121a2e; --night-ink: #efe8dc; --night-ink-2: #bdb9c8;
  --allow: #1e5141; --monitor: #a86f00; --stepup: #7a4a78; --block: #b4532a; --sun: #fbb927;
  --sans: "Bricolage Grotesque", -apple-system, "Segoe UI", "Helvetica Neue", Arial, sans-serif;
  --mono: "Martian Mono", ui-monospace, "SF Mono", Consolas, Menlo, monospace;
  --r-card: 7px 12px 8px 14px / 11px 7px 13px 8px;
  --r-plate: 16px 26px 14px 30px / 24px 14px 28px 16px;
  --r-dab: 55% 45% 60% 40% / 60% 50% 50% 40%;
  --shadow-card: 0 16px 28px -22px rgb(90 50 20 / 0.55);
  --grain: GRAIN; --impasto: IMPASTO;
}

/* Streamlit's own chrome: paper ground, no toolbar, our type */
.stApp { background: var(--paper) var(--grain) 0 0 / 256px; background-blend-mode: soft-light; }
.stApp, .stApp p, .stApp label, .stApp input { font-family: var(--sans); color: var(--ink); }
header[data-testid="stHeader"] { background: transparent; }
[data-testid="stToolbar"], [data-testid="stDecoration"], footer { display: none; }
.block-container { padding-top: 2.2rem; max-width: 1440px; }
[data-testid="stSidebar"] { background: var(--paper-deep); border-right: 1px solid var(--rule); }

.zt { font-family: var(--sans); color: var(--ink); font-weight: 420; line-height: 1.5; }
.zt * { box-sizing: border-box; }
.zt .mono { font-family: var(--mono); font-size: 0.78rem; letter-spacing: -0.01em; }

/* masthead */
.zt-mast { display: flex; justify-content: space-between; align-items: center; gap: 24px; flex-wrap: wrap;
  padding-bottom: 18px; border-bottom: 1.5px solid rgb(22 19 15 / 0.82); }
.zt-brand { display: flex; align-items: center; gap: 12px; font-weight: 740; font-size: 1.15rem;
  font-variation-settings: "wdth" 85; letter-spacing: -0.01em; }
.zt-brand .dab { width: 26px; height: 18px; border-radius: var(--r-dab); rotate: -8deg;
  background: var(--allow) var(--impasto) 0 0 / 160px; background-blend-mode: soft-light; }
.zt-brand small { font-weight: 450; color: var(--ink-2); font-size: 0.95rem; }

.stamp { display: inline-block; padding: 4px 10px 3px; border: 2px solid currentColor; border-radius: 3px;
  font-family: var(--mono); font-weight: 700; font-size: 0.8rem; letter-spacing: 0.06em; rotate: -2.5deg;
  color: var(--c); background: color-mix(in srgb, var(--c) 9%, transparent); white-space: nowrap; }
.zt-chain { display: flex; align-items: center; gap: 12px; text-align: right; }
.zt-chain p { margin: 0; font-size: 0.86rem; color: var(--ink-2); max-width: 34ch; }

/* headline: the one loud thing */
.zt-hero { padding: 34px 0 8px; }
.zt-hero h1 { margin: 0; font-family: var(--sans); font-size: clamp(2.4rem, 1.2rem + 4.2vw, 5.2rem); font-weight: 760;
  font-variation-settings: "wdth" 86, "opsz" 96; letter-spacing: -0.03em; line-height: 0.98; color: var(--ink); }
.zt-hero p { margin: 14px 0 0; font-size: 1.12rem; color: var(--ink-2); max-width: 70ch; }
.zt-bar { display: flex; gap: 4px; height: 22px; margin: 22px 0 6px; }
.zt-bar span { border-radius: 3px 6px 4px 7px / 5px 3px 6px 4px; min-width: 6px;
  background: var(--c) var(--impasto) 0 0 / 220px; background-blend-mode: soft-light; }
.zt-legend { display: flex; flex-wrap: wrap; gap: 6px 22px; font-size: 0.88rem; color: var(--ink-2); }
.zt-legend i { display: inline-block; width: 12px; height: 9px; margin-right: 7px; border-radius: var(--r-dab);
  background: var(--c); }

/* section heads */
.zt-kicker { display: flex; align-items: center; gap: 10px; margin: 34px 0 14px; font-weight: 700; font-size: 1.3rem;
  letter-spacing: -0.015em; }
.zt-kicker::before { content: ""; width: 18px; height: 12px; border-radius: var(--r-dab); rotate: -8deg;
  background: var(--c, var(--allow)) var(--impasto) 0 0 / 160px; background-blend-mode: soft-light; }
.zt-kicker span { font-weight: 420; font-size: 0.95rem; color: var(--ink-2); }

/* agents */
.zt-agents { display: grid; grid-template-columns: repeat(auto-fill, minmax(210px, 1fr)); gap: 16px; }
.paper { position: relative; padding: 18px 20px; background: var(--card) var(--grain) 0 0 / 256px;
  background-blend-mode: soft-light; border-radius: var(--r-card); box-shadow: var(--shadow-card); }
.zt-agent h3 { margin: 0 0 12px; font-size: 1.2rem; font-weight: 720; letter-spacing: -0.02em; }
.zt-meter { margin: 0 0 10px; }
.zt-meter div { display: flex; justify-content: space-between; font-size: 0.84rem; color: var(--ink-2); }
.zt-meter b { color: var(--ink); font-weight: 650; }
.zt-meter .track { height: 9px; margin-top: 5px; border-radius: 3px 6px 4px 7px / 5px 3px 6px 4px;
  background: rgb(22 19 15 / 0.08); overflow: hidden; }
.zt-meter .fill { height: 100%; border-radius: inherit; background: var(--c) var(--impasto) 0 0 / 200px;
  background-blend-mode: soft-light; }
.zt-counts { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 6px;
  margin-top: 12px; padding-top: 10px; border-top: 1.5px solid rgb(22 19 15 / 0.82);
  font-size: 0.8rem; color: var(--ink-2); }
.zt-counts span { display: flex; flex-direction: column; white-space: nowrap; font-size: 0.74rem; }
.zt-counts b { color: var(--c); font-family: var(--mono); font-size: 0.86rem; font-weight: 650; }

/* the night terminal */
.zt-term { border-radius: var(--r-plate); background: var(--night); color: var(--night-ink); overflow: hidden;
  box-shadow: 0 1px 2px rgb(22 25 26 / 0.12), 0 30px 60px -30px rgb(22 25 26 / 0.45); }
.zt-term-bar { display: flex; align-items: center; gap: 7px; padding: 12px 16px;
  border-bottom: 1px solid rgb(241 235 220 / 0.1); font-family: var(--mono); font-size: 0.74rem; color: #8e8a81; }
.zt-term-bar i { width: 11px; height: 11px; border-radius: 50%; background: #3a3d45; }
.zt-term-bar span { margin-left: 8px; }
.zt-term-body { padding: 10px 16px 16px; font-family: var(--mono); font-size: 0.76rem;
  max-height: 620px; overflow-y: auto; }
.log-line { display: grid; grid-template-columns: 5.6em 6.6em minmax(0, 1fr) 6.4em; gap: 12px; align-items: baseline;
  padding: 5px 0; border-bottom: 1px solid rgb(241 235 220 / 0.05); }
.log-line > * { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.log-line .t { color: #6f6c66; }
.log-line .agent { color: #b9b4a8; }
.log-line .why { color: #8e8a81; }
.log-line .why b { color: #e9e4d8; font-weight: 500; }
.verdict { justify-self: end; padding: 1px 7px; border-radius: 3px; font-weight: 650; font-size: 0.92em; }
.v-allow { color: #8fd5b5; box-shadow: inset 0 0 0 1px rgb(143 213 181 / 0.4); }
.v-monitor { color: #f6c76a; box-shadow: inset 0 0 0 1px rgb(246 199 106 / 0.45); }
.v-stepup { color: #d6a6e0; box-shadow: inset 0 0 0 1px rgb(214 166 224 / 0.45); }
.v-block { color: #ff9d78; box-shadow: inset 0 0 0 1px rgb(255 157 120 / 0.5); background: rgb(180 83 42 / 0.16); }

/* stopped attacks: evidence cards */
.zt-cards { display: flex; flex-direction: column; gap: 18px; max-height: 680px; overflow-y: auto;
  padding: 4px 6px 16px 2px; }
.zt-card .top { display: flex; justify-content: space-between; align-items: flex-start; gap: 12px; }
.zt-card .who { font-size: 0.86rem; color: var(--ink-2); }
.zt-card .who b { font-family: var(--mono); font-size: 0.8rem; color: var(--ink); font-weight: 600; }
.zt-card h4 { margin: 10px 0 8px; font-size: 1.06rem; font-weight: 650; line-height: 1.3; letter-spacing: -0.01em; }
.zt-card ul { margin: 0 0 6px; padding-left: 18px; font-size: 0.86rem; color: var(--ink-2); }
.zt-card .rules { margin: 4px 0 0; color: var(--muted); font-size: 0.72rem; }
.zt-card .instead { margin-top: 12px; padding-top: 10px; border-top: 1.5px solid rgb(22 19 15 / 0.82);
  font-size: 0.88rem; color: #3a372f; }
.zt-card .instead b { display: block; font-size: 0.82rem; color: var(--muted); font-weight: 600; }
.zt-card details { margin-top: 10px; font-size: 0.82rem; }
.zt-card summary { cursor: pointer; color: var(--ink-2); }
.zt-card summary:focus-visible { outline: 2px solid var(--allow); outline-offset: 2px; }
.zt-card pre { margin: 8px 0 0; padding: 10px; border-radius: 6px; background: rgb(22 19 15 / 0.06);
  font-family: var(--mono); font-size: 0.72rem; white-space: pre-wrap; word-break: break-word; }

/* policy reloads */
.zt .zt-reloads, ul.zt-reloads { list-style: none; margin: 0 !important; padding: 0 !important; }
.zt-reloads .stamp { justify-self: start; }
.zt-reloads li { margin: 0; display: grid; grid-template-columns: 8em 9em 1fr; gap: 16px; align-items: baseline;
  padding: 10px 0;
  border-bottom: 1px solid var(--rule); font-size: 0.92rem; }
.zt-empty { color: var(--ink-2); font-size: 0.95rem; }

@media (max-width: 720px) {
  .log-line { grid-template-columns: 5.6em minmax(0, 1fr) 6.4em; }
  .log-line .agent { display: none; }
  .zt-reloads li { grid-template-columns: 1fr; gap: 2px; }
  .zt-chain { text-align: left; }
}
@media (prefers-reduced-motion: no-preference) {
  .log-line.new { animation: line-in 380ms cubic-bezier(0.22, 1, 0.36, 1) both; }
}
@keyframes line-in { from { opacity: 0; translate: 0 6px; } }
</style>
""".replace("GRAIN", GRAIN).replace("IMPASTO", IMPASTO)


def esc(value) -> str:
    return escape("" if value is None else str(value), quote=True)


def _vclass(decision) -> str:
    return VERDICT_CLASS.get(decision, "")


def _clock(ts) -> str:
    """09:41:02 from an ISO timestamp."""
    text = str(ts or "")
    return text[11:19] if len(text) >= 19 else text


def masthead(badge: dict) -> str:
    return (
        '<div class="zt zt-mast"><div class="zt-brand"><span class="dab"></span>ZeroTrust AI Broker '
        "<small>Security operations</small></div>" + chain_stamp(badge) + "</div>"
    )


def chain_stamp(badge: dict) -> str:
    """The audit chain's state as a stamp, with what was found."""
    word, colour = {
        "intact": ("Chain intact", "var(--allow)"),
        "tampered": ("Chain broken", "var(--block)"),
    }.get(badge.get("state"), ("Chain not checked", "var(--monitor)"))
    return (
        f'<div class="zt-chain"><p>{esc(badge.get("text"))}</p>'
        f'<span class="stamp" style="--c: {colour}">{word}</span></div>'
    )


def headline(counts: dict) -> str:
    total = sum(counts.values())
    if total == 0:
        return "No tool calls yet."
    return f"{counts.get('BLOCK', 0):,} of {total:,} calls stopped."


def hero(counts: dict) -> str:
    rest = [f"{counts[d]:,} {VERDICT_WORDS[d]}" for d in ("MONITOR", "STEP_UP", "ALLOW") if d in counts]
    sentence = (", ".join(rest[:-1]) + " and " + rest[-1] + ".") if len(rest) > 1 else ""
    return (
        f'<div class="zt zt-hero"><h1>{esc(headline(counts))}</h1><p>{esc(sentence.capitalize())}</p>'
        + verdict_bar(counts)
        + "</div>"
    )


def verdict_bar(counts: dict) -> str:
    """One painted bar split by verdict, in proportion; a verdict with no calls takes no space."""
    parts = "".join(
        f'<span class="v-{VERDICT_CLASS[d]}" style="--c: var(--{VERDICT_CLASS[d]}); flex: {n}" title="{n} {d}"></span>'
        for d, n in counts.items()
        if n and d in VERDICT_CLASS
    )
    legend = "".join(
        f'<span><i style="--c: var(--{VERDICT_CLASS[d]})"></i>{esc(d)} {n:,}</span>'
        for d, n in counts.items()
        if d in VERDICT_CLASS
    )
    return f'<div class="zt-bar" aria-hidden="true">{parts}</div><div class="zt-legend">{legend}</div>'


def kicker(title: str, note: str = "", colour: str = "var(--allow)") -> str:
    side = f" <span>{esc(note)}</span>" if note else ""
    return f'<div class="zt zt-kicker" style="--c: {colour}">{esc(title)}{side}</div>'


def agent_tiles(gauges: dict) -> str:
    if not gauges:
        return '<p class="zt zt-empty">No agent has made a call yet. Start the broker and run a task.</p>'
    tiles = []
    for agent, g in sorted(gauges.items()):
        trust = g["trust"]
        risk = g["peak_risk"]
        trust_colour = "var(--allow)" if trust is None or trust >= 60 else "var(--monitor)"
        trust_meter = (
            '<div class="zt-meter"><div><span>Trust</span><b>not recorded</b></div></div>'
            if trust is None
            else _meter("Trust", trust if trust >= 60 else f"{trust}, low", trust, trust_colour)
        )
        risk_colour = "var(--block)" if risk >= 75 else "var(--stepup)" if risk >= 45 else "var(--monitor)"
        counts = "".join(
            f'<span><b style="--c: var(--{VERDICT_CLASS[d]})">{n:,}</b>{esc(d.lower().replace("_", "-"))}</span>'
            for d, n in g["decisions"].items()
            if d in VERDICT_CLASS
        )
        tiles.append(
            f'<div class="paper zt-agent"><h3>{esc(agent)}</h3>{trust_meter}'
            f"{_meter('Peak risk', f'{risk:g}', min(risk, 100), risk_colour)}"
            f'<div class="zt-counts">{counts}</div></div>'
        )
    return f'<div class="zt zt-agents">{"".join(tiles)}</div>'


def _meter(label: str, shown, percent: float, colour: str) -> str:
    width = max(0.0, min(float(percent), 100.0))
    return (
        f'<div class="zt-meter"><div><span>{esc(label)}</span><b>{esc(shown)}</b></div>'
        f'<div class="track"><div class="fill" style="--c: {colour}; width: {width:.1f}%"></div></div></div>'
    )


def feed_line(r: dict) -> str:
    """One call in the night terminal: time, agent, tool and reason, verdict."""
    return (
        f'<div class="log-line"><span class="t">{esc(_clock(r.get("ts")))}</span>'
        f'<span class="agent">{esc(r.get("agent"))}</span>'
        f'<span class="why" title="{esc(r.get("reason"))}"><b>{esc(r.get("tool"))}</b> {esc(_short_reason(r))}</span>'
        f'<span class="verdict v-{_vclass(r.get("decision"))}">{esc(r.get("decision"))}</span></div>'
    )


def _short_reason(r: dict) -> str:
    """The reason line without what the row already shows: the verdict, the tool name, the [risk; rule ids] tail."""
    reason = str(r.get("reason") or "")
    decision, tool = str(r.get("decision") or ""), str(r.get("tool") or "")
    if decision and reason.startswith(decision + ": "):
        reason = reason[len(decision) + 2 :]
    if reason.endswith("]") and " [" in reason:
        reason = reason[: reason.rindex(" [")]
    if tool and reason.startswith(tool + " "):
        reason = reason[len(tool) + 1 :]
    return reason


def terminal(lines: list[dict], note: str) -> str:
    body = "".join(feed_line(r) for r in lines) or '<p class="why">Waiting for the first tool call.</p>'
    return (
        f'<div class="zt zt-term"><div class="zt-term-bar"><i></i><i></i><i></i><span>{esc(note)}</span></div>'
        f'<div class="zt-term-body">{body}</div></div>'
    )


def blocked_card(card: dict) -> str:
    """A stopped call as an evidence card: stamp, who and what, why, the rules and signals, what to do instead."""
    risk = card.get("risk")
    stamp_note = f"risk {risk:g}" if isinstance(risk, int | float) else "not scored"
    signals = "".join(
        f"<li>{esc(s.get('detail'))} <span class='mono'>{esc(s.get('id'))} {esc(_score(s.get('score')))}</span></li>"
        for s in card.get("signals") or []
    )
    listed = ", ".join(str(rule) for rule in card.get("rules") or [])
    rules = f'<p class="mono rules">{esc(listed)}</p>' if listed else ""
    instead = f'<div class="instead"><b>Instead</b>{esc(card["remediation"])}</div>' if card.get("remediation") else ""
    args = esc(json.dumps(card.get("args") or {}, indent=2, ensure_ascii=False))
    return (
        '<article class="paper zt-card"><div class="top">'
        f'<div class="who"><b>{esc(card.get("agent"))}</b> called <b>{esc(card.get("tool"))}</b><br>'
        f'<span class="mono">{esc(_clock(card.get("ts")))} · run {esc((card.get("run_id") or "-")[:8])}</span></div>'
        f'<span class="stamp" style="--c: var(--block)" title="{esc(stamp_note)}">BLOCK</span></div>'
        f"<h4>{esc(card.get('summary'))}</h4>"
        f"{'<ul>' + signals + '</ul>' if signals else ''}{rules}{instead}"
        f"<details><summary>Arguments it sent</summary><pre>{args}</pre></details></article>"
    )


def _score(value) -> str:
    return f"{value:.2f}" if isinstance(value, float) else str(value)


def cards(items: list[dict]) -> str:
    if not items:
        return '<p class="zt zt-empty">Nothing stopped so far.</p>'
    return f'<div class="zt zt-cards">{"".join(blocked_card(c) for c in items)}</div>'


def reloads(entries: list[dict]) -> str:
    if not entries:
        return '<p class="zt zt-empty">No policy edits since this log began.</p>'
    rows = "".join(
        f'<li><span class="mono">{esc(_clock(e["ts"]))}</span>'
        f'<span class="stamp" style="--c: var(--{"allow" if e["applied"] else "block"}); rotate: 0deg">'
        f"{'APPLIED' if e['applied'] else 'REJECTED'}</span>"
        f"<span>{'Policy v' + esc(e['version']) + ' in force' if e['version'] is not None else 'No policy in force'}"
        f"{('. ' + esc(e['error'])) if e['error'] else ''}</span></li>"
        for e in entries
    )
    return f'<ul class="zt zt-reloads">{rows}</ul>'
