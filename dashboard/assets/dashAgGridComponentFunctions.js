// Table cell renderers for the SOC dashboard (dashboard/app.py). Plain React elements with text children, so
// values from the audit log are always shown as text, never as HTML.
var dagcomponentfuncs = (window.dashAgGridComponentFunctions = window.dashAgGridComponentFunctions || {});

// A decision as a coloured pill in plain words (the broker's own term on hover): ALLOW green "Allowed", MONITOR amber
// "Flagged", STEP_UP violet "Sent to a human", BLOCK red "Blocked".
dagcomponentfuncs.DecisionBadge = function (props) {
  var words = { ALLOW: "Allowed", MONITOR: "Flagged", STEP_UP: "Sent to a human", BLOCK: "Blocked" };
  // [background, text] for the dark theme: a soft tint of each colour, lighter text
  var colours = {
    ALLOW: ["rgba(32, 201, 151, 0.15)", "#63e6be"],
    MONITOR: ["rgba(250, 176, 5, 0.15)", "#ffd43b"],
    STEP_UP: ["rgba(132, 94, 247, 0.18)", "#b197fc"],
    BLOCK: ["rgba(250, 82, 82, 0.16)", "#ff8787"],
  };
  var pair = colours[props.value] || ["rgba(134, 142, 150, 0.15)", "#ced4da"];
  return React.createElement(
    "span",
    {
      title: "Broker decision: " + String(props.value),
      style: {
        background: pair[0], color: pair[1], padding: "2px 10px", borderRadius: "999px",
        fontSize: "12px", fontWeight: 600, letterSpacing: "0.01em",
      },
    },
    words[props.value] || String(props.value)
  );
};

// A 0-100 risk score as a thin bar with the number; red from 75, violet from 45, amber from 20 (the policy bands).
dagcomponentfuncs.RiskBar = function (props) {
  if (props.value === null || props.value === undefined) {
    return React.createElement("span", { style: { color: "#666d7a" } }, "-");
  }
  var v = Math.max(0, Math.min(100, Number(props.value)));
  var colour = v >= 75 ? "#fa5252" : v >= 45 ? "#845ef7" : v >= 20 ? "#fab005" : "#20c997";
  return React.createElement(
    "div",
    { style: { display: "flex", alignItems: "center", gap: "8px", height: "100%" } },
    React.createElement(
      "div",
      { style: { flex: 1, height: "6px", borderRadius: "999px", background: "#2c3039", overflow: "hidden" } },
      React.createElement("div", { style: { width: v + "%", height: "100%", background: colour } })
    ),
    React.createElement("span", { style: { minWidth: "28px", textAlign: "right", fontVariantNumeric: "tabular-nums" } },
      Math.round(v))
  );
};
