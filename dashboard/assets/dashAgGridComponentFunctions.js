// Table cell renderers for the SOC dashboard (dashboard/app.py). Plain React elements with text children, so
// values from the audit log are always shown as text, never as HTML.
var dagcomponentfuncs = (window.dashAgGridComponentFunctions = window.dashAgGridComponentFunctions || {});

// A decision as a coloured pill in plain words (the broker's own term on hover): ALLOW green "Allowed", MONITOR amber
// "Flagged", STEP_UP violet "Sent to a human", BLOCK red "Blocked".
dagcomponentfuncs.DecisionBadge = function (props) {
  var words = { ALLOW: "Allowed", MONITOR: "Flagged", STEP_UP: "Sent to a human", BLOCK: "Blocked" };
  var colours = {
    ALLOW: ["#e6fcf5", "#087f5b"],
    MONITOR: ["#fff9db", "#a35c00"],
    STEP_UP: ["#f3f0ff", "#5f3dc4"],
    BLOCK: ["#fff5f5", "#c92a2a"],
  };
  var pair = colours[props.value] || ["#f1f3f5", "#495057"];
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
    return React.createElement("span", { style: { color: "#adb5bd" } }, "-");
  }
  var v = Math.max(0, Math.min(100, Number(props.value)));
  var colour = v >= 75 ? "#fa5252" : v >= 45 ? "#845ef7" : v >= 20 ? "#fab005" : "#20c997";
  return React.createElement(
    "div",
    { style: { display: "flex", alignItems: "center", gap: "8px", height: "100%" } },
    React.createElement(
      "div",
      { style: { flex: 1, height: "6px", borderRadius: "999px", background: "#f1f3f5", overflow: "hidden" } },
      React.createElement("div", { style: { width: v + "%", height: "100%", background: colour } })
    ),
    React.createElement("span", { style: { minWidth: "28px", textAlign: "right", fontVariantNumeric: "tabular-nums" } },
      Math.round(v))
  );
};
