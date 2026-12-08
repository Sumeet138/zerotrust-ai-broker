// Table cell renderers for the SOC dashboard (dashboard/app.py). Plain React elements with text children, so
// values from the audit log are always shown as text, never as HTML.
var dagcomponentfuncs = (window.dashAgGridComponentFunctions = window.dashAgGridComponentFunctions || {});

// A decision as a pill in plain words (the broker's own term on hover): "Allowed", "Flagged", "Sent to a human" in
// grey, "Blocked" in red.
dagcomponentfuncs.DecisionBadge = function (props) {
  var words = { ALLOW: "Allowed", MONITOR: "Flagged", STEP_UP: "Sent to a human", BLOCK: "Blocked" };
  // [background, text]: neutral grey for every decision, red only for BLOCK
  var neutral = ["rgba(134, 142, 150, 0.14)", "#b1b5bf"];
  var pair = props.value === "BLOCK" ? ["rgba(250, 82, 82, 0.16)", "#ff8787"] : neutral;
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

// A 0-100 risk score as a thin bar with the number; grey, red from 75 (the policy's block band).
dagcomponentfuncs.RiskBar = function (props) {
  if (props.value === null || props.value === undefined) {
    return React.createElement("span", { style: { color: "#666d7a" } }, "-");
  }
  var v = Math.max(0, Math.min(100, Number(props.value)));
  var colour = v >= 75 ? "#fa5252" : "#868e96"; // grey, red only in the block band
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
