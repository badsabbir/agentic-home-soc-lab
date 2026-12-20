// SOC Console - Detection health page (2026-12-20).
// One row per Splunk alarm, worst first. Asks /api/detections every 2 minutes (the console keeps the
// answer for 2 minutes, shared with the status bar's Detections light). textContent only.
(function () {
  "use strict";
  var LABEL = { silent: "Silent", "no-host": "No host", ok: "Healthy", retired: "Retired" };
  function el(tag, cls, text) {
    var n = document.createElement(tag);
    if (cls) { n.className = cls; }
    if (text !== undefined && text !== null) { n.textContent = String(text); }
    return n;
  }
  function $(id) { return document.getElementById(id); }
  function clear(node) { while (node.firstChild) { node.removeChild(node.firstChild); } }

  function tile(count, label, cls) {
    var t = el("div", "d-tile " + cls);
    t.appendChild(el("b", null, count));
    t.appendChild(el("span", null, label));
    return t;
  }

  function draw(data) {
    var body = $("d-body"), tiles = $("d-tiles");
    clear(body); clear(tiles);
    if (data.problem) {
      var r = el("tr"), c = el("td", "warn", "Cannot tell - " + data.problem + ". Nothing is shown as healthy until Splunk answers.");
      c.setAttribute("colspan", "6"); r.appendChild(c); body.appendChild(r);
      $("d-note").textContent = "checked " + (data.checked_at || "");
      return;
    }
    var counts = { silent: 0, "no-host": 0, ok: 0, retired: 0 };
    data.rows.forEach(function (row) {
      counts[row.state] = (counts[row.state] || 0) + 1;
      var line = el("tr", "d-" + row.state);
      line.appendChild(el("td", null, row.name));
      var stateCell = el("td");
      stateCell.appendChild(el("span", "d-pill d-" + row.state, LABEL[row.state] || row.state));
      line.appendChild(stateCell);
      line.appendChild(el("td", "path", row.why));
      line.appendChild(el("td", "nowrap", (row.last_run || "none in 24 h") + (row.last_status && row.last_status !== "success" ? " (" + row.last_status + ")" : "")));
      line.appendChild(el("td", "nowrap", row.runs_24h + " / " + row.fired_24h + " / " + row.held_back_24h));
      line.appendChild(el("td", "nowrap", row.last_card ? row.last_card + " on " + row.last_card_host : "none yet"));
      body.appendChild(line);
    });
    tiles.appendChild(tile(counts.silent, "silent", "d-silent"));
    tiles.appendChild(tile(counts["no-host"], "no host", "d-no-host"));
    tiles.appendChild(tile(counts.ok, "healthy", "d-ok"));
    tiles.appendChild(tile(counts.retired, "retired", "d-retired"));
    $("d-note").textContent = data.rows.length + " alarm(s), checked " + data.checked_at +
      (data.cards_problem ? " - last cards unknown (" + data.cards_problem + ")" : "");
  }

  function load() {
    fetch("/api/detections", { cache: "no-store" })
      .then(function (reply) {
        if (reply.status === 401) { window.location = "/login"; return null; }
        if (!reply.ok) { throw new Error("HTTP " + reply.status); }
        return reply.json();
      })
      .then(function (data) { if (data) { draw(data); } })
      .catch(function (fault) { draw({ problem: "the console did not answer (" + fault.message + ")", rows: [] }); });
  }
  load();
  setInterval(function () { if (!document.hidden) { load(); } }, 120000);
}());
