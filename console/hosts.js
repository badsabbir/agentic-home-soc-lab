// SOC Console - Hosts page: every lab machine in one table (the "asset list" of the lab).
// Same live data as the cards on the map (/api/hosts = /api/machine for all machines at once).
// Click a row to open that machine's 3D card. Written with textContent only, never innerHTML.
(function () {
  "use strict";
  var COLOUR = { ok: "ok", fail: "bad", unknown: "unk", none: "unk", off: "unk", alert: "bad",
                 moved: "warn", isolated: "bad", isolating: "warn", failed: "warn", released: "ok" };
  var shown = null;

  function el(tag, cls, text) {
    var n = document.createElement(tag);
    if (cls) { n.className = cls; }
    if (text !== undefined && text !== null) { n.textContent = String(text); }
    return n;
  }
  function clear(node) { while (node.firstChild) { node.removeChild(node.firstChild); } }
  function tag(state, text) { return el("span", "htag htag-" + (COLOUR[state] || "unk"), text); }
  function worst(checks) {
    var state = "ok";
    (checks || []).forEach(function (c) {
      if (c.state === "fail") { state = "fail"; }
      else if (c.state !== "ok" && state !== "fail") { state = "unknown"; }
    });
    return (checks && checks.length) ? state : "none";
  }

  function drawTiles(data) {
    var host = document.getElementById("h-tiles");
    clear(host);
    var c = data.counts;
    function tile(key, value, note, cls) {
      var card = el("div", "card tile");
      card.appendChild(el("div", "k", key));
      card.appendChild(el("div", "v " + (cls || ""), value));
      if (note) { card.appendChild(el("div", "d", note)); }
      return card;
    }
    host.appendChild(tile("Machines answering", c.answering + " / " + c.total, "a knock on port 22",
                          c.answering === c.total ? "accent" : "red"));
    host.appendChild(tile("Network cards matching", c.card_ok + " / " + c.total, "compared with lab.json",
                          c.card_ok === c.total ? "accent" : ""));
    host.appendChild(tile("Card warnings", c.card_alert, c.card_alert ? "different card or IP moved - look below"
                          : "nothing pretending to be a lab machine", c.card_alert ? "red" : ""));
    host.appendChild(tile("Isolated now", c.isolated, "the bot's last decision", c.isolated ? "red" : ""));
  }

  function nodeFor(m) {
    return { id: m.id, name: m.name, role: m.role, ip: m.ip, os: m.os, state: worst(m.checks) };
  }

  function drawTable(data) {
    var body = document.getElementById("h-body");
    clear(body);
    document.getElementById("h-note").textContent = "checked at " + data.read_at.slice(11);
    data.machines.forEach(function (m) {
      var row = el("tr", "hrow");
      row.tabIndex = 0;
      var who = el("td");
      who.appendChild(el("div", "hname", m.name));
      who.appendChild(el("div", "hrole", m.role + " · " + m.os));
      row.appendChild(who);
      row.appendChild(el("td", "code", m.ip));
      var ans = el("td");
      ans.appendChild(tag(m.answers ? "ok" : "fail", m.answers ? "yes" : "no"));
      row.appendChild(ans);

      var dog = m.watchdog || {};
      var words = { ok: "matches", alert: "DIFFERENT CARD", moved: "seen at " + (dog.elsewhere || "?"),
                    off: "not saved", unknown: "cannot check" };
      var card = el("td");
      card.appendChild(tag(dog.state, words[dog.state] || dog.state));
      if (dog.seen) { card.appendChild(el("div", "hmac", dog.seen)); }
      row.appendChild(card);

      var checks = el("td");
      (m.checks || []).forEach(function (c) {
        var line = el("div", "hcheck");
        line.appendChild(tag(c.state, c.name));
        line.title = c.detail;
        checks.appendChild(line);
      });
      if (!m.checks || !m.checks.length) { checks.appendChild(el("span", "muted", "—")); }
      row.appendChild(checks);

      var iso = m.isolation || {};
      var isoWords = { none: "no", released: "released", isolated: "ISOLATED", isolating: "isolating…",
                       failed: "failed", unknown: "unknown" };
      var isoCell = el("td");
      isoCell.appendChild(tag(iso.state === "none" ? "ok" : iso.state, isoWords[iso.state] || iso.state));
      if (iso.by) { isoCell.title = "by " + iso.by + " at " + iso.at + " - the bot's last decision"; }
      row.appendChild(isoCell);

      var logs = m.logs || {};
      var logCell = el("td");
      if (logs.state === "none") { logCell.appendChild(el("span", "muted", "sends none")); }
      else {
        logCell.appendChild(tag(logs.state, logs.state === "ok" ? logs.minutes_ago + " min ago"
                                : (logs.state === "fail" ? "silent" : "unknown")));
        logCell.title = logs.text || "";
      }
      row.appendChild(logCell);

      var al = m.last_alert || {};
      var alCell = el("td");
      if (al.state === "ok") {
        alCell.appendChild(el("div", null, al.name));
        alCell.appendChild(el("div", "hrole", al.when + " · " + (al.severity || "?") + " · "
                              + (al.decision || "not triaged")));
      } else { alCell.appendChild(el("span", "muted", al.state === "none" ? "none" : "unknown")); }
      row.appendChild(alCell);

      function open(event) {
        if (event) { event.stopPropagation(); }
        if (window.SocMachineCard) { window.SocMachineCard.open(nodeFor(m), who, null); }
      }
      row.addEventListener("click", open);
      row.addEventListener("keydown", function (event) {
        if (event.key === "Enter") { event.preventDefault(); open(event); }
      });
      body.appendChild(row);
    });
  }

  function load(force) {
    var problem = document.getElementById("h-problem");
    fetch("/api/hosts" + (force ? "?refresh=true" : ""), { cache: "no-store" })
      .then(function (reply) {
        if (reply.status === 401) { window.location = "/login"; return null; }
        if (!reply.ok) { throw new Error("HTTP " + reply.status); }
        return reply.json();
      })
      .then(function (data) {
        if (!data) { return; }
        shown = data;
        problem.style.display = "none";
        drawTiles(data);
        drawTable(data);
      })
      .catch(function (error) {
        problem.style.display = "block";
        problem.textContent = "Could not read the machines: " + error.message
          + (shown ? " (the table shows the last answer)" : "");
      });
  }

  load(false);
  document.getElementById("check-now").addEventListener("click", function () { load(true); });
  setInterval(function () { load(false); }, 30000);
}());
