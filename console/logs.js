// SOC Console - Live logs page (Phase 6).
// Asks the console for the newest events every 15 seconds. Never starts a second request while one is
// still running (the read-only Splunk account may only run 3 searches at a time). Rows that were not
// there last time light up for a moment. Everything is written with textContent only, so a command line
// in a log can never become code in the page.
(function () {
  "use strict";
  var EVERY = 15000;
  var busy = false, paused = false, timer = null, seen = {};

  function el(tag, cls, text) {
    var n = document.createElement(tag);
    if (cls) { n.className = cls; }
    if (text !== undefined && text !== null) { n.textContent = String(text); }
    return n;
  }
  function clear(node) { while (node.firstChild) { node.removeChild(node.firstChild); } }
  function $(id) { return document.getElementById(id); }
  function key(row) { return row.time + "|" + row.host + "|" + row.type + "|" + row.what; }

  function fillChoices(c) {
    var type = $("l-type"), host = $("l-host");
    c.types.forEach(function (pair) {
      if (pair[0] === "all") { return; }    // already in the page as the first choice
      var o = el("option", null, pair[1]); o.value = pair[0]; type.appendChild(o);
    });
    c.hosts.forEach(function (name) {
      var o = el("option", null, name); o.value = name; host.appendChild(o);
    });
  }

  function draw(answer, firstLoad) {
    var body = $("l-body");
    $("l-spl").textContent = answer.spl || "nothing was sent";
    clear(body);
    if (answer.problem) {
      var row = el("tr"), cell = el("td", "warn", answer.problem);
      cell.setAttribute("colspan", "5");
      row.appendChild(cell); body.appendChild(row);
      $("l-note").textContent = "";
      return;
    }
    var now = {}, fresh = 0;
    answer.rows.forEach(function (r) {
      var k = key(r), line = el("tr", "lg-" + r.index);
      now[k] = true;
      if (!firstLoad && !seen[k]) { line.className += " fresh"; fresh += 1; }
      line.appendChild(el("td", "nowrap", r.time));
      line.appendChild(el("td", null, r.host));
      line.appendChild(el("td", "nowrap", r.type));
      line.appendChild(el("td", null, r.user));
      line.appendChild(el("td", "path", r.what));
      body.appendChild(line);
    });
    seen = now;
    $("l-note").textContent = answer.count + " event(s), updated " + answer.ran_at +
      (fresh ? " - " + fresh + " new" : "") + (answer.count === 0 ? " - nothing in this window" : "");
  }

  function ask(firstLoad) {
    if (busy) { return; }                    // the last request is still running: skip this round
    busy = true;
    $("l-state").textContent = "asking Splunk...";
    var body = new FormData();
    [["type", "l-type"], ["host", "l-host"], ["user", "l-user"], ["range", "l-range"], ["limit", "l-limit"]]
      .forEach(function (p) { body.append(p[0], $(p[1]).value); });
    fetch("/api/logs", { method: "POST", body: body, cache: "no-store" })
      .then(function (reply) {
        if (reply.status === 401) { window.location = "/login"; return null; }
        if (!reply.ok) { throw new Error("HTTP " + reply.status); }
        return reply.json();
      })
      .then(function (answer) { if (answer) { draw(answer, firstLoad); } })
      .catch(function (fault) { draw({ problem: "The console did not answer (" + fault.message + ")" }); })
      .then(function () { busy = false; $("l-state").textContent = ""; });
  }

  function schedule() {
    if (timer) { clearInterval(timer); }
    timer = paused ? null : setInterval(function () {
      if (!document.hidden) { ask(false); }  // a hidden tab does not use up Splunk searches
    }, EVERY);
    $("l-live").textContent = paused ? "Paused" : "Live - every 15 s";
    $("l-live").className = paused ? "chip" : "chip live";
    $("l-pause").textContent = paused ? "Resume" : "Pause";
  }

  $("l-pause").addEventListener("click", function () { paused = !paused; schedule(); if (!paused) { ask(false); } });
  $("l-form").addEventListener("submit", function (e) { e.preventDefault(); seen = {}; ask(true); });
  ["l-type", "l-host", "l-range", "l-limit"].forEach(function (id) {
    $(id).addEventListener("change", function () { seen = {}; ask(true); });
  });

  fetch("/api/logs/choices", { cache: "no-store" })
    .then(function (reply) {
      if (reply.status === 401) { window.location = "/login"; return null; }
      return reply.ok ? reply.json() : null;
    })
    .then(function (c) { if (c) { fillChoices(c); } })
    .catch(function () { /* the page still works: Everything, all hosts */ })
    .then(function () { ask(true); schedule(); });
}());
