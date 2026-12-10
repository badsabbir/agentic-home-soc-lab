// SOC Console - Overview page (step 3).
// Everything is drawn with textContent and real SVG nodes, never innerHTML, so nothing coming back
// from a log line can turn into code inside the dashboard.
(function () {
  "use strict";
  var NS = "http://www.w3.org/2000/svg";
  var COLOR = { ok: "#2ea043", fail: "#da3633", unknown: "#6e7681" };
  var ACCENT = "#2ee6c5", DIM = "#19786c";

  function el(tag, cls, text) {
    var n = document.createElement(tag);
    if (cls) { n.className = cls; }
    if (text !== undefined && text !== null) { n.textContent = String(text); }
    return n;
  }
  function s(tag, attrs, text) {
    var n = document.createElementNS(NS, tag);
    Object.keys(attrs || {}).forEach(function (k) { n.setAttribute(k, attrs[k]); });
    if (text !== undefined) { n.textContent = String(text); }
    return n;
  }
  function box(id, viewBox) {
    var host = document.getElementById(id);
    while (host.firstChild) { host.removeChild(host.firstChild); }
    var sheet = s("svg", { viewBox: viewBox, preserveAspectRatio: "none" });
    host.appendChild(sheet);
    return sheet;
  }
  function clear(node) { while (node.firstChild) { node.removeChild(node.firstChild); } }
  function group(n) { return String(n).replace(/\B(?=(\d{3})+(?!\d))/g, " "); }
  function short(n) {
    if (n >= 1000000) { return (n / 1000000).toFixed(1) + "M"; }
    if (n >= 1000) { return (n / 1000).toFixed(1) + "K"; }
    return String(n);
  }

  // ---------------------------------------------------------------- lab map
  // The machines come from lab.json (via /api/lab): change a name or IP there, never here.
  var NODES = [], LINKS = [], labProblem = null, selectedId = null;

  function worstState(names, byName) {
    var state = "ok", seen = false;
    names.forEach(function (n) {
      var check = byName[n];
      if (!check) { return; }
      seen = true;
      if (check.state === "fail") { state = "fail"; }
      else if (check.state === "unknown" && state !== "fail") { state = "unknown"; }
    });
    return seen ? state : "none";
  }

  // Isolation, as the Discord bot last recorded it (from /api/isolation). null = not known yet.
  var ISO = { isolated: { colour: COLOR.fail, word: "ISOLATED" },
              isolating: { colour: "#d29922", word: "ISOLATING…" },
              failed: { colour: "#d29922", word: "ISOLATE FAILED" } };
  var isoHosts = null, isoProblem = null, lastChecks = null;

  function isoFor(node) {
    return isoHosts ? isoHosts[(node.logs_as || node.name).toLowerCase()] || null : null;
  }

  function drawIsolation(sheet, node) {
    var item = isoFor(node);
    var look = item ? ISO[item.state] : null;
    if (!look) { return; }                       // released, dismissed or never touched: nothing to show
    var mark = s("g", {});
    mark.appendChild(s("title", {}, node.name + ": " + item.state + " by " + (item.by || "?") + " at "
      + (item.at || "?") + " (IRIS alert " + item.iris_id + "). Last decision recorded by the bot, "
      + "not a live reading of the host."));
    mark.appendChild(s("circle", { cx: node.x, cy: node.y, r: 27, fill: "none", stroke: look.colour,
                                   "stroke-width": "2", "stroke-dasharray": "4 3" }));
    mark.appendChild(s("rect", { x: node.x - 40, y: node.y - 47, width: 80, height: 15, rx: 4,
                                 fill: look.colour }));
    mark.appendChild(s("text", { x: node.x, y: node.y - 36.5, "text-anchor": "middle", fill: "#ffffff",
                                 "font-size": "8.5", "font-weight": "700", "letter-spacing": ".6" },
                       look.word));
    sheet.appendChild(mark);
  }

  function openCard(node, target) {
    selectedId = node.id;
    // open first (while the clicked circle still exists), then redraw: the redraw hands the card
    // the new circle through follow(), so it stays next to the right machine
    if (window.SocMachineCard) {
      window.SocMachineCard.open(node, target, function () { selectedId = null; drawMap(lastChecks); });
    }
    drawMap(lastChecks);
  }

  function drawMap(checks) {
    lastChecks = checks;
    var sheet = box("map", "0 0 780 260");
    sheet.setAttribute("preserveAspectRatio", "xMidYMid meet");
    if (!NODES.length) {
      sheet.appendChild(s("text", { x: 390, y: 130, "text-anchor": "middle", class: "node-sub" },
                          labProblem ? "could not load the lab: " + labProblem : "loading the lab…"));
      return;
    }
    var byName = {};
    (checks || []).forEach(function (c) { byName[c.name] = c; });

    // Work out every node's state first: a link may only pulse when BOTH ends are known good.
    var states = {};
    NODES.forEach(function (node) { states[node.id] = worstState(node.checks, byName); });
    var at = {};
    NODES.forEach(function (node) { at[node.id] = node; });

    LINKS.forEach(function (pair) {
      var a = at[pair[0]], b = at[pair[1]];
      var left = states[pair[0]], right = states[pair[1]];
      var broken = left === "fail" || right === "fail";
      var flowing = left === "ok" && right === "ok";
      sheet.appendChild(s("line", { x1: a.x, y1: a.y, x2: b.x, y2: b.y,
                                    stroke: broken ? COLOR.fail : "#1d3330",
                                    "stroke-width": broken ? "1.8" : "1.4",
                                    "stroke-dasharray": broken ? "6 5" : "none",
                                    opacity: broken ? ".75" : "1" }));
      if (!flowing) { return; }           // no movement unless both ends really answered
      var flow = s("line", { x1: a.x, y1: a.y, x2: b.x, y2: b.y, stroke: ACCENT,
                             "stroke-width": "1.6", "stroke-dasharray": "5 26", opacity: ".75" });
      flow.appendChild(s("animate", { attributeName: "stroke-dashoffset", from: "62", to: "0",
                                      dur: "2.4s", repeatCount: "indefinite" }));
      sheet.appendChild(flow);
    });

    NODES.forEach(function (node) {
      var state = states[node.id];
      var colour = state === "none" ? "#395c57" : COLOR[state];
      node.state = state;
      // One clickable group per machine: mouse click, or Tab + Enter from the keyboard.
      var g = s("g", { class: "node-hit" + (selectedId === node.id ? " picked" : ""), tabindex: "0",
                       role: "button", "aria-label": node.name + " - show details" });
      g.appendChild(s("title", {}, node.name + " (" + node.ip + ") - click for details"));
      if (selectedId === node.id) {
        g.appendChild(s("circle", { cx: node.x, cy: node.y, r: 34, fill: "none", stroke: ACCENT,
                                    "stroke-width": "1.5", opacity: ".9" }));
      }
      g.appendChild(s("circle", { cx: node.x, cy: node.y, r: 30, fill: colour, opacity: ".10" }));
      var ring = s("circle", { cx: node.x, cy: node.y, r: 21, fill: "#0a1a19",
                               stroke: colour, "stroke-width": "2" });
      g.appendChild(ring);
      g.appendChild(s("circle", { cx: node.x, cy: node.y, r: 5, fill: colour }));
      g.appendChild(s("text", { x: node.x, y: node.y + 42, "text-anchor": "middle",
                                class: "node-label" }, node.name));
      g.appendChild(s("text", { x: node.x, y: node.y + 55, "text-anchor": "middle",
                                class: "node-sub" }, node.sub));
      g.addEventListener("click", function (event) { event.stopPropagation(); openCard(node, ring); });
      g.addEventListener("keydown", function (event) {
        if (event.key === "Enter" || event.key === " ") { event.preventDefault(); openCard(node, ring); }
      });
      sheet.appendChild(g);
      drawIsolation(sheet, node);
      if (selectedId === node.id && window.SocMachineCard) { window.SocMachineCard.follow(ring); }
    });
    if (isoProblem) {                            // unknown is not "not isolated": say it out loud
      sheet.appendChild(s("text", { x: 390, y: 252, "text-anchor": "middle", class: "node-sub" },
                          "isolation state unknown: " + isoProblem));
    }
  }

  function loadLab() {
    fetch("/api/lab", { cache: "no-store" })
      .then(function (reply) {
        if (reply.status === 401) { window.location = "/login"; return null; }
        return reply.ok ? reply.json() : null;
      })
      .then(function (data) {
        if (!data || !data.machines) { labProblem = "no answer from /api/lab"; drawMap(lastChecks); return; }
        NODES = data.machines.map(function (m) {
          return { id: m.id, name: m.name, ip: m.ip, role: m.role, os: m.os, logs_as: m.logs_as,
                   checks: m.checks, x: m.map.x, y: m.map.y, sub: m.map.sub };
        });
        LINKS = data.links;
        labProblem = null;
        drawMap(lastChecks);
      })
      .catch(function () { labProblem = "the console did not answer"; drawMap(lastChecks); });
  }

  // ---------------------------------------------------------------- panels
  function drawTiles(data) {
    var host = document.getElementById("ov-tiles");
    clear(host);
    function tile(key, value, extra, accent) {
      var card = el("div", "card tile");
      card.appendChild(el("div", "k", key));
      card.appendChild(el("div", "v" + (accent ? " accent" : ""), value));
      if (extra) { card.appendChild(extra); }
      return card;
    }
    var t = data.totals;
    var change = el("div", "d");
    if (data.change_pct === null || data.change_pct === undefined) {
      change.textContent = "no earlier day yet";
    } else {
      change.appendChild(el("span", data.change_pct >= 0 ? "up" : "down",
        (data.change_pct >= 0 ? "↑ +" : "↓ ") + data.change_pct + "%"));
      change.appendChild(document.createTextNode(" vs the 24 h before"));
    }
    host.appendChild(tile("Events, 24 h", t ? group(t.all) : "—", change, true));
    host.appendChild(tile("Sysmon", t ? group(t.sysmon) : "—"));
    host.appendChild(tile("Windows log", t ? group(t.wineventlog) : "—"));
    host.appendChild(tile("Hosts reporting", data.top_hosts ? data.top_hosts.length : "—",
                          el("div", "d", "sending logs in 24 h")));
  }

  function drawGauge(now, peak) {
    var sheet = box("ov-gauge", "0 0 200 120");
    sheet.setAttribute("preserveAspectRatio", "xMidYMid meet");
    var arc = "M20,102 A80,80 0 0 1 180,102", length = 251;
    sheet.appendChild(s("path", { d: arc, fill: "none", stroke: "#15302c", "stroke-width": "12",
                                  "stroke-linecap": "round" }));
    if (now !== null && now !== undefined) {
      var part = Math.max(0.02, Math.min(1, peak ? now / peak : 0));
      sheet.appendChild(s("path", { d: arc, fill: "none", stroke: ACCENT, "stroke-width": "12",
                                    "stroke-linecap": "round",
                                    "stroke-dasharray": (length * part) + " " + length }));
    }
    sheet.appendChild(s("text", { x: 100, y: 92, "text-anchor": "middle", class: "big" },
                        now === null || now === undefined ? "—" : group(now)));
    sheet.appendChild(s("text", { x: 100, y: 112, "text-anchor": "middle", class: "cap" },
                        "events per minute now" + (peak ? "  ·  peak " + group(peak) : "")));
  }

  function stacked(id, hours, viewBox, height) {
    var sheet = box(id, viewBox);
    if (!hours || !hours.length) { return; }
    var width = parseFloat(viewBox.split(" ")[2]);
    var highest = Math.max.apply(null, hours.map(function (h) { return h.total; })) || 1;
    var slot = width / hours.length, barWidth = Math.max(2, slot - 2);
    hours.forEach(function (hour, i) {
      var x = i * slot + 1;
      var full = Math.round((hour.total / highest) * (height - 4));
      var win = Math.round((hour.wineventlog / highest) * (height - 4));
      if (full - win > 0) {
        sheet.appendChild(s("rect", { x: x, y: height - full, width: barWidth,
                                      height: full - win, fill: ACCENT }));
      }
      if (win > 0) {
        sheet.appendChild(s("rect", { x: x, y: height - win, width: barWidth, height: win, fill: DIM }));
      }
    });
  }

  function drawVolume(data) {
    var head = document.getElementById("ov-volume");
    clear(head);
    var total = data.totals ? data.totals.all : null;
    head.appendChild(el("b", null, total === null ? "—" : group(total)));
    head.appendChild(el("span", null, "events"));
    stacked("ov-trend", data.per_hour, "0 0 300 78", 78);
    var hours = data.per_hour || [];
    document.getElementById("spark-from").textContent = hours.length ? hours[0].hour : "";
    document.getElementById("spark-to").textContent = hours.length ? hours[hours.length - 1].hour : "";
    stacked("spark", hours, "0 0 240 58", 58);
  }

  function drawMix(mix) {
    var host = document.getElementById("ov-mix");
    clear(host);
    if (!mix) {
      host.appendChild(el("div", null, "—"));
      return;
    }
    mix.forEach(function (part) {
      var cell = el("div");
      cell.appendChild(el("span", "k", part.label));
      cell.appendChild(el("span", "v", short(part.count)));
      host.appendChild(cell);
    });
  }

  function drawBars(id, rows, nameOf, emptyText) {
    var list = document.getElementById(id);
    clear(list);
    if (!rows || !rows.length) { list.appendChild(el("li", "empty", emptyText)); return; }
    var highest = Math.max.apply(null, rows.map(function (r) { return r.count; })) || 1;
    rows.slice(0, 5).forEach(function (row) {
      var item = el("li");
      var line = el("div", "line");
      line.appendChild(el("span", null, nameOf(row)));
      line.appendChild(el("span", "n", group(row.count)));
      var track = el("div", "track"), fill = el("div", "fill");
      fill.style.width = Math.max(2, Math.round((row.count / highest) * 100)) + "%";
      track.appendChild(fill);
      item.appendChild(line);
      item.appendChild(track);
      list.appendChild(item);
    });
  }

  function drawLoad(points) {
    var head = document.getElementById("ov-load-head");
    clear(head);
    var sheet = box("load-chart", "0 0 600 170");
    if (!points || !points.length) {
      head.appendChild(el("span", null, "the per-minute search did not answer"));
      return;
    }
    var counts = points.map(function (p) { return p.count; });
    var highest = Math.max.apply(null, counts) || 1;
    var average = Math.round(counts.reduce(function (a, b) { return a + b; }, 0) / counts.length);
    head.appendChild(el("b", null, group(counts[counts.length - 1])));
    head.appendChild(el("span", null, "events in the last minute"));
    head.appendChild(el("b", null, group(average)));
    head.appendChild(el("span", null, "average per minute"));

    var W = 600, H = 170, floor = H - 18, ceiling = 14;
    [0, 0.5, 1].forEach(function (part) {
      var y = floor - part * (floor - ceiling);
      sheet.appendChild(s("line", { x1: 0, y1: y, x2: W, y2: y, stroke: "#15302c",
                                    "stroke-dasharray": "3 5" }));
    });
    var step = W / Math.max(1, points.length - 1);
    var line = points.map(function (p, i) {
      return (i ? "L" : "M") + (i * step).toFixed(1) + "," +
        (floor - (p.count / highest) * (floor - ceiling)).toFixed(1);
    }).join(" ");
    sheet.appendChild(s("path", { d: line + " L" + W + "," + floor + " L0," + floor + " Z",
                                  fill: ACCENT, opacity: ".10" }));
    sheet.appendChild(s("path", { d: line, fill: "none", stroke: ACCENT, "stroke-width": "2",
                                  "stroke-linejoin": "round" }));
    var lastX = (points.length - 1) * step;
    var lastY = floor - (counts[counts.length - 1] / highest) * (floor - ceiling);
    sheet.appendChild(s("circle", { cx: lastX, cy: lastY, r: 4, fill: ACCENT }));
    points.forEach(function (p, i) {
      if (i % 10 === 0) {
        sheet.appendChild(s("text", { x: Math.min(i * step, W - 26), y: H - 2,
                                      fill: "#7e9a96", "font-size": "10" }, p.at));
      }
    });
  }

  function drawRecent(events) {
    var body = document.getElementById("ov-recent-body");
    clear(body);
    if (!events || !events.length) {
      var row = el("tr"), cell = el("td", "empty", "No Sysmon events in the last hour.");
      cell.setAttribute("colspan", "4");
      row.appendChild(cell);
      body.appendChild(row);
      return;
    }
    events.forEach(function (event) {
      var row = el("tr");
      row.appendChild(el("td", null, event.time));
      row.appendChild(el("td", null, event.host));
      row.appendChild(el("td", "code", event.label + " (" + event.code + ")"));
      row.appendChild(el("td", "path", event.detail || "—"));
      body.appendChild(row);
    });
  }

  function drawProblems(problems) {
    var host = document.getElementById("ov-problems");
    clear(host);
    if (!problems || !problems.length) { host.style.display = "none"; return; }
    host.style.display = "block";
    host.appendChild(el("strong", null,
      "Some panels could not be filled - showing nothing rather than a wrong number:"));
    var list = el("ul");
    problems.forEach(function (p) { list.appendChild(el("li", null, p)); });
    host.appendChild(list);
  }

  // ---------------------------------------------------------------- loading
  function load(force) {
    var stamp = document.getElementById("ov-generated");
    stamp.textContent = "loading...";
    fetch("/api/overview" + (force ? "?refresh=true" : ""), { cache: "no-store" })
      .then(function (reply) {
        if (reply.status === 401) { window.location = "/login"; return null; }
        if (!reply.ok) { throw new Error("HTTP " + reply.status); }
        return reply.json();
      })
      .then(function (data) {
        if (!data) { return; }
        stamp.textContent = "data from " + data.generated_at;
        drawProblems(data.problems);
        drawTiles(data);
        drawGauge(data.rate_now, data.rate_peak);
        drawVolume(data);
        drawMix(data.event_mix);
        drawBars("ov-codes", data.top_codes,
                 function (r) { return r.label + " (" + r.code + ")"; }, "No Sysmon events in 24 h.");
        drawBars("ov-hosts", data.top_hosts, function (r) { return r.host; }, "No host sent logs.");
        drawLoad(data.per_minute);
        drawRecent(data.recent);
      })
      .catch(function (problem) {
        stamp.textContent = "could not load the Overview (" + problem.message + ")";
      });
  }

  function drawTriage(counts, problem) {
    var host = document.getElementById("ov-triage");
    clear(host);
    if (!counts) {
      var cell = el("div");
      cell.appendChild(el("span", "k", "Alert triage"));
      cell.appendChild(el("span", "v", "\u2014"));
      host.appendChild(cell);
      var why = el("div");
      why.appendChild(el("span", "k", problem ? "could not read" : "no data"));
      why.appendChild(el("span", "v", "?"));
      host.appendChild(why);
      return;
    }
    [["Alerts, 24 h", counts.today], ["AI says escalate", counts.escalate],
     ["Waiting", counts.waiting + counts.running], ["Sent to IRIS", counts.in_iris]
    ].forEach(function (pair) {
      var cell = el("div");
      cell.appendChild(el("span", "k", pair[0]));
      cell.appendChild(el("span", "v", short(pair[1])));
      host.appendChild(cell);
    });
  }

  function loadTriage() {
    fetch("/api/alerts", { cache: "no-store" })
      .then(function (reply) { return reply.ok ? reply.json() : null; })
      .then(function (data) { drawTriage(data && data.counts, data && data.problem); })
      .catch(function () { drawTriage(null, "the console did not answer"); });
  }

  function loadMap() {
    fetch("/api/status", { cache: "no-store" })
      .then(function (reply) { return reply.ok ? reply.json() : null; })
      .then(function (data) { drawMap(data ? data.checks : null); })
      .catch(function () { drawMap(null); });
  }

  function loadIsolation(force) {
    fetch("/api/isolation" + (force ? "?refresh=true" : ""), { cache: "no-store" })
      .then(function (reply) { return reply.ok ? reply.json() : null; })
      .then(function (data) {
        isoHosts = data && data.hosts ? data.hosts : null;
        isoProblem = !data ? "the console did not answer" : (data.problem || null);
        drawMap(lastChecks);
      })
      .catch(function () { isoHosts = null; isoProblem = "the console did not answer"; drawMap(lastChecks); });
  }

  drawMap(null);                       // "loading the lab...", then the machines from lab.json
  loadLab();
  loadMap();
  loadIsolation(false);
  loadTriage();
  load(false);
  document.getElementById("check-now").addEventListener("click", function () { load(true); loadMap(); loadTriage(); loadIsolation(true); });
  setInterval(function () { load(false); }, 60000);
  setInterval(loadMap, 30000);
  setInterval(function () { loadIsolation(false); }, 60000);
  setInterval(loadTriage, 30000);
}());
