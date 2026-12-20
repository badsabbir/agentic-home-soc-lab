// SOC Console - Alerts page (step 4).
// Reads /api/alerts (a read-only view of the triage app's database) and /api/alerts/<stamp> for one
// full AI report. Built with textContent only: an alert name or a file path can never become code.
(function () {
  "use strict";
  var SEVERITY = { High: "sev-high", Medium: "sev-medium", Low: "sev-low" };
  var BOT = { isolated: "pill-isolated", released: "dec-close", dismissed: "pill-none",
              "isolation failed": "dec-escalate" };
  var shown = { alerts: null, counts: null, decisions: null, botProblem: null };
  var DECISION = { Escalate: "dec-escalate", "Need more data": "dec-more", Close: "dec-close" };

  function el(tag, cls, text) {
    var n = document.createElement(tag);
    if (cls) { n.className = cls; }
    if (text !== undefined && text !== null) { n.textContent = String(text); }
    return n;
  }
  function clear(node) { while (node.firstChild) { node.removeChild(node.firstChild); } }
  function badge(value, map) {
    if (!value) { return el("span", "pill pill-none", "—"); }
    return el("span", "pill " + (map[value] || "pill-none"), value);
  }

  function drawTiles(counts) {
    var host = document.getElementById("al-tiles");
    clear(host);
    if (!counts) { return; }
    function tile(key, value, note, cls) {
      var card = el("div", "card tile");
      card.appendChild(el("div", "k", key));
      card.appendChild(el("div", "v " + (cls || ""), value));
      if (note) { card.appendChild(el("div", "d", note)); }
      return card;
    }
    host.appendChild(tile("Alerts, 24 h", counts.today, counts.total + " since the lab started", "accent"));
    host.appendChild(tile("AI says escalate", counts.escalate,
                          counts.high + " rated High", counts.escalate ? "red" : ""));
    host.appendChild(tile("Needs more data", counts.more_data, counts.close + " closed by the AI"));
    host.appendChild(tile("Waiting to be triaged", counts.waiting + counts.running,
                          counts.failed + " failed"));
    if (shown.decisions !== null) {
      var bot = shown.counts || {};
      host.appendChild(tile("Isolated by the bot", bot.isolated || 0,
                            (bot.released || 0) + " released, " + (bot.failed || 0) + " failed",
                            bot.isolated ? "red" : ""));
    }
    host.appendChild(tile("Sent to IRIS", counts.in_iris,
                          counts.iris_failed ? counts.iris_failed + " failed to send" : "none failed",
                          counts.iris_failed ? "red" : ""));
  }

  function botCell(alert) {
    if (shown.decisions === null) {
      return el("span", "muted", shown.botProblem ? "case-bot not answering" : "...");
    }
    var item = alert.iris_id ? shown.decisions[alert.iris_id] : null;
    if (!item || !item.decision) { return el("span", "muted", "\u2014"); }
    var pill = el("span", "pill " + (BOT[item.decision.toLowerCase()] || "pill-none"), item.decision);
    pill.title = (item.by ? "by " + item.by : "") + (item.at ? " at " + item.at : "");
    return pill;
  }

  function irisCell(alert) {
    if (alert.iris_link) {
      var link = el("a", "iris-link", "alert " + alert.iris_id);
      link.href = alert.iris_link;
      link.target = "_blank";
      link.rel = "noopener noreferrer";
      return link;
    }
    var words = { failed: "send failed", skipped: "not sent (no AI report)",
                  "before-iris": "before IRIS existed" };
    return el("span", "muted", words[alert.iris_status] || "—");
  }

  function drawRows(alerts) {
    var body = document.getElementById("al-body");
    clear(body);
    if (!alerts || !alerts.length) {
      var row = el("tr"), cell = el("td", "empty", "No alerts in the triage database yet.");
      cell.setAttribute("colspan", "8");
      row.appendChild(cell);
      body.appendChild(row);
      return;
    }
    alerts.forEach(function (alert) {
      var row = el("tr", "clickable");
      row.appendChild(el("td", null, alert.when));
      row.appendChild(el("td", null, alert.name));
      row.appendChild(el("td", null, alert.host));
      var sev = el("td");
      sev.appendChild(badge(alert.severity, SEVERITY));
      row.appendChild(sev);
      var dec = el("td");
      dec.appendChild(badge(alert.decision, DECISION));
      row.appendChild(dec);
      row.appendChild(el("td", "muted", alert.status));
      var bot = el("td");
      bot.appendChild(botCell(alert));
      row.appendChild(bot);
      var iris = el("td");
      iris.appendChild(irisCell(alert));
      row.appendChild(iris);
      row.addEventListener("click", function (event) {
        if (event.target.tagName !== "A") { openReport(alert.stamp); }
      });
      body.appendChild(row);
    });
  }

  function list(title, items) {
    var block = document.createDocumentFragment();
    if (!items || !items.length) { return block; }
    block.appendChild(el("h3", null, title));
    var ul = el("ul", "drawer-list");
    items.forEach(function (item) { ul.appendChild(el("li", null, item)); });
    block.appendChild(ul);
    return block;
  }

  function openReport(stamp) {
    var drawer = document.getElementById("al-drawer");
    var body = document.getElementById("al-drawer-body");
    drawer.classList.add("open");
    clear(body);
    body.appendChild(el("p", "muted", "loading the report..."));
    fetch("/api/alerts/" + encodeURIComponent(stamp), { cache: "no-store" })
      .then(function (reply) {
        if (reply.status === 401) { window.location = "/login"; return null; }
        if (!reply.ok) { throw new Error("HTTP " + reply.status); }
        return reply.json();
      })
      .then(function (detail) {
        if (!detail) { return; }
        document.getElementById("al-drawer-title").textContent = detail.name + " on " + detail.host;
        clear(body);
        var head = el("div", "drawer-badges");
        head.appendChild(badge(detail.severity, SEVERITY));
        head.appendChild(badge(detail.decision, DECISION));
        head.appendChild(el("span", "muted", detail.when));
        body.appendChild(head);

        var decided = detail.iris_id && shown.decisions ? shown.decisions[detail.iris_id] : null;
        if (decided && decided.decision) {
          body.appendChild(el("h3", null, "What was decided in Discord"));
          body.appendChild(el("p", null, decided.decision
            + (decided.by ? ", by " + decided.by : "") + (decided.at ? ", at " + decided.at : "")
            + ". This is the last decision recorded by the bot, not a live reading of the host."));
        }
        if (detail.jump) {
          // "Show the logs around this": opens Hunt, filled in, 15 minutes either side of the event
          var go = el("a", "iris-link jump-link", "Show the logs around this (15 min either side)");
          var q = new URLSearchParams({ around: detail.jump.around });
          if (detail.jump.host) { q.set("host", detail.jump.host); }
          if (detail.jump.ip) { q.set("ip", detail.jump.ip); }
          go.href = "/hunt?" + q.toString();
          body.appendChild(go);
        }
        if (detail.iris_link) {
          var link = el("a", "iris-link", "Open IRIS alert " + detail.iris_id);
          link.href = detail.iris_link;
          link.target = "_blank";
          link.rel = "noopener noreferrer";
          body.appendChild(link);
        }
        if (detail.report_problem) { body.appendChild(el("p", "warn", detail.report_problem)); }
        var report = detail.report;
        if (!report) {
          body.appendChild(el("p", "muted",
            "No AI report for this alert. Triage state: " + (detail.note || detail.status)));
          return;
        }
        if (report.summary) {
          body.appendChild(el("h3", null, "What the AI found"));
          body.appendChild(el("p", null, report.summary));
        }
        if (report.severity_reason) {
          body.appendChild(el("h3", null, "Why that severity"));
          body.appendChild(el("p", null, report.severity_reason));
        }
        body.appendChild(list("Evidence", report.evidence));
        body.appendChild(list("Still to answer", report.questions));
        if (report.recommendation) {
          body.appendChild(el("h3", null, "Recommended next step"));
          body.appendChild(el("p", null, report.recommendation));
        }
        if (report.mitre && report.mitre.length) {
          body.appendChild(el("h3", null, "MITRE ATT&CK"));
          var tags = el("div", "drawer-badges");
          report.mitre.forEach(function (id) { tags.appendChild(el("span", "pill pill-mitre", id)); });
          body.appendChild(tags);
        }
        if (report.safety_changes && report.safety_changes.length) {
          body.appendChild(el("h3", null, "Safety rules that corrected the AI"));
          body.appendChild(list("", report.safety_changes));
        }
      })
      .catch(function (problem) {
        clear(body);
        body.appendChild(el("p", "warn", "Could not load the report (" + problem.message + ")"));
      });
  }

  // ---- Numbers card (Phase 6, 2026-12-19): per day, noisiest alarms, AI quality, time to detect
  function bar(parts, max, height) {
    var col = el("div", "st-col");
    col.style.height = height + "px";
    parts.forEach(function (part) {
      if (!part.value) { return; }
      var seg = el("div", "st-seg " + part.cls);
      seg.style.height = Math.max(2, Math.round(part.value / max * height)) + "px";
      col.appendChild(seg);
    });
    return col;
  }
  function line(label, value, cls) {
    var row = el("div", "st-row"), name = el("span", "st-label", label);
    name.title = String(label);
    row.appendChild(name);
    row.appendChild(el("span", "st-value " + (cls || ""), value));
    return row;
  }
  function minutes(value) {
    if (value === null || value === undefined) { return "\u2014"; }
    return value < 1 ? "under 1 min" : value + " min";
  }
  function drawStats(stats) {
    var days = document.getElementById("st-days"), noisy = document.getElementById("st-noisy"),
        ai = document.getElementById("st-ai"), detect = document.getElementById("st-detect");
    [days, noisy, ai, detect].forEach(clear);
    if (!stats) { return; }
    if (stats.problem) {
      days.appendChild(el("p", "warn", "Could not work out the numbers: " + stats.problem));
      return;
    }
    var max = Math.max.apply(null, stats.per_day.map(function (d) { return d.total; }).concat([1]));
    stats.per_day.forEach(function (d) {
      var wrap = el("div", "st-day");
      var column = bar([{ value: d.none, cls: "sw-none" }, { value: d.Low, cls: "sw-low" },
                        { value: d.Medium, cls: "sw-medium" }, { value: d.High, cls: "sw-high" }], max, 90);
      wrap.title = d.day + ": " + d.total + " alerts (" + d.High + " High, " + d.Medium + " Medium, " +
                   d.Low + " Low, " + d.none + " without AI severity)";
      wrap.appendChild(el("div", "st-num", d.total || ""));
      wrap.appendChild(column);
      wrap.appendChild(el("div", "st-dlabel", d.day.slice(8)));
      days.appendChild(wrap);
    });
    if (!stats.noisiest.length) { noisy.appendChild(el("p", "muted", "No alerts in the last 7 days.")); }
    var top = stats.noisiest.length ? stats.noisiest[0].count : 1;
    stats.noisiest.forEach(function (n) {
      var row = el("div", "st-hrow");
      var label = el("span", "st-label st-wide", n.name);
      label.title = n.name;
      row.appendChild(label);
      var track = el("span", "st-track"), fill = el("span", "st-fill");
      fill.style.width = Math.round(n.count / top * 100) + "%";
      track.appendChild(fill);
      row.appendChild(track);
      row.appendChild(el("span", "st-value", n.count));
      noisy.appendChild(row);
    });
    var q = stats.ai_quality;
    ai.appendChild(line("Reports written by the AI", q.reports));
    ai.appendChild(line("Escalate", q.Escalate, q.Escalate ? "red" : ""));
    ai.appendChild(line("Need more data", q["Need more data"]));
    ai.appendChild(line("Close", q.Close));
    ai.appendChild(line("Corrected by the code's safety rules",
                        q.corrected + (q.corrected_pct === null ? "" : " (" + q.corrected_pct + "%)"),
                        q.corrected ? "amber" : ""));
    if (q.ai_failed) { ai.appendChild(line("AI failed to answer", q.ai_failed, "red")); }
    if (q.no_playbook) { ai.appendChild(line("No playbook (AI not asked)", q.no_playbook, "amber")); }
    var all = stats.time_to_detect_overall;
    detect.appendChild(line("All alarms: middle value", minutes(all.median), "accent"));
    detect.appendChild(line("Slowest", minutes(all.slowest)));
    stats.time_to_detect.slice(0, 5).forEach(function (t) {
      detect.appendChild(line(t.name, minutes(t.median) + " (" + t.alerts + ")"));
    });
    detect.appendChild(el("p", "later", "Counted to the moment the triage app received the alarm; the " +
      "Discord card follows 1 to 3 minutes later (AI). Replays and alarms without an event time are left out."));
  }

  function problem(text) {
    var host = document.getElementById("al-problem");
    clear(host);
    if (!text) { host.style.display = "none"; return; }
    host.style.display = "block";
    host.appendChild(el("strong", null, "The alert list could not be read: "));
    host.appendChild(document.createTextNode(text));
  }

  function load(force) {
    fetch("/api/alerts" + (force ? "?refresh=true" : ""), { cache: "no-store" })
      .then(function (reply) {
        if (reply.status === 401) { window.location = "/login"; return null; }
        if (!reply.ok) { throw new Error("HTTP " + reply.status); }
        return reply.json();
      })
      .then(function (data) {
        if (!data) { return; }
        document.getElementById("al-generated").textContent = "read at " + data.generated_at;
        problem(data.problem);
        shown.alerts = data.alerts;
        drawTiles(data.counts);
        drawRows(data.alerts);
        drawStats(data.stats);
      })
      .catch(function (fault) { problem(fault.message); });
  }

  function loadDecisions() {
    fetch("/api/isolation", { cache: "no-store" })
      .then(function (reply) { return reply.ok ? reply.json() : null; })
      .then(function (data) {
        shown.decisions = data ? data.decisions : null;
        shown.counts = data ? data.counts : null;
        shown.botProblem = data ? data.problem : "the console did not answer";
        if (shown.alerts) { drawRows(shown.alerts); }
        load(false);
      })
      .catch(function () { shown.botProblem = "the console did not answer"; });
  }

  document.getElementById("al-close").addEventListener("click", function () {
    document.getElementById("al-drawer").classList.remove("open");
  });
  document.getElementById("check-now").addEventListener("click", function () { load(true); });
  load(false);
  loadDecisions();
  setInterval(function () { load(false); }, 30000);
  setInterval(loadDecisions, 60000);
}());
