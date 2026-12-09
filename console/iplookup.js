// SOC Console - IP lookup (step 5).
// The browser never sees the lookup token: it posts an address to the console, the console asks the
// triage app. Built with textContent only - an ISP name or a vendor name can never become code.
(function () {
  "use strict";
  var VERDICT = { malicious: "sev-high", suspicious: "sev-medium",
                  "no known bad reputation": "sev-low", unknown: "pill-none" };

  function el(tag, cls, text) {
    var n = document.createElement(tag);
    if (cls) { n.className = cls; }
    if (text !== undefined && text !== null) { n.textContent = String(text); }
    return n;
  }
  function clear(node) { while (node.firstChild) { node.removeChild(node.firstChild); } }

  function facts(pairs) {
    var grid = el("div", "mix");
    pairs.forEach(function (pair) {
      if (pair[1] === undefined || pair[1] === null || pair[1] === "") { return; }
      var cell = el("div");
      cell.appendChild(el("span", "k", pair[0]));
      cell.appendChild(el("span", "v", pair[1]));
      grid.appendChild(cell);
    });
    return grid;
  }

  function service(data) {
    var card = el("div", "service");
    var head = el("h3", null, data.service);
    card.appendChild(head);
    if (data.status !== "ok") {
      card.appendChild(el("p", "muted", data.status));
      return card;
    }
    if (data.service === "AbuseIPDB") {
      card.appendChild(facts([
        ["Abuse score", data.abuse_score + " / 100"],
        ["Reports (90 days)", data.reports],
        ["Country", data.country],
        ["Network owner", data.isp],
        ["Used as", data.usage],
        ["Last reported", data.last_reported ? String(data.last_reported).slice(0, 10) : null]]));
    } else {
      card.appendChild(facts([
        ["Vendors saying bad", data.malicious],
        ["Vendors unsure", data.suspicious],
        ["Vendors saying fine", data.harmless]]));
      if (data.flagged_by && data.flagged_by.length) {
        card.appendChild(el("h3", null, "Flagged by"));
        var tags = el("div", "drawer-badges");
        data.flagged_by.slice(0, 24).forEach(function (name) {
          tags.appendChild(el("span", "pill pill-none", name));
        });
        card.appendChild(tags);
      }
    }
    return card;
  }

  function show(answer) {
    var panel = document.getElementById("ip-result");
    panel.style.display = "block";
    clear(panel);
    if (answer.problem) {
      panel.appendChild(el("h2", null, "Not looked up"));
      panel.appendChild(el("p", "warn", answer.problem));
      return;
    }
    var r = answer.result;
    var head = el("h2");
    head.appendChild(document.createTextNode(r.ip + "  "));
    head.appendChild(el("span", "pill " + (VERDICT[r.verdict] || "pill-none"), r.verdict));
    panel.appendChild(head);
    panel.appendChild(el("p", "muted", (r.from_cache ? "From the 24-hour cache, checked "
                                                     : "Asked just now, ") + (r.checked_at || "")));
    var row = el("div", "services");
    [r.abuseipdb, r.virustotal].forEach(function (one) { if (one) { row.appendChild(service(one)); } });
    panel.appendChild(row);
    if (r.note) { panel.appendChild(el("p", "later", r.note)); }
  }

  function drawRecent(data) {
    var body = document.getElementById("ip-recent-body");
    clear(body);
    document.getElementById("ip-recent-note").textContent = data.read_at ? "read at " + data.read_at : "";
    if (data.problem || !data.rows || !data.rows.length) {
      var row = el("tr");
      var cell = el("td", data.problem ? "warn" : "empty",
                    data.problem || "No address has been looked up yet.");
      cell.setAttribute("colspan", "3");
      row.appendChild(cell);
      body.appendChild(row);
      return;
    }
    data.rows.forEach(function (item) {
      var row = el("tr", "clickable");
      row.appendChild(el("td", null, item.ip));
      var verdict = el("td");
      verdict.appendChild(el("span", "pill " + (VERDICT[item.verdict] || "pill-none"), item.verdict));
      row.appendChild(verdict);
      row.appendChild(el("td", "muted", item.checked_at));
      row.addEventListener("click", function () {
        document.getElementById("ip-input").value = item.ip;
        ask(item.ip);
      });
      body.appendChild(row);
    });
  }

  function loadRecent() {
    fetch("/api/ip/recent", { cache: "no-store" })
      .then(function (reply) {
        if (reply.status === 401) { window.location = "/login"; return null; }
        return reply.ok ? reply.json() : { problem: "HTTP " + reply.status, rows: [] };
      })
      .then(function (data) { if (data) { drawRecent(data); } })
      .catch(function (fault) { drawRecent({ problem: fault.message, rows: [] }); });
  }

  function ask(address) {
    var state = document.getElementById("ip-state");
    var button = document.getElementById("ip-go");
    state.textContent = "asking...";
    button.disabled = true;
    var body = new FormData();
    body.append("address", address);
    fetch("/api/ip", { method: "POST", body: body, cache: "no-store" })
      .then(function (reply) {
        if (reply.status === 401) { window.location = "/login"; return null; }
        if (!reply.ok) { throw new Error("HTTP " + reply.status); }
        return reply.json();
      })
      .then(function (answer) {
        if (!answer) { return; }
        state.textContent = "";
        show(answer);
        loadRecent();
      })
      .catch(function (fault) {
        state.textContent = "";
        show({ problem: "The console did not answer (" + fault.message + ")" });
      })
      .then(function () { button.disabled = false; });
  }

  document.getElementById("ip-form").addEventListener("submit", function (event) {
    event.preventDefault();
    var value = document.getElementById("ip-input").value;
    if (value.trim()) { ask(value); }
  });
  loadRecent();
}());
