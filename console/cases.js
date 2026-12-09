// SOC Console - Cases page (step 8).
// Shows whatever columns IRIS really sends back, so a different IRIS version does not break the page.
// Written with textContent only: a case title typed by anyone is shown as text, never run as code.
(function () {
  "use strict";
  var NICE = { case_id: "Case", case_name: "Title", case_open_date: "Opened",
               case_close_date: "Closed", state_name: "State", owner: "Owner",
               client_name: "Customer", classification: "Type" };

  function el(tag, cls, text) {
    var n = document.createElement(tag);
    if (cls) { n.className = cls; }
    if (text !== undefined && text !== null) { n.textContent = String(text); }
    return n;
  }
  function clear(node) { while (node.firstChild) { node.removeChild(node.firstChild); } }
  function pretty(name) {
    return NICE[name] || name.replace(/^case_/, "").replace(/_/g, " ");
  }

  function drawTiles(data) {
    var host = document.getElementById("c-tiles");
    clear(host);
    if (!data.counts) { return; }
    function tile(key, value, note, cls) {
      var card = el("div", "card tile");
      card.appendChild(el("div", "k", key));
      card.appendChild(el("div", "v " + (cls || ""), value));
      if (note) { card.appendChild(el("div", "d", note)); }
      return card;
    }
    host.appendChild(tile("Cases open", data.counts.open, "still being worked on",
                          data.counts.open ? "accent" : ""));
    host.appendChild(tile("Cases closed", data.counts.closed));
    host.appendChild(tile("Cases in total", data.counts.total, "since IRIS was set up"));
    if (data.iris_url) {
      var card = el("div", "card tile");
      card.appendChild(el("div", "k", "Work on them"));
      var link = el("a", "iris-link", "Open DFIR-IRIS");
      link.href = data.iris_url;
      link.target = "_blank";
      link.rel = "noopener noreferrer";
      card.appendChild(el("div", "v", " "));
      card.appendChild(link);
      host.appendChild(card);
    }
  }

  function drawTable(data) {
    var head = document.getElementById("c-head");
    var body = document.getElementById("c-body");
    clear(head); clear(body);
    document.getElementById("c-note").textContent = data.read_at ? "read at " + data.read_at : "";
    if (!data.cases || !data.cases.length) {
      var row = el("tr");
      var cell = el("td", "empty", "No cases in IRIS yet. One is opened the moment you press "
        + "Isolate in Discord.");
      cell.setAttribute("colspan", "4");
      row.appendChild(cell);
      body.appendChild(row);
      return;
    }
    var header = el("tr");
    data.columns.forEach(function (name) { header.appendChild(el("th", null, pretty(name))); });
    head.appendChild(header);

    data.cases.forEach(function (item) {
      var row = el("tr");
      data.columns.forEach(function (name) {
        if (name === "case_close_date") {
          var cell = el("td");
          cell.appendChild(item._open ? el("span", "pill dec-escalate", "open")
                                      : el("span", "pill dec-close", item[name] || "closed"));
          row.appendChild(cell);
          return;
        }
        row.appendChild(el("td", name === "case_name" ? null : "muted", item[name] || "—"));
      });
      body.appendChild(row);
    });
  }

  function problem(text) {
    var host = document.getElementById("c-problem");
    clear(host);
    if (!text) { host.style.display = "none"; return; }
    host.style.display = "block";
    host.appendChild(el("strong", null, "The case list could not be read. IRIS answered: "));
    host.appendChild(document.createTextNode(text));
  }

  function load(force) {
    fetch("/api/cases" + (force ? "?refresh=true" : ""), { cache: "no-store" })
      .then(function (reply) {
        if (reply.status === 401) { window.location = "/login"; return null; }
        if (!reply.ok) { throw new Error("HTTP " + reply.status); }
        return reply.json();
      })
      .then(function (data) {
        if (!data) { return; }
        problem(data.problem);
        drawTiles(data);
        drawTable(data);
      })
      .catch(function (fault) { problem(fault.message); });
  }

  document.getElementById("check-now").addEventListener("click", function () { load(true); });
  load(false);
  setInterval(function () { load(false); }, 60000);
}());
