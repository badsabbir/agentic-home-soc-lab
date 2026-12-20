// SOC Console - Hunt page (step 6).
// The form is sent to the console, which builds the Splunk search from checked pieces and sends back
// the exact search it used. Results are written with textContent only, so a command line in a log
// can never become code in the page.
(function () {
  "use strict";
  function el(tag, cls, text) {
    var n = document.createElement(tag);
    if (cls) { n.className = cls; }
    if (text !== undefined && text !== null) { n.textContent = String(text); }
    return n;
  }
  function clear(node) { while (node.firstChild) { node.removeChild(node.firstChild); } }
  function value(id) { return document.getElementById(id).value; }

  function pretty(name) {
    var words = { _time: "Time", EventCode: "Event", CommandLine: "Command line",
                  DestinationIp: "Destination IP", QueryName: "DNS name",
                  TargetFilename: "File", Image: "Program", User: "User",
                  index: "Index", host: "Host" };
    return words[name] || name;
  }

  function draw(answer) {
    var head = document.getElementById("h-head");
    var body = document.getElementById("h-body");
    var note = document.getElementById("h-note");
    clear(head); clear(body);
    document.getElementById("h-spl").textContent = answer.spl || "nothing was sent";

    if (answer.problem) {
      note.textContent = "";
      var row = el("tr"), cell = el("td", "warn", answer.problem);
      cell.setAttribute("colspan", "3");
      row.appendChild(cell);
      body.appendChild(row);
      return;
    }
    note.textContent = answer.count + " row(s), run at " + answer.ran_at +
      (answer.count === 0 ? " - nothing matched" : "");
    if (!answer.rows || !answer.rows.length) { return; }

    var header = el("tr");
    answer.columns.forEach(function (name) { header.appendChild(el("th", null, pretty(name))); });
    head.appendChild(header);

    answer.rows.forEach(function (row) {
      var line = el("tr");
      answer.columns.forEach(function (name) {
        var text = row[name] || "";
        if (name === "_time") { text = text.replace("T", " ").slice(0, 19); }
        line.appendChild(el("td", name === "CommandLine" || name === "Image" ? "path" : null, text));
      });
      body.appendChild(line);
    });
  }

  function search() {
    var state = document.getElementById("h-state");
    var button = document.getElementById("h-go");
    state.textContent = "asking Splunk...";
    button.disabled = true;
    var body = new FormData();
    [["index", "h-index"], ["range", "h-range"], ["host", "h-host"], ["ip", "h-ip"],
     ["code", "h-code"], ["keyword", "h-keyword"], ["limit", "h-limit"]
    ].forEach(function (pair) { body.append(pair[0], value(pair[1])); });
    // "Show the logs around this" (Alerts drawer): the chosen moment, checked again by the console
    if (value("h-range") === "around") { body.append("around", aroundMoment); }

    fetch("/api/hunt", { method: "POST", body: body, cache: "no-store" })
      .then(function (reply) {
        if (reply.status === 401) { window.location = "/login"; return null; }
        if (!reply.ok) { throw new Error("HTTP " + reply.status); }
        return reply.json();
      })
      .then(function (answer) {
        if (!answer) { return; }
        state.textContent = "";
        draw(answer);
      })
      .catch(function (fault) {
        state.textContent = "";
        draw({ problem: "The console did not answer (" + fault.message + ")" });
      })
      .then(function () { button.disabled = false; });
  }

  document.getElementById("h-form").addEventListener("submit", function (event) {
    event.preventDefault();
    search();
  });

  // Came from an alarm (/hunt?around=...&host=...|ip=...): +-15 minutes around that moment. The console
  // checks every value again, so the link can only fill the form, never change what is allowed.
  var aroundMoment = "";
  var from = new URLSearchParams(window.location.search);
  if (from.get("around")) {
    aroundMoment = from.get("around").slice(0, 19);
    var option = document.getElementById("h-around-opt");
    option.textContent = "15 min either side of " + aroundMoment;
    option.hidden = false;
    document.getElementById("h-range").value = "around";
    document.getElementById("h-index").value = "everything";
    document.getElementById("h-host").value = (from.get("host") || "").slice(0, 64);
    document.getElementById("h-ip").value = (from.get("ip") || "").slice(0, 45);
    window.history.replaceState(null, "", "/hunt");
    search();
  }

  // Came from the search box at the top of any page (/hunt?keyword=...): fill it in and search.
  // Then tidy the address bar, so the word does not stay in the link.
  var asked = new URLSearchParams(window.location.search).get("keyword");
  if (asked) {
    document.getElementById("h-keyword").value = asked.slice(0, 80);
    window.history.replaceState(null, "", "/hunt");
    search();
  }
}());
