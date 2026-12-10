// SOC Console - the 3D machine card on the Overview map.
// Click a machine on the map -> a see-through card swings out of it in 3D, with its details.
// The fixed facts (name, IP, role) are shown at once from lab.json; the live part (answers?
// right network card? checks, isolation, logs, last alert) is asked from /api/machine/<id>
// and refreshed every 15 s while the card is open.
// Everything is written with textContent, never innerHTML, so nothing from a log can become code.
(function () {
  "use strict";
  var COLOUR = { ok: "#2ea043", fail: "#da3633", unknown: "#6e7681", none: "#395c57",
                 off: "#6e7681", alert: "#da3633", moved: "#d29922",
                 isolated: "#da3633", isolating: "#d29922", failed: "#d29922", released: "#2ea043" };
  var calm = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  var stage = null, card = null, tilt = null, body = null;
  var current = null, target = null, onClose = null, timer = null, side = "right";

  function el(tag, cls, text) {
    var n = document.createElement(tag);
    if (cls) { n.className = cls; }
    if (text !== undefined && text !== null) { n.textContent = String(text); }
    return n;
  }
  function chip(state, text) {
    var c = el("span", "mc-chip", text);
    c.style.setProperty("--chip", COLOUR[state] || COLOUR.unknown);
    return c;
  }
  function row(label, value) {
    var r = el("div", "mc-row");
    r.appendChild(el("span", "mc-label", label));
    var v = el("span", "mc-value");
    if (value instanceof Node) { v.appendChild(value); } else { v.textContent = value; }
    r.appendChild(v);
    return r;
  }
  function section(title) {
    var sec = el("div", "mc-section");
    sec.appendChild(el("div", "mc-title", title));
    return sec;
  }
  function mono(text) { return el("code", "mc-mono", text); }

  // ------------------------------------------------------------ build the card once
  function build() {
    stage = el("div", "mc-stage");
    card = el("div", "mc-card");
    tilt = el("div", "mc-tilt");
    tilt.appendChild(el("div", "mc-glass"));
    tilt.appendChild(el("div", "mc-shine"));
    tilt.appendChild(el("div", "mc-flash"));
    body = el("div", "mc-body");
    tilt.appendChild(body);
    card.appendChild(tilt);
    stage.appendChild(card);
    document.body.appendChild(stage);

    card.addEventListener("click", function (event) { event.stopPropagation(); });
    if (!calm) {
      // the card leans towards the mouse, and a soft light follows it
      card.addEventListener("pointermove", function (event) {
        var box = card.getBoundingClientRect();
        var x = (event.clientX - box.left) / box.width, y = (event.clientY - box.top) / box.height;
        tilt.style.transform = "rotateX(" + ((0.5 - y) * 12).toFixed(2) + "deg) rotateY("
          + ((x - 0.5) * 14).toFixed(2) + "deg)";
        tilt.style.setProperty("--mx", (x * 100).toFixed(1) + "%");
        tilt.style.setProperty("--my", (y * 100).toFixed(1) + "%");
      });
      card.addEventListener("pointerleave", function () { tilt.style.transform = ""; });
    }
    document.addEventListener("click", function () { if (current) { close(); } });
    document.addEventListener("keydown", function (event) { if (event.key === "Escape" && current) { close(); } });
    window.addEventListener("resize", place);
    window.addEventListener("scroll", place, true);
  }

  // ------------------------------------------------------------ position next to the machine
  function place() {
    if (!current || !target || !target.isConnected) { return; }
    var dot = target.getBoundingClientRect();
    var w = card.offsetWidth, h = card.offsetHeight, gap = 26;
    side = dot.left + dot.width / 2 < window.innerWidth / 2 ? "right" : "left";
    var left = side === "right" ? dot.right + gap : dot.left - gap - w;
    var top = dot.top + dot.height / 2 - h / 2;
    left = Math.max(10, Math.min(left, window.innerWidth - w - 10));
    top = Math.max(10, Math.min(top, window.innerHeight - h - 10));
    card.style.left = left + "px";
    card.style.top = top + "px";
    card.setAttribute("data-side", side);
  }

  // ------------------------------------------------------------ fill it in
  function render(node, live) {
    while (body.firstChild) { body.removeChild(body.firstChild); }
    var head = el("div", "mc-head");
    var dot = el("span", "mc-dot");
    dot.style.background = COLOUR[node.state] || COLOUR.none;
    head.appendChild(dot);
    var names = el("div", "mc-names");
    names.appendChild(el("div", "mc-name", live ? live.name : node.name));
    names.appendChild(el("div", "mc-role", live ? live.role : node.role));
    head.appendChild(names);
    var x = el("button", "mc-close", "×");
    x.setAttribute("type", "button");
    x.setAttribute("aria-label", "close");
    x.addEventListener("click", function (event) { event.stopPropagation(); close(); });
    head.appendChild(x);
    body.appendChild(head);

    var facts = el("div", "mc-section mc-facts");
    facts.appendChild(row("IP address", mono(live ? live.ip : node.ip)));
    facts.appendChild(row("System", live ? live.os : node.os));
    if (live && live.runs && live.runs.length) {
      var list = el("ul", "mc-runs");
      live.runs.forEach(function (r) { list.appendChild(el("li", null, r)); });
      facts.appendChild(row("Runs", list));
    }
    body.appendChild(facts);

    var now = section("Right now");
    if (!live) {
      now.appendChild(el("div", "mc-wait", "checking…"));
      body.appendChild(now);
      return;
    }
    if (live.problem) {
      now.appendChild(el("div", "mc-note", live.problem));
      body.appendChild(now);
      return;
    }
    now.appendChild(row("Answers", chip(live.answers ? "ok" : "fail",
      live.answers ? "yes, at " + live.ip : "no answer at " + live.ip)));
    if (!live.answers && live.isolation && live.isolation.state === "isolated") {
      now.appendChild(el("div", "mc-note",
        "It is isolated: it only answers case-bot now, so no answer here is expected."));
    }
    (live.checks || []).forEach(function (c) {
      now.appendChild(row(c.name, chip(c.state, c.detail)));
    });
    body.appendChild(now);

    var dog = live.watchdog || {};
    var guard = section("Network card watchdog");
    var words = { ok: "matches", alert: "DIFFERENT CARD", moved: "seen elsewhere", off: "not saved yet",
                  unknown: "cannot check" };
    guard.appendChild(row("Check", chip(dog.state, words[dog.state] || dog.state)));
    if (dog.seen) { guard.appendChild(row("Seen now", mono(dog.seen))); }
    if (dog.saved) { guard.appendChild(row("Saved", mono(dog.saved))); }
    guard.appendChild(el("div", "mc-note" + (dog.state === "alert" ? " mc-bad" : ""), dog.text || ""));
    body.appendChild(guard);

    var more = section("Security");
    var iso = live.isolation || {};
    var isoText = { none: "not isolated (no isolation recorded)", released: "released",
                    isolated: "ISOLATED", isolating: "being isolated…", failed: "isolation failed",
                    unknown: "unknown: " + (iso.text || "") };
    var isoChip = chip(iso.state === "none" ? "ok" : iso.state, isoText[iso.state] || iso.state);
    more.appendChild(row("Isolation", isoChip));
    if (iso.by) { more.appendChild(el("div", "mc-note", "by " + iso.by + " at " + iso.at
      + " (IRIS alert " + iso.iris_id + ") - the bot's last decision, not a live reading")); }
    var logs = live.logs || {};
    more.appendChild(row("Logs", chip(logs.state, logs.text)));
    var al = live.last_alert || {};
    if (al.state === "ok") {
      more.appendChild(row("Last alert", al.when + " - " + al.name));
      more.appendChild(row("AI said", (al.severity || "?") + " / " + (al.decision || "not triaged yet")));
    } else {
      more.appendChild(row("Last alert", chip(al.state, al.text)));
    }
    body.appendChild(more);

    body.appendChild(el("div", "mc-foot", "checked " + live.read_at.slice(11)
      + " · updates every 15 s · Esc to close"));
  }

  function fetchLive(node, first) {
    fetch("/api/machine/" + encodeURIComponent(node.id), { cache: "no-store" })
      .then(function (reply) {
        if (reply.status === 401) { window.location = "/login"; return null; }
        return reply.ok ? reply.json() : { problem: "the console answered HTTP " + reply.status };
      })
      .then(function (live) {
        if (!live || !current || current.id !== node.id) { return; }
        render(node, live);
        place();
        if (first && !calm) { card.classList.remove("mc-ping"); void card.offsetWidth; card.classList.add("mc-ping"); }
      })
      .catch(function () {
        if (current && current.id === node.id) { render(node, { problem: "the console did not answer" }); }
      });
  }

  // ------------------------------------------------------------ open / close
  function open(node, from, closed) {
    if (!stage) { build(); }
    var again = current && current.id === node.id;
    current = node; target = from; onClose = closed;
    clearInterval(timer);
    render(node, null);
    stage.classList.add("mc-on");
    card.classList.remove("mc-closing");
    place();
    if (!again) {
      card.classList.remove("mc-enter");
      void card.offsetWidth;                         // restart the swing-out animation
      card.classList.add("mc-enter");
    }
    fetchLive(node, true);
    timer = setInterval(function () { fetchLive(node, false); }, 15000);
  }

  function close() {
    if (!current) { return; }
    var done = onClose;
    current = null; target = null; onClose = null;
    clearInterval(timer);
    card.classList.remove("mc-enter");
    card.classList.add("mc-closing");
    setTimeout(function () { if (!current) { stage.classList.remove("mc-on"); } }, calm ? 0 : 220);
    if (done) { done(); }
  }

  // the map is redrawn every 30 s, so its circles are new: keep the card attached to the new one
  function follow(newTarget) { if (current) { target = newTarget; place(); } }

  window.SocMachineCard = { open: open, close: close, follow: follow };
}());
