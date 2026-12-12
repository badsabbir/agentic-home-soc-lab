// SOC Console - the Demo button (Admin only).
// The play button in the side menu opens a see-through 3D card (same glass style as the machine
// cards). From it: 1) deploy the Caldera agent on a demo target, 2) run an approved attack plan,
// 3) watch the steps, and STOP everything at any time.
// The browser only ever sends ids from the lists the server gave it; the server checks them again
// against lab.json and demo-plans.json. Everything is written with textContent, never innerHTML.
(function () {
  "use strict";
  var COLOUR = { ok: "#2ea043", fail: "#da3633", wait: "#d29922", off: "#6e7681" };
  var STEP = { done: "ok", running: "wait", failed: "fail", "timed out": "fail",
               skipped: "off", "untrusted agent": "fail", hidden: "off" };
  var calm = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  var stage = null, card = null, tilt = null, body = null, timer = null, open = false;
  var busy = false, armed = false, last = null, pick = { target: null, plan: null };

  function el(tag, cls, text) {
    var n = document.createElement(tag);
    if (cls) { n.className = cls; }
    if (text !== undefined && text !== null) { n.textContent = String(text); }
    return n;
  }
  function chip(state, text) {
    var c = el("span", "mc-chip", text);
    c.style.setProperty("--chip", COLOUR[state] || COLOUR.off);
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
    var s = el("div", "mc-section");
    s.appendChild(el("div", "mc-title", title));
    return s;
  }
  function button(text, cls, onClick, disabled) {
    var b = el("button", "dm-btn " + (cls || ""), text);
    b.type = "button";
    b.disabled = !!disabled || busy;
    b.addEventListener("click", function (e) { e.stopPropagation(); onClick(); });
    return b;
  }

  // ------------------------------------------------------------ build once
  function build() {
    stage = el("div", "mc-stage dm-stage");
    card = el("div", "mc-card dm-card");
    tilt = el("div", "mc-tilt");
    tilt.appendChild(el("div", "mc-glass dm-glass"));
    tilt.appendChild(el("div", "mc-shine"));
    tilt.appendChild(el("div", "mc-flash"));
    body = el("div", "mc-body");
    tilt.appendChild(body);
    card.appendChild(tilt);
    stage.appendChild(card);
    document.body.appendChild(stage);
    card.addEventListener("click", function (e) { e.stopPropagation(); });
    stage.addEventListener("click", function () { close(); });
    if (!calm) {
      card.addEventListener("pointermove", function (e) {
        var box = card.getBoundingClientRect();
        var x = (e.clientX - box.left) / box.width, y = (e.clientY - box.top) / box.height;
        tilt.style.transform = "rotateX(" + ((0.5 - y) * 8).toFixed(2) + "deg) rotateY(" +
          ((x - 0.5) * 10).toFixed(2) + "deg)";
        tilt.style.setProperty("--mx", (x * 100).toFixed(1) + "%");
        tilt.style.setProperty("--my", (y * 100).toFixed(1) + "%");
      });
      card.addEventListener("pointerleave", function () { tilt.style.transform = ""; });
    }
    document.addEventListener("keydown", function (e) { if (e.key === "Escape" && open) { close(); } });
  }

  function header() {
    var head = el("div", "mc-head");
    var dot = el("span", "mc-dot");
    dot.style.background = "#da3633";
    head.appendChild(dot);
    var names = el("div", "mc-names");
    names.appendChild(el("div", "mc-name", "Demo"));
    names.appendChild(el("div", "mc-role", "simulated attack on a lab machine · Admin only"));
    head.appendChild(names);
    var x = el("button", "mc-close", "×");
    x.type = "button";
    x.setAttribute("aria-label", "close");
    x.addEventListener("click", function (e) { e.stopPropagation(); close(); });
    head.appendChild(x);
    return head;
  }

  function clear() { while (body.firstChild) { body.removeChild(body.firstChild); } }

  function message(text, bad) {
    var m = el("div", "mc-note dm-msg" + (bad ? " mc-bad" : ""), text);
    m.id = "dm-msg";
    return m;
  }

  // ------------------------------------------------------------ the locked state
  function locked(status) {
    clear();
    body.appendChild(header());
    var s = section(status === 401 ? "Logged out" : "Locked");
    if (status === 401) {
      s.appendChild(el("div", "mc-note", "Your session has ended. Log in again."));
      var a1 = el("a", "dm-btn dm-link", "Log in");
      a1.href = "/login";
      s.appendChild(a1);
    } else {
      s.appendChild(el("div", "mc-note",
        "The Demo button can launch an attack, so it needs the Admin panel unlocked " +
        "(your password again). It locks itself after 30 minutes without use."));
      var a2 = el("a", "dm-btn dm-link", "Open the Admin panel");
      a2.href = "/admin";
      s.appendChild(a2);
      s.appendChild(el("div", "mc-note", "Then come back and press the play button again."));
    }
    body.appendChild(s);
    body.appendChild(stopSection());
  }

  // ------------------------------------------------------------ the main view
  function render(data) {
    last = data;
    clear();
    body.appendChild(header());
    var targets = data.targets || [], plans = data.plans || [];
    if (!pick.target && targets.length) { pick.target = targets[0].id; }
    var t = targets.filter(function (x) { return x.id === pick.target; })[0] || targets[0];
    var usable = plans.filter(function (p) { return t && p.targets.indexOf(t.id) >= 0; });
    if (!pick.plan || !usable.some(function (p) { return p.id === pick.plan; })) {
      pick.plan = usable.length ? usable[0].id : null;
    }
    var plan = usable.filter(function (p) { return p.id === pick.plan; })[0];
    var op = data.operation;
    var running = op && (op.state === "running" || op.state === "paused");
    var connected = t && t.agents.some(function (a) { return a.connected; });

    // 1. target + agent
    var s1 = section("1 · Target and agent");
    if (!t) {
      s1.appendChild(el("div", "mc-note mc-bad", "No demo target in lab.json."));
    } else {
      if (targets.length > 1) {
        var sel = el("select", "dm-select");
        targets.forEach(function (x) {
          var o = el("option", null, x.name + " (" + x.ip + ")");
          o.value = x.id;
          if (x.id === t.id) { o.selected = true; }
          sel.appendChild(o);
        });
        sel.addEventListener("change", function () { pick.target = sel.value; armed = false; render(last); });
        sel.addEventListener("click", function (e) { e.stopPropagation(); });
        s1.appendChild(row("Machine", sel));
      } else {
        s1.appendChild(row("Machine", el("code", "mc-mono", t.name + "  " + t.ip)));
      }
      s1.appendChild(row("Gatekeeper", chip(t.gatekeeper_ok ? "ok" : "fail", t.gatekeeper)));
      var agentText = connected ? "connected to Caldera" :
        (t.agents.length ? "known, not checked in for " + t.agents[0].seen_ago + " s" : "not connected");
      s1.appendChild(row("Caldera agent", chip(connected ? "ok" : (t.agents.length ? "wait" : "off"), agentText)));
      if (data.caldera !== "ok") { s1.appendChild(el("div", "mc-note mc-bad", "Caldera: " + data.caldera)); }
      s1.appendChild(button(connected ? "Agent is running" : "Deploy agent", "", function () {
        act("/api/demo/agent", { target: t.id }, "Starting the agent…");
      }, connected || running));
      s1.appendChild(el("div", "mc-note", "Starting the agent sets off the Masquerading alarm - that is expected."));
    }
    body.appendChild(s1);

    // 2. plan
    var s2 = section("2 · Attack plan");
    if (!usable.length) {
      s2.appendChild(el("div", "mc-note mc-bad", "No approved plan for this machine (demo-plans.json)."));
    } else {
      if (usable.length > 1) {
        var ps = el("select", "dm-select");
        usable.forEach(function (p) {
          var o = el("option", null, p.name);
          o.value = p.id;
          if (p.id === pick.plan) { o.selected = true; }
          ps.appendChild(o);
        });
        ps.addEventListener("change", function () { pick.plan = ps.value; armed = false; render(last); });
        ps.addEventListener("click", function (e) { e.stopPropagation(); });
        s2.appendChild(row("Plan", ps));
      } else {
        s2.appendChild(row("Plan", el("b", null, plan.name)));
      }
      s2.appendChild(el("div", "mc-note", plan.about));
      if (plan.expect.length) {
        var ul = el("ul", "mc-runs");
        plan.expect.forEach(function (x) { ul.appendChild(el("li", null, x)); });
        s2.appendChild(row("Expect", ul));
      }
      var label = running ? "A demo is running" : (armed ? "Click again to confirm: run " + plan.name : "Run attack plan");
      var go = button(label, armed ? "dm-armed" : "", function () {
        if (!armed) { armed = true; render(last); return; }
        armed = false;
        act("/api/demo/run", { target: t.id, plan: plan.id }, "Starting " + plan.name + "…");
      }, !connected || running);
      s2.appendChild(go);
      if (!connected && !running) { s2.appendChild(el("div", "mc-note", "Deploy the agent first and wait ~30 s.")); }
    }
    body.appendChild(s2);

    // 3. progress
    if (op) {
      var s3 = section("3 · Progress");
      s3.appendChild(row("Operation", chip(running ? "wait" : (op.state === "finished" ? "ok" : "off"),
        op.state + (op.started ? " · since " + op.started : ""))));
      if (op.error) { s3.appendChild(el("div", "mc-note mc-bad", op.error)); }
      if (!op.steps.length) {
        s3.appendChild(el("div", "mc-wait", running ? "waiting for the first step…" : "no steps ran"));
      } else {
        var list = el("div", "dm-steps");
        op.steps.forEach(function (st) {
          var line = el("div", "dm-step");
          line.appendChild(chip(STEP[st.status] || "off", st.status));
          line.appendChild(el("span", "dm-step-name", st.name));
          if (st.technique) { line.appendChild(el("code", "mc-mono", st.technique)); }
          list.appendChild(line);
        });
        s3.appendChild(list);
      }
      s3.appendChild(el("div", "mc-note", "Watch Discord: the alarms should arrive within ~10 minutes."));
      body.appendChild(s3);
    }

    // Red only when something could be running. If the console cannot tell (win-target did not
    // answer), it stays red: better a Stop button too many than one missing when it is needed.
    var agentOn = t && /agent=running/.test(t.gatekeeper);
    var active = !!(running || connected || agentOn || (t && !t.gatekeeper_ok) || !t);
    body.appendChild(stopSection(active));
    var foot = el("div", "mc-foot",
      "Every action is recorded in the Admin history · the agent switches itself off after 2 h");
    body.appendChild(foot);
  }

  function stopSection(active) {
    if (active === undefined) { active = true; }       // unknown (e.g. locked card) -> keep it red
    var s = el("div", "mc-section");
    s.appendChild(button(active ? "Stop everything" : "Stopped · nothing running",
      active ? "dm-stop" : "dm-stop dm-stopped", function () {
        armed = false;
        act("/api/demo/stop", {}, "Stopping: ending the operation and switching the agent off…");
      }, !active));
    s.appendChild(el("div", "dm-msgbox"));
    return s;
  }

  function say(text, bad) {
    var box = body.querySelector(".dm-msgbox");
    if (!box) { return; }
    while (box.firstChild) { box.removeChild(box.firstChild); }
    box.appendChild(message(text, bad));
  }

  // ------------------------------------------------------------ talking to the server
  function load() {
    return fetch("/api/demo", { credentials: "same-origin" }).then(function (res) {
      if (res.status === 401 || res.status === 403) { locked(res.status); return null; }
      if (!res.ok) { throw new Error("HTTP " + res.status); }
      return res.json();
    }).then(function (data) {
      if (data && open && !busy) { render(data); }
    }).catch(function (err) {
      if (open && !busy) { clear(); body.appendChild(header()); body.appendChild(message("Could not load: " + err.message, true)); }
    });
  }

  function act(url, fields, waiting) {
    if (busy) { return; }
    busy = true;
    say(waiting, false);
    Array.prototype.forEach.call(body.querySelectorAll("button.dm-btn"), function (b) { b.disabled = true; });
    var form = new URLSearchParams();
    Object.keys(fields).forEach(function (k) { form.append(k, fields[k]); });
    fetch(url, { method: "POST", body: form, credentials: "same-origin" }).then(function (res) {
      if (res.status === 401 || res.status === 403) { busy = false; locked(res.status); return null; }
      return res.json();
    }).then(function (answer) {
      busy = false;
      if (!answer) { return; }
      return load().then(function () { say(answer.message, !answer.ok); });
    }).catch(function (err) {
      busy = false;
      say("Failed: " + err.message, true);
    });
  }

  // ------------------------------------------------------------ open / close
  function show() {
    if (!stage) { build(); }
    open = true;
    clear();
    body.appendChild(header());
    body.appendChild(el("div", "mc-wait", "checking the target and Caldera…"));
    stage.classList.add("mc-on");
    card.classList.remove("mc-closing");
    if (!calm) { card.classList.remove("mc-enter"); void card.offsetWidth; card.classList.add("mc-enter"); }
    load();
    clearInterval(timer);
    timer = setInterval(function () { if (open && !busy) { load(); } }, 6000);
  }
  function close() {
    if (!open) { return; }
    open = false;
    armed = false;
    clearInterval(timer);
    if (calm) { stage.classList.remove("mc-on"); return; }
    card.classList.add("mc-closing");
    setTimeout(function () { if (!open) { stage.classList.remove("mc-on"); card.classList.remove("mc-closing"); } }, 200);
  }

  document.addEventListener("DOMContentLoaded", function () {
    Array.prototype.forEach.call(document.querySelectorAll("[data-open-demo]"), function (link) {
      link.addEventListener("click", function (e) { e.preventDefault(); e.stopPropagation(); show(); });
    });
  });
  if (document.readyState !== "loading") {
    Array.prototype.forEach.call(document.querySelectorAll("[data-open-demo]"), function (link) {
      link.addEventListener("click", function (e) { e.preventDefault(); e.stopPropagation(); show(); });
    });
  }
})();
