// SOC Console - Admin page: session, password, login history, secrets/certificates health.
// Secrets are never sent to the browser - only whether a setting exists. textContent only.
(function () {
  "use strict";
  var WORDS = { ok: "logged in", failed: "wrong password", locked: "login LOCKED", blocked: "tried while locked",
                logout: "logged out", "password changed": "password changed",
                "signed out everywhere else": "signed out every other browser",
                "wrong current password": "wrong current password (Admin page)",
                "admin opened": "Admin panel opened", "admin locked": "Admin panel locked",
                "wrong password (Admin)": "wrong password (Admin panel)" };
  var BAD = { failed: 1, locked: 1, blocked: 1, "wrong current password": 1, "wrong password (Admin)": 1 };

  function el(tag, cls, text) {
    var n = document.createElement(tag);
    if (cls) { n.className = cls; }
    if (text !== undefined && text !== null) { n.textContent = String(text); }
    return n;
  }
  function clear(node) { while (node.firstChild) { node.removeChild(node.firstChild); } }
  function tag(kind, text) { return el("span", "htag htag-" + kind, text); }
  function line(host, label, value) {
    var row = el("div", "mc-row");
    row.appendChild(el("span", "mc-label", label));
    var v = el("span", "mc-value");
    if (value instanceof Node) { v.appendChild(value); } else { v.textContent = value; }
    row.appendChild(v);
    host.appendChild(row);
  }
  function lockedOut(reply) {
    if (reply.status === 401) { window.location = "/login"; return true; }
    if (reply.status === 403) { window.location = "/admin?error=expired"; return true; }
    return false;
  }
  function post(url, form) {
    return fetch(url, { method: "POST", body: form || new FormData(), cache: "no-store" })
      .then(function (reply) {
        if (lockedOut(reply)) { return null; }
        if (!reply.ok) { throw new Error("HTTP " + reply.status); }
        return reply.json();
      });
  }

  function draw(d) {
    var tiles = document.getElementById("ad-tiles");
    clear(tiles);
    function tile(k, v, note, cls) {
      var c = el("div", "card tile");
      c.appendChild(el("div", "k", k));
      c.appendChild(el("div", "v " + (cls || ""), v));
      if (note) { c.appendChild(el("div", "d", note)); }
      tiles.appendChild(c);
    }
    tile("Failed logins, 24 h", d.failed_24h, "wrong passwords and lockouts", d.failed_24h ? "red" : "accent");
    tile("Login lock", d.lock.locked_for ? "LOCKED" : "open",
         d.lock.locked_for ? "for " + Math.ceil(d.lock.locked_for / 60) + " more min"
                           : d.lock.wrong_in_a_row + " wrong in a row now", d.lock.locked_for ? "red" : "");
    var setCount = d.settings.filter(function (x) { return x.set; }).length;
    tile("Secret settings", setCount + " / " + d.settings.length, "present in .env", setCount === d.settings.length ? "accent" : "");
    var worst = d.certificates.reduce(function (m, c) { return c.days_left !== undefined && (m === null || c.days_left < m) ? c.days_left : m; }, null);
    tile("Next certificate expiry", worst === null ? "?" : worst + " days", "see below", worst !== null && worst < 30 ? "red" : "");

    var ses = document.getElementById("ad-session");
    clear(ses);
    line(ses, "Logged in", d.session.since);
    line(ses, "From", d.session.from);
    line(ses, "Ends at", d.session.until + " (8 h at most)");
    line(ses, "Password from", d.password_source);
    line(ses, "Admin panel open", "until " + d.admin_until + " - every Admin action gives 30 more minutes");

    var body = document.getElementById("ad-log");
    clear(body);
    document.getElementById("ad-log-note").textContent = "newest first, last " + d.logins.length;
    if (!d.logins.length) {
      var r = el("tr"); var c = el("td", "empty", "No logins recorded yet (history starts with this version).");
      c.setAttribute("colspan", "4"); r.appendChild(c); body.appendChild(r);
    }
    d.logins.forEach(function (e) {
      var row = el("tr");
      row.appendChild(el("td", "code", e.time));
      var what = el("td");
      what.appendChild(tag(BAD[e.event] ? "bad" : (e.event === "ok" ? "ok" : "unk"), WORDS[e.event] || e.event));
      row.appendChild(what);
      row.appendChild(el("td", "code", e.from));
      row.appendChild(el("td", "muted", e.detail || ""));
      body.appendChild(row);
    });

    var sec = document.getElementById("ad-secrets");
    clear(sec);
    d.settings.forEach(function (x) { line(sec, x.name, tag(x.set ? "ok" : "bad", x.set ? "set" : "missing")); });
    line(sec, ".env file", tag(d.env_file.private ? "ok" : "bad",
         d.env_file.private ? "only you can read it (" + d.env_file.mode + ")" : "readable by others (" + d.env_file.mode + ") - run chmod 600 .env"));
    d.certificates.forEach(function (c) {
      line(sec, c.file, c.state === "missing" ? tag("bad", "missing") :
           tag(c.state === "ok" ? "ok" : (c.state === "warn" ? "warn" : (c.state === "fail" ? "bad" : "unk")),
               c.until ? "valid until " + c.until + " (" + c.days_left + " days)" : "could not be read"));
    });
    line(sec, "Splunk certificate", tag("ok", "pinned " + d.splunk_pin));
    line(sec, "Discord chat door", tag(d.bot_door.open ? "ok" : "unk",
         d.bot_door.open ? "open, only for case-bot (" + d.bot_door.only_from + ")" : "closed (no BOT_ASK_TOKEN)"));
    line(sec, "Admin data folder", tag(d.data_writable ? "ok" : "bad",
         d.data_writable ? "writable (password and history can be saved)" : "NOT writable - password changes will fail"));

    var con = document.getElementById("ad-console");
    clear(con);
    line(con, "Running since", d.console.running_since);
    line(con, "Python", d.console.python);
    line(con, "Machines", d.console.machines_in_lab_json + " in lab.json");
    line(con, "Assistant chats", d.console.assistant_chats + " remembered right now");
  }

  function load() {
    fetch("/api/admin", { cache: "no-store" })
      .then(function (reply) {
        if (lockedOut(reply)) { return null; }
        if (!reply.ok) { throw new Error("HTTP " + reply.status); }
        return reply.json();
      })
      .then(function (d) { if (d) { document.getElementById("ad-problem").style.display = "none"; draw(d); } })
      .catch(function (fault) {
        var p = document.getElementById("ad-problem");
        p.style.display = "block";
        p.textContent = "Could not read the admin information: " + fault.message;
      });
  }

  document.getElementById("ad-pass").addEventListener("submit", function (event) {
    event.preventDefault();
    var result = document.getElementById("ad-pass-result");
    var button = document.getElementById("ad-save");
    var form = new FormData();
    form.append("current", document.getElementById("ad-current").value);
    form.append("new", document.getElementById("ad-new").value);
    form.append("repeat", document.getElementById("ad-repeat").value);
    button.disabled = true;
    result.className = "adresult";
    result.textContent = "checking...";
    post("/api/admin/password", form)
      .then(function (answer) {
        if (!answer) { return; }
        result.className = "adresult " + (answer.ok ? "good" : "bad");
        result.textContent = answer.message;
        if (answer.ok) { document.getElementById("ad-pass").reset(); }
        load();
      })
      .catch(function (fault) { result.className = "adresult bad"; result.textContent = "The console did not answer (" + fault.message + ")"; })
      .then(function () { button.disabled = false; });
  });

  document.getElementById("ad-signout").addEventListener("click", function () {
    post("/api/admin/signout-others").then(function (a) { if (a) { load(); } });
  });
  document.getElementById("ad-lock").addEventListener("click", function () {
    post("/api/admin/lock").then(function () { window.location = "/"; });
  });
  document.getElementById("ad-forget").addEventListener("click", function () {
    post("/api/admin/forget-chats").then(function (a) { if (a) { load(); } });
  });

  load();
  document.getElementById("check-now").addEventListener("click", load);
  setInterval(load, 30000);
}());
