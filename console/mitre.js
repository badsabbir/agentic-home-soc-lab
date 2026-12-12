// SOC Console - MITRE ATT&CK page: the lab's detection coverage as the ATT&CK matrix.
// Data: /api/mitre (from attack-layer.json, the same file as the ATT&CK Navigator layer).
// Click a box -> its card: what was tested, which alarm, which Discord card. textContent only.
(function () {
  "use strict";
  var CLS = { "caught": "mx-caught", "seen": "mx-seen", "could not run": "mx-blocked", "not tested": "mx-untested" };
  var LABEL = { "caught": "Caught: an alarm reached Discord", "seen": "Seen in the logs, no alarm",
                "could not run": "Tried, could not run", "not tested": "Not tested yet" };
  var selected = null, liveData = null, lastPick = null;

  function el(tag, cls, text) {
    var n = document.createElement(tag);
    if (cls) { n.className = cls; }
    if (text !== undefined && text !== null) { n.textContent = String(text); }
    return n;
  }
  function clear(node) { while (node.firstChild) { node.removeChild(node.firstChild); } }

  function tiles(counts) {
    var host = document.getElementById("mx-tiles");
    clear(host);
    [["caught", "accent"], ["seen", ""], ["could not run", ""], ["not tested", ""]].forEach(function (p) {
      var card = el("div", "card tile");
      card.appendChild(el("div", "k", LABEL[p[0]]));
      card.appendChild(el("div", "v " + p[1], counts[p[0]]));
      host.appendChild(card);
    });
  }

  function detail(t, tactic) {
    var box = document.getElementById("mx-detail");
    clear(box);
    box.className = "card mx-detail";
    var head = el("div", "mx-dhead");
    head.appendChild(el("span", "mx-dot " + CLS[t.status]));
    var names = el("div");
    names.appendChild(el("div", "mx-did", t.id));
    names.appendChild(el("div", "mx-dname", t.name));
    head.appendChild(names);
    box.appendChild(head);
    box.appendChild(el("div", "mx-dline", "Tactic: " + tactic));
    box.appendChild(el("div", "mx-dline mx-dstatus " + CLS[t.status], LABEL[t.status]));
    box.appendChild(el("p", "mx-dnote", t.note || "No note."));
    var lv = liveData && liveData.badges[t.id];
    var liveLine = !liveData ? "Live: still checking…" : !lv
      ? "Live, last " + liveData.days + " days: no alarm and no tagged Sysmon event."
      : "Live, last " + liveData.days + " days: " + count(lv.fired, lv.fired_family, "alarm") + " · " +
        count(lv.seen, lv.seen_family, "Sysmon event");
    box.appendChild(el("div", "mx-dline", liveLine));
    var a = el("a", "mx-dlink", "Open " + t.id + " on attack.mitre.org");
    a.href = t.link;
    a.target = "_blank";
    a.rel = "noopener noreferrer";
    box.appendChild(a);
  }

  function matrix(data) {
    var host = document.getElementById("mx-matrix");
    clear(host);
    data.tactics.forEach(function (tac) {
      var col = el("div", "mx-col" + (tac.techniques.length ? "" : " mx-empty"));
      var h = el("div", "mx-tactic", tac.name);
      col.appendChild(h);
      col.appendChild(el("div", "mx-count", tac.techniques.length ? tac.techniques.length + " tested or planned" : "nothing yet"));
      tac.techniques.forEach(function (t) {
        var b = el("button", "mx-box " + CLS[t.status]);
        b.type = "button";
        b.setAttribute("data-id", t.id);
        b.title = t.id + " " + t.name + " - " + LABEL[t.status];
        b.appendChild(el("span", "mx-id", t.id));
        b.appendChild(el("span", "mx-name", t.name));
        b.addEventListener("click", function () {
          if (selected) { selected.classList.remove("mx-on"); }
          selected = b;
          b.classList.add("mx-on");
          lastPick = [t, tac.name];
          detail(t, tac.name);
        });
        col.appendChild(b);
      });
      host.appendChild(col);
    });
  }

  function count(exact, family, word) {
    var text = exact + " " + word + (exact === 1 ? "" : "s");
    if (family) { text += " (+" + family + " for the same technique family)"; }
    return text;
  }

  function badges() {
    Array.prototype.forEach.call(document.querySelectorAll(".mx-box"), function (b) {
      var old = b.querySelector(".mx-live");
      if (old) { b.removeChild(old); }
      var lv = liveData && liveData.badges[b.getAttribute("data-id")];
      if (!lv) { return; }
      var row = el("span", "mx-live");
      var f = lv.fired + lv.fired_family, s = lv.seen + lv.seen_family;
      if (f) { row.appendChild(el("span", "mx-badge mx-bfired", "\uD83D\uDD14 " + f)); }
      if (s) { row.appendChild(el("span", "mx-badge mx-bseen", "\uD83D\uDC41 " + s)); }
      b.appendChild(row);
    });
  }

  function newList() {
    var host = document.getElementById("mx-new");
    clear(host);
    if (!liveData.not_on_map.length) {
      host.appendChild(el("p", "mx-ok", "Nothing new: everything seen or alarmed in the last " +
        liveData.days + " days is already on the map."));
      return;
    }
    host.appendChild(el("h3", "mx-newh", "Seen recently but NOT on the map - possible blind spots to test"));
    var list = el("div", "mx-newlist");
    liveData.not_on_map.forEach(function (n) {
      var a = el("a", "mx-newitem");
      a.href = n.link; a.target = "_blank"; a.rel = "noopener noreferrer";
      a.appendChild(el("b", null, n.id));
      a.appendChild(el("span", null, (n.fired ? " \uD83D\uDD14 " + n.fired : "") + (n.seen ? " \uD83D\uDC41 " + n.seen : "")));
      list.appendChild(a);
    });
    host.appendChild(list);
  }

  function loadLive(force) {
    fetch("/api/mitre/live" + (force ? "?refresh=1" : ""), { credentials: "same-origin" }).then(function (res) {
      if (res.status === 401) { return null; }
      return res.json();
    }).then(function (data) {
      if (!data || data.error) { return; }
      liveData = data;
      var note = "checked " + data.checked_at;
      if (data.problems.length) { note += " · could not read: " + data.problems.join("; "); }
      document.getElementById("mx-live-note").textContent = note;
      badges();
      newList();
      if (lastPick) { detail(lastPick[0], lastPick[1]); }
    }).catch(function (err) {
      document.getElementById("mx-live-note").textContent = "could not load: " + err.message;
    });
  }

  function load() {
    fetch("/api/mitre", { credentials: "same-origin" }).then(function (res) {
      if (res.status === 401) { window.location = "/login"; return null; }
      return res.json();
    }).then(function (data) {
      if (!data) { return; }
      var problem = document.getElementById("mx-problem");
      if (data.error) { problem.textContent = data.error; problem.style.display = ""; return; }
      problem.style.display = "none";
      document.getElementById("mx-note").textContent = data.description;
      tiles(data.counts);
      matrix(data);
      badges();
    }).catch(function (err) {
      var problem = document.getElementById("mx-problem");
      problem.textContent = "Could not load: " + err.message;
      problem.style.display = "";
    });
  }
  load();
  loadLive(false);
  setInterval(function () { loadLive(false); }, 120000);
})();
