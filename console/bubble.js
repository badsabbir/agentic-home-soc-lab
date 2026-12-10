// SOC Console - the floating assistant (step 7).
// Talks to /api/ask, which asks the local model on ai-mw. Answers are put on the page with
// textContent only: whatever the model writes is shown as text, never run as code.
(function () {
  "use strict";
  var bot = document.getElementById("bot");
  var panel = document.getElementById("bot-panel");
  var log = document.getElementById("bot-log");
  var input = document.getElementById("bot-input");
  var send = document.getElementById("bot-send");
  var greeted = false;
  var newChat = document.getElementById("bot-new");

  function bubble(cls, text) {
    var node = document.createElement("div");
    node.className = "bubble " + cls;
    node.textContent = text;
    log.appendChild(node);
    log.scrollTop = log.scrollHeight;
    return node;
  }

  function greet() {
    bubble("ai", "I can see the lab's own checks and alert counts. Ask me things like "
      + "\"is anything wrong right now?\", \"what is Sysmon event 1?\" or "
      + "\"why is the badge not green?\". I remember your last few questions in this chat, so you "
      + "can ask follow-ups. I can only look and explain - I cannot change anything.");
  }

  // The chat lives on ai-mw, so it is still there after you change page: draw it again.
  function open() {
    panel.hidden = false;
    bot.classList.add("open");
    if (!greeted) {
      greeted = true;
      fetch("/api/ask/history", { cache: "no-store" })
        .then(function (reply) { return reply.ok ? reply.json() : null; })
        .then(function (data) {
          var turns = data && data.turns ? data.turns : [];
          if (!turns.length) { greet(); return; }
          bubble("note", "Your chat so far (I remember the last " + data.window + " questions):");
          turns.forEach(function (turn) { bubble("me", turn.q); bubble("ai", turn.a); });
        })
        .catch(function () { greet(); });
    }
    input.focus();
  }

  function close() {
    panel.hidden = true;
    bot.classList.remove("open");
  }

  function ask(question) {
    bubble("me", question);
    input.value = "";
    input.disabled = true;
    send.disabled = true;
    bot.classList.add("thinking");
    var waiting = bubble("ai", "thinking... (the model runs on your own laptop, so give it a moment)");
    var body = new FormData();
    body.append("question", question);
    fetch("/api/ask", { method: "POST", body: body, cache: "no-store" })
      .then(function (reply) {
        if (reply.status === 401) { window.location = "/login"; return null; }
        if (!reply.ok) { throw new Error("HTTP " + reply.status); }
        return reply.json();
      })
      .then(function (answer) {
        if (!answer) { return; }
        log.removeChild(waiting);
        if (answer.problem) { bubble("bad", answer.problem); }
        else { bubble("ai", answer.answer); }
      })
      .catch(function (fault) {
        log.removeChild(waiting);
        bubble("bad", "The console did not answer (" + fault.message + ")");
      })
      .then(function () {
        bot.classList.remove("thinking");
        input.disabled = false;
        send.disabled = false;
        input.focus();
        log.scrollTop = log.scrollHeight;
      });
  }

  // ---------------------------------------------------------------- dragging
  // The mascot can be put anywhere on the screen. Where you drop it is remembered in this browser,
  // and the chat panel opens on whichever side has room.
  var SPOT = "soc-console-bot-spot";
  var button = document.getElementById("bot-button");
  var dragging = false, moved = false, grabX = 0, grabY = 0;

  function remember(left, top) {
    try { window.localStorage.setItem(SPOT, JSON.stringify({ left: left, top: top })); }
    catch (ignored) { /* private window or storage full: the mascot simply forgets */ }
  }

  function recall() {
    try {
      var saved = window.localStorage.getItem(SPOT);
      return saved ? JSON.parse(saved) : null;
    } catch (ignored) { return null; }
  }

  function placeAt(left, top) {
    var size = bot.offsetWidth || 84;
    var maxLeft = Math.max(0, window.innerWidth - size - 8);
    var maxTop = Math.max(0, window.innerHeight - size - 8);
    left = Math.min(Math.max(8, left), maxLeft);
    top = Math.min(Math.max(8, top), maxTop);
    bot.style.left = left + "px";
    bot.style.top = top + "px";
    bot.style.right = "auto";
    bot.style.bottom = "auto";
    // the panel opens downwards when the mascot sits high, and to the right when it sits far left
    bot.classList.toggle("at-top", top < window.innerHeight / 2);
    bot.classList.toggle("at-left", left < window.innerWidth / 2);
    return { left: left, top: top };
  }

  button.addEventListener("pointerdown", function (event) {
    if (event.button !== 0) { return; }
    var box = bot.getBoundingClientRect();
    dragging = true;
    moved = false;
    grabX = event.clientX - box.left;
    grabY = event.clientY - box.top;
    bot.classList.add("dragging");
    button.setPointerCapture(event.pointerId);
  });

  button.addEventListener("pointermove", function (event) {
    if (!dragging) { return; }
    if (Math.abs(event.movementX) + Math.abs(event.movementY) > 0) { moved = true; }
    placeAt(event.clientX - grabX, event.clientY - grabY);
  });

  function drop(event) {
    if (!dragging) { return; }
    dragging = false;
    bot.classList.remove("dragging");
    if (button.hasPointerCapture && button.hasPointerCapture(event.pointerId)) {
      button.releasePointerCapture(event.pointerId);
    }
    var box = bot.getBoundingClientRect();
    if (moved) { remember(box.left, box.top); }
  }
  button.addEventListener("pointerup", drop);
  button.addEventListener("pointercancel", drop);

  button.addEventListener("click", function (event) {
    if (moved) { moved = false; event.preventDefault(); return; }   // that was a drag, not a tap
    if (panel.hidden) { open(); } else { close(); }
  });

  // double-click sends it back to its corner
  button.addEventListener("dblclick", function () {
    try { window.localStorage.removeItem(SPOT); } catch (ignored) { /* nothing to forget */ }
    bot.style.left = bot.style.top = "";
    bot.style.right = bot.style.bottom = "";
    bot.classList.remove("at-top", "at-left");
  });

  var spot = recall();
  if (spot) { placeAt(spot.left, spot.top); }
  window.addEventListener("resize", function () {
    if (!bot.style.left) { return; }
    var box = bot.getBoundingClientRect();
    var spotNow = placeAt(box.left, box.top);     // pull it back on screen if the window shrank
    remember(spotNow.left, spotNow.top);
  });

  document.getElementById("bot-close").addEventListener("click", close);
  // the sparkle in the side menu opens the chat too (handy when the robot was dragged far away)
  Array.prototype.forEach.call(document.querySelectorAll("[data-open-chat]"), function (link) {
    link.addEventListener("click", function (event) { event.preventDefault(); open(); });
  });
  if (newChat) {
    newChat.addEventListener("click", function () {
      fetch("/api/ask/new", { method: "POST", cache: "no-store" })
        .then(function (reply) {
          if (reply.status === 401) { window.location = "/login"; return; }
          while (log.firstChild) { log.removeChild(log.firstChild); }
          bubble("note", "New chat - I have forgotten the earlier questions.");
          greet();
          input.focus();
        })
        .catch(function () { bubble("bad", "The console did not answer - the old chat is still remembered."); });
    });
  }
  document.getElementById("bot-form").addEventListener("submit", function (event) {
    event.preventDefault();
    var question = input.value.trim();
    if (question) { ask(question); }
  });

  // The eyes follow the status badge: calm blue when everything is green, red when it is not.
  // It reads the badge already on the page, so this costs no extra request.
  function watchBadge() {
    var badge = document.getElementById("overall");
    if (!badge) { return; }
    bot.classList.toggle("worried", badge.textContent.indexOf("ALL SYSTEMS ONLINE") === -1);
  }
  watchBadge();
  setInterval(watchBadge, 5000);
}());
