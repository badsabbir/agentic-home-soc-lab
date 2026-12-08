// SOC Console status bar: asks /api/status every 30 s and draws one light per system.
// Built with textContent only (never innerHTML), so no text from a check can ever become code.
const COLORS = {ok: "#2ea043", fail: "#da3633", unknown: "#6e7681"};

async function loadStatus(refresh) {
  const badge = document.getElementById("overall");
  const list = document.getElementById("checks");
  const when = document.getElementById("checked-at");
  let data;
  try {
    const reply = await fetch("/api/status" + (refresh ? "?refresh=true" : ""), {cache: "no-store"});
    if (reply.status === 401) { window.location = "/login"; return; }   // session ended
    data = await reply.json();
  } catch (problem) {
    // The console itself did not answer: say so, never keep showing an old green.
    badge.textContent = "STATUS UNKNOWN - console not answering";
    badge.style.background = COLORS.unknown;
    return;
  }
  const problems = data.checks.filter(c => c.state !== "ok").length;
  const online = data.overall === "online";
  badge.textContent = online ? "ALL SYSTEMS ONLINE" : `NOT ONLINE - ${problems} problem(s)`;
  badge.style.background = online ? COLORS.ok : COLORS.fail;
  when.textContent = "last checked " + data.checked_at;
  list.replaceChildren(...data.checks.map(c => {
    const item = document.createElement("li");
    const dot = document.createElement("span");
    dot.className = "dot";
    dot.style.background = COLORS[c.state] || COLORS.unknown;
    const name = document.createElement("strong");
    name.textContent = c.name;
    const detail = document.createElement("small");
    detail.textContent = c.detail;
    item.append(dot, name, detail);
    return item;
  }));
}

document.getElementById("check-now").addEventListener("click", () => loadStatus(true));
loadStatus(false);
setInterval(() => loadStatus(false), 30000);
