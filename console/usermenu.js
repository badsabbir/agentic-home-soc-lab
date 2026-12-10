// SOC Console - the round S at the top right: a small drop-down menu (Admin panel, Log out).
// Click S to open or close it; a click anywhere else or Esc closes it.
(function () {
  "use strict";
  var button = document.getElementById("user-btn");
  var menu = document.getElementById("user-menu");
  if (!button || !menu) { return; }

  function show(open) {
    menu.hidden = !open;
    button.setAttribute("aria-expanded", open ? "true" : "false");
    if (open) { var first = menu.querySelector("a, button"); if (first) { first.focus(); } }
  }
  button.addEventListener("click", function (event) {
    event.stopPropagation();
    show(menu.hidden);
  });
  menu.addEventListener("click", function (event) { event.stopPropagation(); });
  document.addEventListener("click", function () { if (!menu.hidden) { show(false); } });
  document.addEventListener("keydown", function (event) {
    if (event.key === "Escape" && !menu.hidden) { show(false); button.focus(); }
  });
}());
