// Runs before first paint, so a saved theme does not flash.
(function () {
  try {
    var t = localStorage.getItem("cerberus-theme");
    if (t === "light" || t === "dark") document.documentElement.dataset.theme = t;
  } catch (e) { /* storage blocked: follow the system */ }
})();
