(function () {
  try {
    var saved = localStorage.getItem("trace.theme");
    if (saved === "light" || saved === "dark") document.documentElement.dataset.theme = saved;
    if (localStorage.getItem("trace.density") === "compact") document.documentElement.dataset.density = "compact";
  } catch {
    /* storage unavailable: the system preference applies */
  }
})();
