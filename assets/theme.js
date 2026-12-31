(function () {
  var stored = null;
  try {
    stored = localStorage.getItem("ai-rmf-theme");
  } catch (err) {
    stored = null;
  }
  var theme = stored === "dark" ? "dark" : "light";
  document.documentElement.setAttribute("data-theme", theme);
})();
