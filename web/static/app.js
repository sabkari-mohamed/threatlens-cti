// ThreatLens web UI: small ergonomics — toggle-all sources + submit feedback.
(function () {
  "use strict";

  var toggle = document.getElementById("toggle-all");
  if (toggle) {
    toggle.addEventListener("click", function () {
      var boxes = document.querySelectorAll('input[name="modules"]');
      var anyUnchecked = Array.prototype.some.call(boxes, function (b) { return !b.checked; });
      boxes.forEach(function (b) { b.checked = anyUnchecked; });
    });
  }

  var form = document.getElementById("scan-form");
  var btn = document.getElementById("submit-btn");
  if (form && btn) {
    form.addEventListener("submit", function () {
      btn.disabled = true;
      btn.textContent = "Scanning… (enriching across sources)";
    });
  }
})();
