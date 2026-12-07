(function () {
  "use strict";

  var timer = document.getElementById("gh-countdown");
  if (!timer) return;
  var expires = Number(timer.getAttribute("data-expires"));
  if (!isFinite(expires) || expires <= 0) return;

  var ring = document.getElementById("gh-countdown-ring");
  var digits = document.getElementById("gh-countdown-digits");
  var note = document.getElementById("gh-countdown-note");
  var rail = document.getElementById("gh-countdown-rail");
  var total = Number(timer.getAttribute("data-total"));
  if (!isFinite(total) || total <= 0) total = Math.max(1, expires - Date.now());
  var handle = 0;
  var expired = false;

  function clamp(n, lo, hi) {
    return Math.max(lo, Math.min(hi, n));
  }

  function format(ms) {
    var s = Math.max(0, Math.ceil(ms / 1000));
    var m = Math.floor(s / 60);
    var sec = s % 60;
    return m + ":" + (sec < 10 ? "0" : "") + sec;
  }

  function tone(ms) {
    var s = ms / 1000;
    if (s <= 10) return "#ef5a63";
    if (s <= 60) return "#e8b04b";
    return "#45c08a";
  }

  function expire() {
    if (expired) return;
    expired = true;
    if (handle) clearInterval(handle);
    timer.classList.remove("warn");
    timer.classList.add("expired");
    timer.style.setProperty("--tone", "#ef5a63");
    timer.setAttribute("aria-label", "proof expired");
    if (ring) ring.style.setProperty("--pct", "0");
    if (rail) rail.style.width = "0%";
    if (digits) digits.textContent = "0:00";
    if (note) note.textContent = "proof expired · start again from the request page";

    // Only proof controls are disabled. Back links and the Terminal helper
    // commands stay available so the human can leave or finish another way.
    var buttons = document.querySelectorAll("[data-proof-approve]");
    for (var i = 0; i < buttons.length; i++) buttons[i].disabled = true;
    var fields = document.querySelectorAll("[data-proof-form] input, [data-proof-form] button");
    for (var j = 0; j < fields.length; j++) fields[j].disabled = true;
  }

  function tick() {
    var remaining = expires - Date.now();
    if (remaining <= 0) {
      expire();
      return;
    }
    var pct = clamp((remaining / total) * 100, 0, 100);
    var text = format(remaining);
    timer.style.setProperty("--tone", tone(remaining));
    if (ring) ring.style.setProperty("--pct", pct.toFixed(2));
    if (digits) digits.textContent = text;
    if (rail) rail.style.width = pct.toFixed(2) + "%";
    if (note) note.textContent = "single use · " + text + " left";
    timer.classList.toggle("warn", remaining <= 10000);
    timer.setAttribute("aria-label", "proof expires in " + text);
  }

  handle = setInterval(tick, 250);
  tick();
})();
