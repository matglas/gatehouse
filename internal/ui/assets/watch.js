// Result-page inbox watcher.
//
// The server renders the inbox's version at page load. This script polls the
// cheap version endpoint and, when a new item appears, shows a small bar at the
// top that sweeps left to right and back while counting down, then returns to
// the inbox. It only runs on terminal result pages.
(function () {
  "use strict";

  var root = document.getElementById("gh-watch");
  if (!root || typeof window.fetch !== "function") return;

  var url = root.getAttribute("data-version-url");
  var newest = root.getAttribute("data-newest") || "";
  var total = parseInt(root.getAttribute("data-total"), 10);
  var seconds = parseInt(root.getAttribute("data-seconds"), 10);
  var back = root.getAttribute("data-return") || "/";
  if (!url || !isFinite(seconds) || seconds <= 0) return;
  if (!isFinite(total)) total = 0;

  var pollMs = 2000;
  var stopped = false;

  function schedule() {
    if (!stopped) window.setTimeout(poll, pollMs);
  }

  function poll() {
    fetch(url, {
      method: "GET",
      credentials: "same-origin",
      cache: "no-store",
      headers: { "Accept": "application/json" }
    }).then(function (res) {
      if (!res.ok) throw new Error("inbox version: " + res.status);
      return res.json();
    }).then(function (data) {
      if (!data || typeof data !== "object") return;
      var count = typeof data.total === "number" ? data.total : total;
      var id = typeof data.newest === "string" ? data.newest : "";
      if (count > total || (id !== "" && id !== newest)) {
        stopped = true;
        arrive(Math.max(1, count - total), seconds);
        return;
      }
      schedule();
    }).catch(schedule);
  }

  var arrived = false;

  function arrive(count, secs) {
    if (arrived) return;
    arrived = true;

    var wrap = document.createElement("div");
    wrap.className = "arrival";
    wrap.setAttribute("role", "status");
    wrap.setAttribute("aria-live", "polite");

    var bar = document.createElement("div");
    bar.className = "arrival-bar";
    var fill = document.createElement("span");
    bar.appendChild(fill);
    wrap.appendChild(bar);
    // Put the live region in the document before filling it so assistive
    // technology announces the new request instead of a silent mutation.
    document.body.appendChild(wrap);

    var note = document.createElement("div");
    note.className = "arrival-note";
    note.appendChild(document.createTextNode(
      count + (count === 1 ? " new request" : " new requests") +
      " in the inbox · returning in "
    ));
    var clock = document.createElement("b");
    clock.textContent = String(secs);
    note.appendChild(clock);
    note.appendChild(document.createTextNode("s"));
    wrap.appendChild(note);

    var reduced = window.matchMedia &&
      window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    if (!reduced && typeof fill.animate === "function") {
      fill.animate(
        [
          { transform: "scaleX(0)" },
          { transform: "scaleX(1)", offset: 0.5 },
          { transform: "scaleX(0)" }
        ],
        { duration: secs * 1000, easing: "ease-in-out", fill: "forwards" }
      );
    }

    var deadline = Date.now() + secs * 1000;
    function tick() {
      var left = Math.max(0, Math.ceil((deadline - Date.now()) / 1000));
      clock.textContent = String(left);
      if (left <= 0) {
        window.location.assign(back);
        return;
      }
      window.setTimeout(tick, 250);
    }
    tick();
  }

  // Let the result paint before the first request.
  window.setTimeout(poll, pollMs);
})();
