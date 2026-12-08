// Inbox watcher.
//
// The inbox is server-rendered. This script polls the cheap version endpoint
// and reloads only when the inbox actually changed: a new request, or a
// request whose state moved. A quiet inbox never navigates, so the tab does
// not spin and the human keeps their scroll position. Without JavaScript the
// page still falls back to <noscript> refresh.
(function () {
  "use strict";

  var root = document.getElementById("gh-inbox");
  if (!root || typeof window.fetch !== "function") return;

  var url = root.getAttribute("data-version-url") || "";
  if (!url) return;

  var total = parseInt(root.getAttribute("data-total"), 10);
  var updated = parseInt(root.getAttribute("data-updated"), 10);
  var servedAt = parseInt(root.getAttribute("data-now"), 10);
  if (!isFinite(total)) total = 0;
  if (!isFinite(updated)) updated = 0;
  if (!isFinite(servedAt)) servedAt = 0;

  // Relative times are rendered from the server's clock. Keep that offset so
  // a client clock that is minutes off cannot make "4m ago" jump around.
  var drift = servedAt ? servedAt - Date.now() : 0;

  var pollMs = 5000;
  var maxBackoffMs = 30000;
  var ageTickMs = 30000;

  var stopped = false;
  var failures = 0;
  var timer = null;

  function schedule(ms) {
    if (stopped || document.hidden) return;
    if (timer) window.clearTimeout(timer);
    timer = window.setTimeout(poll, ms);
  }

  function changed(data) {
    if (!data || typeof data !== "object") return false;
    if (typeof data.total === "number" && data.total !== total) return true;
    if (typeof data.updated === "number" && data.updated !== updated) return true;
    return false;
  }

  function reload() {
    stopped = true;
    window.location.reload();
  }

  function poll() {
    timer = null;
    fetch(url, {
      method: "GET",
      credentials: "same-origin",
      cache: "no-store",
      headers: { "Accept": "application/json" }
    }).then(function (res) {
      // A remote session that expired lands on the login page rather than
      // JSON. Show it instead of backing off against an HTML body.
      if (res.redirected) {
        reload();
        throw new Error("inbox version: redirected");
      }
      if (!res.ok) throw new Error("inbox version: " + res.status);
      return res.json();
    }).then(function (data) {
      failures = 0;
      if (changed(data)) {
        reload();
        return;
      }
      schedule(pollMs);
    }).catch(function () {
      if (stopped) return;
      failures++;
      schedule(Math.min(maxBackoffMs, pollMs * (failures + 1)));
    });
  }

  // port of core.Ago: round to the nearest minute, then hours, then days.
  function ago(ts, now) {
    var d = now - ts;
    if (d < 0) d = 0;
    var m = Math.round(d / 60000);
    if (m < 1) return "just now";
    if (m < 60) return m + "m ago";
    var h = Math.round(m / 60);
    if (h < 24) return h + "h ago";
    return Math.round(h / 24) + "d ago";
  }

  function tickAges() {
    if (document.hidden) return;
    var now = Date.now() + drift;
    var els = document.querySelectorAll("[data-ts]");
    for (var i = 0; i < els.length; i++) {
      var ts = parseInt(els[i].getAttribute("data-ts"), 10);
      if (!isFinite(ts) || ts <= 0) continue;
      var text = ago(ts, now);
      if (els[i].textContent !== text) els[i].textContent = text;
    }
  }

  // A flash message belongs to the action that redirected here. Drop it from
  // the URL so a later reload does not resurrect it, but keep the filter.
  try {
    var query = new URLSearchParams(window.location.search);
    if (query.has("flash")) {
      query.delete("flash");
      var rest = query.toString();
      window.history.replaceState(null, "", window.location.pathname + (rest ? "?" + rest : ""));
    }
  } catch (err) {
    // Older browsers without URLSearchParams keep the flash; harmless.
  }

  document.addEventListener("visibilitychange", function () {
    if (stopped) return;
    if (document.hidden) {
      if (timer) {
        window.clearTimeout(timer);
        timer = null;
      }
      return;
    }
    // Sync at once: changes that arrived while the tab was hidden reload now.
    schedule(150);
  });

  window.setInterval(tickAges, ageTickMs);

  // Let the page paint before the first request.
  schedule(1000);
})();
