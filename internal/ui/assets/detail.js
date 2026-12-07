// Detail-page focus and live-terminal watcher.
//
// The server renders the running step's rolling tail and sets a focus target.
// This script scrolls the active or finished step into view once, then polls a
// small JSON endpoint while the request is approved or running. It patches only
// the live <pre> (textContent, never markup) and reloads once when a step or
// the request state changes, so the server-rendered output and retrieval forms
// stay canonical. Without JavaScript the page falls back to <noscript> refresh.
(function () {
  "use strict";

  var root = document.getElementById("gh-detail");
  if (!root) return;

  // The progress bar sticks directly under the top bar. Measure the real
  // header instead of trusting a hard-coded height.
  var header = document.querySelector("header.top");
  if (header) {
    var syncTop = function () {
      document.documentElement.style.setProperty("--topbar-h", header.offsetHeight + "px");
    };
    syncTop();
    window.addEventListener("resize", syncTop);
  }

  var reduced = window.matchMedia &&
    window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  // One jump per page load. After that the human owns the scroll position.
  var focus = root.getAttribute("data-focus") || "";
  if (focus) {
    var target = document.getElementById(focus);
    if (target) {
      window.requestAnimationFrame(function () {
        target.scrollIntoView({
          block: "center",
          behavior: reduced ? "auto" : "smooth"
        });
      });
    }
  }

  var url = root.getAttribute("data-live-url") || "";
  if (!url || typeof window.fetch !== "function") return;

  var renderedState = root.getAttribute("data-state") || "";
  var initialSig = signature();
  var stopped = false;
  var failures = 0;
  var timer = null;

  function stepState(el) {
    var m = /(^|\s)s-([a-z_]+)/.exec(el.className || "");
    return m ? m[2] : "";
  }

  function signature() {
    var out = [];
    var steps = document.querySelectorAll("[data-step]");
    for (var i = 0; i < steps.length; i++) {
      out.push(steps[i].getAttribute("data-step") + ":" + stepState(steps[i]));
    }
    return out.join(",");
  }

  function snapshotSignature(data) {
    var steps = data.steps || [];
    var out = [];
    for (var i = 0; i < steps.length; i++) {
      out.push(steps[i].index + ":" + (steps[i].state || ""));
    }
    return out.join(",");
  }

  function schedule(ms) {
    if (stopped) return;
    if (timer) window.clearTimeout(timer);
    timer = window.setTimeout(poll, ms);
  }

  function paint(data) {
    var steps = data.steps || [];
    for (var i = 0; i < steps.length; i++) {
      var st = steps[i];
      if (st.state !== "running" || !st.live) continue;
      var pre = document.querySelector('[data-live-step="' + st.index + '"]');
      if (!pre || pre.textContent === st.live) continue;
      var nearBottom = pre.scrollHeight - pre.scrollTop - pre.clientHeight < 48;
      pre.textContent = st.live;
      if (nearBottom) pre.scrollTop = pre.scrollHeight;
    }
  }

  function poll() {
    fetch(url, {
      method: "GET",
      credentials: "same-origin",
      cache: "no-store",
      headers: { "Accept": "application/json" }
    }).then(function (res) {
      if (!res.ok) throw new Error("live: " + res.status);
      return res.json();
    }).then(function (data) {
      failures = 0;
      if (!data || typeof data !== "object") {
        schedule(1000);
        return;
      }
      var state = typeof data.state === "string" ? data.state : "";
      if (state !== renderedState || snapshotSignature(data) !== initialSig) {
        // A step started or finished, or the request moved to a result. Reload
        // so the server-rendered result, forms and focus target are canonical.
        stopped = true;
        window.location.reload();
        return;
      }
      paint(data);
      schedule(document.hidden ? 4000 : 1000);
    }).catch(function () {
      if (stopped) return;
      failures++;
      if (failures > 30) {
        stopped = true;
        return;
      }
      schedule(Math.min(5000, 1000 + failures * 500));
    });
  }

  document.addEventListener("visibilitychange", function () {
    if (document.hidden || stopped) return;
    schedule(150);
  });

  // Let the result paint before the first request.
  schedule(400);
})();
