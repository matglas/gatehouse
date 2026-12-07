(function () {
  "use strict";

  var root = document.getElementById("gatehouse-proof");
  if (!root) return;

  // Copy buttons: progressive enhancement only. Without JavaScript the
  // command stays visible and can be selected by hand.
  function select(el) {
    var range = document.createRange();
    range.selectNodeContents(el);
    var sel = window.getSelection();
    if (!sel) return;
    sel.removeAllRanges();
    sel.addRange(range);
  }

  document.querySelectorAll("[data-copy]").forEach(function (btn) {
    btn.addEventListener("click", function () {
      var el = document.getElementById(btn.getAttribute("data-copy"));
      if (!el) return;
      var text = el.textContent;
      var done = function () {
        btn.textContent = "Copied";
        setTimeout(function () { btn.textContent = "Copy"; }, 1500);
      };
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(done, function () {
          select(el);
          done();
        });
      } else {
        select(el);
        done();
      }
    });
  });

  // Poll without reloading the page: a reload would clear a half-typed
  // passphrase. The confirm URL answers 200 while the ceremony is live and a
  // redirect once the token is consumed or expires. An opaque redirect is
  // enough to know the proof landed.
  var polling = true;

  async function poll() {
    if (!polling) return;
    try {
      var res = await fetch(window.location.pathname, {
        redirect: "manual",
        cache: "no-store",
        credentials: "same-origin"
      });
      if (res.type === "opaqueredirect" || res.status === 0 || res.redirected) {
        polling = false;
        window.location = root.getAttribute("data-redirect");
        return;
      }
      // A live ceremony answers 200 on the confirm URL. If the response URL
      // is the request page, the proof already landed even when the browser
      // followed the redirect instead of exposing it as opaque.
      if (res.url && res.url !== window.location.href) {
        polling = false;
        window.location = root.getAttribute("data-redirect");
        return;
      }
    } catch (err) {
      // Some browsers do not expose a manual redirect. Follow once and use
      // the redirected flag instead; a live ceremony answers 200.
      try {
        var followed = await fetch(window.location.pathname, {
          cache: "no-store",
          credentials: "same-origin"
        });
        if (followed.redirected) {
          polling = false;
          window.location = root.getAttribute("data-redirect");
          return;
        }
      } catch (err2) {
        // Transient network error; try again.
      }
    }
    if (polling) setTimeout(poll, 2000);
  }

  setTimeout(poll, 2000);
})();
