(function () {
  "use strict";

  var root = document.getElementById("gatehouse-setup");
  if (!root) return;
  var status = document.getElementById("gatehouse-status");
  var retry = document.getElementById("gatehouse-retry");
  var codeInput = document.getElementById("gatehouse-setup-code");

  function setStatus(text, bad) {
    if (!status) return;
    status.textContent = text;
    status.className = bad ? "fine warn" : "";
  }

  function toBytes(value) {
    if (value instanceof ArrayBuffer) return new Uint8Array(value);
    var s = String(value).replace(/-/g, "+").replace(/_/g, "/");
    while (s.length % 4) s += "=";
    var bin = atob(s);
    var out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  function b64url(buf) {
    var bytes = new Uint8Array(buf);
    var bin = "";
    for (var i = 0; i < bytes.length; i += 0x8000) {
      bin += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
    }
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  function attestationJSON(cred) {
    var r = cred.response;
    var out = {
      id: cred.id,
      rawId: b64url(cred.rawId),
      type: cred.type,
      response: {
        clientDataJSON: b64url(r.clientDataJSON),
        attestationObject: b64url(r.attestationObject),
        transports: r.getTransports ? r.getTransports() : []
      },
      clientExtensionResults: cred.getClientExtensionResults ? cred.getClientExtensionResults() : {}
    };
    if (cred.authenticatorAttachment) out.authenticatorAttachment = cred.authenticatorAttachment;
    return out;
  }

  async function run() {
    if (!window.PublicKeyCredential || !navigator.credentials) {
      setStatus("This browser does not support WebAuthn.", true);
      return;
    }
    var csrf = root.dataset.csrf;
    var setupCode = codeInput ? codeInput.value.trim() : "";
    if (!setupCode) {
      setStatus("Read the setup code from the state root outside nono and enter it first.", true);
      return;
    }
    setStatus("Waiting for Touch ID / passkey…", false);
    try {
      var begin = await fetch(root.dataset.begin, {
        method: "POST",
        headers: {
          "X-Gatehouse-CSRF": csrf,
          "X-Gatehouse-Setup-Code": setupCode
        },
        credentials: "same-origin"
      });
      var beginData = await begin.json().catch(function () { return {}; });
      if (!begin.ok) throw new Error(beginData.error || "could not start registration");

      var setup = beginData.setup;
      var publicKey = beginData.publicKey;
      publicKey.challenge = toBytes(publicKey.challenge);
      publicKey.user.id = toBytes(publicKey.user.id);
      if (publicKey.excludeCredentials) {
        publicKey.excludeCredentials = publicKey.excludeCredentials.map(function (c) {
          return Object.assign({}, c, { id: toBytes(c.id) });
        });
      }

      var credential = await navigator.credentials.create({ publicKey: publicKey });
      setStatus("Verifying…", false);
      var finish = await fetch(root.dataset.finish, {
        method: "POST",
        credentials: "same-origin",
        headers: {
          "Content-Type": "application/json",
          "X-Gatehouse-CSRF": csrf,
          "X-Gatehouse-Ceremony": setup
        },
        body: JSON.stringify(attestationJSON(credential))
      });
      var finishData = await finish.json().catch(function () { return {}; });
      if (!finish.ok || !finishData.ok) throw new Error(finishData.error || "registration failed");
      setStatus("Passkey registered. You can close this page and return to the request.", false);
    } catch (err) {
      setStatus("Not registered: " + (err && err.message ? err.message : err), true);
    }
  }

  if (retry) retry.addEventListener("click", run);
  run();
})();
