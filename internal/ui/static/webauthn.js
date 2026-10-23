// WebAuthn (security key / passkey) registration and sign-in for Drawbridge pages.
// The server sends options with binary fields as base64url; the browser API needs
// ArrayBuffers, and the server expects the response back as base64url JSON.
(function () {
  "use strict";

  function toBuf(s) {
    s = s.replace(/-/g, "+").replace(/_/g, "/");
    while (s.length % 4) s += "=";
    var bin = atob(s), out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out.buffer;
  }

  function toB64(buf) {
    var bytes = new Uint8Array(buf), bin = "";
    for (var i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  function decodeList(list) {
    return (list || []).map(function (c) { return Object.assign({}, c, { id: toBuf(c.id) }); });
  }

  function post(url, body) {
    return fetch(url, {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body || {})
    }).then(function (r) {
      if (!r.ok) throw new Error("request failed: " + r.status);
      return r.json();
    });
  }

  function fail(err) {
    console.error(err);
    var el = document.getElementById("webauthn-error");
    if (el) el.hidden = false; else alert("Security key verification failed.");
  }

  function register(btn) {
    var label = document.getElementById("label");
    post(btn.dataset.begin, { label: label ? label.value : "" }).then(function (opts) {
      var pk = opts.publicKey;
      pk.challenge = toBuf(pk.challenge);
      pk.user.id = toBuf(pk.user.id);
      pk.excludeCredentials = decodeList(pk.excludeCredentials);
      return navigator.credentials.create({ publicKey: pk });
    }).then(function (cred) {
      return post(btn.dataset.finish, {
        id: cred.id,
        rawId: toB64(cred.rawId),
        type: cred.type,
        response: {
          attestationObject: toB64(cred.response.attestationObject),
          clientDataJSON: toB64(cred.response.clientDataJSON),
          transports: cred.response.getTransports ? cred.response.getTransports() : []
        }
      });
    }).then(function (res) { location.href = res.next; }).catch(fail);
  }

  function login(btn) {
    post(btn.dataset.begin).then(function (opts) {
      var pk = opts.publicKey;
      pk.challenge = toBuf(pk.challenge);
      pk.allowCredentials = decodeList(pk.allowCredentials);
      return navigator.credentials.get({ publicKey: pk });
    }).then(function (cred) {
      return post(btn.dataset.finish, {
        id: cred.id,
        rawId: toB64(cred.rawId),
        type: cred.type,
        response: {
          authenticatorData: toB64(cred.response.authenticatorData),
          clientDataJSON: toB64(cred.response.clientDataJSON),
          signature: toB64(cred.response.signature),
          userHandle: cred.response.userHandle ? toB64(cred.response.userHandle) : null
        }
      });
    }).then(function (res) { location.href = res.next; }).catch(fail);
  }

  var reg = document.getElementById("webauthn-register");
  if (reg) reg.addEventListener("click", function () { register(reg); });
  var log = document.getElementById("webauthn-login");
  if (log) log.addEventListener("click", function () { login(log); });
})();
