/* DirectGaz – accès protégé par code */
(function () {
  var KEY = 'dg_k';
  function b64(s) { var b = atob(s), u = new Uint8Array(b.length); for (var i = 0; i < b.length; i++) u[i] = b.charCodeAt(i); return u; }
  function toB64(buf) { var u = new Uint8Array(buf), s = ''; for (var i = 0; i < u.length; i++) s += String.fromCharCode(u[i]); return btoa(s); }
  function store() { try { return sessionStorage; } catch (e) { return null; } }

  async function derive(code, salt) {
    var base = await crypto.subtle.importKey('raw', new TextEncoder().encode(code.trim().toUpperCase()), 'PBKDF2', false, ['deriveKey']);
    return crypto.subtle.deriveKey({ name: 'PBKDF2', salt: b64(salt), iterations: 200000, hash: 'SHA-256' }, base, { name: 'AES-GCM', length: 256 }, true, ['decrypt']);
  }
  async function decrypt(key, blob) {
    var pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b64(blob.iv) }, key, b64(blob.ct));
    return new TextDecoder().decode(pt);
  }
  async function savedKey() {
    var s = store(), raw = s && s.getItem(KEY);
    if (!raw) return null;
    return crypto.subtle.importKey('raw', b64(raw), { name: 'AES-GCM' }, true, ['decrypt']);
  }

  window.DGGate = {
    /* Page protégée : déchiffre et affiche, sinon renvoie vers la page d'accès */
    open: async function (blob) {
      var here = location.pathname.split('/').pop() || 'accueil.html';
      try {
        var key = await savedKey();
        if (!key) throw 0;
        var html = await decrypt(key, blob);
        document.open(); document.write(html); document.close();
      } catch (e) {
        (window.top || window).location.href = 'index.html?next=' + encodeURIComponent(here);
      }
    },
    /* Page d'accès : vérifie le code */
    login: async function (code, cfg) {
      var key = await derive(code, cfg.salt);
      var ok = await decrypt(key, cfg.check).catch(function () { return null; });
      if (ok !== 'ok') return false;
      var s = store(); if (s) s.setItem(KEY, toB64(await crypto.subtle.exportKey('raw', key)));
      return true;
    },
    logout: function () { var s = store(); if (s) s.removeItem(KEY); location.href = 'index.html'; }
  };
})();
