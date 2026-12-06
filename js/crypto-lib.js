/* LockTalk crypto-lib.js
   Real Web Crypto API (SubtleCrypto) only — no custom cryptographic code.
   AES-256-GCM (message encryption), X25519 (key exchange), Ed25519 (signatures),
   RSA-2048-OAEP (identity key wrapping), PBKDF2 (password -> wrapping key).
   Requires a browser with X25519/Ed25519 support in SubtleCrypto (recent
   Chrome/Edge; partial elsewhere) — see LockCrypto.supported().
*/
(function () {
  const te = new TextEncoder(), td = new TextDecoder();
  const b64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)));
  const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0)).buffer;

  async function supported() {
    try {
      await crypto.subtle.generateKey({ name: 'X25519' }, true, ['deriveBits']);
      await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
      return true;
    } catch (e) { return false; }
  }

  async function genAll() {
    const [x, ed, rsa] = await Promise.all([
      crypto.subtle.generateKey({ name: 'X25519' }, true, ['deriveBits']),
      crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']),
      crypto.subtle.generateKey(
        { name: 'RSA-OAEP', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
        true, ['wrapKey', 'unwrapKey']
      ),
    ]);
    return { x25519: x, ed25519: ed, rsa };
  }

  async function deriveWrappingKey(password, saltB64) {
    const salt = saltB64 ? new Uint8Array(unb64(saltB64)) : crypto.getRandomValues(new Uint8Array(16));
    const base = await crypto.subtle.importKey('raw', te.encode(password), 'PBKDF2', false, ['deriveKey']);
    const key = await crypto.subtle.deriveKey(
      { name: 'PBKDF2', salt, iterations: 210000, hash: 'SHA-256' },
      base, { name: 'AES-GCM', length: 256 }, false, ['wrapKey', 'unwrapKey']
    );
    return { key, saltB64: b64(salt) };
  }

  async function wrapPriv(privateKey, wrapKeyObj) {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const data = await crypto.subtle.wrapKey('pkcs8', privateKey, wrapKeyObj, { name: 'AES-GCM', iv });
    return { ivB64: b64(iv), dataB64: b64(data) };
  }

  async function unwrapPriv(wrapped, wrapKeyObj, algoName, usages) {
    const iv = new Uint8Array(unb64(wrapped.ivB64));
    const data = unb64(wrapped.dataB64);
    const algoImport = algoName === 'RSA-OAEP'
      ? { name: 'RSA-OAEP', hash: 'SHA-256' }
      : { name: algoName };
    return crypto.subtle.unwrapKey('pkcs8', data, wrapKeyObj, { name: 'AES-GCM', iv }, algoImport, true, usages);
  }

  async function exportPub(publicKey) {
    return b64(await crypto.subtle.exportKey('spki', publicKey));
  }
  async function importPub(spkiB64, algoName) {
    const algo = algoName === 'RSA-OAEP' ? { name: 'RSA-OAEP', hash: 'SHA-256' } : { name: algoName };
    const usages = algoName === 'X25519' ? [] : algoName === 'Ed25519' ? ['verify'] : ['wrapKey'];
    return crypto.subtle.importKey('spki', unb64(spkiB64), algo, true, usages);
  }

  async function sharedAesKey(myX25519Priv, theirX25519PubSpkiB64) {
    const theirPub = await importPub(theirX25519PubSpkiB64, 'X25519');
    const bits = await crypto.subtle.deriveBits({ name: 'X25519', public: theirPub }, myX25519Priv, 256);
    const hkdfKey = await crypto.subtle.importKey('raw', bits, 'HKDF', false, ['deriveKey']);
    return crypto.subtle.deriveKey(
      { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info: te.encode('LockTalk-v1') },
      hkdfKey, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']
    );
  }

  async function encryptText(aesKey, plaintext) {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, aesKey, te.encode(plaintext));
    return { ivB64: b64(iv), ctB64: b64(ct) };
  }
  async function decryptText(aesKey, ivB64, ctB64) {
    const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: new Uint8Array(unb64(ivB64)) }, aesKey, unb64(ctB64));
    return td.decode(pt);
  }

  async function sign(ed25519Priv, text) {
    return b64(await crypto.subtle.sign('Ed25519', ed25519Priv, te.encode(text)));
  }
  async function verify(ed25519PubSpkiB64, text, sigB64) {
    const pub = await importPub(ed25519PubSpkiB64, 'Ed25519');
    return crypto.subtle.verify('Ed25519', pub, unb64(sigB64), te.encode(text));
  }

  async function fingerprint(spkiB64) {
    const hash = await crypto.subtle.digest('SHA-256', unb64(spkiB64));
    const hex = [...new Uint8Array(hash)].map((b) => b.toString(16).padStart(2, '0')).join('');
    return hex.slice(0, 16).toUpperCase().match(/.{1,4}/g).join(' ');
  }

  window.LockCrypto = {
    b64, unb64, supported, genAll, deriveWrappingKey, wrapPriv, unwrapPriv,
    exportPub, importPub, sharedAesKey, encryptText, decryptText, sign, verify, fingerprint,
  };
})();
