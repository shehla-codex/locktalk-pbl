/* LockTalk dashboard — Stage 2
   Real X25519 + Ed25519 + AES-256-GCM end-to-end encryption via crypto-lib.js.
   Two "users" = two registered identities tested in two separate browser tabs
   (or two people on two machines both opening the deployed GitHub Pages site —
   note: on two different machines each has its own localStorage, so for a true
   cross-device test you still need a shared backend; this demo proves the
   cryptography is real, within the storage this one browser/profile shares).
*/
(function () {
  const AVATARS = ['🦋', '🛡️', '🌙', '🦊', '🌊', '🍃', '⭐', '🔥'];
  let session = null; // { uid, xPriv, edPriv, edPub } — kept in memory only, never stored
  const state = { contacts: [], selectedId: null, messages: [] };

  const lockScreen = document.getElementById('lockScreen');
  const dashRoot = document.getElementById('dashRoot');
  const lockErr = document.getElementById('lockError');
  const unlockBtn = document.getElementById('unlockBtn');
  const myNameEl = document.getElementById('myName');
  const myIdEl = document.getElementById('myId');
  const contactList = document.getElementById('contactList');
  const messagesEl = document.getElementById('messages');
  const chatAvatar = document.getElementById('chatAvatar');
  const chatName = document.getElementById('chatName');
  const chatSub = document.getElementById('chatSub');
  const draft = document.getElementById('draft');
  const tamperBanner = document.getElementById('tamperBanner');

  function users() { return JSON.parse(localStorage.getItem('locktalk_users') || '[]'); }
  function allMessages() { return JSON.parse(localStorage.getItem('locktalk_messages') || '[]'); }
  function saveMessages(arr) { localStorage.setItem('locktalk_messages', JSON.stringify(arr)); }

  // ---------------------------------------------------------------- login ---
  unlockBtn.addEventListener('click', async () => {
    const uid = document.getElementById('luid').value.trim().toLowerCase();
    const pw = document.getElementById('lpw').value;
    lockErr.hidden = true;
    const rec = users().find((u) => u.userId === uid);
    if (!rec) { lockErr.textContent = 'No such User ID. Register first.'; lockErr.hidden = false; return; }
    unlockBtn.disabled = true; unlockBtn.textContent = 'Unlocking…';
    try {
      const wrap = await LockCrypto.deriveWrappingKey(pw, rec.saltB64);
      const edPriv = await LockCrypto.unwrapPriv(rec.wrapped.ed25519, wrap.key, 'Ed25519', ['sign']);
      const xPriv = await LockCrypto.unwrapPriv(rec.wrapped.x25519, wrap.key, 'X25519', ['deriveBits']);
      session = { uid, xPriv, edPriv, edPub: rec.pub.ed25519 };
      myNameEl.textContent = rec.displayName;
      myIdEl.textContent = uid;
      lockScreen.hidden = true;
      dashRoot.hidden = false;
      await refreshAll();
    } catch (e) {
      unlockBtn.disabled = false; unlockBtn.textContent = 'Login';
      lockErr.textContent = 'Incorrect master password (key unwrap failed).';
      lockErr.hidden = false;
    }
  });

  document.getElementById('logoutLink').addEventListener('click', (e) => {
    e.preventDefault();
    session = null;
    location.reload(); // real session semantics: reload always returns to the lock screen
  });

  // ---------------------------------------------------- conversations/crypto ---
  async function getConversation(otherUid) {
    const rec = users().find((u) => u.userId === otherUid);
    if (!rec) return [];
    const shared = await LockCrypto.sharedAesKey(session.xPriv, rec.pub.x25519);
    const mine = session.uid;
    const pair = allMessages().filter((m) => (m.from === mine && m.to === otherUid) || (m.from === otherUid && m.to === mine));
    const out = [];
    for (const m of pair) {
      let text, ok = true;
      try {
        const signerPub = m.from === mine ? session.edPub : rec.pub.ed25519;
        const good = await LockCrypto.verify(signerPub, m.ivB64 + m.ctB64, m.sigB64);
        if (!good) throw new Error('signature mismatch');
        text = await LockCrypto.decryptText(shared, m.ivB64, m.ctB64);
      } catch (e) {
        ok = false; text = '⚠ rejected — signature or AES-GCM integrity check failed';
      }
      out.push({ mine: m.from === mine, text, time: m.time, ok });
    }
    return out;
  }

  async function computeContacts() {
    const others = users().filter((u) => u.userId !== session.uid);
    const list = [];
    for (const u of others) {
      const conv = await getConversation(u.userId);
      list.push({
        userId: u.userId, displayName: u.displayName,
        avatar: AVATARS[u.userId.charCodeAt(0) % AVATARS.length],
        lastMsg: conv.length ? conv[conv.length - 1].text : 'No messages yet',
      });
    }
    return list;
  }

  function renderContacts() {
    contactList.innerHTML = '';
    if (!state.contacts.length) {
      contactList.innerHTML = '<p style="font-size:12.5px;color:var(--text-2);padding:14px">No other identities registered yet. Open Register in another tab to create a second account.</p>';
      return;
    }
    for (const c of state.contacts) {
      const row = document.createElement('div');
      row.className = 'contact-row' + (c.userId === state.selectedId ? ' selected' : '');
      row.innerHTML = `
        <div class="avatar">${c.avatar}</div>
        <div class="contact-main">
          <div class="contact-name"></div>
          <div class="contact-preview"></div>
        </div>`;
      row.querySelector('.contact-name').textContent = c.displayName;
      row.querySelector('.contact-preview').textContent = c.lastMsg;
      row.addEventListener('click', () => loadConversation(c.userId));
      contactList.appendChild(row);
    }
  }

  function renderMessages() {
    const c = state.contacts.find((x) => x.userId === state.selectedId);
    if (!c) {
      chatAvatar.textContent = '🔒'; chatName.textContent = 'No conversation selected'; chatSub.textContent = '';
      messagesEl.innerHTML = '<p class="empty-state">Select a contact to start an encrypted conversation.</p>';
      return;
    }
    chatAvatar.textContent = c.avatar;
    chatName.textContent = c.displayName;
    chatSub.textContent = 'X25519 + AES-256-GCM session key';
    messagesEl.innerHTML = '';
    for (const m of state.messages) {
      const row = document.createElement('div');
      row.className = 'msg-row ' + (m.mine ? 'mine' : 'theirs');
      const bubbleStyle = !m.ok ? 'background:#2b2b2b;color:#ffd4d4;' : '';
      row.innerHTML = `<div class="bubble"><div class="bubble-text" style="${bubbleStyle}"></div><div class="bubble-time">${m.time}</div></div>`;
      row.querySelector('.bubble-text').textContent = m.text;
      messagesEl.appendChild(row);
    }
    messagesEl.scrollTop = messagesEl.scrollHeight;
  }

  async function loadConversation(uid) {
    state.selectedId = uid;
    state.messages = await getConversation(uid);
    tamperBanner.hidden = true;
    renderContacts();
    renderMessages();
  }

  async function refreshAll() {
    state.contacts = await computeContacts();
    if (!state.selectedId && state.contacts[0]) state.selectedId = state.contacts[0].userId;
    state.messages = state.selectedId ? await getConversation(state.selectedId) : [];
    renderContacts();
    renderMessages();
  }
  document.getElementById('refreshBtn').addEventListener('click', refreshAll);

  // ------------------------------------------------------------------ send ---
  async function send() {
    const text = draft.value.trim();
    if (!text || !state.selectedId) return;
    const rec = users().find((u) => u.userId === state.selectedId);
    if (!rec) return;
    const shared = await LockCrypto.sharedAesKey(session.xPriv, rec.pub.x25519);
    const enc = await LockCrypto.encryptText(shared, text);
    const sigB64 = await LockCrypto.sign(session.edPriv, enc.ivB64 + enc.ctB64);
    const all = allMessages();
    all.push({
      id: Date.now() + '-' + Math.random().toString(36).slice(2),
      from: session.uid, to: rec.userId, ivB64: enc.ivB64, ctB64: enc.ctB64, sigB64,
      time: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
    });
    saveMessages(all);
    draft.value = '';
    await refreshAll();
  }
  document.getElementById('sendBtn').addEventListener('click', send);
  draft.addEventListener('keydown', (e) => { if (e.key === 'Enter') send(); });

  // --------------------------------------------------------- tamper demo ---
  document.getElementById('tamperBtn').addEventListener('click', async () => {
    const sel = state.selectedId;
    if (!sel) { return showTamper('Select a conversation first.'); }
    const incoming = allMessages().filter((m) => m.from === sel && m.to === session.uid);
    if (!incoming.length) { return showTamper('No incoming message from this contact yet to tamper with.'); }
    const target = incoming[incoming.length - 1];
    const chars = target.ctB64.split('');
    const i = Math.floor(chars.length / 2);
    chars[i] = chars[i] === 'A' ? 'B' : 'A';
    const tamperedCt = chars.join('');
    const rec = users().find((u) => u.userId === sel);
    const shared = await LockCrypto.sharedAesKey(session.xPriv, rec.pub.x25519);
    try {
      await LockCrypto.decryptText(shared, target.ivB64, tamperedCt);
      showTamper('Unexpected: tampered ciphertext was accepted (this should not happen).');
    } catch (e) {
      showTamper('⚠ Tampered ciphertext correctly REJECTED — AES-GCM authentication tag mismatch (' + e.message + ').');
    }
  });
  function showTamper(msg) { tamperBanner.textContent = msg; tamperBanner.hidden = false; }
})();
