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
  const loggedThreatIds = new Set(); // avoid re-logging the same message's threat verdict on every re-render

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

  function logEvent(type, detail) {
    const events = JSON.parse(localStorage.getItem('locktalk_events') || '[]');
    events.push({ time: new Date().toLocaleString([], { hour: '2-digit', minute: '2-digit', month: 'short', day: 'numeric' }),
      uid: session ? session.uid : '-', type, detail });
    if (events.length > 200) events.shift(); // keep the log bounded
    localStorage.setItem('locktalk_events', JSON.stringify(events));
  }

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
      showModelInfo();
      logEvent('LOGIN', `${uid} unlocked their session (keys verified via PBKDF2 + AES-GCM unwrap)`);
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
      let text = '', sigValid = false, decryptOk = true;
      const signerPub = m.from === mine ? session.edPub : rec.pub.ed25519;
      try {
        sigValid = await LockCrypto.verify(signerPub, m.ivB64 + m.ctB64, m.sigB64);
      } catch (e) { sigValid = false; }
      if (sigValid) {
        try {
          text = await LockCrypto.decryptText(shared, m.ivB64, m.ctB64);
        } catch (e) { decryptOk = false; }
      } else {
        decryptOk = false;
      }
      const ok = sigValid && decryptOk;
      out.push({
        id: m.id, mine: m.from === mine, from: m.from, to: m.to, time: m.time,
        text: ok ? text : '⚠ rejected — signature or AES-GCM integrity check failed',
        ok, sigValid, decryptOk,
        ivB64: m.ivB64, ctB64: m.ctB64, sigB64: m.sigB64,
      });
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
      row.innerHTML = `<div class="bubble"><div class="bubble-text" style="${bubbleStyle}"></div><div class="bubble-time"></div></div>`;
      row.querySelector('.bubble-text').textContent = m.text;
      row.querySelector('.bubble-time').textContent = m.time;

      // AI Threat Detection: runs locally, only on already-decrypted plaintext.
      if (m.ok && window.LockTalkThreat) {
        const verdict = LockTalkThreat.classify(m.text);
        m.threat = verdict; // kept on the message object for the Security Inspector (Stage 3 part 2)
        if (verdict.label !== 'safe' && m.id && !loggedThreatIds.has(m.id)) {
          loggedThreatIds.add(m.id);
          logEvent('THREAT_DETECTED', `${verdict.label.toUpperCase()} (${Math.round(verdict.confidence * 100)}%) from ${m.mine ? 'me' : m.from} \u2014 ${verdict.reason}`);
        }
        if (verdict.label !== 'safe') {
          const badge = document.createElement('div');
          badge.className = 'threat-badge threat-' + verdict.label;
          badge.textContent = (verdict.label === 'malicious' ? '⛔ Malicious' : '⚠ Suspicious') +
            ' · ' + Math.round(verdict.confidence * 100) + '%';
          const reasonEl = document.createElement('div');
          reasonEl.className = 'threat-reason';
          reasonEl.textContent = verdict.reason;
          row.querySelector('.bubble').appendChild(badge);
          row.querySelector('.bubble').appendChild(reasonEl);
        }
      }
      row.style.cursor = 'pointer';
      row.title = 'Click to open in Security Inspector';
      row.addEventListener('click', () => openInspector(m, c));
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
    logEvent('MESSAGE_SENT', `${session.uid} \u2192 ${rec.userId} (encrypted, signed)`);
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
      logEvent('TAMPER_TEST', 'UNEXPECTED: tampered ciphertext was accepted');
    } catch (e) {
      showTamper('⚠ Tampered ciphertext correctly REJECTED — AES-GCM authentication tag mismatch (' + e.message + ').');
      logEvent('TAMPER_TEST', `Tampered ciphertext from ${sel} correctly rejected (AES-GCM auth failure)`);
    }
  });
  function showTamper(msg) { tamperBanner.textContent = msg; tamperBanner.hidden = false; }

  function showModelInfo() {
    const bar = document.getElementById('modelInfoBar');
    const info = window.LockTalkThreat && LockTalkThreat.modelInfo();
    if (!bar || !info) return;
    bar.textContent = `AI Threat Detection: Random Forest, ${info.nTrees} trees, trained on ${info.trainedOn} labeled demonstration examples \u2014 ` +
      `${(info.cvAccuracyMean * 100).toFixed(1)}% \u00b1 ${(info.cvAccuracyStd * 100).toFixed(1)}% cross-validated accuracy (small demo-scale dataset, not a production benchmark).`;
    bar.hidden = false;
  }

  // ------------------------------------------------------- sidebar views ---
  const navChats = document.getElementById('navChats');
  const navInspector = document.getElementById('navInspector');
  const navReports = document.getElementById('navReports');
  const chatsView = document.getElementById('chatsView');
  const inspectorView = document.getElementById('inspectorView');
  const reportsView = document.getElementById('reportsView');

  function showSidebarView(name) {
    [navChats, navInspector, navReports].forEach((el) => el && el.classList.remove('active'));
    [chatsView, inspectorView, reportsView].forEach((el) => el && (el.hidden = true));
    if (name === 'chats') { navChats.classList.add('active'); chatsView.hidden = false; }
    if (name === 'inspector') { navInspector.classList.add('active'); inspectorView.hidden = false; }
    if (name === 'reports') { navReports.classList.add('active'); reportsView.hidden = false; renderReports(); }
  }
  if (navChats) navChats.addEventListener('click', () => showSidebarView('chats'));
  if (navInspector) navInspector.addEventListener('click', () => showSidebarView('inspector'));
  if (navReports) navReports.addEventListener('click', () => showSidebarView('reports'));

  // ----------------------------------------------------- Security Inspector ---
  function openInspector(m, contact) {
    showSidebarView('inspector');
    const box = document.getElementById('inspectorDetail');
    const empty = document.getElementById('inspectorEmpty');
    empty.hidden = true; box.hidden = false;
    box.innerHTML = '';

    const section = (title) => {
      const h = document.createElement('div');
      h.style.cssText = 'font-size:11px;font-weight:700;color:var(--pink-deep);text-transform:uppercase;letter-spacing:.03em;margin:16px 0 6px';
      h.textContent = title; box.appendChild(h); return h;
    };
    const row = (label, value, color) => {
      const r = document.createElement('div');
      r.style.cssText = 'display:flex;justify-content:space-between;gap:10px;padding:4px 0;font-size:12.5px';
      const l = document.createElement('span'); l.style.color = 'var(--text-2)'; l.textContent = label;
      const v = document.createElement('span'); v.style.cssText = 'font-weight:600;text-align:right;word-break:break-word;max-width:60%';
      v.textContent = value; if (color) v.style.color = color;
      r.appendChild(l); r.appendChild(v); box.appendChild(r);
    };
    const mono = (title, text) => {
      section(title);
      const pre = document.createElement('div');
      pre.style.cssText = 'font-family:monospace;font-size:10.5px;background:var(--grey-light);border-radius:8px;padding:8px;word-break:break-all;max-height:90px;overflow-y:auto';
      pre.textContent = text; box.appendChild(pre);
    };

    section('Message Information');
    row('Sender', m.from);
    row('Recipient', m.to);
    row('Timestamp', m.time);
    row('Status', m.ok ? 'Delivered & Verified' : 'Rejected \u2014 tampering detected', m.ok ? '#1e8a4c' : '#b02a2a');

    section('Encryption Information');
    row('Cipher', 'AES-256-GCM \u2014 active');
    row('Key exchange', 'X25519 (ECDH) \u2014 active');
    row('Signature scheme', 'Ed25519 \u2014 active');

    section('Plaintext (visible to you only \u2014 the authorized local reader)');
    const pt = document.createElement('div');
    pt.style.cssText = 'font-size:12.5px;background:var(--pink-soft);border-radius:8px;padding:8px;word-break:break-word';
    pt.textContent = m.ok ? m.text : '(withheld \u2014 message failed verification)';
    box.appendChild(pt);

    mono('Ciphertext (what the relay/storage actually holds)', `iv: ${m.ivB64}\nciphertext: ${m.ctB64}`);

    section('Digital Signature');
    row('Ed25519 verification', m.sigValid ? 'VALID' : 'INVALID', m.sigValid ? '#1e8a4c' : '#b02a2a');
    if (!m.sigValid) row('Warning', '\u26a0 Signature does not match \u2014 possible tampering or spoofing', '#b02a2a');

    section('AI Threat Analysis');
    if (m.threat) {
      row('Classification', m.threat.label.toUpperCase(),
        m.threat.label === 'malicious' ? '#b02a2a' : m.threat.label === 'suspicious' ? '#a86a1a' : '#1e8a4c');
      row('Confidence', Math.round(m.threat.confidence * 100) + '%');
      const reasonRow = document.createElement('div');
      reasonRow.style.cssText = 'font-size:12px;color:var(--text-2);margin-top:4px';
      reasonRow.textContent = m.threat.reason;
      box.appendChild(reasonRow);
    } else {
      row('Classification', 'N/A \u2014 message was rejected before analysis');
    }
  }

  // ------------------------------------------------------- Security Reports ---
  async function renderReports() {
    const content = document.getElementById('reportsContent');
    content.innerHTML = '<p style="color:var(--text-2);font-size:12.5px">Analyzing conversations\u2026</p>';
    if (!session) { content.innerHTML = ''; return; }

    let safe = 0, suspicious = 0, malicious = 0, sigValid = 0, sigInvalid = 0, total = 0;
    for (const c of state.contacts) {
      const conv = await getConversation(c.userId);
      for (const m of conv) {
        total++;
        if (m.sigValid) sigValid++; else sigInvalid++;
        if (m.ok && window.LockTalkThreat) {
          const v = LockTalkThreat.classify(m.text);
          if (v.label === 'safe') safe++; else if (v.label === 'suspicious') suspicious++; else malicious++;
        }
      }
    }
    const events = JSON.parse(localStorage.getItem('locktalk_events') || '[]').slice(-8).reverse();
    const info = window.LockTalkThreat ? LockTalkThreat.modelInfo() : null;

    content.innerHTML = '';
    const card = (title, rows) => {
      const c = document.createElement('div');
      c.style.cssText = 'background:#fff;border:1px solid var(--border);border-radius:12px;padding:14px;margin-bottom:14px';
      const h = document.createElement('div');
      h.style.cssText = 'font-size:12px;font-weight:700;color:var(--pink-deep);margin-bottom:8px';
      h.textContent = title; c.appendChild(h);
      for (const [label, value, color] of rows) {
        const r = document.createElement('div');
        r.style.cssText = 'display:flex;justify-content:space-between;font-size:12px;padding:3px 0';
        r.innerHTML = `<span style="color:var(--text-2)"></span><span style="font-weight:700"></span>`;
        r.children[0].textContent = label; r.children[1].textContent = value;
        if (color) r.children[1].style.color = color;
        c.appendChild(r);
      }
      content.appendChild(c);
    };

    card('Account & Key Status', [
      ['Account', session.uid],
      ['X25519 key', 'Unwrapped this session'],
      ['Ed25519 key', 'Unwrapped this session'],
      ['RSA-2048 identity key', 'Generated at registration'],
      ['Session', 'In-memory only \u2014 ends on reload/logout'],
    ]);
    card('Encryption Status', [
      ['Message cipher', 'AES-256-GCM \u2014 Active', '#1e8a4c'],
      ['Key exchange', 'X25519 \u2014 Active', '#1e8a4c'],
      ['Signatures', 'Ed25519 \u2014 Active', '#1e8a4c'],
    ]);
    card('AI Threat Detection Summary (demonstration-scale)', [
      ['Messages analyzed', String(total)],
      ['Safe', String(safe), '#1e8a4c'],
      ['Suspicious', String(suspicious), '#a86a1a'],
      ['Malicious', String(malicious), '#b02a2a'],
      ...(info ? [['Model cross-val accuracy', `${(info.cvAccuracyMean * 100).toFixed(1)}% \u00b1 ${(info.cvAccuracyStd * 100).toFixed(1)}%`]] : []),
    ]);
    card('Digital Signature Verification', [
      ['Valid signatures', String(sigValid), '#1e8a4c'],
      ['Invalid / tampered', String(sigInvalid), sigInvalid ? '#b02a2a' : undefined],
    ]);

    const evCard = document.createElement('div');
    evCard.style.cssText = 'background:#fff;border:1px solid var(--border);border-radius:12px;padding:14px';
    const evH = document.createElement('div');
    evH.style.cssText = 'font-size:12px;font-weight:700;color:var(--pink-deep);margin-bottom:8px';
    evH.textContent = 'Recent Security Events (this device)';
    evCard.appendChild(evH);
    if (!events.length) {
      const p = document.createElement('div'); p.style.cssText = 'font-size:12px;color:var(--text-2)';
      p.textContent = 'No events logged yet.'; evCard.appendChild(p);
    } else {
      for (const e of events) {
        const row = document.createElement('div');
        row.style.cssText = 'font-size:11px;padding:5px 0;border-top:1px solid var(--grey-light)';
        row.innerHTML = `<div style="color:var(--text-2)"></div><div style="font-weight:600"></div>`;
        row.children[0].textContent = `${e.time} \u00b7 ${e.type}`;
        row.children[1].textContent = e.detail;
        evCard.appendChild(row);
      }
    }
    content.appendChild(evCard);
  }
})();
