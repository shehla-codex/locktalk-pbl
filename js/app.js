/* LockTalk dashboard — Stage 1
   Mock contacts and conversations only. Stage 2 replaces this with real
   X25519 + AES-256-GCM encrypted messaging (see crypto-lib.js, coming then).
*/
(function () {
  const state = {
    filter: 'all',
    query: '',
    selectedId: 'maya',
    contacts: [
      { id: 'maya', name: 'Maya Chen', avatar: '🦋', online: true, unread: 2,
        messages: [
          { from: 'them', text: 'Hey, did you review the new PBL plan?', time: '10:14 AM' },
          { from: 'me', text: 'Yes — pushing the final commit tonight.', time: '10:16 AM' },
          { from: 'them', text: 'Perfect, see you at the demo 🔒', time: '10:17 AM' },
        ] },
      { id: 'omar', name: 'Omar Raza', avatar: '🛡️', online: true, unread: 0,
        messages: [ { from: 'them', text: 'Standup in 10.', time: '9:40 AM' } ] },
      { id: 'priya', name: 'Priya Oberoi', avatar: '🌙', online: false, unread: 1,
        messages: [ { from: 'them', text: 'Can you re-share the encrypted notes?', time: 'Yesterday' } ] },
    ],
  };

  const contactList = document.getElementById('contactList');
  const messagesEl = document.getElementById('messages');
  const chatAvatar = document.getElementById('chatAvatar');
  const chatName = document.getElementById('chatName');
  const chatSub = document.getElementById('chatSub');
  const draft = document.getElementById('draft');

  function visibleContacts() {
    const q = state.query.toLowerCase();
    return state.contacts
      .filter((c) => (state.filter === 'unread' ? c.unread > 0 : true))
      .filter((c) => c.name.toLowerCase().includes(q));
  }

  function renderContacts() {
    contactList.innerHTML = '';
    for (const c of visibleContacts()) {
      const row = document.createElement('div');
      row.className = 'contact-row' + (c.id === state.selectedId ? ' selected' : '');
      row.innerHTML = `
        <div class="avatar">${c.avatar}${c.online ? '<span class="online-dot"></span>' : ''}</div>
        <div class="contact-main">
          <div class="contact-name">${c.name}</div>
          <div class="contact-preview">${c.messages[c.messages.length - 1]?.text || 'No messages yet'}</div>
        </div>
        ${c.unread ? `<span class="unread-badge">${c.unread}</span>` : ''}
      `;
      row.addEventListener('click', () => {
        c.unread = 0;
        state.selectedId = c.id;
        renderContacts();
        renderChat();
      });
      contactList.appendChild(row);
    }
  }

  function renderChat() {
    const c = state.contacts.find((x) => x.id === state.selectedId);
    if (!c) {
      chatAvatar.textContent = '🔒'; chatName.textContent = 'No conversation selected'; chatSub.textContent = '';
      messagesEl.innerHTML = '<p class="empty-state">Select a contact to start an encrypted conversation.</p>';
      return;
    }
    chatAvatar.textContent = c.avatar;
    chatName.textContent = c.name;
    chatSub.textContent = c.online ? 'Online now' : 'Offline';
    messagesEl.innerHTML = '';
    for (const m of c.messages) {
      const row = document.createElement('div');
      row.className = 'msg-row ' + (m.from === 'me' ? 'mine' : 'theirs');
      row.innerHTML = `<div class="bubble"><div class="bubble-text"></div><div class="bubble-time">${m.time}</div></div>`;
      row.querySelector('.bubble-text').textContent = m.text; // textContent avoids any HTML injection from typed messages
      messagesEl.appendChild(row);
    }
    messagesEl.scrollTop = messagesEl.scrollHeight;
  }

  document.querySelectorAll('.tab').forEach((tab) => {
    tab.addEventListener('click', () => {
      document.querySelectorAll('.tab').forEach((t) => t.classList.remove('active'));
      tab.classList.add('active');
      state.filter = tab.dataset.filter;
      renderContacts();
    });
  });

  document.getElementById('search').addEventListener('input', (e) => {
    state.query = e.target.value;
    renderContacts();
  });

  function send() {
    const text = draft.value.trim();
    if (!text) return;
    const c = state.contacts.find((x) => x.id === state.selectedId);
    if (!c) return;
    c.messages.push({ from: 'me', text, time: 'Now' });
    draft.value = '';
    renderChat();
    renderContacts();
  }
  document.getElementById('sendBtn').addEventListener('click', send);
  draft.addEventListener('keydown', (e) => { if (e.key === 'Enter') send(); });

  renderContacts();
  renderChat();
})();
