'use strict';

(async function initMacVise() {
  const api = window.macvise;
  const $ = (id) => document.getElementById(id);

  let settings = await api.getSettings();
  let profiles = await api.getProfiles();
  let editingProfileId = null;

  let localPath = await api.getHomeDir();
  let localParent = localPath;
  let localItems = [];
  let selectedLocal = null;

  let remotePath = '/';
  let remoteItems = [];
  let selectedRemote = null;

  let activeTab = 'sftp';
  let term = null;
  let fitAddon = null;
  let termReady = false;

  let chatRooms = [];
  let chatPeers = [];
  let chatMessages = [];
  let activeRoomId = 'general';
  let unreadTotal = 0;

  // Version
  const ver = await api.getAppVersion();
  $('versionBadge').textContent = `v${ver} · Windows`;

  // Thème
  function applyTheme(theme) {
    document.documentElement.setAttribute('data-theme', theme);
    $('loginThemeSelect').value = theme;
    $('wsThemeSelect').value = theme;
    $('obTheme').value = theme;
  }
  applyTheme(settings.theme || 'cyberpunk');
  $('chatNickInput').value = settings.chatNickname || '';

  // Assistant de premier lancement
  if (!settings.hasCompletedOnboarding) {
    $('obNick').value = settings.chatNickname || '';
    $('onboardingModal').classList.remove('hidden');
  }

  $('btnFinishOnboarding').addEventListener('click', async () => {
    const theme = $('obTheme').value;
    const nick = $('obNick').value.trim() || settings.chatNickname;
    settings = await api.saveSettings({ theme, chatNickname: nick, hasCompletedOnboarding: true });
    applyTheme(theme);
    $('chatNickInput').value = settings.chatNickname;
    $('onboardingModal').classList.add('hidden');
  });

  async function onThemeChange(theme) {
    settings = await api.saveSettings({ theme });
    applyTheme(theme);
  }
  $('loginThemeSelect').addEventListener('change', (e) => onThemeChange(e.target.value));
  $('wsThemeSelect').addEventListener('change', (e) => onThemeChange(e.target.value));

  $('chatNickInput').addEventListener('change', async (e) => {
    settings = await api.saveSettings({ chatNickname: e.target.value.trim() || 'Utilisateur' });
    renderChatMessages();
  });

  // MARK: - Profils SSH
  function renderProfiles() {
    const box = $('profilesList');
    box.innerHTML = '';
    if (!profiles.length) {
      box.innerHTML = '<div class="muted" style="padding:8px">Aucun serveur enregistré.</div>';
      return;
    }
    for (const p of profiles) {
      const el = document.createElement('div');
      el.className = 'profile-item' + (p.id === editingProfileId ? ' active' : '');
      el.innerHTML = `
        <div>
          <div style="font-weight:700;font-size:13px">${escapeHtml(p.name)}</div>
          <div class="profile-meta">${escapeHtml(p.username)}@${escapeHtml(p.host)}:${p.port}</div>
        </div>
        <button class="profile-del" title="Supprimer">✕</button>
      `;
      el.addEventListener('click', (ev) => {
        if (ev.target.classList.contains('profile-del')) return;
        loadProfileIntoForm(p);
      });
      el.addEventListener('dblclick', () => {
        loadProfileIntoForm(p);
        doConnect();
      });
      el.querySelector('.profile-del').addEventListener('click', async () => {
        profiles = await api.deleteProfile(p.id);
        if (editingProfileId === p.id) clearForm();
        renderProfiles();
      });
      box.appendChild(el);
    }
  }

  function loadProfileIntoForm(p) {
    editingProfileId = p.id;
    $('formTitle').textContent = p.name;
    $('fName').value = p.name;
    $('fHost').value = p.host;
    $('fPort').value = p.port;
    $('fUser').value = p.username;
    $('fAuth').value = p.authMethod || 'password';
    $('fKeyPath').value = p.keyPath || '';
    $('fPassword').value = '';
    $('fPassword').placeholder = p.hasSavedPassword ? '•••••••• (enregistré)' : '••••••••';
    $('fRemember').checked = Boolean(p.rememberPassword);
    syncAuthFields();
    renderProfiles();
  }

  function clearForm() {
    editingProfileId = null;
    $('formTitle').textContent = 'Nouvelle connexion SSH / SFTP';
    $('fName').value = '';
    $('fHost').value = '';
    $('fPort').value = '22';
    $('fUser').value = 'root';
    $('fAuth').value = 'password';
    $('fKeyPath').value = '';
    $('fPassword').value = '';
    $('fPassword').placeholder = '••••••••';
    $('fRemember').checked = true;
    syncAuthFields();
    renderProfiles();
  }

  function syncAuthFields() {
    const isKey = $('fAuth').value === 'key';
    $('keyPathWrap').classList.toggle('hidden', !isKey);
    $('pwdLabel').textContent = isKey ? 'Passphrase de la clé (optionnel)' : 'Mot de passe';
  }

  $('fAuth').addEventListener('change', syncAuthFields);
  $('btnNewProfile').addEventListener('click', clearForm);
  $('btnPickKey').addEventListener('click', async () => {
    const chosen = await api.pickKeyFile();
    if (chosen) $('fKeyPath').value = chosen;
  });

  function collectFormProfile() {
    return {
      id: editingProfileId,
      name: $('fName').value.trim(),
      host: $('fHost').value.trim(),
      port: Number($('fPort').value) || 22,
      username: $('fUser').value.trim(),
      authMethod: $('fAuth').value,
      keyPath: $('fKeyPath').value.trim(),
      password: $('fPassword').value,
      rememberPassword: $('fRemember').checked
    };
  }

  $('btnSaveProfile').addEventListener('click', async () => {
    const p = collectFormProfile();
    if (!p.host || !p.username) return showLoginError('Veuillez saisir un hôte et un utilisateur.');
    profiles = await api.saveProfile(p);
    const saved = profiles.find(x => x.host === p.host && x.username === p.username && x.port === p.port);
    if (saved) editingProfileId = saved.id;
    hideLoginError();
    renderProfiles();
  });

  function showLoginError(msg) {
    $('loginError').textContent = msg;
    $('loginError').classList.remove('hidden');
  }
  function hideLoginError() {
    $('loginError').classList.add('hidden');
  }

  async function doConnect() {
    const p = collectFormProfile();
    if (!p.host || !p.username) return showLoginError('Veuillez saisir un hôte et un utilisateur.');
    hideLoginError();
    $('btnConnect').disabled = true;
    $('btnConnect').textContent = 'Connexion…';
    try {
      if (p.rememberPassword) {
        profiles = await api.saveProfile(p);
        const saved = profiles.find(x => x.host === p.host && x.username === p.username && x.port === p.port);
        if (saved) { editingProfileId = saved.id; p.id = saved.id; }
        renderProfiles();
      }
      const res = await api.connect(p);
      remotePath = res.homePath || '/';
      $('connectedLabel').textContent = `${res.profile.name} — ${res.profile.username}@${res.profile.host}:${res.profile.port}`;
      $('loginView').classList.add('hidden');
      $('workspaceView').classList.remove('hidden');
      switchTab('sftp');
      await Promise.all([refreshLocal(), refreshRemote()]);
    } catch (err) {
      showLoginError(err.message || String(err));
    } finally {
      $('btnConnect').disabled = false;
      $('btnConnect').textContent = 'Se connecter';
    }
  }

  $('btnConnect').addEventListener('click', doConnect);
  $('btnDisconnect').addEventListener('click', async () => {
    await api.disconnect();
    onDisconnected();
  });

  function onDisconnected() {
    if (term) { term.dispose(); term = null; termReady = false; }
    $('workspaceView').classList.add('hidden');
    $('loginView').classList.remove('hidden');
  }

  // MARK: - Onglets
  function switchTab(tab) {
    activeTab = tab;
    document.querySelectorAll('.tab-btn').forEach(b => b.classList.toggle('active', b.dataset.tab === tab));
    document.querySelectorAll('.tab-pane').forEach(p => p.classList.toggle('active', p.id === `tab-${tab}`));
    if (tab === 'terminal') ensureTerminal();
    if (tab === 'chat') {
      unreadTotal = 0;
      updateUnreadBadge();
      scrollChatBottom();
    }
  }
  document.querySelectorAll('.tab-btn').forEach(b => b.addEventListener('click', () => switchTab(b.dataset.tab)));

  // MARK: - SFTP Local & Distant
  function formatSize(bytes) {
    if (!bytes) return '0 o';
    const units = ['o', 'Ko', 'Mo', 'Go'];
    let i = 0; let val = bytes;
    while (val >= 1024 && i < units.length - 1) { val /= 1024; i++; }
    return `${val.toFixed(i === 0 ? 0 : 1)} ${units[i]}`;
  }

  async function refreshLocal() {
    try {
      const res = await api.listLocal(localPath);
      localPath = res.currentPath;
      localParent = res.parentPath;
      localItems = res.items;
      selectedLocal = null;
      $('localPathInput').value = localPath;
      renderFileList($('localFileList'), localItems, (item) => { selectedLocal = item; }, async (item) => {
        if (item.isDir) { localPath = item.path; await refreshLocal(); }
      });
    } catch {}
  }

  async function refreshRemote() {
    try {
      remoteItems = await api.listRemote(remotePath);
      selectedRemote = null;
      $('remotePathInput').value = remotePath;
      renderFileList($('remoteFileList'), remoteItems, (item) => { selectedRemote = item; }, async (item) => {
        if (item.isDir) { remotePath = item.path; await refreshRemote(); }
      });
    } catch {}
  }

  function renderFileList(container, items, onSelect, onDblClick) {
    container.innerHTML = '';
    for (const item of items) {
      const row = document.createElement('div');
      row.className = 'file-row';
      row.innerHTML = `
        <span>${item.isDir ? '📁' : '📄'}</span>
        <span>${escapeHtml(item.name)}</span>
        <span class="file-size">${item.isDir ? '' : formatSize(item.size)}</span>
      `;
      row.addEventListener('click', () => {
        container.querySelectorAll('.file-row').forEach(r => r.classList.remove('selected'));
        row.classList.add('selected');
        onSelect(item);
      });
      row.addEventListener('dblclick', () => onDblClick(item));
      container.appendChild(row);
    }
  }

  $('btnLocalUp').addEventListener('click', () => { localPath = localParent; refreshLocal(); });
  $('btnLocalRefresh').addEventListener('click', refreshLocal);
  $('localPathInput').addEventListener('keydown', (e) => {
    if (e.key === 'Enter') { localPath = e.target.value.trim(); refreshLocal(); }
  });

  $('btnRemoteUp').addEventListener('click', () => {
    const parts = remotePath.replace(/\/+$/, '').split('/').filter(Boolean);
    parts.pop();
    remotePath = '/' + parts.join('/');
    refreshRemote();
  });
  $('btnRemoteRefresh').addEventListener('click', refreshRemote);
  $('remotePathInput').addEventListener('keydown', (e) => {
    if (e.key === 'Enter') { remotePath = e.target.value.trim() || '/'; refreshRemote(); }
  });

  $('btnUpload').addEventListener('click', async () => {
    if (!selectedLocal || selectedLocal.isDir) return alert('Sélectionnez un fichier local à envoyer.');
    const dest = (remotePath === '/' ? '' : remotePath.replace(/\/+$/, '')) + '/' + selectedLocal.name;
    await api.uploadFile(selectedLocal.path, dest);
    await refreshRemote();
  });

  $('btnDownload').addEventListener('click', async () => {
    if (!selectedRemote || selectedRemote.isDir) return alert('Sélectionnez un fichier distant à télécharger.');
    const sep = localPath.includes('\\') ? '\\' : '/';
    const dest = localPath.replace(/[\\/]+$/, '') + sep + selectedRemote.name;
    await api.downloadFile(selectedRemote.path, dest);
    await refreshLocal();
  });

  $('btnRemoteMkdir').addEventListener('click', async () => {
    const name = prompt('Nom du nouveau dossier distant :');
    if (!name || !name.trim()) return;
    const dest = (remotePath === '/' ? '' : remotePath.replace(/\/+$/, '')) + '/' + name.trim();
    await api.mkdirRemote(dest);
    await refreshRemote();
  });

  $('btnRemoteDelete').addEventListener('click', async () => {
    if (!selectedRemote) return;
    if (!confirm(`Supprimer « ${selectedRemote.name} » sur le serveur ?`)) return;
    await api.deleteRemote(selectedRemote.path, selectedRemote.isDir);
    await refreshRemote();
  });

  // MARK: - Terminal xterm.js
  async function ensureTerminal() {
    if (!term) {
      term = new window.Terminal({
        cursorBlink: true,
        fontFamily: 'Consolas, "Cascadia Code", monospace',
        fontSize: 13.5,
        theme: { background: '#070a10', foreground: '#eef6ff' }
      });
      fitAddon = new window.FitAddon.FitAddon();
      term.loadAddon(fitAddon);
      term.open($('terminalContainer'));
      term.onData(data => api.writeShell(data));
      window.addEventListener('resize', () => {
        if (activeTab === 'terminal' && fitAddon && term) {
          fitAddon.fit();
          api.resizeShell(term.cols, term.rows);
        }
      });
    }
    setTimeout(async () => {
      fitAddon.fit();
      if (!termReady) {
        termReady = true;
        await api.openShell(term.cols, term.rows);
      } else {
        api.resizeShell(term.cols, term.rows);
      }
      term.focus();
    }, 60);
  }

  // MARK: - Tunnels
  function renderTunnels(list) {
    const box = $('tunnelsList');
    box.innerHTML = '';
    if (!list.length) {
      box.innerHTML = '<div class="muted">Aucun tunnel actif.</div>';
      return;
    }
    for (const t of list) {
      const card = document.createElement('div');
      card.className = 'tunnel-card';
      card.innerHTML = `
        <div>
          <strong>${escapeHtml(t.name || 'Tunnel')}</strong>
          <div class="tunnel-route">127.0.0.1:${t.localPort} → ${escapeHtml(t.remoteHost)}:${t.remotePort}</div>
        </div>
        <button class="btn-danger">Arrêter</button>
      `;
      card.querySelector('button').addEventListener('click', async () => {
        renderTunnels(await api.stopTunnel(t.id));
      });
      box.appendChild(card);
    }
  }

  $('btnAddTunnel').addEventListener('click', async () => {
    try {
      const list = await api.startTunnel({
        name: $('tName').value.trim() || 'Tunnel local',
        localPort: Number($('tLocalPort').value),
        remoteHost: $('tRemoteHost').value.trim() || '127.0.0.1',
        remotePort: Number($('tRemotePort').value)
      });
      renderTunnels(list);
    } catch (err) {
      alert(err.message || String(err));
    }
  });

  // MARK: - Chat Serveur
  function isMyMessage(msg) {
    if (msg.senderId === settings.clientId) return true;
    const myNick = (settings.chatNickname || '').trim().toLowerCase();
    return Boolean(myNick && (msg.senderName || '').trim().toLowerCase() === myNick);
  }

  function renderChatRooms() {
    const box = $('chatRoomsList');
    box.innerHTML = '';
    for (const r of chatRooms) {
      const el = document.createElement('div');
      el.className = 'room-item' + (r.id === activeRoomId ? ' active' : '');
      el.innerHTML = `<span># ${escapeHtml(r.name)}</span>`;
      el.addEventListener('click', () => {
        activeRoomId = r.id;
        $('activeRoomTitle').textContent = `# ${r.name}`;
        $('chatInput').placeholder = `Écrire un message dans # ${r.name}…`;
        renderChatRooms();
        renderChatMessages();
      });
      box.appendChild(el);
    }
  }

  function renderChatPeers() {
    $('onlineTitle').textContent = `EN LIGNE (${chatPeers.length})`;
    const box = $('chatPeersList');
    box.innerHTML = '';
    for (const p of chatPeers) {
      const isMe = p.id === settings.clientId;
      const el = document.createElement('div');
      el.className = 'peer-item';
      el.innerHTML = `<span class="status-dot"></span><span>${escapeHtml(isMe ? `${p.name} (moi)` : p.name)}</span>`;
      box.appendChild(el);
    }
  }

  function formatTime(ts) {
    const d = new Date(ts * 1000);
    return `${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}`;
  }

  function renderChatMessages() {
    const box = $('chatMessages');
    box.innerHTML = '';
    const filtered = chatMessages.filter(m => (m.room || 'general') === activeRoomId);
    if (!filtered.length) {
      box.innerHTML = '<div class="muted" style="margin:auto">Aucun message dans ce groupe pour le moment.</div>';
      return;
    }
    for (const m of filtered) {
      const me = isMyMessage(m);
      const b = document.createElement('div');
      b.className = `bubble ${me ? 'me' : 'other'}`;
      const header = me ? `Moi (${m.senderName}) · ${formatTime(m.timestamp)}` : `${m.senderName} · ${formatTime(m.timestamp)}`;
      b.innerHTML = `<div class="b-meta">${escapeHtml(header)}</div><div>${escapeHtml(m.text)}</div>`;
      if (m.sharedPath) {
        const btn = document.createElement('button');
        btn.className = 'b-path';
        btn.textContent = `📁 Ouvrir ${m.sharedPath}`;
        btn.addEventListener('click', async () => {
          remotePath = m.sharedPath;
          switchTab('sftp');
          await refreshRemote();
        });
        b.appendChild(btn);
      }
      box.appendChild(b);
    }
    scrollChatBottom();
  }

  function scrollChatBottom() {
    const box = $('chatMessages');
    box.scrollTop = box.scrollHeight;
  }

  function updateUnreadBadge() {
    const badge = $('chatUnreadBadge');
    badge.textContent = String(unreadTotal);
    badge.classList.toggle('hidden', unreadTotal <= 0);
  }

  async function sendChat() {
    const txt = $('chatInput').value.trim();
    if (!txt) return;
    $('chatInput').value = '';
    await api.sendChat({ text: txt, room: activeRoomId });
  }

  $('btnSendChat').addEventListener('click', sendChat);
  $('chatInput').addEventListener('keydown', (e) => { if (e.key === 'Enter') sendChat(); });
  $('btnSharePath').addEventListener('click', async () => {
    const txt = $('chatInput').value.trim() || 'Dossier partagé sur le serveur :';
    $('chatInput').value = '';
    await api.sendChat({ text: txt, room: activeRoomId, sharedPath: remotePath });
  });

  $('btnNewRoom').addEventListener('click', () => {
    $('newRoomName').value = '';
    $('newRoomModal').classList.remove('hidden');
    $('newRoomName').focus();
  });
  $('btnCancelRoom').addEventListener('click', () => $('newRoomModal').classList.add('hidden'));
  $('btnConfirmRoom').addEventListener('click', async () => {
    const name = $('newRoomName').value.trim();
    if (!name) return;
    $('newRoomModal').classList.add('hidden');
    try {
      activeRoomId = await api.createRoom({ name, icon: 'code' });
    } catch (err) {
      alert(err.message || String(err));
    }
  });

  // MARK: - Événements temps réel depuis main.js
  api.on('term:data', (data) => { if (term) term.write(data); });
  api.on('ssh:disconnected', onDisconnected);
  api.on('ssh:error', (msg) => alert(msg));
  api.on('transfer:progress', ({ name, direction, pct, done }) => {
    $('transferBar').classList.remove('hidden');
    $('transferText').textContent = `${direction === 'up' ? '⬆️ Envoi' : '⬇️ Téléchargement'} : ${name} (${pct}%)`;
    $('transferFill').style.width = `${pct}%`;
    if (done) setTimeout(() => $('transferBar').classList.add('hidden'), 1800);
  });
  api.on('chat:update', ({ rooms, peers, messages, newFromOthers }) => {
    chatRooms = rooms;
    chatPeers = peers;
    chatMessages = messages;
    if (newFromOthers > 0 && activeTab !== 'chat') {
      unreadTotal += newFromOthers;
      updateUnreadBadge();
    }
    renderChatRooms();
    renderChatPeers();
    renderChatMessages();
  });

  function escapeHtml(s) {
    return String(s || '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  renderProfiles();
})();
