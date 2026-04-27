/* ═══════════════════════════════════════════════════════════════
   0TRACE — Frontend Application
   Crypto: ECDH P-256 key exchange + AES-256-GCM encryption
   Transport: WebSocket with JWT auth
   ═══════════════════════════════════════════════════════════════ */

// ── Auth Guard ────────────────────────────────────────────────────
const token = localStorage.getItem('0TRACE_TOKEN');
if (!token) window.location.href = 'login.html';

// ── WebSocket Setup ───────────────────────────────────────────────
const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
const wsUrl = `${protocol}//${window.location.host}?token=${token}`;
let ws;

// ── State ─────────────────────────────────────────────────────────
let mySessionId = null;
let myUsername  = null;
let myKeyPair   = null;

// sessionId -> { username, publicKeyJWK, derivedKey }
const peers  = new Map();
// groupCode -> { name, groupKey }
const groups = new Map();

// chatId -> Array<{ sender, text, isOwn, isSystem, timestamp }>
const messageHistories = new Map();
const unreadCounts     = new Map();

// Current chat context
let currentChatContext = { type: 'global', id: null };
let groupModalMode = 'create';

// ── DOM References ────────────────────────────────────────────────
const themeToggle        = document.getElementById('theme-toggle');
const uiInfo             = document.getElementById('my-info');
const userList           = document.getElementById('user-list');
const groupList          = document.getElementById('group-list');
const messagesContainer  = document.getElementById('messages-container');
const chatForm           = document.getElementById('chat-form');
const chatInput          = document.getElementById('chat-input');
const chatTitle          = document.getElementById('chat-title');
const chatStatus         = document.getElementById('chat-status');
const contactCodeInput   = document.getElementById('contact-code-input');
const addContactBtn      = document.getElementById('add-contact-btn');
const mobileBackBtn      = document.getElementById('mobile-back-btn');
const groupModal         = document.getElementById('group-modal');
const modalTitle         = document.getElementById('modal-title');
const groupNameContainer = document.getElementById('group-name-container');
const createGroupBtn     = document.getElementById('create-group-btn');
const joinGroupBtnSidebar= document.getElementById('join-group-btn-sidebar');
const cancelGroupBtn     = document.getElementById('cancel-group-btn');
const confirmGroupBtn    = document.getElementById('confirm-group-btn');
const groupNameInput     = document.getElementById('modal-input-1');
const groupCodeInput     = document.getElementById('modal-input-2');

// ── Logout Button (injected into sidebar) ─────────────────────────
const logoutBtn = document.createElement('button');
logoutBtn.innerText = 'LOGOUT';
logoutBtn.className = 'cyber-btn warning';
logoutBtn.style.cssText = 'padding:8px 12px; font-size:0.75rem; margin-top:12px; width:100%;';
logoutBtn.onclick = () => {
    localStorage.removeItem('0TRACE_TOKEN');
    localStorage.removeItem('0TRACE_USERNAME');
    window.location.href = 'login.html';
};

// ═══════════════════════════════════════════════════════════════════
// INIT
// ═══════════════════════════════════════════════════════════════════

window.addEventListener('DOMContentLoaded', () => {
    document.body.classList.add('mobile-view-menu');
    initTheme();
    initCrypto();
});

// ── Theme ─────────────────────────────────────────────────────────
function initTheme() {
    const saved = localStorage.getItem('USER_PREF_THEME');
    if (saved === 'light') {
        document.body.classList.add('light-mode');
        themeToggle.innerText = '☀️';
    }
}

themeToggle.addEventListener('click', () => {
    const isLight = document.body.classList.toggle('light-mode');
    themeToggle.innerText = isLight ? '☀️' : '🌙';
    localStorage.setItem('USER_PREF_THEME', isLight ? 'light' : 'dark');
});

// ── Mobile ────────────────────────────────────────────────────────
mobileBackBtn.addEventListener('click', () => {
    document.body.classList.remove('mobile-view-chat');
    document.body.classList.add('mobile-view-menu');
});

window.addEventListener('resize', () => {
    if (window.innerWidth > 768) {
        document.body.classList.remove('mobile-view-chat', 'mobile-view-menu');
    } else if (!document.body.classList.contains('mobile-view-chat')) {
        document.body.classList.add('mobile-view-menu');
    }
});

// ═══════════════════════════════════════════════════════════════════
// CRYPTO INIT — Generate ECDH P-256 Key Pair
// ═══════════════════════════════════════════════════════════════════

async function initCrypto() {
    uiInfo.innerText = 'Generating ECDH P-256 Key Pair...';
    try {
        myKeyPair = await window.crypto.subtle.generateKey(
            { name: 'ECDH', namedCurve: 'P-256' },
            false,                          // private key is non-extractable
            ['deriveKey', 'deriveBits']
        );

        // Export public key as JWK to share with peers via server
        const pubKeyJwk = await window.crypto.subtle.exportKey('jwk', myKeyPair.publicKey);
        uiInfo.innerText = 'Crypto active. Restoring local state...';
        await loadLocalState();
        uiInfo.innerText = 'Crypto active. Connecting...';
        connectWebSocket(pubKeyJwk);
    } catch (err) {
        uiInfo.innerText = 'CRYPTO ERROR — WebCrypto not available';
        console.error('initCrypto error:', err);
    }
}

// ═══════════════════════════════════════════════════════════════════
// WEBSOCKET
// ═══════════════════════════════════════════════════════════════════

function connectWebSocket(pubKeyJwk) {
    ws = new WebSocket(wsUrl);

    ws.onopen = () => {
        uiInfo.innerText = 'Connected. Awaiting handshake...';
    };

    ws.onmessage = async (event) => {
        let data;
        try {
            data = JSON.parse(event.data);
        } catch {
            console.error('Invalid JSON from server');
            return;
        }

        switch (data.type) {

            // Server confirms our session
            case 'welcome':
                mySessionId = data.sessionId;
                myUsername  = localStorage.getItem('0TRACE_USERNAME') || 'Verified User';

                uiInfo.innerHTML =
                    `IDENTITY: <span style="color:var(--accent-secondary); font-weight:600;">${myUsername}</span><br>
                     <span style="font-size:0.75rem; color:var(--accent-primary);">✓ SECURE LINK ESTABLISHED</span>`;
                uiInfo.appendChild(logoutBtn);

                // Announce our key to the server so peers can retrieve it
                ws.send(JSON.stringify({
                    type: 'announce_key',
                    publicKey: pubKeyJwk,
                    username: myUsername
                }));

                // Rejoin any groups restored from local state
                restoreGroups();
                break;

            // A peer has joined our rendezvous code — derive shared AES key
            case 'user_joined':
                if (data.sessionId === mySessionId) break;

                systemMsg(`Peer discovered: ${data.username}`);
                try {
                    const peerPubKey = await window.crypto.subtle.importKey(
                        'jwk',
                        data.publicKey,
                        { name: 'ECDH', namedCurve: 'P-256' },
                        true,
                        []
                    );

                    // ECDH key derivation → 256-bit AES-GCM session key
                    const derivedKey = await window.crypto.subtle.deriveKey(
                        { name: 'ECDH', public: peerPubKey },
                        myKeyPair.privateKey,
                        { name: 'AES-GCM', length: 256 },
                        false,
                        ['encrypt', 'decrypt']
                    );

                    peers.set(data.sessionId, {
                        username: data.username,
                        publicKeyJWK: data.publicKey,
                        derivedKey
                    });

                    updateUserList();
                    selectPeer(data.sessionId); // auto-open chat
                } catch (e) {
                    systemMsg(`[ERROR] Key derivation failed for ${data.username}`, true);
                    console.error('Key derivation error:', e);
                }
                break;

            // A peer disconnected
            case 'user_left':
                if (peers.has(data.sessionId)) {
                    systemMsg(`Peer disconnected: ${peers.get(data.sessionId).username}`);
                    peers.delete(data.sessionId);
                    updateUserList();
                    if (currentChatContext.type === 'peer' && currentChatContext.id === data.sessionId) {
                        chatTitle.innerText = '0TRACE — PEER DISCONNECTED';
                        chatStatus.innerText = 'LINK SEVERED';
                        chatStatus.className = 'status-indicator warning';
                    }
                }
                break;

            // Incoming encrypted 1-on-1 message
            case 'direct_message': {
                const peer = peers.get(data.fromSessionId);
                if (peer && peer.derivedKey) {
                    try {
                        const plaintextBytes = await decryptMessage(data.ciphertext, data.iv, peer.derivedKey);
                        const plaintext = new TextDecoder().decode(plaintextBytes);
                        handleIncomingMessage('peer', peer.username, peer.username, plaintext);
                    } catch (e) {
                        console.error('Decryption failed:', e);
                        handleIncomingMessage('peer', peer.username, peer.username || 'Unknown', '[DECRYPTION FAILED]');
                    }
                }
                break;
            }

            // Incoming encrypted group message
            case 'group_message':
                await handleGroupMessage(data);
                break;

            case 'error':
                systemMsg(`[SERVER ERROR] ${data.message}`, true);
                if (data.message && data.message.toLowerCase().includes('unauthorized')) {
                    setTimeout(() => {
                        localStorage.removeItem('0TRACE_TOKEN');
                        window.location.href = 'login.html';
                    }, 2000);
                }
                break;

            case 'server_notification':
                systemMsg(`ℹ ${data.message}`);
                break;

            default:
                console.warn('Unknown message type:', data.type);
        }
    };

    ws.onclose = () => {
        uiInfo.innerText = 'LINK SEVERED';
        uiInfo.style.color = 'var(--warning-red)';
        systemMsg('[DISCONNECTED FROM SERVER. Refresh to reconnect.]', true);
    };

    ws.onerror = (err) => {
        console.error('WebSocket error:', err);
        systemMsg('[WebSocket error. Check server is running.]', true);
    };
}

// ═══════════════════════════════════════════════════════════════════
// CRYPTO UTILS — AES-256-GCM Encrypt / Decrypt
// ═══════════════════════════════════════════════════════════════════

async function encryptMessage(text, key) {
    const encoder   = new TextEncoder();
    const data      = encoder.encode(text);
    const iv        = window.crypto.getRandomValues(new Uint8Array(12)); // 96-bit IV
    const ciphertext = await window.crypto.subtle.encrypt(
        { name: 'AES-GCM', iv },
        key,
        data
    );
    return {
        ciphertext: arrayBufferToBase64(ciphertext),
        iv: arrayBufferToBase64(iv)
    };
}

async function decryptMessage(base64Ciphertext, base64Iv, key) {
    const ciphertext = base64ToArrayBuffer(base64Ciphertext);
    const iv         = base64ToArrayBuffer(base64Iv);
    return await window.crypto.subtle.decrypt(
        { name: 'AES-GCM', iv },
        key,
        ciphertext
    );
}

function arrayBufferToBase64(buffer) {
    let binary = '';
    const bytes = new Uint8Array(buffer);
    for (let i = 0; i < bytes.byteLength; i++) {
        binary += String.fromCharCode(bytes[i]);
    }
    return window.btoa(binary);
}

function base64ToArrayBuffer(base64) {
    const binaryStr = window.atob(base64);
    const bytes = new Uint8Array(binaryStr.length);
    for (let i = 0; i < binaryStr.length; i++) {
        bytes[i] = binaryStr.charCodeAt(i);
    }
    return bytes.buffer;
}

async function deriveGroupKey(code) {
    const encoder    = new TextEncoder();
    const hashBuffer = await window.crypto.subtle.digest('SHA-256', encoder.encode(code));
    return window.crypto.subtle.importKey(
        'raw',
        hashBuffer,
        { name: 'AES-GCM', length: 256 },
        false,
        ['encrypt', 'decrypt']
    );
}

function getPeerByUsername(username) {
    for (const [sessionId, peer] of peers.entries()) {
        if (peer.username === username) {
            return { ...peer, sessionId };
        }
    }
    return null;
}

async function loadLocalState() {
    const savedGroups = localStorage.getItem('0TRACE_GROUPS');
    if (savedGroups) {
        try {
            const parsed = JSON.parse(savedGroups);
            for (const item of parsed) {
                if (!groups.has(item.groupId) && item.groupId) {
                    const groupKey = await deriveGroupKey(item.groupId);
                    groups.set(item.groupId, { name: item.name || `Group: ${item.groupId}`, groupKey });
                }
            }
            updateGroupList();
        } catch (e) {
            console.error('Failed to restore groups from localStorage:', e);
        }
    }

    const savedHistory = localStorage.getItem('0TRACE_HISTORY');
    if (savedHistory) {
        try {
            const parsedHistory = JSON.parse(savedHistory);
            for (const [chatId, entries] of Object.entries(parsedHistory)) {
                const deduped = [];
                for (const entry of entries) {
                    const last = deduped[deduped.length - 1];
                    if (!last || last.sender !== entry.sender || last.text !== entry.text || last.isOwn !== entry.isOwn || last.isSystem !== entry.isSystem) {
                        deduped.push(entry);
                    }
                }
                messageHistories.set(chatId, deduped);
            }
        } catch (e) {
            console.error('Failed to restore message history from localStorage:', e);
        }
    }
}

function persistLocalState() {
    try {
        const groupsArray = Array.from(groups.entries()).map(([groupId, group]) => ({ groupId, name: group.name }));
        localStorage.setItem('0TRACE_GROUPS', JSON.stringify(groupsArray));

        const historyObj = {};
        for (const [chatId, entries] of messageHistories.entries()) {
            historyObj[chatId] = entries;
        }
        localStorage.setItem('0TRACE_HISTORY', JSON.stringify(historyObj));
    } catch (e) {
        console.error('Failed to save local state:', e);
    }
}

function restoreGroups() {
    if (!ws || ws.readyState !== WebSocket.OPEN) return;

    for (const [groupId, group] of groups.entries()) {
        ws.send(JSON.stringify({
            type: 'join_group_channel',
            groupId,
            groupName: group.name
        }));
    }
    updateGroupList();

    if (currentChatContext.type === 'global' && groups.size > 0) {
        const firstGroupId = groups.keys().next().value;
        selectGroup(firstGroupId);
    }
}

// ═══════════════════════════════════════════════════════════════════
// GROUP LOGIC
// ═══════════════════════════════════════════════════════════════════

createGroupBtn.addEventListener('click', () => {
    groupModalMode = 'create';
    modalTitle.innerText = 'CREATE SECURE GROUP';
    groupNameContainer.style.display = 'block';
    groupNameInput.value = '';
    groupCodeInput.value = '';
    groupModal.classList.remove('hidden');
});

joinGroupBtnSidebar.addEventListener('click', () => {
    groupModalMode = 'join';
    modalTitle.innerText = 'JOIN SECURE GROUP';
    groupNameContainer.style.display = 'none';
    groupNameInput.value = '';
    groupCodeInput.value = '';
    groupModal.classList.remove('hidden');
});

cancelGroupBtn.addEventListener('click', () => {
    groupModal.classList.add('hidden');
});

// Close modal on backdrop click
groupModal.addEventListener('click', (e) => {
    if (e.target === groupModal) groupModal.classList.add('hidden');
});

confirmGroupBtn.addEventListener('click', async () => {
    const code    = groupCodeInput.value.trim().toUpperCase();
    const nameStr = groupModalMode === 'join'
        ? `Group: ${code}`
        : (groupNameInput.value.trim() || `Group: ${code}`);

    if (!code) {
        groupCodeInput.focus();
        return;
    }

    if (groups.has(code)) {
        systemMsg(`Already joined group: ${nameStr}`);
        groupModal.classList.add('hidden');
        selectGroup(code);
        return;
    }

    try {
        // Hash the group code → deterministic 256-bit AES key (PSK protocol)
        const encoder    = new TextEncoder();
        const hashBuffer = await window.crypto.subtle.digest('SHA-256', encoder.encode(code));

        const groupKey = await window.crypto.subtle.importKey(
            'raw',
            hashBuffer,
            { name: 'AES-GCM', length: 256 },
            false,
            ['encrypt', 'decrypt']
        );

        groups.set(code, { name: nameStr, groupKey });

        // Persist group membership locally so UI can restore it
        persistLocalState();

        // Tell server to route this group channel to us
        ws.send(JSON.stringify({
            type: 'join_group_channel',
            groupId: code,
            groupName: groupModalMode === 'create' ? nameStr : undefined
        }));

        updateGroupList();
        selectGroup(code);
        groupModal.classList.add('hidden');
        systemMsg(`[GROUP ${groupModalMode.toUpperCase()}D] AES-256 key derived. Identity masked.`);
    } catch (e) {
        console.error('Group key derivation failed:', e);
        systemMsg('[ERROR] Failed to derive group key.', true);
    }
});

async function handleGroupMessage(data) {
    const group = groups.get(data.groupId);
    if (!group) return; // not in this group

    try {
        const plaintextBytes = await decryptMessage(data.ciphertext, data.iv, group.groupKey);
        const plaintext      = new TextDecoder().decode(plaintextBytes);
        const senderName     = peers.has(data.fromSessionId)
            ? peers.get(data.fromSessionId).username
            : 'Anonymous';

        handleIncomingMessage('group', data.groupId, senderName, plaintext);
    } catch (e) {
        console.error('Group decryption failed:', e);
    }
}

// ═══════════════════════════════════════════════════════════════════
// MESSAGE HANDLING
// ═══════════════════════════════════════════════════════════════════

function handleIncomingMessage(type, id, sender, text) {
    const isActive = currentChatContext.type === type && currentChatContext.id === id;
    if (isActive) {
        appendMsg(sender, text, false, true);
    } else {
        incrementUnread(id);
    }
    storeMessage(id, { sender, text, isOwn: false });
}

function storeMessage(chatId, msgObj) {
    if (!messageHistories.has(chatId)) messageHistories.set(chatId, []);
    messageHistories.get(chatId).push({
        ...msgObj,
        timestamp: new Date().toLocaleTimeString()
    });
    persistLocalState();
}

function incrementUnread(id) {
    unreadCounts.set(id, (unreadCounts.get(id) || 0) + 1);
    updateUserList();
    updateGroupList();
}

function renderHistory(chatId) {
    messagesContainer.innerHTML = '';
    const history = messageHistories.get(chatId) || [];
    history.forEach(msg => {
        if (msg.isSystem) {
            systemMsg(msg.text, msg.isWarning, true);
        } else {
            appendMsg(msg.sender, msg.text, msg.isOwn, true);
        }
    });
}

// ── Send Message ──────────────────────────────────────────────────
chatForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    const text = chatInput.value.trim();
    if (!text || !ws || ws.readyState !== WebSocket.OPEN) return;

    chatInput.value = '';

    if (currentChatContext.type === 'global') {
        systemMsg('[BLOCKED] Global broadcast is disabled. Use a secure contact or group.', true);
        return;
    }

    if (currentChatContext.type === 'peer') {
        const peer = getPeerByUsername(currentChatContext.id);
        if (!peer || !peer.derivedKey || !peer.sessionId) {
            systemMsg('[ERROR] No secure key for this peer.', true);
            return;
        }
        appendMsg(myUsername, text, true);
        const enc = await encryptMessage(text, peer.derivedKey);
        ws.send(JSON.stringify({
            type: 'direct_message',
            targetSessionId: peer.sessionId,
            ciphertext: enc.ciphertext,
            iv: enc.iv
        }));
    }

    else if (currentChatContext.type === 'group') {
        const group = groups.get(currentChatContext.id);
        if (!group || !group.groupKey) {
            systemMsg('[ERROR] No secure key for this group.', true);
            return;
        }
        appendMsg(myUsername, text, true);
        const enc = await encryptMessage(text, group.groupKey);
        ws.send(JSON.stringify({
            type: 'group_message',
            groupId: currentChatContext.id,
            ciphertext: enc.ciphertext,
            iv: enc.iv
        }));
    }
});

// ── Contact Code ──────────────────────────────────────────────────
addContactBtn.addEventListener('click', () => {
    const code = contactCodeInput.value.trim().toUpperCase();
    if (!code || !ws || ws.readyState !== WebSocket.OPEN) return;

    ws.send(JSON.stringify({ type: 'rendezvous_request', code }));
    systemMsg(`Sent rendezvous request for code: ${code}`);
    contactCodeInput.value = '';
});

// Also submit on Enter
contactCodeInput.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') { e.preventDefault(); addContactBtn.click(); }
});

// ═══════════════════════════════════════════════════════════════════
// UI — Lists
// ═══════════════════════════════════════════════════════════════════

function updateUserList() {
    userList.innerHTML = '';
    if (peers.size === 0) {
        const empty = document.createElement('li');
        empty.style.cssText = 'font-size:0.8rem; opacity:0.5; cursor:default; transform:none;';
        empty.innerText = 'No active contacts';
        userList.appendChild(empty);
        return;
    }
    peers.forEach((peer, sessionId) => {
        const li     = document.createElement('li');
        const nameEl = document.createElement('span');
        nameEl.innerText = peer.username;
        li.appendChild(nameEl);

        const unread = unreadCounts.get(peer.username) || 0;
        if (unread > 0) {
            const badge = document.createElement('span');
            badge.className = 'notif-badge';
            badge.innerText = unread;
            li.appendChild(badge);
        }

        li.onclick = () => selectPeer(sessionId);
        if (currentChatContext.type === 'peer' && currentChatContext.id === peer.username) {
            li.classList.add('active');
        }
        userList.appendChild(li);
    });
}

function updateGroupList() {
    groupList.innerHTML = '';
    if (groups.size === 0) {
        const empty = document.createElement('li');
        empty.style.cssText = 'font-size:0.8rem; opacity:0.5; cursor:default; transform:none;';
        empty.innerText = 'No group channels';
        groupList.appendChild(empty);
        return;
    }
    groups.forEach((group, groupId) => {
        const li     = document.createElement('li');
        const nameEl = document.createElement('span');
        nameEl.innerText = group.name;
        li.appendChild(nameEl);

        const unread = unreadCounts.get(groupId) || 0;
        if (unread > 0) {
            const badge = document.createElement('span');
            badge.className = 'notif-badge';
            badge.innerText = unread;
            li.appendChild(badge);
        }

        li.onclick = () => selectGroup(groupId);
        if (currentChatContext.type === 'group' && currentChatContext.id === groupId) {
            li.classList.add('active');
        }
        groupList.appendChild(li);
    });
}

// ═══════════════════════════════════════════════════════════════════
// UI — Chat View Selection
// ═══════════════════════════════════════════════════════════════════

function selectPeer(sessionId) {
    const peer = peers.get(sessionId);
    if (!peer) return;

    document.body.classList.remove('mobile-view-menu');
    document.body.classList.add('mobile-view-chat');

    currentChatContext = { type: 'peer', id: peer.username };
    chatTitle.innerText  = `🔒 ${peer.username}`;
    chatStatus.innerText = 'AES-256-GCM SECURED';
    chatStatus.className = 'status-indicator secure';

    unreadCounts.set(peer.username, 0);
    renderHistory(peer.username);
    systemMsg(`Secure channel open with ${peer.username}. ECDH handshake verified.`, false, true);
    updateUserList();
    updateGroupList();
    chatInput.focus();
}

function selectGroup(groupId) {
    const group = groups.get(groupId);
    if (!group) return;

    document.body.classList.remove('mobile-view-menu');
    document.body.classList.add('mobile-view-chat');

    currentChatContext = { type: 'group', id: groupId };
    chatTitle.innerText  = `🔒 ${group.name}`;
    chatStatus.innerText = 'AES-256-GCM GROUP CHANNEL';
    chatStatus.className = 'status-indicator secure';

    unreadCounts.set(groupId, 0);
    renderHistory(groupId);
    systemMsg(`Secure group channel open. Pre-shared key active.`, false, true);
    updateUserList();
    updateGroupList();
    chatInput.focus();
}

// ═══════════════════════════════════════════════════════════════════
// UI — Message Rendering
// ═══════════════════════════════════════════════════════════════════

function systemMsg(msg, isWarning = false, skipStore = false) {
    const div = document.createElement('div');
    div.className = 'msg system';
    if (isWarning) div.style.color = 'var(--warning-red)';
    div.innerText = msg;
    messagesContainer.appendChild(div);
    scrollToBottom();

    if (!skipStore && currentChatContext.id) {
        storeMessage(currentChatContext.id, { text: msg, isSystem: true, isWarning });
    }
}

function appendMsg(sender, msg, isOwn, skipStore = false) {
    const div = document.createElement('div');
    div.className = `msg${isOwn ? ' own' : ''}`;

    if (!isOwn) {
        const nameSpan = document.createElement('span');
        nameSpan.className = 'msg-sender';
        nameSpan.innerText = sender;
        div.appendChild(nameSpan);
    }

    const textSpan = document.createElement('span');
    textSpan.innerText = msg;
    div.appendChild(textSpan);

    const timeSpan = document.createElement('span');
    timeSpan.style.cssText = 'display:block; font-size:0.65rem; opacity:0.4; margin-top:4px; text-align:right;';
    timeSpan.innerText = new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
    div.appendChild(timeSpan);

    messagesContainer.appendChild(div);
    scrollToBottom();

    if (!skipStore && currentChatContext.id) {
        storeMessage(currentChatContext.id, { sender, text: msg, isOwn });
    }
}

function scrollToBottom() {
    messagesContainer.scrollTop = messagesContainer.scrollHeight;
}

// ── Init lists on load ────────────────────────────────────────────
updateUserList();
updateGroupList();
