'use strict';
const $ = (s) => document.querySelector(s);
const TOKEN_KEY = 'secure_link_token';
const enc = new TextEncoder(), dec = new TextDecoder();
const b64e = (b) => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const b64d = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));

// Senza passphrase la chiave è quella nel fragment; con passphrase si deriva (PBKDF2) da chiave + passphrase.
async function getKey(keyB64, pass, salt) {
  const raw = b64d(keyB64);
  if (!pass) return crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']);
  const mat = new Uint8Array([...raw, ...enc.encode(pass)]);
  const base = await crypto.subtle.importKey('raw', mat, 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'PBKDF2', salt, iterations: 600000, hash: 'SHA-256' }, base,
    { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}

async function create() {
  const text = $('#secret').value, pass = $('#pass').value;
  $('#cerr').textContent = '';
  if (!text) { $('#cerr').textContent = 'Inserisci il testo da inviare.'; return; }
  try {
    const keyRaw = crypto.getRandomValues(new Uint8Array(32)), keyB64 = b64e(keyRaw);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const salt = pass ? crypto.getRandomValues(new Uint8Array(16)) : null;
    const key = await getKey(keyB64, pass, salt);
    const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, enc.encode(text));
    const headers = { 'Content-Type': 'application/json' };
    const token = $('#token').value;
    if (token) headers['x-token'] = token;
    const body = { ct: b64e(ct), iv: b64e(iv), views: +$('#views').value, ttl: +$('#ttl').value };
    if (salt) body.salt = b64e(salt);
    const r = await fetch('/api/secrets', { method: 'POST', headers, body: JSON.stringify(body) });
    if (!r.ok) {
      if (r.status === 401) try { localStorage.removeItem(TOKEN_KEY); } catch {}
      throw new Error(r.status === 401 ? 'Token di accesso non valido.' : 'Creazione non riuscita. Riprova.');
    }
    try {
      if (token) localStorage.setItem(TOKEN_KEY, token);
      else localStorage.removeItem(TOKEN_KEY);
    } catch {}
    const { id } = await r.json();
    $('#link').value = `${location.origin}/s/${id}#${keyB64}`;
    $('#out').hidden = false;
    $('#secret').value = ''; $('#pass').value = '';
  } catch (e) { $('#cerr').textContent = e.message; }
}

async function initView() {
  $('#view').hidden = false;
  const id = location.pathname.split('/').pop(), keyB64 = location.hash.slice(1);
  if (!keyB64) { $('#vmsg').textContent = 'Il link è incompleto: manca la chiave dopo il simbolo #.'; return; }
  const m = await fetch(`/api/secrets/${id}`);
  if (!m.ok) { $('#vtitle').textContent = 'Link non disponibile'; $('#vmsg').textContent = 'Il link è scaduto, è già stato utilizzato il numero di volte consentito oppure non esiste.'; return; }
  const { protected: prot } = await m.json();
  $('#vmsg').textContent = 'L’informazione riservata verrà mostrata una sola volta per questo utilizzo. Procedi solo se sei pronto a copiarla.';
  $('#vpass').hidden = !prot; $('#reveal').hidden = false;
  $('#reveal').onclick = async () => {
    $('#verr').textContent = '';
    try {
      const r = await fetch(`/api/secrets/${id}/reveal`, { method: 'POST' });
      if (!r.ok) throw new Error('Il link non è più disponibile.');
      const d = await r.json();
      const key = await getKey(keyB64, prot ? $('#vp').value : '', d.salt ? b64d(d.salt) : null);
      const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b64d(d.iv) }, key, b64d(d.ct));
      $('#plain').textContent = dec.decode(pt);
      $('#plain').hidden = false; $('#vcopy').hidden = false; $('#reveal').hidden = true; $('#vpass').hidden = true;
      $('#vmsg').textContent = d.remaining > 0 ? `Utilizzi rimanenti: ${d.remaining}.` : 'Questo era l’ultimo utilizzo: l’informazione riservata è stata eliminata dal server.';
      history.replaceState(null, '', location.pathname);
    } catch (e) {
      $('#verr').textContent = e.name === 'OperationError' ? 'Decifratura non riuscita: passphrase errata o link alterato. Un utilizzo è stato consumato.' : e.message;
    }
  };
  $('#vcopy').onclick = () => navigator.clipboard.writeText($('#plain').textContent);
}

if (/^\/s\/[\w-]{22}$/.test(location.pathname)) initView();
else {
  $('#create').hidden = false;
  try { $('#token').value = localStorage.getItem(TOKEN_KEY) || ''; } catch {}
  $('#make').onclick = create;
  $('#copy').onclick = () => navigator.clipboard.writeText($('#link').value);
}
