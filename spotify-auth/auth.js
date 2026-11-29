// Public OAuth client: never add a client secret or third-party scripts here.
const CLIENT_ID = '1e4b1dcfe1a649ff8eb555e4835eee16';
const SCOPES = 'user-read-playback-state user-modify-playback-state user-read-currently-playing user-library-read playlist-read-private playlist-read-collaborative';
const SESSION_KEY = 'spotify_pkce_session';
const MAX_AGE = 10 * 60 * 1000;

function base64url(bytes) {
  return btoa(String.fromCharCode(...bytes)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export async function begin(crypto, storage, redirect, now = Date.now()) {
  if (!redirect.startsWith('https://') || !crypto || !crypto.subtle || !crypto.getRandomValues) {
    throw new Error('Se requiere HTTPS y Web Crypto.');
  }
  const verifier = base64url(crypto.getRandomValues(new Uint8Array(32)));
  const state = base64url(crypto.getRandomValues(new Uint8Array(32)));
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier));
  const challenge = base64url(new Uint8Array(digest));
  storage.setItem(SESSION_KEY, JSON.stringify({ verifier, state, redirect, created: now }));
  const params = new URLSearchParams({
    client_id: CLIENT_ID, response_type: 'code', redirect_uri: redirect, scope: SCOPES,
    code_challenge_method: 'S256', code_challenge: challenge, state,
  });
  return 'https://accounts.spotify.com/authorize?' + params.toString();
}

export function complete(query, storage, redirect, now = Date.now()) {
  const saved = storage.getItem(SESSION_KEY);
  storage.removeItem(SESSION_KEY); // consume even on denial, mismatch or replay
  let session;
  try { session = JSON.parse(saved); } catch { throw new Error('Sesión inválida. Iniciá nuevamente.'); }
  const params = new URLSearchParams(query);
  if (!session || session.redirect !== redirect || !Number.isFinite(session.created) ||
      now < session.created || now - session.created > MAX_AGE ||
      !/^[A-Za-z0-9_-]{43}$/.test(session.state || '') ||
      !/^[A-Za-z0-9_-]{43}$/.test(session.verifier || '') ||
      params.getAll('state').length !== 1 || params.get('state') !== session.state) {
    throw new Error('Sesión vencida o state incorrecto. Iniciá nuevamente.');
  }
  if (params.getAll('error').length) throw new Error('Spotify rechazó la autorización. Iniciá nuevamente.');
  const code = params.get('code');
  if (params.getAll('code').length !== 1 || !code || !/^[A-Za-z0-9._~-]{1,2048}$/.test(code)) {
    throw new Error('Respuesta de Spotify inválida. Iniciá nuevamente.');
  }
  return JSON.stringify({ version: 1, code, verifier: session.verifier, redirect_uri: redirect });
}

if (typeof document !== 'undefined') {
  const status = document.getElementById('status');
  const output = document.getElementById('handoff');
  const redirect = location.origin + location.pathname;
  if (location.search) {
    const query = location.search;
    history.replaceState(null, '', redirect); // do not leave code/state in history
    try {
      output.value = complete(query, sessionStorage, redirect);
      status.textContent = 'Copiá la transferencia en Settings de Zepp.';
    } catch (error) {
      status.textContent = error.message;
    }
  }
  document.getElementById('start').addEventListener('click', async () => {
    output.value = '';
    try {
      location.assign(await begin(window.crypto, sessionStorage, redirect));
    } catch {
      status.textContent = 'No se pudo iniciar: comprobá HTTPS, Web Crypto y el almacenamiento de sesión.';
    }
  });
}
