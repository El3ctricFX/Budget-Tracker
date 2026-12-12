// End-to-end encrypted sync via Firebase. Google sees only ciphertext.
// Key = PBKDF2(passphrase, salt) -> AES-256-GCM. The passphrase never leaves this device.
import cfg from './firebase-config.js';

const FB = 'https://www.gstatic.com/firebasejs/10.14.1/';
const B = {
  get: () => (window.__budget ? window.__budget.get() : {}),
  apply: (d) => { if (window.__budget) window.__budget.apply(d); },
  reset: () => { if (window.__budget) window.__budget.reset(); }
};
const LS = 'budgetSyncState';                    // {email, rev, hash, uid}
const ITER = 600000;
const enc = new TextEncoder(), dec = new TextDecoder();
const SYNC_KEYS = ['categories', 'transactions', 'recurring', 'wishlist', 'calcHistory'];

let fb = null, auth = null, db = null, user = null, key = null, ref = null;
let unsub = null, timer = null, busy = false, status = 'off';
let lastMerge = null, lastSyncAt = 0;

const st = () => { try { return JSON.parse(localStorage.getItem(LS)) || {}; } catch { return {}; } };
const setSt = p => localStorage.setItem(LS, JSON.stringify({ ...st(), ...p }));
const b64 = u8 => btoa(String.fromCharCode(...new Uint8Array(u8)));
const unb64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
const payload = () => Object.fromEntries(SYNC_KEYS.map(k => [k, B.get()[k] ?? []]));
const hash = async o => b64(await crypto.subtle.digest('SHA-256', enc.encode(JSON.stringify(o))));

// ---- key storage (non-extractable CryptoKey in IndexedDB) ----
const idb = () => new Promise((res, rej) => { const r = indexedDB.open('budgetSync', 1); r.onupgradeneeded = () => r.result.createObjectStore('k'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
const idbGet = async k => { const d = await idb(); return new Promise(r => { const q = d.transaction('k').objectStore('k').get(k); q.onsuccess = () => r(q.result); q.onerror = () => r(null); }); };
const idbPut = async (k, v) => { const d = await idb(); return new Promise(r => { const t = d.transaction('k', 'readwrite'); t.objectStore('k').put(v, k); t.oncomplete = r; }); };
const idbDel = async k => { const d = await idb(); return new Promise(r => { const t = d.transaction('k', 'readwrite'); t.objectStore('k').delete(k); t.oncomplete = r; }); };

async function deriveKey(pass, salt, iter) {
  const base = await crypto.subtle.importKey('raw', enc.encode(pass), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'PBKDF2', salt, iterations: iter, hash: 'SHA-256' }, base,
                                 { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);   // non-extractable
}
const aad = () => enc.encode('budget-v1|' + user.uid);
async function seal(obj) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad() }, key, enc.encode(JSON.stringify(obj)));
  return { iv: b64(iv), ct: b64(ct) };
}
async function open(d) {
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(d.iv), additionalData: aad() }, key, unb64(d.ct));
  return JSON.parse(dec.decode(pt));
}

// ---- merge (only used when BOTH sides changed): union by id, local wins, nothing is lost ----
function merge(local, remote) {
  const out = { ...local };
  let added = 0, updated = 0, removed = 0;
  const names = [];
  for (const k of ['transactions', 'recurring', 'wishlist', 'calcHistory']) {
    const localMap = new Map((local[k] || []).map(x => [x.id, x]));
    const remoteMap = new Map((remote[k] || []).map(x => [x.id, x]));
    const m = new Map(remoteMap);
    (local[k] || []).forEach(x => {
      if (remoteMap.has(x.id)) updated++;
      else added++;
      m.set(x.id, x);
    });
    remoteMap.forEach((x, id) => {
      if (!localMap.has(id)) {
        added++;
        const label = x.item || x.name || null;
        if (label && names.length < 10) names.push(label);
      }
    });
    out[k] = [...m.values()];
  }
  out.categories = [...new Set([...(local.categories || []), ...(remote.categories || [])])];
  lastMerge = { added, updated, removed, names, at: Date.now() };
  return out;
}

const FRIENDLY = { 'auth/invalid-credential':'Wrong email or password', 'auth/wrong-password':'Wrong email or password', 'auth/user-not-found':'Wrong email or password',
  'auth/email-already-in-use':'That email already has an account. Try signing in', 'auth/weak-password':'Password is too weak', 'auth/invalid-email':'Invalid email address',
  'auth/too-many-requests':'Too many attempts. Try again later', 'auth/network-request-failed':'No connection', 'auth/operation-not-allowed':'Email/password sign-in is not enabled in Firebase' };
  const friendly = e => new Error(FRIENDLY[e.code] || e.message);
  function setStatus(s, msg) {
    status = s;
    window.dispatchEvent(new CustomEvent('budget-sync-status', { detail: { status: s, msg, email: user?.email, lastSync: lastSyncAt } }));
  }

  async function loadSdk() {
    if (fb) return;
    if (!cfg || cfg.apiKey === 'PASTE_ME') throw new Error('Firebase not configured: edit firebase-config.js');
    const [app, a, f] = await Promise.all([import(FB + 'firebase-app.js'), import(FB + 'firebase-auth.js'), import(FB + 'firebase-firestore.js')]);
    fb = { ...app, ...a, ...f };
    const inst = fb.initializeApp(cfg);
    auth = fb.getAuth(inst); db = fb.getFirestore(inst);
  }

  async function pull(d) {                       // apply remote doc to local state
    if (!window.__budget) return false;          // app not ready — defer
    const remote = await open(d);
    const local = payload(), s = st();
    const dirty = (await hash(local)) !== s.hash;
    const merged = dirty && s.rev !== d.rev;
    const next = merged ? merge(local, remote) : remote;   // conflict -> union; else take remote
    B.apply(next);
    setSt({ rev: d.rev, hash: await hash(payload()) });
    lastSyncAt = Date.now();
    return merged;                                // true if we merged and must push back
  }

  async function push() {
    if (!window.__budget) return;                 // app not ready yet
    if (!key || !ref || busy) return;
    busy = true; setStatus('syncing');
    try {
      for (let tries = 0; tries < 4; tries++) {
        const s = st(), body = payload(), h = await hash(body);
        if (h === s.hash && s.rev != null) { setStatus('synced'); return; }
        const sealed = await seal(body);
        const kd = await idbGet('key');
        const ok = await fb.runTransaction(db, async tx => {
          const snap = await tx.get(ref), cur = snap.exists() ? snap.data() : null;
          if (cur && cur.rev !== s.rev) return { conflict: cur };
          if (cur && body.transactions.length === 0 && body.recurring.length === 0 && body.wishlist.length === 0) {
            return { skip: true };
          }
          tx.set(ref, { v: 1, salt: kd.salt, iter: kd.iter, ...sealed, rev: (cur?.rev || 0) + 1, updatedAt: fb.serverTimestamp() });
          return { rev: (cur?.rev || 0) + 1 };
        });
        if (ok.skip) { setStatus('synced'); return; }
        if (ok.conflict) { await pull(ok.conflict); continue; }   // merge then retry
        setSt({ rev: ok.rev, hash: h }); lastSyncAt = Date.now(); setStatus('synced'); return;
      }
      setStatus('error', 'Could not resolve sync conflict');
    } catch (e) { setStatus('error', e.code === 'unavailable' ? 'Offline: will retry' : e.message); }
    finally { busy = false; }
  }

  function listen() {
    unsub?.();
    unsub = fb.onSnapshot(ref, async snap => {
      if (busy || !snap.exists() || snap.metadata.hasPendingWrites) return;
      const d = snap.data();
      if (d.rev === st().rev) return;
      try { const merged = await pull(d); lastSyncAt = Date.now(); setStatus('synced'); if (merged) push(); }
      catch { setStatus('error', 'Cannot decrypt: wrong passphrase?'); }
    }, e => setStatus('error', e.message));
  }

  async function start() {
    ref = fb.doc(db, 'vaults', user.uid);
    const kd = await idbGet('key');
    if (!kd) { setStatus('locked'); return; }
    key = kd.key;
    setStatus('syncing');
    const s0 = st(), hasLocal = ['transactions','recurring','wishlist'].some(k => (B.get()[k] || []).length);
    if (s0.uid && s0.uid !== user.uid) {          // another account used this device before
      setSt({ rev: null, hash: null });
      if (hasLocal && !confirm('This device has budget data from a different account.\n\nOK = add it to this account\nCancel = discard it and use only this account\'s data')) B.reset();
    }
    setSt({ uid: user.uid });
    const snap = await fb.getDoc(ref);
    if (snap.exists()) { try { if (await pull(snap.data())) await push(); } catch { setStatus('locked', 'Wrong passphrase'); await idbDel('key'); key = null; return; } }
    else await push();
    listen(); lastSyncAt = Date.now(); setStatus('synced');
  }

  // ---- public API ----
  const api = {
    get status() { return status; },
    get email() { return user?.email; },
    async init() {                                // call on load only if sync was previously enabled
      if (!st().email) return;
      await loadSdk();
      fb.onAuthStateChanged(auth, async u => { user = u; if (u) await start().catch(e => setStatus('error', e.message)); else setStatus('off'); });
    },
    async signIn(email, password, create) {
      await loadSdk();
      try {
        const c = create ? await fb.createUserWithEmailAndPassword(auth, email, password) : await fb.signInWithEmailAndPassword(auth, email, password);
        user = c.user;
      } catch (e) { throw friendly(e); }
      setSt({ email }); ref = fb.doc(db, 'vaults', user.uid);
      setStatus('locked');
    },
    async resetPassword(email) { await loadSdk(); try { await fb.sendPasswordResetEmail(auth, email); } catch (e) { if (e.code !== 'auth/user-not-found') throw friendly(e); } },
    async unlock(pass) {                          // derive key from passphrase (new vault or existing)
      if (pass.length < 10) throw new Error('Use at least 10 characters');
      ref = fb.doc(db, 'vaults', user.uid);
      const snap = await fb.getDoc(ref);
      const salt = snap.exists() ? snap.data().salt : b64(crypto.getRandomValues(new Uint8Array(16)));
      const iter = snap.exists() ? snap.data().iter : ITER;
      key = await deriveKey(pass, unb64(salt), iter);
      if (snap.exists()) { try { await open(snap.data()); } catch { key = null; throw new Error('Wrong passphrase'); } }
      await idbPut('key', { key, salt, iter });
      await start();
    },
    syncSoon() { if (!key) return; clearTimeout(timer); timer = setTimeout(push, 2000); },
    getLastMerge() { return lastMerge; },
    async deleteAccount(wipe) {
      if (!user) throw new Error('Not signed in');
      try {
        if (ref) await fb.deleteDoc(ref);
      } catch (e) { /* ignore — proceed with local cleanup */ }
      try {
        if (user.delete) await user.delete();   // may throw auth/requires-recent-login
      } catch (e) {
        if (e.code === 'auth/requires-recent-login') {
          console.warn('Reauth required to fully delete Firebase account:', e.message);
        } else {
          throw friendly(e);
        }
      }
      unsub?.(); clearTimeout(timer); key = null; lastMerge = null; lastSyncAt = 0;
      await idbDel('key');
      localStorage.removeItem(LS);
      if (auth) { try { await fb.signOut(auth); } catch {} }
      user = null;
      if (wipe) B.reset();
      setStatus('off');
    },
    async signOut(wipe) {
      unsub?.(); clearTimeout(timer); key = null; lastMerge = null; lastSyncAt = 0;
      await idbDel('key');
      // keep only the last uid so a *different* account signing in later gets the "merge local data?" prompt
      if (wipe) localStorage.removeItem(LS); else localStorage.setItem(LS, JSON.stringify({ uid: st().uid }));
      if (auth) await fb.signOut(auth);
      user = null; if (wipe) B.reset();
      setStatus('off');
    }
  };
  window.budgetSync = api;
  if (st().email) api.init();
