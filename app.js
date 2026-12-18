'use strict';

// Registers a platform passkey for approvals, and approves a request with it. The page makes no network request (its
// CSP allows none). Registering shows a key code and fingerprint; the PC stores the key only after James types the
// matching fingerprint there. A request arrives in the link's fragment: the page shows its text exactly and signs
// SHA-256 of those same bytes, and the PC recomputes the text from its own record before accepting the signature.
// The RP ID is the exact host serving this page; the PC pins that host and checks it in every signed response.
const RP_ID = location.hostname;
// The DER prefix of a P-256 public key in SubjectPublicKeyInfo form, before its 65-byte uncompressed point.
const P256_SPKI = Uint8Array.from([0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
  0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00]);
const REQUEST = 'dev-box-approval/v1\n';
const $ = (id) => document.getElementById(id);

function b64url(buffer) {
  let text = '';
  for (const byte of new Uint8Array(buffer)) text += String.fromCharCode(byte);
  return btoa(text).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function unb64url(text) {
  const binary = atob(text.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (text.length % 4)) % 4));
  return Uint8Array.from(binary, (char) => char.charCodeAt(0));
}

function checkPage() {
  if (location.protocol !== 'https:') throw new Error('Open this page over https.');
  if (window.top !== window.self) throw new Error('This page does not run inside another page.');
  if (!window.PublicKeyCredential) throw new Error('This browser has no passkey support. Open the page in Safari or Chrome.');
}

async function fingerprint(spki) {
  const hash = new Uint8Array(await crypto.subtle.digest('SHA-256', spki));
  const hex = Array.from(hash.slice(0, 8), (byte) => byte.toString(16).padStart(2, '0')).join('').toUpperCase();
  return hex.match(/.{4}/g).join('-');
}

// Reads one CBOR item (unsigned and negative integers, byte strings, and maps: all a COSE key uses).
function cbor(bytes, at) {
  const major = bytes[at] >> 5;
  let info = bytes[at] & 31;
  let next = at + 1;
  if (info === 24) { info = bytes[next]; next += 1; } else if (info === 25) { info = (bytes[next] << 8) | bytes[next + 1]; next += 2; }
  if (major === 0) return [info, next];
  if (major === 1) return [-1 - info, next];
  if (major === 2) return [bytes.slice(next, next + info), next + info];
  if (major === 5) {
    const map = new Map();
    for (let index = 0; index < info; index += 1) {
      const [key, afterKey] = cbor(bytes, next);
      const [value, afterValue] = cbor(bytes, afterKey);
      map.set(key, value);
      next = afterValue;
    }
    return [map, next];
  }
  throw new Error('unexpected CBOR in the credential');
}

// The P-256 key from the authenticator data's COSE key, for a browser without getPublicKey().
function spkiFromAuthData(data) {
  const idLength = (data[53] << 8) | data[54];
  const [key] = cbor(data, 55 + idLength);
  if (key.get(1) !== 2 || key.get(3) !== -7 || key.get(-1) !== 1) throw new Error('the passkey is not an ES256 key');
  const spki = new Uint8Array(P256_SPKI.length + 65);
  spki.set(P256_SPKI);
  spki[P256_SPKI.length] = 4;
  spki.set(key.get(-2), P256_SPKI.length + 1);
  spki.set(key.get(-3), P256_SPKI.length + 33);
  return spki;
}

async function register() {
  $('error').textContent = '';
  checkPage();
  const credential = await navigator.credentials.create({ publicKey: {
    rp: { id: RP_ID, name: 'James approvals' },
    user: { id: crypto.getRandomValues(new Uint8Array(16)), name: 'james-approvals', displayName: 'James approvals' },
    challenge: crypto.getRandomValues(new Uint8Array(32)),
    pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
    authenticatorSelection: { authenticatorAttachment: 'platform', residentKey: 'required', userVerification: 'required' },
    attestation: 'none',
    timeout: 180000,
  } });
  const response = credential.response;
  const data = new Uint8Array(response.getAuthenticatorData ? response.getAuthenticatorData() : []);
  if (data.length < 55) throw new Error('This browser did not return the authenticator data.');
  if (!(data[32] & 0x04)) throw new Error('Face ID, a fingerprint or the screen lock was not used, so nothing was registered. Try again.');
  const spki = response.getPublicKey && response.getPublicKeyAlgorithm() === -7
    ? new Uint8Array(response.getPublicKey()) : spkiFromAuthData(data);
  const code = ['k1', b64url(credential.rawId), b64url(spki), b64url(data), b64url(response.clientDataJSON)].join('.');
  $('fingerprint').textContent = await fingerprint(spki);
  $('key-code').value = code;
  $('registered').hidden = false;
  $('register').hidden = true;
}

// The request in the link's fragment, or null when there is none; throws when it isn't an approval request.
function request() {
  if (location.hash.length < 2) return null;
  let text;
  try {
    text = new TextDecoder('utf-8', { fatal: true }).decode(unb64url(location.hash.slice(1)));
  } catch {
    throw new Error('This link is not an approval request.');
  }
  if (!text.startsWith(REQUEST) || !text.endsWith('\n') || !/^[\x20-\x7e\n]*$/.test(text)) {
    throw new Error('This link is not an approval request.');
  }
  const expires = /^expires: (.+)$/m.exec(text);
  if (!expires || !(Date.parse(expires[1]) > Date.now())) throw new Error('This request has expired. Ask for a new link.');
  return text;
}

async function approve(text) {
  $('error').textContent = '';
  checkPage();
  const challenge = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text)));
  const assertion = await navigator.credentials.get({ publicKey: {
    challenge, rpId: RP_ID, userVerification: 'required', timeout: 180000,
  } });
  const response = assertion.response;
  const parts = ['p1', b64url(assertion.rawId), b64url(response.authenticatorData), b64url(response.clientDataJSON),
    b64url(response.signature)];
  if (response.userHandle && response.userHandle.byteLength) parts.push(b64url(response.userHandle));
  $('approval-code').value = parts.join('.');
  $('approved').hidden = false;
  $('approve').hidden = true;
}

async function copy(id) {
  const field = $(id);
  try {
    await navigator.clipboard.writeText(field.value);
  } catch {
    field.focus();
    field.select();
    document.execCommand('copy');
  }
}

const fail = (error) => { $('error').textContent = error.message; };
$('register').addEventListener('click', () => register().catch(fail));
$('copy-key').addEventListener('click', () => copy('key-code'));
$('copy-approval').addEventListener('click', () => copy('approval-code'));
try {
  const text = request();
  if (text !== null) {
    $('register-view').hidden = true;
    $('approve-view').hidden = false;
    $('request').textContent = text;
    $('approve').addEventListener('click', () => approve(text).catch(fail));
  }
} catch (error) {
  $('register-view').hidden = true;
  fail(error);
}
