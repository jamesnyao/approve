'use strict';

// Registers a platform passkey for approvals. The page makes no network request (its CSP allows none): it shows the
// key code and fingerprint, and the PC stores the key only after James types the matching fingerprint there.
// The RP ID is the exact host serving this page; the PC pins that host and checks it in every signed response.
const RP_ID = location.hostname;
// The DER prefix of a P-256 public key in SubjectPublicKeyInfo form, before its 65-byte uncompressed point.
const P256_SPKI = Uint8Array.from([0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
  0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00]);
const $ = (id) => document.getElementById(id);

function b64url(buffer) {
  let text = '';
  for (const byte of new Uint8Array(buffer)) text += String.fromCharCode(byte);
  return btoa(text).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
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
  if (location.protocol !== 'https:') throw new Error('Open this page over https.');
  if (window.top !== window.self) throw new Error('This page does not run inside another page.');
  if (!window.PublicKeyCredential) throw new Error('This browser has no passkey support. Open the page in Safari or Chrome.');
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

$('register').addEventListener('click', () => register().catch((error) => { $('error').textContent = error.message; }));
$('copy-key').addEventListener('click', () => copy('key-code'));
