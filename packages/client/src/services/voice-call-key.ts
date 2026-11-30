import { getCiphersuiteFromName, getCiphersuiteImpl, type Hpke, type PrivateKey } from 'ts-mls';
import {
  VOICE_CALL_PUBLIC_KEY_LENGTH,
  VOICE_WRAPPED_KEY_LENGTH,
  serializeVoiceKeyWrapInfo,
  type VoiceKeyWrapContext,
} from '@alparts/shared';

/**
 * The key a participant makes for one call through the media server, and the
 * encryption of frame keys to it.
 *
 * Every participant makes an X25519 key pair when it joins and shows the
 * public half, signed by its device, to the others. Each of them encrypts
 * its frame keys to that key with HPKE (RFC 9180, base mode, single shot).
 * The private half cannot be exported and is kept in memory only, so the
 * frame keys of a call cannot be opened once the call is over, also not by
 * someone who later takes over the device.
 *
 * The HPKE is the one the channel groups already use (their MLS suite):
 * DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-128-GCM, with the browser's
 * own X25519. It is named here on its own so that a change of the channels'
 * suite does not change calls with it.
 */
const HPKE_SUITE = 'MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519';
const PUBLIC_KEY_BYTES = 32;
const FRAME_KEY_BYTES = 32;
/** The encapsulated key comes first in a wrapped key. */
const ENCAPSULATED_KEY_BYTES = 32;
const WRAPPED_KEY_BYTES = ENCAPSULATED_KEY_BYTES + FRAME_KEY_BYTES + 16;

export interface VoiceCallKeyPair {
  /** base64 of the public key, as shown to the other participants. */
  publicKey: string;
  /** Not exportable; dropped when the call ends. */
  privateKey: CryptoKey;
}

let hpkePromise: Promise<Hpke> | null = null;

/** The HPKE of wrapped frame keys (exported so that a test can hold it against RFC 9180's own vector). */
export function voiceKeyHpke(): Promise<Hpke> {
  if (!hpkePromise) {
    const loading = getCiphersuiteImpl(getCiphersuiteFromName(HPKE_SUITE)).then((suite) => suite.hpke);
    hpkePromise = loading;
    // A failed load is tried again by the next call.
    loading.catch(() => {
      if (hpkePromise === loading) hpkePromise = null;
    });
  }
  return hpkePromise;
}

export async function generateVoiceCallKeyPair(): Promise<VoiceCallKeyPair> {
  const pair = await crypto.subtle.generateKey({ name: 'X25519' }, false, ['deriveBits']) as CryptoKeyPair;
  const publicKey = encodeBase64(new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey)));
  if (publicKey.length !== VOICE_CALL_PUBLIC_KEY_LENGTH) throw new Error('VOICE_CALL_KEY_INVALID');
  return { publicKey, privateKey: pair.privateKey };
}

/** A frame key encrypted to a participant's call key, for exactly this sender, recipient and key id. */
export async function wrapVoiceKey(
  key: Uint8Array,
  recipientPublicKey: string,
  context: VoiceKeyWrapContext,
): Promise<string> {
  if (key.length !== FRAME_KEY_BYTES) throw new Error('VOICE_KEY_INVALID');
  const suite = await voiceKeyHpke();
  const recipient = await suite.importPublicKey(decodeBase64(recipientPublicKey, VOICE_CALL_PUBLIC_KEY_LENGTH, PUBLIC_KEY_BYTES));
  const sealed = await suite.seal(recipient, key, wrapInfo(context));
  if (sealed.enc.length !== ENCAPSULATED_KEY_BYTES || sealed.enc.length + sealed.ct.length !== WRAPPED_KEY_BYTES) {
    throw new Error('VOICE_KEY_WRAP_FAILED');
  }
  const wrapped = new Uint8Array(WRAPPED_KEY_BYTES);
  wrapped.set(sealed.enc, 0);
  wrapped.set(sealed.ct, ENCAPSULATED_KEY_BYTES);
  return encodeBase64(wrapped);
}

/** A frame key sent to this participant's call key. Fails unless it was made for this context. */
export async function unwrapVoiceKey(
  wrappedKey: string,
  privateKey: CryptoKey,
  context: VoiceKeyWrapContext,
): Promise<Uint8Array> {
  const wrapped = decodeBase64(wrappedKey, VOICE_WRAPPED_KEY_LENGTH, WRAPPED_KEY_BYTES);
  const suite = await voiceKeyHpke();
  const key = await suite.open(
    privateKey as PrivateKey,
    wrapped.subarray(0, ENCAPSULATED_KEY_BYTES),
    wrapped.subarray(ENCAPSULATED_KEY_BYTES),
    wrapInfo(context),
  );
  if (key.length !== FRAME_KEY_BYTES) {
    key.fill(0);
    throw new Error('VOICE_KEY_INVALID');
  }
  return key;
}

function wrapInfo(context: VoiceKeyWrapContext): Uint8Array {
  return new TextEncoder().encode(serializeVoiceKeyWrapInfo(context));
}

function encodeBase64(bytes: Uint8Array): string {
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

/** Only the one base64 spelling of exactly `bytes` bytes. */
function decodeBase64(value: string, length: number, bytes: number): Uint8Array<ArrayBuffer> {
  if (typeof value !== 'string' || value.length !== length || !/^[A-Za-z0-9+/]+={0,2}$/.test(value)) {
    throw new Error('VOICE_KEY_ENCODING_INVALID');
  }
  const decoded = Uint8Array.from(atob(value), (character) => character.charCodeAt(0));
  if (decoded.length !== bytes || encodeBase64(decoded) !== value) throw new Error('VOICE_KEY_ENCODING_INVALID');
  return decoded;
}
