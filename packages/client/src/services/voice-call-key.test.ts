import { describe, expect, it } from 'vitest';
import { VOICE_CALL_PUBLIC_KEY_LENGTH, VOICE_WRAPPED_KEY_LENGTH, type VoiceKeyWrapContext } from '@alparts/shared';
import { generateVoiceCallKeyPair, unwrapVoiceKey, voiceKeyHpke, wrapVoiceKey } from './voice-call-key';

const hex = (value: string) => Uint8Array.from(value.match(/../g)!, (byte) => parseInt(byte, 16));
const base64 = (bytes: Uint8Array) => btoa(String.fromCharCode(...bytes));
const bytesOf = (value: string) => Uint8Array.from(atob(value), (character) => character.charCodeAt(0));

const context: VoiceKeyWrapContext = {
  channelId: '00000000-0000-4000-8000-0000000000c1',
  senderParticipantId: '00000000-0000-4000-8000-0000000000a1',
  senderDeviceId: '00000000-0000-4000-8000-0000000000d1',
  targetParticipantId: '00000000-0000-4000-8000-0000000000a2',
  targetDeviceId: '00000000-0000-4000-8000-0000000000d2',
  keyId: 0xdead_beef,
};

describe('the encryption of frame keys to a call key', () => {
  it('is the HPKE of RFC 9180: its own answer for DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-128-GCM', async () => {
    // RFC 9180, appendix A.1.1 (base mode), first encryption.
    const hpke = await voiceKeyHpke();
    const recipient = await hpke.importPrivateKey(hex('4612c550263fc8ad58375df3f557aac531d26850903e55a9f23f21d8534e8ac8'));
    const plaintext = await hpke.open(
      recipient,
      hex('37fda3567bdbd628e88668c3c8d7e97d1d1253b6d4ea6d44c150f741f1bf4431'),
      hex('f938558b5d72f1a23810b4be2ab4f84331acc02fc97babc53a52ae8218a355a96d8770ac83d07bea87e13c512a'),
      hex('4f6465206f6e2061204772656369616e2055726e'),
      hex('436f756e742d30'),
    );
    expect(new TextDecoder().decode(plaintext)).toBe('Beauty is truth, truth beauty');
    // AES-128-GCM and a 12-byte nonce, as in that suite.
    expect([hpke.keyLength, hpke.nonceLength]).toEqual([16, 12]);
  });

  it('makes a call key whose private half cannot leave the page', async () => {
    const pair = await generateVoiceCallKeyPair();
    expect(pair.publicKey).toMatch(/^[A-Za-z0-9+/]{43}=$/);
    expect(pair.publicKey).toHaveLength(VOICE_CALL_PUBLIC_KEY_LENGTH);
    expect(pair.privateKey.extractable).toBe(false);
    expect(pair.privateKey.algorithm.name).toBe('X25519');
    await expect(crypto.subtle.exportKey('pkcs8', pair.privateKey)).rejects.toThrow();
    await expect(crypto.subtle.exportKey('jwk', pair.privateKey)).rejects.toThrow();
    expect((await generateVoiceCallKeyPair()).publicKey).not.toBe(pair.publicKey);
  });

  it('opens a wrapped key for its recipient, in the context it was made for', async () => {
    const pair = await generateVoiceCallKeyPair();
    const key = crypto.getRandomValues(new Uint8Array(32));
    const wrapped = await wrapVoiceKey(key, pair.publicKey, context);
    expect(wrapped).toMatch(/^[A-Za-z0-9+/]{107}=$/);
    expect(wrapped).toHaveLength(VOICE_WRAPPED_KEY_LENGTH);
    expect(await unwrapVoiceKey(wrapped, pair.privateKey, context)).toEqual(key);
    // Every wrapping uses a fresh encapsulation.
    expect(await wrapVoiceKey(key, pair.publicKey, context)).not.toBe(wrapped);
  });

  it('does not open in any other context', async () => {
    const pair = await generateVoiceCallKeyPair();
    const wrapped = await wrapVoiceKey(crypto.getRandomValues(new Uint8Array(32)), pair.publicKey, context);
    const other = '00000000-0000-4000-8000-0000000000ff';
    const changes: VoiceKeyWrapContext[] = [
      { ...context, channelId: other },
      { ...context, senderParticipantId: other },
      { ...context, senderDeviceId: other },
      { ...context, targetParticipantId: other },
      { ...context, targetDeviceId: other },
      { ...context, keyId: context.keyId - 1 },
    ];
    for (const changed of changes) {
      await expect(unwrapVoiceKey(wrapped, pair.privateKey, changed)).rejects.toThrow();
    }
  });

  it('does not open for another call key, or once a byte changed', async () => {
    const pair = await generateVoiceCallKeyPair();
    const other = await generateVoiceCallKeyPair();
    const wrapped = await wrapVoiceKey(crypto.getRandomValues(new Uint8Array(32)), pair.publicKey, context);
    await expect(unwrapVoiceKey(wrapped, other.privateKey, context)).rejects.toThrow();
    // The encapsulated key, the encrypted key and the tag.
    for (const index of [0, 31, 32, 63, 64, 79]) {
      const changed = bytesOf(wrapped);
      changed[index] ^= 1;
      await expect(unwrapVoiceKey(base64(changed), pair.privateKey, context)).rejects.toThrow();
    }
  });

  it('refuses anything that is not exactly a wrapped key or a call key', async () => {
    const pair = await generateVoiceCallKeyPair();
    const key = crypto.getRandomValues(new Uint8Array(32));
    const wrapped = await wrapVoiceKey(key, pair.publicKey, context);
    for (const malformed of [
      '',
      wrapped.slice(0, -4),
      `${wrapped}AAAA`,
      // An RSA-OAEP ciphertext of the earlier protocol (256 bytes).
      base64(new Uint8Array(256)),
      wrapped.replace(/.$/, '!'),
      // Another spelling of the same bytes: the unused bits of the last character set.
      wrapped.replace(/.=$/, (tail) => `${'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'[
        'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'.indexOf(tail[0]!) ^ 1
      ]}=`),
    ]) {
      await expect(unwrapVoiceKey(malformed, pair.privateKey, context), malformed.slice(-8)).rejects.toThrow();
    }
    await expect(wrapVoiceKey(new Uint8Array(16), pair.publicKey, context)).rejects.toThrow();
    await expect(wrapVoiceKey(new Uint8Array(33), pair.publicKey, context)).rejects.toThrow();
    for (const publicKey of [
      '',
      pair.publicKey.slice(0, -4),
      `${pair.publicKey}AAAA`,
      base64(new Uint8Array(31)),
      // A point of small order: the shared secret would be all zero.
      base64(new Uint8Array(32)),
    ]) {
      await expect(wrapVoiceKey(key, publicKey, context), publicKey.slice(-8)).rejects.toThrow();
    }
  });
});
