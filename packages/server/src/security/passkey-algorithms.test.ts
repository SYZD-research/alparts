import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, randomBytes } from 'node:crypto';
import { describe, it } from 'node:test';
import { generateRegistrationOptions, verifyRegistrationResponse } from '@simplewebauthn/server';
import { PASSKEY_ALGORITHMS } from './passkey-algorithms.js';

const origin = 'https://app.example.test';
const rpID = 'app.example.test';
const bytes = (value: string) => Buffer.from(value, 'base64url');

// A minimal CBOR encoder for a software authenticator's registration; the
// verification under test is SimpleWebAuthn's, as the server calls it.
function cbor(value: unknown): Buffer {
  const head = (major: number, n: number) =>
    n < 24
      ? Buffer.from([(major << 5) | n])
      : n < 256
        ? Buffer.from([(major << 5) | 24, n])
        : Buffer.from([(major << 5) | 25, n >> 8, n & 255]);
  if (typeof value === 'number') return value >= 0 ? head(0, value) : head(1, -1 - value);
  if (typeof value === 'string') {
    const text = Buffer.from(value);
    return Buffer.concat([head(3, text.length), text]);
  }
  if (Buffer.isBuffer(value)) return Buffer.concat([head(2, value.length), value]);
  if (value instanceof Map) {
    return Buffer.concat([head(5, value.size), ...[...value].flatMap(([key, entry]) => [cbor(key), cbor(entry)])]);
  }
  throw new Error('Unsupported test CBOR');
}

/** The credential public key (COSE) of a new passkey of each kind. */
const credentialKeys: Record<string, () => Map<number, unknown>> = {
  ES256: () => {
    const jwk = generateKeyPairSync('ec', { namedCurve: 'prime256v1' }).publicKey.export({ format: 'jwk' });
    return new Map<number, unknown>([[1, 2], [3, -7], [-1, 1], [-2, bytes(jwk.x!)], [-3, bytes(jwk.y!)]]);
  },
  EdDSA: () => {
    const jwk = generateKeyPairSync('ed25519').publicKey.export({ format: 'jwk' });
    return new Map<number, unknown>([[1, 1], [3, -8], [-1, 6], [-2, bytes(jwk.x!)]]);
  },
  RS256: () => {
    const jwk = generateKeyPairSync('rsa', { modulusLength: 2048 }).publicKey.export({ format: 'jwk' });
    return new Map<number, unknown>([[1, 3], [3, -257], [-1, bytes(jwk.n!)], [-2, bytes(jwk.e!)]]);
  },
};

/** What an authenticator answers when it registers a passkey with this key (no attestation). */
function registration(challenge: string, credentialKey: Map<number, unknown>) {
  const id = randomBytes(32);
  const authData = Buffer.concat([
    createHash('sha256').update(rpID).digest(),
    // User present and verified, credential data attached.
    Buffer.from([0x45, 0, 0, 0, 0]),
    Buffer.alloc(16),
    Buffer.from([0, id.length]),
    id,
    cbor(credentialKey),
  ]);
  return {
    id: id.toString('base64url'),
    rawId: id.toString('base64url'),
    type: 'public-key' as const,
    clientExtensionResults: {},
    response: {
      clientDataJSON: Buffer.from(JSON.stringify({ type: 'webauthn.create', challenge, origin, crossOrigin: false })).toString('base64url'),
      attestationObject: cbor(new Map<string, unknown>([['fmt', 'none'], ['attStmt', new Map()], ['authData', authData]])).toString('base64url'),
      transports: ['internal' as const],
    },
  };
}

const verify = (kind: string, supportedAlgorithmIDs?: number[]) => {
  const challenge = randomBytes(32).toString('base64url');
  return verifyRegistrationResponse({
    response: registration(challenge, credentialKeys[kind]!()),
    expectedChallenge: challenge,
    expectedOrigin: origin,
    expectedRPID: rpID,
    requireUserVerification: true,
    ...(supportedAlgorithmIDs ? { supportedAlgorithmIDs } : {}),
  });
};

describe('algorithms of new passkeys', () => {
  it('are ES256 and EdDSA: none that depends on RSA is offered', async () => {
    assert.deepEqual([...PASSKEY_ALGORITHMS], [-7, -8]);
    const options = await generateRegistrationOptions({
      rpID,
      rpName: 'alparts',
      userName: 'user@example.test',
      supportedAlgorithmIDs: [...PASSKEY_ALGORITHMS],
    });
    assert.deepEqual(options.pubKeyCredParams, [
      { alg: -7, type: 'public-key' },
      { alg: -8, type: 'public-key' },
    ]);
  });

  it('are checked again when a registration is verified, so an RS256 passkey cannot be registered', async () => {
    for (const kind of ['ES256', 'EdDSA']) {
      const result = await verify(kind, [...PASSKEY_ALGORITHMS]);
      assert.equal(result.verified, true, kind);
    }
    await assert.rejects(verify('RS256', [...PASSKEY_ALGORITHMS]), /Unexpected public key alg "-257"/);
    // The same registration passes where the list is left to the library:
    // the list above is what refuses it.
    assert.equal((await verify('RS256')).verified, true);
  });
});
