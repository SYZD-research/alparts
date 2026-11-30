import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { serializeChannelKeyWrap, type User } from '@alparts/shared';

// The identity a device registers (DEVICE_IDENTITY_VERSION): a new device has
// a signing key and nothing else, on the web and in the desktop app, and a
// device registered before version 2 stays exactly what it was. The device
// session runs on an in-memory key store and an in-memory desktop key store.

const mocks = vi.hoisted(() => ({
  storage: new Map<string, string>(),
  desktop: { enabled: false, secrets: new Map<string, string>() },
  api: {
    getDevices: vi.fn(),
    getDeviceChallenge: vi.fn(),
    registerDevice: vi.fn(),
    bindDevice: vi.fn(),
    getKeyRecipients: vi.fn(),
    getChannelKeys: vi.fn(),
    getChannelDeviceDirectory: vi.fn(),
  },
  verifiedDirectory: vi.fn(),
}));

vi.mock('./api', async (importOriginal) => ({
  ...await importOriginal<typeof import('./api')>(),
  api: mocks.api,
}));

vi.mock('./directory.service', () => ({
  verifiedDirectory: mocks.verifiedDirectory,
  cachedDirectory: vi.fn(async () => null),
}));

vi.mock('./desktop.service', () => ({
  getDesktopBridge: () => (mocks.desktop.enabled ? {} : null),
  getDesktopSecret: async (name: string) => mocks.desktop.secrets.get(name) ?? null,
  setDesktopSecret: async (name: string, value: string) => {
    if (!mocks.desktop.enabled) return false;
    mocks.desktop.secrets.set(name, value);
    return true;
  },
  deleteDesktopSecret: async (name: string) => { mocks.desktop.secrets.delete(name); },
}));

vi.mock('./mls-group.service', () => ({
  cancelGroupMaintenance: vi.fn(),
  createChannelGroupVersion: vi.fn(),
  ensureChannelGroupKey: vi.fn(),
  localGroupView: vi.fn(async () => ({ version: null, v4Start: null })),
  syncChannelGroup: vi.fn(),
}));

vi.mock('./security-storage', async (importOriginal) => {
  const actual = await importOriginal<typeof import('./security-storage')>();
  const id = (owner: { userId: string; deviceId: string }, name: string) => `${owner.userId}:${owner.deviceId}:${name}`;
  return {
    ...actual,
    readSecurityState: async (owner: { userId: string; deviceId: string }, name: string) => {
      const value = mocks.storage.get(id(owner, name));
      return value === undefined ? null : JSON.parse(value);
    },
    writeSecurityState: async (owner: { userId: string; deviceId: string }, name: string, value: unknown) => {
      mocks.storage.set(id(owner, name), JSON.stringify(value));
    },
    deleteSecurityState: async (owner: { userId: string; deviceId: string }, name: string) => {
      mocks.storage.delete(id(owner, name));
    },
    listSecurityStateNames: async () => [],
  };
});

import type { ChannelKeyDelivery, ChannelKeyRecipientState } from './api';
import { ApiError } from './api';
import {
  clearActiveDevice,
  ensureDeviceSession,
  getActiveDevice,
  getChannelKeysForVersions,
  signDevicePayload,
  verifyDevicePayload,
} from './crypto.service';
import { toBase64 } from './security-storage';

const userId = '11111111-1111-4111-8111-111111111111';
const deviceId = '22222222-2222-4222-8222-222222222222';
const channelId = '33333333-3333-4333-8333-333333333333';
const user = { id: userId } as User;

/** The few IndexedDB calls the device key store makes, in memory, on `data`. */
function memoryIndexedDb(data: Map<IDBValidKey, unknown>) {
  const later = (run: () => void) => setTimeout(run, 0);
  const request = <T>(result: T) => {
    const pending: { result: T; onsuccess: (() => void) | null; onerror: (() => void) | null } = {
      result,
      onsuccess: null,
      onerror: null,
    };
    later(() => pending.onsuccess?.());
    return pending;
  };
  const store = {
    put: (value: unknown, key: IDBValidKey) => { data.set(key, value); },
    delete: (key: IDBValidKey) => { data.delete(key); },
    get: (key: IDBValidKey) => request(data.get(key)),
    openCursor: () => request(null),
  };
  const database = {
    createObjectStore: () => store,
    transaction: () => {
      const tx = { objectStore: () => store, oncomplete: null as (() => void) | null, onerror: null, onabort: null };
      later(() => tx.oncomplete?.());
      return tx;
    },
    close: () => undefined,
  };
  return {
    open: () => {
      const opening = {
        result: database,
        transaction: { objectStore: () => store },
        onupgradeneeded: null as ((event: { oldVersion: number }) => void) | null,
        onsuccess: null as (() => void) | null,
        onerror: null,
      };
      later(() => {
        opening.onupgradeneeded?.({ oldVersion: 0 });
        opening.onsuccess?.();
      });
      return opening;
    },
  };
}

/** The server keeps its own spelling of a bundle, with the fields in a fixed order. */
function serverSpelling(identityKey: string): string {
  const bundle = JSON.parse(identityKey) as { version: number; encryptionKey?: JsonWebKey; signingKey: JsonWebKey };
  const signingKey = { kty: 'EC', crv: 'P-256', x: bundle.signingKey.x, y: bundle.signingKey.y, alg: 'ES256', ext: true, key_ops: ['verify'] };
  return bundle.version === 2
    ? JSON.stringify({ version: 2, signingKey })
    : JSON.stringify({
      version: 1,
      encryptionKey: { kty: 'RSA', n: bundle.encryptionKey!.n, e: bundle.encryptionKey!.e, alg: 'RSA-OAEP-256', ext: true, key_ops: ['encrypt'] },
      signingKey,
    });
}

/** The keys of a device registered before version 2, as they were made then. */
async function legacyKeys(extractable: boolean) {
  const encryption = await crypto.subtle.generateKey({
    name: 'RSA-OAEP',
    modulusLength: 2048,
    publicExponent: new Uint8Array([1, 0, 1]),
    hash: 'SHA-256',
  }, extractable, ['encrypt', 'decrypt']);
  const signing = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, extractable, ['sign', 'verify']);
  const identityKey = serverSpelling(JSON.stringify({
    version: 1,
    encryptionKey: await crypto.subtle.exportKey('jwk', encryption.publicKey),
    signingKey: await crypto.subtle.exportKey('jwk', signing.publicKey),
  }));
  return { encryption, signing, identityKey };
}

let records: Map<IDBValidKey, unknown>;
let generateKey: ReturnType<typeof vi.spyOn>;
/** What the server holds: registered devices by id. */
let registered: Map<string, { id: string; identityKey: string; approvedAt: string }>;

const generatedAlgorithms = () => generateKey.mock.calls.map(([algorithm]: unknown[]) => (
  typeof algorithm === 'string' ? algorithm : (algorithm as { name: string }).name
));

beforeEach(() => {
  records = new Map();
  registered = new Map();
  mocks.storage.clear();
  mocks.desktop.enabled = false;
  mocks.desktop.secrets.clear();
  vi.stubGlobal('indexedDB', memoryIndexedDb(records));
  vi.stubGlobal('navigator', {
    platform: 'test',
    locks: { request: (_name: string, run: () => unknown) => run() },
  });
  generateKey = vi.spyOn(crypto.subtle, 'generateKey');
  for (const mock of Object.values(mocks.api)) mock.mockReset();
  mocks.api.getDevices.mockImplementation(async () => [...registered.values()]);
  mocks.api.getDeviceChallenge.mockResolvedValue({ challenge: 'challenge' });
  mocks.api.registerDevice.mockImplementation(async (_name: string, identityKey: string) => {
    const device = { id: deviceId, identityKey: serverSpelling(identityKey), approvedAt: '2026-12-01T00:00:00.000Z' };
    registered.set(device.id, device);
    return device;
  });
  mocks.api.bindDevice.mockImplementation(async (id: string) => registered.get(id));
  mocks.verifiedDirectory.mockImplementation(async () => ({
    devices: Object.fromEntries([...registered.values()].map((device) => [
      device.id,
      { identityKey: device.identityKey, approved: true, revoked: false },
    ])),
  }));
});

afterEach(() => {
  clearActiveDevice();
  generateKey.mockRestore();
  vi.unstubAllGlobals();
});

describe('the identity a new device registers', () => {
  it('is its signing key alone, and no RSA key is made for it', async () => {
    const device = await ensureDeviceSession(user);
    const [, sent] = mocks.api.registerDevice.mock.calls[0]!;
    const bundle = JSON.parse(sent as string);
    expect(Object.keys(bundle).sort()).toEqual(['signingKey', 'version']);
    expect(bundle.version).toBe(2);
    expect(bundle.signingKey).toMatchObject({ kty: 'EC', crv: 'P-256', alg: 'ES256' });
    expect(generatedAlgorithms()).toEqual(['ECDSA']);
    // The device takes the server's spelling of the same keys as its identity.
    expect(device.identityKey).toBe(serverSpelling(sent as string));
    expect(device.legacyEncryptionPrivateKey).toBeNull();
    expect(records.has(`device:${userId}:encryption-private`)).toBe(false);
    expect((records.get(`device:${userId}:signing-private`) as CryptoKey).extractable).toBe(false);
    // Its signatures verify against that identity.
    expect(await verifyDevicePayload('statement', await signDevicePayload('statement'), device.identityKey)).toBe(true);
  });

  it('is found again on the next start, without another registration', async () => {
    const first = await ensureDeviceSession(user);
    clearActiveDevice();
    const again = await ensureDeviceSession(user);
    expect(again.identityKey).toBe(first.identityKey);
    expect(mocks.api.registerDevice).toHaveBeenCalledOnce();
    expect(mocks.api.bindDevice).toHaveBeenCalledOnce();
    expect(generatedAlgorithms()).toEqual(['ECDSA']);
  });

  it('refuses a server answer that names other keys', async () => {
    const other = await legacyKeys(true);
    mocks.api.registerDevice.mockImplementation(async () => ({ id: deviceId, identityKey: other.identityKey, approvedAt: null }));
    await expect(ensureDeviceSession(user)).rejects.toThrow('DIRECTORY_INVALID');
    // The same signing key in a bundle of the other version is another identity too.
    mocks.api.registerDevice.mockImplementation(async (_name: string, identityKey: string) => ({
      id: deviceId,
      identityKey: JSON.stringify({ ...JSON.parse(other.identityKey), signingKey: JSON.parse(identityKey).signingKey }),
      approvedAt: null,
    }));
    await expect(ensureDeviceSession(user)).rejects.toThrow('DIRECTORY_INVALID');
  });

  it('is kept in the desktop key store with its signing key only', async () => {
    mocks.desktop.enabled = true;
    const device = await ensureDeviceSession(user);
    const stored = JSON.parse(mocks.desktop.secrets.get(`device:${userId}`)!);
    expect(Object.keys(stored).sort()).toEqual(['identityKey', 'signingPrivateKey', 'version']);
    expect(stored.version).toBe(2);
    expect(JSON.parse(stored.identityKey).version).toBe(2);
    expect(generatedAlgorithms()).toEqual(['ECDSA']);
    expect(records.has(`device:${userId}:signing-private`)).toBe(false);
    // The next start reads it back.
    clearActiveDevice();
    const again = await ensureDeviceSession(user);
    expect(again.identityKey).toBe(device.identityKey);
    expect(again.legacyEncryptionPrivateKey).toBeNull();
    expect(await verifyDevicePayload('statement', await signDevicePayload('statement'), again.identityKey)).toBe(true);
    expect(mocks.api.registerDevice).toHaveBeenCalledOnce();
  });
});

describe('a device registered before identity version 2', () => {
  it('keeps its identity and its earlier key in the browser', async () => {
    const legacy = await legacyKeys(false);
    records.set(`device:${userId}:encryption-private`, legacy.encryption.privateKey);
    records.set(`device:${userId}:signing-private`, legacy.signing.privateKey);
    records.set(`device:${userId}:identity`, legacy.identityKey);
    records.set(`device:${userId}:id`, deviceId);
    registered.set(deviceId, { id: deviceId, identityKey: legacy.identityKey, approvedAt: '2026-10-01T00:00:00.000Z' });
    generateKey.mockClear();
    const device = await ensureDeviceSession(user);
    expect(device.identityKey).toBe(legacy.identityKey);
    expect(device.legacyEncryptionPrivateKey).toBe(legacy.encryption.privateKey);
    expect(mocks.api.registerDevice).not.toHaveBeenCalled();
    expect(generatedAlgorithms()).toEqual([]);
    expect(records.get(`device:${userId}:encryption-private`)).toBe(legacy.encryption.privateKey);
    expect(await verifyDevicePayload('statement', await signDevicePayload('statement'), legacy.identityKey)).toBe(true);
  });

  it('keeps its identity and its earlier key in the desktop key store', async () => {
    mocks.desktop.enabled = true;
    const legacy = await legacyKeys(true);
    const stored = {
      version: 1,
      identityKey: legacy.identityKey,
      encryptionPrivateKey: { ...(await crypto.subtle.exportKey('jwk', legacy.encryption.privateKey)), alg: 'RSA-OAEP-256' },
      signingPrivateKey: { ...(await crypto.subtle.exportKey('jwk', legacy.signing.privateKey)), alg: 'ES256' },
    };
    mocks.desktop.secrets.set(`device:${userId}`, JSON.stringify(stored));
    records.set(`device:${userId}:id`, deviceId);
    registered.set(deviceId, { id: deviceId, identityKey: legacy.identityKey, approvedAt: '2026-10-01T00:00:00.000Z' });
    generateKey.mockClear();
    const device = await ensureDeviceSession(user);
    expect(device.identityKey).toBe(legacy.identityKey);
    expect(device.legacyEncryptionPrivateKey?.algorithm.name).toBe('RSA-OAEP');
    expect(device.legacyEncryptionPrivateKey?.usages).toEqual(['decrypt']);
    expect(mocks.api.registerDevice).not.toHaveBeenCalled();
    expect(generatedAlgorithms()).toEqual([]);
    expect(JSON.parse(mocks.desktop.secrets.get(`device:${userId}`)!)).toEqual(stored);
  });

  it('gets a version 2 identity when it is replaced, and nothing of the earlier one stays', async () => {
    const legacy = await legacyKeys(false);
    records.set(`device:${userId}:encryption-private`, legacy.encryption.privateKey);
    records.set(`device:${userId}:signing-private`, legacy.signing.privateKey);
    records.set(`device:${userId}:identity`, legacy.identityKey);
    // The stored device is no longer among the account's devices: it was revoked.
    records.set(`device:${userId}:id`, '99999999-9999-4999-8999-999999999999');
    generateKey.mockClear();
    const device = await ensureDeviceSession(user);
    expect(JSON.parse(device.identityKey).version).toBe(2);
    expect(device.legacyEncryptionPrivateKey).toBeNull();
    expect(generatedAlgorithms()).toEqual(['ECDSA']);
    expect(records.has(`device:${userId}:encryption-private`)).toBe(false);
    expect(records.get(`device:${userId}:signing-private`)).not.toBe(legacy.signing.privateKey);
  });

  it('gets a version 2 identity when the server refuses the earlier one as revoked', async () => {
    const legacy = await legacyKeys(false);
    records.set(`device:${userId}:encryption-private`, legacy.encryption.privateKey);
    records.set(`device:${userId}:signing-private`, legacy.signing.privateKey);
    records.set(`device:${userId}:identity`, legacy.identityKey);
    const register = mocks.api.registerDevice.getMockImplementation()!;
    mocks.api.registerDevice
      .mockImplementationOnce(async () => { throw new ApiError('Identity revoked', 409, 'IDENTITY_REVOKED'); })
      .mockImplementation(register);
    const device = await ensureDeviceSession(user);
    expect(mocks.api.registerDevice.mock.calls.map(([, identityKey]) => JSON.parse(identityKey as string).version)).toEqual([1, 2]);
    expect(JSON.parse(device.identityKey).version).toBe(2);
    expect(records.has(`device:${userId}:encryption-private`)).toBe(false);
  });
});

describe('stored device keys that do not fit together', () => {
  const signingPair = () => crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);

  it('are refused by the desktop app', async () => {
    mocks.desktop.enabled = true;
    const legacy = await legacyKeys(true);
    const signing = await signingPair();
    const signingPrivateKey = { ...(await crypto.subtle.exportKey('jwk', signing.privateKey)), alg: 'ES256' };
    const current = JSON.stringify({ version: 2, signingKey: { ...(await crypto.subtle.exportKey('jwk', signing.publicKey)), alg: 'ES256' } });
    const legacyPrivate = {
      encryptionPrivateKey: { ...(await crypto.subtle.exportKey('jwk', legacy.encryption.privateKey)), alg: 'RSA-OAEP-256' },
      signingPrivateKey: { ...(await crypto.subtle.exportKey('jwk', legacy.signing.privateKey)), alg: 'ES256' },
    };
    const other = await legacyKeys(true);
    for (const [label, stored] of Object.entries({
      'not an object': 'null',
      'not JSON': '{',
      'another signing key': JSON.stringify({ version: 2, identityKey: current, signingPrivateKey: legacyPrivate.signingPrivateKey }),
      'a version 2 identity stored as version 1': JSON.stringify({ version: 1, identityKey: current, signingPrivateKey }),
      'a version 1 identity stored as version 2': JSON.stringify({ version: 2, identityKey: legacy.identityKey, signingPrivateKey: legacyPrivate.signingPrivateKey }),
      'an encryption key with a version 2 identity': JSON.stringify({ version: 2, identityKey: current, signingPrivateKey, encryptionPrivateKey: legacyPrivate.encryptionPrivateKey }),
      'a version 1 identity without its encryption key': JSON.stringify({ version: 1, identityKey: legacy.identityKey, signingPrivateKey: legacyPrivate.signingPrivateKey }),
      'a version 1 identity with another encryption key': JSON.stringify({
        version: 1,
        identityKey: legacy.identityKey,
        signingPrivateKey: legacyPrivate.signingPrivateKey,
        encryptionPrivateKey: { ...(await crypto.subtle.exportKey('jwk', other.encryption.privateKey)), alg: 'RSA-OAEP-256' },
      }),
      'an unknown version': JSON.stringify({ version: 3, identityKey: current.replace('"version":2', '"version":3'), signingPrivateKey }),
    })) {
      mocks.desktop.secrets.set(`device:${userId}`, stored);
      await expect(ensureDeviceSession(user), label).rejects.toThrow('SECURE_DEVICE_STORAGE_INVALID');
      clearActiveDevice();
    }
    expect(mocks.api.registerDevice).not.toHaveBeenCalled();
  });
});

describe('device signatures', () => {
  it('verify against a bundle of either version, by its signing key alone', async () => {
    const pair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
    const signingKey = { ...(await crypto.subtle.exportKey('jwk', pair.publicKey)), alg: 'ES256' };
    const signature = toBase64(new Uint8Array(await crypto.subtle.sign(
      { name: 'ECDSA', hash: 'SHA-256' },
      pair.privateKey,
      new TextEncoder().encode('statement'),
    )));
    const rsa = { kty: 'RSA', n: 'AQAB', e: 'AQAB', alg: 'RSA-OAEP-256' };
    expect(await verifyDevicePayload('statement', signature, JSON.stringify({ version: 2, signingKey }))).toBe(true);
    expect(await verifyDevicePayload('statement', signature, JSON.stringify({ version: 1, encryptionKey: rsa, signingKey }))).toBe(true);
    expect(await verifyDevicePayload('another statement', signature, JSON.stringify({ version: 2, signingKey }))).toBe(false);
    for (const identityKey of [
      JSON.stringify({ version: 3, signingKey }),
      JSON.stringify({ signingKey }),
      JSON.stringify({ version: 2, signingKey: { ...signingKey, alg: 'ES384' } }),
      JSON.stringify({ version: 2, signingKey: { ...signingKey, crv: 'P-384' } }),
      JSON.stringify({ version: 2, signingKey: rsa }),
      JSON.stringify({ version: 2 }),
      'null',
      '{',
    ]) {
      expect(await verifyDevicePayload('statement', signature, identityKey), identityKey).toBe(false);
    }
  });
});

describe('a channel key delivered to an RSA key, on a device that has none', () => {
  it('is passed over: the version stays unread until a backup or the group provides it', async () => {
    const device = await ensureDeviceSession(user);
    expect(device.legacyEncryptionPrivateKey).toBeNull();
    // Another member's device wraps a key of the time before MLS groups to some RSA key.
    const member = await legacyKeys(true);
    const memberDeviceId = '44444444-4444-4444-8444-444444444444';
    mocks.api.getChannelDeviceDirectory.mockResolvedValue([{ deviceId: memberDeviceId, userId, identityKey: member.identityKey }]);
    const raw = new Uint8Array(32).fill(7);
    const encryptedKey = toBase64(new Uint8Array(await crypto.subtle.encrypt({ name: 'RSA-OAEP' }, member.encryption.publicKey, raw)));
    const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', raw));
    const keyCommitment = toBase64(digest).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    const wrap = serializeChannelKeyWrap({ channelId, keyVersion: 2, keyCommitment, recipientDeviceId: deviceId, encryptedKey });
    const signature = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, member.signing.privateKey, new TextEncoder().encode(wrap));
    const delivery: ChannelKeyDelivery = {
      deliveryId: crypto.randomUUID(),
      version: 2,
      encryptedKey,
      keyCommitment,
      distributorDeviceId: memberDeviceId,
      distributorIdentityKey: member.identityKey,
      signature: toBase64(new Uint8Array(signature)),
      epochStatus: 'retired',
      confirmedAt: '2026-10-01T00:00:00.000Z',
      createdAt: '2026-10-01T00:00:00.000Z',
    };
    mocks.api.getChannelKeys.mockResolvedValue([delivery]);
    // The channel has no group yet: its only version is from before MLS groups.
    mocks.api.getKeyRecipients.mockResolvedValue({
      protocolVersion: 2,
      pendingProtocolVersion: null,
      currentVersion: 2,
      keyCommitment,
      pendingVersion: null,
      pendingKeyCommitment: null,
      pendingInvalid: false,
      nextVersion: 3,
      rotationRequired: true,
      historyRecoveryRequired: false,
      canRotate: false,
      canAbortPending: false,
      distributedDeviceIds: [],
      pendingAcknowledgedDeviceIds: [],
      pendingRequiredDeviceIds: [],
      recipients: [{ deviceId, userId, identityKey: device.identityKey }],
      group: null,
      ownMembership: null,
      pendingAddDeviceIds: [],
      requiredRemoveDeviceIds: [],
      updateRequired: false,
      ownLeafRefreshDue: false,
      canCommit: false,
      canCreate: true,
      genesisWaiting: [],
    } satisfies ChannelKeyRecipientState);
    const keys = await getChannelKeysForVersions(channelId, [2]);
    expect(keys.get(2)).toBeNull();
    expect(getActiveDevice().legacyEncryptionPrivateKey).toBeNull();
  });
});
