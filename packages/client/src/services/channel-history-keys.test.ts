import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { mlsGroupId, serializeChannelKeyWrap, type User } from '@alparts/shared';

// Which source each version key may come from (DESIGN §6.4, [sec-7]): keys of
// a continuous group come only from that group or from a backup whose
// commitment agrees with what this device verified; earlier versions keep
// the per-device deliveries. Those were encrypted to the RSA key of a device
// registered before identity version 2, so the device here is such a device,
// found in an in-memory key store as an earlier release left it; group sync
// is stubbed.

const mocks = vi.hoisted(() => ({
  storage: new Map<string, string>(),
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
  getDesktopBridge: () => null,
  getDesktopSecret: vi.fn(),
  setDesktopSecret: vi.fn(),
  deleteDesktopSecret: vi.fn(),
}));

vi.mock('./mls-group.service', () => ({
  cancelGroupMaintenance: vi.fn(),
  createChannelGroupVersion: vi.fn(),
  ensureChannelGroupKey: vi.fn(),
  localGroupView: vi.fn(),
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
    listSecurityStateNames: async (owner: { userId: string; deviceId: string }, prefix: string, limit: number) => (
      [...mocks.storage.keys()]
        .filter((name) => name.startsWith(id(owner, prefix)))
        .slice(0, limit)
        .map((name) => name.slice(id(owner, '').length))
    ),
  };
});

import type { ChannelKeyDelivery, ChannelKeyRecipientState } from './api';
import { channelKeyScopes } from './channel-key-scope';
import {
  clearActiveDevice,
  ensureDeviceSession,
  exportHistoryKey,
  getActiveDevice,
  getChannelKeysForVersions,
  hasChannelHistoryKeys,
  saveRecoveredChannelKey,
} from './crypto.service';
import { localGroupView, syncChannelGroup } from './mls-group.service';
import { toBase64 } from './security-storage';

const userId = '11111111-1111-4111-8111-111111111111';
const deviceId = '22222222-2222-4222-8222-222222222222';
const channelId = '33333333-3333-4333-8333-333333333333';

/** The few IndexedDB calls the device key store makes, in memory, starting from `data`. */
function memoryIndexedDb(data = new Map<IDBValidKey, unknown>()) {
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

function put(name: string, value: unknown) {
  mocks.storage.set(`${userId}:${deviceId}:${name}`, JSON.stringify(value));
}

function stored(name: string): unknown {
  const value = mocks.storage.get(`${userId}:${deviceId}:${name}`);
  return value === undefined ? null : JSON.parse(value);
}

const key = (fill: number) => new Uint8Array(32).fill(fill);

async function commitmentOf(raw: Uint8Array): Promise<string> {
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', raw as Uint8Array<ArrayBuffer>));
  return toBase64(digest).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

async function sameKey(candidate: CryptoKey | null | undefined, raw: Uint8Array): Promise<boolean> {
  if (!candidate) return false;
  const iv = new Uint8Array(12);
  const sealed = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, candidate, new Uint8Array([1, 2, 3]));
  const expected = await crypto.subtle.importKey('raw', raw as Uint8Array<ArrayBuffer>, 'AES-GCM', false, ['decrypt']);
  try {
    await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, expected, sealed);
    return true;
  } catch {
    return false;
  }
}

/** Another member's device, which signs the per-device deliveries the server hands out. */
async function memberDevice() {
  const pair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const { x, y } = await crypto.subtle.exportKey('jwk', pair.publicKey);
  const member = {
    deviceId: '44444444-4444-4444-8444-444444444444',
    identityKey: JSON.stringify({ version: 1, signingKey: { kty: 'EC', crv: 'P-256', alg: 'ES256', x, y } }),
  };
  mocks.api.getChannelDeviceDirectory.mockResolvedValue([member]);
  /** `raw` wrapped to this device's RSA key: a delivery that does not come from MLS. */
  return async (version: number, raw: Uint8Array): Promise<ChannelKeyDelivery> => {
    const encryptedKey = await legacyWrap(raw, getActiveDevice().identityKey);
    const keyCommitment = await commitmentOf(raw);
    const wrap = serializeChannelKeyWrap({ channelId, keyVersion: version, keyCommitment, recipientDeviceId: deviceId, encryptedKey });
    const signature = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, pair.privateKey, new TextEncoder().encode(wrap));
    return {
      deliveryId: crypto.randomUUID(),
      version,
      encryptedKey,
      keyCommitment,
      distributorDeviceId: member.deviceId,
      distributorIdentityKey: member.identityKey,
      signature: toBase64(new Uint8Array(signature)),
      epochStatus: 'retired',
      confirmedAt: '2026-10-01T00:00:00.000Z',
      createdAt: '2026-10-01T00:00:00.000Z',
    };
  };
}

/** RSA-OAEP to the encryption key of a version 1 bundle, as deliveries were made before MLS groups. */
async function legacyWrap(raw: Uint8Array, identityKey: string): Promise<string> {
  const { n, e } = (JSON.parse(identityKey) as { encryptionKey: JsonWebKey }).encryptionKey;
  const publicKey = await crypto.subtle.importKey(
    'jwk',
    { kty: 'RSA', n, e, alg: 'RSA-OAEP-256', ext: true },
    { name: 'RSA-OAEP', hash: 'SHA-256' },
    false,
    ['encrypt'],
  );
  return toBase64(new Uint8Array(await crypto.subtle.encrypt({ name: 'RSA-OAEP' }, publicKey, raw as Uint8Array<ArrayBuffer>)));
}

/** What a browser of an earlier release kept for its device: both private keys and the version 1 bundle. */
async function legacyDeviceRecords(): Promise<{ identityKey: string; records: Map<IDBValidKey, unknown> }> {
  const encryption = await crypto.subtle.generateKey({
    name: 'RSA-OAEP',
    modulusLength: 2048,
    publicExponent: new Uint8Array([1, 0, 1]),
    hash: 'SHA-256',
  }, false, ['encrypt', 'decrypt']);
  const signing = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify']);
  const encryptionKey = await crypto.subtle.exportKey('jwk', encryption.publicKey);
  const signingKey = await crypto.subtle.exportKey('jwk', signing.publicKey);
  // The spelling the server keeps for a version 1 bundle.
  const identityKey = JSON.stringify({
    version: 1,
    encryptionKey: { kty: 'RSA', n: encryptionKey.n, e: encryptionKey.e, alg: 'RSA-OAEP-256', ext: true, key_ops: ['encrypt'] },
    signingKey: { kty: 'EC', crv: 'P-256', x: signingKey.x, y: signingKey.y, alg: 'ES256', ext: true, key_ops: ['verify'] },
  });
  return {
    identityKey,
    records: new Map<IDBValidKey, unknown>([
      [`device:${userId}:encryption-private`, encryption.privateKey],
      [`device:${userId}:signing-private`, signing.privateKey],
      [`device:${userId}:identity`, identityKey],
      [`device:${userId}:id`, deviceId],
    ]),
  };
}

function serverState(change: Partial<ChannelKeyRecipientState> = {}): ChannelKeyRecipientState {
  return {
    protocolVersion: 4,
    pendingProtocolVersion: null,
    currentVersion: 8,
    keyCommitment: 'c'.repeat(43),
    pendingVersion: null,
    pendingKeyCommitment: null,
    pendingInvalid: false,
    nextVersion: 9,
    rotationRequired: false,
    historyRecoveryRequired: false,
    canRotate: true,
    canAbortPending: false,
    distributedDeviceIds: [],
    pendingAcknowledgedDeviceIds: [],
    pendingRequiredDeviceIds: [],
    recipients: [{ deviceId, userId, identityKey: '{}' }],
    group: {
      genesisVersion: 6,
      groupId: mlsGroupId(channelId, 6),
      epoch: 3,
      transcript: 'a'.repeat(64),
      members: [{ deviceId: '44444444-4444-4444-8444-444444444444', userId, leafIndex: 0 }],
    },
    ownMembership: null,
    pendingAddDeviceIds: [deviceId],
    requiredRemoveDeviceIds: [],
    updateRequired: false,
    ownLeafRefreshDue: false,
    canCommit: false,
    canCreate: false,
    genesisWaiting: [],
    ...change,
  };
}

beforeAll(async () => {
  const legacy = await legacyDeviceRecords();
  vi.stubGlobal('indexedDB', memoryIndexedDb(legacy.records));
  vi.stubGlobal('navigator', {
    platform: 'test',
    locks: { request: (_name: string, run: () => unknown) => run() },
  });
  const registered = { id: deviceId, identityKey: legacy.identityKey, approvedAt: '2026-10-01T00:00:00.000Z' };
  mocks.api.getDevices.mockResolvedValue([registered]);
  mocks.api.getDeviceChallenge.mockResolvedValue({ challenge: 'challenge' });
  mocks.api.bindDevice.mockResolvedValue(registered);
  mocks.verifiedDirectory.mockImplementation(async () => ({
    devices: { [deviceId]: { identityKey: legacy.identityKey, approved: true, revoked: false } },
  }));
  await ensureDeviceSession({ id: userId } as User);
  expect(getActiveDevice().deviceId).toBe(deviceId);
  // The device keeps the identity it registered with: no new one is made for it.
  expect(getActiveDevice().identityKey).toBe(legacy.identityKey);
  expect(mocks.api.registerDevice).not.toHaveBeenCalled();
}, 60_000);

afterAll(() => {
  clearActiveDevice();
  vi.unstubAllGlobals();
});

beforeEach(() => {
  mocks.storage.clear();
  channelKeyScopes.restore(channelId);
  mocks.api.getKeyRecipients.mockReset();
  mocks.api.getChannelKeys.mockReset().mockResolvedValue([]);
  vi.mocked(localGroupView).mockReset();
  vi.mocked(syncChannelGroup).mockReset().mockResolvedValue({ status: 'ready', version: 8 });
});

afterEach(() => {
  vi.mocked(localGroupView).mockReset();
});

describe('keys this device holds for a channel', () => {
  it('counts every key it derived, received or restored, of that channel only', async () => {
    expect(await hasChannelHistoryKeys(channelId)).toBe(false);
    put(`key-commitment:44444444-4444-4444-8444-444444444444:2`, 'c'.repeat(43));
    put(`mls-group:${channelId}`, {});
    expect(await hasChannelHistoryKeys(channelId)).toBe(false);
    put(`key-commitment:${channelId}:2`, 'c'.repeat(43));
    expect(await hasChannelHistoryKeys(channelId)).toBe(true);
    mocks.storage.clear();
    put(`recovered:${channelId}:5`, { raw: toBase64(key(5)) });
    expect(await hasChannelHistoryKeys(channelId)).toBe(true);
  });
});

describe('version keys of continuous groups', () => {
  it('takes them only from the group or a verified backup, and earlier versions from deliveries', async () => {
    vi.mocked(localGroupView).mockResolvedValue({ version: 7, v4Start: 5 });
    put(`mls-head:${channelId}`, { version: 4, transcript: 'a'.repeat(64) });
    put(`mls-key:${channelId}:6`, { raw: toBase64(key(6)), transcript: 'b'.repeat(64) });
    // Never verified here: the account's own backup is used as it is.
    put(`recovered:${channelId}:5`, { raw: toBase64(key(5)) });
    // Verified here as another key: the backup is refused.
    put(`recovered:${channelId}:7`, { raw: toBase64(key(7)) });
    put(`key-commitment:${channelId}:7`, await commitmentOf(key(70)));

    const keys = await getChannelKeysForVersions(channelId, [3, 4, 5, 6, 7]);
    expect(mocks.api.getChannelKeys).toHaveBeenCalledOnce();
    expect(mocks.api.getChannelKeys).toHaveBeenCalledWith(channelId, [3, 4], undefined);
    expect(mocks.api.getKeyRecipients).not.toHaveBeenCalled();
    expect(keys.get(3)).toBeNull();
    expect(keys.get(4)).toBeNull();
    expect(await sameKey(keys.get(5), key(5))).toBe(true);
    expect(await sameKey(keys.get(6), key(6))).toBe(true);
    expect(keys.get(7)).toBeNull();
  });

  it('catches up once for a version not reached yet, and follows the server group start while waiting', async () => {
    vi.mocked(localGroupView).mockResolvedValue({ version: null, v4Start: null });
    mocks.api.getKeyRecipients.mockResolvedValue(serverState());
    const keys = await getChannelKeysForVersions(channelId, [5, 6, 7]);
    // Versions of the server's group never come from a delivery on a waiting device.
    expect(mocks.api.getChannelKeys).toHaveBeenCalledWith(channelId, [5], undefined);
    expect(syncChannelGroup).not.toHaveBeenCalled();
    expect(keys.get(6)).toBeNull();
    expect(keys.get(7)).toBeNull();

    // A member catches its group up first.
    mocks.api.getKeyRecipients.mockResolvedValue(serverState({
      ownMembership: { joinedVersion: 6, leafIndex: 0, rejoinRequested: false },
      pendingAddDeviceIds: [],
    }));
    vi.mocked(localGroupView).mockResolvedValue({ version: 7, v4Start: 6 });
    put(`mls-key:${channelId}:8`, { raw: toBase64(key(8)), transcript: 'b'.repeat(64) });
    const caughtUp = await getChannelKeysForVersions(channelId, [8]);
    expect(syncChannelGroup).toHaveBeenCalledOnce();
    expect(await sameKey(caughtUp.get(8), key(8))).toBe(true);

    // Contradicting verified history stays visible; anything else does not stop reading.
    vi.mocked(syncChannelGroup).mockRejectedValueOnce(new Error('INVALID_MLS_TRANSCRIPT'));
    await expect(getChannelKeysForVersions(channelId, [9])).rejects.toThrow('INVALID_MLS_TRANSCRIPT');
    vi.mocked(syncChannelGroup).mockRejectedValueOnce(new Error('temporary'));
    expect((await getChannelKeysForVersions(channelId, [9])).get(9)).toBeNull();
  });

  it('never lets a restored key replace one this device derived or verified', async () => {
    put(`mls-key:${channelId}:6`, { raw: toBase64(key(6)), transcript: 'b'.repeat(64) });
    put(`key-commitment:${channelId}:6`, await commitmentOf(key(6)));
    await saveRecoveredChannelKey(channelId, 6, key(66));
    expect(stored(`recovered:${channelId}:6`)).toBeNull();
    vi.mocked(localGroupView).mockResolvedValue({ version: 6, v4Start: 5 });
    expect(await sameKey((await getChannelKeysForVersions(channelId, [6])).get(6), key(6))).toBe(true);

    put(`key-commitment:${channelId}:8`, await commitmentOf(key(8)));
    await saveRecoveredChannelKey(channelId, 8, key(88));
    expect(stored(`recovered:${channelId}:8`)).toBeNull();
    await saveRecoveredChannelKey(channelId, 8, key(8));
    expect(stored(`recovered:${channelId}:8`)).toEqual({ raw: toBase64(key(8)) });
    await saveRecoveredChannelKey(channelId, 9, key(9));
    expect(stored(`recovered:${channelId}:9`)).toEqual({ raw: toBase64(key(9)) });
  });

  it('backs up only keys checked against a signed envelope from the first group on', async () => {
    // A waiting device: the server's group decides, and no delivery is backed up for it.
    vi.mocked(localGroupView).mockResolvedValue({ version: null, v4Start: null });
    mocks.api.getKeyRecipients.mockResolvedValue(serverState());
    expect(await exportHistoryKey(channelId, 6)).toBeNull();
    expect(mocks.api.getChannelKeys).not.toHaveBeenCalled();
    expect(await exportHistoryKey(channelId, 5)).toBeNull();
    expect(mocks.api.getChannelKeys).toHaveBeenCalledWith(channelId, [5]);

    vi.mocked(localGroupView).mockResolvedValue({ version: 9, v4Start: 6 });
    put(`mls-key:${channelId}:6`, { raw: toBase64(key(6)), transcript: 'b'.repeat(64) });
    put(`key-commitment:${channelId}:6`, await commitmentOf(key(6)));
    put(`mls-key:${channelId}:7`, { raw: toBase64(key(7)), transcript: 'b'.repeat(64) });
    put(`recovered:${channelId}:8`, { raw: toBase64(key(8)) });
    put(`key-commitment:${channelId}:8`, await commitmentOf(key(80)));
    put(`recovered:${channelId}:9`, { raw: toBase64(key(9)) });
    put(`key-commitment:${channelId}:9`, await commitmentOf(key(9)));
    expect(await exportHistoryKey(channelId, 6)).toEqual(key(6));
    expect(await exportHistoryKey(channelId, 7)).toBeNull();
    expect(await exportHistoryKey(channelId, 8)).toBeNull();
    expect(await exportHistoryKey(channelId, 9)).toEqual(key(9));
    expect(mocks.api.getChannelKeys).toHaveBeenCalledOnce();
  });
});

describe('versions from before continuous groups', () => {
  it('refuses a key from outside MLS for a version this device read through MLS before an update', async () => {
    const deliver = await memberDevice();
    vi.mocked(localGroupView).mockResolvedValue({ version: 7, v4Start: 6 });
    mocks.api.getChannelKeys.mockResolvedValue([await deliver(3, key(0xee))]);
    // Earlier releases pinned only the newest MLS version, or a minimum taken from it alone.
    for (const head of [{ version: 5, transcript: 'b'.repeat(64) }, { version: 5, transcript: 'b'.repeat(64), minVersion: 4 }]) {
      mocks.storage.clear();
      put(`mls-head:${channelId}`, head);
      for (const version of [3, 4, 5]) put(`mls-key:${channelId}:${version}`, { raw: toBase64(key(version)), transcript: 'a'.repeat(64) });
      await expect(getChannelKeysForVersions(channelId, [3])).rejects.toThrow('MLS_DOWNGRADE');
      expect(stored(`mls-head:${channelId}`)).toEqual({ version: 5, transcript: 'b'.repeat(64), lowestVersion: 3 });
      expect(stored(`key-commitment:${channelId}:3`)).toBeNull();
    }

    // A head this release pinned refuses it the same way; older history stays readable.
    mocks.storage.clear();
    put(`mls-head:${channelId}`, { version: 5, transcript: 'b'.repeat(64), lowestVersion: 3 });
    await expect(getChannelKeysForVersions(channelId, [3])).rejects.toThrow('MLS_DOWNGRADE');
    mocks.api.getChannelKeys.mockResolvedValue([await deliver(2, key(2))]);
    expect(await sameKey((await getChannelKeysForVersions(channelId, [2])).get(2), key(2))).toBe(true);
  });

  it('counts the newest MLS version this device verified as reached', async () => {
    vi.mocked(localGroupView).mockResolvedValue({ version: null, v4Start: null });
    mocks.api.getKeyRecipients.mockResolvedValue(serverState());
    put(`mls-head:${channelId}`, { version: 4, transcript: 'b'.repeat(64), lowestVersion: 3 });
    await getChannelKeysForVersions(channelId, [3, 4]);
    // Both versions were reached here: nothing to catch up first.
    expect(mocks.api.getKeyRecipients).not.toHaveBeenCalled();
    expect(mocks.api.getChannelKeys).toHaveBeenCalledWith(channelId, [3, 4], undefined);
  });
});
