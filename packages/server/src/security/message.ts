import { createPublicKey, verify } from 'node:crypto';
import { z } from 'zod';
import {
  DEVICE_IDENTITY_VERSION,
  LEGACY_DEVICE_IDENTITY_VERSION,
  serializeAttachmentEnvelope,
  serializeDeviceChallengeProof,
  serializeChannelKeyAcknowledgement,
  serializeChannelKeyEpochAbort,
  serializeChannelKeyFreshStart,
  serializeChannelKeyWrap,
  serializeHistoryKeyBackup,
  serializeMessageEnvelope,
  type SignedAttachmentEnvelope,
  type SignedMessageEnvelope,
  type SignedChannelKeyWrap,
  type SignedChannelKeyAcknowledgement,
  type SignedChannelKeyEpochAbort,
  type SignedChannelKeyFreshStart,
  type SignedHistoryKeyBackup,
} from '@alparts/shared';

const base64Url = z.string().min(1).max(2048).regex(/^[A-Za-z0-9_-]+$/);
const signingKeySchema = z.object({
  kty: z.literal('EC'),
  crv: z.literal('P-256'),
  x: base64Url,
  y: base64Url,
  alg: z.literal('ES256'),
  ext: z.literal(true).optional(),
  key_ops: z.array(z.literal('verify')).length(1).optional(),
}).strict();
/** What a device registers now: its signing key only. */
const bundleSchema = z.object({
  version: z.literal(DEVICE_IDENTITY_VERSION),
  signingKey: signingKeySchema,
}).strict();
/**
 * The bundle of devices registered before version 2. Its RSA key only ever
 * received channel keys of the time before MLS groups; nothing new is
 * encrypted to it. The directory signs a device's exact bundle, so these
 * stay as they are.
 */
const legacyBundleSchema = z.object({
  version: z.literal(LEGACY_DEVICE_IDENTITY_VERSION),
  encryptionKey: z.object({
    kty: z.literal('RSA'),
    n: base64Url,
    e: base64Url,
    alg: z.literal('RSA-OAEP-256'),
    ext: z.literal(true).optional(),
    key_ops: z.array(z.literal('encrypt')).length(1).optional(),
  }).strict(),
  signingKey: signingKeySchema,
}).strict();
const publicBundleSchema = z.discriminatedUnion('version', [bundleSchema, legacyBundleSchema]);

export type DevicePublicBundle = z.infer<typeof publicBundleSchema>;

export function parseDevicePublicBundle(value: string): DevicePublicBundle {
  if (Buffer.byteLength(value, 'utf8') > 16 * 1024) throw new Error('INVALID_IDENTITY_KEY');
  let parsed: unknown;
  try {
    parsed = JSON.parse(value);
  } catch {
    throw new Error('INVALID_IDENTITY_KEY');
  }
  const result = publicBundleSchema.safeParse(parsed);
  if (!result.success) throw new Error('INVALID_IDENTITY_KEY');

  // Importing the keys catches malformed curve/RSA points that match the JSON shape.
  try {
    const signingKey = createPublicKey({ key: result.data.signingKey as any, format: 'jwk' });
    if (signingKey.asymmetricKeyType !== 'ec') throw new Error('invalid signing key');
    if (result.data.version === LEGACY_DEVICE_IDENTITY_VERSION) {
      // The size was bounded so that a recipient could not make every sender
      // do oversized public-key work; kept so that the same bundles stay valid.
      const encryptionKey = createPublicKey({ key: result.data.encryptionKey as any, format: 'jwk' });
      const modulusLength = encryptionKey.asymmetricKeyDetails?.modulusLength;
      if (!modulusLength || modulusLength < 2048 || modulusLength > 4096) throw new Error('invalid RSA size');
      if (result.data.encryptionKey.e !== 'AQAB') throw new Error('invalid RSA exponent');
    }
  } catch {
    throw new Error('INVALID_IDENTITY_KEY');
  }
  return result.data;
}

/**
 * The bundle with its fields in a fixed order. A device's identity is this
 * exact string (the directory hashes and signs it), so the form of a version
 * must never change.
 */
export function canonicalDeviceIdentityKey(value: string): string {
  const bundle = parseDevicePublicBundle(value);
  const signingKey = {
    kty: bundle.signingKey.kty,
    crv: bundle.signingKey.crv,
    x: bundle.signingKey.x,
    y: bundle.signingKey.y,
    alg: bundle.signingKey.alg,
    ext: true,
    key_ops: ['verify'],
  };
  if (bundle.version === DEVICE_IDENTITY_VERSION) return JSON.stringify({ version: bundle.version, signingKey });
  return JSON.stringify({
    version: bundle.version,
    encryptionKey: {
      kty: bundle.encryptionKey.kty,
      n: bundle.encryptionKey.n,
      e: bundle.encryptionKey.e,
      alg: bundle.encryptionKey.alg,
      ext: true,
      key_ops: ['encrypt'],
    },
    signingKey,
  });
}

export function verifyDeviceChallengeSignature(
  identityKey: string,
  userId: string,
  challenge: string,
  signature: string,
): boolean {
  return verifyDeviceSignature(identityKey, serializeDeviceChallengeProof(userId, challenge), signature);
}

export function verifyChannelKeyWrapSignature(
  identityKey: string,
  envelope: SignedChannelKeyWrap,
  signature: string,
): boolean {
  return verifyDeviceSignature(identityKey, serializeChannelKeyWrap(envelope), signature);
}

export function verifyChannelKeyAcknowledgementSignature(
  identityKey: string,
  envelope: SignedChannelKeyAcknowledgement,
  signature: string,
): boolean {
  return verifyDeviceSignature(identityKey, serializeChannelKeyAcknowledgement(envelope), signature);
}

export function verifyChannelKeyEpochAbortSignature(
  identityKey: string,
  envelope: SignedChannelKeyEpochAbort,
  signature: string,
): boolean {
  return verifyDeviceSignature(identityKey, serializeChannelKeyEpochAbort(envelope), signature);
}

export function verifyChannelKeyFreshStartSignature(
  identityKey: string,
  envelope: SignedChannelKeyFreshStart,
  signature: string,
): boolean {
  return verifyDeviceSignature(identityKey, serializeChannelKeyFreshStart(envelope), signature);
}

export function verifyHistoryKeyBackupSignature(
  identityKey: string,
  envelope: SignedHistoryKeyBackup,
  signature: string,
): boolean {
  return verifyDeviceSignature(identityKey, serializeHistoryKeyBackup(envelope), signature);
}

export function verifyMessageEnvelopeSignature(
  identityKey: string,
  envelope: SignedMessageEnvelope,
  signature: string,
): boolean {
  let payload: string;
  try {
    payload = serializeMessageEnvelope(envelope);
  } catch {
    return false;
  }
  return verifyDeviceSignature(identityKey, payload, signature);
}

export function verifyAttachmentEnvelopeSignature(
  identityKey: string,
  envelope: SignedAttachmentEnvelope,
  signature: string,
): boolean {
  return verifyDeviceSignature(identityKey, serializeAttachmentEnvelope(envelope), signature);
}

function verifyDeviceSignature(identityKey: string, payload: string, signature: string): boolean {
  if (!/^[A-Za-z0-9+/]{86}==$/.test(signature)) return false;
  const bundle = parseDevicePublicBundle(identityKey);
  const key = createPublicKey({ key: bundle.signingKey as any, format: 'jwk' });
  return verify(
    'sha256',
    Buffer.from(payload, 'utf8'),
    { key, dsaEncoding: 'ieee-p1363' },
    Buffer.from(signature, 'base64'),
  );
}

export const verifyDevicePayloadSignature = verifyDeviceSignature;
