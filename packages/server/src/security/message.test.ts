import assert from 'node:assert/strict';
import { generateKeyPairSync, randomBytes, sign, webcrypto } from 'node:crypto';
import { describe, it } from 'node:test';
import {
  ATTACHMENT_CHUNK_AAD_FORMAT,
  serializeAttachmentChunkAad,
  serializeAttachmentEnvelope,
  serializeAttachmentFilenameAad,
  serializeAttachmentWrappedKeyAad,
  serializeChannelKeyAcknowledgement,
  serializeChannelKeyEpochAbort,
  serializeChannelKeyFreshStart,
  serializeChannelKeyWrap,
  serializeHistoryKeyBackup,
  referencesOtherMessages,
  serializeMessageAad,
  serializeMessageEnvelope,
  type SignedAttachmentEnvelope,
  type SignedHistoryKeyBackup,
  type SignedMessageEnvelope,
} from '@alparts/shared';
import {
  parseDevicePublicBundle,
  canonicalDeviceIdentityKey,
  verifyAttachmentEnvelopeSignature,
  verifyChannelKeyWrapSignature,
  verifyChannelKeyAcknowledgementSignature,
  verifyChannelKeyEpochAbortSignature,
  verifyChannelKeyFreshStartSignature,
  verifyHistoryKeyBackupSignature,
  verifyMessageEnvelopeSignature,
} from './message.js';

/** A device as it registers now: its signing key only. */
function fixture() {
  const signing = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const signingJwk = signing.publicKey.export({ format: 'jwk' });
  signingJwk.alg = 'ES256';
  return {
    identityKey: JSON.stringify({ version: 2, signingKey: signingJwk }),
    signingPrivateKey: signing.privateKey,
  };
}

/** A device registered before identity version 2: also an RSA key that earlier channel keys were delivered to. */
function legacyFixture() {
  const encryption = generateKeyPairSync('rsa', { modulusLength: 2048, publicExponent: 0x10001 });
  const signing = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const encryptionJwk = encryption.publicKey.export({ format: 'jwk' });
  const signingJwk = signing.publicKey.export({ format: 'jwk' });
  encryptionJwk.alg = 'RSA-OAEP-256';
  signingJwk.alg = 'ES256';
  return {
    identityKey: JSON.stringify({ version: 1, encryptionKey: encryptionJwk, signingKey: signingJwk }),
    signingPrivateKey: signing.privateKey,
  };
}

describe('signed message envelopes', () => {
  it('keeps the protocol serialization vector stable', () => {
    const envelope: SignedMessageEnvelope = {
      type: 'message',
      channelId: '00000000-0000-4000-8000-000000000001',
      authorId: '00000000-0000-4000-8000-000000000004',
      deviceId: '00000000-0000-4000-8000-000000000002',
      encryptedContent: 'Y2lwaGVydGV4dA==',
      contentNonce: 'AAAAAAAAAAAAAAAA',
      keyVersion: 7,
      idempotencyKey: '00000000-0000-4000-8000-000000000003',
      refMessageId: null,
    };
    assert.equal(
      serializeMessageAad(envelope),
      '[2,"message","00000000-0000-4000-8000-000000000001","00000000-0000-4000-8000-000000000004","00000000-0000-4000-8000-000000000002",7,"00000000-0000-4000-8000-000000000003",null]',
    );
    assert.equal(
      serializeMessageEnvelope(envelope),
      '[2,"message","00000000-0000-4000-8000-000000000001","00000000-0000-4000-8000-000000000004","00000000-0000-4000-8000-000000000002",7,"00000000-0000-4000-8000-000000000003",null,"AAAAAAAAAAAAAAAA","Y2lwaGVydGV4dA=="]',
    );
  });

  it('accepts a valid P-256 device signature', () => {
    const keys = fixture();
    const envelope: SignedMessageEnvelope = {
      type: 'message',
      channelId: '00000000-0000-4000-8000-000000000001',
      authorId: '00000000-0000-4000-8000-000000000004',
      deviceId: '00000000-0000-4000-8000-000000000002',
      encryptedContent: Buffer.alloc(32, 7).toString('base64'),
      contentNonce: Buffer.alloc(12, 8).toString('base64'),
      keyVersion: 1,
      idempotencyKey: '00000000-0000-4000-8000-000000000003',
      refMessageId: null,
    };
    const signature = sign('sha256', Buffer.from(serializeMessageEnvelope(envelope)), {
      key: keys.signingPrivateKey,
      dsaEncoding: 'ieee-p1363',
    }).toString('base64');
    assert.equal(verifyMessageEnvelopeSignature(keys.identityKey, envelope, signature), true);
  });

  it('binds the authenticated broadcast-mention bit in protocol v3', () => {
    const keys = fixture();
    const envelope: SignedMessageEnvelope = {
      type: 'message',
      channelId: '00000000-0000-4000-8000-000000000001',
      authorId: '00000000-0000-4000-8000-000000000004',
      deviceId: '00000000-0000-4000-8000-000000000002',
      encryptedContent: Buffer.alloc(32, 7).toString('base64'),
      contentNonce: Buffer.alloc(12, 8).toString('base64'),
      keyVersion: 1,
      idempotencyKey: '00000000-0000-4000-8000-000000000003',
      refMessageId: null,
      broadcastMention: false,
    };
    assert.match(serializeMessageEnvelope(envelope), /^\[3,/);
    const signature = sign('sha256', Buffer.from(serializeMessageEnvelope(envelope)), {
      key: keys.signingPrivateKey,
      dsaEncoding: 'ieee-p1363',
    }).toString('base64');
    assert.equal(verifyMessageEnvelopeSignature(keys.identityKey, envelope, signature), true);
    assert.equal(verifyMessageEnvelopeSignature(keys.identityKey, { ...envelope, broadcastMention: true }, signature), false);
  });

  it('rejects ciphertext relocation and metadata tampering', () => {
    const keys = fixture();
    const envelope: SignedMessageEnvelope = {
      type: 'message',
      channelId: '00000000-0000-4000-8000-000000000001',
      authorId: '00000000-0000-4000-8000-000000000004',
      deviceId: '00000000-0000-4000-8000-000000000002',
      encryptedContent: Buffer.alloc(32, 7).toString('base64'),
      contentNonce: Buffer.alloc(12, 8).toString('base64'),
      keyVersion: 1,
      idempotencyKey: '00000000-0000-4000-8000-000000000003',
      refMessageId: null,
    };
    const signature = sign('sha256', Buffer.from(serializeMessageEnvelope(envelope)), {
      key: keys.signingPrivateKey,
      dsaEncoding: 'ieee-p1363',
    }).toString('base64');
    const mutations: SignedMessageEnvelope[] = [
      { ...envelope, type: 'edit' },
      { ...envelope, channelId: '00000000-0000-4000-8000-000000000099' },
      { ...envelope, authorId: '00000000-0000-4000-8000-000000000099' },
      { ...envelope, deviceId: '00000000-0000-4000-8000-000000000099' },
      { ...envelope, encryptedContent: Buffer.alloc(32, 9).toString('base64') },
      { ...envelope, contentNonce: Buffer.alloc(12, 9).toString('base64') },
      { ...envelope, keyVersion: 2 },
      { ...envelope, idempotencyKey: '00000000-0000-4000-8000-000000000099' },
      { ...envelope, refMessageId: '00000000-0000-4000-8000-000000000099' },
    ];
    for (const mutation of mutations) {
      assert.equal(verifyMessageEnvelopeSignature(keys.identityKey, mutation, signature), false);
    }
  });

  it('keeps the forum (v4) serialization vector stable and binds the post', () => {
    const keys = fixture();
    const base = {
      type: 'message' as const,
      channelId: '00000000-0000-4000-8000-000000000001',
      authorId: '00000000-0000-4000-8000-000000000004',
      deviceId: '00000000-0000-4000-8000-000000000002',
      encryptedContent: 'Y2lwaGVydGV4dA==',
      contentNonce: 'AAAAAAAAAAAAAAAA',
      keyVersion: 7,
      idempotencyKey: '00000000-0000-4000-8000-000000000003',
      refMessageId: null,
      broadcastMention: false,
    };
    const post: SignedMessageEnvelope = { ...base, postId: null };
    const reply: SignedMessageEnvelope = { ...base, postId: '00000000-0000-4000-8000-000000000005' };
    assert.equal(
      serializeMessageAad(post),
      '[4,"message","00000000-0000-4000-8000-000000000001","00000000-0000-4000-8000-000000000004","00000000-0000-4000-8000-000000000002",7,"00000000-0000-4000-8000-000000000003",null,null,false]',
    );
    assert.equal(
      serializeMessageEnvelope(reply),
      '[4,"message","00000000-0000-4000-8000-000000000001","00000000-0000-4000-8000-000000000004","00000000-0000-4000-8000-000000000002",7,"00000000-0000-4000-8000-000000000003",null,"00000000-0000-4000-8000-000000000005",false,"AAAAAAAAAAAAAAAA","Y2lwaGVydGV4dA=="]',
    );
    // v3 and v4 never share a representation, so a signature cannot be
    // replayed across channel types.
    assert.notEqual(serializeMessageEnvelope(base), serializeMessageEnvelope(post));
    assert.notEqual(serializeMessageAad(base), serializeMessageAad(post));

    const signature = sign('sha256', Buffer.from(serializeMessageEnvelope(reply)), {
      key: keys.signingPrivateKey,
      dsaEncoding: 'ieee-p1363',
    }).toString('base64');
    assert.equal(verifyMessageEnvelopeSignature(keys.identityKey, reply, signature), true);
    for (const tampered of [
      { ...reply, postId: '00000000-0000-4000-8000-000000000006' },
      { ...reply, postId: null },
      { ...reply, postId: undefined },
    ]) {
      assert.equal(verifyMessageEnvelopeSignature(keys.identityKey, tampered, signature), false);
    }
  });

  it('keeps the v5 serialization vectors stable and binds the events they name (formal model M9)', () => {
    const keys = fixture();
    const target = { authorId: '00000000-0000-4000-8000-000000000004', idempotencyKey: '00000000-0000-4000-8000-000000000006' };
    const edit: SignedMessageEnvelope = {
      type: 'edit',
      channelId: '00000000-0000-4000-8000-000000000001',
      authorId: '00000000-0000-4000-8000-000000000004',
      deviceId: '00000000-0000-4000-8000-000000000002',
      encryptedContent: 'Y2lwaGVydGV4dA==',
      contentNonce: 'AAAAAAAAAAAAAAAA',
      keyVersion: 7,
      idempotencyKey: '00000000-0000-4000-8000-000000000003',
      refMessageId: '00000000-0000-4000-8000-000000000005',
      broadcastMention: false,
      refBinding: target,
    };
    assert.equal(
      serializeMessageAad(edit),
      '[5,"text","edit","00000000-0000-4000-8000-000000000001","00000000-0000-4000-8000-000000000004","00000000-0000-4000-8000-000000000002",7,"00000000-0000-4000-8000-000000000003",["00000000-0000-4000-8000-000000000005","00000000-0000-4000-8000-000000000004","00000000-0000-4000-8000-000000000006"],null,false]',
    );
    assert.equal(
      serializeMessageEnvelope(edit),
      '[5,"text","edit","00000000-0000-4000-8000-000000000001","00000000-0000-4000-8000-000000000004","00000000-0000-4000-8000-000000000002",7,"00000000-0000-4000-8000-000000000003",["00000000-0000-4000-8000-000000000005","00000000-0000-4000-8000-000000000004","00000000-0000-4000-8000-000000000006"],null,false,"AAAAAAAAAAAAAAAA","Y2lwaGVydGV4dA=="]',
    );
    const reply: SignedMessageEnvelope = {
      ...edit,
      type: 'message',
      refMessageId: null,
      refBinding: null,
      postId: '00000000-0000-4000-8000-000000000007',
      postBinding: { authorId: '00000000-0000-4000-8000-000000000008', idempotencyKey: '00000000-0000-4000-8000-000000000009' },
    };
    assert.equal(
      serializeMessageAad(reply),
      '[5,"forum","message","00000000-0000-4000-8000-000000000001","00000000-0000-4000-8000-000000000004","00000000-0000-4000-8000-000000000002",7,"00000000-0000-4000-8000-000000000003",null,["00000000-0000-4000-8000-000000000007","00000000-0000-4000-8000-000000000008","00000000-0000-4000-8000-000000000009"],false]',
    );
    // A post's first message names no post; its layout still says forum.
    assert.equal(
      serializeMessageAad({ ...reply, postId: null, postBinding: null }),
      '[5,"forum","message","00000000-0000-4000-8000-000000000001","00000000-0000-4000-8000-000000000004","00000000-0000-4000-8000-000000000002",7,"00000000-0000-4000-8000-000000000003",null,null,false]',
    );

    // The signature covers who wrote the named event and the key they signed
    // it with, so serving another message under the id breaks it, and so does
    // presenting the event in an older layout.
    const editSignature = sign('sha256', Buffer.from(serializeMessageEnvelope(edit)), {
      key: keys.signingPrivateKey,
      dsaEncoding: 'ieee-p1363',
    }).toString('base64');
    assert.equal(verifyMessageEnvelopeSignature(keys.identityKey, edit, editSignature), true);
    for (const tampered of [
      { ...edit, refBinding: { ...target, idempotencyKey: '00000000-0000-4000-8000-000000000099' } },
      { ...edit, refBinding: { ...target, authorId: '00000000-0000-4000-8000-000000000099' } },
      { ...edit, refMessageId: '00000000-0000-4000-8000-000000000099' },
      { ...edit, refBinding: undefined },
      { ...edit, postId: '00000000-0000-4000-8000-000000000007', postBinding: target },
    ] satisfies SignedMessageEnvelope[]) {
      assert.equal(verifyMessageEnvelopeSignature(keys.identityKey, tampered, editSignature), false);
    }
    const replySignature = sign('sha256', Buffer.from(serializeMessageEnvelope(reply)), {
      key: keys.signingPrivateKey,
      dsaEncoding: 'ieee-p1363',
    }).toString('base64');
    assert.equal(verifyMessageEnvelopeSignature(keys.identityKey, reply, replySignature), true);
    for (const tampered of [
      { ...reply, postBinding: { ...reply.postBinding!, idempotencyKey: '00000000-0000-4000-8000-000000000099' } },
      { ...reply, postBinding: undefined, refBinding: undefined },
      { ...reply, postId: undefined, postBinding: undefined },
    ] satisfies SignedMessageEnvelope[]) {
      assert.equal(verifyMessageEnvelopeSignature(keys.identityKey, tampered, replySignature), false);
    }
  });

  it('keeps the v6 serialization vectors stable and binds the event\'s number, heads and replaced version (formal model M10)', () => {
    const keys = fixture();
    const target = { authorId: '00000000-0000-4000-8000-000000000004', idempotencyKey: '00000000-0000-4000-8000-000000000006' };
    const head = { deviceId: '00000000-0000-4000-8000-00000000000a', deviceSeq: 4, idempotencyKey: '00000000-0000-4000-8000-00000000000b' };
    const edit: SignedMessageEnvelope = {
      type: 'edit',
      channelId: '00000000-0000-4000-8000-000000000001',
      authorId: '00000000-0000-4000-8000-000000000004',
      deviceId: '00000000-0000-4000-8000-000000000002',
      encryptedContent: 'Y2lwaGVydGV4dA==',
      contentNonce: 'AAAAAAAAAAAAAAAA',
      keyVersion: 7,
      idempotencyKey: '00000000-0000-4000-8000-000000000003',
      refMessageId: '00000000-0000-4000-8000-000000000005',
      broadcastMention: false,
      refBinding: target,
      deviceSeq: 12,
      seenHeads: [head],
      supersedes: '00000000-0000-4000-8000-000000000006',
    };
    assert.equal(
      serializeMessageAad(edit),
      '[6,"text","edit","00000000-0000-4000-8000-000000000001","00000000-0000-4000-8000-000000000004","00000000-0000-4000-8000-000000000002",7,"00000000-0000-4000-8000-000000000003",["00000000-0000-4000-8000-000000000005","00000000-0000-4000-8000-000000000004","00000000-0000-4000-8000-000000000006"],null,false,12,[["00000000-0000-4000-8000-00000000000a",4,"00000000-0000-4000-8000-00000000000b"]],"00000000-0000-4000-8000-000000000006"]',
    );
    assert.equal(
      serializeMessageEnvelope(edit),
      '[6,"text","edit","00000000-0000-4000-8000-000000000001","00000000-0000-4000-8000-000000000004","00000000-0000-4000-8000-000000000002",7,"00000000-0000-4000-8000-000000000003",["00000000-0000-4000-8000-000000000005","00000000-0000-4000-8000-000000000004","00000000-0000-4000-8000-000000000006"],null,false,12,[["00000000-0000-4000-8000-00000000000a",4,"00000000-0000-4000-8000-00000000000b"]],"00000000-0000-4000-8000-000000000006","AAAAAAAAAAAAAAAA","Y2lwaGVydGV4dA=="]',
    );
    const post: SignedMessageEnvelope = {
      ...edit, type: 'message', refMessageId: null, refBinding: null, postId: null, postBinding: null, seenHeads: [], supersedes: null,
    };
    assert.equal(
      serializeMessageAad(post),
      '[6,"forum","message","00000000-0000-4000-8000-000000000001","00000000-0000-4000-8000-000000000004","00000000-0000-4000-8000-000000000002",7,"00000000-0000-4000-8000-000000000003",null,null,false,12,[],null]',
    );

    const signature = sign('sha256', Buffer.from(serializeMessageEnvelope(edit)), {
      key: keys.signingPrivateKey,
      dsaEncoding: 'ieee-p1363',
    }).toString('base64');
    assert.equal(verifyMessageEnvelopeSignature(keys.identityKey, edit, signature), true);
    // Each v6 field is signed, the layout never shares bytes with v5, and a
    // malformed field cannot be signed at all.
    for (const tampered of [
      { ...edit, deviceSeq: 13 },
      { ...edit, seenHeads: [] },
      { ...edit, seenHeads: [{ ...head, deviceSeq: 5 }] },
      { ...edit, seenHeads: [{ ...head, idempotencyKey: '00000000-0000-4000-8000-000000000099' }] },
      { ...edit, supersedes: '00000000-0000-4000-8000-000000000099' },
      { ...edit, deviceSeq: undefined, seenHeads: undefined, supersedes: undefined },
    ] satisfies SignedMessageEnvelope[]) {
      assert.equal(verifyMessageEnvelopeSignature(keys.identityKey, tampered, signature), false);
    }
    for (const malformed of [
      { ...edit, deviceSeq: 0 },
      { ...edit, deviceSeq: 1.5 },
      { ...edit, seenHeads: [{ ...head, deviceId: edit.deviceId }] },
      { ...edit, seenHeads: [head, head] },
      { ...edit, seenHeads: Array.from({ length: 9 }, (_, index) => ({ ...head, deviceId: `00000000-0000-4000-8000-0000000001${String(index).padStart(2, '0')}` })) },
      { ...edit, supersedes: null },
      { ...post, supersedes: '00000000-0000-4000-8000-000000000006' },
      { ...edit, refBinding: undefined },
      { ...post, postBinding: undefined },
      { ...edit, deviceSeq: undefined },
    ] satisfies SignedMessageEnvelope[]) {
      assert.throws(() => serializeMessageEnvelope(malformed), /INVALID_(SEQUENCED|BOUND)_ENVELOPE/);
    }
  });

  it('rejects v5 envelopes whose references and bindings disagree', () => {
    const base: SignedMessageEnvelope = {
      type: 'edit',
      channelId: '00000000-0000-4000-8000-000000000001',
      authorId: '00000000-0000-4000-8000-000000000004',
      deviceId: '00000000-0000-4000-8000-000000000002',
      encryptedContent: '',
      contentNonce: '',
      keyVersion: 1,
      idempotencyKey: '00000000-0000-4000-8000-000000000003',
      refMessageId: '00000000-0000-4000-8000-000000000005',
      broadcastMention: false,
      refBinding: { authorId: '00000000-0000-4000-8000-000000000004', idempotencyKey: '00000000-0000-4000-8000-000000000006' },
    };
    const malformed: SignedMessageEnvelope[] = [
      // A reference needs the event it names, and no reference names none.
      { ...base, refBinding: null },
      { ...base, refMessageId: null },
      { ...base, refBinding: { authorId: '', idempotencyKey: '00000000-0000-4000-8000-000000000006' } },
      { ...base, refBinding: { authorId: '00000000-0000-4000-8000-000000000004', idempotencyKey: '' } },
      // Only forum events name a post.
      { ...base, postBinding: base.refBinding },
      // A forum reply names the post's first message.
      { ...base, type: 'message', refMessageId: null, refBinding: null, postId: '00000000-0000-4000-8000-000000000007', postBinding: null },
      { ...base, type: 'message', refMessageId: null, refBinding: null, postId: null, postBinding: base.refBinding },
      // Forum edits and deletions stay inside their post.
      { ...base, postId: null, postBinding: null },
      { ...base, broadcastMention: null },
      { ...base, broadcastMention: undefined },
    ];
    for (const envelope of malformed) {
      assert.throws(() => serializeMessageEnvelope(envelope), /INVALID_(BOUND|FORUM)_ENVELOPE/);
      assert.throws(() => serializeMessageAad(envelope), /INVALID_(BOUND|FORUM)_ENVELOPE/);
      assert.equal(verifyMessageEnvelopeSignature(fixture().identityKey, envelope, 'A'.repeat(86) + '=='), false);
    }
    // v5 never shares a representation with the layouts before it.
    const { refBinding: _binding, ...legacy } = base;
    assert.notEqual(serializeMessageEnvelope(base), serializeMessageEnvelope(legacy));
    assert.match(serializeMessageEnvelope(legacy), /^\[3,/);
  });

  it('names the events that count only in v5: edits, deletions, quotes and everything inside a forum post', () => {
    const id = '00000000-0000-4000-8000-000000000005';
    assert.equal(referencesOtherMessages({ refMessageId: null }), false);
    assert.equal(referencesOtherMessages({ refMessageId: undefined }), false);
    assert.equal(referencesOtherMessages({ refMessageId: id }), true);
    // A forum post's first message names nothing; its replies, edits and deletions name the post.
    assert.equal(referencesOtherMessages({ refMessageId: null, postId: null }), false);
    assert.equal(referencesOtherMessages({ refMessageId: null, postId: id }), true);
  });

  it('rejects forum envelopes without an explicit mention flag or post for mutations', () => {
    const base = {
      channelId: '00000000-0000-4000-8000-000000000001',
      authorId: '00000000-0000-4000-8000-000000000004',
      deviceId: '00000000-0000-4000-8000-000000000002',
      encryptedContent: '',
      contentNonce: '',
      keyVersion: 1,
      idempotencyKey: '00000000-0000-4000-8000-000000000003',
      refMessageId: '00000000-0000-4000-8000-000000000005',
    };
    assert.throws(() => serializeMessageEnvelope({ ...base, type: 'edit', broadcastMention: false, postId: null }), /INVALID_FORUM_ENVELOPE/);
    assert.throws(() => serializeMessageEnvelope({ ...base, type: 'delete', broadcastMention: false, postId: null }), /INVALID_FORUM_ENVELOPE/);
    assert.throws(() => serializeMessageAad({ ...base, type: 'message', broadcastMention: null, postId: null }), /INVALID_FORUM_ENVELOPE/);
    assert.equal(verifyMessageEnvelopeSignature(fixture().identityKey, { ...base, type: 'edit', broadcastMention: false, postId: null }, 'A'.repeat(86) + '=='), false);
  });

  it('rejects malformed public-key bundles', () => {
    assert.throws(() => parseDevicePublicBundle(JSON.stringify({ version: 1 })));
    // Only the public key's size matters here, so build RSA public keys
    // directly rather than generating a weak key pair.
    const signing = generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const signingKey = signing.publicKey.export({ format: 'jwk' });
    signingKey.alg = 'ES256';
    const bundleWithModulus = (bytes: number) => {
      const modulus = randomBytes(bytes);
      modulus[0]! |= 0x80;
      modulus[bytes - 1]! |= 1;
      const encryptionKey = { kty: 'RSA', n: modulus.toString('base64url'), e: 'AQAB', alg: 'RSA-OAEP-256' };
      return JSON.stringify({ version: 1, encryptionKey, signingKey });
    };
    assert.doesNotThrow(() => parseDevicePublicBundle(bundleWithModulus(256)));
    assert.throws(() => parseDevicePublicBundle(bundleWithModulus(128)));

    const valid = legacyFixture();
    const bundle = JSON.parse(valid.identityKey);
    assert.throws(() => parseDevicePublicBundle(JSON.stringify({
      ...bundle,
      encryptionKey: { ...bundle.encryptionKey, key_ops: [] },
    })));
    assert.throws(() => parseDevicePublicBundle(JSON.stringify({
      ...bundle,
      signingKey: { ...bundle.signingKey, ext: false },
    })));
  });

  it('takes a version 2 bundle with its signing key alone, and nothing of another version in it', () => {
    const current = JSON.parse(fixture().identityKey);
    const legacy = JSON.parse(legacyFixture().identityKey);
    assert.deepEqual(parseDevicePublicBundle(JSON.stringify(current)), current);
    assert.equal(parseDevicePublicBundle(JSON.stringify(legacy)).version, 1);
    const rsaSigning = generateKeyPairSync('rsa', { modulusLength: 2048 }).publicKey.export({ format: 'jwk' });
    const p384 = generateKeyPairSync('ec', { namedCurve: 'P-384' }).publicKey.export({ format: 'jwk' });
    for (const refused of [
      // A version 2 bundle has no encryption key, and a version 1 bundle must have its own.
      { ...current, encryptionKey: legacy.encryptionKey },
      { version: 2, encryptionKey: legacy.encryptionKey, signingKey: legacy.signingKey },
      { version: 1, signingKey: current.signingKey },
      { version: 3, signingKey: current.signingKey },
      { version: '2', signingKey: current.signingKey },
      { signingKey: current.signingKey },
      { version: 2 },
      { ...current, extra: true },
      { ...current, signingKey: { ...current.signingKey, d: 'AQAB' } },
      { ...current, signingKey: { ...current.signingKey, alg: 'ES384' } },
      { ...current, signingKey: { ...current.signingKey, x: current.signingKey.y } },
      // No signing key but P-256: not RSA, not another curve.
      { version: 2, signingKey: { ...rsaSigning, alg: 'RS256' } },
      { version: 2, signingKey: { ...p384, alg: 'ES256' } },
    ]) {
      assert.throws(() => parseDevicePublicBundle(JSON.stringify(refused)), /INVALID_IDENTITY_KEY/, JSON.stringify(refused).slice(0, 80));
    }
  });

  it('keeps the canonical form of each bundle version byte for byte', () => {
    // A device's identity is this exact string: the directory hashes and signs it.
    const n = 'gTbrcvW3fAlbObIfLEikXA_r_Zqg5-gTjx7dnTXkbAIv6A48ch846GuqA4GDJOX2UrLdDR7oj4spcdcSp_BCzzpiOCcOSCaV8tMInCnNpvI6I-HphOxP6DZ_027iTJ-9QP_Ne8lvkvI8UMPuc4-WtMAIlvBZCmjpUnExxFn4J9Qk1blEAbPqM9opDqxfrSA4GCOim8-JqkiYcmZkSmm3wGHcDcZX0LPJyN6vSUskItjWfkZWXwJQquCDHeEyjHv294DDAvnIbifx883b7-Tx2uIaduox_iaLym5J4cIs71upNvOjOHY3v4ajfhUZGgJvdyJidhgTCksx3UB0auSwnQ';
    const x = 'yyYdvKyH_TSfKkRtSQxWX075A_Pa6COmlxKnRXgPCQw';
    const y = 'YbuW-EkzBtE1EN81ifGLMdKj9LnB-4zPLKLCmctqON4';
    const signingKey = `{"kty":"EC","crv":"P-256","x":"${x}","y":"${y}","alg":"ES256","ext":true,"key_ops":["verify"]}`;
    const version1 = `{"version":1,"encryptionKey":{"kty":"RSA","n":"${n}","e":"AQAB","alg":"RSA-OAEP-256","ext":true,"key_ops":["encrypt"]},"signingKey":${signingKey}}`;
    const version2 = `{"version":2,"signingKey":${signingKey}}`;
    // Other spellings of the same keys: fields in another order, usage metadata left out.
    const browserSigningKey = { alg: 'ES256', crv: 'P-256', ext: true, key_ops: ['verify'], kty: 'EC', x, y };
    for (const spelling of [
      version1,
      JSON.stringify({ signingKey: browserSigningKey, encryptionKey: { alg: 'RSA-OAEP-256', e: 'AQAB', ext: true, key_ops: ['encrypt'], kty: 'RSA', n }, version: 1 }),
      JSON.stringify({ version: 1, encryptionKey: { kty: 'RSA', n, e: 'AQAB', alg: 'RSA-OAEP-256' }, signingKey: { kty: 'EC', crv: 'P-256', x, y, alg: 'ES256' } }),
    ]) {
      assert.equal(canonicalDeviceIdentityKey(spelling), version1);
    }
    for (const spelling of [
      version2,
      JSON.stringify({ signingKey: browserSigningKey, version: 2 }),
      JSON.stringify({ version: 2, signingKey: { kty: 'EC', crv: 'P-256', x, y, alg: 'ES256' } }),
    ]) {
      assert.equal(canonicalDeviceIdentityKey(spelling), version2);
    }
    // The same signing key in the two versions is two identities.
    assert.notEqual(canonicalDeviceIdentityKey(version1), canonicalDeviceIdentityKey(version2));
  });

  it('verifies a device signature against a bundle of either version', () => {
    for (const keys of [fixture(), legacyFixture()]) {
      const payload = serializeChannelKeyEpochAbort({
        channelId: '00000000-0000-4000-8000-000000000001',
        keyVersion: 3,
        keyCommitment: 'A'.repeat(43),
        deviceId: '00000000-0000-4000-8000-000000000002',
      });
      const signature = sign('sha256', Buffer.from(payload), { key: keys.signingPrivateKey, dsaEncoding: 'ieee-p1363' }).toString('base64');
      const envelope = {
        channelId: '00000000-0000-4000-8000-000000000001',
        keyVersion: 3,
        keyCommitment: 'A'.repeat(43),
        deviceId: '00000000-0000-4000-8000-000000000002',
      };
      assert.equal(verifyChannelKeyEpochAbortSignature(keys.identityKey, envelope, signature), true);
      assert.equal(verifyChannelKeyEpochAbortSignature(keys.identityKey, { ...envelope, keyVersion: 4 }, signature), false);
      assert.equal(verifyChannelKeyEpochAbortSignature(fixture().identityKey, envelope, signature), false);
    }
  });

  it('canonicalizes browser key usage metadata and remains WebCrypto-importable', async () => {
    const valid = JSON.parse(legacyFixture().identityKey);
    delete valid.encryptionKey.ext;
    delete valid.encryptionKey.key_ops;
    delete valid.signingKey.ext;
    delete valid.signingKey.key_ops;
    const canonical = JSON.parse(canonicalDeviceIdentityKey(JSON.stringify(valid)));
    assert.deepEqual(canonical.encryptionKey.key_ops, ['encrypt']);
    assert.deepEqual(canonical.signingKey.key_ops, ['verify']);
    assert.equal(canonical.encryptionKey.ext, true);
    assert.equal(canonical.signingKey.ext, true);
    await webcrypto.subtle.importKey('jwk', canonical.encryptionKey, { name: 'RSA-OAEP', hash: 'SHA-256' }, false, ['encrypt']);
    await webcrypto.subtle.importKey('jwk', canonical.signingKey, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
  });

  it('binds every wrapped channel key to one epoch commitment and recipient', () => {
    const keys = fixture();
    const envelope = {
      channelId: '00000000-0000-4000-8000-000000000001',
      keyVersion: 3,
      keyCommitment: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
      recipientDeviceId: '00000000-0000-4000-8000-000000000002',
      encryptedKey: Buffer.alloc(256, 7).toString('base64'),
    };
    const signature = sign('sha256', Buffer.from(serializeChannelKeyWrap(envelope)), {
      key: keys.signingPrivateKey,
      dsaEncoding: 'ieee-p1363',
    }).toString('base64');
    assert.equal(verifyChannelKeyWrapSignature(keys.identityKey, envelope, signature), true);
    assert.equal(verifyChannelKeyWrapSignature(keys.identityKey, { ...envelope, keyVersion: 4 }, signature), false);
    assert.equal(verifyChannelKeyWrapSignature(keys.identityKey, {
      ...envelope,
      recipientDeviceId: '00000000-0000-4000-8000-000000000099',
    }, signature), false);

    const acknowledgementEnvelope = {
      ...envelope,
      deliveryId: '00000000-0000-4000-8000-000000000003',
      distributorDeviceId: '00000000-0000-4000-8000-000000000004',
    };
    const acknowledgement = sign('sha256', Buffer.from(serializeChannelKeyAcknowledgement(acknowledgementEnvelope)), {
      key: keys.signingPrivateKey,
      dsaEncoding: 'ieee-p1363',
    }).toString('base64');
    assert.equal(verifyChannelKeyAcknowledgementSignature(keys.identityKey, acknowledgementEnvelope, acknowledgement), true);
    assert.equal(verifyChannelKeyAcknowledgementSignature(
      keys.identityKey,
      { ...acknowledgementEnvelope, encryptedKey: Buffer.alloc(256, 8).toString('base64') },
      acknowledgement,
    ), false);
  });

  it('binds a provisional epoch abort to its channel, version, commitment, and device', () => {
    const keys = fixture();
    const envelope = {
      channelId: '00000000-0000-4000-8000-000000000001',
      keyVersion: 3,
      keyCommitment: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
      deviceId: '00000000-0000-4000-8000-000000000002',
    };
    const signature = sign('sha256', Buffer.from(serializeChannelKeyEpochAbort(envelope)), {
      key: keys.signingPrivateKey,
      dsaEncoding: 'ieee-p1363',
    }).toString('base64');
    assert.equal(verifyChannelKeyEpochAbortSignature(keys.identityKey, envelope, signature), true);
    assert.equal(verifyChannelKeyEpochAbortSignature(
      keys.identityKey,
      { ...envelope, keyVersion: 4 },
      signature,
    ), false);
  });

  it('binds an explicit fresh start to its channel, version, commitment, and device', () => {
    const keys = fixture();
    const envelope = {
      channelId: '00000000-0000-4000-8000-000000000001',
      keyVersion: 4,
      keyCommitment: 'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB',
      deviceId: '00000000-0000-4000-8000-000000000002',
    };
    const signature = sign('sha256', Buffer.from(serializeChannelKeyFreshStart(envelope)), {
      key: keys.signingPrivateKey,
      dsaEncoding: 'ieee-p1363',
    }).toString('base64');
    assert.equal(
      serializeChannelKeyFreshStart(envelope),
      '[1,"channel-key-fresh-start","00000000-0000-4000-8000-000000000001",4,"BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB","00000000-0000-4000-8000-000000000002"]',
    );
    assert.equal(verifyChannelKeyFreshStartSignature(keys.identityKey, envelope, signature), true);
    assert.equal(verifyChannelKeyFreshStartSignature(
      keys.identityKey,
      { ...envelope, channelId: '00000000-0000-4000-8000-000000000099' },
      signature,
    ), false);
    assert.equal(verifyChannelKeyFreshStartSignature(
      keys.identityKey,
      { ...envelope, keyVersion: 5 },
      signature,
    ), false);
    assert.equal(verifyChannelKeyFreshStartSignature(
      keys.identityKey,
      { ...envelope, keyCommitment: 'CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC' },
      signature,
    ), false);
    assert.equal(verifyChannelKeyFreshStartSignature(
      keys.identityKey,
      { ...envelope, deviceId: '00000000-0000-4000-8000-000000000099' },
      signature,
    ), false);
  });

  it('binds a history backup record to its account, recovery code, channel, version, key and ciphertext', () => {
    const keys = fixture();
    const envelope: SignedHistoryKeyBackup = {
      userId: '00000000-0000-4000-8000-000000000004',
      generation: '00000000-0000-4000-8000-000000000005',
      channelId: '00000000-0000-4000-8000-000000000001',
      version: 4,
      keyCommitment: 'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB',
      ciphertextHash: 'DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD',
    };
    assert.equal(
      serializeHistoryKeyBackup(envelope),
      '[1,"history-key-backup","00000000-0000-4000-8000-000000000004","00000000-0000-4000-8000-000000000005","00000000-0000-4000-8000-000000000001",4,"BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB","DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD"]',
    );
    const signature = sign('sha256', Buffer.from(serializeHistoryKeyBackup(envelope)), {
      key: keys.signingPrivateKey,
      dsaEncoding: 'ieee-p1363',
    }).toString('base64');
    assert.equal(verifyHistoryKeyBackupSignature(keys.identityKey, envelope, signature), true);
    const mutations: SignedHistoryKeyBackup[] = [
      { ...envelope, userId: '00000000-0000-4000-8000-000000000099' },
      { ...envelope, generation: '00000000-0000-4000-8000-000000000099' },
      { ...envelope, channelId: '00000000-0000-4000-8000-000000000099' },
      { ...envelope, version: 5 },
      { ...envelope, keyCommitment: 'CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC' },
      { ...envelope, ciphertextHash: 'EEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE' },
    ];
    for (const mutation of mutations) {
      assert.equal(verifyHistoryKeyBackupSignature(keys.identityKey, mutation, signature), false);
    }
    // Only the device's own key counts: not another device of the account, not no signature at all.
    assert.equal(verifyHistoryKeyBackupSignature(fixture().identityKey, envelope, signature), false);
    assert.equal(verifyHistoryKeyBackupSignature(keys.identityKey, envelope, ''), false);
    assert.equal(verifyHistoryKeyBackupSignature(keys.identityKey, envelope, 'A'.repeat(86) + '=='), false);
    // A signature over another statement with the same fields is not a backup record.
    const freshStart = sign('sha256', Buffer.from(serializeChannelKeyFreshStart({
      channelId: envelope.channelId,
      keyVersion: envelope.version,
      keyCommitment: envelope.keyCommitment,
      deviceId: envelope.userId,
    })), { key: keys.signingPrivateKey, dsaEncoding: 'ieee-p1363' }).toString('base64');
    assert.equal(verifyHistoryKeyBackupSignature(keys.identityKey, envelope, freshStart), false);
  });
});

describe('attachment crypto protocol', () => {
  it('keeps attachment metadata signatures and AAD vectors stable', () => {
    const envelope: SignedAttachmentEnvelope = {
      type: 'attachment',
      uploadId: '00000000-0000-4000-8000-000000000001',
      messageId: '00000000-0000-4000-8000-000000000002',
      channelId: '00000000-0000-4000-8000-000000000003',
      authorId: '00000000-0000-4000-8000-000000000005',
      deviceId: '00000000-0000-4000-8000-000000000004',
      keyVersion: 7,
      filenameEnc: 'ZmlsZW5hbWU=',
      mimeType: 'application/octet-stream',
      wrappedKey: 'd3JhcHBlZA==',
      noncePrefix: 'BwcHBwcHBwc=',
      plaintextSize: 5_242_881,
      chunkCount: 2,
      messageIdempotencyKey: 'message-key',
    };
    assert.equal(
      serializeAttachmentEnvelope(envelope),
      '[3,"attachment","00000000-0000-4000-8000-000000000001","00000000-0000-4000-8000-000000000002","00000000-0000-4000-8000-000000000003","00000000-0000-4000-8000-000000000005","00000000-0000-4000-8000-000000000004",7,"ZmlsZW5hbWU=","application/octet-stream","d3JhcHBlZA==","BwcHBwcHBwc=",5242881,2,"message-key"]',
    );
    // The unbound v2 layout, which named the message by server id only, is gone.
    const { messageIdempotencyKey: _bound, ...unbound } = envelope;
    assert.throws(() => serializeAttachmentEnvelope(unbound as SignedAttachmentEnvelope), /INVALID_ATTACHMENT_ENVELOPE/);
    assert.equal(
      serializeAttachmentFilenameAad(envelope.messageId),
      'alparts-attachment-filename-v1\0' + envelope.messageId,
    );
    assert.equal(
      serializeAttachmentWrappedKeyAad(envelope.messageId, envelope.uploadId),
      'alparts-attachment-file-key-v1\0' + envelope.messageId + '\0' + envelope.uploadId,
    );
    assert.equal(
      serializeAttachmentChunkAad(
        envelope.uploadId,
        envelope.messageId,
        1,
        envelope.chunkCount,
        envelope.plaintextSize,
      ),
      [
        'alparts-attachment-chunk-v1',
        envelope.uploadId,
        envelope.messageId,
        '1',
        '2',
        '5242881',
      ].join('\0'),
    );
    assert.equal(
      ATTACHMENT_CHUNK_AAD_FORMAT,
      'alparts-attachment-chunk-v1\\0{uploadId}\\0{messageId}\\0{index}\\0{chunkCount}\\0{plaintextSize}',
    );
  });

  it('changes the signed representation for every security-relevant field', () => {
    const envelope: SignedAttachmentEnvelope = {
      type: 'attachment',
      uploadId: '00000000-0000-4000-8000-000000000001',
      messageId: '00000000-0000-4000-8000-000000000002',
      channelId: '00000000-0000-4000-8000-000000000003',
      authorId: '00000000-0000-4000-8000-000000000005',
      deviceId: '00000000-0000-4000-8000-000000000004',
      keyVersion: 1,
      filenameEnc: 'ZmlsZW5hbWU=',
      mimeType: 'application/octet-stream',
      wrappedKey: 'd3JhcHBlZA==',
      noncePrefix: 'BwcHBwcHBwc=',
      plaintextSize: 1,
      chunkCount: 1,
      messageIdempotencyKey: 'message-key',
    };
    const canonical = serializeAttachmentEnvelope(envelope);
    const mutations: SignedAttachmentEnvelope[] = [
      { ...envelope, uploadId: '00000000-0000-4000-8000-000000000099' },
      { ...envelope, messageId: '00000000-0000-4000-8000-000000000099' },
      { ...envelope, channelId: '00000000-0000-4000-8000-000000000099' },
      { ...envelope, authorId: '00000000-0000-4000-8000-000000000099' },
      { ...envelope, deviceId: '00000000-0000-4000-8000-000000000099' },
      { ...envelope, keyVersion: 2 },
      { ...envelope, filenameEnc: 'b3RoZXI=' },
      { ...envelope, mimeType: 'text/plain' },
      { ...envelope, wrappedKey: 'b3RoZXI=' },
      { ...envelope, noncePrefix: 'CAgICAgICAg=' },
      { ...envelope, plaintextSize: 2 },
      { ...envelope, chunkCount: 2 },
      { ...envelope, messageIdempotencyKey: 'another-message-key' },
    ];
    for (const mutation of mutations) assert.notEqual(serializeAttachmentEnvelope(mutation), canonical);
  });

  it('verifies an uploader-device signature and rejects attachment metadata tampering', () => {
    const keys = fixture();
    const envelope: SignedAttachmentEnvelope = {
      type: 'attachment',
      uploadId: '00000000-0000-4000-8000-000000000001',
      messageId: '00000000-0000-4000-8000-000000000002',
      channelId: '00000000-0000-4000-8000-000000000003',
      authorId: '00000000-0000-4000-8000-000000000005',
      deviceId: '00000000-0000-4000-8000-000000000004',
      keyVersion: 1,
      filenameEnc: 'ZmlsZW5hbWU=',
      mimeType: 'application/octet-stream',
      wrappedKey: 'd3JhcHBlZA==',
      noncePrefix: 'BwcHBwcHBwc=',
      plaintextSize: 1,
      chunkCount: 1,
      messageIdempotencyKey: 'message-key',
    };
    const signature = sign('sha256', Buffer.from(serializeAttachmentEnvelope(envelope)), {
      key: keys.signingPrivateKey,
      dsaEncoding: 'ieee-p1363',
    }).toString('base64');
    assert.equal(verifyAttachmentEnvelopeSignature(keys.identityKey, envelope, signature), true);
    assert.equal(
      verifyAttachmentEnvelopeSignature(keys.identityKey, { ...envelope, wrappedKey: 'b3RoZXI=' }, signature),
      false,
    );
    assert.equal(
      verifyAttachmentEnvelopeSignature(keys.identityKey, envelope, Buffer.alloc(64).toString('base64')),
      false,
    );
  });
});
