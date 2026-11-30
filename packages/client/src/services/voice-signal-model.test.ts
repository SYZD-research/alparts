import { describe, expect, it } from 'vitest';
import {
  serializeVoiceCallKey,
  serializeVoiceKeyEnvelope,
  serializeVoiceKeyWrapInfo,
  serializeVoiceSignalEnvelope,
} from '@alparts/shared';
import {
  VoiceSignalSequenceTracker,
  normalizeVoiceIceServers,
  parseIncomingVoiceSignal,
  parseVoiceCallParticipant,
  parseVoiceChannelPresence,
  parseVoiceJoinResult,
  parseVoiceParticipant,
  parseVoiceWatchResult,
} from './voice-signal-model';
import { parseVoiceKeyMessage } from './voice-sfu-model';

const envelope = {
  type: 'voice-signal' as const,
  signalId: '00000000-0000-4000-8000-000000000001',
  sequence: 1,
  channelId: '00000000-0000-4000-8000-000000000002',
  senderParticipantId: 'socket_a',
  senderDeviceId: '00000000-0000-4000-8000-000000000003',
  targetParticipantId: 'socket_b',
  kind: 'offer' as const,
  descriptionType: 'offer' as const,
  sdp: 'v=0\r\na=fingerprint:sha-256 AA:BB\r\n',
  candidate: null,
  sdpMid: null,
  sdpMLineIndex: null,
  usernameFragment: null,
};

describe('voice signaling model', () => {
  it('keeps the signed representation stable and rejects confused shapes', () => {
    expect(serializeVoiceSignalEnvelope(envelope)).toBe(JSON.stringify([
      1, 'voice-signal', envelope.signalId, 1, envelope.channelId, 'socket_a',
      envelope.senderDeviceId, 'socket_b', 'offer', 'offer', envelope.sdp,
      null, null, null, null,
    ]));
    const wrapped = { envelope, signature: `${'A'.repeat(86)}==` };
    expect(parseIncomingVoiceSignal(wrapped)?.envelope).toEqual(envelope);
    expect(parseIncomingVoiceSignal({ ...wrapped, envelope: { ...envelope, targetParticipantId: '../room' } })).toBeNull();
    expect(parseIncomingVoiceSignal({ ...wrapped, envelope: { ...envelope, kind: 'ice' } })).toBeNull();
    expect(parseIncomingVoiceSignal({ ...wrapped, envelope: { ...envelope, sequence: 0 } })).toBeNull();
    expect(parseIncomingVoiceSignal({ ...wrapped, extra: true })).toBeNull();
  });

  it('bounds replay state and independently validates join/ICE configuration', () => {
    const tracker = new VoiceSignalSequenceTracker(2);
    expect(tracker.accept('socket_a', 1)).toBe(true);
    expect(tracker.accept('socket_a', 1)).toBe(false);
    expect(tracker.accept('socket_a', 2)).toBe(true);
    expect(tracker.accept('socket_b', 9)).toBe(true);
    expect(tracker.accept('socket_c', 1)).toBe(false);
    tracker.remove('socket_a');
    expect(tracker.accept('socket_c', 1)).toBe(true);

    const ice = [{ urls: ['turns:turn.example.test:5349?transport=tcp'], username: 'u', credential: 'c' }];
    expect(normalizeVoiceIceServers(ice)).toEqual(ice);
    expect(normalizeVoiceIceServers([{ urls: ['https://example.test'] }])).toBeNull();
    expect(parseVoiceJoinResult({
      ok: true,
      self: participant('socket_a'),
      participants: [participant('socket_b')],
      iceServers: ice,
    })?.participants?.length).toBe(1);
  });

  it('takes call keys only where a call through the media server shows them', () => {
    const callKey = { publicKey: `${'A'.repeat(43)}=`, signature: `${'A'.repeat(86)}==` };
    const shown = { ...participant('socket_b'), callKey };
    expect(parseVoiceCallParticipant(shown)).toEqual(shown);
    expect(parseVoiceCallParticipant(participant('socket_b'))).toEqual(participant('socket_b'));
    for (const malformed of [
      { ...callKey, publicKey: 'A'.repeat(44) },
      { ...callKey, publicKey: `${'A'.repeat(42)}=` },
      // An RSA modulus of the earlier bundles is not a call key.
      { ...callKey, publicKey: 'A'.repeat(342) },
      { ...callKey, signature: 'A'.repeat(88) },
      { ...callKey, extra: true },
      { publicKey: callKey.publicKey },
      null,
      'key',
    ]) {
      expect(parseVoiceCallParticipant({ ...participant('socket_b'), callKey: malformed })).toBeNull();
    }
    expect(parseVoiceCallParticipant({ ...shown, extra: true })).toBeNull();
    // Presence, state updates and direct calls never carry one.
    expect(parseVoiceParticipant(shown)).toBeNull();
    expect(parseVoiceChannelPresence({ channelId: envelope.channelId, participants: [shown] })).toBeNull();
    const join = { ok: true, self: participant('socket_a'), participants: [shown], iceServers: [] };
    expect(parseVoiceJoinResult(join)).toBeNull();
    expect(parseVoiceJoinResult({ ...join, media: 'sfu' })?.participants).toEqual([shown]);
    expect(parseVoiceJoinResult({ ...join, media: 'sfu', self: shown })).toBeNull();
  });

  it('keeps the signed statements of call keys and frame keys stable', () => {
    const channelId = envelope.channelId;
    expect(serializeVoiceCallKey({
      type: 'voice-call-key', channelId, participantId: 'participant_a', deviceId: envelope.senderDeviceId, publicKey: 'key',
    })).toBe(JSON.stringify([2, 'voice-call-key', channelId, 'participant_a', envelope.senderDeviceId, 'key']));
    const key = {
      type: 'voice-key' as const, sequence: 3, channelId,
      senderParticipantId: 'participant_a', senderDeviceId: envelope.senderDeviceId,
      targetParticipantId: 'participant_b', targetDeviceId: '00000000-0000-4000-8000-000000000004',
      keyId: 7, wrappedKey: 'wrapped',
    };
    // Version 2: a version 1 message (RSA-OAEP wrapping) never verifies as one of these.
    expect(serializeVoiceKeyEnvelope(key)).toBe(JSON.stringify([
      2, 'voice-key', 3, channelId, 'participant_a', envelope.senderDeviceId,
      'participant_b', '00000000-0000-4000-8000-000000000004', 7, 'wrapped',
    ]));
    expect(serializeVoiceKeyWrapInfo(key)).toBe(JSON.stringify([
      'alparts-voice-key-wrap', 2, channelId, 'participant_a', envelope.senderDeviceId,
      'participant_b', '00000000-0000-4000-8000-000000000004', 7,
    ]));
  });

  it('takes a relayed frame key only with a wrapped key of the exact size', () => {
    const message = {
      envelope: {
        type: 'voice-key', sequence: 1, channelId: envelope.channelId,
        senderParticipantId: 'participant_a', senderDeviceId: envelope.senderDeviceId,
        targetParticipantId: 'participant_b', targetDeviceId: '00000000-0000-4000-8000-000000000004',
        keyId: 7, wrappedKey: `${'A'.repeat(107)}=`,
      },
      signature: `${'A'.repeat(86)}==`,
    };
    expect(parseVoiceKeyMessage(message)?.envelope).toEqual(message.envelope);
    for (const wrappedKey of [
      // RSA-OAEP ciphertexts of the earlier protocol (2048- and 3072-bit keys).
      `${'A'.repeat(342)}==`,
      'A'.repeat(512),
      'A'.repeat(108),
      `${'A'.repeat(106)}==`,
      `${'A'.repeat(111)}=`,
      '',
    ]) {
      expect(parseVoiceKeyMessage({ ...message, envelope: { ...message.envelope, wrappedKey } })).toBeNull();
    }
  });

  it('validates bounded voice-channel presence snapshots', () => {
    const presence = {
      channelId: envelope.channelId,
      participants: [participant('socket_a'), participant('socket_b')],
    };
    expect(parseVoiceChannelPresence(presence)).toEqual(presence);
    expect(parseVoiceWatchResult({ ok: true, channels: [presence] })).toEqual({ ok: true, channels: [presence] });
    expect(parseVoiceChannelPresence({ ...presence, participants: [participant('socket_a'), participant('socket_a')] })).toBeNull();
    expect(parseVoiceWatchResult({ ok: true, channels: [presence, presence] })).toBeNull();
    expect(parseVoiceWatchResult({ ok: false, channels: [], extra: true })).toBeNull();
  });
});

function participant(participantId: string) {
  return {
    participantId,
    userId: '00000000-0000-4000-8000-000000000010',
    deviceId: '00000000-0000-4000-8000-000000000011',
    muted: false,
    speaking: false,
    joinedAt: '2026-08-27T00:00:00.000Z',
  };
}
