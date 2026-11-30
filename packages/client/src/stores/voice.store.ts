import { create } from 'zustand';
import type { Socket } from 'socket.io-client';
import type {
  SignedVoiceKeyEnvelope,
  SignedVoiceSignalEnvelope,
  VoiceCallKey,
  VoiceParticipant,
} from '@alparts/shared';
import { MAX_VOICE_PARTICIPANTS } from '@alparts/shared';
import { api } from '../services/api';
import {
  getActiveDevice,
  signVoiceCallKey,
  signVoiceKeyEnvelope,
  signVoiceSignalEnvelope,
  verifyVoiceCallKeySignature,
  verifyVoiceKeySignature,
  verifyVoiceSignalSignature,
} from '../services/crypto.service';
import {
  generateVoiceCallKeyPair,
  unwrapVoiceKey,
  wrapVoiceKey,
  type VoiceCallKeyPair,
} from '../services/voice-call-key';
import { connectSocket } from '../services/socket';
import {
  VoiceSignalSequenceTracker,
  buildVoiceDescriptionEnvelope,
  buildVoiceIceEnvelope,
  parseIncomingVoiceSignal,
  parseVoiceCallParticipant,
  parseVoiceJoinResult,
  parseVoiceParticipant,
} from '../services/voice-signal-model';
import { VoiceFrameKeys, type VoiceKeyIdentity } from '../services/voice-frame-keys';
import { VoiceSfuSession, supportsFrameEncryption } from '../services/voice-sfu';
import { playVoiceCue, type VoiceCue } from '../services/voice-sounds';
import { isSfuResetNotice, parseSfuProducerNotice, parseVoiceKeyMessage } from '../services/voice-sfu-model';
import { t } from '../i18n';

export type VoiceCallStatus = 'idle' | 'joining' | 'connected' | 'error';
export type VoiceCallMode = 'voice-activity' | 'push-to-talk';
export type VoiceConnectionQuality = 'connecting' | 'good' | 'fair' | 'poor';

export interface VoiceMediaDevice {
  deviceId: string;
  label: string;
}

interface VoiceState {
  status: VoiceCallStatus;
  channelId: string | null;
  self: VoiceParticipant | null;
  participants: VoiceParticipant[];
  participantsByChannel: Record<string, VoiceParticipant[]>;
  muted: boolean;
  speaking: boolean;
  mode: VoiceCallMode;
  pushToTalkActive: boolean;
  inputDevices: VoiceMediaDevice[];
  outputDevices: VoiceMediaDevice[];
  selectedInputId: string;
  selectedOutputId: string;
  quality: VoiceConnectionQuality;
  remoteStreamRevision: number;
  error: string | null;
  join: (channelId: string) => Promise<void>;
  leave: () => void;
  setMuted: (muted: boolean) => void;
  setMode: (mode: VoiceCallMode) => void;
  setPushToTalkActive: (active: boolean) => void;
  setInputDevice: (deviceId: string) => Promise<void>;
  setOutputDevice: (deviceId: string) => void;
  refreshDevices: () => Promise<void>;
  setChannelParticipants: (channelId: string, participants: VoiceParticipant[]) => void;
  replaceChannelParticipants: (channelIds: string[], entries: Array<{ channelId: string; participants: VoiceParticipant[] }>) => void;
  clearChannelParticipants: (channelId: string) => void;
  reset: () => void;
}

interface DeviceDirectoryEntry {
  deviceId: string;
  userId: string;
  identityKey: string;
}

interface VoiceSocketListeners {
  socket: Socket;
  signal: (value: unknown) => void;
  key: (value: unknown) => void;
  producer: (value: unknown) => void;
  joined: (value: unknown) => void;
  updated: (value: unknown) => void;
  left: (value: unknown) => void;
  reset: (value: unknown) => void;
  disconnected: () => void;
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const PARTICIPANT_ID = /^[A-Za-z0-9_-]{1,128}$/;
const SIGNAL_ACK_TIMEOUT_MS = 10_000;

let callGeneration = 0;
let inputSwitchGeneration = 0;
let serverJoinedChannelId: string | null = null;
let localStream: MediaStream | null = null;
let runtimeIceServers: RTCIceServer[] = [];
let listeners: VoiceSocketListeners | null = null;
let directoryPromise: Promise<Map<string, DeviceDirectoryEntry>> | null = null;
let levelContext: AudioContext | null = null;
let levelSource: MediaStreamAudioSourceNode | null = null;
let levelAnalyser: AnalyserNode | null = null;
let levelTimer: ReturnType<typeof setInterval> | null = null;
let statsTimer: ReturnType<typeof setInterval> | null = null;
let statsRunning = false;
let lastSpeakingTransitionAt = 0;
let voiceCandidate = false;
let voiceCandidateSamples = 0;
let lastPublishedVoiceState = '';
const incomingSequences = new VoiceSignalSequenceTracker();
const MAX_PENDING_VOICE_OPERATIONS_PER_PEER = 64;
const outboundSequences = new Map<string, number>();
const outboundQueues = new Map<string, Promise<void>>();
const outboundQueueDepths = new Map<string, number>();
const peers = new Map<string, RTCPeerConnection>();
const ignoredOffers = new Set<string>();
const peerQueues = new Map<string, Promise<void>>();
const peerQueueDepths = new Map<string, number>();
const pendingIce = new Map<string, RTCIceCandidateInit[]>();
const remoteStreams = new Map<string, MediaStream>();
/** Calls through the media server: its media session and the frame keys of the call. */
let sfu: VoiceSfuSession | null = null;
let frameKeys: VoiceFrameKeys | null = null;
let callMedia: 'p2p' | 'sfu' = 'p2p';
/**
 * The key each other participant shows for this call, by participant id:
 * the first one shown for an id, for the whole call. Kept apart from the
 * participant list, which later state updates replace.
 */
const callKeys = new Map<string, VoiceCallKey>();
/** Key messages that arrived before the call's keys were set up (others send theirs as soon as we join). */
const MAX_PENDING_KEY_MESSAGES = 64;
const pendingKeyMessages: Array<{ envelope: SignedVoiceKeyEnvelope; signature: string }> = [];

const idleProjection = {
  status: 'idle' as const,
  channelId: null,
  self: null,
  participants: [] as VoiceParticipant[],
  muted: false,
  speaking: false,
  pushToTalkActive: false,
  quality: 'connecting' as const,
  error: null,
};

export const useVoiceStore = create<VoiceState>((set, get) => ({
  ...idleProjection,
  mode: 'voice-activity',
  inputDevices: [],
  outputDevices: [],
  selectedInputId: '',
  selectedOutputId: '',
  remoteStreamRevision: 0,
  participantsByChannel: {},

  join: async (channelId) => {
    if (
      get().channelId === channelId
      && (get().status === 'connected' || get().status === 'joining')
    ) return;
    teardownVoiceRuntime(true);
    const generation = ++callGeneration;
    set({
      ...idleProjection,
      status: 'joining',
      channelId,
      error: null,
    });

    try {
      assertVoiceBrowserSupport();
      const device = getActiveDevice();
      const stream = await acquireAudioStream(get().selectedInputId);
      if (generation !== callGeneration) {
        stopStream(stream);
        return;
      }
      localStream = stream;
      applyTransmissionState();

      const socket = connectSocket();
      await waitForSocketConnection(socket);
      if (generation !== callGeneration) return;
      attachVoiceListeners(socket, generation, channelId);

      // From this point a delayed acknowledgement may still mean the server
      // admitted us. Cleanup therefore sends a scoped leave even on timeout or
      // response-validation failure.
      serverJoinedChannelId = channelId;
      // A fresh participant id of our own for this call: the frame keys others
      // send are bound to it, so keys sent to an earlier call are refused.
      const requestedParticipantId = crypto.randomUUID();
      // A key of our own for this call, signed by this device for that id. In a
      // call through the media server the others send their frame keys to it;
      // it is never stored, so those keys cannot be opened after the call.
      const ownCallKey = await createOwnCallKey(channelId, requestedParticipantId, device.deviceId).catch(() => null);
      if (generation !== callGeneration) return;
      let joined = parseVoiceJoinResult(await emitAcknowledged(socket, 'voice:join', {
        channelId,
        participantId: requestedParticipantId,
        ...(ownCallKey ? { callKey: ownCallKey.shown } : {}),
      }));
      let chosenId = true;
      // A server from before chosen ids or call keys refuses the fields; it is
      // then asked for a direct call, and one through the media server is not joined.
      if (joined && !joined.ok && joined.error === 'INVALID_REQUEST' && generation === callGeneration) {
        joined = parseVoiceJoinResult(await emitAcknowledged(socket, 'voice:join', { channelId }));
        chosenId = false;
      }
      if (!joined) throw new Error(t('通話サーバーから不正な応答を受信しました'));
      if (!joined.ok) throw new Error(joinErrorMessage(joined.error));
      if (!joined.self || !joined.participants || !joined.iceServers) {
        throw new Error(t('通話参加情報が不足しています'));
      }
      if (
        generation !== callGeneration
        || joined.self.deviceId !== device.deviceId
        || joined.self.userId !== device.userId
        || (chosenId && joined.self.participantId !== requestedParticipantId)
        // A call through the media server needs our own id (see above).
        || (joined.media === 'sfu' && !chosenId)
      ) throw new Error(t('通話参加者の端末情報を検証できませんでした'));
      if (joined.media === 'sfu' && (!supportsFrameEncryption() || !ownCallKey)) throw new VoiceUnsupportedError();

      const participantIds = new Set([joined.self.participantId]);
      for (const participant of joined.participants) {
        if (participantIds.has(participant.participantId)) {
          throw new Error(t('通話参加者一覧が重複しています'));
        }
        participantIds.add(participant.participantId);
      }
      callKeys.clear();
      for (const participant of joined.participants) {
        if (participant.callKey) callKeys.set(participant.participantId, participant.callKey);
      }
      const others = joined.participants.map(withoutCallKey);

      runtimeIceServers = joined.iceServers.map((server) => ({
        urls: [...server.urls],
        ...(server.username === undefined ? {} : {
          username: server.username,
          credential: server.credential,
        }),
      }));
      set({
        status: 'connected',
        channelId,
        self: joined.self,
        participants: [joined.self, ...others],
        participantsByChannel: {
          ...get().participantsByChannel,
          [channelId]: [joined.self, ...others],
        },
        muted: false,
        speaking: false,
        quality: others.length > 0 ? 'connecting' : 'good',
        error: null,
      });
      cue('self-join');
      await get().refreshDevices();
      if (generation !== callGeneration) return;
      startLocalLevelMonitoring(generation);
      startConnectionStats(generation);

      if (joined.media === 'sfu') {
        await startSfuCall(channelId, joined.self, generation, ownCallKey!.pair);
        return;
      }

      // Serialize local offers with incoming signaling. Colliding offers use
      // the participant-id tie-break below, so exactly one side rolls back.
      await Promise.allSettled(others.map((participant) =>
        enqueuePeerOperation(participant.participantId, async () => {
          if (generation !== callGeneration) return;
          const peer = createPeer(participant.participantId, generation);
          if (peer.remoteDescription || peer.signalingState !== 'stable') return;
          const offer = await peer.createOffer();
          await peer.setLocalDescription(offer);
          if (peer.localDescription) {
            await sendDescription(peer.localDescription, participant.participantId, generation);
          }
        }),
      ));
    } catch (error) {
      if (generation !== callGeneration) return;
      teardownVoiceRuntime(true);
      set({
        ...idleProjection,
        status: 'error',
        channelId,
        error: voiceErrorMessage(error),
      });
    }
  },

  leave: () => {
    if (get().status === 'connected') cue('self-leave');
    teardownVoiceRuntime(true);
  },

  setMuted: (muted) => {
    if (get().status !== 'connected') return;
    if (muted !== get().muted) cue(muted ? 'mute' : 'unmute');
    set({ muted, speaking: muted ? false : get().speaking });
    applyTransmissionState();
    updateSelfProjection();
    publishLocalVoiceState();
  },

  setMode: (mode) => {
    set({ mode, pushToTalkActive: false, speaking: false });
    applyTransmissionState();
    updateSelfProjection();
    publishLocalVoiceState();
  },

  setPushToTalkActive: (active) => {
    if (get().mode !== 'push-to-talk' || get().status !== 'connected') return;
    set({ pushToTalkActive: active, speaking: active && !get().muted });
    applyTransmissionState();
    updateSelfProjection();
    publishLocalVoiceState();
  },

  setInputDevice: async (deviceId) => {
    set({ selectedInputId: deviceId, error: null });
    if (!localStream || get().status !== 'connected') return;
    const generation = callGeneration;
    const switchGeneration = ++inputSwitchGeneration;
    try {
      const replacement = await acquireAudioStream(deviceId);
      if (generation !== callGeneration || switchGeneration !== inputSwitchGeneration) {
        stopStream(replacement);
        return;
      }
      const replacementTrack = replacement.getAudioTracks()[0];
      if (!replacementTrack) {
        stopStream(replacement);
        throw new Error(t('選択したマイクから音声トラックを取得できませんでした'));
      }
      const oldStream = localStream;
      const oldTrack = oldStream.getAudioTracks()[0] ?? null;
      replacementTrack.enabled = isTransmissionEnabled();
      if (callMedia === 'sfu') {
        // The frame transform stays on the sender, so the new track is encrypted too.
        const replaced = await sfu?.replaceTrack(replacementTrack).then(() => true, () => false);
        if (generation !== callGeneration || switchGeneration !== inputSwitchGeneration) {
          stopStream(replacement);
          return;
        }
        if (!replaced) {
          stopStream(replacement);
          throw new Error(t('通話中のマイク切替を完了できませんでした'));
        }
      } else {
        const senders = [...peers.values()].flatMap((peer) => (
          peer.getSenders()
            .filter((sender) => sender.track?.kind === 'audio')
        ));
        const results = await Promise.allSettled(senders.map((sender) => sender.replaceTrack(replacementTrack)));
        if (generation !== callGeneration || switchGeneration !== inputSwitchGeneration) {
          stopStream(replacement);
          return;
        }
        if (results.some((result) => result.status === 'rejected')) {
          await Promise.allSettled(senders.map((sender, index) => (
            results[index].status === 'fulfilled' ? sender.replaceTrack(oldTrack) : Promise.resolve()
          )));
          stopStream(replacement);
          throw new Error(t('通話中のマイク切替を完了できませんでした'));
        }
      }
      localStream = replacement;
      applyTransmissionState();
      stopStream(oldStream);
      startLocalLevelMonitoring(generation);
      await get().refreshDevices();
    } catch (error) {
      if (generation === callGeneration && switchGeneration === inputSwitchGeneration) {
        set({ error: voiceErrorMessage(error) });
      }
    }
  },

  setOutputDevice: (deviceId) => set({ selectedOutputId: deviceId }),

  refreshDevices: async () => {
    if (!navigator.mediaDevices?.enumerateDevices) return;
    try {
      const devices = await navigator.mediaDevices.enumerateDevices();
      const inputDevices = devices
        .filter((device) => device.kind === 'audioinput')
        .map((device, index) => ({ deviceId: device.deviceId, label: device.label || t('マイク {number}', { number: index + 1 }) }));
      const outputDevices = devices
        .filter((device) => device.kind === 'audiooutput')
        .map((device, index) => ({ deviceId: device.deviceId, label: device.label || t('スピーカー {number}', { number: index + 1 }) }));
      set({ inputDevices, outputDevices });
    } catch {
      // Device enumeration is optional; the active default device still works.
    }
  },

  setChannelParticipants: (channelId, participants) => set((state) => ({
    participantsByChannel: { ...state.participantsByChannel, [channelId]: [...participants] },
  })),

  replaceChannelParticipants: (channelIds, entries) => set((state) => {
    const participantsByChannel = { ...state.participantsByChannel };
    for (const channelId of channelIds) delete participantsByChannel[channelId];
    for (const entry of entries) participantsByChannel[entry.channelId] = [...entry.participants];
    return { participantsByChannel };
  }),

  clearChannelParticipants: (channelId) => set((state) => {
    if (!Object.prototype.hasOwnProperty.call(state.participantsByChannel, channelId)) return state;
    const participantsByChannel = { ...state.participantsByChannel };
    delete participantsByChannel[channelId];
    return { participantsByChannel };
  }),

  reset: () => {
    teardownVoiceRuntime(true);
    set({
      ...idleProjection,
      mode: 'voice-activity',
      inputDevices: [],
      outputDevices: [],
      selectedInputId: '',
      selectedOutputId: '',
      participantsByChannel: {},
    });
  },
}));

/** Remote streams stay outside Zustand so browser MediaStream objects are not copied or persisted. */
export function getRemoteVoiceStream(participantId: string): MediaStream | null {
  return remoteStreams.get(participantId) ?? null;
}

/** This browser cannot encrypt call audio, so it does not join calls through the media server. */
class VoiceUnsupportedError extends Error {}

function currentPeers() {
  return useVoiceStore.getState().participants.map((participant) => ({
    participantId: participant.participantId,
    userId: participant.userId,
    deviceId: participant.deviceId,
    callKey: callKeys.get(participant.participantId) ?? null,
  }));
}

/** The participant as the participant list keeps it; its call key is kept in `callKeys`. */
function withoutCallKey(participant: VoiceParticipant): VoiceParticipant {
  const { callKey: _callKey, ...rest } = participant;
  return rest;
}

/** A key pair for one call and this device's signed statement of its public half. */
async function createOwnCallKey(
  channelId: string,
  participantId: string,
  deviceId: string,
): Promise<{ pair: VoiceCallKeyPair; shown: VoiceCallKey }> {
  const pair = await generateVoiceCallKeyPair();
  const signature = await signVoiceCallKey({
    type: 'voice-call-key',
    channelId,
    participantId,
    deviceId,
    publicKey: pair.publicKey,
  });
  return { pair, shown: { publicKey: pair.publicKey, signature } };
}

async function requestSfu(event: string, payload: unknown, generation: number): Promise<unknown> {
  if (generation !== callGeneration || !listeners?.socket.connected) throw new Error('VOICE_CALL_ENDED');
  return emitAcknowledged(listeners.socket, event, payload);
}

/** Waits between attempts to connect again: the server may still be replacing its media worker. */
const SFU_RESTART_DELAYS_MS = [1_000, 2_000, 4_000, 8_000];

/** Connect the current call to the media server again, with the same frame keys; the call ends if that keeps failing. */
async function restartSfuCall(generation: number): Promise<void> {
  const session = sfu;
  if (!session) return;
  useVoiceStore.setState({ quality: 'connecting' });
  for (let attempt = 0; ; attempt++) {
    const track = localStream?.getAudioTracks()[0];
    try {
      if (!track) throw new Error('SFU_NO_TRACK');
      await session.restart(track);
      return;
    } catch (error) {
      // A newer restart, or the end of the call, took over.
      if (generation !== callGeneration || sfu !== session) return;
      if (error instanceof Error && error.message === 'SFU_SESSION_RESTARTED') return;
      const delay = SFU_RESTART_DELAYS_MS[attempt];
      if (track && delay !== undefined) {
        await new Promise((resolve) => setTimeout(resolve, delay));
        if (generation !== callGeneration || sfu !== session) return;
        continue;
      }
    }
    const channelId = useVoiceStore.getState().channelId;
    teardownVoiceRuntime(true);
    useVoiceStore.setState({
      ...idleProjection,
      status: 'error',
      channelId,
      participantsByChannel: {},
      error: t('接続が切れたため、通話を終了しました'),
    });
    return;
  }
}

/**
 * A call through the media server: our frame key goes to everyone in the
 * call before any audio is sent, then media flows through the SFU, every
 * frame encrypted end to end.
 */
async function startSfuCall(
  channelId: string,
  self: VoiceParticipant,
  generation: number,
  ownCallKey: VoiceCallKeyPair,
): Promise<void> {
  const track = localStream?.getAudioTracks()[0];
  if (!track) throw new Error(t('ローカル音声が初期化されていません'));
  callMedia = 'sfu';
  const session = new VoiceSfuSession(
    channelId,
    self.participantId,
    (event, payload) => requestSfu(event, payload, generation),
    {
      onRemoteStream: (participantId, stream) => {
        if (generation !== callGeneration) return;
        if (stream) remoteStreams.set(participantId, stream);
        else if (!remoteStreams.delete(participantId)) return;
        bumpRemoteStreamRevision();
      },
      isParticipant: (participantId) => generation === callGeneration
        && useVoiceStore.getState().participants.some((entry) => entry.participantId === participantId),
    },
    runtimeIceServers,
  );
  sfu = session;
  const keys = new VoiceFrameKeys(
    { channelId, participantId: self.participantId, userId: self.userId, deviceId: self.deviceId },
    {
      randomKey: () => crypto.getRandomValues(new Uint8Array(32)),
      randomKeyId: () => crypto.getRandomValues(new Uint32Array(1))[0]!,
      identities: async (deviceIds) => {
        let directory = await loadDeviceDirectory(channelId);
        if (deviceIds.some((deviceId) => !directory.has(deviceId)) && generation === callGeneration) {
          directoryPromise = null;
          directory = await loadDeviceDirectory(channelId);
        }
        const identities = new Map<string, VoiceKeyIdentity>();
        for (const deviceId of deviceIds) {
          const entry = directory.get(deviceId);
          if (entry) identities.set(deviceId, { userId: entry.userId, identityKey: entry.identityKey });
        }
        return identities;
      },
      verifyCallKey: verifyVoiceCallKeySignature,
      wrapKey: wrapVoiceKey,
      unwrapKey: (wrappedKey, context) => unwrapVoiceKey(wrappedKey, ownCallKey.privateKey, context),
      sign: signVoiceKeyEnvelope,
      verify: verifyVoiceKeySignature,
      send: async (envelope, signature) => {
        if (generation !== callGeneration || !listeners?.socket.connected) return false;
        const answer = await emitAcknowledged(listeners.socket, 'voice:key', { ...envelope, signature }).catch(() => null);
        return isSuccessfulAcknowledgement(answer);
      },
      useSendKey: (keyId, key) => session.installKey('send', keyId, key),
      addReceiveKey: (participantId, keyId, key) => session.installKey('receive', keyId, key, participantId),
      removeReceiveKey: (keyId) => session.removeKey(keyId),
      removeParticipant: (participantId) => session.removeParticipantKeys(participantId),
      delay: (ms) => new Promise((resolve) => window.setTimeout(resolve, ms)),
    },
  );
  frameKeys = keys;
  await keys.start(currentPeers());
  for (const message of pendingKeyMessages.splice(0)) void keys.receive(message.envelope, message.signature);
  if (generation !== callGeneration) return;
  await session.start(track);
}

function assertVoiceBrowserSupport(): void {
  if (!window.isSecureContext) throw new Error(t('音声通話にはHTTPSの安全な接続が必要です'));
  if (!navigator.mediaDevices?.getUserMedia || typeof RTCPeerConnection === 'undefined') {
    throw new Error(t('このブラウザーは音声通話に対応していません'));
  }
  if (typeof crypto.randomUUID !== 'function') throw new Error(t('安全な乱数APIを利用できません'));
}

async function acquireAudioStream(deviceId: string): Promise<MediaStream> {
  const base: MediaTrackConstraints = {
    echoCancellation: true,
    noiseSuppression: true,
    autoGainControl: true,
    channelCount: 1,
  };
  try {
    const stream = await navigator.mediaDevices.getUserMedia({
      audio: deviceId ? { ...base, deviceId: { exact: deviceId } } : base,
      video: false,
    });
    if (stream.getAudioTracks().length < 1) {
      stopStream(stream);
      throw new Error(t('マイクの音声トラックを取得できませんでした'));
    }
    return stream;
  } catch (error) {
    if (deviceId && isMissingMediaDevice(error)) {
      useVoiceStore.setState({ selectedInputId: '' });
      const fallback = await navigator.mediaDevices.getUserMedia({ audio: base, video: false });
      if (fallback.getAudioTracks().length < 1) {
        stopStream(fallback);
        throw new Error(t('マイクの音声トラックを取得できませんでした'));
      }
      return fallback;
    }
    throw error;
  }
}

function isMissingMediaDevice(error: unknown): boolean {
  return error instanceof DOMException && (error.name === 'NotFoundError' || error.name === 'OverconstrainedError');
}

function attachVoiceListeners(socket: Socket, generation: number, channelId: string): void {
  detachVoiceListeners();
  const signal = (value: unknown) => {
    // Calls through the media server set up no direct connections.
    if (callMedia === 'sfu') return;
    const parsed = parseIncomingVoiceSignal(value);
    if (!parsed || parsed.envelope.channelId !== channelId) return;
    const state = useVoiceStore.getState();
    const participant = state.participants.find((entry) => (
      entry.participantId === parsed.envelope.senderParticipantId
    ));
    if (
      state.status !== 'connected'
      || state.self?.participantId !== parsed.envelope.targetParticipantId
      || participant?.deviceId !== parsed.envelope.senderDeviceId
    ) return;
    enqueuePeerOperation(parsed.envelope.senderParticipantId, async () => {
      await processIncomingSignal(parsed.envelope, parsed.signature, generation);
    });
  };
  const key = (value: unknown) => {
    if (generation !== callGeneration) return;
    const parsed = parseVoiceKeyMessage(value);
    if (!parsed || parsed.envelope.channelId !== channelId) return;
    if (frameKeys) void frameKeys.receive(parsed.envelope, parsed.signature);
    else if (pendingKeyMessages.length < MAX_PENDING_KEY_MESSAGES) pendingKeyMessages.push(parsed);
  };
  const producer = (value: unknown) => {
    if (generation !== callGeneration || !sfu) return;
    const notice = parseSfuProducerNotice(value, channelId);
    if (notice) void sfu.announce(notice);
  };
  // The media server lost our part of the call: connect to it again.
  const reset = (value: unknown) => {
    if (generation !== callGeneration || !sfu || !isSfuResetNotice(value, channelId)) return;
    void restartSfuCall(generation);
  };
  const joined = (value: unknown) => {
    if (generation !== callGeneration) return;
    const shown = parseVoiceCallParticipant(value);
    if (!shown) return;
    const participant = withoutCallKey(shown);
    const state = useVoiceStore.getState();
    if (state.channelId !== channelId || state.status !== 'connected') return;
    const existing = state.participants.find((entry) => entry.participantId === participant.participantId);
    if (existing && (existing.userId !== participant.userId || existing.deviceId !== participant.deviceId)) return;
    if (!existing && state.participants.length >= MAX_VOICE_PARTICIPANTS) return;
    // The call key shown when a participant is first seen stays its key for the call.
    if (!existing && shown.callKey) callKeys.set(participant.participantId, shown.callKey);
    directoryPromise = null;
    const participants = existing
      ? state.participants.map((entry) => entry.participantId === participant.participantId ? participant : entry)
      : [...state.participants, participant];
    useVoiceStore.setState({
      participants,
      participantsByChannel: { ...state.participantsByChannel, [channelId]: participants },
      quality: 'connecting',
    });
    if (!existing) cue('peer-join');
    // A newcomer gets a new key from us, never one used before it joined.
    if (!existing) void frameKeys?.participantJoined(currentPeers()).catch(() => undefined);
  };
  const updated = (value: unknown) => {
    if (generation !== callGeneration) return;
    const participant = parseVoiceParticipant(value);
    if (!participant) return;
    const state = useVoiceStore.getState();
    const existing = state.participants.find((entry) => entry.participantId === participant.participantId);
    if (!existing || existing.userId !== participant.userId || existing.deviceId !== participant.deviceId) return;
    const participants = state.participants.map((entry) => entry.participantId === participant.participantId ? participant : entry);
    useVoiceStore.setState({
      participants,
      participantsByChannel: { ...state.participantsByChannel, [channelId]: participants },
    });
  };
  const left = (value: unknown) => {
    if (!isParticipantLeft(value, channelId) || generation !== callGeneration) return;
    if (useVoiceStore.getState().participants.some((entry) => entry.participantId === value.participantId)) cue('peer-leave');
    removePeer(value.participantId);
    sfu?.removeParticipant(value.participantId);
    callKeys.delete(value.participantId);
    useVoiceStore.setState((state) => {
      const participants = state.participants.filter((entry) => entry.participantId !== value.participantId);
      return {
        participants,
        participantsByChannel: { ...state.participantsByChannel, [channelId]: participants },
        quality: state.participants.length <= 3 ? 'good' : state.quality,
      };
    });
    // Whoever left gets none of the keys we use from now on.
    void frameKeys?.participantLeft(value.participantId, currentPeers()).catch(() => undefined);
  };
  const disconnected = () => {
    if (generation !== callGeneration) return;
    teardownVoiceRuntime(false);
    useVoiceStore.setState({
      ...idleProjection,
      status: 'error',
      channelId,
      participantsByChannel: {},
      error: t('接続が切れたため、通話を終了しました'),
    });
  };
  socket.on('voice:signal', signal);
  socket.on('voice:key', key);
  socket.on('voice:sfu:producer', producer);
  socket.on('voice:sfu:reset', reset);
  socket.on('voice:participant-joined', joined);
  socket.on('voice:participant-updated', updated);
  socket.on('voice:participant-left', left);
  socket.on('disconnect', disconnected);
  listeners = { socket, signal, key, producer, joined, updated, left, reset, disconnected };
  navigator.mediaDevices.addEventListener?.('devicechange', refreshMediaDevices);
}

function detachVoiceListeners(): void {
  if (listeners) {
    listeners.socket.off('voice:signal', listeners.signal);
    listeners.socket.off('voice:key', listeners.key);
    listeners.socket.off('voice:sfu:producer', listeners.producer);
    listeners.socket.off('voice:sfu:reset', listeners.reset);
    listeners.socket.off('voice:participant-joined', listeners.joined);
    listeners.socket.off('voice:participant-updated', listeners.updated);
    listeners.socket.off('voice:participant-left', listeners.left);
    listeners.socket.off('disconnect', listeners.disconnected);
    listeners = null;
  }
  navigator.mediaDevices?.removeEventListener?.('devicechange', refreshMediaDevices);
}

function refreshMediaDevices(): void {
  void useVoiceStore.getState().refreshDevices();
}

async function processIncomingSignal(
  envelope: SignedVoiceSignalEnvelope,
  signature: string,
  generation: number,
): Promise<void> {
  if (generation !== callGeneration) return;
  const state = useVoiceStore.getState();
  if (
    state.status !== 'connected'
    || state.channelId !== envelope.channelId
    || state.self?.participantId !== envelope.targetParticipantId
  ) return;
  const participant = state.participants.find((entry) => entry.participantId === envelope.senderParticipantId);
  if (!participant || participant.deviceId !== envelope.senderDeviceId) return;

  let directory: Map<string, DeviceDirectoryEntry>;
  try {
    directory = await loadDeviceDirectory(envelope.channelId);
    if (!directory.has(envelope.senderDeviceId) && generation === callGeneration) {
      directoryPromise = null;
      directory = await loadDeviceDirectory(envelope.channelId);
    }
  } catch {
    noteVoiceError(t('通話相手の接続情報を確認できませんでした'));
    return;
  }
  if (generation !== callGeneration) return;
  const identity = directory.get(envelope.senderDeviceId);
  if (
    !identity
    || identity.userId !== participant.userId
    || !await verifyVoiceSignalSignature(envelope, signature, identity.identityKey)
  ) return;
  if (generation !== callGeneration || !useVoiceStore.getState().participants.some((entry) => (
    entry.participantId === participant.participantId && entry.deviceId === participant.deviceId
  ))) return;
  if (!incomingSequences.accept(envelope.senderParticipantId, envelope.sequence)) return;

  try {
    if (envelope.kind === 'offer') {
      const peer = createPeer(envelope.senderParticipantId, generation);
      if (peer.signalingState !== 'stable') {
        if (state.self!.participantId < envelope.senderParticipantId) {
          ignoredOffers.add(envelope.senderParticipantId);
          return;
        }
        await peer.setLocalDescription({ type: 'rollback' });
      }
      ignoredOffers.delete(envelope.senderParticipantId);
      await peer.setRemoteDescription({ type: 'offer', sdp: envelope.sdp! });
      await flushPendingIce(envelope.senderParticipantId, peer);
      const answer = await peer.createAnswer();
      await peer.setLocalDescription(answer);
      if (peer.localDescription) {
        await sendDescription(peer.localDescription, envelope.senderParticipantId, generation);
      }
      return;
    }
    if (envelope.kind === 'answer') {
      ignoredOffers.delete(envelope.senderParticipantId);
      const peer = peers.get(envelope.senderParticipantId);
      if (!peer || peer.signalingState !== 'have-local-offer') return;
      await peer.setRemoteDescription({ type: 'answer', sdp: envelope.sdp! });
      await flushPendingIce(envelope.senderParticipantId, peer);
      return;
    }

    if (ignoredOffers.has(envelope.senderParticipantId)) return;
    const candidate: RTCIceCandidateInit = {
      candidate: envelope.candidate!,
      sdpMid: envelope.sdpMid,
      sdpMLineIndex: envelope.sdpMLineIndex,
      usernameFragment: envelope.usernameFragment ?? undefined,
    };
    const peer = peers.get(envelope.senderParticipantId);
    if (!peer?.remoteDescription) {
      const queued = pendingIce.get(envelope.senderParticipantId) ?? [];
      if (queued.length < 256) queued.push(candidate);
      pendingIce.set(envelope.senderParticipantId, queued);
      return;
    }
    await peer.addIceCandidate(candidate);
  } catch {
    if (generation === callGeneration) useVoiceStore.setState({ quality: 'poor' });
  }
}

function createPeer(participantId: string, generation: number): RTCPeerConnection {
  const existing = peers.get(participantId);
  if (existing) return existing;
  if (!localStream) throw new Error(t('ローカル音声が初期化されていません'));

  const peer = new RTCPeerConnection({ iceServers: runtimeIceServers });
  peers.set(participantId, peer);
  for (const track of localStream.getAudioTracks()) peer.addTrack(track, localStream);

  peer.onicecandidate = (event) => {
    if (!event.candidate || generation !== callGeneration) return;
    void sendIceCandidate(event.candidate, participantId, generation).catch(() => {
      if (generation === callGeneration) useVoiceStore.setState({ quality: 'fair' });
    });
  };
  peer.ontrack = (event) => {
    if (generation !== callGeneration) return;
    const stream = event.streams[0] ?? new MediaStream([event.track]);
    remoteStreams.set(participantId, stream);
    event.track.onended = () => {
      if (remoteStreams.get(participantId) === stream) {
        remoteStreams.delete(participantId);
        bumpRemoteStreamRevision();
      }
    };
    bumpRemoteStreamRevision();
  };
  const updateQuality = () => {
    if (generation !== callGeneration) return;
    if (peer.connectionState === 'failed' || peer.connectionState === 'disconnected') {
      useVoiceStore.setState({ quality: 'poor' });
    } else if (peer.connectionState === 'connected') {
      void measureConnectionQuality(generation);
    }
  };
  peer.onconnectionstatechange = updateQuality;
  peer.oniceconnectionstatechange = updateQuality;
  return peer;
}

async function sendDescription(
  description: RTCSessionDescription,
  targetParticipantId: string,
  generation: number,
): Promise<void> {
  const context = currentSignalContext(targetParticipantId, generation);
  if (!context) return;
  const envelope = buildVoiceDescriptionEnvelope({
    signalId: crypto.randomUUID(),
    sequence: nextOutboundSignalSequence(targetParticipantId),
    ...context,
    description,
  });
  await sendSignedSignal(envelope, generation);
}

async function sendIceCandidate(
  candidate: RTCIceCandidate,
  targetParticipantId: string,
  generation: number,
): Promise<void> {
  const context = currentSignalContext(targetParticipantId, generation);
  if (!context) return;
  const envelope = buildVoiceIceEnvelope({
    signalId: crypto.randomUUID(),
    sequence: nextOutboundSignalSequence(targetParticipantId),
    ...context,
    candidate,
  });
  await sendSignedSignal(envelope, generation);
}

function currentSignalContext(targetParticipantId: string, generation: number) {
  const state = useVoiceStore.getState();
  if (
    generation !== callGeneration
    || state.status !== 'connected'
    || !state.channelId
    || !state.self
    || !state.participants.some((participant) => participant.participantId === targetParticipantId)
  ) return null;
  return {
    channelId: state.channelId,
    senderParticipantId: state.self.participantId,
    senderDeviceId: state.self.deviceId,
    targetParticipantId,
  };
}

async function sendSignedSignal(envelope: SignedVoiceSignalEnvelope, generation: number): Promise<void> {
  const depth = outboundQueueDepths.get(envelope.targetParticipantId) ?? 0;
  if (depth >= MAX_PENDING_VOICE_OPERATIONS_PER_PEER) throw new Error('VOICE_SIGNAL_CAPACITY');
  outboundQueueDepths.set(envelope.targetParticipantId, depth + 1);
  const previous = outboundQueues.get(envelope.targetParticipantId) ?? Promise.resolve();
  const next = previous.catch(() => undefined).then(async () => {
    const signature = await signVoiceSignalEnvelope(envelope);
    if (generation !== callGeneration || !listeners?.socket.connected) return;
    const result = await emitAcknowledged(listeners.socket, 'voice:signal', { ...envelope, signature });
    if (!isSuccessfulAcknowledgement(result)) throw new Error(t('通話シグナリングを中継できませんでした'));
  });
  outboundQueues.set(envelope.targetParticipantId, next);
  try {
    await next;
  } finally {
    decrementQueueDepth(outboundQueueDepths, envelope.targetParticipantId);
    if (outboundQueues.get(envelope.targetParticipantId) === next) {
      outboundQueues.delete(envelope.targetParticipantId);
    }
  }
}

function nextOutboundSignalSequence(targetParticipantId: string): number {
  const previous = outboundSequences.get(targetParticipantId) ?? 0;
  if (previous >= Number.MAX_SAFE_INTEGER) throw new Error(t('音声通話sequenceの上限に達しました'));
  const next = previous + 1;
  outboundSequences.set(targetParticipantId, next);
  return next;
}

async function flushPendingIce(participantId: string, peer: RTCPeerConnection): Promise<void> {
  const candidates = pendingIce.get(participantId) ?? [];
  pendingIce.delete(participantId);
  for (const candidate of candidates) await peer.addIceCandidate(candidate);
}

function enqueuePeerOperation(participantId: string, operation: () => Promise<void>): Promise<void> {
  const depth = peerQueueDepths.get(participantId) ?? 0;
  if (depth >= MAX_PENDING_VOICE_OPERATIONS_PER_PEER) {
    useVoiceStore.setState({ quality: 'fair' });
    return Promise.resolve();
  }
  peerQueueDepths.set(participantId, depth + 1);
  const previous = peerQueues.get(participantId) ?? Promise.resolve();
  const next = previous.catch(() => undefined).then(operation);
  peerQueues.set(participantId, next);
  void next.finally(() => {
    decrementQueueDepth(peerQueueDepths, participantId);
    if (peerQueues.get(participantId) === next) peerQueues.delete(participantId);
  }).catch(() => undefined);
  return next;
}

function decrementQueueDepth(depths: Map<string, number>, participantId: string): void {
  const remaining = (depths.get(participantId) ?? 1) - 1;
  if (remaining <= 0) depths.delete(participantId);
  else depths.set(participantId, remaining);
}

async function loadDeviceDirectory(channelId: string): Promise<Map<string, DeviceDirectoryEntry>> {
  if (!directoryPromise) {
    const requestedDeviceIds = [...new Set(useVoiceStore.getState().participants.map((entry) => entry.deviceId))];
    if (requestedDeviceIds.length < 1 || requestedDeviceIds.length > MAX_VOICE_PARTICIPANTS) {
      throw new Error('Invalid voice device directory request');
    }
    const request = api.getChannelDeviceDirectory(channelId, requestedDeviceIds, 'active').then((entries) => {
      if (entries.length > MAX_VOICE_PARTICIPANTS) throw new Error('Invalid device directory');
      const result = new Map<string, DeviceDirectoryEntry>();
      for (const entry of entries) {
        if (
          !UUID.test(entry.deviceId)
          || !UUID.test(entry.userId)
          || typeof entry.identityKey !== 'string'
          || entry.identityKey.length < 1
          || entry.identityKey.length > 16 * 1024
          || result.has(entry.deviceId)
        ) throw new Error('Invalid device directory');
        result.set(entry.deviceId, entry);
      }
      return result;
    }).catch((error) => {
      if (directoryPromise === request) directoryPromise = null;
      throw error;
    });
    directoryPromise = request;
  }
  return directoryPromise;
}

function startLocalLevelMonitoring(generation: number): void {
  stopLocalLevelMonitoring();
  if (!localStream) return;
  try {
    levelContext = new AudioContext();
    levelSource = levelContext.createMediaStreamSource(localStream);
    levelAnalyser = levelContext.createAnalyser();
    levelAnalyser.fftSize = 512;
    levelAnalyser.smoothingTimeConstant = 0.65;
    levelSource.connect(levelAnalyser);
    void levelContext.resume().catch(() => undefined);
    const samples = new Uint8Array(levelAnalyser.fftSize);
    levelTimer = setInterval(() => {
      if (generation !== callGeneration || !levelAnalyser) return;
      const state = useVoiceStore.getState();
      const transmitting = !state.muted && (state.mode === 'voice-activity' || state.pushToTalkActive);
      levelAnalyser.getByteTimeDomainData(samples);
      let sum = 0;
      for (const sample of samples) {
        const normalized = (sample - 128) / 128;
        sum += normalized * normalized;
      }
      const detected = transmitting && Math.sqrt(sum / samples.length) >= 0.035;
      if (detected === voiceCandidate) voiceCandidateSamples += 1;
      else {
        voiceCandidate = detected;
        voiceCandidateSamples = 1;
      }
      if (
        voiceCandidateSamples >= 3
        && detected !== state.speaking
        && Date.now() - lastSpeakingTransitionAt >= 750
      ) {
        lastSpeakingTransitionAt = Date.now();
        useVoiceStore.setState({ speaking: detected });
        updateSelfProjection();
        publishLocalVoiceState();
      }
    }, 120);
  } catch {
    // Audio still transmits if level metering is unavailable.
  }
}

function stopLocalLevelMonitoring(): void {
  if (levelTimer) clearInterval(levelTimer);
  levelTimer = null;
  levelSource?.disconnect();
  levelAnalyser?.disconnect();
  levelSource = null;
  levelAnalyser = null;
  if (levelContext) void levelContext.close().catch(() => undefined);
  levelContext = null;
  voiceCandidate = false;
  voiceCandidateSamples = 0;
}

function applyTransmissionState(): void {
  const enabled = isTransmissionEnabled();
  for (const track of localStream?.getAudioTracks() ?? []) track.enabled = enabled;
  const state = useVoiceStore.getState();
  if (!enabled && state.speaking) useVoiceStore.setState({ speaking: false });
}

function isTransmissionEnabled(): boolean {
  const state = useVoiceStore.getState();
  return !state.muted && (state.mode === 'voice-activity' || state.pushToTalkActive);
}

function updateSelfProjection(): void {
  const state = useVoiceStore.getState();
  if (!state.self) return;
  const self = { ...state.self, muted: state.muted, speaking: state.muted ? false : state.speaking };
  const participants = state.participants.map((participant) => (
    participant.participantId === self.participantId ? self : participant
  ));
  useVoiceStore.setState({
    self,
    participants,
    ...(state.channelId ? {
      participantsByChannel: { ...state.participantsByChannel, [state.channelId]: participants },
    } : {}),
  });
}

function publishLocalVoiceState(): void {
  const state = useVoiceStore.getState();
  if (state.status !== 'connected' || !state.channelId || !listeners?.socket.connected) return;
  const speaking = state.muted ? false : state.speaking;
  const serialized = `${state.muted}:${speaking}`;
  if (serialized === lastPublishedVoiceState) return;
  lastPublishedVoiceState = serialized;
  listeners.socket.emit('voice:state', { channelId: state.channelId, muted: state.muted, speaking });
}

function startConnectionStats(generation: number): void {
  if (statsTimer) clearInterval(statsTimer);
  statsTimer = setInterval(() => void measureConnectionQuality(generation), 3_000);
}

async function measureConnectionQuality(generation: number): Promise<void> {
  if (statsRunning || generation !== callGeneration) return;
  statsRunning = true;
  try {
    // Direct calls have a connection per peer; calls through the media server, one per direction.
    const connections = callMedia === 'sfu'
      ? (sfu ? [{ state: () => sfu!.connectionStates().find((state) => state !== 'connected') ?? 'connected', stats: async () => (await sfu!.stats()) }] : [])
      : [...peers.values()].map((peer) => ({ state: () => peer.connectionState as string, stats: async () => [await peer.getStats()] }));
    if (connections.length === 0) {
      useVoiceStore.setState({ quality: callMedia === 'sfu' ? 'connecting' : 'good' });
      return;
    }
    let worst: VoiceConnectionQuality = 'good';
    for (const connection of connections) {
      const state = connection.state();
      if (state === 'failed' || state === 'disconnected') {
        worst = 'poor';
        break;
      }
      if (state !== 'connected') worst = worseQuality(worst, 'connecting');
      for (const report of await connection.stats()) report.forEach((raw) => {
        const stat = raw as unknown as Record<string, unknown>;
        if (stat.type === 'inbound-rtp' && (stat.kind === 'audio' || stat.mediaType === 'audio')) {
          const received = numberStat(stat.packetsReceived);
          const lost = Math.max(0, numberStat(stat.packetsLost));
          const total = received + lost;
          const loss = total > 0 ? lost / total : 0;
          if (loss >= 0.08) worst = 'poor';
          else if (loss >= 0.03) worst = worseQuality(worst, 'fair');
        }
        if (stat.type === 'candidate-pair' && stat.state === 'succeeded') {
          const roundTrip = numberStat(stat.currentRoundTripTime);
          if (roundTrip >= 0.8) worst = 'poor';
          else if (roundTrip >= 0.35) worst = worseQuality(worst, 'fair');
        }
      });
    }
    if (generation === callGeneration) useVoiceStore.setState({ quality: worst });
  } catch {
    if (generation === callGeneration) useVoiceStore.setState({ quality: 'fair' });
  } finally {
    statsRunning = false;
  }
}

function worseQuality(left: VoiceConnectionQuality, right: VoiceConnectionQuality): VoiceConnectionQuality {
  const rank: Record<VoiceConnectionQuality, number> = { good: 0, connecting: 1, fair: 2, poor: 3 };
  return rank[left] >= rank[right] ? left : right;
}

function numberStat(value: unknown): number {
  return typeof value === 'number' && Number.isFinite(value) ? value : 0;
}

function removePeer(participantId: string): void {
  ignoredOffers.delete(participantId);
  const peer = peers.get(participantId);
  if (peer) {
    peer.onicecandidate = null;
    peer.ontrack = null;
    peer.onconnectionstatechange = null;
    peer.oniceconnectionstatechange = null;
    peer.close();
  }
  peers.delete(participantId);
  peerQueues.delete(participantId);
  peerQueueDepths.delete(participantId);
  outboundQueues.delete(participantId);
  outboundQueueDepths.delete(participantId);
  outboundSequences.delete(participantId);
  incomingSequences.remove(participantId);
  pendingIce.delete(participantId);
  if (remoteStreams.delete(participantId)) bumpRemoteStreamRevision();
}

/** A call sound, on the speaker chosen for the call. */
function cue(name: VoiceCue): void {
  playVoiceCue(name, useVoiceStore.getState().selectedOutputId);
}

function bumpRemoteStreamRevision(): void {
  useVoiceStore.setState((state) => ({ remoteStreamRevision: state.remoteStreamRevision + 1 }));
}

function teardownVoiceRuntime(notifyServer: boolean): void {
  callGeneration += 1;
  inputSwitchGeneration += 1;
  const socket = listeners?.socket;
  const channelId = serverJoinedChannelId;
  const current = useVoiceStore.getState();
  detachVoiceListeners();
  if (notifyServer && channelId && socket?.connected) socket.emit('voice:leave', { channelId });
  serverJoinedChannelId = null;
  directoryPromise = null;
  sfu?.close();
  sfu = null;
  frameKeys?.close();
  frameKeys = null;
  callMedia = 'p2p';
  callKeys.clear();
  pendingKeyMessages.length = 0;
  ignoredOffers.clear();
  runtimeIceServers = [];
  incomingSequences.clear();
  outboundSequences.clear();
  outboundQueues.clear();
  outboundQueueDepths.clear();
  lastPublishedVoiceState = '';
  lastSpeakingTransitionAt = 0;
  stopLocalLevelMonitoring();
  if (statsTimer) clearInterval(statsTimer);
  statsTimer = null;
  statsRunning = false;
  for (const participantId of peers.keys()) removePeer(participantId);
  peerQueues.clear();
  peerQueueDepths.clear();
  pendingIce.clear();
  if (remoteStreams.size > 0) {
    remoteStreams.clear();
    bumpRemoteStreamRevision();
  }
  stopStream(localStream);
  localStream = null;
  const participantsByChannel = { ...current.participantsByChannel };
  if (current.channelId && current.self) {
    participantsByChannel[current.channelId] = (participantsByChannel[current.channelId] || current.participants)
      .filter((participant) => participant.participantId !== current.self?.participantId);
  }
  useVoiceStore.setState({ ...idleProjection, participantsByChannel });
}

function stopStream(stream: MediaStream | null): void {
  for (const track of stream?.getTracks() ?? []) track.stop();
}

function noteVoiceError(message: string): void {
  if (useVoiceStore.getState().status === 'connected') useVoiceStore.setState({ error: message });
}

function isParticipantLeft(
  value: unknown,
  channelId: string,
): value is { channelId: string; participantId: string } {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const candidate = value as Record<string, unknown>;
  return Object.keys(candidate).length === 2
    && candidate.channelId === channelId
    && typeof candidate.participantId === 'string'
    && PARTICIPANT_ID.test(candidate.participantId);
}

function isSuccessfulAcknowledgement(value: unknown): boolean {
  return Boolean(value && typeof value === 'object' && !Array.isArray(value)
    && (value as Record<string, unknown>).ok === true);
}

async function emitAcknowledged(socket: Socket, event: string, payload: unknown): Promise<unknown> {
  return new Promise((resolve, reject) => {
    let settled = false;
    const timer = window.setTimeout(() => {
      if (settled) return;
      settled = true;
      reject(new Error(t('通話サーバーの応答がタイムアウトしました')));
    }, SIGNAL_ACK_TIMEOUT_MS);
    socket.emit(event, payload, (result: unknown) => {
      if (settled) return;
      settled = true;
      window.clearTimeout(timer);
      resolve(result);
    });
  });
}

async function waitForSocketConnection(socket: Socket): Promise<void> {
  if (socket.connected) return;
  await new Promise<void>((resolve, reject) => {
    const timer = window.setTimeout(() => finish(new Error(t('リアルタイム接続がタイムアウトしました'))), SIGNAL_ACK_TIMEOUT_MS);
    const onConnect = () => finish();
    const onError = () => finish(new Error(t('リアルタイム接続を確立できませんでした')));
    const finish = (error?: Error) => {
      window.clearTimeout(timer);
      socket.off('connect', onConnect);
      socket.off('connect_error', onError);
      if (error) reject(error);
      else resolve();
    };
    socket.on('connect', onConnect);
    socket.on('connect_error', onError);
    socket.connect();
  });
}

function joinErrorMessage(error: string | undefined): string {
  if (error === 'DEVICE_REQUIRED') return t('この端末を登録してから通話に参加してください');
  if (error === 'FORBIDDEN') return t('このチャンネルの通話に参加する権限がありません');
  if (error === 'VOICE_CHANNEL_FULL') return t('この通話は参加上限（8人）に達しています');
  return t('通話に参加できませんでした');
}

function voiceErrorMessage(error: unknown): string {
  if (error instanceof VoiceUnsupportedError) {
    return t('このブラウザーでは通話を安全に行えないため、参加できません。ブラウザーかアプリを最新にしてお試しください');
  }
  if (error instanceof DOMException) {
    if (error.name === 'NotAllowedError' || error.name === 'SecurityError') return t('マイクの使用が許可されていません');
    if (error.name === 'NotFoundError') return t('利用できるマイクが見つかりません');
    if (error.name === 'NotReadableError') return t('マイクをほかのアプリが使用しているため開始できません');
  }
  return t('音声通話を開始できませんでした。もう一度お試しください');
}
