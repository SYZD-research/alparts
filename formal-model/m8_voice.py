"""M8: voice calls - room grants, call registries and the SFU (2026-10-09).

Written from the implementation at commit ce09b19:

  M8a  room grants, the P2P call registry, the SFU socket sessions and the
       voice presence watch, under every interleaving of their await points
       with authorization revocation and disconnect
       (websocket/voice.handler.ts, websocket/room-membership.ts, the
       revocation routes). Explicit-state search.
  M8b  the SFU coordinator (voice/*.ts) run as real code against a scripted
       stand-in for mediasoup (conformance/voice-sfu-harness.mts): every
       interleaving of joins, leaves, transports, producers and consumers.
  M8k  the frame keys of SFU calls (client services/voice-frame-keys.ts) run
       as real code for three clients under a server that chooses every
       delivery, repetition and notification order
       (conformance/voice-keys-harness.mts). Since 2026-10-26 also: B's frame
       worker installing keys in the server's time (several key messages
       handled at once), C signing key messages of its own, and one relay
       the server fails (KT, KW). Since 2026-11-30 also: frame keys are
       wrapped to the key each participant shows for the call, signed by its
       device, and the server showing a key of its own in a participant's
       place (KC).
  M8c  who can obtain call audio: P2P (signed SDP, DTLS-SRTP between the
       endpoints, TURN relays ciphertext) versus the SFU (DTLS ends at the
       server; frames are encrypted end to end above it).

Updated 2026-10-09 for SFU calls: the SFU session belongs to the socket's
call participant (VP7), speaker and listener limits are configuration (the
harness uses four), and every frame is encrypted by the sender (M8k, M8c).
Updated 2026-10-26: a revocation can take CONNECT_VOICE alone (the member
still sees the channel); the routes then leave the channel's rooms for the
key recipients who stopped being so (lostCallUserIds, 31aeda9), VP8.
Updated 2026-11-30 for voice key protocol 2 (ADR 0016): a frame key is no
longer wrapped to an RSA key of the recipient's device bundle but, with
HPKE, to an X25519 key the recipient makes for the call and its device
signs (M8k KC, M8c VE2-later).
The real-media check is conformance/voice-sfu-e2e.mts (mediasoup, Chromium).

Common assumptions: one Node.js process, so a synchronous run between two
awaits is atomic; Socket.IO's in-memory adapter emits 'leave-room'
synchronously from socket.leave / socketsLeave / disconnect; PostgreSQL
advisory locks: a shared holder excludes the exclusive one. New shared
requests are granted whenever no exclusive lock is held, which allows more
interleavings than PostgreSQL's FIFO queue (safety carries over).
"""
from __future__ import annotations

import json
from collections import deque
from dataclasses import dataclass
from typing import NamedTuple

from common import record
from harness import HarnessError, run_harness

CH = ('C1', 'C2')


# ---------------------------------------------------------------------------
# M8a: room grants, P2P registry, SFU sessions and presence watch
# ---------------------------------------------------------------------------

class S(NamedTuple):
    auth: frozenset         # committed: channels the user may see and join (VIEW + CONNECT_VOICE)
    rooms: frozenset        # Socket.IO rooms of the user's socket: ('ch', c) | ('pr', c)
    connected: bool
    reg: tuple | None       # VoiceParticipantRegistry entry of the socket: (channel, participantId)
    sfu: tuple | None       # attachVoiceSfuEvents `sessions` entry of the socket: (channel, participantId)
    coord: frozenset        # VoiceCoordinator sessions: (participantId, channel)
    lock: int               # workspace advisory lock: n shared holders, -1 exclusive
    threads: tuple          # in-flight handlers: (kind, channel, pc, a, b)
    started: int            # socket events sent so far
    revs: tuple             # per channel: 0 none, 1 exclusive held, 2 committed (rooms not yet left), 3 rooms left
    disc: bool
    pid: int                # next participant id
    acked: frozenset        # SFU participants whose join was acknowledged
    leaked: frozenset       # ghost: channels whose presence was sent after their rooms were left
    watched: bool
    foreign: bool = False   # ghost: an SFU session was acknowledged for another than the socket's call participant


@dataclass(frozen=True)
class Variant:
    max_ops: int = 3
    ops: tuple = ('J1', 'J2', 'S1', 'S2', 'L1', 'SL1', 'CL1', 'W')
    lock: bool = True                 # CONTROL: False checks authorization without the workspace lock
    p2p_postcondition: bool = True    # CONTROL: False registers a P2P participant without rechecking the room
    sfu_listener: bool = True         # CONTROL: False drops the SFU 'leave-room' listener
    watch_room_filter: bool = True    # CONTROL: False lists every checked channel (before the 2026-10-09 fix)
    sfu_requires_call: bool = True    # CONTROL: False gives SFU sessions of their own (before the SFU media signaling)
    revoke: tuple = CH                # channels whose access is revoked once during the run
    connect_only: tuple = ('C1',)     # revocations that take CONNECT_VOICE alone (the user still sees the channel)
    call_loss_leaves_rooms: bool = True  # CONTROL: False leaves the rooms only on loss of visibility (e12058e..31aeda9)


def m8a_initial() -> S:
    return S(frozenset(CH), frozenset(), True, None, None, frozenset(), 0, (), 0, (0, 0), False, 0,
             frozenset(), frozenset(), False)


def _release(s: S) -> S:
    """attachVoiceSfuEvents release(): drop the socket session, leave the coordinator."""
    if s.sfu is None:
        return s
    pid = s.sfu[1]
    return s._replace(sfu=None, coord=frozenset(e for e in s.coord if e[0] != pid))


def _leave_room(s: S, room: tuple, v: Variant) -> S:
    """socket.leave / socketsLeave: the adapter emits 'leave-room' synchronously."""
    if room not in s.rooms:
        return s
    s = s._replace(rooms=s.rooms - {room})
    if room[0] == 'ch':
        if s.reg is not None and s.reg[0] == room[1]:          # VoiceSignalingHub.removeIfChannelRoomLeft
            s = s._replace(reg=None)
        if v.sfu_listener and s.sfu is not None and s.sfu[0] == room[1]:   # SFU leave-room listener
            s = _release(s)
    return s


def _set_thread(s: S, i: int, thread) -> S:
    threads = list(s.threads)
    if thread is None:
        del threads[i]
    else:
        threads[i] = thread
    return s._replace(threads=tuple(threads))


def _can_share(s: S, v: Variant) -> bool:
    return not v.lock or s.lock >= 0


def _take_share(s: S, v: Variant) -> S:
    return s._replace(lock=s.lock + 1) if v.lock else s


def _drop_share(s: S, v: Variant) -> S:
    return s._replace(lock=s.lock - 1) if v.lock else s


def _sfu_fail(s: S, c: str, pid: int) -> S:
    """catch block of voice:sfu:join."""
    if s.sfu == (c, pid):
        return _release(s)
    return s._replace(coord=frozenset(e for e in s.coord if e[0] != pid))


def _step(s: S, i: int, v: Variant):
    """One run of a handler between two awaits. Threads: (kind, channel, pc, a, b)."""
    kind, c, pc, a, b = s.threads[i]
    if kind == 'J':                                  # voice:join (P2P), a = result/previous entry, b = read
        # In a call through the media server the handler first checks the call key's signature
        # (one await that reads the device row and changes nothing modelled here, before pc 0):
        # the same as the request starting later, which every interleaving already covers.
        if pc == 0:                                  # authorizeSocketChannel (no lock)
            if c not in s.auth:
                return 'join preflight denied', _set_thread(s, i, None)
            return 'join preflight ok', _set_thread(s, i, (kind, c, 1, a, b))
        if pc == 1:
            if not _can_share(s, v):
                return None
            return 'join takes shared lock', _set_thread(_take_share(s, v), i, (kind, c, 2, a, b))
        if pc == 2:                                  # getChannelAuthorizationFromStore
            return 'join reads access', _set_thread(s, i, (kind, c, 3, a, c in s.auth))
        if pc == 3:                                  # check, then socket.join([channel, presence])
            if not s.connected or not b:
                return 'join denied under lock', _set_thread(s, i, (kind, c, 5, False, b))
            s = s._replace(rooms=s.rooms | {('ch', c), ('pr', c)})
            return f'join enters rooms of {c}', _set_thread(s, i, (kind, c, 4, a, b))
        if pc == 4:
            ok = s.connected and ('ch', c) in s.rooms and ('pr', c) in s.rooms
            return 'join transaction result', _set_thread(s, i, (kind, c, 5, ok, b))
        if pc == 5:
            return 'join commits', _set_thread(_drop_share(s, v), i, (kind, c, 6, a, b))
        if pc == 6:                                  # registry.join + postcondition in one turn
            if not a:
                return 'join answers FORBIDDEN', _set_thread(s, i, None)
            current = s.reg
            if current is not None and current[0] == c:
                previous, joined = None, False
            else:
                previous, joined = current, True
                s = s._replace(reg=(c, s.pid), pid=s.pid + 1)
            if v.p2p_postcondition and (not s.connected or ('ch', c) not in s.rooms):
                s = s._replace(reg=previous)         # rollbackJoin
                return 'join rolled back (room gone)', _set_thread(s, i, None)
            if previous is not None and joined:
                return f'join registers in {c}, leaves {previous[0]}', _set_thread(s, i, (kind, c, 7, previous, b))
            return f'join registers in {c}', _set_thread(s, i, None)
        if pc == 7:
            s = _leave_room(s, ('ch', a[0]), v)
            return f'join leaves previous room {a[0]}', _set_thread(s, i, None)
    if kind == 'S':                                  # voice:sfu:join, a = participant id, b = read/result
        pid = a
        if pc == 1:
            if c not in s.auth:
                return 'sfu preflight denied', _set_thread(s, i, (kind, c, 7, a, False))
            return 'sfu preflight ok', _set_thread(s, i, (kind, c, 2, a, b))
        if pc == 2:
            if not _can_share(s, v):
                return None
            return 'sfu takes shared lock', _set_thread(_take_share(s, v), i, (kind, c, 3, a, b))
        if pc == 3:
            return 'sfu reads access', _set_thread(s, i, (kind, c, 4, a, c in s.auth))
        if pc == 4:
            if not s.connected or not b:
                return 'sfu denied under lock', _set_thread(s, i, (kind, c, 6, a, False))
            s = s._replace(rooms=s.rooms | {('ch', c)})
            return f'sfu enters room of {c}', _set_thread(s, i, (kind, c, 5, a, b))
        if pc == 5:
            ok = s.connected and ('ch', c) in s.rooms
            return 'sfu transaction result', _set_thread(s, i, (kind, c, 6, a, ok))
        if pc == 6:
            return 'sfu commits', _set_thread(_drop_share(s, v), i, (kind, c, 7, a, b))
        if pc == 7:
            if not b or s.sfu != (c, pid):
                return 'sfu join FORBIDDEN', _set_thread(_sfu_fail(s, c, pid), i, None)
            s = s._replace(coord=s.coord | {(pid, c)})          # joinParticipant, synchronous part
            return f'sfu coordinator session p{pid}', _set_thread(s, i, (kind, c, 8, a, b))
        if pc == 8:                                  # router ready; joinParticipant continuation
            if (pid, c) not in s.coord:
                return 'sfu join cancelled', _set_thread(_sfu_fail(s, c, pid), i, None)
            return 'sfu router ready', _set_thread(s, i, (kind, c, 9, a, b))
        if pc == 9:                                  # current(): still the call participant, in the room
            if not s.connected or s.sfu != (c, pid) or ('ch', c) not in s.rooms \
                    or (v.sfu_requires_call and s.reg != (c, pid)):
                return 'sfu join FORBIDDEN after router', _set_thread(_sfu_fail(s, c, pid), i, None)
            s = s._replace(acked=s.acked | {pid}, foreign=s.foreign or s.reg != (c, pid))
            return f'sfu join acknowledged (p{pid})', _set_thread(s, i, None)
    if kind == 'W':                                  # voice:watch [C1, C2], a = index, b = (listed, read/result)
        listed, r = b
        if pc == 1:
            if a == len(CH):
                return 'watch replies', _watch_reply(_set_thread(s, i, None), listed, v)
            if not s.connected:
                return 'watch stops (disconnected)', _set_thread(s, i, None)
            if CH[a] not in s.auth:
                return f'watch preflight denies {CH[a]}', _set_thread(s, i, (kind, c, 1, a + 1, b))
            return f'watch preflight ok {CH[a]}', _set_thread(s, i, (kind, c, 2, a, b))
        if pc == 2:
            if not _can_share(s, v):
                return None
            return 'watch takes shared lock', _set_thread(_take_share(s, v), i, (kind, c, 3, a, b))
        if pc == 3:
            return f'watch reads access to {CH[a]}', _set_thread(s, i, (kind, c, 4, a, (listed, CH[a] in s.auth)))
        if pc == 4:
            if not s.connected or not r:
                return f'watch denies {CH[a]} under lock', _set_thread(s, i, (kind, c, 6, a, (listed, False)))
            s = s._replace(rooms=s.rooms | {('pr', CH[a])})
            return f'watch enters presence room of {CH[a]}', _set_thread(s, i, (kind, c, 5, a, b))
        if pc == 5:
            ok = s.connected and ('pr', CH[a]) in s.rooms
            return 'watch transaction result', _set_thread(s, i, (kind, c, 6, a, (listed, ok)))
        if pc == 6:
            listed = listed + ((CH[a],) if r else ())
            return 'watch commits', _set_thread(_drop_share(s, v), i, (kind, c, 1, a + 1, (listed, None)))
    raise AssertionError((kind, pc))


def _watch_reply(s: S, channels: tuple, v: Variant) -> S:
    if not s.connected:
        return s
    sent = [c for c in channels if not v.watch_room_filter or ('pr', c) in s.rooms]
    leaked = {c for c in sent if s.revs[CH.index(c)] == 3}
    return s._replace(leaked=s.leaked | leaked) if leaked else s


def m8a_successors(s: S, v: Variant):
    out = []
    for i in range(len(s.threads)):
        step = _step(s, i, v)
        if step is not None:
            out.append(step)
    if s.connected and s.started < v.max_ops:
        for op in v.ops:
            c = CH[int(op[-1]) - 1] if op[-1].isdigit() else None
            t = s._replace(started=s.started + 1)
            if op.startswith('J'):
                out.append((f'event voice:join {c}', t._replace(threads=t.threads + (('J', c, 0, None, None),))))
            elif op.startswith('S') and not op.startswith('SL'):
                if t.sfu is not None:
                    continue                       # ALREADY_JOINED, nothing changes
                if v.sfu_requires_call:
                    if t.reg is None or t.reg[0] != c:
                        continue                   # FORBIDDEN: not a participant of this call
                    pid = t.reg[1]                 # the call participant's own id
                else:
                    pid = t.pid
                    t = t._replace(pid=t.pid + 1)
                t = t._replace(sfu=(c, pid))
                out.append((f'event voice:sfu:join {c} (p{pid})',
                            t._replace(threads=t.threads + (('S', c, 1, pid, None),))))
            elif op.startswith('L'):
                if t.reg is None or t.reg[0] != c:
                    continue
                t = _leave_room(t._replace(reg=None), ('ch', c), v)
                out.append((f'event voice:leave {c}', t))
            elif op.startswith('SL'):
                if t.sfu is None or t.sfu[0] != c:
                    continue
                out.append((f'event voice:sfu:leave {c}', _release(t)))
            elif op.startswith('CL'):
                out.append((f'event channel:leave {c}', _leave_room(t, ('ch', c), v)))
            elif op == 'W' and not s.watched:
                out.append(('event voice:watch [C1, C2]',
                            t._replace(watched=True, threads=t.threads + (('W', None, 1, 0, ((), None)),))))
    for k, c in enumerate(CH):
        if c not in v.revoke:
            continue
        r = s.revs[k]
        revs = list(s.revs)
        if r == 0 and (not v.lock or s.lock == 0):
            revs[k] = 1
            what = ' (CONNECT_VOICE only)' if c in v.connect_only else ''
            out.append((f'revoke {c}{what}: exclusive lock', s._replace(revs=tuple(revs), lock=-1 if v.lock else 0)))
        elif r == 1:
            revs[k] = 2
            out.append((f'revoke {c}: commit', s._replace(revs=tuple(revs), auth=s.auth - {c}, lock=0)))
        elif r == 2:
            revs[k] = 3
            if c in v.connect_only and not v.call_loss_leaves_rooms:
                out.append((f'revoke {c}: CONNECT_VOICE only, no room effect', s._replace(revs=tuple(revs))))
                continue
            t = _leave_room(s._replace(revs=tuple(revs)), ('pr', c), v)
            out.append((f'revoke {c}: leaveUserChannelRooms', _leave_room(t, ('ch', c), v)))
    if s.connected and not s.disc:
        t = s
        for room in sorted(s.rooms):
            t = _leave_room(t, room, v)
        t = _release(t._replace(connected=False, disc=True))
        out.append(('disconnect', t))
    return out


def m8a_violations(s: S, v: Variant):
    out = []
    if s.reg is not None and (not s.connected or ('ch', s.reg[0]) not in s.rooms):
        out.append(('VP1', f'P2P participant in {s.reg[0]} without being in its room'))
    for room in s.rooms:
        c = room[1]
        if not s.connected:
            out.append(('VP2', f'disconnected socket still in {room}'))
        elif c not in s.auth and s.revs[CH.index(c)] != 2:
            out.append(('VP2', f'socket in {room} after its access was revoked and its rooms were left'))
    if s.sfu is not None and s.sfu[1] in s.acked and (('ch', s.sfu[0]) not in s.rooms or (s.sfu[1], s.sfu[0]) not in s.coord):
        out.append(('VP3', f'acknowledged SFU session p{s.sfu[1]} without room or coordinator session'))
    inflight = {t[3] for t in s.threads if t[0] == 'S'}
    for pid, c in s.coord:
        if (s.sfu is None or s.sfu[1] != pid) and pid not in inflight:
            out.append(('VP3', f'coordinator keeps p{pid} in {c} with no socket session'))
    if s.leaked:
        out.append(('VP4', f'voice:watch reply lists participants of {sorted(s.leaked)} after the socket left its rooms'))
    if s.foreign:
        out.append(('VP7', 'an SFU session was acknowledged for a socket that is not that call\'s participant'))
    for k, c in enumerate(CH):
        if s.revs[k] == 3 and not any(t[1] == c or t[0] == 'W' for t in s.threads):
            if s.reg is not None and s.reg[0] == c or s.sfu is not None and s.sfu[0] == c \
                    or any(e[1] == c for e in s.coord) or any(r[1] == c for r in s.rooms):
                out.append(('VP6', f'call state for {c} remains after revocation and every handler finished'))
    return out


def bfs(initial, successors, violations, stop=frozenset()):
    states = {initial: None}
    order = [initial]
    found = {}
    queue = deque([initial])
    transitions = 0
    while queue:
        s = queue.popleft()
        hits = violations(s)
        for prop, message in hits:
            found.setdefault(prop, (s, message))
        if stop and stop <= found.keys():
            break
        if any(prop in stop for prop, _ in hits):
            continue
        for label, nxt in successors(s):
            transitions += 1
            if nxt not in states:
                states[nxt] = (s, label)
                order.append(nxt)
                queue.append(nxt)
    return states, found, transitions


def trace(states, s) -> list[str]:
    steps = []
    while states[s] is not None:
        s, label = states[s]
        steps.append(label)
    return list(reversed(steps))


def run_m8a() -> None:
    impl = Variant()
    states, found, transitions = bfs(m8a_initial(), lambda s: m8a_successors(s, impl),
                                     lambda s: m8a_violations(s, impl))
    print(f'  M8a implementation: {len(states):,} states, {transitions:,} transitions '
          f'(user socket, {impl.max_ops} events from {", ".join(impl.ops)}, both channels revoked, disconnect)')

    def holds(check_id, title, prop, found=found, states=states):
        hit = found.get(prop)
        record('M8', check_id, title, 'HOLDS', hit is not None,
               witness=(trace(states, hit[0]) + ['=> ' + hit[1]]) if hit else [])

    holds('VP1', 'a P2P call participant is always in the call room of its channel', 'VP1')
    holds('VP2', 'the socket is in a call or presence room only while it may join the channel '
                 '(or until the revocation\'s room removal runs)', 'VP2')
    holds('VP3', 'every SFU coordinator session belongs to the socket\'s current SFU session or to a join still '
                 'in progress; an acknowledged one is in the call room', 'VP3')
    holds('VP4', 'a voice:watch reply never lists the participants of a channel whose rooms the socket already '
                 'left on revocation', 'VP4')
    holds('VP6', 'after revocation and once its handlers finish, no call state of the channel remains', 'VP6')
    holds('VP7', 'an SFU session is acknowledged only for the socket\'s participant of that call, under its id', 'VP7')
    vp8 = {prop: hit for prop, hit in found.items() if prop in ('VP2', 'VP6') and 'C1' in hit[1]}
    record('M8', 'VP8', 'losing CONNECT_VOICE alone (C1, still visible) ends the call, the SFU session and the presence '
                        'watch as losing the channel does (C2)', 'HOLDS', bool(vp8),
           witness=[line for prop, hit in vp8.items() for line in trace(states, hit[0]) + ['=> ' + hit[1]]])

    def control(check_id, title, prop, variant):
        st, fd, _ = bfs(m8a_initial(), lambda s: m8a_successors(s, variant), lambda s: m8a_violations(s, variant),
                        stop=frozenset({prop}))
        hit = fd.get(prop)
        record('M8', check_id, title, 'CONTROL', hit is not None,
               witness=(trace(st, hit[0]) + ['=> ' + hit[1]]) if hit else [])

    control('VP4-ctl', 'before the fix: a watch reply listed a channel revoked while later channels were checked',
            'VP4', Variant(watch_room_filter=False, revoke=('C1', 'C2')))
    control('VP2-ctl', 'checking authorization without the workspace lock lets a join enter a room after the '
                       'revocation left it', 'VP2', Variant(lock=False, revoke=('C1',)))
    control('VP1-ctl', 'registering a P2P participant without rechecking the room keeps a participant after '
                       'revocation', 'VP1', Variant(p2p_postcondition=False, revoke=('C1',)))
    control('VP6-ctl', 'without the SFU leave-room listener the SFU session outlives the revocation', 'VP6',
            Variant(sfu_listener=False, revoke=('C1',)))
    control('VP7-ctl', 'SFU sessions of their own (before media signaling) are granted to sockets outside the call',
            'VP7', Variant(sfu_requires_call=False, revoke=('C1',)))
    control('VP8-ctl', 'between e12058e and 31aeda9: a member who lost CONNECT_VOICE but still saw the channel stayed '
                       'in its call and presence rooms', 'VP2', Variant(call_loss_leaves_rooms=False, revoke=('C1',)))


# ---------------------------------------------------------------------------
# M8b: the SFU coordinator, real code against a scripted mediasoup
# ---------------------------------------------------------------------------

ALL_OPS = ['join', 'leave', 'transport', 'connect', 'produce', 'consume', 'resume', 'closeProducer', 'close']
M8B_RUNS = [
    ('one channel', dict(maxOps=6, maxJoins=2, channels=['X'], ops=['join', 'leave', 'transport', 'produce', 'consume', 'resume'])),
    ('one channel, failing requests', dict(maxOps=5, maxJoins=2, channels=['X'], failures=True,
                                            ops=['join', 'leave', 'transport', 'produce', 'consume'])),
    ('two channels', dict(maxOps=5, maxJoins=2, channels=['X', 'Y'], ops=['join', 'leave', 'transport', 'produce', 'consume'])),
    ('speaker and listener', dict(maxOps=4, maxJoins=3, channels=['X'], scenario='speaker-listener', ops=ALL_OPS)),
    ('speaker and listener, failing requests', dict(maxOps=3, maxJoins=3, channels=['X'], scenario='speaker-listener',
                                                    failures=True, ops=ALL_OPS)),
    ('listener in another channel', dict(maxOps=4, maxJoins=3, channels=['X', 'Y'], scenario='two-channels', ops=ALL_OPS)),
    ('five speakers', dict(maxOps=5, maxJoins=5, channels=['X'], scenario='five-speakers', ops=['produce'])),
]
M8B_CONTROLS = [
    ('I3-ctl', 'without closing transports on leave, a departed participant keeps a transport', 'I3',
     'leave-keeps-transports', 'one channel'),
    ('I6-ctl', 'without closing the router of an emptied channel, the router stays open', 'I6',
     'empty-channel-keeps-router', 'one channel'),
    ('I3c-ctl', 'creating consumers without the reservation and recheck leaves a consumer unregistered', 'I3',
     'consumer-without-recheck', 'speaker and listener'),
    ('I4-ctl', 'producers created without the pending reservation exceed the speaker limit', 'I4',
     'producer-without-reservation', 'five speakers'),
]
M8B_PROPERTIES = [
    ('I1', 'media flows only between a producer and a consumer of the same channel and router'),
    ('I2', 'media flows only to and from participants whose session is current'),
    ('I3', 'every open transport, producer and consumer is registered and belongs to a current session (no leak)'),
    ('I4', 'at most the configured producers per channel and consumers per participant (four in the harness)'),
    ('I5', 'a session never keeps a closed router; a channel has at most one open router'),
    ('I6', 'once nothing is pending, no router stays open for a channel without participants'),
    ('I7', 'after close() every object is closed, in Node and in the worker'),
    ('J1', 'a join that succeeds leaves its session on a live router'),
]


def run_m8b() -> None:
    base = dict(workers=1, failures=False)
    by_run = {}
    try:
        for name, options in M8B_RUNS:
            out = run_harness('voice-sfu-harness.mts', {**base, **options})
            if not isinstance(out, dict) or not out.get('complete') or out.get('states', 0) < 10:
                raise HarnessError(f'SFU harness did not finish {name}: {str(out)[:200]}')
            by_run[name] = out
            print(f'  M8b {name}: {out["states"]:,} states, {out["executions"]:,} executions of the real coordinator')
        controls = {}
        for check_id, _, prop, mutation, run_name in M8B_CONTROLS:
            options = dict(next(o for n, o in M8B_RUNS if n == run_name))
            controls[check_id] = run_harness('voice-sfu-harness.mts', {**base, **options, 'mutation': mutation,
                                                                      'stop': [prop]})
    except HarnessError as error:
        for prop, title in M8B_PROPERTIES:
            record('M8', prop, title, 'HOLDS', False, str(error), incomplete=True)
        return
    for prop, title in M8B_PROPERTIES:
        hits = [(name, v) for name, out in by_run.items() for v in out['violations'] if v['property'] == prop]
        witness = [f'[{hits[0][0]}]'] + hits[0][1]['trace'] + ['=> ' + hits[0][1]['message']] if hits else []
        record('M8', prop, title, 'HOLDS', bool(hits), witness=witness)
    for check_id, title, prop, _, _ in M8B_CONTROLS:
        hit = next((v for v in controls[check_id].get('violations', []) if v['property'] == prop), None)
        record('M8', check_id, title, 'CONTROL', hit is not None,
               witness=(hit['trace'] + ['=> ' + hit['message']]) if hit else [])


# ---------------------------------------------------------------------------
# M8k: frame keys of SFU calls, real code under a malicious server
# ---------------------------------------------------------------------------

M8K_WORKERS = 4
M8K_RUNS = [
    ('C joins', dict(scenario='join')),
    ('C joins, every key message delivered up to twice', dict(scenario='join', duplicates=True)),
    ('C joins and leaves', dict(scenario='join-leave')),
    # 2026-10-26: B's frame worker installs keys in the server's time, so B handles several key messages at once.
    ('C joins, B installs keys in its own time', dict(scenario='join', installSteps=True)),
    ('C joins and leaves, B installs C\'s keys in its own time', dict(scenario='join-leave', installSteps='c')),
    # C also signs key messages of its own (new key ids, then its first one again).
    ('C joins and signs keys of its own', dict(scenario='join', insider=True)),
    # The server fails to relay one key message; its sender sends a new key again.
    ('C joins, one relay fails', dict(scenario='join', failAck=True)),
    # 2026-11-30: the server tells A that C joined with a call key of the server's own making.
    ('C joins, the server shows A a call key of its own as C\'s', dict(scenario='join', substituteCallKey=True)),
]
M8K_PROPERTIES = [
    ('KJ', 'a participant who joins receives only keys made after the others knew it joined (no earlier audio)'),
    ('KL', 'once a participant knows someone left, it sends that one no key and never sends under a key that one '
           'received (no later audio)'),
    ('KR', 'a key is accepted at most once, never after a newer one of its sender, and only as its maker\'s key'),
    ('KH', 'once the server delivered everything, the participants hold each other\'s current keys, and none that '
           'a former participant received'),
    ('KT', 'a delivered key message waits only for its own install or an earlier message of its sender, never for '
           'the receiver\'s own rotation'),
    ('KW', 'once a participant\'s key messages settled, its frame worker holds exactly the keys it keeps for each '
           'current sender, and none of a sender it forgot'),
    ('KC', 'a frame key is wrapped only to the call key that the recipient\'s device signed for its participant id '
           'in this call'),
]
M8K_CONTROLS = [
    ('KL-ctl', 'before the fix: a key that reached someone who left while it was signed was still sent and used',
     'KL', 'pre-fix-rotation', 'C joins and leaves'),
    ('KJ-ctl', 'giving a newcomer the key in use lets it read audio from before it joined', 'KJ',
     'join-sends-current-key', 'C joins'),
    ('KR-ctl', 'without the sequence and key id checks a repeated key message is accepted again', 'KR',
     'receive-without-replay-check', 'C joins, every key message delivered up to twice'),
    ('KT-ctl', '0eda053..a75ca5c: key messages waited behind the receiver\'s own rotation, which waits for the server',
     'KT', 'shared-receive-queue', 'C joins'),
    ('KW-ctl', 'before a75ca5c: the key of a sender who left while it was installed stayed in the frame worker', 'KW',
     'install-after-leave', 'C joins and leaves, B installs C\'s keys in its own time'),
    ('KR-reuse-ctl', 'before 0eda053: a key id that had left the three kept keys was accepted again (resetting its '
                     'replay window)', 'KR', 'unserialized-receive', 'C joins and signs keys of its own'),
    ('KH-retry-ctl', 'before d3319e3: a key the server failed to relay was not sent again, so a participant lacked it',
     'KH', 'no-retry', 'C joins, one relay fails'),
    ('KC-ctl', 'without the check of the signature on a call key, a key the server shows in a participant\'s place '
               'is sent the frame key', 'KC', 'no-call-key-check',
     'C joins, the server shows A a call key of its own as C\'s'),
]


def run_m8k() -> None:
    by_run = {}
    controls = {}
    try:
        for name, options in M8K_RUNS:
            out = run_harness('voice-keys-harness.mts', {**options, 'maxStates': 3_000_000, 'workers': M8K_WORKERS},
                              timeout=3600)
            if not isinstance(out, dict) or not out.get('complete') or out.get('states', 0) < 10:
                raise HarnessError(f'key harness did not finish {name}: {str(out)[:200]}')
            by_run[name] = out
            print(f'  M8k {name}: {out["states"]:,} states, {out["executions"]:,} executions of the real key manager')
        for check_id, _, prop, mutation, run_name in M8K_CONTROLS:
            options = dict(next(o for n, o in M8K_RUNS if n == run_name))
            controls[check_id] = run_harness('voice-keys-harness.mts', {**options, 'mutation': mutation, 'stop': [prop],
                                                                       'workers': M8K_WORKERS}, timeout=3600)
    except HarnessError as error:
        for prop, title in M8K_PROPERTIES:
            record('M8', prop, title, 'HOLDS', False, str(error), incomplete=True)
        return
    for prop, title in M8K_PROPERTIES:
        hits = [(name, v) for name, out in by_run.items() for v in out['violations'] if v['property'] == prop]
        witness = [f'[{hits[0][0]}]'] + hits[0][1]['trace'] + ['=> ' + hits[0][1]['message']] if hits else []
        record('M8', prop, title, 'HOLDS', bool(hits), witness=witness)
    for check_id, title, prop, _, _ in M8K_CONTROLS:
        hit = next((v for v in controls[check_id].get('violations', []) if v['property'] == prop), None)
        record('M8', check_id, title, 'CONTROL', hit is not None,
               witness=(hit['trace'] + ['=> ' + hit['message']]) if hit else [])


# ---------------------------------------------------------------------------
# M8c: who can obtain call audio
# ---------------------------------------------------------------------------

def audio_readers(mode: str, capability: str, frame_encryption: bool = True, call_keys: bool = True) -> set[str]:
    """Parties that can read A's audio to B.

    P2P: A and B run DTLS-SRTP with each other. Each accepts the peer's DTLS
    certificate only if its fingerprint is in an SDP signed by the peer's
    device key, which it looks up in the directory the server serves
    (voice.store.ts processIncomingSignal). TURN relays SRTP packets.
    SFU: DTLS-SRTP ends at the server's WebRtcTransport, so the SFU reads
    every RTP payload. Each payload is a frame encrypted by the sender's frame
    transform (voice-frame-transform.ts, SFrame) under the sender's frame key,
    which reaches each participant wrapped (HPKE) for the key that participant
    shows for the call and signed by the sender's device key; the call key is
    an X25519 key made at joining, kept in memory only, and signed by its
    participant's device key. Device keys are as the directory names them
    (voice-frame-keys.ts, voice-call-key.ts, conformance/voice-keys-harness.mts
    for M8k).
    Capabilities: 'relay' runs the SFU and relays signaling and key messages,
    'turn' operates the TURN relay, 'directory' serves a false device
    directory, 'members' tells participants that a device of its own is in
    the call, 'device-later' kept everything the server relayed of a call and
    obtains, after the call, what B's device stores.
    call_keys=False is key protocol 1: frame keys wrapped to an RSA key of the
    recipient's device bundle, whose private half the device stores.
    """
    readers = {'A', 'B'}
    if capability == 'directory':
        readers.add('server')               # a substituted device key signs SDP, or a call key that unwraps a frame key
    if mode == 'sfu':
        if not frame_encryption:
            readers.add('server')           # the SFU terminates DTLS-SRTP
        if capability == 'members':
            readers.add('server')           # its device is a participant: every key is sent to it
        if capability == 'device-later' and not call_keys:
            readers.add('server')           # the stored device key opens the recorded key messages
    return readers


def run_m8c() -> None:
    for capability, label in (('relay', 'relays and drops signaling'), ('turn', 'operates the TURN relay')):
        readers = audio_readers('p2p', capability)
        record('M8', f'VE1-{capability}', f'P2P calls: a server that {label} cannot obtain call audio', 'HOLDS',
               'server' in readers)
    record('M8', 'VE1-directory', 'P2P calls: a server that serves a false device directory can take part in the '
                                  'DTLS handshake (as F-E2E-001 for messages)', 'LIMIT',
           'server' in audio_readers('p2p', 'directory'),
           'signed SDP is checked against the directory the server itself serves')
    record('M8', 'VE2', 'SFU calls: a server that runs the SFU and relays signaling and key messages cannot obtain '
                        'call audio (frames are encrypted end to end)', 'HOLDS',
           'server' in audio_readers('sfu', 'relay'),
           'frame keys: M8k; checked against real mediasoup and Chromium by conformance/voice-sfu-e2e.mts')
    record('M8', 'VE2-ctl', 'SFU calls without frame encryption: the server reads every frame', 'CONTROL',
           'server' in audio_readers('sfu', 'relay', frame_encryption=False))
    record('M8', 'VE2-directory', 'SFU calls: a server that serves a false device directory can obtain a frame key '
                                  '(as VE1-directory)', 'LIMIT',
           'server' in audio_readers('sfu', 'directory'),
           'frame keys are wrapped for call keys that device keys sign, and signed by device keys, as the directory '
           'the server serves names them')
    record('M8', 'VE2-later', 'SFU calls: a server that kept a call\'s frames and key messages cannot read them '
                              'with what a participant\'s device stores afterwards', 'HOLDS',
           'server' in audio_readers('sfu', 'device-later'),
           'the private half of a call key is not exportable and never stored (voice-call-key.ts); M8k KC')
    record('M8', 'VE2-later-ctl', 'SFU calls under key protocol 1 (frame keys wrapped to the device\'s stored RSA '
                                  'key): the stored key opens the kept key messages', 'CONTROL',
           'server' in audio_readers('sfu', 'device-later', call_keys=False))
    record('M8', 'VE2-members', 'SFU calls: the server decides who is in a call, so a device it adds receives the '
                                'frame keys', 'LIMIT',
           'server' in audio_readers('sfu', 'members'),
           'the device is shown in the call as a participant (with its user), like everyone else in it')
    record('M8', 'VE2-attribution', 'SFU calls: neither the server nor a participant alone can pass off audio as '
                                    'another participant\'s', 'HOLDS',
           passes_off('server') or passes_off('participant'),
           'a frame counts only on the stream of its key\'s owner; conformance/voice-sfu-e2e.mts relabels streams')
    record('M8', 'VE2-forge', 'SFU calls: a participant, with the server\'s help, can pass off audio as another '
                              'participant\'s', 'LIMIT', passes_off('participant+server'),
           'every receiver holds the sender\'s frame key (frame keys are symmetric; frames are not signed per sender)')
    seen = server_observes('sfu')
    record('M8', 'VE2-metadata', 'SFU calls: the server sees who is in a call and when each participant speaks, '
                                 'not what is said', 'LIMIT', {'members', 'speaking'} <= seen and 'audio' not in seen,
           'voice activity shows in the packet rate (DTX) and size')


def passes_off(attacker: str) -> bool:
    """Can the attacker make B play audio as A's, in a call of A, B and C?

    B's frame transform accepts a frame on A's stream only under a key id A
    owns (VoiceFrameCrypto.decrypt). C holds A's key, as every receiver does;
    the server holds none. Only A puts frames on A's stream, unless the SFU
    relabels another stream as A's.
    """
    holds_key = 'participant' in attacker
    on_a_stream = 'server' in attacker
    return holds_key and on_a_stream


def server_observes(mode: str) -> set[str]:
    """What the server learns about a call it carries."""
    seen = {'members'}                      # the call registry: who joined and left, when
    if mode == 'sfu':
        seen.add('speaking')                # every RTP packet passes it; DTX sends few packets in silence
        if 'server' in audio_readers('sfu', 'relay'):
            seen.add('audio')
    return seen


def run() -> None:
    print('== M8: voice calls (room grants, call registries, SFU, call keys) ==')
    run_m8a()
    run_m8b()
    run_m8k()
    run_m8c()


if __name__ == '__main__':
    run()
