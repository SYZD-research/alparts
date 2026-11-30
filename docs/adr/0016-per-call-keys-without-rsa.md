# ADR 0016: Nothing new depends on RSA: frame keys go to a key made for the call, and a device's identity is its signing key

- **Status:** Implemented; independent security acceptance pending
- **Date:** 2026-11-30
- **Supersedes in part:** [ADR 0014](./0014-sfu-frame-encryption.md)'s wrapping of frame keys (RSA-OAEP-256 to the recipient device's encryption key), and the device bundle of [ADR 0011](./0011-account-group-security.md) for devices registered from now on. Frame encryption, rekeying and everything else in both stay in force.
- **Context source:** formal model M8 (M8k KC, M8c VE2-later; [re-verification record](../../formal-model/REVERIFICATION-2026-11-30.ja.md)), [RISK_REGISTER](../RISK_REGISTER.md) R-066 to R-069, SPECIFICATION `MEDIA-08`, `MEDIA-09`

## Context

RSA was used in three places.

- **Device bundles.** The bundle a device registered as its identity (version 1) held a P-256 signing key and a 3072-bit RSA-OAEP encryption key.
- **What was encrypted to that key.** The frame keys of calls through the media server ([ADR 0014](./0014-sfu-frame-encryption.md)), which was its only current use, and the channel keys of the time before channels had MLS groups (group protocols 1 and 2). Those deliveries are history: since group protocol 3 no client has made one.
- **Passkeys.** Registration offered RS256 next to ES256 and EdDSA.

In late November 2026 unconfirmed reports said that a fast method for factoring had been found. As far as could be checked on 2026-11-29 (press reports, not primary sources), nothing had been published or demonstrated: no algorithm, no factored challenge number, no advice from a standards body. The owner decided on 2026-11-30 not to wait for a confirmation: nothing new should depend on RSA.

Two properties of the earlier design mattered apart from the reports.

- **No forward secrecy for calls.** The RSA key was a stored long-term key. Whoever kept the key messages and frames of a call and later obtained what the device stores could read that call.
- **A device's bundle cannot change.** The directory hashes and signs a device's exact bundle, group commits name it, and the server refuses to register a revoked one again. So an existing device cannot be given another long-term encryption key without a new kind of directory entry or without enrolling every device again.

## Decision

- **A key for each call (voice key protocol 2).** When a client joins a call it makes an X25519 key pair for that call. The private half cannot be exported and is kept in memory only. The device signs the public half (P-256) together with the channel and the participant id it chose for the call, and sends it with `voice:join`. In a call through the media server this is required, the server checks the signature against the device's registered identity, and it shows each participant's call key to the call's own participants: in the answer to joining and in the notice that someone joined. Presence, state updates and direct calls carry no call keys.
- **Frame keys are encrypted to it with HPKE.** A sender checks that the recipient's call key was signed by the recipient's device as the directory names it, for this channel and this participant id, and sends no key otherwise. It then encrypts its 32-byte frame key with HPKE (RFC 9180, base mode, one message): DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-128-GCM. That is the HPKE of the MLS suite the channel groups already use, from the same pinned `ts-mls`, with the browser's own X25519, so no new primitive or dependency comes in. The HPKE `info` names the channel, both participant ids, both device ids and the key id, so a wrapped key opens only as that key of that sender for that recipient. The wrapped key is exactly 80 bytes; the server relays nothing else as one.
- **No fallback.** The protocol version is part of every signed statement. A version 1 key message does not verify, an RSA ciphertext is not relayed, and a participant without a valid call key gets no frame key. The server cannot bring a call back to RSA by withholding a call key; it can only keep a participant from hearing, as it could before.
- **A device's identity is its signing key (identity version 2).** A device that registers from now on registers `{ version: 2, signingKey }`. It has no long-term encryption key: channel keys come from its MLS groups and call keys go to its key for the call. The browser and the desktop app make no RSA key for it and store none.
- **Devices registered before stay as they are.** A version 1 bundle stays valid, in its exact bytes, and the device keeps its RSA private key to read the channel keys delivered to it before MLS groups. That key decrypts those deliveries and does nothing else. A device that replaces its identity (after a revocation) gets a version 2 identity, and the earlier key is removed.
- **Passkeys.** Registration offers ES256 and EdDSA only, and the same list is checked again when a registration is verified. Passkeys registered with RS256 keep working: refusing them would lock out an account whose only passkey is one of them (while an account has a passkey, confirming one's identity requires it).

Not chosen:

- **A long-term X25519 key in the bundle.** It could not reach existing devices (see above), and it would keep calls without forward secrecy.
- **A post-quantum or hybrid KEM (ML-KEM, X-Wing).** Browsers do not all provide ML-KEM, and the JavaScript implementations have no independent review; the rule against adopting unreviewed schemes (AUDIT_ALPARTS_REMEDIATION F-PQC-001/002) stands. Because the call key is made per call and named by a protocol version, moving to another KEM later is a new version of this protocol and needs no change to device identities.
- **Deleting the RSA deliveries of earlier history from the server, or refusing RS256 passkeys.** Both lose access for someone and are the owner's decision (R-066, R-067).

## Consequences

A server that kept the frames and key messages of a call cannot read them with what a participant's device stores afterwards (M8c VE2-later; the control shows that it could under protocol 1). A key that the server shows in a participant's place receives no frame key (M8k KC; its control reproduces the leak when the signature is not checked). The other properties of M8k hold with the same state counts as before (M8: PASS 47, LIMIT 5; [record](../../formal-model/REVERIFICATION-2026-11-30.ja.md)). In the check against real media (`voice-sfu-e2e.mts`, current Chromium) calls connect and every participant hears the others with the new key exchange; three of its ciphertext checks fail, and fail the same way on the code before this change, which is not explained yet (see the record).

- **Tests.** The HPKE is held against RFC 9180's own vector (appendix A.1.1). A wrapped key does not open for another call key, in another context or after a changed byte. The key manager sends no key to a call key signed by another device, for another participant id or channel, or to a participant without one. The server refuses such a join. A version 1 device loads in the browser and in the desktop app, keeps its identity and still reads its earlier deliveries; the canonical form of both bundle versions is fixed byte for byte.
- **Clients and server are updated together.** A client from before this change accepts only version 1 bundles: it treats the signatures of a version 2 device as invalid, and it cannot join a call through the media server. The web client comes with the server; the desktop and Android apps must be updated with it. Direct calls are unchanged and work between old and new clients.

Limits:

- **Not post-quantum.** X25519 and P-256 rest on elliptic-curve discrete logarithms. A break of those, by a quantum computer or otherwise, breaks call keys, device signatures and MLS alike (F-PQC-001/002).
- **A false device directory.** A server that serves a false device directory can sign a call key and receive a frame key, as before (M8 VE2-directory).
- **An earlier call key shown again.** The server can show a call key that a device signed for an earlier call, under the participant id of that call. Only someone who holds that key's private half gains anything, and the device is then shown in the call like every participant.
- **Earlier history.** The channel keys delivered before MLS groups stay on the server as RSA ciphertexts (R-066).
- **Earlier passkeys.** RS256 passkeys registered before this change still sign in (R-067), and an authenticator that offers only RS256 can no longer register one (R-068).
- **Outside the repository.** Certificate chains, code-signing certificates and the stores' signing keys are chosen elsewhere and may use RSA (R-069).

The server still accepts a version 1 bundle from a client that has not been updated, and late deliveries for history versions of group protocol 2. Neither encrypts anything new to an RSA key that was not already encrypted to one.
