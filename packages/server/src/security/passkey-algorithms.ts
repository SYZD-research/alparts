/**
 * Signature algorithms a new passkey may use, as COSE identifiers in the
 * order they are offered: ES256 (-7, P-256) and EdDSA (-8, Ed25519).
 *
 * RS256 (-257) was offered until 2026-11 and is not any more, so no new
 * passkey depends on RSA. The same list is checked again when a registration
 * is verified: a client that ignores the offer cannot register one either.
 * Passkeys registered with RS256 before keep working until their owner
 * replaces them; refusing them would lock out an account whose only passkey
 * is one of them.
 */
export const PASSKEY_ALGORITHMS: readonly number[] = Object.freeze([-7, -8]);
