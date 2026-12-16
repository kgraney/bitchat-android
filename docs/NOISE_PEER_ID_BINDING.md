# Noise peer-ID binding

Mesh wire peer IDs are exactly 16 lowercase hexadecimal characters derived as
`hex(SHA-256(noiseStaticPublicKey)[0..<8])`. Android enforces that binding at
both identity entry points:

- A verified announcement must carry a 32-byte Noise static key whose derived
  ID matches both the packet sender and routed sender.
- A Noise XX initiator or responder must authenticate a remote static key whose
  derived ID matches the claimed session key before transport ciphers are
  exposed or an authentication callback runs.

Inbound rehandshakes use a separate responder candidate. An established
session remains active until the candidate completes and passes the binding;
failure or mismatch destroys only the candidate. BLE mappings, Wi-Fi socket
rebinds, gossip, sync, and peer-last-seen effects run only after announcement
validation succeeds. A Wi-Fi discovery identity is not destructively rebound
from a self-signed announce. A direct announce creates only a provisional claim
and starts a fresh replacement handshake on that exact transport generation.
The alias is promoted only when the same challenged, still-active socket
delivers the Noise frame that completes bound authentication. A peer-ID-only,
unsolicited, cross-link, or stale-socket callback cannot authorize that rebind;
the expected-socket comparison and alias mutation are atomic with socket
replacement.
Promotion also refuses to displace a different live socket already authenticated
under the canonical peer ID.

Leave packets use the existing signed wire format and are accepted only when
the signature matches the key learned from a verified announcement and the
timestamp is within the five-minute security window. Invalid, stale, future,
or unsigned leaves therefore cannot evict the claimed peer or be relayed. A
valid leave removes the peer through the normal peer-manager path, which also
clears its active Noise session.

Announcements no longer write fingerprint mappings. Those mappings are created
only by the authenticated Noise-session callback. A known peer's signing key
also cannot change based on an announcement or merely because some session for
that peer ID is active. Rotation requires an authenticated peer-state proof
tied to the exact Noise channel; ambient session presence is not enough.
The same authenticated callback restores any existing Noise-key-to-Nostr
relationship under the canonical 16-hex mesh ID; unproven announcements never
write that routing index.

Generation-sensitive consumers use the 32-byte Noise handshake hash as a local
session token. The hash is cloned before handshake-state zeroization, and
session lookup, decrypt, expected-token encrypt, and leased identity mutation
share the Noise manager lock. A same-static replacement therefore cannot reuse
the previous generation's proof or destroy a session while a bound mutation is
in progress.

## Remaining TOFU boundary

The first public announcement is still self-signed trust-on-first-use. An
attacker can copy a public Noise key and self-sign an announcement, but cannot
complete the bound Noise handshake for that ID. Public-mesh identity admission
is intentionally not gated behind an automatic handshake in this change; doing
so is a separate availability/protocol decision.

Consequently, discovery metadata or capability bits in an announcement are
hints, not proof of Noise-key possession. Security-sensitive capabilities must
be confirmed inside the authenticated Noise channel before they are pinned or
used to authorize a downgrade-sensitive behavior.

## Verification QR freshness

Verification QR timestamps are signed Unix seconds. The scanner accepts a
validly signed QR only when its timestamp is within 300 seconds of the local
clock in either direction (inclusive), unless the caller supplies a different
age limit. Future dating does not extend this window. An absolute timestamp
difference larger than `Long.MAX_VALUE` saturates to `Long.MAX_VALUE`; signed
subtraction or absolute-value overflow must never produce a small accepted age.

Fixed freshness vectors at synthetic receiver time `1700000000` seconds:

| QR timestamp | Absolute skew | Default freshness result |
|---|---:|---|
| `1699999700` | 300 | accept |
| `1700000300` | 300 | accept |
| `1699999699` | 301 | reject |
| `1700000301` | 301 | reject |
| `-9223372036854775808` | saturated | reject |
| `9223372036854775807` | greater than 300 | reject |

Signature and key validation still apply after this freshness check.

## Nostr route binding (`[FAVORITED]` and `NOSTR_ROUTE_EXCHANGE`)

Linking a peer's 32-byte X25519 Noise static key to a Nostr `npub` uses a
cross-client BIP-340 Schnorr proof compatible with iOS `FriendInvite`:

- **Binding digest**: `SHA-256("bitchat-invite-v1" || noisePublicKey || signingPublicKey)`,
  where both `noisePublicKey` and `signingPublicKey` are 32 bytes.
- **Proof**: a 64-byte BIP-340 Schnorr signature created by the Nostr secp256k1
  key corresponding to `npub` over the binding digest.
- **Wire encoding (5-field signed `[FAVORITED]` bundle)**:
  `[FAVORITED]:<npub>:<b64url(noiseKey)>:<b64url(signingKey)>:<b64url(signature)>`
  using unpadded URL-safe Base64 (250 UTF-8 bytes, fitting within the 255-byte
  `PrivateMessagePacket` TLV `CONTENT` limit).
- **`NoisePayloadType.NOSTR_ROUTE_EXCHANGE` (`0x22`)**: carries the UTF-8
  5-field signed bundle directly inside an authenticated mesh Noise session and
  is ignored if received over Nostr. Because iOS 2.x removed the manual
  Favorites UI and sends `NOSTR_ROUTE_EXCHANGE` when the remote peer consents
  to Nostr DM continuity, a verified `NOSTR_ROUTE_EXCHANGE` records both the
  peer's `npub` and `theyFavoritedUs = true` (leaving local `isFavorite`
  unchanged so the local user's favorite toggle remains explicit).

Fail-closed acceptance rules:

- **Mesh (`[FAVORITED]` and `NOSTR_ROUTE_EXCHANGE`)**:
  - The peer identity is taken from the authenticated Noise session's
    `remoteStaticKey`, whose derived 16-hex ID must match `fromPeerID` and must
    not match the local peer ID.
  - Bare 2-field `[FAVORITED]:<npub>` messages over mesh never bind an `npub`
    (they only update `theyFavoritedUs` for legacy compatibility); binding an
    `npub` over mesh requires a valid 5-field BIP-340 proof whose
    `noisePublicKey` matches `remoteStaticKey` and whose `signingPublicKey`
    matches any known authenticated or announced signing key for that peer.
  - A binding claiming an `npub` already owned by a different Noise key or mesh
    peer ID is rejected.
- **Nostr (`[FAVORITED]` / `[UNFAVORITED]`)**:
  - Rejected on geohash DMs (ephemeral location identities must never mutate
    account favorites).
  - Rejected if a 5-field bundle fails BIP-340 verification, if any embedded
    `npub` differs from the NIP-17 authenticated sender, if the sender does not
    map to an existing known contact Noise key, or if a signed bundle's
    `noisePublicKey` disagrees with that contact's Noise key.

Fixed synthetic golden vector (`bitchat-invite-v1`, BIP-340):

| Field | Value |
|---|---|
| Synthetic Nostr secret key | `0000000000000000000000000000000000000000000000000000000000000003` |
| Derived x-only pubkey | `f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9` |
| `npub` | `npub1lycg5qvjtrp3qjf5f7zl382j9x6nrjz9sdhenvyxq8c3808qxmus6gq266` |
| `noisePublicKey` (32 B) | `101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f` |
| `signingPublicKey` (32 B) | `404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f` |
| `auxRand` (32 B) | `a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5` |
| `bindingDigest` (32 B) | `354075140dbf11b4fd6b9ba190cc14db868623226387e88463f0b6809881f3e9` |
| BIP-340 signature (64 B) | `64570be6eac0ae5a222f32409707ee71d2df9207df537d0166ae0b17d57b21c984d08fb8c428bbc853edbb42b71598bd35f2869a76ed7447bfc182539e591fb0` |
| Encoded bundle (250 B) | `[FAVORITED]:npub1lycg5qvjtrp3qjf5f7zl382j9x6nrjz9sdhenvyxq8c3808qxmus6gq266:EBESExQVFhcYGRobHB0eHyAhIiMkJSYnKCkqKywtLi8:QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xdXl8:ZFcL5urArloiLzJAlwfucdLfkgffU30BZq4LF9V7IcmE0I-4xCi7yFPtu0K3FZi9NfKGmnbtdEe_wYJTnlkfsA` |
