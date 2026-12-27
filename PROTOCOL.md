# Mawaddah protocol

> **Status: v1 draft, implemented since v0.1.0 (current: v0.2.0).** This is the wire format the `mawaddah_protocol` package and the relay implement. Until v1.0.0 it may change, but only through a decision record (ADR 0006 and later, in the project's primary repository) and with committed test vectors. It has not been independently reviewed yet; a review is planned before v1.0.0.

Mawaddah connects exactly two phones (one pair). Each phone keeps its data in an encrypted local database. Changes travel between the two phones as signed, end-to-end encrypted envelopes, carried by a **blind relay** that stores them for at most 30 days and cannot open them.

**No cryptography is invented here.** Every primitive is a libsodium function, or SHA-256 where the relay needs it. Every construction follows a published specification: X3DH for pairing, the Double Ratchet for messages, HKDF (RFC 5869) for key derivation. Section 2 lists each source. Where we adapt a specification, the text says what changed and why.

## Contents
1. [Conventions](#1-conventions)
2. [Primitives and sources](#2-primitives-and-sources)
3. [Identity keys and device ID](#3-identity-keys-and-device-id)
4. [Pairing](#4-pairing)
5. [Safety number](#5-safety-number)
6. [Double Ratchet](#6-double-ratchet)
7. [Envelope](#7-envelope)
8. [Receiving an envelope](#8-receiving-an-envelope)
9. [Hybrid logical clock (HLC)](#9-hybrid-logical-clock-hlc)
10. [Events](#10-events)
11. [Versions and compatibility](#11-versions-and-compatibility)
12. [Attachments](#12-attachments)
13. [Relay request signing](#13-relay-request-signing)
14. [Constants](#14-constants)
15. [Test vectors](#15-test-vectors)
16. [Known limits](#16-known-limits)
17. [Outbox and sync loop](#17-outbox-and-sync-loop)

## 1. Conventions
- `||` is byte concatenation. `X[a..b]` is bytes `a` (inclusive) to `b` (exclusive) of `X`.
- Integers on the wire are unsigned and big-endian: `u8`, `u32`, `u64`.
- **Labels** are ASCII strings with no terminator, for example `"mawaddah/v1/bundle"`. Every hash, signature, MAC and key derivation in this document starts with, or is keyed by, its own label, so an output made for one purpose can never be accepted for another (domain separation).
- In JSON, byte strings are **base64url without padding** (RFC 4648 §5). The size given for such a field is the size of the decoded bytes. A decoded field with the wrong size is an error.
- JSON is UTF-8 (RFC 8259). Readers ignore unknown fields and reject a message that is missing a required field.
- Binary structures have fixed offsets. Trailing bytes, short input or a wrong length make the whole structure invalid.
- "Reject" means: do not use the data and do not change any state.
- Comparisons of secrets (MACs) use libsodium's constant-time verify functions.

## 2. Primitives and sources
All primitives come from libsodium 1.0.22, reached from Dart through the `sodium` package (4.x, sumo build). On Android and in pure-Dart tests the package's build hook compiles libsodium from its bundled source.

| Use | Primitive | libsodium function | Source specification |
|---|---|---|---|
| Diffie–Hellman | X25519 | `crypto_scalarmult`, `crypto_scalarmult_base` | RFC 7748 |
| Signatures | Ed25519 (pure, no pre-hash) | `crypto_sign_seed_keypair`, `crypto_sign_detached`, `crypto_sign_verify_detached` | RFC 8032 |
| Key derivation | HKDF-SHA-256 | `crypto_kdf_hkdf_sha256_extract`, `crypto_kdf_hkdf_sha256_expand` | RFC 5869 |
| Message encryption | XChaCha20-Poly1305 (IETF) | `crypto_aead_xchacha20poly1305_ietf_encrypt` / `_decrypt` | draft-irtf-cfrg-xchacha-03 over RFC 8439 |
| Hashing (transcript, safety number) | BLAKE2b | `crypto_generichash` | RFC 7693 |
| Pairing key confirmation | HMAC-SHA-512 truncated to 256 bits (libsodium calls it HMAC-SHA-512-256; not the FIPS SHA-512/256 hash) | `crypto_auth`, `crypto_auth_verify` | RFC 2104 over SHA-512 (FIPS 180-4) |
| Attachment encryption | secretstream XChaCha20-Poly1305 | `crypto_secretstream_xchacha20poly1305_*` | libsodium secretstream construction |
| Padding | ISO/IEC 7816-4 | `sodium_pad`, `sodium_unpad` | ISO/IEC 7816-4 |
| Random bytes | OS CSPRNG | `randombytes_buf` (or the platform's secure random) | — |
| Relay body hash, device ID | SHA-256 | — (not in the `sodium` Dart API): `package:crypto` in Dart, WebCrypto in the relay | FIPS 180-4 |

Constructions followed:
- **X3DH** — *The X3DH Key Agreement Protocol*, M. Marlinspike and T. Perrin, Signal, revision 1, 2016-11-04. Adapted in section 4.
- **PQXDH** — *The PQXDH Key Agreement Protocol*, E. Kret and R. Schmidt, Signal, 2023. Only as precedent for appending one extra shared secret to the X3DH key material (section 4.4). No post-quantum KEM is used.
- **Double Ratchet** — *The Double Ratchet Algorithm*, T. Perrin and M. Marlinspike, Signal, revision 1, 2016-11-20 (public domain). Section 6.
- **Anti-replay window** — RFC 4303 §3.4.3 (IPsec ESP sliding window). Section 8.
- **Hybrid logical clock** — S. Kulkarni, M. Demirbas et al., *Logical Physical Clocks*, OPODIS 2014. Section 9.
- **UUID version 7** — RFC 9562. Section 10.
- **Safety-number digits** — the 5-bytes-to-digits mapping of Signal's numeric fingerprint (libsignal `NumericFingerprintGenerator`). Section 5.

HKDF `info` is always one of this document's ASCII labels: the Dart `sodium` API passes `info` as a string, and for ASCII the bytes are exactly the label.

Random values (keys, nonces, secrets) come from the injected `RandomSource`; the app backs it with a cryptographically secure generator. The deterministic `SeededRandom` is used only to generate test vectors.

## 3. Identity keys and device ID
Each device holds two independent long-term key pairs:

| Name | Type | Public | Private | Use |
|---|---|---|---|---|
| `IKsig` | Ed25519 | 32 bytes | 32-byte seed (64-byte libsodium secret key derived from it) | signs bundles, envelopes and relay requests |
| `IKdh` | X25519 | 32 bytes | 32 bytes | pairing Diffie–Hellman (section 4) |

- The two key pairs are generated separately. The X25519 key is **not** converted from the Ed25519 key.
- Private keys stay on the device in Keystore-protected storage (the app supplies it through `Storage`). They are never sent anywhere and never exported in a backup.
- **Fresh keys for every pairing attempt.** A device generates new identity keys when the person taps "Invite" or "Join" and keeps them for the life of that pair. Unpair, "Delete all data", a failed or abandoned attempt, and a backup restore discard them; the next attempt generates new ones. A device that abandons an attempt also deletes the inbox it registered for it (`DELETE /v1/inbox/{id}`). Section 5 explains why the safety number depends on this. (Spec 4.4 says "generated at install"; ADR 0006 records this change. The relay's limit of 5 inbox registrations per IP per hour must leave room for a failed attempt on a shared home network: one pairing registers two inboxes from the same IP.)

**Device ID** (also the relay inbox ID), 16 bytes:
```
device_id = SHA-256("mawaddah/v1/inbox" || IKsig_pub)[0..16]
```
The relay recomputes it when the device registers its inbox, so it cannot be chosen freely. It is written as base64url (22 characters) in JSON and URLs.

## 4. Pairing
Pairing follows X3DH with these adaptations, because both people are present (in the same room, or on a call) at the same time:
- There is no prekey server. The **initiator** (taps "Invite") plays X3DH's Bob; its ephemeral key `EKi`, signed by its identity key, plays the signed prekey. There is no one-time prekey.
- The **joiner** (scans the QR or types the code) plays X3DH's Alice.
- The QR adds a one-time 128-bit secret `S` to the key material, so a relay that did not see the QR cannot complete the exchange.

Names: `i` = initiator, `j` = joiner. `IKsig_i`, `IKdh_i`, `EKi` are the initiator's public keys; `IKsig_j`, `IKdh_j`, `EKj` the joiner's. `EK` key pairs are X25519, generated fresh for this attempt.

### 4.1 Initiator bundle (stored in the relay pairing slot)
JSON object posted to `POST /v1/pairing-slot`:

| Field | Type | Size | Meaning |
|---|---|---|---|
| `v` | integer | — | bundle format, `1` |
| `sig_pub` | bytes | 32 | `IKsig_i` |
| `dh_pub` | bytes | 32 | `IKdh_i` |
| `ek_pub` | bytes | 32 | `EKi` |
| `sig` | bytes | 64 | Ed25519 signature by `IKsig_i` over `"mawaddah/v1/bundle" \|\| 0x01 \|\| sig_pub \|\| dh_pub \|\| ek_pub` (`0x01` is the format version `v`) |

The bundle never contains `S`. The relay returns a 16-byte random `slot_id` and a 6-digit decimal `code` (uniformly random, leading zeros kept, unique among live slots), both valid 10 minutes, single use. The relay verifies the bundle signature and keeps the bundle only until the initiator reads the reply.

### 4.2 QR payload
Binary, 129 bytes:

| Offset | Size | Field |
|---|---|---|
| 0 | 1 | version `0x01` |
| 1 | 32 | `IKsig_i` |
| 33 | 32 | `IKdh_i` |
| 65 | 32 | `EKi` |
| 97 | 16 | `S`, one-time secret (random) |
| 113 | 16 | `slot_id` |

Encoding: the text `MAWADDAH:` followed by base64url (no padding) of the 129 bytes, 181 characters in all, in a QR code in byte mode with error correction level M. A reader rejects any other prefix, a decoded length other than 129, or an unknown version. The QR is the trust anchor of the QR path, so it carries no signature. The initiator's device ID is computed from `IKsig_i` (section 3). The QR (and `S`) is shown only on the initiator's screen and is discarded when the slot expires or pairing ends.

### 4.3 Joiner reply
JSON object posted to `POST /v1/pairing-slot/{slot_id}/reply`:

| Field | Type | Size | Meaning |
|---|---|---|---|
| `v` | integer | — | reply format, `1` |
| `path` | string | — | `"qr"` or `"code"`, how the joiner got the bundle |
| `sig_pub` | bytes | 32 | `IKsig_j` |
| `dh_pub` | bytes | 32 | `IKdh_j` |
| `ek_pub` | bytes | 32 | `EKj` |
| `confirm` | bytes | 32 | key confirmation (section 4.4) |
| `sig` | bytes | 64 | Ed25519 signature by `IKsig_j` over `"mawaddah/v1/reply" \|\| TH \|\| confirm` |

### 4.4 Key derivation (both sides)
```
path_byte = 0x01 (qr) or 0x02 (code)
S'        = S on the QR path; 16 zero bytes on the code path

DH1 = X25519(IKdh_j, EKi)      # X3DH DH1 = DH(IKA, SPKB)
DH2 = X25519(EKj, IKdh_i)      # X3DH DH2 = DH(EKA, IKB)
DH3 = X25519(EKj, EKi)         # X3DH DH3 = DH(EKA, SPKB)
     (the initiator computes the same values with its private keys)

F   = 32 bytes of 0xFF          # X3DH section 2.2, X25519
KM  = DH1 || DH2 || DH3 || S'
PRK = HKDF-Extract(salt = 32 zero bytes, IKM = F || KM)
SK  = HKDF-Expand(PRK, info = "mawaddah/v1/pairing/sk",      L = 32)
KC  = HKDF-Expand(PRK, info = "mawaddah/v1/pairing/confirm", L = 32)

TH  = BLAKE2b-256("mawaddah/v1/transcript" || 0x01 || path_byte
                  || IKsig_i || IKdh_i || EKi || IKsig_j || IKdh_j || EKj)
                                                    # 0x01 = format version
confirm = HMAC-SHA-512-256(key = KC, "mawaddah/v1/confirm" || TH)
AD  = IKsig_j || IKdh_j || IKsig_i || IKdh_i       # 128 bytes, X3DH AD = IKA || IKB
```
- If any X25519 output is all zeros (libsodium returns an error for low-order points), abort.
- Appending `S'` after the DH outputs follows PQXDH, which appends its KEM secret the same way.
- `SK` becomes the Double Ratchet's initial root key; `EKi` is the initiator's first ratchet key pair (Double Ratchet section 7.1). `AD` is the associated data of every ratchet message (section 6). Once the reply is sent (joiner) or checked (initiator), both sides erase `S`, `PRK`, `KC`, the DH outputs and the joiner's `EKj` private key. The initiator keeps `EKi`'s private key as its ratchet key `DHs` until the joiner's first message arrives and the first DH ratchet step replaces it; forward secrecy for that first exchange depends on that step.

### 4.5 Message flow
QR path (normal, D14):
1. Initiator: generate identity keys, `EKi` and `S`; register its inbox (`POST /v1/inbox`); create the slot with the bundle; show the QR, and under it the code.
2. Joiner: scan the QR. Generate identity keys and `EKj`. Register its inbox. Compute section 4.4 with `path = "qr"` and the QR's `S`. Post the reply.
3. Initiator: read the reply from the slot with `GET /v1/pairing-slot/{slot_id}/reply`, signed with `IKsig_i` (polling until it arrives; the relay then erases the bundle and the reply). The reply can be read once: if that answer is lost, the attempt is lost and the initiator starts again with new keys. Verify `sig`, recompute `TH`, `SK`, `KC` and check `confirm`. If any check fails, show "Pairing did not work, try again" and start over with new keys.
4. Both: allow the partner's `IKsig` on their own inbox (`POST /v1/inbox/{id}/allow`). Both show the safety number; comparing is recommended. The joiner can reach this step before the initiator has read the reply, so its first deposit may get `sender_not_allowed`; it keeps it in the outbox and retries with the back-off of section 17.
5. Joiner sends the first ratchet envelope, a `device.hello` event (section 11), then both exchange `profile` events (first name, gender) inside the encrypted channel. The initiator cannot send until the joiner's first envelope arrives (a Double Ratchet property); anything it writes before then waits in its outbox.

Code path (fallback):
1. Initiator: as above; the person reads the 6-digit code to the partner.
2. Joiner: `GET /v1/pairing-slot/{code}` (unsigned; the response holds the `slot_id` and the bundle of section 4.1) and verify the bundle signature. **Only after that** generate identity keys, register the inbox and post the reply with `path = "code"` and `S'` = zeros.
3–4. As in the QR path.
5. Both phones show the safety number and **require** each person to tap "The numbers match" (section 5). Until the local person taps it, the session is *unverified*: the device sends and accepts only the `device` hello event (section 11), and shows nothing from the partner. `profile` events (first name, gender) and everything else wait in the outbox until the person taps "The numbers match". "They don't match" erases the session and the identity keys on that phone, deletes its inbox, and tells the person to start again.

Rules for both paths:
- The initiator learns the path from the reply. A reply with `path = "code"` always makes the safety-number check required on the initiator's phone, even if the initiator expected a scan, so a relay that fakes a code-path reply is caught by the comparison.
- A slot accepts one reply; the first one wins. The relay answers any other reply, and any later lookup of the slot, with `slot_used`. The initiator checks one reply per attempt. A reply that fails the checks ends the attempt, and the initiator starts a new one (new keys, new slot).
- Anyone who learns the code, or photographs the QR, can answer first. On the code path this only blocks the attempt, because the safety-number check fails. On the QR path someone who photographed the QR could pair instead of the partner. The partner's phone then gets "This invitation was already used", and it must tell the person: "Ask your partner to check their screen and unpair if needed." Both phones show the safety number after a QR pairing too.
- A third device cannot join: after pairing, each inbox allows exactly one sender key, and the app keeps one pair per installation.

## 5. Safety number
20 decimal digits in 5 groups of 4, the same on both phones, derived from both identity keys sorted:
```
Ki = IKsig_i || IKdh_i                      # 64 bytes
Kj = IKsig_j || IKdh_j
(K1, K2) = (Ki, Kj) sorted as unsigned byte strings, smaller first
H  = BLAKE2b-256("mawaddah/v1/safety-number" || K1 || K2)
group[g] = u40(H[5g .. 5g+5]) mod 10000, for g = 0..4, written as 4 digits with leading zeros
safety_number = group[0] group[1] group[2] group[3] group[4]
```
- Displayed as `1234 5678 9012 3456 7890`, always left-to-right. The protocol value is the 20 ASCII digits; how the app draws them is a UI choice.
- Shown after pairing and in Settings at any time. It changes only when either phone's identity keys change, which means a new pairing.
- **Why fresh keys per attempt matter:** 20 digits are about 66 bits. A relay that substitutes keys must make both phones show the same number. If it knew both people's real keys in advance, it could search its two fake keys together (a birthday search, about 2^33 work). Because the joiner's identity keys are new for each attempt and are revealed only in the reply, after the joiner has already received the bundle (section 4.5), the relay's first substitute is fixed before it learns the joiner's keys, and it then needs a second preimage of the 66-bit value (about 2^66 work). Implementations must keep that order.

## 6. Double Ratchet
The Double Ratchet as specified by Signal (section 2), without header encryption, with these choices:

| Function | Choice |
|---|---|
| `GENERATE_DH()` | new X25519 key pair (32 random bytes as private key, public = `crypto_scalarmult_base`) |
| `DH(dh_pair, dh_pub)` | X25519; abort on an all-zero output |
| `KDF_RK(rk, dh_out)` | `HKDF-SHA-256(salt = rk, IKM = dh_out, info = "mawaddah/v1/ratchet/rk", L = 64)`; first 32 bytes = new `rk`, last 32 = new chain key |
| `KDF_CK(ck)` | message key `mk = HKDF-Expand(PRK = ck, info = "mawaddah/v1/ratchet/mk", L = 32)`; next chain key `= HKDF-Expand(PRK = ck, info = "mawaddah/v1/ratchet/ck", L = 32)` |
| `ENCRYPT(mk, plaintext, ad)` | `key || nonce = HKDF-Expand(PRK = mk, info = "mawaddah/v1/ratchet/aead", L = 56)` (32 + 24 bytes); XChaCha20-Poly1305-IETF with that key and nonce, associated data `ad` |
| `HEADER(dh_pair, pn, n)` | the envelope header of section 7 (contains `dh_pub`, `pn`, `n`) |
| `CONCAT(ad, header)` | `AD || header`, where `AD` is the 128 bytes of section 4.4 and `header` the 90 header bytes of section 7 |

- `KDF_CK` with HKDF-Expand is HMAC-SHA-256 keyed by `ck` over a distinct constant per output, which is what the Signal specification recommends (section 5.2 there). Deriving the AEAD nonce from `mk` is one of the options it lists; each `mk` is used once.
- **Initialisation** (Signal section 3.3): the joiner calls `RatchetInitAlice(SK, EKi_pub)`; the initiator calls `RatchetInitBob(SK, EKi_pair)`.
- **Skipped message keys:** one received message may create at most `MAX_SKIP = 1000` skipped keys in total, counting both `SkipMessageKeys` calls of a DH ratchet step (a header that would need more is rejected). At most 1,000 skipped keys are stored in total; when full, the oldest is deleted. A skipped key older than 30 days is deleted. Keys are stored by (`dh_pub`, `n`).
- Both people can send at the same time: the ratchet handles crossing messages by design.
- **Failure leaves the state unchanged** (Signal section 3.5): a receiver computes the DH ratchet step and the next chain key on copies, and keeps them only if the AEAD tag checks. A rejected message (bad tag, small-order `dh_pub`, a message number already used, or one that would need more skipped keys than allowed) changes nothing, so the next genuine message still opens.
- **Header and associated data:** `dh_pub`, `pn` and `n` are envelope bytes 50 to 90 (section 7). The ratchet authenticates the whole of bytes 0 to 90, so the version, type, device IDs, counter and HLC are bound to the ciphertext as well as signed.
- **Skipped keys in detail:** a stored key is used once and then deleted. A key is dated with the receiver's clock when it is stored; it counts as absent once it is more than 30 days old, and it is deleted at the next successful decryption or when the app asks. A message whose key was deleted (expired or evicted) is refused like a repeat. Setting the clock back never deletes a key early.
- Ratchet state lives only in the encrypted database. It is never put in a backup; a restored phone pairs again (spec 4.4). The state is saved as one byte string (`RatchetSession.toStorageBytes`, a local format with its own version byte, not part of the wire protocol). The receiver saves it in the same transaction as the events of the message (section 8, step 8). The sender saves it before the envelope leaves the device, because a session restored from older bytes would reuse a message key and its nonce.

## 7. Envelope
One envelope carries one ratchet message. Binary, at most 65,536 bytes (relay limit):

| Offset | Size | Field | Meaning |
|---|---|---|---|
| 0 | 1 | `version` | `0x01` |
| 1 | 1 | `type` | `0x01` = ratchet message (the only type in v1) |
| 2 | 16 | `sender_id` | sender's device ID |
| 18 | 16 | `recipient_id` | recipient's device ID |
| 34 | 8 | `counter` | `u64`, per sender, starts at 1, +1 for every envelope sealed, never reused (the sender stores the new value before sealing, so a crash cannot reuse one); at most 2^63 − 1 |
| 42 | 8 | `hlc` | `u64`, sender's HLC when sealed (section 9) |
| 50 | 32 | `dh_pub` | sender's current ratchet public key |
| 82 | 4 | `pn` | `u32`, length of the previous sending chain |
| 86 | 4 | `n` | `u32`, message number in the current sending chain |
| 90 | `L` | `ciphertext` | `ENCRYPT(mk, padded plaintext, AD \|\| bytes[0..90])`, includes the 16-byte Poly1305 tag |
| 90 + `L` | 64 | `signature` | Ed25519 by the sender's `IKsig` over `"mawaddah/v1/envelope" \|\| bytes[0 .. 90+L]` |

- **Plaintext** is a UTF-8 JSON object `{"events": [ ... ]}` holding 1 or more events (section 10), padded with `sodium_pad` to a multiple of 256 bytes. `sodium_pad` always adds at least one byte, so `L` is a multiple of 256 plus 16 and at least 272. The largest padded plaintext that fits is 65,280 bytes (65,536 − 90 − 16 − 64 = 65,366, rounded down to the block), so the largest JSON before padding is 65,279 bytes. The outbox splits larger batches.
- Header fields are not encrypted (standard Double Ratchet, not the header-encryption variant). The relay can therefore read the device IDs, the counter, the HLC time and the ratchet counters; section 16 lists what that reveals.
- The signature lets the receiver reject forged or altered envelopes before touching ratchet state. The AEAD tag authenticates the same header bytes again.

## 8. Receiving an envelope
In this order; any failure rejects the envelope:
1. **Parse.** At most 65,536 bytes; known `version` and `type`, read before the v1 length rules so that a later version is never called malformed because its layout differs. An unknown `version` or `type` is not an error to drop: keep the raw bytes as unapplied, acknowledge it, and show the "newer version" card (section 11). Its signature cannot be checked yet, so at most 100 such envelopes are kept (oldest deleted first). Nothing of such an envelope is used (no signature check, no counter in the window, no ratchet step), so after an update the phone opens it again from step 1 as if just received (section 17), except that the "31 days behind" bound of step 5 is measured from when it was received (or from now, if that is earlier); the "1 hour ahead" bound stays measured from now. For v1: length 426 (90 + 272 + 64) or more, `L` a multiple of 256 plus 16 (section 7), and `counter` from 1 to 2^63 − 1; anything else is malformed.
2. **Addresses.** `recipient_id` is this device and `sender_id` is the paired partner.
3. **Signature** with the partner's `IKsig`.
4. **Replay window** (RFC 4303 §3.4.3, window `W = 1024`): reject if `counter` ≤ highest accepted counter − `W`, or if `counter` is already marked in the window.
5. **Time window:** let `t` = the physical part of `hlc` and `now` = the receiver's clock. If `t > now + 1 hour`, do not acknowledge it: leave it on the relay and try again at the next sync; after 24 hours of retrying, show "One of your phones has the wrong date or time". If `t < now − 31 days`, reject it (the relay deletes everything older than 30 days, so it cannot be genuine).
6. **Decrypt** with the ratchet (`RatchetDecrypt`, including skipped keys). If decryption fails, or the decrypted bytes have no valid padding, keep the raw envelope as unapplied with reason `undecryptable` rather than dropping it.
7. **Unpad and parse** the events; store and apply each one (sections 10–11).
8. **Commit** the new ratchet state, the replay window, the receiver's HLC and the events in one database transaction, **then** acknowledge the envelope to the relay. If the app dies before the ACK, the relay delivers it again and step 4 or event idempotency makes the repeat harmless.

Rejected envelopes (malformed ones in step 1, steps 2–4, and step 5 when too old) are acknowledged and discarded, and counted in the debug log with no content. An `undecryptable` envelope passed the signature check, so its counter is marked in the replay window. Only the time check of step 5 needs a clock: the boundaries `now + 1 hour` and `now − 31 days` are themselves accepted.

## 9. Hybrid logical clock (HLC)
64 bits: the high 48 bits are the physical time in milliseconds since the Unix epoch (UTC), the low 16 bits a logical counter. Algorithm from Kulkarni et al. (section 2):
- **Local event or send:** `l' = max(l, now_ms)`; if `l' == l` then `c' = c + 1` else `c' = 0`.
- **Receive** (remote `l_m`, `c_m`): `l' = max(l, l_m, now_ms)`; `c'` = `max(c, c_m) + 1` if `l' == l == l_m`, `c + 1` if `l' == l`, `c_m + 1` if `l' == l_m`, else `0`.
- If `c` would exceed 65,535, use `l' = l' + 1` and `c' = 0`. For a local event this is the value waiting for the next millisecond would give, without blocking; it also works on receive, when `l'` comes from a partner clock that is ahead (up to 1 hour, section 8) and waiting would not help. `now_ms` comes from the injected `Clock`; a reading before 1970 counts as 0.
- Total order of events: compare `hlc`, then `author_device` bytes (unsigned), then `event_id`. This is the last-writer-wins order of section 10. The `event_id` only separates two events with the same `hlc` and author, which a correct author never makes; it keeps both phones on the same result even then.
- In JSON an HLC is 16 lowercase hexadecimal digits, so string order equals numeric order.

## 10. Events
Every change is an immutable event (spec 4.6). Fields:

| Field | JSON type | Size / format | Meaning |
|---|---|---|---|
| `event_id` | string | UUID v7 (RFC 9562), 36 lowercase characters | unique; applying the same `event_id` twice has no effect |
| `entity_type` | string | 1–32 characters `[a-z_]` | kind of entity, see registry below |
| `entity_id` | string | UUID v7, 36 characters | the entity changed |
| `op` | string | `create`, `update`, `delete`, `snapshot` | operation |
| `payload` | object | JSON object | type-specific fields; `{}` for `delete` |
| `hlc` | string | 16 hex digits (section 9) | when the author made the change |
| `author_device` | string | base64url, 16 bytes | author's device ID |
| `protocol_version` | integer | ≥ 1 | protocol the author used (section 11) |
| `schema_version` | integer | ≥ 1 | version of this `entity_type`'s payload |

- The UUID v7 time comes from the `Clock` and the random bits from the `RandomSource`: with 10 random bytes `r`, the 16 bytes are `unix_ts_ms` (48 bits, big-endian), `0x70 | (r[0] & 0x0f)`, `r[1]`, `0x80 | (r[2] & 0x3f)`, `r[3..10]` (RFC 9562 section 5.7, fixed-length random fields, no counter).
- **Merge rules** (spec 4.6): mutable entities use field-level last-writer-wins: an `update` payload holds only changed fields, and each field keeps the value of the event with the highest (`hlc`, `author_device`, `event_id`) (section 9). Append-only entities (chat messages, answers, logs) are only created; if two `create` events name the same entity (a correct author never sends that), the one highest in that order gives the whole payload. A `delete` is a tombstone, for every entity type that allows it: the entity is hidden, its fields are cleared and the payloads of its logged events and of its unapplied events (section 11) are purged, and its events still waiting in the outbox are not sent (section 17). A tombstone is final: an event of that entity arriving later, in any order and with any `hlc`, even one this release cannot apply, is logged without its payload and changes nothing (entity IDs are never reused). A `snapshot` stands for earlier events of its entity type. In v1 it exists only in a phone's own log (compaction, below) and is never sent; a `snapshot` received from a partner is an unknown op and stays unapplied (section 11). A snapshot that travels (initial sync, spec 4.6) needs its own payload format and is left to a later version.
- **Idempotent:** an event whose `event_id` is already stored, applied or unapplied, has no effect. With the order above and the final tombstone, the same set of events gives the same state in any order of arrival.
- Events from the partner are checked: `author_device` must be the sender of the envelope that carried them.
- **Compaction** (spec 4.6, local only, no wire format): once a phone's log holds 5,000 events of one entity type (an earlier snapshot included), it drops them all and logs one `snapshot` event in their place, in one database transaction. The snapshot is made like a local event (new UUID v7 `event_id` and `entity_id`, the next HLC, this device as author) and its payload is only `{"replaced": n}`, the number of events dropped. Merging uses only the merged state of each entity (every field with the stamp of the event that set it, the `create` stamp and the tombstone), never the log, so compaction changes no state and no later merge. The dropped events are removed from the log with their payloads, including values that later events replaced; the merged state keeps only current values, and a tombstoned entity keeps no fields. The phone keeps the `event_id` of every dropped event, written in the same transaction as the drop, so a late copy is still a duplicate (idempotency above). The snapshot's `entity_id` names no entity: it is never looked up and makes no entity row. Unapplied events (section 11) and the outbox (section 17) are not touched; snapshots are never put in the outbox, shown or exported.
- **Reading the plaintext.** The plaintext is exactly `{"events": [...]}` with at least one event. Senders write it as compact JSON (no whitespace), the fields of each event in the order of the table above; receivers accept any valid JSON. In every event, `event_id` (UUID v7) and `protocol_version` (integer, at least 1) are read first, before the rules of the event's version, like the envelope's `version` byte. An event whose `protocol_version` is above the local `PROTOCOL_VERSION` is kept as raw JSON, unapplied (section 11). Every other event has exactly the nine fields above with the types and forms given (an integer written as `1.0` is not an integer), and a `delete` has the payload `{}`. A payload nests at most 32 levels (`{}` is one level), a whole event at most 33.
- If the plaintext or any one of its events breaks these rules, or an event's author is not the sender, nothing of the plaintext is applied. The envelope was opened all the same, so the app commits the ratchet state, the replay window and its HLC as in section 8 step 8, keeps the envelope unapplied like an `undecryptable` one, and acknowledges it.

Registry (v1). Each feature issue adds its types here, with the payload fields, in the same pull request as the code.

| `entity_type` | Ops | Rule | Introduced by |
|---|---|---|---|
| `device` | `update` | LWW; first event after pairing and after every app update is the `hello` (section 11). Payload: any of `protocol_version` and `min_supported_protocol` (integers ≥ 1) and `envelope_versions` (a non-empty list of integers 1–255), at least one, no other field. `entity_id`: a UUID v7 the device picks once | protocol #16 |
| `profile` | `update` | LWW. Payload: any of `first_name` (1–50 characters, trimmed, no control characters), `gender` (`male` or `female`), `mode` (`engaged`, `contracted`, `married_cohab` or `married_remote`), at least one, no other field; `PairingProfile` in the package | protocol #12 (type), #16 (check), app pairing work |
| `message` | `create`, `delete` | append-only + tombstone. Payload of `create`: see "Chat payloads" below. A `delete` has `{}` | protocol #16 (rule), #53 (payload) |
| `reaction` | `update` | LWW per field; one entity per (message, author). Payload: see below | #53 |
| `receipt` | `update` | LWW per field, values only go up. Payload: see below | #53 |
| `answer_lock`, `answer` | `create` | append-only, no tombstone (answers are final). Payload: see "Question payloads" | #68 |
| `daily_assignment` | `create`, `delete` | append-only + tombstone | #68 |
| `reveal_mark`, `topic_thread`, `quiz_session`, `category_block`, `nikah_topic`, `intimacy_opt_in`, `pair_setting`, `joke_reaction` | `create`, `update` | LWW per field | #68 |
| `understanding`, `daily_pin`, `own_question`, `shuffle_preset` | `create`, `update`, `delete` | LWW per field + tombstone | #68 |

**Chat payloads** (issue #53; the checks are in `EntityRegistry.v1`). An event whose payload fails its check is kept unapplied as `invalid_payload` (section 11) like any other. "Unit" means a UTF-16 code unit, which is what a text field counts. "White space" means the characters Dart's `String.trim()` removes and its `\s` matches (the reference implementation is the package); an ID is "UUID-shaped": 8-4-4-4-12 lowercase hex digits, the version and variant digits are not checked.

- `message` `create`:
  - `text` (required): a string of at most 4,000 units. It may not be empty or only white space unless the message has an `attachment`.
  - `reply_to` (optional): the `entity_id` of the message answered (UUID-shaped text). The quote is read from that message when shown, never copied into the payload.
  - `thread_id` (optional, #68): the `entity_id` of the `topic_thread` the message belongs to (UUID-shaped). Without it the message is in the general chat.
  - `content_ref` (optional, #68): a question ID (see "Question payloads"): a joke shared as a message, so the partner's app can show it in its own language. `text` still carries the joke in the sender's language.
  - For these three, `null` counts as absent.
  - `attachment` (optional): an object with `kind` `photo` or `voice`, `blob_id` (the 22-character relay blob ID, section 12), `key` (the 32-byte file key, 43 characters of unpadded base64url whose last character is canonical) and `size` (an integer: the bytes of ciphertext on the relay, from the size of an empty file, 41 bytes, to 10,485,760). A `photo` may add `w` and `h` (integers from 1 to 20,000: pixel sizes, a hint for the layout). A `voice` needs `ms` (an integer from 1 to 185,000: the length, 3 minutes plus 5 seconds of encoder slack) and may add `wave` (1 to 64 integers from 0 to 255: loudness bars). The key travels inside the ratchet like the rest of the message; the blob rules are in section 12.
  - Unknown extra fields are ignored (a later release may add some), inside `attachment` too.
- `reaction` `update`: any of `message_id` (the `entity_id` of the message reacted to) and `emoji` (at most 32 units, no white space or control characters; `""` means "removed"), at least one, no other field. The `entity_id` is one per (message, author), made by the reacting device; a change or a removal is an `update` of `emoji`.
- `receipt` `update`: any of `delivered` and `read`, each 16 lowercase hex digits: the HLC (section 9) of the newest message of the other person that this person has received (`delivered`) or read (`read`). At least one, no other field. Senders only move a value up, so the last writer is also the highest; receivers do not check this. A receipt event does not wake the partner (`wake: 0`, section 17).

**Question payloads** (issue #68, Phase 2; decided by the app project; the checks are in `EntityRegistry.v1`). These types were added in package 0.2.0 without a new protocol version: a 0.1.0 release keeps their events unapplied as `unknown_entity_type` and applies them after an update (section 11). An event that fails its check is kept unapplied as `invalid_payload`; an op the type does not list is `unknown_op`.

Rules for every type below:
- A `create` carries every required field. An `update` carries at least one field and none of the type's **create-only** fields (marked †). They name what the entity is about, so a last-writer-wins `update` can never move an entity to another key. (A second `create` of the same entity is a bug of its author, as in the merge rules above; receivers do not check it.)
- Each listed field present must pass its check. Unknown extra fields are ignored, so a later release can add fields; an `update` holding only such fields passes.
- Lengths count UTF-16 code units. A boolean is JSON `true`/`false`; an integer is written without a fraction (`5.0` is refused).
- Formats:
  - *uuid*: UUID-shaped (8-4-4-4-12 lowercase hex digits).
  - *qid* (question ID): a content ID `[a-z][a-z0-9_]{0,63}`, or the *uuid* `entity_id` of an `own_question`.
  - *key* (a category or topic): `[a-z][a-z0-9_]{0,31}`.
  - *opt* (an answer option): `[a-z0-9_]{1,16}`.
  - *date*: `YYYY-MM-DD`, a real day of the proleptic Gregorian calendar, year `0000` included (`2026-02-29` is refused, `2028-02-29` passes).
  - *round*: a *date* (the daily question of that day) or a *uuid* (the `entity_id` of a `quiz_session`).
  - "distinct": no item repeated.

| `entity_type` | Payload |
|---|---|
| `answer_lock` | `round`, `question_id` (*qid*), `skipped` (bool). Carries no answer; `skipped: true` is a skip |
| `answer` | `round`, `question_id` (*qid*) and **exactly one** of: `choice` (1–12 distinct *opt*), `scale` (integer 1–10), `text` (1–1,000 units, not only white space as in "Chat payloads"), `order` (3–6 distinct *opt*), `gave_up` (`true` only); any form may also carry an optional `note` (1–140 units, not only white space as in "Chat payloads"): a sentence for the spouse, sent and revealed with the answer |
| `reveal_mark` | `round`†, `question_id`† (*qid*), `mark` (`agree`, `discuss` or `none`) |
| `topic_thread` | `origin`† (`question`, `nikah` or `manual`), `origin_id`† (0–128 units), `title` (1–100 units), `archived` (bool) |
| `understanding` | `source`† (`quiz`, `sulh`, `nikah` or `manual`), `source_id`† (0–128 units), `text` (1–500 units); optional `followup_on` (*date*, or `null` for none) |
| `daily_assignment` | `date` (*date*), `question_id` (*qid*), `source` (`pin`, `own` or `random`), `plan_version` and `content_version` (integers ≥ 1) |
| `daily_pin` | `on` (*date*, or `--MM-DD` for every year; `--02-29` passes), `pin` (`question`, `category` or `own`), `target` (*qid*). When `pin` and `target` are in the same payload, `target` must suit `pin`: a *key* for `category`, a *uuid* for `own` |
| `own_question` | `text`† (1–300 units), `type`† (`single_choice`, `multi_choice`, `yes_no`, `scale` or `free_text`), `options`† (for the two choice types only, and required for them: 2–6 objects, each with `id` (*opt*, distinct) and `text` (1–100 units); extra fields ignored), `pooled` (bool) |
| `shuffle_preset` | `name` (1–40 units), `categories` (1–40 distinct *key*), `count` (5, 10 or 20), `depth` (`light`, `medium`, `deep` or `any`), `no_typing` (bool) |
| `quiz_session` | `kind`† (`shuffle`, `category` or `nikah`), `question_ids`† (1–20 distinct *qid*), `status` (`open` or `closed`). The `create` is the invitation |
| `category_block` | `category`† (*key*), `blocked` (bool) |
| `nikah_topic` | `topic_id`† (*key*), `state` (`not_yet`, `talked` or `agreed`) |
| `intimacy_opt_in` | `enabled` and `adult_married` (bools), **both in every event**, `create` or `update`; `enabled: true` needs `adult_married: true` |
| `pair_setting` | `daily_timezone`: an IANA zone name, 1–64 characters `[A-Za-z0-9_+/-]` |
| `joke_reaction` | `question_id`† (*qid*), `reaction` (😂, 😄, 🙂 or 😐, or `""` for removed) |

What the package does **not** check, because it needs the app's state or content: which device may write an entity (the app counts an "own" entity's fields only when its creating device stamped them, as for `profile`), the winner among two first-wins entities (the daily assignment of a date: lowest `content_version`, then lowest `author_device`), duplicate entities for one key, that a `gave_up` answer is a riddle, that an option ID exists in the question, and the blind-reveal order (an `answer` is sent only after the partner's lock, without `skipped`, has been applied). These rules belong to each app or tool built on the package; a reader that skips them still merges the same state.

## 11. Versions and compatibility
- `PROTOCOL_VERSION = 1` and `MIN_SUPPORTED_PROTOCOL = 1` are constants of each package release. The envelope `version` byte, the QR, bundle and reply formats are all `1` in protocol v1.
- **Hello:** `device` `update` event with payload `{"protocol_version": 1, "min_supported_protocol": 1, "envelope_versions": [1]}`, sent first after pairing and again after every update.
- A sender never uses an envelope version the partner did not list.
- An event is stored **unapplied** (with a reason, never dropped) if its `protocol_version` is above the local `PROTOCOL_VERSION`, its `entity_type` or `op` is unknown, its `schema_version` is above the one this release knows, or its payload fails the type's check (a newer partner may use a value this release does not know). Reasons: `newer_protocol`, `unknown_entity_type`, `unknown_op`, `newer_schema`, `invalid_payload`. The app shows "Your partner has a newer version — please update". After an update, unapplied events are applied again in HLC order (events whose `hlc` cannot be read last, by `event_id`). An event kept as `newer_protocol` that the updated release still cannot read, or whose author is not the device that sent it, becomes `rejected`: kept, never applied, shown only in the debug log and not on the card. Limit: an event kept as `newer_protocol` is raw JSON in a layout this release does not know, so a delete purges its payload only if it names the entity in the v1 fields `entity_type` and `entity_id`; otherwise its payload stays until the update applies it (then the tombstone rule above purges it).
- If the partner's `min_supported_protocol` is above the local `PROTOCOL_VERSION`, the same card is shown. If the local `MIN_SUPPORTED_PROTOCOL` is above the partner's `protocol_version`, the app asks this person to tell their partner to update.
- New entity types, ops and payload fields do not need a new protocol version; they rely on the unapplied rule. A change to the meaning of existing fields, the envelope, the ratchet or the pairing does, together with an ADR.

## 12. Attachments
Photos and voice notes travel as encrypted blobs, not inside envelopes:
- Per file: a random 32-byte key and a random 16-byte `blob_id`.
- The file is encrypted with libsodium secretstream XChaCha20-Poly1305: the 24-byte stream header first, then the file in 65,536-byte plaintext chunks (the last one shorter and tagged `FINAL`). At most 10 MiB (10,485,760 bytes) of ciphertext per blob (relay limit). The ciphertext is the plaintext plus the 24-byte header and 17 bytes per secretstream chunk, so the largest file is 10,483,016 bytes (159 full chunks and a last one of 62,792 bytes). One byte more is refused by the sender (and a ciphertext over 10,485,760 bytes by the receiver).
- **Chunk rule.** A file of `n` bytes is `max(1, ceil(n / 65536))` chunks: every chunk is exactly 65,536 bytes except the last, which holds the rest (1 to 65,536 bytes; an empty file is one empty chunk). Only the last chunk carries `FINAL`, every other chunk carries `MESSAGE`. A file whose size is an exact multiple of 65,536 therefore ends with a full-size `FINAL` chunk. The receiver cuts the ciphertext after the 24-byte header into pieces of 65,553 bytes (the last one may be shorter, but at least 17), and refuses the whole file, returning no partial output, if the header or a chunk is missing or fails authentication, a `FINAL` tag appears before the last chunk or is missing from it, or any byte follows the final chunk. The secretstream has no associated data; the key is used for one file only. The stream header is drawn by libsodium itself, not by the package's `RandomSource`.
- **Cost.** The whole file and its ciphertext are held in memory (up to 10 MiB each) and processed on the caller's isolate; the app should call it from a background isolate. Plaintext of a refused file is zeroed, but copies made by the Dart runtime elsewhere are not tracked.
- **Package API.** `AttachmentCipher` (`generateKey`, `generateBlobId`, `encrypt`, `decrypt`) in `mawaddah_protocol`.
- The key, `blob_id`, size and media type travel inside the encrypted event that refers to the attachment. The relay sees only the blob ID, its size (plaintext size plus a fixed overhead; attachments are not padded) and when it was uploaded and fetched.
- **Relay transfer** (`relay/README.md`, "Blobs"): the sender uploads the ciphertext into the **receiver's** inbox with `PUT /v1/inbox/{inbox_id}/blobs/{blob_id}?size=<bytes>&chunk=<index>`, in order, in relay chunks of 1 MiB (the last one shorter; unrelated to the 64 KiB secretstream chunks), and deposits the envelope that names the blob only after the last chunk is stored. The receiver downloads each chunk with `GET …/blobs/{blob_id}?chunk=<index>` (header `Maw-Blob-Size` gives the size) and, once it has the whole file, deletes it with `DELETE …/blobs/{blob_id}` (the blob's ACK). The sender may delete an upload it gave up. The spec's `/v1/blob/{id}` sits under the inbox so the signed path names the inbox and the quota is per inbox. The relay deletes any blob 30 days after its first chunk.

## 13. Relay request signing
Every relay request except `GET /v1/pairing-slot/{slot_id or code}` and `GET /health` is signed with the device's `IKsig`. The signing input is these six lines joined by `\n` (0x0A), UTF-8, with no final newline (the spec's `method | path | sha256(body) | timestamp | nonce`, plus a label):
```
MAWADDAH-RELAY-V1
<METHOD>                 uppercase, e.g. PUT
<path>                   path and query exactly as sent, e.g. /v1/inbox/AbC.../envelopes?after=17
<sha256(body)>           64 lowercase hex digits; for an empty body the hash of zero bytes
<timestamp>              Unix time in seconds, decimal, no leading zeros
<nonce>                  16 random bytes, base64url (22 characters)
```
Headers:

| Header | Value |
|---|---|
| `Maw-Key` | `IKsig` public key, base64url (32 bytes) |
| `Maw-Timestamp` | the timestamp line |
| `Maw-Nonce` | the nonce line |
| `Maw-Signature` | Ed25519 signature over the signing input, base64url (64 bytes) |

The relay rejects a request if the signature does not verify, the timestamp is more than 300 seconds from its own clock, the nonce was seen in the last 15 minutes (spec 4.5 asks for at least 10; the accepted timestamps span 10 minutes, so the memory must be longer than that), or (for inbox routes) the key does not own that inbox, or (for deposits) is not its allowed sender. The `Maw-Wake` header of a deposit (section 17) is not signed: TLS protects it, and the relay decides on pushes in any case. Flipping it can only cause a missed or an extra wake-up, never access to content. `POST /v1/inbox` is signed with the key it registers, which proves the device holds it. The string names no relay, but a key is registered on one relay only (keys are per pairing), so a request captured on staging fails on production. The relay checks the body size, then the headers, the timestamp, the signature and last the nonce, and answers a failure with a JSON error code (`auth_missing`, `auth_malformed`, `clock_skew` with the relay's `server_time`, `bad_signature`, `nonce_reused`).

The path line is the path and query **as the relay's runtime parses the URL**. Clients therefore send only paths that URL parsing leaves unchanged: `/`, then base64url characters and `/`, then optionally `?` and a non-empty query of base64url characters, `=` and `&` (so no `.` segments, percent-escapes, `#`, `\` or empty `?`). The line they sign is then the line the relay rebuilds. Endpoints, bodies, limits and the full list of error codes are in [`relay/README.md`](relay/README.md).

## 14. Constants
| Name | Value |
|---|---|
| `PROTOCOL_VERSION` / `MIN_SUPPORTED_PROTOCOL` | 1 / 1 |
| QR secret `S` | 16 bytes |
| Pairing slot lifetime, code | 10 minutes, single use, 6 digits |
| Code lookups that find no open slot | at most 5 per IP address (IPv6: per /64) per sliding 10 minutes, then `429` |
| Safety number | 20 digits, 5 groups of 4 |
| `MAX_SKIP` / stored skipped keys / skipped-key lifetime | 1,000 / 1,000 / 30 days |
| Envelope size | ≤ 65,536 bytes; plaintext padded to 256-byte blocks |
| Replay window `W` | 1,024 envelopes |
| HLC time window | at most 1 hour ahead, at most 31 days behind |
| Relay request time window / nonce memory | ±300 s / 15 minutes |
| Attachment chunk / blob size | 65,536 bytes plaintext / ≤ 10 MiB (10,485,760 bytes) of ciphertext |
| Relay blob chunk | 1 MiB (1,048,576 bytes), the last one shorter; at most 10 per blob, uploaded in order |
| Blobs waiting in one relay inbox | at most 100 MiB, counted from each blob's first chunk (then `413 blob_quota_exceeded`) |
| Relay retention | every envelope and blob is deleted 30 days after it was stored (a blob: after its first chunk), fetched or not |
| Sealed envelope kept for resending | at most 1 day, then its events are sealed again (section 17) |
| Raw envelopes kept unapplied | 100 per reason (unknown version, undecryptable, refused plaintext), oldest deleted first |
| Relay fetch page | at most 100 envelopes and 1 MiB of envelope bytes (always at least one envelope) |
| Envelopes waiting in one relay inbox | at most 100 MiB (then `inbox_full`) |
| Sync retry back-off | 5 s, doubled after each unfinished run, at most 15 minutes; fetch pages per run: 100 |

## 15. Test vectors
Committed in `packages/mawaddah_protocol/test/vectors/`, used by the package tests, the app's tests and the partner bot, and (for relay signing) by the relay tests. One JSON file per area:

| File | Contents |
|---|---|
| `rfc4231_hmac.json`, `rfc5869_hkdf.json`, `rfc7748_x25519.json`, `rfc8032_ed25519.json`, `rfc7693_blake2b.json`, `xchacha20poly1305.json` | published test cases (the RFCs, draft-irtf-cfrg-xchacha-03 and libsodium's own test), to check the libsodium bindings; these files name their `source` instead of `generated_by` |
| `identity.json` | seeds → `IKsig`, `IKdh`, `device_id` |
| `pairing.json` | both paths: the random bytes each side draws (initiator: identity 64, `EKi` 32, `S` 16; joiner: identity 64, `EKj` 32) and the slot ID → bundle, QR text, reply, DH1–3, `SK`, `KC`, `TH`, `confirm`, `AD`, safety number; failing cases (wrong `S`, changed `confirm`, reply for another initiator, relabelled path, second reply, bad bundle signature, malformed QR texts) with the error name |
| `safety_number.json` | key pairs (both orders) → 20 digits |
| `ratchet.json` | a scripted conversation from `SK`, `AD`, the initiator's `EKi` secret and each side's random bytes (32 per new ratchet key): each step's side, plaintext, envelope bytes 0..50, header, chain key, `mk`, AEAD key and nonce, ciphertext, and at each DH ratchet step the new ratchet key, root key and both chain keys; two cases: in order with turn changes and crossing messages, and out of order (keys skipped in the current chain and, through `pn`, in the previous one; messages opened later from stored keys), where receive steps also list the skipped keys they create and the number stored |
| `envelope.json` | both identities (seeds), `SK`, `AD`, both ratchet keys, counter, HLC and plaintext → device IDs, padded plaintext, `mk`, AEAD key and nonce, bytes 0..50, ratchet header, ciphertext, signature and the whole envelope (the joiner's first message, three sizes); rejected cases built from the first one, each with the receiver's clock and replay window: tampered ciphertext, HLC and signature bytes, replayed counter, counter behind the window, time ahead and too old, wrong recipient, unknown sender, unknown version, short, counter 0, and re-signed but undecryptable, with the error name |
| `event.json` | events → plaintext bytes; refused plaintexts (malformed, wrong author) with the error name; batches of events from both devices (LWW with clock skew and an HLC tie, append-only with a tombstone before its create and a second create, every unapplied reason, the chat payload rules with eight valid and 25 invalid payloads, the question payload rules with 35 valid and 37 invalid events) → each entity's fields with the `event_id` that set them, `created` and `deleted`, the log with the purged payloads, and the unapplied events in order. Any order and repetition of the batches gives the same output |
| `attachment.json` | a key and a patterned file (`byte i = (7i + 3) mod 256`) of 0, 5, 65,536 and 65,537 bytes → the recorded ciphertext (libsodium draws the stream header, so it is recorded, not derived); refused inputs built from the 65,537-byte one by a named change (drop or cut the final chunk, drop the first, swap the two, add a byte, flip a bit in the header, the first or the last chunk, header only, 23 bytes, nothing) and a wrong key |
| `hlc.json`, `uuid7.json` | a start value and a list of sends and receives with the clock reading at each → each HLC value (clock going back, the four receive cases, a full counter); clock and 10 random bytes → UUID v7 |
| `relay_signing.json` | method, path, body, timestamp, nonce, key seed → signing input and signature |
| `wake.json` | each entity type of the registry and one unknown type → whether its `create`, `update` and `delete` wake the partner (section 17); envelopes of several events → whether the envelope wakes |

Format of every file:
```json
{
  "file": "pairing",
  "protocol_version": 1,
  "generated_by": "packages/mawaddah_protocol/tool/gen_vectors.dart",
  "cases": [
    { "name": "qr path, basic", "input": { "...": "..." }, "output": { "...": "..." } },
    { "name": "wrong secret", "input": { "...": "..." }, "error": "confirm_mismatch" }
  ]
}
```
Bytes are lowercase hex in vector files (easier to compare by eye than base64url). Values are deterministic: random bytes come from `SeededRandom` and are written into `input`, so another implementation can reproduce every output. Vectors are regenerated only together with a protocol change and its ADR; a pull request that changes a vector without one is wrong.

## 16. Known limits
Stated plainly, so nobody relies on more than this gives:
- **Not reviewed yet.** The implementation follows published specifications but has had no independent review; one is planned before v1.0.0.
- **The relay sees metadata** (spec 4.3): inbox IDs and that two inboxes are linked, envelope and blob sizes (rounded to 256 bytes for envelopes), times, whether a wake-up was asked, push tokens, and IP addresses for at most 24 hours. Because ratchet headers are not encrypted, it can also count messages per ratchet step and see the sender's clock time in each envelope (including a phone whose clock is wrong). The envelope `counter` is in the clear too, so it shows how many envelopes each phone has sent since pairing.
- **Code path without comparison is not safe:** a 6-digit code cannot authenticate keys. The app requires the safety-number comparison on that path; skipping it is not possible by design.
- **Codes can be guessed, slowly:** a code lookup is unsigned, and each address gets 5 lookups per 10 minutes that find no open slot (a used slot counts as a miss). With `N` slots open at once, one guess finds some slot with probability `N`/10^6, so someone with many addresses can find codes. A found code only lets them answer first, which blocks that attempt: the code path requires the safety-number comparison, which then fails. The relay holds at most 100,000 open slots. The limit is per address, so phones behind one carrier-grade NAT share it: someone there who makes 5 wrong guesses blocks code lookups from that address for up to 10 minutes (the QR path is not affected).
- **One slot store:** all open slots are in one Durable Object, so codes are unique among them. It handles pairing traffic for many couples, but it is a single point the relay depends on for pairing (not for messages).
- **The QR is a one-time bearer secret:** someone who photographs it during its 10 minutes can answer first. The real partner's phone then reports the invitation as used (section 4.5); the people have to notice and unpair.
- **Safety number strength** is about 66 bits and relies on fresh joiner keys revealed only after the bundle is received (section 5).
- **No post-quantum protection.** Recorded traffic could be decrypted by a future large quantum computer.
- **A phone that is unlocked and compromised** exposes what is on it; the ratchet only limits what an attacker learns before and after (forward secrecy and post-compromise recovery).
- **Clock trust:** HLC order depends on the phones' clocks within the windows above; a phone with a badly wrong clock delays its own envelopes until fixed.
- **Push metadata:** the relay learns which deposits asked for a wake-up (section 17), so it can tell an event that wakes (a chat message, a question lock or answer, a quiz invitation, a new topic thread) from one that does not (a receipt, a setting) by its timing and flag. The flag does not say which of them it is, but timing and size can hint at it: a lock makes the partner's phone send its answer within seconds, even with the app closed, so a question round shows as quick wake-ups both ways, unlike a chat reply. It never learns the content.
- **Inbox quota:** one inbox holds at most 100 MiB of waiting envelopes. If the receiving phone stays away long enough for its partner to fill that, further deposits wait in the partner's outbox until the receiver fetches and acknowledges. Blobs have their own 100 MiB per inbox, reserved at each blob's first chunk, so an upload that was never finished or deleted holds its share until its 30 days pass.
- **30 days on the relay, then gone:** an envelope or attachment that the receiving phone has not fetched within 30 days is deleted from the relay (Cloudflare's own 30-day storage recovery aside, which holds only ciphertext). A phone away longer than that misses it, and the relay cannot say what was lost. An attachment whose blob was deleted shows as unavailable; the sender can send it again.
- **Registration limit per network:** the relay allows 5 new inboxes per IP address (IPv6: per /64) per hour. Phones behind one carrier-grade NAT address share that limit, so a busy mobile network could make a pairing attempt wait up to an hour.
- **New keys cost the relay a little each:** any request signed with a fresh key (valid signature, no inbox) creates a small device object holding its nonce for 15 minutes, before any per-IP limit applies. This is an abuse and cost risk, not a privacy one; a Cloudflare rate-limiting rule at the edge is planned with the deployment (protocol #25).
- **Wake-ups are best effort:** the relay sends one push per deposit with `Maw-Wake: 1` and does not retry it; Google may delay or drop it (Android battery savers, quotas), and FCM keeps only the newest while the phone is offline (the relay sets FCM collapse key `s`, an addition to spec 4.5, whose data stays exactly `{"t":"s"}`; the phone fetches everything on one sync anyway). A phone must not depend on pushes: it also syncs when the app opens. The relay deletes a push token that FCM reports as unregistered, so the app sends its current token again (`POST /v1/inbox/{id}/push-token`) when it opens. The partner decides `Maw-Wake`, so a partner's phone (or a modified app) can wake the other phone on every deposit; that costs battery, never content, and the deposit quota bounds it.
- **Compaction keeps event IDs and loses history:** after compaction (section 10) a phone keeps the 36-character `event_id` of every event it ever logged, so the log still grows by that much per event. Only the merged state remains, so a later release cannot rebuild an entity type's state from its events under new merge rules; a change of merge rule must work from the merged state. Removed rows can stay in the database file's free pages (and its write-ahead log) until they are overwritten; the database is encrypted, but "removed" means removed from the log, not wiped from the disk.
- **A delete cannot recall an upload:** a delete removes its entity's queued events from the outbox and drops a sealed envelope that carries one (section 17), so deleted content that never left the phone is not sent. An envelope whose upload had already started, or that the relay took while its answer was lost, is on the relay all the same: the partner's phone receives the content, then the tombstone, and purges it. An envelope the relay took while its answer was lost stays stored until the next run's check drops it; the partner already has it, and the tombstone follows. Removed outbox rows and sealed envelopes can stay in the database file's free pages until overwritten, as for compaction. Each dropped envelope costs the partner's phone one skipped key for up to 30 days (section 6); a message that would need more than 1,000 new skipped keys is refused (`tooManySkipped`), which only some 1,000 envelopes dropped in a row before one gets through could cause.
- **New-version envelopes wait for an update, within limits:** a phone keeps at most 100 envelopes of a version it cannot read (section 8); a partner on a newer release who sends more before this phone is updated loses the oldest. Until then they stay on the phone as raw ciphertext (in the app's encrypted database) with no time limit other than that cap: dropping them would lose content the update can still open. Their signature cannot be checked until then, so a hostile relay could plant such bytes to show the "newer version" card, which then stays until the update (or until 100 newer ones push them out); after the update they fail the signature check and are removed. A kept envelope that opens as a refused plaintext or undecryptable moves under that reason and counts in its cap of 100, so it can push out the oldest one kept there. Once the phone can read it, a kept envelope passes the replay window only if its counter is less than 1,024 below the highest counter this phone has accepted meanwhile; otherwise it is refused as a replay and its content is lost.
- **Relay refusals are retried:** the sync engine retries every failed deposit with back-off until the app acts on the relay's code, including one the relay refuses for good (`inbox_not_found` after the partner unpaired). `SyncReport.relayError` names the relay's code, and the app decides what to do: it shows a notice and never erases anything on the relay's word alone (SECURITY.md, hostile relay).

## 17. Outbox and sync loop
How a phone sends and fetches envelopes (spec 4.6 and 8.7). It adds no wire format; it fixes the order of steps so that a crash, a lost answer or a week offline loses nothing and never reuses a key.

**Local changes.** A change becomes events (section 10) that are applied locally and added to the **outbox** in one database transaction, together with the HLC. The app works fully offline; only sending waits for the network. An event already stored (a repeated **Done** tap) is neither applied nor queued again.

**Deletes** (spec 4.6: tombstoned content is never re-sent). In the same transaction as a `delete`, made on this phone or received from the partner, the entity's other events still in the outbox are removed from it, and every sealed envelope carrying one of them is dropped; that envelope's other events stay in the outbox and are sealed again. The delete itself is sent; the partner applies the delete of an entity it never saw as a tombstone (section 10). A local event of an entity that is already deleted is logged without effect (section 10) and not queued. A dropped envelope leaves a skipped key on the partner's phone (section 6, with its limit in section 16) and a gap in its counters, which the replay window accepts (section 8).

**One run** (`SyncEngine.syncOnce`) first receives, then sends: the initiator can send only after the joiner's first message has arrived (section 6), and receiving first shows the partner's news sooner. Only one run happens at a time; a call during a run waits for it and then starts one more run, shared by all calls made meanwhile. A relay failure stops that half of the run and is retried later with the back-off of section 14; a database failure stops the run and keeps nothing of the step that failed. The back-off only says when to try again: the app schedules that try, and also syncs on every push, when it opens and after a local change. A run is unfinished (and gives a retry time) after a relay failure, an envelope left on the relay, or 100 fetched pages with more possibly waiting; an initiator waiting for the joiner's first message needs no retry, because that message comes with a push.

**Receiving.**
1. If the stored cursor has not been acknowledged in this app session (an ACK lost, or the app stopped before it), acknowledge it again. If that fails, fetch all the same: the next ACK covers it.
2. Fetch the envelopes after the stored cursor. Handle each in order as in section 8, and store its cursor in the same transaction as its events, session, replay window and HLC (or alone, for an envelope that is discarded).
3. After each page, acknowledge the last cursor handled. An ACK is cumulative: the relay deletes every envelope up to and including that cursor. Fetch the next page only if the relay said `more` (and the page moved the cursor); otherwise receiving is done.
4. An envelope whose time is ahead of the clock (section 8 step 5) stops the run's receiving: neither it nor anything after it is acknowledged, so it is fetched again next time. The phone stores when this first happened and shows the wrong-time card after 24 hours; the date is cleared once the envelope opens.
5. Kept raw envelopes (unknown version, undecryptable, refused plaintext) are stored by their cursor; at most 100 per reason, the oldest deleted first (section 8 asks this for unknown versions; the others are capped too so the database cannot grow without limit).
6. **Kept for an unknown version, opened again.** A release can open a version only once the app is updated, which restarts it, so once per app start, before step 1, each envelope kept for an unknown version is opened again, oldest first, as in section 8 (with the step 5 rule given there). One the release still cannot read stays kept and is not counted again. One that opens is applied, and its events, session, replay window and HLC are committed together with its removal from the kept list (no cursor or ACK: the relay deleted it long ago). A refused plaintext or an undecryptable one stays kept under that reason (same cursor and receipt time). One rejected in steps 1–5 (now read with the version known) is removed, except one ahead of the clock, which stays kept and is tried again at each run until it opens; like one left on the relay (step 4 above), it makes the run unfinished and counts for the wrong-time card. Its counter may by then be `W` or more below the highest accepted one; it is then refused as a replay (section 16).

**Sending.**
1. Envelopes already sealed go first, as **the same bytes**, in counter order. A deposit that failed is therefore repeated without using up another counter or ratchet key, however long the phone stays offline. If the relay did take it but its answer was lost, the copy is refused as a replay (section 8 step 4).
2. A sealed envelope older than 1 day is not deposited any more; its events stay in the outbox and are sealed again in step 3. The relay keeps an envelope at most 30 days, so the partner never receives one more than 31 days old (section 8 step 5). The dropped ratchet message only leaves a skipped key (section 6).
3. The rest of the outbox, in order, is split into plaintexts of at most 65,279 bytes (section 7). For each: store the new counter; seal with the next HLC; in one transaction save the ratchet session, the HLC and the sealed envelope; deposit it; remove it and its events from the outbox. If saving fails, the envelope never leaves the phone, so the next run, which starts from the stored session, cannot expose two ciphertexts under one message key.
4. Just before each deposit, in a transaction, the phone checks that the envelope is still stored and that every event it carries is still in the outbox. If a delete committed meanwhile removed one (see **Deletes** above), the envelope is dropped and the rest of the outbox is split and sealed again. Because the check is a transaction, a delete committed before it always wins; one committed after the upload has started cannot stop it (section 16).
5. Sending stops at the first deposit that fails, so at most one sealed envelope waits while the relay cannot be reached.

**When to run.** A phone runs a sync when it opens, after each local change, when a wake-up arrives and at the time a previous report gave. Apps may also poll on a timer, with or without push (the app does so about every 15 minutes in the background and about every 30 seconds while open). Like the push, the timer is best effort: Android may delay it, and a phone must still catch up fully at the next run. The relay sees each poll as a fetch (section 16, metadata).

**Compaction.** A run ends by compacting each entity type with 5,000 logged events or more (section 10), whether or not the relay answered, in one transaction that also saves the HLC (the snapshot takes the next value). A run stopped by a database failure skips it; the next run catches up.

**Wake-up flag.** The sender asks for a push (deposit header `Maw-Wake: 1`) when any event of the envelope deserves a notification; otherwise `Maw-Wake: 0`. One table, by `entity_type` and `op`; a type or op not listed does not wake:

| `entity_type` | Ops that wake |
|---|---|
| `message` | `create` (a chat message) |
| `answer_lock` | `create` (the partner may now send its answer, so its phone must run a sync) |
| `answer` | `create` (the reveal is ready) |
| `quiz_session` | `create` (an invitation) |
| `topic_thread` | `create` (a new topic to talk about) |
| `device`, `profile`, `reaction`, `receipt`, `reveal_mark`, `understanding`, `daily_assignment`, `daily_pin`, `own_question`, `shuffle_preset`, `category_block`, `nikah_topic`, `intimacy_opt_in`, `pair_setting`, `joke_reaction` | none |

Every type of the registry (section 10) has a row, and `wake.json` (section 15) lists the table. The question rows came with package 0.2.0; a 0.1.0 phone never sends those types, so it never needs them. A wake-up is not a notification: the receiving app decides what to show, and bundles partner updates (the app's spec 8.4). Each feature that adds an entity type adds its row here and in `WakePolicy`, in the same pull request (invitations and reveal-ready wake; settings do not).
