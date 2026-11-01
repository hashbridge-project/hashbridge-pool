# TDR 06a: Implementation notes for the hub's SV2 Job Declaration client

Date: 2026-10-31. Status: **notes**, input to TDR 06 §7 step 3
(`hub_api::sv2_upstream`, `harness::sv2_sim`). Everything below was read from
the source of the pinned release unless marked *(unverified)* or *(lab)*;
nothing was compiled. Code snippets are sketches written against the
signatures read at the tags in §11, not tested code.

**Pinned release:** the `stratum-core` 0.6.0 set, tag `v1.12.0` of
`stratum-mining/stratum` (2026-09-17), and `sv2-apps` tag `v0.8.0`
(2026-09-17), which is what `stratumv2/pool_sv2:v0.8.0` runs. The crate
versions on crates.io match the `Cargo.toml` files at `v1.12.0`, and docs.rs
for `codec_sv2` 7.0.0 shows the same API (`MessageFrame`, no
`StandardSv2Frame`).

## 0. What changes TDR 06's plan

1. **Full-template is mandatory against SRI.** The embedded JDS refuses a
   `SetupConnection` without `DECLARE_TX_DATA`
   (`jd-server/.../downstream/common_message_handler.rs:100`, test
   `jd_integration.rs::jdc_coinbase_only_mode_rejected_by_jds`, confirmed in
   the lab), and the pool only takes a `SetCustomMiningJob` whose token is an
   *activated* token, which only `DeclareMiningJob.Success` hands out
   (`jd-server/.../job_declarator/mod.rs:409-489`). Coinbase-only cannot work
   against `pool_sv2` v0.8.0 or `main`. Step 4 (`DeclareMiningJob`,
   `ProvideMissingTransactions`, `PushSolution`) moves into step 3; coinbase-only
   becomes an optional later mode for some other pool (§5.8). Budget about one
   more week for step 3 and drop most of step 4.
2. **The hub's template needs more than it has.** `DeclareMiningJob` needs
   every transaction's wtxid (GBT's `hash`, not parsed today in
   `bitcoind.rs`), and `ProvideMissingTransactions` needs the raw
   transactions (GBT's `data`, already kept). The declared coinbase must be
   SegWit-serialized (the JDS slices it at a fixed offset of 43 bytes, §6.3),
   so every upstream block carries a coinbase witness, so it must carry a
   witness commitment output, or Core's `checkBlock` fails it with
   `unexpected-witness`. `chain::Template::witness_commitment` is optional
   today, and `harness::chain::SimChain` sets it to `None`.
3. **Token binding.** TDR 06 §2 says SRI binds each token to the
   `user_identifier` it was allocated under and the pool rejects a custom job
   on a channel with another `user_identity`. That is `main`
   (`pool_rejects_set_custom_mining_job_with_mismatched_user_identity`), not
   v0.8.0, where the JDS ignores `user_identifier` and binds tokens to the JDS
   *connection* only. Allocate every token with `user_identifier` = the
   `user_identity` of the channel it will be used on; that works on both.
4. **Nobody else propagates the block.** `PushSolution` is a stub in
   `bitcoin_core_sv2` 0.6.0 (`handle_push_solution`: `// todo`, also on
   `main`), and the pool does not submit blocks found on custom jobs (its
   `SubmitSolution` path needs a `template_id`, which custom jobs lack). The
   hub's own bitcoind is the only propagator. The ordering invariant (bitcoind
   first) is unchanged; the redundancy the spec promises does not exist at
   SRI.
5. **Activated tokens live 10 to 20 seconds.** `ACTIVE_TOKEN_TIMEOUT_SECS =
   10`, janitor every 10 s. `SetCustomMiningJob` must go out as soon as
   `DeclareMiningJob.Success` arrives. Allocated tokens live 24 h today, but
   the code says "ideally 10 minutes" (sv2-apps issue 335): keep a small pool
   (2 or 3), not a stockpile.
6. **No per-share success.** SRI acknowledges only when `share_batch_size`
   accepted shares have accumulated (10 in the example config), or at once on
   a block; errors come per share at once. `new_shares_sum` is
   `floor(Σ job difficulty over the batch)` as u64 (0 for CPU-miner batches).
   `pool_shares.verdict` needs three states (accepted, rejected, unconfirmed),
   and statements should use count × job difficulty, not `new_shares_sum`.
7. **The pool tells a custom-work client nothing about the chain.** It skips
   `SetNewPrevHash` and templates for `REQUIRES_WORK_SELECTION` connections
   (`template_distribution_message_handler.rs:53-57, 220-224`). A silent pool
   looks healthy; outage detection (TDR 06 §5.2) has to rest on the
   per-job-set round trip (`DeclareMiningJob` → `SetCustomMiningJob.Success`)
   and timeouts, not on pool traffic.
8. **API drift.** `StandardSv2Frame`/`Sv2Frame` are gone (now `MessageFrame` /
   `SerializedFrame`). `SetCustomMiningJob` has no `coinbase_tx_value_remaining`
   or `extranonce_size` any more; Rust field names differ from the spec text
   (§3.4). Pin `=` versions of one set (§1) and budget an upgrade per release.
9. **No light reusable network helper.** `network_helpers_sv2` stopped at 4.0.1
   (on `codec_sv2` 3.x). Its successor lives in `stratum-apps` 0.8.0, which drags
   in `stratum-core`, `bitcoin` 0.32, `miniscript`, `config`, `dashmap` and more.
   Write the ~150-line Noise stream ourselves (§2.4), after
   `stratum-apps/src/network_helpers/noise_stream.rs` (MIT OR Apache-2.0, so
   copying with attribution into this AGPL repo is fine).

## 1. Dependencies

### 1.1 What to add

```toml
# Cargo.toml [workspace.dependencies]: one SRI release set (stratum v1.12.0,
# sv2-apps v0.8.0, 2026-09-17). Bump all together; each release bumps majors.
codec_sv2           = { version = "=7.0.0", features = ["noise_sv2"] }  # default "std" kept
noise_sv2           = "=2.0.0"
framing_sv2         = "=8.0.0"
binary_sv2          = "=7.0.0"
parsers_sv2         = "=0.6.0"
common_messages_sv2 = "=9.0.0"
mining_sv2          = "=12.0.0"
job_declaration_sv2 = "=10.0.0"
bs58                = { version = "0.5", features = ["check"] }   # authority key, §2.1
# harness only (sv2_sim, §8): the pool's own channel code and its bitcoin types
channels_sv2        = "=8.0.0"
bitcoin             = "0.32"
```

`hub-api` takes the first nine; `harness` adds `channels_sv2` and `bitcoin`.
`handlers_sv2` (dispatch traits, needs `trait-variant`) is optional; matching
on the parsers enums is enough. Do not add `stratum-core`, `stratum-apps` or
`jd_client_sv2` (TDR 06 §4).

### 1.2 What they pull in (crates.io API, 2026-10-31)

| Crate | Normal dependencies | Features to note |
| --- | --- | --- |
| `codec_sv2` 7.0.0 | `framing_sv2` ^8, `binary_sv2` ^7, `buffer_sv2` ^3, `rand` 0.8 (no default), `noise_sv2` ^2 (optional) | `default = ["std"]`; `noise_sv2` is the implicit feature for the optional dep; leave `with_buffer_pool` off |
| `noise_sv2` 2.0.0 | `secp256k1` ^0.28.2 (`hashes`, `alloc`, `rand`), `chacha20poly1305` ^0.10.1 (`alloc`), `rand` 0.8, `zeroize` ^1.8.2 | `std` → `secp256k1/rand-std`, `rand/std_rng` |
| `framing_sv2` 8.0.0 | `binary_sv2` | `with_buffer_pool` only |
| `binary_sv2` 7.0.0 | `derive_codec_sv2` 2.0.0 (proc-macro, no deps) | `default = ["no_std"]` (alloc only; harmless) |
| `buffer_sv2` 3.0.1 | `aes-gcm` ^0.10.2 (`alloc`, `aes`) | (for its `AeadBuffer` trait) |
| `parsers_sv2` 0.6.0 | the five subprotocol crates, `extensions_sv2` 0.3.0, `framing_sv2` | none |
| `mining_sv2` 12.0.0, `job_declaration_sv2` 10.0.0, `common_messages_sv2` 9.0.0, `template_distribution_sv2` 7.0.0, `extensions_sv2` 0.3.0 | `binary_sv2` only | none |
| `channels_sv2` 8.0.0 (harness) | `bitcoin` ^0.32.5, `primitive-types` ^0.13.1, `tracing`, `mining_sv2`, `template_distribution_sv2` | `no_std` → `hashbrown` |

No `bitcoin` crate in the hub. New to `Cargo.lock`: `secp256k1` 0.28.2 with
`secp256k1-sys` 0.9.2 (a second C build of libsecp256k1, with `cc`, already
present), `bitcoin_hashes` 0.13, `chacha20poly1305`/`chacha20`/`poly1305`,
`aes-gcm`/`aes`/`ghash`, `cipher`, `aead`, `bs58`. `zeroize` (1.9.1), `rand`
(0.8.8) and `tokio` (1.54.1) are shared.

**secp256k1 0.28 next to 0.29.** They link side by side: `secp256k1-sys`
0.9.2 has `links = "rustsecp256k1_v0_9_2"`, 0.10.1 has
`links = "rustsecp256k1_v0_10_0"`, and the C symbols are version-prefixed.
The types do not mix: never hand our 0.29 `XOnlyPublicKey` or `Keypair` to
`noise_sv2`. Use the byte-array constructors, `Initiator::from_raw_k([u8; 32])`
and `Responder::from_authority_kp(&[u8; 32], &[u8; 32], Duration)`.

**MSRV and licence.** The `stratum` repo pins `rust-toolchain.toml` to 1.75.0
at `v1.12.0` (the crates declare no `rust-version`); fine under 1.88. All SRI
crates are MIT OR Apache-2.0; `secp256k1` and `bitcoin_hashes` CC0-1.0; the
RustCrypto crates Apache-2.0 OR MIT; `bs58` MIT/Apache-2.0. All compatible with
AGPL-3.0-only.

**Errors.** None of `codec_sv2::Error`, `noise_sv2::Error`,
`parsers_sv2::ParserError`, `binary_sv2::Error` implements
`std::error::Error` (codec, parsers and binary have `Display`, noise only
`Debug`), so `?` into `anyhow` does not work: `.map_err(|e| anyhow!("{e:?}"))`.

## 2. Noise handshake as initiator

### 2.1 The authority key

Spec §4.7: base58check of `[0x01, 0x00] || x_only_pubkey[32]` (LE u16
version 1). Test vector (spec 4.7.1):
`9bXiEd8boQVhq7WddEcERUL5tyyJVFYdU8th3HfbNXK3Yw6GRXh` → 34 bytes, prefix
`[1, 0]`, key `76637000979c1c11…b08a7455`. SRI's example key in every pool
config, `9auqWEzQDVyd2oe1JVGFLMLHZtCo2FFqZwtKA5gd9xbuEu7PH72`, decodes to
`[1, 0] || 24ee3c3804a1aaa4…092b6ce7`; its secret
`mkDLTBBRxdBv998612qipDYoTK3YUrqLe8uWw7gu3iXbSrn2n` is base58check of 32 bytes
with no prefix (`stratum-apps/src/key_utils/mod.rs`). Lab and `sv2_sim` can
share that public test pair.

```rust
/// `[upstream] authority_pubkey` → the 32-byte x-only key `noise_sv2` wants.
pub fn parse_authority_key(s: &str) -> anyhow::Result<[u8; 32]> {
    let raw = bs58::decode(s).with_check(None).into_vec()?;
    anyhow::ensure!(raw.len() == 34 && raw[..2] == [1, 0], "not an SV2 authority key (version 1)");
    Ok(raw[2..].try_into().expect("34 - 2"))
}
```

Validate at config load: `noise_sv2::Initiator::from_raw_k(k)` fails with
`Error::InvalidRawPublicKey` if the bytes are not an x-only point.

### 2.2 What the handshake checks

Noise NX with ElligatorSwift (spec §4.5): the initiator sends 64 bytes; the
responder answers 234 bytes (`INITIATOR_EXPECTED_HANDSHAKE_MESSAGE_SIZE` =
64 ephemeral + 80 encrypted static + 90 encrypted certificate). Neither
handshake message has an SV2 header. The certificate payload
(`SIGNATURE_NOISE_MESSAGE`, 74 bytes) is `version u16 (0) || valid_from u32 ||
not_valid_after u32 || schnorr_sig[64]`, signed (BIP-340) by the authority key
over `SHA-256(version || valid_from || not_valid_after || responder_static_xonly)`.

`noise_sv2` 2.0.0 (`signature_message.rs:118-153`, `initiator.rs:312-439`):

- With `Some(authority)` (`from_raw_k`, `new(Some(..))`): the version must be
  0, `valid_from − 10 ≤ now ≤ not_valid_after + 10` (`TIME_LEEWAY = 10` s, local
  clock), and the signature must verify. Failure: `Error::InvalidCertificate`,
  wrapped by codec as `codec_sv2::Error::NoiseSv2Error(..)`.
- With `None` (`without_pk()`), only the version is checked, and
  `step_2` returns `Ok` exactly as for a verified peer. The hub must never
  construct an initiator without the configured key.
- The responder mints the certificate per handshake from its own clock:
  `valid_from = now`, `not_valid_after = now + cert_validity` (pool config
  `cert_validity_sec`, 3600 in the examples). A hub clock more than 10 s behind
  the pool's fails every handshake. Run NTP; log the certificate times on
  failure (they are in the error's `SignatureNoiseMessage`).

### 2.3 How SRI's apps do it

`jd-client/src/lib/upstream/mod.rs:145-217`: `resolve_host` →
`TcpStream::connect` under `TCP_CONNECT_TIMEOUT` (5 s) →
`stratum_apps::network_helpers::connect_with_noise(stream,
Some(authority_pubkey))` (`network_helpers/mod.rs:119`, 10 s per handshake
read) → `NoiseTcpStream::into_split()` → `spawn_io_tasks` (one task loops
`read_frame` into an `async_channel`, one drains a channel into
`write_frame`) → `SetupConnection` over those channels. The JDS connection is
built the same way. `NoiseTcpReadHalf::read_frame` is documented as **not
cancellation-safe**, which is why it lives in its own task.

### 2.4 The hub's version (`sv2_upstream/noise.rs`, sketch)

```rust
use codec_sv2::{Decoded, Decrypted, Handshake, InitiatorSent, MessageFrame, NoiseDecoder,
                NoiseEncoder, SerializedFrame, TransportDecryptState, TransportEncryptState};
use noise_sv2::{Initiator, INITIATOR_EXPECTED_HANDSHAKE_MESSAGE_SIZE};
use parsers_sv2::AnyMessageOwned;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{tcp::{OwnedReadHalf, OwnedWriteHalf}, TcpStream};

pub struct NoiseReader { r: OwnedReadHalf, dec: NoiseDecoder, st: Option<TransportDecryptState>, buf: Vec<u8>, got: usize }
pub struct NoiseWriter { w: OwnedWriteHalf, enc: NoiseEncoder, st: TransportEncryptState }

fn e<E: std::fmt::Debug>(x: E) -> anyhow::Error { anyhow::anyhow!("{x:?}") }

pub async fn connect(addr: &str, authority: [u8; 32]) -> anyhow::Result<(NoiseReader, NoiseWriter)> {
    let t = std::time::Duration::from_secs(10);
    let sock = tokio::time::timeout(t, TcpStream::connect(addr)).await??;
    sock.set_nodelay(true)?;
    let (mut r, mut w) = sock.into_split();
    let (mut enc, mut dec) = (NoiseEncoder::new(), NoiseDecoder::new());
    let (first, hs) = Handshake::initiator(Initiator::from_raw_k(authority).map_err(e)?)
        .step_0().map_err(e)?;                                   // consumes the state: no retry
    w.write_all(enc.encode_handshake(first).as_ref()).await?;    // 64 bytes, no header
    let second = loop {                                          // as noise_stream.rs receive_handshake_frame
        let mut b = vec![0u8; dec.writable_len()];
        tokio::time::timeout(t, r.read_exact(&mut b)).await??;
        dec.writable().copy_from_slice(&b);
        if let Decoded::Frame(m) = dec.next_handshake_frame::<InitiatorSent>().map_err(e)? { break m; }
    };
    let msg: [u8; INITIATOR_EXPECTED_HANDSHAKE_MESSAGE_SIZE] = second.payload().try_into()?;
    let (est, dst) = hs.step_2(msg).map_err(e)?.split();         // certificate checked here
    Ok((NoiseReader { r, dec, st: Some(dst), buf: vec![], got: 0 }, NoiseWriter { w, enc, st: est }))
}

impl NoiseReader {
    /// One whole frame. Not cancellation-safe: call it only from a dedicated reader task.
    pub async fn read_frame(&mut self) -> anyhow::Result<SerializedFrame> {
        loop {
            let want = self.dec.writable_len();          // ≤ one 65535-byte chunk; 0 = already buffered
            if self.buf.len() != want { self.buf.resize(want, 0); self.got = 0; }
            while self.got < want {
                let n = self.r.read(&mut self.buf[self.got..]).await?;
                anyhow::ensure!(n > 0, "connection closed");
                self.got += n;
            }
            self.dec.writable().copy_from_slice(&self.buf);
            self.got = 0;
            let st = self.st.take().ok_or_else(|| anyhow::anyhow!("decryption failed earlier"))?;
            match self.dec.next_transport_frame(st).map_err(e)? {   // Err consumes the state: reconnect
                Decrypted::Frame(f, st) => { self.st = Some(st); return Ok(f); }
                Decrypted::Incomplete(_, st) => self.st = Some(st),
            }
        }
    }
}

impl NoiseWriter {
    pub async fn send(&mut self, m: AnyMessageOwned) -> anyhow::Result<()> {
        let frame = MessageFrame::<AnyMessageOwned>::try_from(m).map_err(e)?;  // sets ext type, channel bit
        let bytes = self.enc.encode_transport(frame, &mut self.st).map_err(e)?;
        self.w.write_all(bytes.as_ref()).await?;
        Ok(())
    }
}
```

`connect` is called twice per session: pool mining port and JDS port (same
authority key; `pool_sv2` serves its JDS on `[jds] listen_address`, 33334 in
the examples).

## 3. Framing, codec and parsing

### 3.1 Types at this release

- `framing_sv2::framing::MessageFrame<T>` (outbound, message not yet
  serialized): `MessageFrame::from_message(msg, msg_type: u8, ext_type: u16,
  channel_msg: bool) -> Result<_, framing_sv2::Error>`; `header()`,
  `encoded_length()`. Implements `EncodableFrame` for `T: Serialize + GetSize`.
- `framing_sv2::framing::SerializedFrame<B>` (inbound bytes);
  `codec_sv2::SerializedFrame` = `SerializedFrame<Vec<u8>>` without
  `with_buffer_pool`. `header()`, `payload() -> &mut [u8]` (after the 6-byte
  header), `channel_id() -> Option<u32>` (first 4 payload bytes when the bit
  is set), `as_bytes()`.
- `framing_sv2::header::Header`: 6 bytes, `extension_type: u16 LE`,
  `msg_type: u8`, `msg_length: U24 LE`. `ext_type()`,
  `ext_type_without_channel_msg()`, `channel_msg()`, `msg_type()`,
  `payload_length()`.
- `codec_sv2::{NoiseEncoder, NoiseDecoder}` plus the type-state handshake
  `Handshake<Initiator> --step_0--> Handshake<InitiatorSent> --step_2-->
  Transport --split--> (TransportEncryptState, TransportDecryptState)`
  (`codec-sv2/src/state.rs`). `encode_transport(frame, &mut enc_state)`;
  `next_transport_frame(dec_state) -> Decrypted::{Frame(f, st),
  Incomplete(n, st)}`.
- On the wire (spec §4.6): the 6-byte header is encrypted alone (22 bytes with
  MAC); the payload follows in chunks of up to 65,519 plaintext bytes, each
  with its 16-byte MAC. `msg_length` is the plaintext length.

### 3.2 Parsing an inbound frame

```rust
use parsers_sv2::{AnyMessage, AnyMessageOwned, CommonMessagesOwned, MiningOwned, JobDeclarationOwned};

fn parse(mut f: codec_sv2::SerializedFrame) -> anyhow::Result<AnyMessageOwned> {
    let h = f.header();
    Ok(AnyMessage::try_from((h, f.payload())).map_err(e)?.into_owned())
}
// AnyMessageOwned::{Common(CommonMessagesOwned), Mining(MiningOwned),
//                   JobDeclaration(JobDeclarationOwned), TemplateDistribution(..), Extensions(..)}
```

`TryFrom<(Header, &mut [u8])> for AnyMessage` (`parsers-sv2/src/lib.rs:2274`)
uses `ext_type_without_channel_msg()`: a non-zero extension type parses as
`Extensions`, zero dispatches by `msg_type` range to Common, Mining,
JobDeclaration or TemplateDistribution. The borrowed `AnyMessage<'a>` points
into the payload; `.into_owned()` before keeping or sending it across tasks.
With TLV extensions negotiated, use `parse_message_frame_with_tlvs(header,
payload, &negotiated)` instead; the hub negotiates none (extension 0x0002 is
TDR 06 arrangement 3, later).

### 3.3 Building an outbound frame

Build the `*Owned` message (no lifetimes), wrap it in its protocol enum, and
convert: `MessageFrame::<AnyMessageOwned>::try_from(..)` (as in §2.4) or, per
protocol, `MessageFrame::<MiningOwned>::try_from(..)`
(`impl_owned_frame_try_from!`, `lib.rs:2482-2502`). Either reads the message
type, extension type (0) and channel bit from `IsSv2Message`, so the hub never
sets them by hand. The channel bit is the MSB of `extension_type`; Mining
channel messages (`SetCustomMiningJob*`, `SubmitShares*`, `SetTarget`,
`SetExtranoncePrefix`, `UpdateChannel*`, `CloseChannel`) set it and start their
payload with `channel_id`; `OpenExtendedMiningChannel*` and every Job
Declaration message do not.

### 3.4 Message types and field types

| Hex | Message | Direction | Channel bit |
| --- | --- | --- | --- |
| 0x00 / 0x01 / 0x02 | `SetupConnection` / `.Success` / `.Error` | C→S / S→C / S→C | no |
| 0x04 | `Reconnect` | S→C | no |
| 0x13 / 0x14 / 0x12 | `OpenExtendedMiningChannel` / `.Success` / `OpenMiningChannel.Error` | | no |
| 0x16 / 0x17 | `UpdateChannel` / `.Error` | | yes |
| 0x18 | `CloseChannel` | both | yes |
| 0x19 | `SetExtranoncePrefix` | S→C | yes |
| 0x1b / 0x1c / 0x1d | `SubmitSharesExtended` / `SubmitShares.Success` / `.Error` | | yes |
| 0x21 | `SetTarget` | S→C | yes |
| 0x22 / 0x23 / 0x24 | `SetCustomMiningJob` / `.Success` / `.Error` | | yes |
| 0x50 / 0x51 | `AllocateMiningJobToken` / `.Success` | | no |
| 0x55 / 0x56 | `ProvideMissingTransactions` / `.Success` | S→C / C→S | no |
| 0x57 / 0x58 / 0x59 | `DeclareMiningJob` / `.Success` / `.Error` | | no |
| 0x60 | `PushSolution` | C→S | no |

| SV2 type | Rust (owned) | Wire | Build / read |
| --- | --- | --- | --- |
| U16, U32, U64, F32 | `u16`, `u32`, `u64`, `f32` | LE | direct |
| U256 | `U256Owned` | 32 bytes as given: hashes in internal byte order, targets as a LE integer | `U256Owned::from([u8; 32])`; `.to_array()` |
| B0_32 | `B032Owned` | u8 length ≤ 32 | `B032Owned::try_from(vec)` |
| B0_255 / STR0_255 | `B0255Owned` / `Str0255Owned` | u8 length | `try_from(vec)`; `Str0255Owned::try_from("hub1")` |
| B0_64K | `B064KOwned` | u16 LE length | `try_from(vec)`; `.as_bytes()`, `.to_owned_bytes()` |
| B0_16M | `B016MOwned` | U24 LE length | `try_from(vec)` |
| SEQ0_255[T] / SEQ0_64K[T] | `Seq0255Owned<T>` / `Seq064KOwned<T>` | u8 / u16 LE count | `::new(vec)?`; `.iter()`, `.into_inner()` |

The `*Owned` structs are generated by `derive_codec_sv2` next to each message
with the same field names. Rust names that differ from the spec text
(sv2-spec at `025e2f7`, 2026-10-15): `SetCustomMiningJob.token` (spec
`mining_job_token`), `.min_ntime` (spec `ntime_start`),
`.coinbase_tx_input_n_sequence` (spec `coinbase_tx_input_nSequence`);
`SetTarget.maximum_target` and `UpdateChannel.maximum_target` (spec `target`,
`max_target`); `AllocateMiningJobTokenSuccess.coinbase_outputs` (spec
`coinbase_tx_outputs`).

## 4. Messages

Values in the right column are what the hub sends. Constants: protocol version
2 (`SUPPORTED_PROTOCOL_VERSION`); `common_messages_sv2::Protocol::{MiningProtocol
= 0, JobDeclarationProtocol = 1}`.

### 4.1 SetupConnection (both connections)

| Field | Type | Mining connection | JDS connection |
| --- | --- | --- | --- |
| `protocol` | `Protocol` (u8) | `MiningProtocol` | `JobDeclarationProtocol` |
| `min_version`, `max_version` | u16 | 2, 2 | 2, 2 |
| `flags` | u32 | `0x2 \| 0x4` = REQUIRES_WORK_SELECTION (bit 1) \| REQUIRES_VERSION_ROLLING (bit 2), as the JDC (`jd-client/src/lib/utils.rs:81`) | `0x1` = DECLARE_TX_DATA (bit 0) |
| `endpoint_host`, `endpoint_port` | STR0_255, u16 | host and port as dialled | same |
| `vendor`, `hardware_version`, `firmware`, `device_id` | STR0_255 | `"hashbridge"`, `""`, `"hashbridge-hub/<ver>"`, `""` | same |

Replies: `SetupConnection.Success { used_version, flags }` (the pool sets bit 1,
REQUIRES_EXTENDED_CHANNELS, when work selection was asked; the JDS sends 0) or
`.Error { flags, error_code }` (`unsupported-protocol`,
`protocol-version-mismatch`, `missing-declare-tx-data-flag`,
`unsupported-feature-flags`), after which the server closes. Helpers:
`common_messages_sv2::{has_work_selection, has_version_rolling,
has_declare_tx_data}`. Note `SetupConnection::allow_full_template_mode()` sets
bit 0 (same bit as `set_requires_standard_job()`); only call it on the JDS
message.

### 4.2 Channel messages (mining connection)

`OpenExtendedMiningChannel { request_id: u32, user_identity: STR0_255,
nominal_hash_rate: F32 (h/s), max_target: U256, min_extranonce_size: U16 }`
→ hub: its account, the upstream path's estimate (0.0 is allowed), all-`0xff`
(no cap; the pool clamps its target to it), 8.

`.Success { request_id, channel_id, target: U256, extranonce_size: U16,
extranonce_prefix: B0_32, group_channel_id }`. `pool_sv2` v0.8.0:
`extranonce_prefix` is 4 bytes (`server_id` byte + a 3-byte channel index) and
`extranonce_size` is always 16 (`CLIENT_SEARCH_SPACE_BYTES`; `min > 16` →
`min-extranonce-size-too-large`), so the full extranonce is 20 bytes
(`pool/src/lib/channel_manager/mod.rs:55-67`). `group_channel_id` can be
ignored: custom-work channels are not added to the group.

`OpenMiningChannel.Error { request_id, error_code }`: codes in `mining_sv2`
(`invalid-user-identity`, `invalid-nominal-hashrate`,
`max-target-out-of-range`, `min-extranonce-size-too-large`,
`channel-capacity-exhausted`, …). SRI parses `user_identity` as a payout mode
(`stratum-apps/src/payout.rs`): a malformed `sri/...` identity is refused; a
plain name ("hub1") means full donation, which does not matter for custom jobs
because the coinbase is ours. Avoid the `sri/` prefix and address-like names.

`UpdateChannel { channel_id, nominal_hash_rate, maximum_target }`: SRI answers
every one with a `SetTarget` (the spec says no reply on success);
`UpdateChannel.Error { channel_id, error_code }` on a bad value.

`SetTarget { channel_id, maximum_target: U256 }`: also sent by the pool's
vardiff. It applies to custom jobs the pool processes **after** it: the pool
binds the channel's current target to each job when it handles
`SetCustomMiningJob` (`job_id_to_target`, `channels-sv2/src/server/extended.rs:
814-889`). Keep a target per pool job id.

`SetExtranoncePrefix { channel_id, extranonce_prefix: B0_32 }`: applies to jobs
set after it. `pool_sv2` v0.8.0 never sends it (only `sv2_sim` will). Rule for
the hub: a `SetCustomMiningJob.Success` that arrives after a
`SetExtranoncePrefix`, for a job built with the old prefix, was built by the
pool with the new prefix and is unusable (re-declare). This relies on the
server answering in processing order *(inferred for SRI, whose channel manager
sends to a downstream through one queue; unverified for other pools)*. A
prefix of a different length changes the full extranonce length, so every job
built since must be re-declared.

`CloseChannel { channel_id, reason_code }`: reopen; `Reconnect { new_host,
new_port }`: treat as a disconnect and log it (do not follow a redirect to an
unconfigured host).

### 4.3 Shares

`SubmitSharesExtended { channel_id, sequence_number, job_id, nonce, ntime,
version, extranonce: B0_32 }`:

- `job_id`: the pool's, from `SetCustomMiningJob.Success`. Shares found before
  it arrive are cached (spec §6.3, "optimistic mining"), then sent; dropped if
  the job is refused or times out.
- `sequence_number`: per channel, strictly increasing; the hub's key in
  `pool_shares`.
- `extranonce`: exactly `extranonce_size` bytes (16 at SRI), the part *after*
  `extranonce_prefix`: `fixed[size−8] || en1[4] || en2[4]` (§6.1). Wrong length
  → `bad-extranonce-size`.
- `version`: the full rolled version. SRI allows only bits in
  `VERSION_ROLLING_MASK = 0x1fffffe0` to differ from the job's version
  (`invalid-non-rollable-version-bit`); the SV1 mask must be a subset.
- `ntime`: in `[min_ntime, min_ntime + 7200]` of the job (`MAX_FUTURE_BLOCK_TIME`),
  else `invalid-share`.

Verdicts (`pool/.../mining_message_handler.rs:920-1196`, `channels-sv2/src/
server/share_accounting.rs`):

- `SubmitShares.Error { channel_id, sequence_number, error_code }` at once per
  rejected share: `invalid-channel-id`, `invalid-share`, `stale-share`,
  `invalid-job-id`, `difficulty-too-low`, `duplicate-share`,
  `bad-extranonce-size`, `version-rolling-not-allowed`,
  `invalid-non-rollable-version-bit`.
- `SubmitShares.Success { channel_id, last_sequence_number,
  new_submits_accepted_count, new_shares_sum: u64 }` only when the batch is full
  (`share_batch_size` accepted shares) or a share solved a block. Every pending
  share with `sequence_number ≤ last_sequence_number` and no error is
  accepted. `new_shares_sum` = `floor(Σ difficulty of the job target each share
  was validated against)` over the batch (`get_last_batch_work_sum`: `f64 as
  u64`); difficulty is rust-bitcoin's `Target::difficulty_float`, `Target::MAX
  / target`, i.e. relative to the difficulty-1 target.
- *(lab)* The pool's monitoring API reports per channel `shares_accepted` and
  `share_work_sum` (f64), which keep sub-1 difficulty.

### 4.4 Job declaration (JDS connection)

`AllocateMiningJobToken { user_identifier: STR0_255, request_id }` →
`.Success { request_id, mining_job_token: B0_255, coinbase_outputs: B0_64K }`.
SRI: the token is 8 bytes (u64 LE; treat as opaque); `coinbase_outputs` is a
CompactSize-prefixed `Vec<TxOut>` with one output, the pool's
`coinbase_reward_script` at 0 sats (`job_declaration_message_handler.rs:50-100`).
Spec 6.4.3: the first output is the pool payout output; the JDS may add more
zero-valued outputs; the client must put sats into the pool payout output, may
add zero-valued outputs, may reorder, but the order must be identical in
`DeclareMiningJob.coinbase_tx_suffix` and `SetCustomMiningJob.coinbase_tx_outputs`.
The hub re-reads the outputs from every `.Success` (they may change).

`DeclareMiningJob { request_id, mining_job_token: B0_255 (the allocated
token), version: U32, coinbase_tx_prefix: B0_64K, coinbase_tx_suffix: B0_64K,
wtxid_list: SEQ0_64K[U256], excess_data: B0_64K }`:

- `version`: the template's header version, unrolled. `SetCustomMiningJob.version`
  must equal it exactly.
- `coinbase_tx_prefix` / `coinbase_tx_suffix`: the SegWit serialization of the
  coinbase split around the full extranonce, BIP-141 fields **not** stripped
  (spec 6.4.4; §6.3 below).
- `wtxid_list`: every non-coinbase transaction's wtxid in block order, internal
  byte order (GBT `transactions[i].hash`, reversed from display hex). At most
  65,535.
- `excess_data`: empty (it comes from the Template Distribution Protocol, which
  the hub does not use; SRI's JDS ignores it).
- `request_id`: unique per connection (the JDS keys pending and declared jobs by
  it).

`ProvideMissingTransactions { request_id, unknown_tx_position_list:
SEQ0_64K[U16] }` (positions in `wtxid_list`, 0-based, coinbase excluded) →
`.Success { request_id, transaction_list: SEQ0_64K[B0_16M] }`: the raw
transactions in the requested order, network serialization with witness, i.e.
GBT `data` unchanged. If any is still unknown or undecodable after this the JDS
answers `missing-txs`.

`DeclareMiningJob.Success { request_id, new_mining_job_token: B0_255 }` (the
activated token, for `SetCustomMiningJob.token`) or `.Error { request_id,
error_code, error_details }`: `invalid-mining-job-token`, `missing-txs`,
`invalid-coinbase-tx`, `invalid-coinbase-tx-input`, `internal-error`,
`stale-chain-tip`, `invalid-job` (a `checkBlock` failure). The JDS deallocates
the token on any error. SRI's JDC treats `stale-chain-tip` as non-fatal and
every other error as a reason to fall back (`jd_message_handler.rs`); the hub
should do the same: retry `stale-chain-tip` with a fresh token once its node
and the pool's agree, count the rest towards the outage rule.

`PushSolution { extranonce: B0_32, prev_hash: U256, nonce, ntime, nbits,
version }`: `extranonce` is the **full** extranonce (`extranonce_prefix` +
the 16 rolled bytes); applies to the most recent `DeclareMiningJob.Success` on
the connection (spec 6.4.9). A no-op at SRI v0.8.0 (§0 item 4); send it anyway,
after `submitblock`.

### 4.5 SetCustomMiningJob

| Field | Type | Value |
| --- | --- | --- |
| `channel_id` | U32 | the extended channel |
| `request_id` | U32 | unique on the mining connection (the JDC reuses the `DeclareMiningJob` request id) |
| `token` | B0_255 | `DeclareMiningJob.Success.new_mining_job_token` |
| `version` | U32 | = `DeclareMiningJob.version` |
| `prev_hash` | U256 | template `previousblockhash`, internal byte order; must equal the JDS node's tip at declaration, else `stale-chain-tip` |
| `min_ntime` | U32 | the ntime the hub's SV1 job carries (≤ any share's ntime) |
| `nbits` | U32 | template bits; must equal the JDS's, else `invalid-nbits` |
| `coinbase_tx_version` | U32 | = the declared coinbase's version (the hub uses 1) |
| `coinbase_prefix` | B0_255 | the scriptSig bytes before the full extranonce (§6.1) |
| `coinbase_tx_input_n_sequence` | U32 | = the declared coinbase's (0xffffffff) |
| `coinbase_tx_outputs` | B0_64K | CompactSize count + consensus outputs; byte-equal to the declared coinbase's outputs |
| `coinbase_tx_locktime` | U32 | = the declared coinbase's (0) |
| `merkle_path` | SEQ0_255[U256] | coinbase branch, deepest first, internal byte order (`btc::merkle_branch(&txids)` is the same algorithm as the JDS's) |

`.Success { channel_id, request_id, job_id }` or `.Error { channel_id,
request_id, error_code }`: `jd-not-supported`, `invalid-channel-id`,
`invalid-mining-job-token` (unknown, expired or reused token),
`job-not-yet-validated`, `stale-chain-tip`, `invalid-nbits`, `invalid-version`,
`invalid-coinbase-tx`, `invalid-coinbase-tx-version`, `invalid-coinbase-prefix`,
`invalid-coinbase-tx-input-n-sequence`, `invalid-coinbase-tx-outputs`,
`invalid-coinbase-tx-locktime`, `invalid-merkle-path`.

## 5. Flows

### 5.1 Session start

```
hub ── TCP+Noise ──▶ pool:33333   SetupConnection(Mining, 0x6) ──▶ .Success(flags 0x2)
                                  OpenExtendedMiningChannel(hub1, H, ff…ff, 8) ──▶ .Success(ch, T, 16, P)
hub ── TCP+Noise ──▶ pool:33334   SetupConnection(JobDeclaration, 0x1) ──▶ .Success
                                  AllocateMiningJobToken(hub1) × 2 ──▶ .Success(token, outputs) × 2
engine.upstream_link_up(ChannelInfo { ch, P, size: 16, T, pool_outputs })
```

Open the channel before declaring anything: the declared coinbase needs `P`
and the full extranonce length. `pool_sv2` disconnects an
`OpenExtendedMiningChannel` that arrives before its node has given it a
template (`LastNewPrevhashNotFound`); the reconnect backoff covers that.

### 5.2 Per upstream job set (every new tip, and every template refresh)

```
engine: freeze snapshot; build coinbase (P, F, pool outputs, root, witness commitment);
        issue the SV1 job at once (optimistic), shares meeting T are cached
hub ──▶ JDS  DeclareMiningJob(req r, allocated token a, version, prefix, suffix, wtxids, "")
JDS ──▶ hub  [ProvideMissingTransactions(r, positions) ──▶ .Success(r, txs)]
JDS ──▶ hub  DeclareMiningJob.Success(r, activated token t)      | .Error(r, code)
hub ──▶ pool SetCustomMiningJob(ch, r, t, …)  within 10 s of .Success
pool ──▶ hub SetCustomMiningJob.Success(ch, r, job_id)           | .Error(ch, r, code)
hub ──▶ pool cached shares, then live ones: SubmitSharesExtended(ch, seq, job_id, …)
hub ──▶ JDS  AllocateMiningJobToken (refill the spent token)
```

On a block: the engine submits to bitcoind first, then `PushSolution` (JDS),
then the share (`SubmitSharesExtended`), per TDR 06 §5.1.

Declare on a new tip at once, not on the link's next poll. A federation job
usually learns the tip first, and a split session takes the first job on a new
tip whichever path it is (TDR 06 §5.3), so an upstream job set that lags the
tip loses the race every time. In the lab (a block every ~0.8 s) a 500 ms poll
left the upstream path 16% of an S21's work at `split=50`. The engine's
`tip_wake` notify, fired when any job brings a new tip, wakes the declaration;
the poll stays as the fallback. With it the same run measured 49.77%
(2026-10-31, 9 minutes). Shares still in flight on the old tip are then
recorded `dropped` (`stale-tip`), not sent: the pool stales them when it
takes the new job (§5.4).

Keep the channel's target near the hub's hashrate. SRI's vardiff lowers an idle
channel's target, down to the `max_target` the hub opened it with (the lowest
`min_difficulty` among its upstream ports). After an hour with no upstream work
(lab, 2026-10-31) the pool's difficulty was 1/65536, the CPU port's floor. The
hub then capped the S21's session at that ceiling, below its port's floor of
16, and the S21 stopped hashing. Two rules now hold. A port's `min_difficulty`
beats a job's ceiling: a session is never sent less than its floor, and a share
above the ceiling is still credited at the pool's difficulty, as before. And
once 16 upstream shares in a minute were mined above their job's pool
difficulty, the hub sends `UpdateChannel` with the larger of `nominal_hashrate`
and that minute's work, at most once a minute
(`Engine::upstream_retarget_due`, `hb_upstream_retargets_total`). SRI answers
with `SetTarget`, and the job set after it is declared at once, so the new
target binds without waiting for a tip or the refresh.

### 5.3 Token lifecycle at v0.8.0

| Token | Created by | Bound to | Lifetime | Consumed by |
| --- | --- | --- | --- | --- |
| allocated | `AllocateMiningJobToken` | the JDS connection | 24 h ("ideally 10 min") | `DeclareMiningJob` (success activates it, error deallocates it) |
| activated | `DeclareMiningJob.Success` | the declaration (its coinbase, version, prev_hash, nbits, txids) | 10–20 s | the first `SetCustomMiningJob` presenting it, whatever its result |

Both are dropped when their JDS connection closes (`remove_downstream`). The
pool maps the activated token back to the declaration and has the JDS cross-check
every `SetCustomMiningJob` field (`bitcoin_core_ipc.rs:756-940`); the token is
not tied to the mining connection (the replay test in `jd_integration.rs:556`
uses a second connection and expects `invalid-mining-job-token` only because the
token was spent). On `main` the allocated token also records `user_identifier`
and the pool refuses a `SetCustomMiningJob` on a channel whose `user_identity`
differs.

### 5.4 Pool job retention

Each `SetCustomMiningJob` retires the channel's active job to the past jobs;
16 are kept (`MAX_PAST_JOBS`, pool `max_past_jobs`). A 17th custom job on the
same tip turns shares on the oldest into `invalid-job-id`; a custom job with a
new `prev_hash` turns all earlier jobs stale (`stale-share`). With template
refreshes every 30 s, an SV1 miner on a job older than 8 minutes loses its
shares at the pool; send `clean_jobs` on new tips and keep the refresh
interval × 16 above the slowest miner's job lifetime.

The pool never learns a new tip from anyone but the hub: until the hub's next
`SetCustomMiningJob` with the new `prev_hash`, the pool still accepts shares on
the old tip. The hub should stop submitting old-tip shares once its own node
has the new tip.

### 5.5 Outage signals

Count as failures: Noise or setup failure, `OpenMiningChannel.Error`,
`DeclareMiningJob.Error` other than `stale-chain-tip`, `SetCustomMiningJob.Error`,
no `DeclareMiningJob.Success`/`.Error` within a few seconds, no
`SetCustomMiningJob.Success`/`.Error` within a few seconds, either connection
closing. Shares acknowledged in batches are not a liveness signal at small
hashrates.

### 5.6 Reconnects

As `node_link::run`: one `session()` per attempt, backoff 1 s doubling to 60 s,
reset after a minute up; `engine.upstream_down(why)` on every exit. Both
connections belong to one session: if either drops, close both (tokens and
declarations die with the JDS connection; custom jobs and the channel with the
mining connection). Run each `NoiseReader` in its own task feeding an `mpsc`
of `(Conn, AnyMessageOwned)`; the session loop `select!`s on that receiver
(cancel-safe) and a 50 ms tick that drains engine outboxes (declarations,
shares, solutions) and checks timeouts.

### 5.7 Engine hooks (proposed, modelled on `node_link`)

`upstream_link_up(ChannelInfo)`, `upstream_down(&str)`, `upstream_job_due() ->
Option<UpstreamJobSet>` (snapshot frozen, coinbase built: §6), `upstream_declared
(set, Result<activated_token, code>)`, `upstream_custom_job(set, Result<job_id,
code>)` (releases cached shares), `take_upstream_submits() -> Vec<UpstreamSubmit>`,
`upstream_share_error(seq, code)`, `upstream_batch_ack(last_seq, count, sum)`,
`upstream_set_target(U256)`, `upstream_set_prefix(Vec<u8>)`. Convert SV2 targets
with `U256::from_little_endian(&bytes)` (`primitive-types` 0.12).

### 5.8 Coinbase-only (optional, later)

Only for a pool that accepts it (none known): JDS `SetupConnection.flags = 0`;
no `DeclareMiningJob`; `SetCustomMiningJob.token` = the allocated token; the
hub propagates blocks alone. Everything in §6 except the BIP-141 prefix/suffix
still applies.

## 6. The coinbase

### 6.1 Layout

Notation: `P` = `extranonce_prefix` (pool, 4 bytes at SRI); `X` =
`extranonce_size` (16); `N = |P| + X` (20) = full extranonce; `F` = the hub's
fixed bytes, `X − 8` long (zeros); `en1` = the SV1 session's 4 bytes; `en2` =
the miner's 4 bytes. Full extranonce `E = P || F || en1 || en2`.

```
coinbase_prefix (SetCustomMiningJob)  = BIP34(height) || [extra pushes] || PUSH(N)
scriptSig                             = coinbase_prefix || E            (S = |coinbase_prefix| + N ≤ 100)
coinbase_tx_outputs                   = CompactSize(k) || k × (value u64 LE || CompactSize(len) || script)

legacy serialization (txid):
  version u32 LE | 01 | 00×32 | ff ff ff ff | S (1 byte) | coinbase_prefix | E | nSequence u32 | outputs | locktime u32
SegWit serialization (DeclareMiningJob, block):
  version | 00 01 | 01 | 00×32 | ff ff ff ff | S | coinbase_prefix  ← coinbase_tx_prefix (44 + |coinbase_prefix| bytes)
  E                                                                   ← not sent; the JDS fills N zero bytes
  nSequence | outputs | 01 20 00×32 | locktime                        ← coinbase_tx_suffix
SV1 (hub's miners):
  coinb1 = legacy bytes through coinbase_prefix || P || F; extranonce1 = en1 (4); extranonce2_size = 4;
  coinb2 = nSequence | outputs | locktime
SubmitSharesExtended.extranonce = F || en1 || en2   (X bytes)
PushSolution.extranonce         = P || F || en1 || en2 (N bytes)
```

- `PUSH(N)` is the single byte `N` (`OP_PUSHBYTES_N`, N ≤ 32). The pool adds
  **no** opcode of its own for custom jobs: its scriptSig is
  `coinbase_prefix || E` verbatim (`channels-sv2/src/server/jobs/factory.rs:
  570-612`); SRI's JDC ends its `coinbase_prefix` with this byte
  (`factory.rs:470-473`). The extranonce therefore ends the scriptSig, as TDR 06
  §5.2 says, and `btc::coinbase_parts_tagged` (tag after the extranonce) cannot
  be used: add a pure `btc` variant, for example

  ```rust
  pub struct Sv2Coinbase { pub version: u32, pub script_prefix: Vec<u8>, pub full_extranonce_len: usize,
                           pub sequence: u32, pub outputs: Vec<TxOut>, pub locktime: u32 }
  impl Sv2Coinbase {
      pub fn outputs_bytes(&self) -> Vec<u8>;            // SetCustomMiningJob.coinbase_tx_outputs
      pub fn legacy_parts(&self) -> (Vec<u8>, Vec<u8>);  // around E: (…S || script_prefix, nSequence…locktime)
      pub fn segwit_parts(&self) -> (Vec<u8>, Vec<u8>);  // DeclareMiningJob.coinbase_tx_prefix / _suffix
  }
  ```

- `BIP34(height)` is `btc::bip34_height`, which matches Core's minimal
  CScriptNum (the JDS decodes it the same way, `mempool.rs:119`).
- Outputs, in this order: the pool payout output (first JDS output) with
  `value = coinbasevalue` (all of it), the JDS's other outputs at 0, then the
  hub's zero-valued outputs (the `"HBR1" || root` commitment, §6.2), then the
  witness commitment (`default_witness_commitment`, always present, §0 item 2).
  Spec 6.4.3 allows other orders; this one is what the JDC produces (pool
  output first, template outputs last).
- Worked sizes for height 920,000 (`03 c0 09 0e`), no scriptSig tag:
  `coinbase_prefix = 03 c0 09 0e 14` (5 bytes), `S = 25`, `coinbase_tx_prefix`
  = 49 bytes ending `… ff ff ff ff 19 03 c0 09 0e 14`.

### 6.2 Where `"HBR1" || root` can go

- **As an `OP_RETURN` output** (`btc::commitment_script`, 38-byte script, 0
  sats), as the federation path already does. Spec 6.4.3 explicitly allows
  client zero-value outputs; SRI checks nothing about outputs beyond
  `checkBlock`. Portable: the recommended placement (`[upstream] commit_root`).
- **In the scriptSig**, as a push inside `coinbase_prefix` after the height
  (`24 "HBR1" root32`, 37 bytes): `S = 4 + 37 + 1 + 20 = 62 ≤ 100` at SRI, at
  most `4 + 37 + 1 + 32 = 74` for any pool. Allowed by the current spec
  ("MAY carry further bytes"), but the doc comment in `mining_sv2` 12.0.0 still
  says "Up to 8 bytes", and a pool that enforces that leaves room only for the
  height. Use only where the pool is known to allow it.

Either way the root is inside the coinbase txid, so every pool share hash
commits it.

### 6.3 What the JDS and the pool check

At `DeclareMiningJob` (`bitcoin_core_ipc.rs:169-214, 497-725`;
`bitcoin_core_sv2` `v31x/.../handlers.rs`):

- Rebuilds the coinbase as `prefix || zeros || suffix`, reading the scriptSig
  length at the fixed offset **43** (version 4 + marker/flag 2 + input count 1
  + outpoint 36) and taking `scriptSig length − (|prefix| − 44)` as the
  extranonce length. A prefix without the marker/flag, or with a multi-byte
  input count, misparses: `invalid-coinbase-tx`. Then exactly one input, else
  `invalid-coinbase-tx-input`.
- Resolves `wtxid_list` against its mempool mirror; unknown ones →
  `ProvideMissingTransactions`.
- Assembles the block (header: declared `version`, its own tip's `prev_hash`
  and `nbits`, `time = min_ntime` of its template) and calls Bitcoin Core's
  `checkBlock` with `check_merkle_root = false`, `check_pow = false`. In Core
  v31.2 that is `TestBlockValidity` (`validation.cpp`): `CheckBlock`,
  `ContextualCheckBlockHeader`, `ContextualCheckBlock` (BIP34 height
  `bad-cb-height`, witness commitment, `unexpected-witness`) and `ConnectBlock`
  with `fJustCheck` (transaction validity, sigops, `bad-cb-amount`: outputs ≤
  subsidy + fees). Failure → `invalid-job`, or `stale-chain-tip` if the tip
  moved.
- Stores `prev_hash`, `nbits`, the txids and the declaration for the
  `SetCustomMiningJob` cross-check.

At `SetCustomMiningJob` (JDS on behalf of the pool): `prev_hash`, `nbits`,
`version` equal to the declaration's; the declared coinbase's version,
sequence, locktime equal to the message's; its scriptSig **starts with**
`coinbase_prefix`; `bitcoin::consensus::serialize(&outputs)` byte-equal to
`coinbase_tx_outputs`; `merkle_path` equal to the JDS's own from its txid list.
`min_ntime` is not checked there (the latest spec asks for an MTP check), only
at share time.

**Not checked by SRI v0.8.0:** that the first output pays the pool, or how
much (spec: SHOULD reject); the extranonce length in the declaration against
the channel's `N` (a mismatch only shows as every share failing
`difficulty-too-low`, because the pool rebuilds the coinbase with its own `N`).
Real pools may check the payout; the hub puts the whole value there anyway.

### 6.4 How the pool rebuilds a share

`ExtendedChannel::on_set_custom_mining_job` → `JobFactory::
new_extended_job_from_custom_job` (`factory.rs:507-566`): a `Transaction {
version: coinbase_tx_version, input: [{ null outpoint, script_sig:
coinbase_prefix || 0×N, sequence, witness: [0×32] }], output:
decode(coinbase_tx_outputs), lock_time }`, serialized and split at
`43 + 1 + |coinbase_prefix|` and `+ N`, BIP-141 stripped, with the channel's
**current** `extranonce_prefix` captured into the job. `validate_share`
(`server/extended.rs:891-1110`): `extranonce.len() == X`; coinbase = prefix ||
job's `P` || share extranonce || suffix; txid; Merkle fold over `merkle_path`;
header `(share.version, tip prev_hash, root, share.ntime, tip nbits,
share.nonce)`; hash ≤ the job's bound target; block if ≤ network target.

**Round-trip test (hub `btc` vs pool code), in `harness`:**

```rust
use channels_sv2::{extranonce_manager::ExtranonceAllocator, server::extended::ExtendedChannel};
use bitcoin::Target;

let mut alloc = ExtranonceAllocator::new(vec![1], 20, 1 << 24)?;   // pool_sv2: server_id 1, 20-byte extranonce
let mut ch = ExtendedChannel::new_for_pool(1, "hub1".into(), alloc.allocate_extended(8)?,
    Target::from_le_bytes([0xff; 32]), 0.0, true, 16, 1, 6.0, "pool".into(), None)?;
let p = ch.get_extranonce_prefix().to_vec();                         // feed P to the hub's builder
let scm: mining_sv2::SetCustomMiningJobOwned = hub_custom_job(&p, 16 /* … */);
let job_id = ch.on_set_custom_mining_job(scm)?;
let job = ch.get_active_job().unwrap();
let x = [&[0u8; 8][..], &en1, &en2].concat();
let theirs = [job.get_coinbase_tx_prefix_without_bip141(), p.clone(), x.clone(),
              job.get_coinbase_tx_suffix_without_bip141()].concat();
let (c1, c2) = hub_coinbase.legacy_parts();
assert_eq!(sha256d(&[c1, p, x, c2].concat()), sha256d(&theirs));
// and the full path: ch.set_target(Target::from_le_bytes([0xff; 32]))? before the job,
// mainnet-like nbits, then ch.validate_share(SubmitSharesExtendedOwned { job_id, extranonce: x, .. })
// must return Ok(ShareValidationResult::Valid(_)).
```

A second test rebuilds the declared coinbase the JDS way (`prefix || 0×N ||
suffix`, offset 43, `bitcoin::consensus::deserialize::<Transaction>`), checks
its txid against the hub's coinbase with a zero extranonce, and checks
`scriptSig.starts_with(coinbase_prefix)` and the output bytes.

## 7. Interop with `pool_sv2:v0.8.0`

- Config (`pool-jds-config-bitcoin-core-ipc-example.toml`): `authority_public_key`,
  `authority_secret_key`, `cert_validity_sec = 3600`, `listen_address =
  0.0.0.0:33333`, `coinbase_reward_script = "addr(<address>)"` (the first JDS
  output), `server_id` (first byte of every `P`), `pool_signature` (not used on
  custom jobs), `shares_per_minute = 6.0` (initial target from
  `nominal_hash_rate`, then vardiff), `share_batch_size = 10`, optional
  `max_past_jobs`; `[template_provider_type.BitcoinCoreIpc] version = 31,
  network`; `[jds] listen_address = 0.0.0.0:33334`. Same authority key on both
  ports.
- Needs Core 30 or 31 with IPC (`bitcoin -m node -ipcbind=unix`); regtest is a
  supported network, so `scripts/sv2-smoke.sh` can run it on Core 31.2 regtest.
- The JDS validates against the pool's node: its mempool decides
  `ProvideMissingTransactions`, its tip decides `stale-chain-tip`. Two nodes
  (TDR 06 §6) exercise both.
- Blocks on custom jobs reach the network only through the hub's node (§0
  item 4); in the lab the pool's node learns them by P2P.
- *(lab, 2026-10-30)* The SRI JDC in full-template mode works end to end
  against it: `AllocateMiningJobToken` → `DeclareMiningJob` →
  `DeclareMiningJob.Success` → `SetCustomMiningJob.Success`, shares accepted.

## 8. `harness::sv2_sim`: mock pool and JDS

### 8.1 Shape

Two TCP listeners in one tokio task set, sharing state behind a mutex:

```rust
pub struct Sv2SimCfg {
    pub authority: ([u8; 32], [u8; 32]),        // (x-only public, secret): SRI's example test pair
    pub cert_validity: Duration,                 // 3600 s
    pub server_id: u8,                           // P = [server_id, idx_hi, idx_mid, idx_lo]
    pub rollable: u16,                           // 16, as pool_sv2
    pub share_batch_size: usize,                 // 10
    pub tip: Arc<dyn Fn() -> (Hash32, u32, u32) + Send + Sync>,  // (prev_hash, nbits, min_ntime) of "the pool's node"
    pub mempool: HashMap<Hash32, Vec<u8>>,       // wtxid → raw tx the JDS already knows
    pub faults: Vec<Sv2Fault>,
}
pub struct Sv2Sim { pub mining: SocketAddr, pub jds: SocketAddr, pub log: Arc<Mutex<SimLog>> }
// SimLog: setups, channels, allocations, declarations (with PMT rounds), custom jobs,
// accepted/rejected shares by seq, batch acks, pushed solutions, tokens presented (reuse is a test failure).
```

Per connection: Noise responder → `SetupConnection` check → message loop.

```rust
let responder = noise_sv2::Responder::from_authority_kp(&cfg.authority.0, &cfg.authority.1, cfg.cert_validity)
    .map_err(e)?;
let hs = codec_sv2::Handshake::responder(responder);
let first = /* NoiseDecoder::next_handshake_frame::<noise_sv2::Responder>() loop, as in §2.4: 64 bytes */;
let (second, transport) = hs.step_1(first.payload().try_into()?).map_err(e)?;
// fault ExpiredCert: hs.step_1_with_now_rng(first, now - 7200, &mut rand::thread_rng())
w.write_all(enc.encode_handshake(second).as_ref()).await?;
let (enc_state, dec_state) = transport.split();
```

- **Mining side.** `SetupConnection`: `MiningProtocol`, version 2, reply flags
  `0x2` when bit 1 is set. `OpenExtendedMiningChannel`: `ExtranonceAllocator::
  new(vec![server_id], 4 + rollable, 1 << 24)` + `allocate_extended(min)` +
  `ExtendedChannel::new_for_pool(..)` (`channels_sv2` 8.0.0), so prefix layout,
  coinbase rebuild, per-job targets, ntime window, duplicate detection and batch
  accounting are SRI's own code. `SetCustomMiningJob`: run the JDS cross-check
  (below), then `on_set_custom_mining_job` → `.Success { job_id }`.
  `SubmitSharesExtended`: `validate_share`, and answer as
  `handle_submit_shares_extended` does (error at once; success only when
  `get_share_accounting().should_acknowledge()` or on `BlockFound`, with
  `get_last_share_sequence_number`, `get_last_batch_accepted`,
  `get_last_batch_work_sum`). `UpdateChannel`: `update_channel(..)` then
  `SetTarget`.
- **JDS side.** `SetupConnection`: `JobDeclarationProtocol`, refuse without
  bit 0 (`missing-declare-tx-data-flag`). Tokens as `TokenManager`
  (`token_management/mod.rs`): u64 counter, 8-byte LE; allocated → (conn,
  user_identifier); activated → (allocated, conn, Instant) with a 10 s TTL.
  `DeclareMiningJob`: rebuild the coinbase at offset 43, one input, resolve
  wtxids against `mempool` plus anything provided (else
  `ProvideMissingTransactions` with positions), compute txids and the Merkle
  path as `get_merkle_path`, check the BIP34 height against `tip`, store the
  declaration, `.Success { new_mining_job_token }`. No `checkBlock`; the
  regtest smoke test against the real pool covers that.
  `SetCustomMiningJob` cross-check: field by field as §6.3.
  `PushSolution`: record it (and, unlike SRI, rebuild the block from the last
  declaration and check its hash meets nbits: a cheap self-test of the hub's
  `PushSolution`).

### 8.2 Fault flags (TDR 06 §7 step 3 and what §0 adds)

```rust
pub enum Sv2Fault {
    WrongAuthority,                                      // certificate signed by another key → handshake fails
    ExpiredCert,                                         // step_1_with_now_rng(now − 2 h) → handshake fails
    RefuseSetup { conn: Conn, code: &'static str },
    RefuseChannel(&'static str),                         // OpenMiningChannel.Error
    RefuseDeclare { nth: u32, code: &'static str },      // invalid-job, stale-chain-tip, missing-txs…
    MissingTxs { positions: Vec<u16> },                  // force a ProvideMissingTransactions round
    RefuseCustomJob { nth: u32, code: &'static str },    // "refused job"
    SlowCustomJob(Duration),                             // delay .Success: optimistic cache, timeouts
    ExpireActivatedTokens,                               // TTL 0: the hub must not delay SetCustomMiningJob
    RejectShares { every: u32, code: &'static str },     // "refused shares"
    ReplayToken,                                         // hand out an already-spent activated token: the
                                                         //   pool side refuses it, the hub must re-declare
    ChangePrefix { after_jobs: u32, prefix: Vec<u8> },   // "prefix change" (same and different length)
    ChangeTarget { after_shares: u32, target: [u8; 32] },
    Disconnect { conn: Conn, at: Stage },                // "disconnect": after setup, after declare,
                                                         //   between .Success and SetCustomMiningJob, after n shares
    StaleTip,                                            // tip() differs from the hub's: stale-chain-tip
}
```

Tests worth having: the coinbase round trips (§6.4); a full session with
batch size 3 and a fixed hashrate (every share accepted, `pool_shares` exact);
each fault mapped to the hub's expected reaction (re-declare, mark unconfirmed,
fall back, reconnect), and "the hub never presents a token twice" asserted from
`SimLog` in every test.

## 9. Gotchas (beyond §0)

1. **`writable()` must be filled completely** before each `next_*` call; read
   into a scratch buffer as §2.4 does. `Incomplete(0)` means "call again
   without reading".
2. **A decryption error consumes the decrypt state**; the connection is dead
   (`codec-sv2/src/decoder.rs:189-207`). Reconnect, do not retry.
3. **`Handshake::step_0` consumes the state**: a failed first write means a new
   `Initiator`.
4. **Ordering-sensitive state** (`SetTarget`, `SetExtranoncePrefix`) is bound
   per job at the moment the pool handles `SetCustomMiningJob`; track it per
   job, not per channel (§4.2).
5. **min_ntime:** shares with `ntime < min_ntime` are `invalid-share`; set it
   to the SV1 job's ntime, not later. SRI does not check it against MTP at
   `SetCustomMiningJob`; another pool might.
6. **`coinbase_tx_outputs` byte equality** includes the CompactSize count and
   the witness commitment; build both messages from one `Vec<TxOut>`.
7. **Witness reserved value** is 32 zero bytes in the declaration, in the
   pool's rebuild and in `btc::coinbase_with_witness`; GBT's
   `default_witness_commitment` assumes the same.
8. **Pool outputs change**: re-read `coinbase_outputs` from every
   `AllocateMiningJobToken.Success`; a declaration must use the outputs of the
   token it spends *(SRI sends the same script every time)*.
9. **Coinbase growth vs GBT**: GBT does not know about the pool's outputs.
   They must fit in the coinbase room Core reserves (`-blockreservedweight`)
   *(default value not verified here)*; one P2WPKH/P2TR output and an
   `OP_RETURN` are far below it.
10. **Sequence numbers** are per channel; keep a map seq → (share hash, job,
    target) until an error or a covering batch ack, and expire entries as
    "unconfirmed" after a timeout.
11. **Frame limits**: `wtxid_list` ≤ 65,535 entries; `coinbase_tx_suffix` ≤
    65,535 bytes; a frame payload ≤ 16 MiB (U24). `ProvideMissingTransactions
    .Success` for a large mempool gap can approach that, and it cannot be split
    (the JDS takes one reply per request), so a gap that large means declaring
    a smaller template.
12. **Clock**: ±10 s certificate leeway (§2.2); the JDS uses its template's
    `min_ntime` as the `checkBlock` header time, so the hub's own clock does not
    matter there.
13. **SRI `user_identity` parsing** (§4.2): avoid `sri/…` and address-like
    identities.
14. **`noise_sv2` without a key accepts anyone** and says so only in docs
    (§2.2).

## 10. Unverified or lab-only

- Pool monitoring field names (`shares_accepted`, `share_work_sum`) and the
  end-to-end JDC run: lab, 2026-10-30.
- That a non-SRI server answers in processing order (§4.2).
- Core's default reserved coinbase weight (§9 item 9).
- Behaviour of Braiins, DMND or any other JD pool: not examined (TDR 06 §8).
- That the `stratumv2/pool_sv2:v0.8.0` image is built from tag `v0.8.0` (assumed
  from the tag name).

## 11. Sources (read 2026-10-31)

- crates.io API `/api/v1/crates/<name>/<version>` and `/dependencies` for every
  crate in §1.2, `secp256k1` 0.28.2, `chacha20poly1305` 0.10.1, `bs58` 0.5.1,
  `stratum-apps` 0.8.0, `network_helpers_sv2` 4.0.1, `key-utils` 1.2.0,
  `pool_sv2` 0.7.0.
- docs.rs: `docs.rs/codec_sv2/7.0.0`, `noise_sv2/2.0.0`, `framing_sv2/8.0.0`,
  `binary_sv2/7.0.0`, `parsers_sv2/0.6.0`, `common_messages_sv2/9.0.0`,
  `mining_sv2/12.0.0`, `job_declaration_sv2/10.0.0`, `channels_sv2/8.0.0`,
  `stratum-apps/0.8.0` (all build; `codec_sv2` shows `MessageFrame`).
- `github.com/stratum-mining/stratum` tag `v1.12.0`: `rust-toolchain.toml`;
  `sv2/noise-sv2/src/{lib,initiator,responder,signature_message,error}.rs`;
  `sv2/codec-sv2/{Cargo.toml,src/lib.rs,src/state.rs,src/decoder.rs,src/encoder.rs,src/error.rs}`;
  `sv2/framing-sv2/src/{lib,framing,header}.rs`;
  `sv2/binary-sv2/src/{lib.rs,datatypes/**,codec/encodable.rs}`,
  `sv2/binary-sv2/derive_codec/src/lib.rs`; `sv2/parsers-sv2/src/lib.rs`;
  `sv2/subprotocols/{mining,job-declaration,common-messages}/src/*.rs`;
  `sv2/channels-sv2/src/{lib,target,merkle_root}.rs`,
  `src/server/{extended,share_accounting}.rs`,
  `src/server/jobs/{factory,extended}.rs`, `src/extranonce_manager/*.rs`;
  `sv2/buffer-sv2/src/buffer.rs`.
- `github.com/stratum-mining/sv2-apps` tag `v0.8.0`:
  `stratum-apps/src/network_helpers/{mod,noise_stream}.rs`,
  `stratum-apps/src/{key_utils/mod,payout,utils/types}.rs`;
  `pool-apps/pool/src/lib/{channel_manager/mod,channel_manager/mining_message_handler,channel_manager/template_distribution_message_handler,downstream/common_message_handler}.rs`,
  `pool-apps/pool/config-examples/signet/pool-jds-config-bitcoin-core-ipc-example.toml`;
  `pool-apps/jd-server/src/lib/job_declarator/{mod,job_declaration_message_handler,downstream/common_message_handler,token_management/mod,job_validation/bitcoin_core_ipc}.rs`;
  `bitcoin-core-sv2/src/unix_capnp/v31x/job_declaration_protocol/{handlers,mempool}.rs`;
  `miner-apps/jd-client/src/lib/{utils,upstream/mod,channel_manager/mod,channel_manager/jd_message_handler,channel_manager/template_message_handler,channel_manager/downstream_message_handler}.rs`;
  `integration-tests/tests/jd_integration.rs`.
- sv2-apps `main` (2026-10-31), for comparison only:
  `jd-server/.../job_declaration_message_handler.rs` (token bound to
  `user_identity`), `jd-server/.../job_declarator/mod.rs`,
  `integration-tests/tests/jd_integration.rs`,
  `bitcoin-core-sv2/.../v31x/job_declaration_protocol/handlers.rs`.
- `github.com/stratum-mining/sv2-spec` at `025e2f7` (2026-10-15):
  `04-Protocol-Security.md` §4.5–4.7, `05-Mining-Protocol.md` §5.1.2, 5.3.1–5.3.21,
  `06-Job-Declaration-Protocol.md` §6.3–6.4.
- Bitcoin Core `v31.2`: `src/interfaces/mining.h` (`checkBlock`),
  `src/validation.cpp` (`TestBlockValidity`).
- `rust-bitcoin/rust-secp256k1` tags `secp256k1-sys-0.9.2`, `secp256k1-sys-0.10.1`
  (`links` keys); `rust-bitcoin/rust-bitcoin` tag `bitcoin-0.32.5`,
  `bitcoin/src/pow.rs` (`difficulty_float`).
