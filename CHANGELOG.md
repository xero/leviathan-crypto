# Leviathan Crypto Changelog

## v3.0.2

### Fixed

- **SLH-DSA long-message signatures.** SLH-DSA sign staged
  `sk || M' || opt_rand`, and verify staged `pk || M' || sig`, in the 60 KB
  WASM input region with no length check. An M' longer than about 60 KB
  overlapped the signature output region, and sign returned a wrong
  signature. Sign and verify now stream M' through a fixed 11 KB window, so
  message length is unbounded, as FIPS 205 specifies. The single-shot
  `slhSignInternal` and `slhVerifyInternal` WASM exports reject any layout
  that would run past the input region; sign traps and verify returns 0.
  Reported by [NEUZhangy](https://github.com/NEUZhangy) and coordinated by
  [w93163red](https://github.com/w93163red). See
  [GHSA-65q8-hj62-wj77](https://github.com/xero/leviathan-crypto/security/advisories/GHSA-65q8-hj62-wj77).

### Security

- **Wiki workflow injection.** The wiki publish workflow passes the
  `head_commit` author name and email through `env` instead of
  interpolating them into the shell script, clearing a CodeQL
  actions-injection alert.

- **Development dependency updates.** Bumps vite, vitest, postcss,
  brace-expansion, source-map-js, esbuild, eslint, and typescript-eslint
  (clearing transitive cross-spawn and minimatch advisories), plus cmov in
  the Rust vector verifier. These are build and test tooling; the published
  package has no dependencies.

---

## v3.0.0

### Added

- **AES-256-GCM-SIV cipher suite.** `AESGCMSIVCipher` (RFC 8452, AES-GCM-SIV)
  joins `SerpentCipher` and `XChaCha20Cipher` as a first-class peer at
  `formatEnum 0x04`, with a 32-byte key, a 16-byte tag, and nonce-misuse
  resistance. It carries the same HKDF-SHA-256 explicit-commitment
  construction as the XChaCha20 suite and works with `Seal`, `SealStream`,
  `OpenStream`, `SealStreamPool`, and `MlKemSuite`. The standalone
  `AESGCMSIV` primitive supports both AES-128 and AES-256. See the
  [AES guide](https://github.com/xero/leviathan-crypto/wiki/aes) and the
  [AESGCMSIVCipher reference](https://github.com/xero/leviathan-crypto/wiki/ciphersuite#aesgcmsivcipher).

- **`MlKemSuite` AES variants.** `MlKemSuite(MlKem512/768/1024,
  AESGCMSIVCipher)` produces `formatEnum` 0x14, 0x24, and 0x34 with
  preambles of 820, 1140, and 1620 bytes, matching the XChaCha20 KEM
  variants. See the
  [MlKemSuite reference](https://github.com/xero/leviathan-crypto/wiki/ciphersuite#mlkemsuite).

- **`AESGenerator`.** AES-256 counter-mode PRF for the `Fortuna` pluggable
  `Generator` slot, restoring the *Practical Cryptography* §9.4 spec
  primitive. Pair it with `SHA256Hash` or `SHA3_256Hash`. See
  [Fortuna](https://github.com/xero/leviathan-crypto/wiki/fortuna).

- **AES pool worker.** `AESGCMSIVCipher.createPoolWorker()` spawns classic
  workers from a bundled IIFE, matching the `XChaCha20Cipher` and
  `SerpentCipher` pipeline.

- **`Sign`, `SignStream`, `VerifyStream`.** Single-shot envelope signing and
  its streaming counterparts, structurally parallel to `Seal`.
  `SignStream.finalize` is byte-identical to `Sign.sign` for the same
  `(suite, sk, msg, ctx)`, so producers and consumers choose independently
  between in-memory and incremental. See the
  [signing guide](https://github.com/xero/leviathan-crypto/wiki/signing).

- **`SignatureSuite` abstraction.** `SignatureSuite`,
  `StreamableSignatureSuite`, and `PrehashAlgorithm` are the template for
  every signature scheme, parallel to `CipherSuite`. See the
  [SignatureSuite reference](https://github.com/xero/leviathan-crypto/wiki/signaturesuite).

- **`SigningError`.** Discriminator-first error class mirroring
  `AuthenticationError`, with twelve stable discriminators spanning the
  suite, envelope, and stream layers.

- **ML-DSA (FIPS 204).** `MlDsa44`, `MlDsa65`, and `MlDsa87` cover pure
  ML-DSA (`keygen`, `keygenDerand`, hedged `sign`, `signDeterministic`,
  `signDerand`, `verify`) and HashML-DSA, whose `signHash` family exposes
  all twelve approved pre-hash functions from FIPS 204 §5.4.1. A
  prehashed-input surface (`signHashPrehashed`,
  `signHashPrehashedDeterministic`, `signHashPrehashedDerand`,
  `verifyHashPrehashed`) accepts a precomputed digest instead of rehashing;
  every shipped prehash suite throws `SigningError('sig-malformed-input')`
  on a wrong-length digest. Subpaths `leviathan-crypto/mldsa` and
  `leviathan-crypto/mldsa/embedded`. See the
  [ML-DSA guide](https://github.com/xero/leviathan-crypto/wiki/mldsa).

- **Six ML-DSA suite consts.** `MlDsa44Suite`, `MlDsa65Suite`, `MlDsa87Suite`
  (catalog bytes 0x03-0x05) cover pure ML-DSA; `MlDsa44PreHashSuite`,
  `MlDsa65PreHashSuite`, `MlDsa87PreHashSuite` (0x13-0x15) cover HashML-DSA,
  defaulting to SHA3-256 for 44 and 65 and SHA3-512 for 87. See the
  [SignatureSuite catalog](https://github.com/xero/leviathan-crypto/wiki/signaturesuite).

- **SLH-DSA (FIPS 205).** `SlhDsa128f`, `SlhDsa192f`, and `SlhDsa256f`
  (SHAKE-family fast parameter sets, NIST categories 1, 3, and 5) cover pure
  SLH-DSA and HashSLH-DSA per FIPS 205 §10.2.2, including the `signHash` and
  `signHashPrehashed` families. The category-1 SHA2-256 / SHAKE128
  restriction is enforced at the public surface. Subpaths
  `leviathan-crypto/slhdsa` and `leviathan-crypto/slhdsa/embedded`. See the
  [SLH-DSA guide](https://github.com/xero/leviathan-crypto/wiki/slhdsa).

- **Six SLH-DSA suite consts.** `SlhDsa128fSuite`, `SlhDsa192fSuite`,
  `SlhDsa256fSuite` (catalog bytes 0x06-0x08) cover pure SLH-DSA;
  `SlhDsa128fPreHashSuite`, `SlhDsa192fPreHashSuite`, `SlhDsa256fPreHashSuite`
  (0x16-0x18) cover HashSLH-DSA, with SHAKE128 for 128f and SHAKE256 for
  192f and 256f. See the
  [SignatureSuite catalog](https://github.com/xero/leviathan-crypto/wiki/signaturesuite).

- **Three PQ-only hybrid suite consts.** `MlDsa44SlhDsa128fSuite`,
  `MlDsa65SlhDsa192fSuite`, and `MlDsa87SlhDsa256fSuite` (catalog bytes
  0x30-0x32) bind ML-DSA and SLH-DSA in one composite
  (`pk = pk_mldsa || pk_slhdsa`, `sig = sig_mldsa || sig_slhdsa`,
  ML-DSA first). Both sub-verifies always run. These are prehash-only;
  streaming through `SignStream` / `VerifyStream` is mandatory. See the
  [PQ-only hybrid encoding](https://github.com/xero/leviathan-crypto/wiki/signaturesuite#pq-only-hybrid-composite-encoding).

- **Ed25519 (RFC 8032).** The first classical signature primitive.
  `Ed25519` covers pure Ed25519 (§5.1.6) and Ed25519ph (§5.1.7) with the
  dom2 prehash binding. `signPrehashed` takes an explicit `ctx` argument;
  pass `new Uint8Array(0)` for no context binding. Subpath
  `leviathan-crypto/ed25519`. See the
  [Ed25519 guide](https://github.com/xero/leviathan-crypto/wiki/ed25519).

- **X25519 (RFC 7748).** The first classical key-agreement primitive.
  `X25519` exposes `keygen`, `keygenDerand`, and `dh`, with §5 clamping
  handled internally so a round-tripped secretKey preserves byte equality.
  Subpath `leviathan-crypto/x25519`. See the
  [X25519 guide](https://github.com/xero/leviathan-crypto/wiki/x25519).

- **`KeyAgreementError`.** New error class. `X25519.dh` throws it on an
  all-zero shared secret (a small-order peer pk), distinguishing a
  degenerate exchange from a caller-contract `TypeError` or `RangeError`.

- **`Ed25519Suite` and `Ed25519PreHashSuite`.** Format bytes 0x01 and 0x11.
  `Ed25519Suite` is `SignatureSuite` only and rejects non-empty `user_ctx`
  with `SigningError('sig-ctx-unsupported')`; `Ed25519PreHashSuite` is
  `StreamableSignatureSuite`, pins SHA-512, and binds dom2 context inside the
  curve WASM. See the
  [SignatureSuite catalog](https://github.com/xero/leviathan-crypto/wiki/signaturesuite).

- **ECDSA over NIST P-256 (FIPS 186-5).** The second classical signature
  primitive. `EcdsaP256` consumes a 32-byte SHA-256 digest and supports both
  RFC 6979 §3.2 deterministic and `draft-irtf-cfrg-det-sigs-with-noise-05`
  §4 hedged K derivation. The signer normalises `s` to low-S per RFC 6979
  §3.5 and the verifier rejects high-S. Subpaths `leviathan-crypto/ecdsa` and
  `leviathan-crypto/ecdsa/embedded`. See the
  [ECDSA-P256 guide](https://github.com/xero/leviathan-crypto/wiki/ecdsa-p256).

- **`EcdsaP256Suite`.** `StreamableSignatureSuite` at format byte 0x02,
  pinned to SHA-256 prehash. It rejects non-empty `user_ctx` (FIPS 186-5 has
  no ctx parameter; context-bound ECDSA lives in the classical+PQ hybrids)
  and is hedged by default. Consumers needing byte-deterministic signatures
  drop to `EcdsaP256` directly with an all-zero `rnd`. See the
  [SignatureSuite catalog](https://github.com/xero/leviathan-crypto/wiki/signaturesuite).

- **`ecdsaSignatureToDer` / `ecdsaSignatureFromDer`.** Strict-DER codec for
  X.509, JWS, and TLS interop per RFC 3279 §2.2.3. The decoder rejects
  non-minimal lengths, excess leading zeroes, negative INTEGERs, wrong tags,
  and trailing bytes via `SigningError('sig-malformed-input')`. See the
  [ECDSA-P256 DER utility](https://github.com/xero/leviathan-crypto/wiki/ecdsa-p256#der-utility).

- **`pointDecompress`, `EcdsaP256.keygenUncompressed`, `encodeEcPrivateKey` /
  `decodeEcPrivateKey`.** Three ECDSA exports for the composite-sigs §4 wire
  encodings: the SEC 1 §2.3.3 and §2.3.4 point codec and the RFC 5915 §3 DER
  `ECPrivateKey` codec for P-256. See the
  [ECDSA-P256 guide](https://github.com/xero/leviathan-crypto/wiki/ecdsa-p256).

- **Four classical+PQ composite hybrid suites.** `MlDsa44Ed25519Suite`,
  `MlDsa65Ed25519Suite`, `MlDsa44EcdsaP256Suite`, and `MlDsa65EcdsaP256Suite`
  (format bytes 0x20-0x23) per `draft-ietf-lamps-pq-composite-sigs`. Each
  pre-hashes the message, builds the composite-sigs §3.2 `M'` construction
  with the `CompositeAlgorithmSignatures2025` prefix and a per-suite label,
  and signs with both components in parallel (PQ-first,
  `sig = sig_mldsa || sig_trad`). Composite private keys carry the 32-byte
  ML-DSA seed only. See the
  [classical+PQ hybrid encoding](https://github.com/xero/leviathan-crypto/wiki/signaturesuite#classicalpq-hybrid-composite-encoding).

- **BLAKE3 hash family.** `blake3.wasm`, the tenth WASM binary, joins SHA-2
  and SHA-3 with all three modes: default hash (§2.5), keyed_hash (§2.6), and
  derive_key (§2.7). Seven classes ship: `BLAKE3`, `BLAKE3KeyedHash`, and
  `BLAKE3DeriveKey` (one-shot); `BLAKE3Stream`, `BLAKE3KeyedHashStream`, and
  `BLAKE3DeriveKeyStream` (streaming); and `BLAKE3OutputReader`, the XOF
  reader from `finalizeXof()`. `BLAKE3Hash` is a stateless 32-byte `HashFn`
  for the `Fortuna` accumulator slot, peer to `SHA256Hash` and
  `SHA3_256Hash`. Subpaths `leviathan-crypto/blake3` and
  `leviathan-crypto/blake3/embedded`. See the
  [BLAKE3 guide](https://github.com/xero/leviathan-crypto/wiki/blake3).

- **SP 800-185 cSHAKE and KMAC.** Six classes on the existing `sha3` module:
  `CSHAKE128`, `CSHAKE256`, `KMAC128`, `KMAC256`, `KMACXOF128`, and
  `KMACXOF256`. The fixed-output KMAC variants ship a static
  `verify(tag, key, msg, customization)` that throws `AuthenticationError` on
  mismatch. cSHAKE rejects empty customization and KMAC rejects empty keys.
  KMACXOF has no static `verify` by design; squeeze the expected bytes and
  use `constantTimeEqual`. See the
  [KMAC guide](https://github.com/xero/leviathan-crypto/wiki/kmac).

- **Streaming hash classes.** `SHA3_256Stream`, `SHA3_512Stream`,
  `SHAKE128Stream`, and `SHAKE256Stream` add an incremental `update` /
  `finalize` lifecycle to the sha3 module, required by `SignStream` for
  prehash suites. See the
  [SHA-3 guide](https://github.com/xero/leviathan-crypto/wiki/sha3).

- **`merkle` module.** A TypeScript-only, C2SP-conformant transparency-log
  substrate with no new WASM binary, hash-agnostic per RFC 9162 and
  bind-agnostic at the signature layer (any registered `SignatureSuite` can
  cosign). It exports `MerkleVerifier` (verify-only), `MerkleLog`
  (memory-backed producer, defaulting to SHA-256 and `MlDsa44Suite`),
  `SignedLog<S>` (cosignature composition), the `Sha256Tree` / `Blake3Tree`
  specialisations with their hashers, the C2SP checkpoint and signed-note
  codecs, `MemoryStorage`, and two error classes (`MerkleLogError`,
  `MerkleCodecError`). Subpath `leviathan-crypto/merkle`. See the
  [merkle guide](https://github.com/xero/leviathan-crypto/wiki/merkle).

- **Embedded-subpath WASM aliases.** `ed25519Wasm`, `x25519Wasm`, and
  `ecdsaP256Wasm` re-export the underlying `curve25519` and `p256` blobs
  under names that read naturally per subpath
  (`leviathan-crypto/ed25519/embedded`, `.../x25519/embedded`,
  `.../ecdsa/embedded`); tree-shaking is unaffected. The two new scalar WASM
  modules backing these primitives are documented at
  [asm_curve25519](https://github.com/xero/leviathan-crypto/wiki/asm_curve25519)
  and [asm_p256](https://github.com/xero/leviathan-crypto/wiki/asm_p256).

- **Signature envelope wire format gains `payload_len: u32 BE`.** The v3
  attached signature envelope is
  `[suite_byte][ctx_len][ctx][payload_len][payload][sig]`, required by the
  variable-length composite ECDSA hybrids (0x22 / 0x23). It adds 4 bytes per
  signed blob; `signDetached` is unchanged. See the
  [signing wire format](https://github.com/xero/leviathan-crypto/wiki/signing).

- **`SignatureSuite.sigMaxSize`.** The suite size field is an upper bound,
  not an exact size. For fixed-length suites the bound equals the actual
  size; for the variable-length composite ECDSA suites it is the
  catalog-reserved maximum (2492 bytes for `MlDsa44EcdsaP256Suite`, 3381 for
  `MlDsa65EcdsaP256Suite`). See the
  [SignatureSuite reference](https://github.com/xero/leviathan-crypto/wiki/signaturesuite).

- **`USER_CTX_MAX` raised to 255 library-wide.** Matches FIPS 204 §3.6.1's
  native ctx cap and composite-sigs §3.2's user_ctx cap. `buildEffectiveCtx`
  enforces that `effective_ctx` also fits 255 bytes, so the user_ctx ceiling
  on suites that use it is `253 - len(ctxDomain)`, computed at call time.

### Breaking Changes

- **⚠ Serpent public byte-order convention flipped to NIST natural byte
  order.** v2 and earlier loaded a 16-byte block into internal words with
  bytes 15..12 in `r[0]`, the AES-submission floppy byte order. v3 loads
  bytes 0..3 into `r[0]` as a little-endian u32 with byte 0 as the LSB.
  This is the convention used by FIPS 197 (AES), AB&K's NESSIE submission
  of Serpent, the Wikipedia pseudocode, and the RustCrypto, Crypto++,
  Botan, and BouncyCastle implementations. v2 stood alone in the ecosystem
  on the floppy convention, and AB&K's own NESSIE submission already
  preferred the natural-order layout. See the
  [Serpent reference](https://github.com/xero/leviathan-crypto/wiki/serpent_reference)
  for the byte-order convention.

  **The wire format is incompatible.** v2 ciphertexts produced by
  `SerpentCipher`, `SerpentCbc`, or `SerpentCtr` cannot be decrypted by
  v3, and v3 ciphertexts cannot be decrypted by v2. There is no
  automated migration path. Persisted v2 ciphertexts must be decrypted
  under v2 and re-encrypted under v3. Consumers using only `Seal`,
  `SealStream`, `SealStreamPool`, or `OpenStream` see no API change.
  Only the wire bytes change.

  **The cipher math is unchanged.** S-boxes, linear transform, key
  schedule, and round count are byte identical to v2. Only the I/O
  convention at the public API boundary moved. The KAT corpus (NESSIE
  Set 1-8 across all three key sizes; NIST CAVP would behave identically
  if it covered Serpent) passes against the same expected hex values
  consumed unchanged.

  **The HKDF info string is bumped.** `serpent-sealstream-v2` →
  `serpent-sealstream-v3`. Two consequences: a v2 stream key cannot
  derive into a v3 derived-key set even on the same master key and
  nonce, and the info-string change provides a clean domain separator
  between the two wire formats so a misrouted v2 blob cannot
  authenticate under v3 keys.

  **Pinned KAT vector files renamed.** `seal_serpent_v2.ts` →
  `seal_serpent_v3.ts`, `sealstream_serpent_v2.ts` →
  `sealstream_serpent_v3.ts`. The TypeScript types
  (`SealSerpentV2Vector`, `SealStreamSerpentV2Vector`) became
  `SealSerpentV3Vector` and `SealStreamSerpentV3Vector`. The
  `serpent_ctr.ts` self-generated CTR vector file kept its name but its
  bytes were regenerated under the v3 cipher.

  **AES-submission KAT files unchanged.** The floppy-format KAT files
  shipped on the `floppy1` branch (`serpent_ecb_*.txt`,
  `serpent_cbc_*.txt`) remain in `test/vectors/` byte-identical. v3
  consumes them via byte-reversal preprocessing at the test-helper
  boundary (`test/unit/helpers.ts`, `test/unit/serpent/vector_parser.ts`).
  The reversal lives in TypeScript test code, not in the WASM. The
  NESSIE files (`serpent_nessie-*.txt`) feed straight through without
  reversal, since they were already in NIST natural byte order.

  **Why now.** v3 is the first release where the wire format is allowed
  to break: the ChaCha salamander-resistance fix already invalidated v2
  XChaCha sealstream output, AES landed alongside Serpent and uses NIST
  natural byte order natively, and the project has not yet hit 1.0
  semantic-version stability for its wire format. Aligning Serpent with
  AES, with AB&K's submission preference, and with the rest of the
  ecosystem now avoids carrying a single-cipher convention mismatch
  forward indefinitely.

  Migration:

  | scenario | action |
  |---|---|
  | `Seal`, `SealStream`, `SealStreamPool`, `OpenStream` consumers | none. API unchanged; only wire bytes change. Re-encrypt persisted blobs. |
  | `SerpentCbc`, `SerpentCtr` consumers | none in API. Re-encrypt persisted ciphertexts under v3. |
  | Consumers passing v2 hex KAT bytes through `SerpentCbc.decrypt` | reverse all 16 bytes of each block, or regenerate under v3. |
  | Cross-language interop with RustCrypto / Crypto++ / Botan / BouncyCastle | now works without byte-reversal. v2 required reversal at the boundary. |


- **⚠ `_<module>Ready` probes removed.** The five low-level readiness probes
  (`_serpentReady`, `_chachaReady`, `_sha2Ready`, `_sha3Ready`, `_kyberReady`)
  are gone from both type and runtime exports, submodule definitions deleted,
  root barrel re-exports stripped. They were a redundant parallel API to the
  already-public `isInitialized(mod: Module): boolean` helper exported from
  the root barrel and from each submodule. Removed without a deprecation
  window; one source of truth from this release forward.

  Migration is mechanical:

  | before                 | after                          |
  |------------------------|--------------------------------|
  | `_serpentReady()`      | `isInitialized('serpent')`     |
  | `_chachaReady()`       | `isInitialized('chacha20')`    |
  | `_sha2Ready()`         | `isInitialized('sha2')`        |
  | `_sha3Ready()`         | `isInitialized('sha3')`        |
  | `_kyberReady()`        | `isInitialized('mlkem')`       |

  Update the import: `import { isInitialized } from 'leviathan-crypto'`.

  One semantic narrowing: `_kyberReady()` previously checked **both** the
  `mlkem` and `sha3` modules. The replacement `isInitialized('mlkem')`
  checks only the `mlkem` module. If the combined check matters, do
  `isInitialized('mlkem') && isInitialized('sha3')`.

- **`isInitialized(mod)` now re-exported from every submodule subpath.**
  Previously only the root barrel and the mlkem subpath re-exported it.
  Purely additive on the seven other submodule subpaths.

- **`CT_MAX_BYTES` renamed to `CTE_MAX_BYTES`.** The public const that
  bounds `constantTimeEqual` input length per side keeps its value (32768
  bytes) but moves from the `CT_` prefix to `CTE_` to match the renamed
  constant-time equality module. The underlying WASM module (`ct.wasm` to
  `cte.wasm`) renames in lockstep. The TS function name `constantTimeEqual`
  and the WASM ABI are unchanged. See
  [asm_cte](https://github.com/xero/leviathan-crypto/wiki/asm_cte).

- **`kyber` renamed to `mlkem` everywhere.** Identifiers, file paths,
  subpath exports, init keys, CI handles, and feature-doc filenames now
  use the FIPS 203 standardized name. Wire format is unchanged: locked
  `formatEnum` bytes (0x12-0x34), KEM labels (`mlkem512`/`mlkem768`/
  `mlkem1024`), and all `MlKem*`/`MLKEM*` symbols were already correct.

  | Old                       | New                       |
  |---                        |---                        |
  | `import from 'leviathan-crypto/kyber'`          | `import from 'leviathan-crypto/mlkem'`          |
  | `import from 'leviathan-crypto/kyber/embedded'` | `import from 'leviathan-crypto/mlkem/embedded'` |
  | `KyberSuite`              | `MlKemSuite`              |
  | `KyberParams`             | `MlKemParams`             |
  | `KyberExports`            | `MlKemExports`            |
  | `KyberKeyPair`            | `MlKemKeyPair`            |
  | `KyberEncapsulation`      | `MlKemEncapsulation`      |
  | `kyberInit(src)`          | `mlkemInit(src)`          |
  | `kyberWasm`               | `mlkemWasm`               |
  | `init({ kyber: src })`    | `init({ mlkem: src })`    |
  | `isInitialized('kyber')`  | `isInitialized('mlkem')`  |

  No backward-compat alias. The `MlKem512`/`MlKem768`/`MlKem1024` class
  names, the `MLKEM512`/`MLKEM768`/`MLKEM1024` parameter consts, and
  every wire-format byte and label are unchanged. The audit doc is
  renamed `docs/kyber_audit.md` → `docs/mlkem_audit.md` to match; its
  internal references now point at `test/unit/mlkem/` and the `mlkem`
  module throughout.

### Security

- **Explicit key commitment on `AESGCMSIVCipher`.** Closes the Invisible
  Salamanders surface for the AES suite, since POLYVAL is not key-committing
  on its own (the same posture as Poly1305). `OpenStream` and
  `SealStreamPool` verify a 32-byte commitment in constant time before
  processing any chunk; a wrong key fails fast with
  `AuthenticationError('commitment-aes-gcm-siv')`. The header fields
  (`formatEnum`, the framed flag, the nonce, and `chunkSize`) bind into the
  HKDF info, so tampering changes the derived key and the AEAD fails on the
  first chunk. See the
  [stream audit](https://github.com/xero/leviathan-crypto/wiki/stream_audit).

- **Fault-injection cross-check on Ed25519 and ECDSA-P256 signing.** The
  WASM re-derives the public key during signing and aborts on mismatch
  (surfaced as `SigningError('sig-malformed-input')`), at the cost of one
  extra scalar multiplication per sign. See the
  [Ed25519 audit](https://github.com/xero/leviathan-crypto/wiki/ed25519_audit)
  and [ECDSA-P256 audit](https://github.com/xero/leviathan-crypto/wiki/ecdsa-p256_audit).

- **Strict-gate verification.** Ed25519 rejects non-canonical pk and R
  encodings, `s >= L`, small-order pk, and equation mismatches per FIPS
  186-5 §7.6.4. ECDSA-P256 rejects decompression failure, identity pk, `r`
  or `s` outside `[1, n-1]`, high-S, and equation mismatches. ML-DSA verify
  exercises the three HintBitUnpack malformed-input checks, the FIPS 204
  §D.3 SUF-CMA fix. See the
  [audits index](https://github.com/xero/leviathan-crypto/wiki/audits).

- **X25519 small-order peer rejection.** `X25519.dh` runs a constant-time
  OR-accumulate over the 32 output bytes and throws `KeyAgreementError` only
  after the full accumulator is known, matching the x25519-dalek posture. See
  the [X25519 audit](https://github.com/xero/leviathan-crypto/wiki/x25519_audit).

- **Pre-hash domain separation on HashML-DSA and HashSLH-DSA.** A pre-hash
  byte plus per-function OID DER bytes from NIST CSOR enforce cross-protocol
  domain separation, so a `signHash` signature cannot verify under `verify`
  on the same key, closing the FIPS 204 §3.6.4 surface. See the
  [ML-DSA audit](https://github.com/xero/leviathan-crypto/wiki/mldsa_audit)
  and [SLH-DSA audit](https://github.com/xero/leviathan-crypto/wiki/slhdsa_audit).

- **Per-suite `ctxDomain` and composite prefix binding.** Every
  `SignatureSuite` carries a built-in `ctxDomain` so signatures cannot
  validate across suites even with identical `(sk, msg, user_ctx)`. The four
  classical+PQ hybrids additionally inject the
  `CompositeAlgorithmSignatures2025` prefix and a per-suite label per
  composite-sigs §2.2, and both sub-verifies always run regardless of
  intermediate outcomes. See the
  [SignatureSuite reference](https://github.com/xero/leviathan-crypto/wiki/signaturesuite).

- **Wipe-on-every-path discipline.** Every WASM region holding secret or
  secret-derived state is zeroed on both success and failure paths across the
  `mldsa`, `slhdsa`, `curve25519`, `p256`, and `blake3` modules, with each
  suite method instantiating a fresh primitive inside `try / finally`. See
  the [audits index](https://github.com/xero/leviathan-crypto/wiki/audits).

- **Fortuna seeds from Web Crypto only.** The `node:crypto` `randomBytes`
  fallback and the `node:os` `loadavg` and `freemem` collectors are gone;
  the secure seed comes solely from `crypto.getRandomValues`, present on
  every supported runtime. An absent source fails loud rather than being
  polyfilled, matching the library's no-polyfill posture, and dropping the
  last bare `node:` specifiers clears the "externalized for browser
  compatibility" warnings from consumer browser builds. Node-specific jitter
  from `process.hrtime`, `process.cpuUsage`, and `process.memoryUsage` is
  retained. See
  [Fortuna](https://github.com/xero/leviathan-crypto/wiki/fortuna).

## v2.1.0

### Added

- **Sparse Post-Quantum Ratchet (SPQR).** New module adding Double-Ratchet-style
  messaging primitives with ML-KEM post-quantum key encapsulation. Requires
  `init({ sha2 })` for the KDF-only layer; `init({ sha2, kyber, sha3 })` for
  the full KEM layer.
  - `ratchetInit(sharedSecret)` / `ratchetReady(state)`: initialise and probe
    symmetric ratchet state from a shared root secret.
  - `kemRatchetEncap(kem, rootKey, peerEk, context?)`: KEM ratchet step
    (encap side); returns `{ sendChainKey, recvChainKey, kemCt }`.
  - `kemRatchetDecap(kem, rootKey, dk, kemCt, ownEk, context?)`: KEM ratchet
    step (decap side); binds `(peerEk, kemCt, context)` into HKDF info for
    transcript integrity.
  - `KDFChain(chainKey)`: forward-secret per-message KDF chain. `step()`
    returns the next 32-byte message key and advances the chain;
    `stepWithCounter()` returns `{ key, counter }` atomically. `dispose()`
    wipes the chain key.
  - `SkippedKeyStore`: MKSKIPPED cache (DR spec §3.2/§3.5). `resolve(chain,
    counter)` returns a `ResolveHandle`: call `handle.commit()` on successful
    decrypt (wipes the key) or `handle.rollback()` on auth failure (preserves
    the key for a legitimate retry at the same counter). Split budgets:
    `maxCacheSize` (default 100) bounds memory; `maxSkipPerResolve` (default
    50) bounds per-message HKDF work. `advanceToBoundary(chain, pn)` for epoch
    transitions; `wipeAll()` on teardown.
  - `RatchetKeypair(kem)`: single-use ek/dk wrapper. `decap(kem, rootKey,
    kemCt)` decapsulates exactly once then wipes the dk. `dispose()` is
    idempotent.
  - `RatchetMessageHeader` interface: `{ epoch, counter, pn?, kemCt? }`.

- **Fortuna pluggable primitives.** `Fortuna` now accepts any compatible
  cipher generator and hash function via the new `Generator` and `HashFn`
  interfaces, rather than hardcoding Serpent-256 + SHA-256.
  - `SerpentGenerator` (`leviathan-crypto/serpent`) wraps Serpent-256 in
    counter mode, matching *Practical Cryptography* §9.4.
  - `ChaCha20Generator` (`leviathan-crypto/chacha20`) wraps the ChaCha20
    block function as a PRF with fixed zero nonce and 32-bit counter.
  - `SHA256Hash` (`leviathan-crypto/sha2`) and `SHA3_256Hash`
    (`leviathan-crypto/sha3`) are stateless hash primitives for the
    accumulator and reseed key derivation.
  - `Generator` and `HashFn` interfaces in `src/ts/types.ts`, also
    re-exported from the root barrel.
  - All four `(generator, hash)` combinations are exercised by KAT
    regression vectors in `test/vectors/fortuna_kat.ts`.
  - Tree-shaking: a chacha-only consumer no longer pulls Serpent's 123 KB
    WASM module just to use the CSPRNG. The bundle now reflects the
    primitive choice exactly.

### Breaking Changes

- **⚠ `OpenStream.seek(index)` rejects backward seeks.** When `index < this.counter`,
	`seek` now throws `RangeError` with `'forward-only'` in the
	message. Backward seek would re-use an already- consumed per-chunk counter
	nonce against a new ciphertext, permitting plaintext replay against a stale
	opener. Seek to the current counter is still a no-op. Construct a fresh
	`OpenStream` from the same preamble to restart from the beginning.

- **⚠ ML-KEM auto-validates keys on use.** `MlKemBase.encapsulate(ek)`,
	`encapsulateDerand(ek, m)`, and `decapsulate(dk, c)` now invoke the FIPS 203
	§7.2 / §7.3 validity checks before any cryptographic work. Invalid keys throw
	`RangeError` with messages `leviathan-crypto: encapsulation key failed FIPS 203
	§7.2 validity check` or `leviathan-crypto: decapsulation key failed FIPS 203
	§7.3 validity check`. In 1.x the public `checkEncapsulationKey` /
	`checkDecapsulationKey` probes existed as separate boolean gates that callers
	had to remember to call. Both probes remain available for pre-flight inspection
	without exception.

- **⚠ Strict single-use on `ChaCha20Poly1305.encrypt` / `XChaCha20Poly1305.encrypt`.**
  Any throw from `encrypt()` (including `RangeError` on key or nonce length)
  now terminates the instance. A retry on the same AEAD always raises the
  single-use guard (`encrypt() already called on this instance`), never a
  fresh length error. Always allocate a new AEAD per message.

- **⚠ `constantTimeEqual` requires WebAssembly SIMD.** The JS
  XOR-accumulate fallback is removed. Runtimes without SIMD support
  throw `Error: leviathan-crypto: constantTimeEqual requires
  WebAssembly SIMD, this runtime does not support it` at first
  call, matching the existing preflight on `serpentInit`,
  `chacha20Init`, and `kyberInit`. The fallback was previously
  documented as "best-effort constant-time, not a hardware-level
  guarantee"; the library's overall posture is that SIMD is a
  baseline requirement, and `constantTimeEqual` should not silently
  degrade to a path whose constant-time properties depend on
  V8/SpiderMonkey JIT decisions. Impact scope: consumers who use
  `init({ sha2: ... })` or `init({ sha3: ... })` only (no serpent,
  chacha20, or kyber) AND call `constantTimeEqual` directly AND run
  on a non-SIMD runtime. All three conditions together. Consumers
  in this narrow band must either pin to 2.1.x or provide their own
  CT implementation.

- **⚠ `SealStream` / `OpenStream` add a `'failed'` terminal state for
  crypto-path throws.** Auth failures, WASM errors, and cipher exceptions
  from `push()`, `pull()`, or `finalize()` wipe the derived keys and
  transition the stream to state `'failed'`. Subsequent operations (including
  `OpenStream.seek`) throw with `'failed'` in the message instead of
  `'finalized'`. `dispose()` on a failed instance is a no-op. Argument-
  validation errors on `SealStream` (chunk larger than `chunkSize`) throw
  `RangeError` without mutating state or wiping keys. stream stays
  `'ready'` and the caller can retry with a corrected chunk. `OpenStream`
  does not make this distinction: wire-format errors on input ciphertext
  are terminal to avoid exposing error-type oracles on attacker-controlled
  streams.

- **`OpenStream.seek(index)` validates `index` fully before mutating
  `counter`.** Indices above `Number.MAX_SAFE_INTEGER` throw `RangeError`
  at the seek site; previously they passed `Number.isInteger` and were
  stored, then failed on the next `pull()`/`finalize()` through
  `makeCounterNonce`, which ran inside the crypto-path try/catch and
  tripped the `'failed'` key-wiping cleanup. Backward seeks and
  non-integer/negative inputs were already validated; this closes the
  remaining gap so any seek argument error leaves the stream usable.

- **⚠ `hexToBytes` throws `RangeError` on non-hex characters.** Previously,
  `parseInt('0g', 16)` returned `0` (not `NaN`) because it stops at the first
  invalid character, and the resulting bytes were silently wrong. A leading
  regex test now rejects any input containing characters outside
  `[0-9a-fA-F]`. Odd-length input already threw and that behaviour is preserved.

- **⚠ `base64ToBytes` throws `RangeError` on invalid input.** Previously
  returned `undefined` for illegal charsets or `rem=1` length. The new
  behaviour matches the throw-don't-return-null convention used everywhere
  else in the library (AEAD `decrypt`, key validation, etc). Return type is
  now `Uint8Array`, not `Uint8Array | undefined`. Callers doing
  `if (bytes) { ... }` should drop the check and let throws propagate.

- **⚠ `Fortuna.create()` requires explicit `generator` and `hash`.** No
  defaults. Both must be passed:

  ```typescript
  // 2.0-2.1:
  Fortuna.create()
  Fortuna.create({ msPerReseed: 200 })

  // 2.1.0:
  import { SerpentGenerator } from 'leviathan-crypto/serpent'
  import { SHA256Hash } from 'leviathan-crypto/sha2'

  Fortuna.create({ generator: SerpentGenerator, hash: SHA256Hash })
  Fortuna.create({ generator: SerpentGenerator, hash: SHA256Hash, msPerReseed: 200 })
  ```

  Migration for the legacy implicit pair: add
  `{ generator: SerpentGenerator, hash: SHA256Hash }` to every existing
  `Fortuna.create(...)` call. The `msPerReseed` and `entropy` options are
  unchanged. `Fortuna.create()` with no arguments now throws `TypeError`,
  and `Fortuna.create({})` throws the same.

  `Fortuna.create()` also asserts
  `hash.outputSize === generator.keySize` and throws `RangeError` if you
  pair primitives of different sizes. All four shipped combinations
  satisfy this constraint (every shipped primitive uses 32-byte keys and
  32-byte digests).

  **Migration table for Fortuna:**

  | 2.0-2.1                              | 2.1.0                                                                                |
  | ------------------------------------ | ------------------------------------------------------------------------------------ |
  | `Fortuna.create()`                   | `Fortuna.create({ generator: SerpentGenerator, hash: SHA256Hash })`                  |
  | `Fortuna.create({ msPerReseed: N })` | `Fortuna.create({ generator: SerpentGenerator, hash: SHA256Hash, msPerReseed: N })`  |
  | `Fortuna.create({ entropy })`        | `Fortuna.create({ generator: SerpentGenerator, hash: SHA256Hash, entropy })`         |

  To pick a different cipher or hash, substitute `ChaCha20Generator` or
  `SHA3_256Hash`. All four combinations are valid.

### Security

- **Post-dispose method-call guard on stateful classes.** `SHAKE128`, `SHAKE256`,
  `ChaCha20`, `SerpentCtr`, and `SerpentCbc` now throw
  `Error: <ClassName>: instance has been disposed` if any instance method is
  invoked after `dispose()`. Previously, a disposed instance's methods would
  still run against the shared WASM module (which by then might belong to a
  different class), silently clobbering the live instance's state. Closes
  the remaining shared-WASM-clobber sub-cases the construction-time
  exclusivity guard does not reach.

- **Kyber operations now hold the `sha3` exclusivity guard.**
  `MlKemBase.keygenDerand`, `encapsulateDerand`, `decapsulate`,
  `checkEncapsulationKey`, and `checkDecapsulationKey` now call
  `_assertNotOwned('sha3')` and `_assertNotOwned('kyber')` at entry. Without
  this, a live `SHAKE128` / `SHAKE256` instance plus any kyber op would
  silently re-initialize the sha3 sponge mid-stream.

- **Fortuna wipe-before-reassign discipline across all state transitions.**
  `pseudoRandomData`, `reseed`, `addRandomEvent`, and the pool-reset branch
  inside `get()` now zero the prior `Uint8Array` before dropping its
  reference. Without this, the old generator key and entropy-pool chain
  values were reachable through lingering references to the replaced
  buffers. Forward secrecy of the CSPRNG depends on the prior state being
  unrecoverable.

- **`Fortuna.stop()` is now a complete teardown.** It wipes `genKey`,
  `genCnt`, and every one of the 32 pool-hash chain values, and disposes
  the inner `Serpent` and `SHA256` instances so their WASM exclusivity
  tokens are released and their linear-memory buffers are zeroed.
  Previously `stop()` left the pool-hash values, the Serpent subkey
  schedule, and the SHA-256 intermediate state in memory.

- **`SerpentCipher.sealChunk` / `openChunk` now wipe on any throw.** The
  HMAC, CBC, intermediate IV, and tag input buffers are disposed /
  zeroed in a `finally` block so an unexpected throw mid-chunk does not
  leak key material through lingering references. The auth-failure
  explicit-wipe path remains in place as defense in depth.

- **`aeadDecrypt` auth-failure wipes the ChaCha keystream block buffer
  and the Poly1305 one-time subkey.** The 64-byte `CHACHA_BLOCK_BUFFER`
  holds the last-generated Poly1305 one-time-key block; on auth failure
  it is now zeroed alongside the `CHUNK_CT` buffer. `chachaGenPolyKey`
  additionally copies that block's first 32 bytes to `POLY_KEY_BUFFER`
  (`POLY_KEY_OFFSET = 131248`) as the Poly1305 key for this (key, nonce) pair.
  This is outside the 48..112 `CHACHA_BLOCK` range, so the auth-fail
  branch now also zeroes `POLY_KEY_BUFFER[0..32]`. Under strict
  single-use the instance is locked after the throw, so this wipe
  closes the window before the next chacha op would overwrite the
  subkey organically.

- **`kemDecapsulate` zeroes its scratch slots.** The CPA secret key (`skCpa`),
  message representative (`m'`), shared-secret candidates, noise polyvecs,
  uncompressed `u`, and the PRF output block are all wiped before returning.
  `skCpa` is the highest-severity residual, exposure compromises every
  ciphertext under the corresponding `ek`. No secret-derived bytes persist in
  kyber linear memory across a decapsulate call.

- **`kemEncapsulateDerand` zeroes its scratch slots.** The randomness `m`,
  noise polyvecs, uncompressed intermediate polynomials, and PRF output block
  are wiped before returning. `m` is the highest-severity residual, it plus
  the public `ek` reproduces the shared secret. Public output (`CT_OFFSET`,
  `PK_OFFSET`) is intentionally preserved.

- **`kemKeypairDerand` zeroes its scratch slots.** The CPA secret key
  (`skCpa`), secret/error polyvecs, and PRF output block are wiped before
  returning the keypair. Previously `skCpa` persisted for the entire session
  lifetime under the common "keygen once, encap many" pattern, same severity
  class as the decap residual. Public matrix and `t̂` slots are intentionally
  preserved.

- **Kyber public ops now zero sha3 scratch before returning.**
  `kemKeypairDerand`, `kemEncapsulateDerand`, `kemDecapsulate`, and
  `checkDecapsulationKey` each call `sx.wipeBuffers()` as the final step
  on every path that executed sha3 work. This runs inside the
  `_assertNotOwned('sha3')` window the kyber op holds for its duration,
  so no live `SHAKE128` / `SHAKE256` instance can have its state
  clobbered by the wipe, that was the reason `MlKemBase.dispose()`
  stopped wiping sha3 earlier in this release cycle. The invariant that
  no secret-derived sha3 residue persists across a kyber op boundary
  previously relied on "the last sha3 call in every kyber path happens
  to be keyed on public material" (SHAKE128 of public ρ for the
  A-matrix expansion; SHA3-256 of public ek in the dk-assembly step of
  keygen), a structural property maintained by manual discipline. That
  invariant is now enforced mechanically: every public kyber op leaves
  sha3 STATE, INPUT, and OUT regions zero regardless of call ordering.
  Future refactors that reorder sha3 calls within a kyber op cannot
  silently introduce residue.

- **`MlKemBase.dispose()` no longer wipes sha3 buffers.** The previous
  `this.sx.wipeBuffers()` call at dispose time zeroed shared sha3 linear
  memory and clobbered any live `SHAKE128` / `SHAKE256` sponge held by
  another caller. The wipe is unnecessary: every public kyber op now
  zeros sha3 scratch before returning (see above), so sha3 scratch
  carries no residue across a kyber op boundary. `MlKemBase.dispose()`
  cleans only the kyber module, which it does own.

  Across all three public KEM operations (keygen, encapsulate,
  decapsulate), no kyber secret or secret-derived data persists in WASM
  linear memory between ops. Lifecycle-level wipe via `MlKem.dispose()`
  → `wipeBuffers()` continues to cover the entire layout.

- **`_resetForTesting` no longer reaches the public package surface.**
	The function is tagged `@internal` in `init.ts` and stripped from
	`dist/init.d.ts` by `stripInternal: true`. The root barrel
	`src/ts/index.ts` previously re-exported it without JSDoc, which
	carries no `@internal` tag and bypasses `stripInternal`, so the
	symbol leaked into `dist/index.d.ts` and `dist/index.js` anyway. A
	consumer could import it from the public package and zero the
	exclusivity-owners registry while a live stateful instance still
	held its token, re-enabling the shared-WASM-state clobber the
	exclusivity guard exists to prevent. The re-export is removed. The
	regression guard now scans both `dist/init.d.ts` and
	`dist/index.d.ts` for every `@internal`-tagged symbol in `init.ts`.
	The public readiness probes (`_sha2Ready`, `_sha3Ready`,
	`_serpentReady`, `_chachaReady`, `_kyberReady`) are intentional
	underscore-prefixed exports and are unaffected.

- **SHA-2 atomic `dispose()` asserts non-ownership before wiping.**
	`SHA256`, `SHA512`, `SHA384`, `HMAC_SHA256`, `HMAC_SHA512`, and
	`HMAC_SHA384` now call `_assertNotOwned('sha2')` as the first
	statement of `dispose()`, matching the pattern already used by the
	SHA-3, ChaCha20, and Serpent atomics. No stateful SHA-2 class
	currently ships, so the gap was latent; closing it now prevents a
	future stateful SHA-2 user (streaming HMAC, stateful KDF) from
	having its key schedule silently clobbered by an unrelated atomic's
	dispose.

- **Fully branch-free `pkcs7Strip`.** The per-iteration pad-region
	mask previously used a JS ternary on a value derived from the
	trailing plaintext byte, the exact surface the Vaudenay-2002
	padding oracle manipulates. The clamp on that value used
	`Math.min(Math.max(...))`, which has no constant-time contract
	under JS engines. The mask is now computed via arithmetic-shift on
	a signed int32 and the clamp is gone; every operation on the
	secret byte is a pure bit-twiddle with no spec-level branch. The
	raw `SerpentCbc({ dangerUnauthenticated: true })` surface now
	literally matches the branch-free claim on the PKCS7 step. The
	recommended `SerpentCipher` path was not affected even before this
	change, HMAC-verify-then-decrypt ordering makes the PKCS7 step
	unreachable to an attacker who cannot forge a tag.

- **Pool worker wipe waits for acknowledgement before termination.**
	`SealStreamPool._killAll` previously posted `{type: 'wipe'}` to
	each worker and immediately called `worker.terminate()`.
	`terminate()` aborts synchronously and drops any queued messages
	per WHATWG, so the worker-held 32-byte ChaCha20 subkey (or 96-byte
	Serpent derived-keys buffer) and the worker's WASM linear memory
	were not guaranteed to be zeroed before the worker died. Workers
	now reply with `{type: 'wiped'}` after completing the wipe, and
	the main thread waits up to 100 ms per worker before falling
	through to `terminate()`. Main-thread `_masterKey` and derived-key
	wipes run synchronously as before. `destroy()` remains synchronous
	from the caller's perspective, the pool is observably dead the
	moment it returns; worker teardown is bounded-async in the
	background.

- **Stateful `dispose()` bodies use `try`/`finally` around
	`wipeBuffers()`.** `SerpentCtr.dispose()`, `SerpentCbc.dispose()`,
	`ChaCha20.dispose()`, `SHAKE128.dispose()`, and
	`SHAKE256.dispose()` previously released their module's
	exclusivity token only on the happy path; a throw out of
	`wipeBuffers()` stranded the token and wedged the module for the
	rest of the process. `memory.fill` does not throw on any shipping
	JS runtime today, so this was theoretical. The `try`/`finally`
	makes the "dispose always releases" invariant unconditional.

- **Fortuna pool-selection now matches *Practical Cryptography* §9.5.5.**
	Prior versions used a bit-test (`reseedCnt & (1 << i)`) where the spec
	requires a divisibility test (`r % (1 << i) === 0`, equivalently
	`r & ((1 << i) - 1) === 0`). The two coincide only at `r = 1`. From
	`r = 2` onward they diverge: under the bit-test, pool 0 was drained on
	roughly half of all reseeds instead of every reseed, and the wide-mix
	recovery property at `r = 2^i` (where the spec uses pools 0..i
	together) never happened. The CSPRNG output remained pseudorandom
	because the new key still derives via SHA-256-hash of the prior key
	concatenated with whatever pool data was selected; the formal recovery
	argument from the original paper is what the bug weakened. Schedule
	is now spec-correct. Regression test:
	`test/unit/fortuna/spec-conformance.test.ts`.

- **Fortuna fails loudly when no entropy source is available.**
	Previously `Fortuna.create()` could resolve in environments lacking
	both `crypto.getRandomValues` and `node:crypto` and silently produce
	deterministic output keyed by all zeros. `create()` now asserts that
	pool 0 received at least 64 bits of entropy from the OS source during
	initialization and throws
	`'leviathan-crypto: Fortuna initialization could not gather sufficient entropy. No working crypto.getRandomValues or node:crypto in this environment.'`
	otherwise. Reachable only in non-standard JavaScript runtimes (modern
	browsers and Node always expose at least one source); the
	silent-failure path is closed. Regression test in
	`test/unit/fortuna/pluggable-primitives.test.ts`.

- **`cbd2` (FIPS 203 §4.2.2 Algorithm 7) regression-pinned at the byte
	level.** Three KATs in `test/unit/kyber/poly_arithmetic.test.ts`
	Gate 5 lock down cbd2's exact spec contract: input independence
	(coefficients 0..255 are uniquely determined by buffer bytes 0..127
	only, never bytes 128..255), destination footprint (no write past
	the 512-byte output polynomial, verified by 0xA5 sentinel-fill on
	the adjacent poly slot), and exact coefficient agreement with an
	inline FIPS 203 Algorithm 7 reference over 100 random inputs. The
	pre-existing range invariant (`coeff ∈ [−2, 2]`) holds structurally
	regardless of input length or iteration count, so it pins the
	output range but not the byte budget or write footprint; the new
	tests close that gap.

### Changed

- **`loader.ts` accepts any `PromiseLike<WasmSource>`.** The structural
  thenable check now resolves the promise first and recursively re-dispatches
  by the runtime type of the resolved value (so `Promise<ArrayBuffer>`,
  `Promise<Uint8Array>`, and `Promise<string>` (gzip+base64 blob) work
  alongside the already-supported `Promise<Response>`. Previously these
  silently fell into `WebAssembly.compileStreaming`, which only accepts
  `Response` / `Promise<Response>`, and produced an opaque browser-layer error.
  Recursion is capped at depth 3. Deeper nesting throws
  `TypeError: thenable nesting too deep (max 3)`. The public type
  `WasmSource` widens its last branch from `Promise<Response>` to
  `PromiseLike<WasmSource>`). Consumers using `Promise<Response>` are unaffected.

- **`SerpentCipher` and the serpent pool worker share one primitive
  implementation.** HMAC-SHA256, Serpent-CBC chunk encrypt/decrypt, and
  PKCS7 pad/strip are extracted into `src/ts/serpent/shared-ops.ts` as pure
  functions taking sha2/serpent WASM exports as parameters. Both
  `cipher-suite.ts` (main thread) and `pool-worker.ts` call the same code.
  Three knock-on effects: (a) the pool worker now uses
  `cbcDecryptChunk_simd`, matching main-thread `SerpentCbc.decrypt` instead
  of the scalar fallback. Multi-chunk pool decrypts pick up the SIMD
  speedup. (b) The pool worker's previously distinguishable PKCS7 error
  messages (`empty ciphertext`, `invalid PKCS7 padding`) are gone; the
  Vaudenay 2002 oracle closure in `shared-ops.pkcs7Strip` now applies on
  both sides. (c) Main-thread `sealChunk`/`openChunk` drop the per-chunk
  `new HMAC_SHA256()` / `new SerpentCbc()` construction; the exclusivity
  guard those constructors contributed is now asserted explicitly via
  `_assertNotOwned('serpent')` + `_assertNotOwned('sha2')`. Not
  user-visible; flagged as a build-touching change for downstream
  worker-bundle rebuilds.

- **`randomBytes` throws a branded error on runtimes without Web
	Crypto.** `randomBytes(n)` previously let a missing
	`globalThis.crypto.getRandomValues` surface as a plain
	`ReferenceError: crypto is not defined` with no library
	attribution. The function now guards explicitly and throws
	`Error('leviathan-crypto: crypto.getRandomValues is required,
	this runtime does not expose the Web Crypto API')`, matching the
	"fail loudly with attribution" convention documented in
	`AGENTS.md` §Memory and Security and the pattern already used by
	`Fortuna.collectorCryptoRandom`.

- **Pool worker spawn mechanism.** Pool workers are now bundled into
  self-contained IIFE source strings at lib build time
  (`scripts/embed-workers.ts`) and spawned via classic blob URLs from
  inside `cipher-suite.ts`. This replaces the previous
  `new Worker(new URL('./pool-worker.js', import.meta.url), { type: 'module' })`
  pattern that triggered eager worker-chunk emission in Vite's transform
  hook (shipping orphan chunks for unused cipher suites) and that failed
  under `file://` in Chromium with module-worker cross-origin checks. The
  shipping `dist/<cipher>/pool-worker.js` files remain in the package as
  build inputs but are no longer the runtime spawn entries. Strict-CSP
  consumers (`worker-src 'self'`, no `blob:`) can spread-override
  `createPoolWorker` on the cipher object to plug in a URL-based factory;
  see `docs/ciphersuite.md`.

- **Build pipeline.** Added `build:embed-workers` step (between
  `build:embed` and `build:ts`) and `esbuild` as a devDependency. The new
  step bundles each pool worker into an IIFE for the change described
  above. The unit-test workflows under `.github/workflows/` and the
  `test` script in `package.json` were updated to invoke the new step
  before vitest.

### Documentation

- **`docs/aead.md`: documents `chunkSize` header as a maximum, not an
  actual size.** For `Seal.encrypt` (single-chunk), the header always
  declares `max(plaintext.length, CHUNK_MIN)`. A zero-byte seal still
  declares `chunkSize = CHUNK_MIN = 1024`. This is length-hiding, not a
  size declaration.

- **`docs/architecture.md`: "Five Independent WASM Modules" → "Six".** Adds
  a row for the `ct` utility module (SIMD constant-time compare). `ct` is
  internal and not part of the public `Module` union.

- **`docs/chacha20.md`: documents `ChaCha20.beginEncrypt` counter=1
  convention.** `beginEncrypt()` starts the keystream at block counter 1
  per RFC 8439 §2.6 (block 0 is reserved for Poly1305 key generation).
  Users diffing against RFC 8439 §2.4.2 (counter=0) expected a different
  output; now called out.

- **`docs/aead.md`: documents `SealStreamPool` lifecycle.** `seal()` leaves
  the master key and derived keys resident until `destroy()`. `open()`
  remains valid after a successful `seal()`, which can be surprising given
  the "sealed" label. On any throw the pool enters `dead` state with all
  keys wiped.

- **`docs/sha3_audit.md`: adds a note on SHAKE dispose semantics.** The
  original "wipe semantics correct" analysis stands; the exclusivity
  token held by `SHAKE128` / `SHAKE256` and the post-dispose method-call
  throws are additional guarantees layered on top, not a contradiction.

- **`src/asm/kyber/params.ts`: corrected the QINV docstring.** The comment
  claimed `q * QINV ≡ -1 mod 2^16` and `(3329 * -3327) & 0xFFFF == 0xFFFF`;
  the pq-crystals Montgomery convention is `q * QINV ≡ 1 mod 2^16` and the
  masked product is `0x0001`. Constant value `QINV = -3327` is unchanged
  (it was correct; only the docstring was wrong).

- **`docs/aead.md` documents the `SealStreamPool.open()` unframed
	chunk-shape requirement.** `pool.open()` on unframed ciphertext
	assumes every non-final chunk is exactly `chunkSize` plaintext
	bytes. A blob produced by `SealStream.push()` with sub-full-size
	chunks decrypts correctly through `OpenStream` but fails
	authentication through `pool.open()` because the pool's split
	boundary does not match the producer's. `framed: true` on both
	sides makes the interop work regardless of per-chunk size. The
	asymmetry is now called out explicitly in the pool section.

- **`docs/kyber.md` frames `decapsulate`'s §7.3 pre-check as input
	validation, not FO uniformity.** The §7.3 validity check on `dk`
	throws `RangeError` on malformed key material. The FO transform
	returns a pseudorandom shared secret on tampered or otherwise
	invalid ciphertext. These two error behaviors are not uniform and
	are not intended to be: FIPS 203 positions §7.3 as input
	validation on key storage, and ML-KEM's threat model assumes `dk`
	is recipient-controlled local storage. Callers whose protocols
	expose `dk` to adversarial supply can pre-probe via
	`checkDecapsulationKey(dk)` to bring §7.3 failure into the same
	branch as other input-validation errors. No runtime change; no
	strict-mode flag shipped in this release.

- **`docs/ratchet.md` documents the commit-vs-rollback timing
	asymmetry on `SkippedKeyStore`.** `commit` zeroes a 32-byte key
	buffer; `rollback` may evict the oldest cached entry and always
	inserts into the skipped-key map. The asymmetry is observable to
	a network-layer attacker timing the receiver's per-message
	processing, but only under narrow conditions. Specifically,
	when a tampered ciphertext arrives at a given counter before the
	legitimate message with the same counter. What the attacker
	learns is whether the legitimate message has already been
	processed by the receiver, not any key or plaintext bit. The
	information overlaps with what a transport-layer observer
	already has via message-delivery visibility. The library ships
	no runtime padding in this release; protocols whose threat
	model includes this leak can pad at their own layer.

- **`docs/init.md` `WasmSource` type alias matches the actual type.**
	Previously documented as `... | Response | Promise<Response>`;
	the actual type in `src/ts/wasm-source.ts` ends with
	`| PromiseLike<WasmSource>` and the loader resolves nested
	thenables recursively up to depth 3 (as already documented in
	`docs/loader.md`). The alias and one explanatory sentence in
	`init.md` are updated to agree.

- **`SECURITY.md` wording: Poly1305 tag compare.** The sentence
	describing where the Poly1305 tag is compared previously placed
	the compare "inside the WASM `aeadDecrypt` call", implying a
	WASM-side check analogous to Kyber's in-WASM `ct_verify`. The
	compare actually happens in TypeScript via `constantTimeEqual`,
	which runs entirely inside the dedicated WASM SIMD constant-time
	module (v128 XOR-accumulate with branch-free reduction). This
	gates the call into the chacha20 WASM decrypt path. The wording
	now reflects the actual architecture. The ordering property
	(authentication before any plaintext production) is unchanged.

- **`docs/stream_audit.md` error-bucket enumeration matches the
	code.** The audit document previously listed three error-type
	buckets surfaceable from `OpenStream.pull` on adversarial input;
	the code actually surfaces six (state-machine error, framed
	chunk too short, framed chunk length mismatch, chunk too short
	to contain the tag, chunk exceeds max wire size,
	`AuthenticationError`). All six are now enumerated with the
	accompanying argument that none constitutes a cryptographic
	oracle: every distinguishable bucket depends only on input
	sizes the attacker chose, not on secret key bits, plaintext
	bytes, or tag-compare internals.

- **`docs/fortuna.md` rewritten** for the pluggable-primitives API. New
	sections cover the `(Generator, HashFn)` matrix, the spec deviations
	relative to *Practical Cryptography* (2003) §9.4 and §9.5, and updated
	coexistence rules covering both Serpent and ChaCha20 stateful cipher
	classes.

- **`docs/types.md`** documents the new `Generator` and `HashFn`
	interfaces.

- **`docs/architecture.md`, `docs/init.md`, `docs/exports.md`,
	`docs/examples.md`, `docs/CLAUDE_consumer.md`, `docs/test-suite.md`,
	`test/vectors/README.md`** updated to reflect the API change.

---

## v2.0.1

### Security

- **Silent data corruption in SerpentCipher pool.** `SealStreamPool` with
  `SerpentCipher` and `chunkSize: 65536` silently produced corrupt plaintext
  on decrypt for inputs >= 65536 bytes. The Serpent WASM CBC chunk buffer was
  sized at 65536 bytes, but PKCS7 on a full 65536-byte chunk always appends a
  full 16-byte padding block, producing a 65552-byte write. The 16-byte
  overflow clobbered adjacent WASM memory. Auth passed, output was wrong,
  and no error was raised. Fixed by expanding the WASM chunk buffers and all
  downstream offsets to accommodate the PKCS7 maximum.

### Changed

- **`CipherSuite` interface adds `wasmChunkSize`.** Replaces a throwaway WASM
  probe instantiation in `SealStreamPool.create()` with a static field.
  `SerpentCipher`: 65552. `XChaCha20Cipher`: 65536. `KyberSuite` forwards
  from its inner cipher.

- **`SealStreamPool.create()` validates padded chunk size statically.** For
  padded ciphers, pool creation now checks `paddedFull <= cipher.wasmChunkSize`
  at startup and throws a `RangeError` with the actual values if the check
  fails. The old probe-based approach is removed.

- **`cbcEncryptChunk` and `cbcDecryptChunk` return codes checked.** Both pool
  worker and `SerpentCbc` now inspect the WASM return value and throw a
  `RangeError` on rejection instead of silently reading from a potentially
  corrupt buffer region.

### Test Suite

- 582 unit tests (Vitest), 189 e2e tests (Playwright × 3 browsers), 771 total.
- New test files: `serpent_large_pool.spec.ts` (3 × 3 browsers).
  Covers `chunkSize: 65536` at 256 KB (4 full chunks), 5 MB (hash comparison),
  and the specific regression: full chunks must not decrypt to zeros.

---

## v2.0.0

### Breaking Changes

- **⚠ Streaming layer replaced.** `SerpentStreamSealer`, `SerpentStreamOpener`,
  `XChaCha20StreamSealer`, and `XChaCha20StreamOpener` are removed. Replaced by
  cipher-agnostic `SealStream`, `OpenStream`, and `SealStreamPool` which take a
  `CipherSuite` interface. The new wire format is incompatible with v1 streams.

- **⚠ New 20-byte header wire format.**
  Byte 0: compound enum (bit 7 = framed flag, bits 0-6 = cipher format enum).
  Bytes 1-16: nonce. Bytes 17-19: u24 big-endian chunk size.
  Per-chunk: 12-byte counter nonce (11-byte BE counter + 1-byte TAG_DATA/TAG_FINAL).
  STREAM construction per Rogaway OAE.

- **⚠ init() API redesigned.** `init(modules, mode, opts)` → `init(sources)` where
  `sources` is `Partial<Record<Module, WasmSource>>`. The loading strategy is
  inferred from the source type (no mode string). Accepts 7 source types:
  embedded string, URL, ArrayBuffer, Uint8Array, WebAssembly.Module, Response,
  or Promise\<Response\>.

- **⚠ SIMD is required for serpent and chacha20.** `init()` and `initModule()`
  perform a SIMD preflight check and throw a clear error on non-SIMD runtimes.
  The three `hasSIMD()` dispatch ternaries are removed. Serpent and chacha20
  always use their SIMD code paths. sha2 and sha3 modules are unaffected.

- **⚠ `hasSIMD()` is now a public utility, not an internal dispatch mechanism.**
  Exported from the barrel for consumers who want to feature-detect before
  calling init().

### Security

- **WASM SIMD `constantTimeEqual`.** Tag comparison is now performed by a
  dedicated WASM SIMD module (v128 XOR + `any_true`), eliminating JIT
  short-circuiting and speculative optimization as theoretical side-channel
  vectors. Lazy-initialized on first call; falls back to JS XOR-accumulate
  on runtimes without SIMD (sha2/sha3-only consumers). Max 32768 bytes per
  side (enforced on both code paths). WASM memory wiped after every comparison.

- **aeadDecrypt wipes full chunk buffer on auth failure.** Previously only
  wiped `ciphertext.length` bytes; now wipes the full `maxChunk` region.

- **SerpentSeal.decrypt wipes expectedTag.** HMAC output (derived from macKey)
  is zeroed via `try/finally` on both success and failure paths, consistent
  with SerpentCipher.openChunk.

- **SerpentCipher.openChunk and SerpentSeal.decrypt wipe WASM buffers
  on auth failure** via `getInstance('serpent').exports.wipeBuffers()`.

- **TransformStream key wipe on error.** Both `SealStream.toTransformStream()`
  and `OpenStream.toTransformStream()` wrap transform/flush in `try/catch` and
  call `dispose()` before rethrowing. Previously, a cipher error in the stream
  pipeline would leave derived keys in memory.

- **OpenStream enforces max wire chunk size.** Computed from `chunkSize` +
  padding + tag. Rejects oversized ciphertext in both `pull()` and `finalize()`.

- **Pool workers transfer ArrayBuffer ownership in both directions.** Job
  dispatch transfers `data` (and `counterNonce` where applicable); result
  handoff transfers the result buffer. Prevents redundant plaintext/ciphertext
  copies for large payloads.

### Added

- **SealStream / OpenStream**: Cipher-agnostic chunked streaming AEAD.
  HKDF key derivation at construction. Counter nonces with final-flag
  domain separation. Seekable via `seek(index)`. Framed mode for network
  transports. `toTransformStream()` for Web Streams API integration.

- **SealStreamPool**: Parallel batch AEAD via Web Workers. Round-robin
  chunk dispatch across N workers. Single-use seal guard (nonce reuse
  prevention). Any auth error kills all workers and wipes keys (no retry).

- **CipherSuite interface**: Protocol for cipher-agnostic streaming.
  `deriveKeys`, `sealChunk`, `openChunk`, `wipeKeys`, `createPoolWorker`.
  Shipped implementations: `XChaCha20Cipher` (format 0x01) and
  `SerpentCipher` (format 0x02).

- **ML-KEM (FIPS 203)**: Post-quantum key encapsulation mechanism.
  `MlKem512`, `MlKem768`, `MlKem1024` classes implementing the full
  Fujisaki-Okamoto KEM transform. SIMD-enabled WASM module (`kyber.wasm`)
  requiring WebAssembly SIMD support, with NTT, Montgomery/Barrett reduction,
  CBD sampling, division-free compression. All three parameter sets validated against 240 NIST ACVP
  vectors (75 keygen, 75 encap, 30 decap with implicit rejection,
  60 key validity checks). Constant-time decapsulation path via
  dedicated WASM `ct_verify`/`ct_cmov`. Requires `sha3` module for
  Keccak sponge operations (SHAKE128/256, SHA3-256/512).

- **Keccak alias**: `'keccak'` module name resolves to `sha3` WASM
  binary. `keccakInit()`, `leviathan-crypto/keccak` and
  `leviathan-crypto/keccak/embedded` subpath exports.

- **AuthenticationError**: Dedicated error class with `this.name` set.
  Replaces generic `Error('authentication failed')` throughout.

- **writeHeader / readHeader / makeCounterNonce**: Header codec with full
  input validation (formatEnum range, nonce length, chunkSize u24 bounds,
  finalFlag tag whitelist, counter safe integer bounds).

### Changed

- **init() validates source values.** `{ sha2: undefined as any }` now
  throws a module-scoped TypeError instead of falling through to a
  generic loader error.

- **init() uses `Object.hasOwn`** for dispatcher key validation instead
  of `in` operator (prevents prototype-chain bypass).

- **CT_WASM buffer isolation.** `.buffer.slice(byteOffset, byteOffset + byteLength)`
  ensures correct bytes if a bundler merges the backing ArrayBuffer.

- **Thenable duck-typing in loader.** `instanceof Promise` replaced with
  `.then` property check in both `compileWasm` and `loadWasm` for
  cross-realm compatibility.

### Internal

- **WASM CT module.** `src/asm/ct/index.ts` is ~175 bytes compiled,
  SIMD-only, `--importMemory`, 1 page, no source map. Embedded as raw
  byte array literal in `src/ts/ct-wasm.ts` (gitignored, generated by build).

- **Build refactor.** `scripts/build-asm.js`: per-module memory flags
  (no more global `--initialMemory` with last-wins override),
  per-module `noSourceMap` option for the CT module.

- **ESLint.** `src/ts/ct-wasm.ts` added to ignores.

- **CI workflows.** 9 test files added to GitHub Actions workflows.
  `unit-fast.yml` +7, `unit-hashing.yml` +1, `unit-utils.yml` +1.
  Step names corrected. All 39 test files now covered.

### Test Suite

- 568 unit tests (Vitest), 186 e2e tests (Playwright × 3 browsers), 754 total.
- New test files: `pool.test.ts` (36), `sealstream.test.ts` (95),
  `sealstream_kat.test.ts` (18), `header.test.ts` (10), `errors.test.ts` (5),
  `pool.spec.ts` (4 × 3 browsers).
- Self-generated KAT vectors for SealStream v2: XChaCha20 (XC1, XC3, XCF1)
  and Serpent (SC1, SC3, SCF1) with framed variants. Each chunk independently
  verified against raw primitives.

---

## v1.4.0

### Breaking Changes

- **⚠ SerpentStreamSealer wire format: explicit isLast byte.**
  Each sealed chunk now prepends a cleartext `isLast(1)` byte.
  Wire format: `isLast(1) || IV(16) || ciphertext || HMAC(32)`.
  Previously non-final chunks required two HKDF derivations + two HMAC
  verifications to distinguish from final chunks. This per-chunk timing
  differential leaked stream position to observers with oracle access.
  Existing SerpentStream ciphertexts are unreadable by the new opener.

- **⚠ SerpentSeal / SerpentStreamSealer: AAD support changes wire format.**
  Optional `aad?: Uint8Array` parameter added to encrypt/decrypt/seal/final/open/feed.
  AAD is folded into the HMAC input with domain separation (4-byte length prefix).
  Existing SerpentSeal ciphertexts cannot be decrypted by the new version
  unless AAD is empty AND the HMAC input construction is identical to the old
  path. It is not identical due to the length prefix.

- **⚠ hexToBytes: odd-length input now throws.**
  Previously right-padded: `'abc'` → `'abc0'` → `[0xab, 0xc0]`.
  Now throws `RangeError('hexToBytes: odd-length string')`.
  Silent corruption in a crypto context is unacceptable. Every other crypto
  library throws on odd-length hex.

- **⚠ base64url: encoding drops padding per RFC 4648 §5.**
  `bytesToBase64(bytes, true)` previously emitted `%3d` for `=` padding.
  Now omits padding entirely. Decode path still accepts `%3d` for
  backward compatibility with existing encoded data.

- **⚠ Fortuna.get() always returns Uint8Array.**
  Return type changed from `Uint8Array | undefined` to `Uint8Array`.
  `create()` now guarantees the instance is seeded before resolving.
  The `undefined` path was unreachable in any runtime that supports
  WASM SIMD (which implies `globalThis.crypto`).

### Security

- **SerpentStreamSealer timing oracle (see breaking changes above).**
  The isLast wire byte eliminates the per-chunk timing differential
  that leaked stream position. This is a side-channel fix.

- **hexToBytes silent corruption (see breaking changes above).**
  Odd-length hex input to key material or hash functions would silently
  produce wrong bytes. Now fails loudly.

### Added

- **XChaCha20Seal**: High-level AEAD class that binds key at construction and
  manages nonces internally. Fresh random 24-byte nonce per `encrypt()` call.
  Wire format: `nonce(24) || ciphertext || tag(16)`.
  Recommended entry point for XChaCha20 encryption.

- **XChaCha20StreamSealer / XChaCha20StreamOpener**: Chunked streaming
  authenticated encryption for large payloads using XChaCha20-Poly1305.
  Per-chunk random nonces, position-bound AAD, framed mode for network
  transports. API mirrors SerpentStreamSealer/Opener.

- **concat() variadic.** `concat(a, b)` → `concat(...arrays)`.
  Single allocation for N arrays. Backward compatible.

- **AAD on SerpentSeal and SerpentStreamSealer** (see breaking changes).

### Performance

- **Gzip-compressed embedded WASM.** 198KB → ~33KB total embedded footprint.
  Serpent alone: 167KB → 20KB. Fully internal to the loader. Consumers
  call `init('embedded')` identically. DecompressionStream availability
  is gated by the same floor as WASM SIMD.

### Fixed

- **decodeWasm() DecompressionStream guard.** Throws a descriptive error
  when `DecompressionStream` is unavailable instead of a bare
  `ReferenceError`. Message directs callers to streaming or manual mode.

- **embed-wasm.ts deterministic gzip output.** Zeroes the gzip mtime
  header (bytes 4-7) for reproducible builds across identical WASM input.

### Internal

- Consolidated three divergent private `base64ToBytes` copies (loader,
  chacha20 pool, serpent stream pool) into a single import from utils.

### Documentation

- **XChaCha20Poly1305 no longer claims to implement the AEAD interface.**
  The class is the RFC-faithful stateless primitive. Its method signature
  (`encrypt(key, nonce, pt, aad)`) never matched the AEAD interface
  (`encrypt(msg, aad?)`). Updated types.md, chacha20.md, and JSDoc.
  `XChaCha20Seal` is now the recommended AEAD entry point.

### Test Suite

- 503 unit tests (Vitest), 183 e2e tests (Playwright × 3 browsers), 686 total.
- New test files: `xchacha20seal.test.ts` (17), `xchacha20stream.test.ts` (26).
- Self-generated vectors regenerated for SerpentSeal and SerpentStreamSealer
  wire format changes. VERIFIED vectors (NIST/RFC/NESSIE) unchanged.

---

## v1.3.1

### Changes

- Normalizes the chacha.wasm name to chacha20.wasm to match other primitives with no consumer api changes.
- Rebuilt all demo application against v1.3.1
	- sources: https://github.com/xero/leviathan-demos
	- live demos: https://leviathan.3xi.club

---

## v1.3.0

### Breaking Changes

- **Removed:** `SerpentStreamEncoder` and `SerpentStreamDecoder` (deleted with no grace period).

### Migration

| Old | New |
|-----|-----|
| `new SerpentStreamEncoder(key, cs)` | `new SerpentStreamSealer(key, cs, { framed: true })` |
| `encoder.encode(pt)` | `sealer.seal(pt)` |
| `encoder.encodeFinal(pt)` | `sealer.final(pt)` |
| `new SerpentStreamDecoder(key, hdr)` | `new SerpentStreamOpener(key, hdr, { framed: true })` |
| `decoder.feed(bytes)` | `opener.feed(bytes)` (same signature) |

### Added

- `SerpentStreamSealer`: `opts?: { framed?: boolean }` constructor parameter. When `framed: true`,
  `seal()` and `final()` prepend `u32be(sealedLen)` to each output chunk.
- `SerpentStreamOpener`: `opts?: { framed?: boolean }` constructor parameter and `feed()` method.
  `feed(bytes: Uint8Array): Uint8Array[]` accumulates incoming bytes, parses `u32be` length
  prefixes, and dispatches complete frames to `open()` internally.

---

## v1.2.0

### Added

- WASM SIMD acceleration for Serpent-256 CTR, Serpent-256 CBC-decrypt, and ChaCha20.
- 4-wide inter-block parallelism via WebAssembly v128 instructions.
- `hasSIMD()` utility: Detects WASM SIMD support once and caches the result.
- Dispatch is fully transparent: `SerpentCtr.encryptChunk`, `SerpentCbc.decrypt`, and
  `ChaCha20.encryptChunk` auto-select the SIMD path when available. No API change.
- New auto-generated source: `serpent_simd.ts`, `ctr_simd.ts`, `cbc_simd.ts`,
  `chacha20_simd_4x.ts`. Serpent SIMD regenerated via `scripts/generate_simd.ts`.
- New buffer region: `SIMD_WORK_BUFFER` at offset 131744 (80 bytes, 5 × v128).
- Benchmark results: ~2.5× on V8, ~2× on SpiderMonkey and JSC (Apple Silicon).

---

## v1.1.0

### Fixed

- **HMAC / HKDF:** Zero all intermediate key material after use (`buf`, `oldPrev`,
  final `T(N)`, and PRK) via `fill(0)` before returning. Previously these values
  lingered in WASM linear memory until the next operation overwrote them.

---

## v1.0.0

Initial public release. Combines both alpha and beta efforts.

Primitives: Serpent-256 (ECB / CTR / CBC), XChaCha20-Poly1305, SHA-256/384/512,
SHA3-224/256/384/512, SHAKE128/256, HMAC-SHA256/384/512, HKDF-SHA256/512,
Fortuna CSPRNG.

415 unit tests · 135 e2e tests across Chromium, Firefox, and WebKit.

---

## v0.2.0

- Unreleased

Pure WASM beta. AssemblyScript → WASM pipeline established. All primitives ported
to linear memory with static buffer layouts against their respective specs, then
validated aginst our alpha versions. Lean TypeScript API layer over WASM exports.

---

## v0.1.0

- Unreleased

Pure TypeScript alpha. Initial implementations of Serpent-256 and ChaCha20 used
as reference for later WASM ports and test vector derivation.
