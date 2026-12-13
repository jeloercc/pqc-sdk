/**
 * Key encapsulation algorithm (hybrid encryption). `x-wing` is the PQ/T
 * hybrid KEM (X25519 + ML-KEM-768, draft-connolly-cfrg-xwing-kem); its
 * envelope format (`pqcenc.v2`) is described in `docs/serialization-format.md`.
 *
 * All three FIPS 203 ML-KEM parameter sets are supported:
 * - `ml-kem-512`  — security category 1 (≈ AES-128)
 * - `ml-kem-768`  — security category 3 (≈ AES-192, recommended default)
 * - `ml-kem-1024` — security category 5 (≈ AES-256)
 */
export type KemAlgorithm = 'ml-kem-512' | 'ml-kem-768' | 'ml-kem-1024' | 'x-wing';

/**
 * Digital signature algorithm.
 *
 * - `ml-dsa-44`, `ml-dsa-65`, `ml-dsa-87` — FIPS 204 ML-DSA (lattice-based);
 *   `ml-dsa-65` is the recommended choice.
 * - `slh-dsa-sha2-128s` — FIPS 205 SLH-DSA (hash-based), opt-in only. Its
 *   security rests on SHA-256 alone, not on lattice assumptions; the cost is
 *   7856-byte signatures and signing that takes seconds in JavaScript.
 * - `mldsa65-ed25519` — hybrid of ML-DSA-65 and Ed25519 (RFC 10073); forging a
 *   signature on a new message needs both to be broken. Not strongly unforgeable
 *   (RFC 10073 §9.2.2). 3373-byte signatures. Not covered by FIPS 204.
 */
export type SignatureAlgorithm =
  'ml-dsa-44' | 'ml-dsa-65' | 'ml-dsa-87' | 'slh-dsa-sha2-128s' | 'mldsa65-ed25519';

/** Algorithms supported by the SDK. */
export type Algorithm = KemAlgorithm | SignatureAlgorithm;

/** Role of a key within its pair. */
export type KeyUse = 'public' | 'secret';

/** SDK key: raw bytes plus algorithm and use metadata. */
export interface PqcKey<A extends Algorithm = Algorithm, U extends KeyUse = KeyUse> {
  readonly algorithm: A;
  readonly use: U;
  readonly bytes: Uint8Array;
}

/** Public key, safe to share. */
export type PublicKey<A extends Algorithm = Algorithm> = PqcKey<A, 'public'>;

/** Secret key. Must never leave its owner's environment. */
export type SecretKey<A extends Algorithm = Algorithm> = PqcKey<A, 'secret'>;

/** Key pair produced by `pqc.keys.generate`. */
export interface KeyPair<A extends Algorithm = Algorithm> {
  readonly algorithm: A;
  readonly publicKey: PublicKey<A>;
  readonly secretKey: SecretKey<A>;
}

/** Signing/verification options (FIPS 204 §5.2, optional context string). */
export interface SignatureOptions {
  /** Context string of up to 255 bytes. Default: empty. */
  readonly context?: Uint8Array;
}
