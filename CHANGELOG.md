# Changelog

## 2.0.0

Version 2.0.0 keeps every secret value in native memory that is wiped before it is freed, using the Foreign Function & Memory API. Secrets no longer live in Java heap objects on the library's own code paths, so the garbage collector can no longer leave copies of them behind. See the "Secure Memory" section of the README for what this guarantees and what it does not.

The `byte[]`-based API from 1.x keeps working. A few behavior changes and removals are listed under [Migrating from 1.x](#migrating-from-1x).

### Requirements

- **JDK 25 or newer** is now required, to compile and to run. Version 1.1.x remains available for JDK 21.

### Added

- **Secure memory primitives** (`com.mimiclone.secure`):
  - `SecureArena`: an `Arena` (confined or shared) that zeroes every segment it allocated before freeing it.
  - `SecretSegment`: a single secret value in native memory, with idempotent, thread-safe `destroy()` and a `Cleaner` as a safety net.
  - `Workspace`: one wiped block of scratch memory per operation.
  - `Wipe`: zeroes segments and arrays.
- **`MemorySegment` API** alongside the existing `byte[]` methods:
  - `Key` gains `length()`, `copyTo(MemorySegment)`, `asReadOnlySegment()` and `isDestroyed()`, as default methods, so
    existing implementations keep working. The library's own secret keys implement them without making heap copies.
  - `CipherText` gains `length()`, `copyTo(MemorySegment)` and `asReadOnlySegment()`, also as default methods.
  - New factories:
    - `MLKEMEncapsulationKey.create(MemorySegment)`
    - `MLKEMDecapsulationKey.create(MemorySegment)` and `create(MemorySegment, SecureArena)`
    - `MLKEMSharedSecretKey.create(MemorySegment)` and `create(MemorySegment, SecureArena)`
    - `MLKEMCipherText.create(MemorySegment)`
    - `MLKEMKeyPair.fromSegments(MemorySegment, MemorySegment)`
- **try-with-resources:** `Key`, `KeyPair` and `Encapsulation` are `AutoCloseable`. `close()` destroys the key, both keys of the pair, or the shared secret.
- **Caller-managed arenas:** `FIPS203.generateKeyPair(SecureArena)`, `encapsulate(EncapsulationKey, SecureArena)` and `decapsulate(DecapsulationKey, CipherText, SecureArena)` place the returned secret key in the caller's arena, so closing the arena wipes and frees it.
- **Stored seeds:** `FIPS203.generateKeyPair(MemorySegment)` expands a stored 64-byte seed `d || z` (FIPS 203
  Section 7.1; the RFC 9935 "seed" form).
- **JCA:** the `KEM` returns `MLKEMSecretKey`, a `SecretKey` backed by native memory, with `copyTo`,
  `asReadOnlySegment` and `length` for heap-free use.
- **SHA3 and SHAKE:** the library now has its own SHA3-256, SHA3-512, SHAKE128 and SHAKE256, on a new `Sponge` interface (`com.mimiclone.fips203.sponge`, implemented by `sponge.keccak.KeccakSponge`). They are byte-oriented, keep their state in wiped native memory, and are tested against the NIST ACVP vectors. G and H no longer use the JDK's `MessageDigest`.

### Changed

- Decapsulation keys and shared secrets (`MLKEMDecapsulationKey`, `MLKEMSharedSecretKey`) and the JCA `MLKEMPrivateKey` hold their key material in native memory.
- Key generation, encapsulation and decapsulation run on a per-operation `Workspace`. This covers K-PKE, the NTT, the codec and sampling, which now work in place on native memory.
- The Keccak-f[1600] permutation runs its rounds on local variables and allocates nothing. The previous implementation allocated a temporary array at every step of every round.
- SampleNTT squeezes whole SHAKE128 blocks.

### Removed

- The `com.mimiclone.fips202` package. It was left over from an earlier stand-alone FIPS 202 library, and ML-KEM now uses the sponge above.
- `com.mimiclone.fips203.hash.XOFParameterSet`, and `CryptoUtils.bytesToLong`, `CryptoUtils.mod` and the `int[]` overloads of `CryptoUtils.zero`.
- The `int[]`/`byte[]` signatures of the internal component interfaces (`Codec`, `Transformer`, `Sampler`, `Hash`, `Encryptor`, `Decryptor`, `KeyPairGeneration`, `Encapsulator`, `InputValidator`). They now take `MemorySegment`s. These interfaces are internal building blocks rather than part of the `FIPS203` API.
- The `NOTICE` file (we have completely replaced the FIPS202 code with custom implementations of the algorithms tailored for FIPS203 usage).

### Migrating from 1.x

Code that uses `FIPS203`, the key, ciphertext and encapsulation types, and the JCA provider keeps compiling. Watch for these behavior changes:

- **Destroyed keys:** `getBytes()` and `copyTo()` on a destroyed `MLKEMDecapsulationKey` or `MLKEMSharedSecretKey` throw `FIPS203Exception`. Version 1.x returned an all-zero array. `FIPS203.decapsulate` and `checkDecapsulationKey` with a destroyed key throw `DecapsulationException` and `KeyPairCheckException`.
- **`MLKEMSharedSecretKey.create(byte[])`** copies its argument. Version 1.x kept a reference to the caller's array.
- **Null arguments** to the `MLKEM*` factories throw `FIPS203Exception` instead of `NullPointerException`.
- **The JCA `KEM`** returns `MLKEMSecretKey` instead of `SecretKeySpec`. It behaves the same through the `SecretKey` interface and deserializes as a `SecretKeySpec`.
- **`MLKEMDecapsulationKey` and `MLKEMSharedSecretKey` are `final`.** Their constructors were already private.
- **IDE warnings:** because `Key`, `KeyPair` and `Encapsulation` are now `AutoCloseable`, IDEs may suggest try-with-resources where these objects are created.
- **Internal classes:** code that used the internal component interfaces directly needs to move to their `MemorySegment` signatures, or to `FIPS203`.

### Performance

ML-KEM operations run at roughly the speed of 1.1.0, within the run-to-run variation of the measurements. The new Keccak implementation is faster, which offsets the bounds checks that native memory access adds.
