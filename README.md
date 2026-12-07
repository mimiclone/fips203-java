# fips203-java
Java-based implementation of the final NIST FIPS-203 Standard (Module-Lattice Key Encapsulation Mechanism) which was released on August 13, 2024 https://csrc.nist.gov/pubs/fips/203/final

## WARNING: This implementation has not been certified by any NIST-certified testing lab.
While this implementation conforms with the algorithm specifications and passes tests with NIST-provided test vectors, it has not been certified by any NIST-certified testing lab and should not be used in production systems or by government agencies that have a *legal requirement to comply with the NIST FIPS203 standard*.

Code is provided under the MIT License and is made available *as is*, without any warranty express or implied.

## Requirements
Version 2.0.0 and later require **JDK 25 or newer**. Version 1.1.x remains available for JDK 21.

## Motivation
We wanted our apps to have the highest level of end-to-end messaging encryption, and at the time this was first published, there weren't any other Java libraries that implemented the new key exchange mechanism from the final standard.

** Please note that as of JDK 24, an ML-KEM security provider is available directly from the JDK **

We have made it available for others who may be in the same boat, or are just interested in learning about lattice encryption.  The code is heavy on explanatory comments that were written while parsing through the details of the standard.

## Usage

The ML-KEM (Module Lattice Key Encapsulation Mechanism) is meant to replace existing DHKEM (Diffie-Hellman Key Exchange Mechanism) to ensure that this exchange is resistant to attacks from quantum computers.  At some point, the major providers of internet security will implement this mechanism at the transport-level, making all internet traffic secure by default. However, we expect this to take a while, so in the meantime libraries like this one can be used at the application level to provide the same level of security.

The fundamental idea is that two parties (by convention referred to as Alice and Bob) want to exchange data securely.
Symmetric Ciphers (such as AES-256) are much faster than Asymmetric Ciphers (those with a private and public keypair), 
but require that both parties have a shared secret key.  ML-KEM provides a way for Alice and Bob to use an asymmetric key
pair to securely exchange a shared key for a strong Symmetric Cipher.  Effectively, we are using slow asymmetric encryption
to bootstrap fast symmetric encryption between two parties.  In the case of ML-KEM, the "public key" is called an
Encapsulation Key, and the "private key" is called a Decapsulation Key.

It works like this:
1. Alice indicates to Bob through some insecure mechanism (a Slack message, a phone call, etc.) that she would like to exchange messages securely
2. Bob generates a KeyPair (in this case an EncapsulationKey and a DecapsulationKey).  He keeps the DecapsulationKey private, and shares the EncapsulationKey with Alice over an insecure channel.
3. Alice uses Bob's EncapsulationKey to encapsulate a SharedSecretKey into a CipherText.  She keeps the SharedSecretKey private and sends Bob back the CipherText.
4. Bob uses the CipherText and his private DecapsulationKey to derive the same SharedSecretKey that Alice already has.
5. Bob and Alice can then use a standard Cipher (i.e. AES-256) to communicate quickly over a network.

### Getting an Instance
You'll need to choose a parameter set (ML_KEM_512, ML_KEM_768, ML_KEM_1024), which is the
only initialization parameter needed.

```java
    import com.mimiclone.fips203.FIPS203;
    import com.mimiclone.fips203.MimicloneFIPS203;
    import com.mimiclone.fips203.ParameterSet;
    
    // For ML_KEM_512
    FIPS203 fips203 = MimicloneFIPS203.create(ParameterSet.ML_KEM_512);

    // For ML_KEM_768
    FIPS203 fips203 = MimicloneFIPS203.create(ParameterSet.ML_KEM_768);
    
    // For ML_KEM_1024
    FIPS203 fips203 = MimicloneFIPS203.create(ParameterSet.ML_KEM_1024);
```

### Key Pair Generation
Simply call the generateKeyPair() method from the interface.

```java
    import com.mimiclone.fips203.key.KeyPair;
    
    KeyPair keyPair = fips203.generateKeyPair();
```

### Encapsulation
Call the `encapsulate()` method from the interface and pass it the encapsulation key.  The resulting
`Encapsulation` object contains both a `SharedSecretKey` and a `CipherText`.  The `SharedSecretKey` is a 32-byte
value that should be kept safe on the platform and can be used with any 256-bit cipher such as AES-256.
The `CipherText` is an encrypted value that can be shared across the network and will allow someone with
a matching `DecapsulationKey` to derive the same shared secret.

```java
    import com.mimiclone.fips203.encaps.Encapsulation;
    import com.mimiclone.fips203.message.CipherText;
    import com.mimiclone.fips203.key.SharedSecretKey;
    
    // Encapsulate
    Encapsulation encapsulation = fips203.encapsulate(keyPair.getEncapsulationKey());
    
    // Extract components
    CipherText cipherText = encapsulation.getCipherText();
    SharedSecretKey sharedSecretKey = encapsulation.getSharedSecretKey();

    // Retrieve a copy of the raw byte[] arrays
    byte[] rawCipherText = cipherText.getBytes();
    byte[] rawSharedSecretKey = sharedSecretKey.getBytes();
    
    // TODO: Your code to store the shared secret and send the cipherText over the wire
    
    // Destroy the in-memory shared secret key
    // NOTE: If you made a copy of the raw bytes of the key with `getBytes()`, this will not remove the copy
    sharedSecretKey.destroy();
    
```

`getBytes()` copies the key onto the Java heap, where the garbage collector may leave further copies behind. To use
the shared secret without ever putting it on the heap, see [Secure Memory](#secure-memory) below.

### Decapsulation
Call the `decapsulate()` method from the interface and pass in a DecapsulationKey and CipherText.  The DecapsulationKey
must match the EncapsulationKey that was used to generate the CipherText.  In almost all cases this CipherText will
be received over a network as raw bytes and will need to be wrapped in an MLKEMCipherText instance before use.

```java
    import com.mimiclone.fips203.key.DecapsulationKey;
    import com.mimiclone.fips203.key.SharedSecretKey;
    import com.mimiclone.fips203.message.CipherText;
    import com.mimiclone.fips203.message.mlkem.MLKEMCipherText;
    
    // TODO: Your code to receive the cipherText bytes from a client on the network.
    
    // Wrap the raw bytes in a `CypherText` object
    CipherText cipherText = MLKEMCipherText.create(rawCipherTextBytes);
    
    // Recover the SharedSecretKey from the CipherText using the matching DecapsulationKey
    SharedSecretKey sharedSecretKey = fips203.decapsulate(keyPair.getDecapsulationKey(), cipherText);
    
    // Retrieve a copy of the raw byte[] array
    byte[] rawSharedSecretKey = sharedSecretKey.getBytes();
    
    // Destroy the original wrapped key
    sharedSecretKey.destroy();
    
    // TODO: Your code to encrypt or decrypt something with the key (using AES-256 or compatible symmetric cypher)
    
```

As with encapsulation, [Secure Memory](#secure-memory) shows how to do this without a heap copy of the key.

### Key Checks
If you are receiving an `EncapsulationKey` or `DecapsulationKey` from an external source, you can create these objects
from a `byte[]` array and run them through the keypair checks.

```java

    // TODO: Receive rawEncapsKeyBytes and/or rawDecapsKeyBytes
    
    // Create the `EncapsulationKey` from bytes
    EncapsulationKey encapsulationKey = MLKEMEncapsulationKey.create(rawEncapsKeyBytes);

    // Perform a key check
    try {
        fips203.checkEncapsulationKey(encapsulationKey);
    } catch (KeyPairCheckException e) {
        // TODO: Handle an encapsulation key check failure
    }
    
    // Create the `DecapsulationKey` from bytes
    DecapsulationKey decapsulationKey = MLKEMDecapsulationKey.create(rawDecapsKeyBytes);
    
    // Perform a key check
    try {
        fips203.checkDecapsulationKey(decapsulationKey);
    } catch (KeyPairCheckException e) {
        // TODO: Handle a decapsulation key check failure
    }
    
    // NOTE: If you have both keys, you can also wrap a `KeyPair` and perform a pairwise check

    // Create the `KeyPair` from bytes
    KeyPair keyPair = MLKEMKeyPair.fromBytes(rawEncapsKeyBytes, rawDecapsKeyBytes);
    
    // Perform the key check
    // NOTE: This will perform the same checks as `checkEncapsulationKey()` and `checkDecapsulationKey()` as well as
    //       perform a pairwise check to ensure the two keys match.
    try {
        fips203.checkKeyPair(keyPair);
    } catch (KeyPairCheckException e) {
        // TODO: Handle a keypair check failure
    }

```

Note that `encapsulate()` and `decapsulate()` always run the FIPS 203 Section 7.2 / 7.3 input checks themselves and throw
`EncapsulationException` / `DecapsulationException` if they fail, so explicit key checks are only needed when you want to
validate a key before using it.

## Secure Memory

Starting with version 2.0.0, the library keeps every secret value in native memory (allocated with the Java 25
Foreign Function & Memory API) that it overwrites with zeros before freeing. Secrets never live in ordinary Java
objects, so the garbage collector can never move them and leave stale copies behind. Wiping a `byte[]`, by contrast,
only clears its current location: the collector may already have copied it elsewhere in the heap.

This covers decapsulation keys, shared secrets, the key generation seed and every intermediate value of key generation,
encapsulation and decapsulation (including the Keccak sponge state). Each operation keeps its intermediates in a single
native workspace that is wiped and freed before the operation returns, whether it succeeds or throws.

What this does and does not guarantee:

| Guaranteed | Not guaranteed (outside what a Java library can control) |
|---|---|
| Secrets are never stored in Java heap objects on the library's own code paths | Values briefly held in CPU registers and in stack slots used by JIT-compiled code |
| Secret memory is zeroed before it is freed, on every path, including exceptions | The internal state of `SecureRandom`, and the short-lived array it must fill (which the library wipes at once) |
| Using a key after `destroy()` throws an exception; it never reads freed memory | Swapping to disk and core dumps |
| No restricted FFM methods are used, so no `--enable-native-access` flag is needed | Copies you make yourself with `getBytes()` or `getEncoded()` |

The test suite checks the first row end to end: it runs every operation with known secrets, takes a heap dump that
includes unreachable objects, and confirms none of the secrets appear in it.

### Using secrets without heap copies

Everything in the [Usage](#usage) section still works. These additions let you keep secrets off the heap in your own
code too:

```java
    import com.mimiclone.fips203.message.mlkem.MLKEMCipherText;
    import java.lang.foreign.Arena;
    import java.lang.foreign.MemorySegment;

    // Keys, key pairs and encapsulations are AutoCloseable: close() destroys the secret
    try (KeyPair keyPair = fips203.generateKeyPair();
         Encapsulation encapsulation = fips203.encapsulate(keyPair.getEncapsulationKey());
         SharedSecretKey sharedSecretKey = fips203.decapsulate(keyPair.getDecapsulationKey(),
                                                               encapsulation.getCipherText())) {

        // Read the key in place (no copy). The view stops working when the key is destroyed.
        MemorySegment view = sharedSecretKey.asReadOnlySegment();

        // Or copy it into memory you control (also no heap copy)
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment copy = arena.allocate(sharedSecretKey.length());
            sharedSecretKey.copyTo(copy);
            // ...
        }
    }

    // Keys and ciphertexts can be created from segments as well as byte arrays
    CipherText cipherText = MLKEMCipherText.create(cipherTextSegment);
    KeyPair imported = MLKEMKeyPair.fromSegments(encapsKeySegment, decapsKeySegment);
```

### Keeping secrets in your own arena

`SecureArena` (in `com.mimiclone.secure`) is an `Arena` that wipes everything it allocated before freeing it. The
`FIPS203` methods that take one place the secret key they return in that arena, so closing the arena wipes and frees
it:

```java
    import com.mimiclone.secure.SecureArena;

    try (SecureArena arena = SecureArena.ofConfined()) {
        SharedSecretKey sharedSecretKey = fips203.decapsulate(decapsulationKey, cipherText, arena);
        // ... use sharedSecretKey ...
    }   // wiped and freed here

    // Also: fips203.generateKeyPair(arena) and fips203.encapsulate(encapsulationKey, arena)
```

With a confined arena, the key can only be used from the arena's thread. Use `SecureArena.ofShared()` for keys that
several threads use.

### Stored seeds

FIPS 203 Section 7.1 allows a key pair to be stored as its 64-byte seed `d || z` and expanded again when needed (the
same "seed" form RFC 9935 uses for private keys). `fips203.generateKeyPair(seedSegment)` performs that expansion. The
seed is as sensitive as the decapsulation key.

### Behaviour changes in 2.0.0

- `getBytes()` (and `copyTo()`) on a destroyed decapsulation key or shared secret throws `FIPS203Exception`. Version
  1.x returned an all-zero array. Decapsulating with, or checking, a destroyed key now fails with the operation's
  exception.
- `MLKEMSharedSecretKey.create(byte[])` copies the array (1.x kept a reference to it).
- The JCA `KEM` returns `MLKEMSecretKey` (backed by native memory) instead of `SecretKeySpec`.

See [CHANGELOG.md](CHANGELOG.md) for the full list, including removed internal packages.

## Using ML-KEM Through the JCA

The library also includes a standard JCA security provider (`MimicloneSecurityProvider`, named `"Mimiclone"`) offering
`KeyPairGenerator`, `KEM` and `KeyFactory` services for ML-KEM. It works on JDK 25 and later. The services are registered
under the same names as the JDK's own ML-KEM implementation: `ML-KEM` (defaulting to ML-KEM-768), `ML-KEM-512`,
`ML-KEM-768` and `ML-KEM-1024`, plus each parameter set's object identifier. Keys and ciphertexts are fully
interchangeable with the JDK's built-in ML-KEM (`SunJCE`) and any other RFC 9935 implementation.

```java
    import com.mimiclone.fips203.provider.MimicloneSecurityProvider;
    import javax.crypto.KEM;
    import javax.crypto.SecretKey;
    import java.security.KeyPair;
    import java.security.KeyPairGenerator;
    import java.security.Security;

    // Register the provider once (equivalent to Security.addProvider(new MimicloneSecurityProvider()))
    MimicloneSecurityProvider.install();

    // Bob generates a key pair and publishes keyPair.getPublic().getEncoded() (X.509)
    KeyPair keyPair = KeyPairGenerator.getInstance("ML-KEM-768", "Mimiclone").generateKeyPair();

    // Alice encapsulates a shared secret to Bob's public key
    KEM kem = KEM.getInstance("ML-KEM", "Mimiclone");
    KEM.Encapsulated encapsulated = kem.newEncapsulator(keyPair.getPublic()).encapsulate(0, 32, "AES");
    SecretKey aliceKey = encapsulated.key();
    byte[] cipherText = encapsulated.encapsulation();   // send to Bob

    // Bob decapsulates the same shared secret
    SecretKey bobKey = kem.newDecapsulator(keyPair.getPrivate()).decapsulate(cipherText, 0, 32, "AES");
```

Key encodings follow RFC 9935. `PublicKey.getEncoded()` returns an X.509 SubjectPublicKeyInfo, and
`PrivateKey.getEncoded()` returns PKCS #8. Private keys from the `KeyPairGenerator` keep their 64-byte seed and are
written in the compact `seed` form (the JDK 25 default). Keys imported only in expanded form are written in the
`expandedKey` form. The `KeyFactory` reads all three RFC 9935 private key forms (`seed`, `expandedKey`, `both`), and
also accepts raw key bytes through `MLKEMRawKeySpec`:

```java
    import com.mimiclone.fips203.ParameterSet;
    import com.mimiclone.fips203.key.provider.MLKEMRawKeySpec;
    import java.security.KeyFactory;
    import java.security.PrivateKey;
    import java.security.PublicKey;
    import java.security.spec.PKCS8EncodedKeySpec;
    import java.security.spec.X509EncodedKeySpec;

    KeyFactory keyFactory = KeyFactory.getInstance("ML-KEM", "Mimiclone");
    PublicKey publicKey = keyFactory.generatePublic(new X509EncodedKeySpec(x509Bytes));
    PrivateKey privateKey = keyFactory.generatePrivate(new PKCS8EncodedKeySpec(pkcs8Bytes));

    // Raw FIPS 203 bytes: ek for public keys; the 64-byte seed or the expanded dk for private keys
    PublicKey fromRaw = keyFactory.generatePublic(new MLKEMRawKeySpec(rawEncapsKeyBytes, ParameterSet.ML_KEM_768));
```

Every imported key is validated: the Section 7.2 checks for public keys, the Section 7.3 checks for expanded private keys,
and seed/expanded-key consistency for the `both` form. The JCA key classes (`MLKEMPublicKey`, `MLKEMPrivateKey`) also
implement this library's `EncapsulationKey` / `DecapsulationKey`, so they can be passed straight to the `FIPS203` API
above.

`MLKEMPrivateKey` keeps its key material in wiped native memory, like the rest of the library; `destroy()` wipes and
frees it, after which the key can no longer be used. The `KEM` returns its secret keys as `MLKEMSecretKey`, which is
also backed by native memory. The JCA's own API requires byte arrays in a few places: `getEncoded()` on keys,
`KeySpec`s, and the raw key bytes in `MLKEMRawKeySpec`. Ciphers call `getEncoded()` when they are initialised, so pass a
`KEM` key straight to `Cipher.init` and destroy it once the cipher is set up.

# NOTES

This implementation includes its own implementation of the four FIPS 202 functions that FIPS 203 uses:
SHA3-256 (the hash function H), SHA3-512 (G), SHAKE256 (J and PRF) and SHAKE128 (the XOF used to sample the matrix).
They are built on a `Sponge` interface (`com.mimiclone.fips203.sponge`), implemented by `KeccakSponge`
(`com.mimiclone.fips203.sponge.keccak`), and exist only to support ML-KEM; they are not intended as a
general-purpose FIPS 202 library. (Versions 1.x shipped a separate, larger `com.mimiclone.fips202` package.
It was removed in 2.0.0.)

There are two reasons for not using the JDK's built-in SHA3. First, the JDK does not expose SHAKE128 or SHAKE256
through a public API. Second, several of ML-KEM's hash inputs are secret (for example the seed d and the message m),
and a `MessageDigest` keeps its internal state where this library cannot wipe it. With its own implementation, the
library controls every copy of the sponge state. The state is kept in native memory (never on the Java heap, where
the garbage collector could copy it) and is wiped as soon as each hash is finished.

These functions are intentionally byte-oriented. FIPS 202 defines SHA3 and SHAKE over bit strings, but FIPS 203
only ever applies them to whole bytes, so this implementation works directly on bytes, with the domain-separation
bits and padding folded into a single padding byte. That keeps the code small and easy to follow. It is tested
against the byte-aligned NIST ACVP SHA3-256, SHA3-512, SHAKE128 and SHAKE256 vectors (including the Monte Carlo
tests) and against the JDK's own SHA3 implementation. As with the rest of this library, it has not been through
formal certification.

Until JDK 22, the JDK did not offer the direct control of memory that secure erasure needs. Passing secrets around
in `byte[]` arrays (still common practice in Java) means the garbage collector can keep copies of key material even
after you call `destroy()` or overwrite the arrays. Version 2.0.0 of this library uses the Foreign Function & Memory
API, final since JDK 22 and part of the JDK 25 LTS release, to keep secrets in native memory that is wiped before it is
freed; see [Secure Memory](#secure-memory). That is why version 2.0.0 requires JDK 25.

# Resources

PQC (Post-Quantum Cryptography) is a complex topic.  Part of our reasoning for making this repository public is to help
others who may be muddling through all these new standards and requirements.  It is common practice for security libraries
to be published without explanatory comments and with most or all of the source history removed.  We have chosen explicitly
to leave these in to try and be helpful to others.  Still, you will likely need to read through several implementations
and a number of documents to fully grasp what is happening under the hood here.  Some of the resources we found helpful
are linked below.

1. The [FIPS 203 Final Standard] https://csrc.nist.gov/pubs/fips/203/final published on August 13, 2024
2. The [FIPS 202 Final Standard] https://csrc.nist.gov/pubs/fips/202/final published August 2015
3. The [ACVP-Server Repository] https://github.com/usnistgov/ACVP-Server is where all the "golden reference" implementations of the specs are kept.  This is also where we got our test vectors, and the project is used to produce new test vectors for certification of implementations.  This repository is an absolute gold-mine, although sadly the reference implementations are written in C# and run on the .NET platform, so frequently the algorithms don't follow step-by-step those outlined in the standards to get around some of the foibles of that platform.
3. The [PQC Forum Mailing List] https://groups.google.com/a/list.nist.gov/g/pqc-forum which is where people working on FIPS 203 and related standards tend to exchange ideas.
4. [JOSE] https://jose.readthedocs.io/en/latest/ is a related standard that is currently incorporating PQC.
5. [COSE] https://www.w3.org/TR/vc-jose-cose/ is a related standard that is currently incorporating PQC.
