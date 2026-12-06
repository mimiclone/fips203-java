# fips203-java
Java-based implementation of the final NIST FIPS-203 Standard (Module-Lattice Key Encapsulation Mechanism)
which was released on August 13, 2024 https://csrc.nist.gov/pubs/fips/203/final

## WARNING: This implementation has not been certified by any NIST-certified testing lab.
While this implementation conforms with the algorithm specifications and passes tests with NIST-provided test vectors,
it has not been certified by any NIST certified testing lab and should not be used in production systems or by government
agencies that have a legal requirement to comply with the standard.

Code is provided under the MIT License and is made available *as is*, without any warranty express or implied.

## Motivation
We wanted our apps to have the highest level of end-to-end messaging encryption, and at the time this was first published, there weren't any other Java libraries that implemented the new key exchange mechanism from the final standard.

** Please note that as of JDK 24, an ML-KEM security provider is available directly from the JDK **

We have made it available for others who may be in the same boat, or are just interested in learning about lattice encryption.  The code is heavy on explanatory comments that were written while parsing through the details of the standard.

## Usage

The ML-KEM (Module Lattice Key Encapsulation Mechanism) is meant to replace existing DHKEM (Diffie-Hellman Key Exchange Mechanism) to ensure that this exchange is resistant to attacks from quantum computers.  At some point, the major providers of
internet security will implement this mechanism at the transport-level, making all internet traffic secure by default.
However, we expect this to take a while, so in the meantime libraries like this one can be used at the application level
to provide the same level of security.

The fundamental idea is that two parties (by convention referred to as Alice and Bob) want to exchange data securely.
Symmetric Ciphers (such as AES-256) are much faster than Asymmetric Ciphers (those with a private and public keypair), 
but require that both parties have a shared secret key.  ML-KEM provides a way for Alice and Bob to use asymmetric key
pair to securely exchange a shared key for a strong Symmetric Cipher.  Effectively, we are using slow asymmetric encryption
to bootstrap fast symmetric encryption between two parties.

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

## Using ML-KEM Through the JCA

The library also includes a standard JCA security provider (`MimicloneSecurityProvider`, named `"Mimiclone"`) offering
`KeyPairGenerator`, `KEM` and `KeyFactory` services for ML-KEM. It works on JDK 21 and later. The services are registered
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
above. `MLKEMPrivateKey.destroy()` zeroes the key material, after which the key can no longer be used.

# NOTES

This implementation also includes a partial implementation of the FIPS 202 specification,
specifically the SHAKE128 and SHAKE256 XOF (eXtended Output Functions).  The FIPS 202 standard defined
the SHA3 family of six functions, which includes four standard hashes (SHA3-224, SHA3-256, SHA3-384 and SHA3-512) and
two extendable-output-functions(XOFs) called SHAKE128 and SHAKE256.  For some reason, nearly every security provider that
implemented FIPS 202 exposed the four standard hashes, but did not expose the XOF functions.  From digging in comments
in the JDK source this appears to have been an issue of a mismatch between the way the Java Security MessageDigest
was designed and the way these XOFs were supposed to work.

To make this implementation work without having to register the module as a JCA Security Provider
and abuse a stream cipher as if it were an XOF, we have simply implemented the two algorithms we
need in the manner required by FIPS 203.  We have very intentionally *not* implemented these
algorithms in compliance with the FIPS 202 standard, which requires they operate on bit strings
instead of bytes because the standard is over a decade old and needed to be compatible with
a lot of other schemes.  FIPS 203, however, makes use of these functions *as if* they only
operate on byte arrays, and in fact *requires* the use of an XOF wrapper to hide the fact
that SHAKE128 and SHAKE256 operate on bit strings.  So for our purposes, we have simply cut
out all the shenanigans and implemented SHAKE128 and SHAKE256 to operate directly on bytes.
This makes the implementation significantly cleaner, simpler and easier to understand, but
also guarantees that this code cannot be certified to adhere to the standard in its current form.

Also, please note that until very recently, the JDK did not support direct control of memory in such a way that
secure erasure can actually be performed.  There is now (starting with JDK 25) an FFM module in an LTS release that can be used to guarantee memory is securely erased, but it is not currently used by this implementation.  Be aware that passing around raw `byte[]` strings (while still a common practice in Java applications), means that the garbage collector can retain copies of secret key material even if you call `destroy()` or overwrite arrays.  We will at some point update this library to use the recent FFM module, but that will set a requirement of JDK 25 to compile the library.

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
