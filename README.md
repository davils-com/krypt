# krypt

krypt is the cryptography and security library of Davils for Kotlin on the JVM, on WebAssembly (`wasmJs`) and on
Kotlin/Native: secrets that wipe themselves, a crypto policy with profiles for modern, compatible, CNSA 2.0 and FIPS
use, and every modern primitive over JCA on the JVM, WebCrypto in the browser and in Node.js, and OpenSSL 3 on
Kotlin/Native. It never touches the file system or the network, reports through events on
[konfetti](https://github.com/davils-com/konfetti) topics, meters in [kollect](https://github.com/davils-com/kollect),
a logger of [kore-kheck](https://github.com/davils-com/kore) and an audit sink of the application, and is built on
[Kore](https://github.com/davils-com/kore) for use in enterprise and critical infrastructure. It is published under the
[Apache License 2.0](LICENSE).

| Module | Artifact | What it holds |
|---|---|---|
| `krypt-core` | `com.davils:krypt-core` | Secrets, constant-time comparison, strict hex and Base64, randomness, the algorithm catalogue, the crypto policy, byte streams and the audit trail |
| `krypt-asn1` | `com.davils:krypt-asn1` | The strict DER reader and writer, object identifiers, times and PEM |
| `krypt-primitive` | `com.davils:krypt-primitive` | Keys, digests, MACs, HKDF and PBKDF2, AEADs, key wraps, RSA-OAEP, signatures, key agreement, ML-KEM, HPKE, password hashing and the check of bcrypt, scrypt, Argon2 and PBKDF2 hashes imported from other systems |
| `krypt-keyset` | `com.davils:krypt-keyset` | Key sets with rotation and a lifecycle, envelope encryption, key management services and a vault of encrypted key sets |
| `krypt-stream` | `com.davils:krypt-stream` | The `KRYPT/1` container for bulk data with random access, several recipients and key commitment, and signed manifests |
| `krypt-storage` | `com.davils:krypt-storage` | The encrypted blob store, field encryption, blind indexes and per-subject keys for shredding by crypto |
| `krypt-x509` | `com.davils:krypt-x509` | Certificates, names, extensions, requests, revocation lists, path validation, service identity and pins |
| `krypt-keystore` | `com.davils:krypt-keystore` | PKCS #12, PEM bundles, identities and the loading of material through sources of the application |
| `krypt-ocsp` | `com.davils:krypt-ocsp` | OCSP requests, responses, verification, a revocation checker and a responder |
| `krypt-ct` | `com.davils:krypt-ct` | Signed certificate timestamps, log lists and a CT policy |
| `krypt-authority` | `com.davils:krypt-authority` | A certificate authority with profiles, an issuance policy, revocation lists and OCSP status |
| `krypt-jose` | `com.davils:krypt-jose` | JSON Web Keys, signatures, encryption and tokens over a strict JSON parser, validated by RFC 8725 |
| `krypt-cose` | `com.davils:krypt-cose` | Deterministic CBOR, COSE signatures, MACs and encryption, COSE keys and CBOR Web Tokens |
| `krypt-cms` | `com.davils:krypt-cms` | CMS signed, enveloped and authenticated-enveloped data and RFC 3161 time stamps with a time-stamping authority |
| `krypt-spiffe` | `com.davils:krypt-spiffe` | SPIFFE ids, X.509-SVID and JWT-SVID validation, JWT-SVID signing, trust bundles, federation and sources of SVIDs and bundles |
| `krypt-acme` | `com.davils:krypt-acme` | The ACME client logic over a transport of the application: accounts, orders, challenges, revocation and renewal information |
| `krypt-tls` | `com.davils:krypt-tls` | TLS over JSSE for the JVM only: configured contexts and engines, rotating key and trust managers, revocation, CT, mutual TLS and hot reload |
| `krypt-testing` | `com.davils:krypt-testing` | Deterministic and replayed randomness, audit logs, test environments and an in-memory ACME server |
| `krypt-bom` | `com.davils:krypt-bom` | The bill of materials of every module |

krypt is a Kotlin Multiplatform library for `jvm`, `wasmJs`, `linuxX64`, `macosArm64` and `mingwX64`, written for
Kotlin 2.5 or newer; `krypt-tls` is for the JVM only. On the JVM it requires JDK 25 and uses its providers, or one the
application chooses, such as a FIPS provider or PKCS #11 for an HSM; krypt itself depends on no cryptography library.
Every module is a named Java module, such as `com.davils.krypt.primitive`. On Wasm it is tested under Node.js.

On Kotlin/Native, `krypt-primitive` runs on `libcrypto` of OpenSSL 3, linked dynamically: the system's on Linux,
that of Homebrew (`openssl@3`) on macOS and that of MSYS2 (`mingw-w64-x86_64-openssl`) on Windows. It refuses a
`libcrypto` older than 3.0, and ML-DSA and ML-KEM need OpenSSL 3.5 or newer; an algorithm the library cannot run is
refused with `UnsupportedAlgorithmException`, never replaced by a weaker one. The headers it binds are those of OpenSSL
3.5, vendored and pinned by their digests.

## Installation

krypt is published to the Davils repository, not to Maven Central. Declare it for the `com.davils` group only:

```kotlin
// settings.gradle.kts
dependencyResolutionManagement {
    repositories {
        exclusiveContent {
            forRepository { maven("https://repo.davils.com/releases") }
            filter { includeGroupAndSubgroups("com.davils") }
        }
        mavenCentral()
    }
}
```

```kotlin
// build.gradle.kts
dependencies {
    implementation(platform("com.davils:krypt-bom:2.1.1"))
    implementation("com.davils:krypt-primitive")
    testImplementation("com.davils:krypt-testing")
}
```

A Maven build names the JVM artifacts directly, such as `com.davils:krypt-primitive-jvm`, and takes their version from the
bill of materials. `krypt-tls` is a library for the JVM only and has no suffix:

```xml
<dependencyManagement>
    <dependencies>
        <dependency>
            <groupId>com.davils</groupId>
            <artifactId>krypt-bom</artifactId>
            <version>2.1.1</version>
            <type>pom</type>
            <scope>import</scope>
        </dependency>
    </dependencies>
</dependencyManagement>

<dependencies>
    <dependency>
        <groupId>com.davils</groupId>
        <artifactId>krypt-primitive-jvm</artifactId>
    </dependency>
    <dependency>
        <groupId>com.davils</groupId>
        <artifactId>krypt-tls</artifactId>
    </dependency>
</dependencies>
```

## A short tour

```kotlin
val crypto = Crypto(environment {
    policy = CryptoPolicy.Modern
    events(bus)
    meters(meterRegistry)
    audit(auditSink)
})

val key = crypto.keys.generateSecret()
val box = crypto.aead.seal(key, plaintext, associatedData = recordId)
val opened = crypto.aead.open(key, box, associatedData = recordId) ?: error("tampered")

val signing = crypto.keys.generate(KeyType.Ed25519)
val signature = crypto.signatures.sign(signing.privateKey, document)
crypto.signatures.verify(signing.publicKey, document, signature) // Verification.Valid

val recipient = crypto.keys.generate(KeyType.X25519)
val sealed = crypto.hpke.seal(HpkeSuite.X25519Aes256Gcm, recipient.publicKey, message)

val stored = crypto.passwords.hash(SecretText.of(password))
```

Accounts of another system are imported with the hashes it made. `ForeignPasswordVerifier` checks bcrypt, scrypt,
Argon2 and PBKDF2 of passlib, Django and Ory Kratos, refuses a bad row at once with `inspect`, and never creates such a
hash: the first successful login replaces it.

```kotlin
val foreign = ForeignPasswordVerifier(crypto)
val login = SecretText.of(password)
if (foreign.verify(login, imported).getOrNull()?.isValid == true) {
    val replacement = crypto.passwords.hash(login)
}
```

Whole applications keep their data encrypted with the higher modules: a key set rotates without re-encrypting, a
container of `KRYPT/1` holds data of any size for several recipients and is read at any offset, and an encrypted blob
store keeps files in storage it does not trust:

```kotlin
val keysets = Keysets(crypto)
val vault = KeysetVault(keysets, repository, kms)
val dataKeys = vault.create("files", KeyPurpose.Aead()).getOrNull() ?: error("no data keys")
val names = vault.create("file-names", KeyPurpose.Mac()).getOrNull() ?: error("no name keys")

val blobs = EncryptedBlobStore(Containers(crypto), blobStore, keysets.aead(dataKeys), keysets.mac(names), ledger)
blobs.put("invoices/2026/42.pdf", source, contentType = "application/pdf")
val stored = blobs.open("invoices/2026/42.pdf").getOrNull() ?: error("unreadable")
val page = stored.reader.read(offset = 4_096, length = 4_096)
stored.close()
```

The PKI modules run an authority whose key stays behind a signer, validate paths by RFC 5280 with revocation by CRL
or OCSP, and load identities from PKCS #12 or PEM through a source the application implements:

```kotlin
val rootName = distinguishedName { commonName("Example Root") }
val root = CertificateAuthority.createRoot(crypto, rootSigner, rootName, validity = 3_650.days)
val authority = CertificateAuthority(crypto, root, rootSigner, repository, issuancePolicy {
    dnsDomains("example.com")
    crlUrls("http://crl.example.com/root.crl")
})
val server = crypto.keys.generate(KeyType.P256)
val certificate = authority.issue(
    IssuanceRequest(
        subject = distinguishedName { commonName("api.example.com") },
        publicKey = server.publicKey,
        profile = CertificateProfile.TlsServer,
        names = listOf(GeneralName.Dns("api.example.com")),
    ),
).getOrNull() ?: error("refused")

val validator = PathValidator(crypto, listOf(TrustAnchor.of(root)), OcspRevocationChecker(Ocsp(crypto), responses))
val validation = validator.validate(certificate, parameters = ValidationParameters(purpose = KeyPurposes.ServerAuth))
val identity = MaterialLoader(crypto, secrets).identity(IdentitySpec.KeyStore(MaterialRef("server.p12"), password))
```

Every operation is `suspend`, because WebCrypto answers asynchronously; on the JVM it runs on the caller's thread.
Every operation asks the policy first and throws `PolicyViolationException` for a forbidden algorithm. A failure that
depends on the data, such as a wrong tag, a wrong password or a malformed key, is a value: `null`, a `Verification` or
an `Outcome` with a sealed failure, never an exception with details an attacker could use.

`environment { logger = engine.logger("krypt") }` hands krypt a logger of kore-kheck; it writes the backend it runs
on, the algorithms the platform lacks, refusals of the policy, the rotation of key sets with their algorithm, the
lifecycle of ACME orders and the certificates they issue, failed challenges and rate limits, the identities a TLS
context puts in place and the peers it refuses, the SPIFFE bundles a source accepts and the SVIDs and bundles it
refuses, and the failures and retries of the transports of the application, never a key, a plaintext, a password, a
token or the message of a failure. Refusals a peer can provoke are written at most once a minute per failure.
Without it krypt writes nothing. [SECURITY.md](SECURITY.md#what-krypt-logs-and-what-it-never-logs) lists every
record.

## Post-quantum

RSA, ECDSA, EdDSA, ECDH and X25519 would fall to a cryptographically relevant quantum computer. None exists, but a
ciphertext recorded today can be decrypted the day one does, and a root certificate signed today must stay trustworthy
for decades. krypt therefore defaults every new asymmetric operation to a hybrid of ML-DSA or ML-KEM at level 5 with a
traditional algorithm, which stays secure as long as either of them holds:

| Use | `Modern`, `PostQuantum`, `Fips` | `Cnsa2` | `Compatible` |
|---|---|---|---|
| Signatures, certificates, JWS, CMS, key sets | `MLDSA87-ECDSA-P384-SHA512` (RFC 10073) | ML-DSA-87 | Ed25519 |
| Key encapsulation, HPKE, CMS recipients | `MLKEM1024-P384` (draft-ietf-lamps-pq-composite-kem) | ML-KEM-1024 | DHKEM(X25519) |
| TLS 1.3 key exchange | `SecP384r1MLKEM1024`, `X25519MLKEM768`, `SecP256r1MLKEM768` | `SecP384r1MLKEM1024` | hybrid, then classical |
| Digest, MAC, KDF | SHA-384, HMAC-SHA-384, HKDF-SHA-384 | the same | SHA-256 |

`Modern` still runs a traditional algorithm that the caller names, and verifies and decrypts what was made before;
`PostQuantum` and `Cnsa2` refuse a traditional algorithm for anything new. Pure ML-DSA and ML-KEM stay available by
name, and JOSE and COSE sign with the `AKP` keys of RFC 9964. SLH-DSA of FIPS 205 signs in all twelve parameter sets,
in X.509 by RFC 9909 and in CMS by RFC 9814, for roots and firmware that must stay trustworthy for decades: its
security rests on hash functions alone, at the price of large and slow signatures.

A platform without the default algorithm refuses it with `UnsupportedAlgorithmException` and never falls back to a
traditional one by itself. `crypto.capabilities.postQuantum()` reports what the platform runs:

- **JVM**: ML-DSA and ML-KEM from JDK 24, and in TLS the hybrid groups the JSSE provider offers, such as
  `X25519MLKEM768`. The JDK runs ML-DSA only with an empty context, which composite ML-DSA cannot use, so composite
  signatures need a provider with a context for ML-DSA; composite keys still generate and encode, and pure ML-DSA-87
  signs on JDK 25. The JDK has no SLH-DSA; a provider that has it adds it.
- **Kotlin/Native**: everything with OpenSSL 3.5 or newer, SLH-DSA included.
- **Node.js 24**: ML-DSA, ML-KEM and SHA-3 of its WebCrypto, so the composites run too; no SLH-DSA.
- **Browsers**: no ML-DSA or ML-KEM yet; use `Compatible` there, which gives up the protection.

Data made by krypt 1 stays readable: every format names its algorithms, so the defaults decide only what is new.
`Keysets.migrate` moves a signing or hybrid key set to a post-quantum purpose: a new key becomes the primary key, and
the keys before it keep verifying and decrypting what they protected, but never sign or encrypt again.

```kotlin
val keysets = Keysets(crypto)
val migrated = keysets.migrate(signingKeyset, KeyPurpose.Signing())
val signer = keysets.signer(migrated)
```

### Which algorithm should I use

Take the first that fits:

1. **The default of the policy.** Name no algorithm: `Modern`, `PostQuantum` and `Fips` sign with composite ML-DSA
   and seal with a hybrid of ML-KEM, which hold while either half holds. This is the choice for anything new.
2. **Pure ML-DSA or ML-KEM**, where a standard or a peer demands it, such as CNSA 2.0 through `Cnsa2`, or where the
   traditional half is not available. **SLH-DSA** for long-lived roots and firmware, which must not depend on lattices
   alone.
3. **A traditional algorithm**, Ed25519, ECDSA P-256 or P-384 and X25519, only for peers that have nothing else, such
   as browsers through `Compatible`. A quantum computer breaks them, and NIST IR 8547 disallows them after 2035.
4. **RSA** only for existing keys and peers. It must be named, every call of RSA encryption names its scheme, and
   NIST IR 8547 deprecates RSA-2048 after 2030 and disallows RSA of every size after 2035.

Symmetric cryptography stays as it is: AES-256-GCM, HMAC-SHA-384 and HKDF-SHA-384 resist a quantum computer.

## Security

krypt assumes that every key, ciphertext, signature, PEM text and password it reads may come from an attacker. Every
decoder is strict and bounded by limits with hard ceilings, secrets wipe themselves, comparisons of secrets run in
constant time, legacy algorithms need an explicit opt-in and are offered for reading only, and failures reveal
nothing. [SECURITY.md](SECURITY.md) describes the threat model, the known limitations and how to report a
vulnerability.

## Building

```bash
./gradlew check
```

It needs JDK 25, network access and, for the native tests of the host, the `libcrypto` of OpenSSL 3. [AGENTS.md](AGENTS.md) holds the rules every change follows and
[CONTRIBUTING.md](CONTRIBUTING.md) how a change gets in.

## License

Copyright 2026 Davils. Licensed under the [Apache License, Version 2.0](LICENSE).
