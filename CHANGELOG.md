# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## 2.1.1 - 2026-12-29

### Changed

- **krypt builds on Kore 3.5.0, konfetti 2.1.2, kollect 3.1.0, kontinuity 3.1.0, konnect 2.3.0, Kreate 5.12.2 and the
  pipeline of kotlin-workflow 2.2.0.** The JVM variants of every module now declare `org.gradle.jvm.version` 25, so
  Gradle refuses krypt on an older JDK when it resolves the dependencies and not at run time. The API and the behaviour
  of krypt are unchanged.

### Fixed

- **`krypt-bom` manages the `-jvm` artifact of every multiplatform module**, such as `com.davils:krypt-primitive-jvm`,
  so a Maven build that imports it needs no version of its own for them.
- `SECURITY.md` names the supported versions.

## 2.1.0 - 2026-12-28

### Added

- **`ForeignPasswordVerifier`** in `krypt-primitive` checks passwords against hashes that were exported from another
  system, so that accounts can be imported and rehashed with `PasswordHasher` at their first login. It reads bcrypt
  (`$2a$`, `$2b$`, `$2y$`), scrypt in the PHC format and in the form of Ory Kratos, Argon2d, Argon2i and Argon2id of
  version 0x13 and 0x10, and PBKDF2 in the formats of Ory Kratos, passlib and Django, on every target. It never creates
  such a hash. `inspect` tells the format of a hash, or why it is refused, without the expensive work;
  `ForeignPasswordLimits` bounds memory, work, cost, iterations, lanes and every length before anything is allocated;
  `ForeignPasswordFailure` tells an unknown format, a malformed text, a broken limit and a refusal of the policy apart.
  bcrypt, scrypt and Argon2 yield regularly, end when their coroutine is cancelled and wipe their memory. They are
  krypt's own code, the one exception to its rule against hand-rolled primitives, proven against published vectors, and
  are refused under the `Fips` and `Cnsa2` policies. SECURITY.md states what the application is responsible for.

### Fixed

- **`SecretText.utf8`** left one copy of the text in memory that nobody wiped.

## 2.0.0 - 2026-12-16

### Added

- **Kotlin/Native.** Every multiplatform module is published for `linuxX64`, `macosArm64` and `mingwX64` besides
  `jvm` and `wasmJs`; `krypt-tls` stays on the JVM. On native, `krypt-primitive` runs on the EVP API of OpenSSL 3:
  `libcrypto` is linked dynamically and the headers of OpenSSL 3.5.10 (LTS) are vendored, pinned by their digests and
  checked before every build. A `libcrypto` older than 3.0 is refused with a `CryptoException`. Every algorithm is
  probed by fetching it, so `Capabilities` reports what the loaded library runs; ML-DSA and ML-KEM need OpenSSL 3.5,
  and an algorithm the library lacks is refused with `UnsupportedAlgorithmException`, never replaced by a weaker
  one. Buffers of secrets are wiped with `OPENSSL_cleanse`; an OpenSSL error becomes a `CryptoException` that names
  the operation, never the input, and leaves the error queue empty. Known-answer tests, a cross-backend test that
  verifies signatures made by OpenSSL on every platform and tests of the error and free paths cover it.
- **Logging through kore-kheck.** `environment { logger = ... }` takes a `Logger`, `Logger.None` by default, and every
  component writes to a child of it: `primitive` reports the backend and the version of its platform, every
  algorithm the platform lacks and every refusal of the policy; `events` writes every event, such as the rotation of
  a key set and the reload of TLS material; `audit` writes the entries the sink could not record; `acme` writes the
  repeated attempts and failures of the transport, `ocsp` failing or unusable response sources and `resilience` the
  instances of kontinuity. A record never holds key material, plaintext, a password, the subject or attributes of
  an audit entry or the message of a failure, and a failing logger is contained and counted.
- **The operational events of ACME, TLS, key sets and SPIFFE are logged.** `acme` writes the creation of an order,
  the statuses ready, valid and invalid, the certificate issued with its serial and not-after, a failed challenge with
  the type, status and detail (cut to 256 characters) of its problem, and a rate limit with its `Retry-After`; the
  failure of a transport after every attempt is now named so. `tls` writes every identity `rotate` or a reload puts
  in place with its subject, SPIFFE id and not-after, the number of anchors put in place, and every refused peer with
  its `TrustFailure`, an unauthorized one with its subject and SPIFFE id. A key set event carries its algorithm
  (`KeysetEvent.purpose`). `spiffe` writes every new bundle a source accepts and every refused update, JWT-SVID,
  X.509-SVID and bundle with its failure. Refusals a peer can provoke are written at most once a minute per failure,
  the next record counting the suppressed ones, so the log cannot be flooded. Every module that logs has a leak test
  for its secrets, such as the JWS, nonces, tokens and MAC keys of ACME and the JWT-SVIDs of SPIFFE, and a Detekt rule
  keeps every other module from logging. SECURITY.md lists every record.
- **`X509Source` takes an environment** as its second parameter, whose logger and clock it writes to; the default
  logs nothing. Source code compiles unchanged, but the JVM constructor `X509Source(SpiffeLimits)` is replaced, so a
  caller is recompiled.
- **`RecordingLogger`** in `krypt-testing` keeps the records of krypt in memory, and `reveals` proves in a test that
  a secret never reached the log.
- **Post-quantum by default, hybrid at level 5.** Every new asymmetric operation defaults to an algorithm that stays
  secure against a quantum computer, combined with a traditional one so it holds as long as either does:
  `MLDSA87-ECDSA-P384-SHA512` of RFC 10073 signs and `MLKEM1024-P384` of draft-ietf-lamps-pq-composite-kem
  encapsulates. RSA, ECDSA, EdDSA, ECDH and X25519 are not broken, but harvested ciphertext and long-lived signatures
  must not depend on that.
- **`Capabilities.postQuantum()`** reports the post-quantum and composite signatures and KEMs the platform runs and
  whether it runs the defaults of the policy, as a `PostQuantumReadiness`. A missing post-quantum algorithm is logged
  once as a warning with the hint of the backend, such as a JVM provider without a context for ML-DSA, and a policy
  that refuses a classical asymmetric algorithm logs a hint to `Compatible`.
- **Composite ML-DSA** by RFC 10073: `MlDsa44EcdsaP256Sha256`, `MlDsa44Ed25519Sha512`, `MlDsa65EcdsaP256Sha512`,
  `MlDsa65EcdsaP384Sha512`, `MlDsa65Ed25519Sha512` and `MlDsa87EcdsaP384Sha512`, with their key types, their raw
  public keys and seed-based private keys in SPKI and PKCS #8. A composite signature is valid only when both of its
  components are; both are always verified, neither passes as a signature of its own and a truncated, extended or
  split signature is invalid. ML-DSA signs with the label of the composite as its context string of FIPS 204, which
  OpenSSL and Node.js take; the providers of the JDK sign ML-DSA only with an empty context, so on the JVM a
  composite signature needs a provider that takes one, named with `provider(...)`, and is otherwise refused.
- **Composite ML-KEM**: `MlKem1024P384` and `MlKem768X25519`, with the SHA3-256 combiner of
  draft-ietf-lamps-pq-composite-kem and draft-ietf-hpke-pq, and the HPKE suites `MlKem1024P384Aes256Gcm` (KEM
  `0x0051`), `MlKem768X25519Aes256Gcm` (`0x647A`) and the pure `MlKem1024Aes256Gcm`. A composite private key
  decapsulates only together with its public key, which the combiner binds.
- **`CryptoProfile.PostQuantum`** refuses every traditional asymmetric algorithm for anything new and still verifies
  what exists.
- **`CryptoPolicy.defaults`**, configured in `defaults { }` of the policy DSL: the signature, the KEM, the AEAD, the
  key wrap, the digest, the MAC, the KDF and the password KDF that krypt picks when the caller names none. The
  policy refuses to build when a default is not permitted for anything new.
- **`UnsupportedAlgorithmException.hint`** says why an algorithm is missing and what helps, such as a provider that
  takes an ML-DSA context. krypt never falls back to another algorithm on its own.
- **ML-DSA and composite ML-DSA in JOSE**: the JWK type `AKP` of RFC 9964 with `pub` and `priv` (the 32-byte seed
  of ML-DSA or the composite serialization of RFC 10073), its thumbprint over `alg`, `kty` and `pub`, and the JWS
  algorithms `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`, `ML-DSA-44-ES256`, `ML-DSA-65-ES256`, `ML-DSA-65-ES384`,
  `ML-DSA-87-ES384` and `ML-DSA-44-Ed25519` of draft-ietf-jose-pq-composite-sigs-07. An algorithm signs only with a
  key of exactly its parameter set and components. `JwsAlgorithm.recommended(policy)` names the algorithm of the
  defaults of a policy.
- **ML-DSA in COSE**: the key type `AKP` (7) and the algorithms `ML-DSA-44` (-48), `ML-DSA-65` (-49) and `ML-DSA-87`
  (-50) of RFC 9964, and `CoseAlgorithm.recommended(policy)`. COSE has no final identifiers for composite ML-DSA yet,
  so `recommended` gives `ML-DSA-87` under `Modern`.
- **Post-quantum JWT-SVIDs and ACME account keys**: `JwtSvidValidator.ALGORITHMS` takes ML-DSA and the composites of
  JOSE, ahead of the JWT-SVID specification, and `AccountKey` signs with ML-DSA and composite ML-DSA keys.
- **`CertificateProfile.KeyEncapsulation`** issues a certificate for a key of ML-KEM or composite ML-KEM with key
  encipherment as its only key usage (RFC 9935).
- **`KeyPurpose.Aead.of`, `Mac.of`, `Signing.of` and `Hybrid.of`** build the purpose of the defaults of a crypto
  policy, such as Ed25519 and DHKEM over X25519 under `Compatible` for a browser.
- **`TlsContext.withAuthorizer`** derives a client context that admits only the peers both its own authorizer and the
  given one grant, such as one SPIFFE id per service a client calls. The derived contexts share the key manager and
  the anchors of the original, so one `rotate` reaches all of them, and each forgets its sessions before its next
  connection after a rotation, so no peer is resumed past it without the authorizer. A derived context never accepts
  more than the original, has its own `SSLContext`, cannot rotate on its own and is never referenced by the original.
  `TlsContext.authorizer` is the authorizer a context applies.

- **SLH-DSA (FIPS 205)** in all twelve parameter sets, SHA2 and SHAKE at 128, 192 and 256 bits, each small (`s`) and
  fast (`f`): `KeyFamily.SlhDsa`, `KeyType.SlhDsaSha2Small128` to `SlhDsaShakeFast256` and the matching
  `SignatureAlgorithm`s. The hash-based signature rests on the hash function alone, which suits roots and other
  long-lived keys. Keys are encoded by RFC 9909 with the object identifiers `2.16.840.1.101.3.4.3.20` to `.31`, raw
  public keys of 2n bytes and raw private keys of 4n bytes; a private key of another length, or one whose claimed
  public key is not its own last half, is refused as malformed on every platform. It runs on Kotlin/Native with
  OpenSSL 3.5 or newer; the JDK has no SLH-DSA, so on the JVM it needs a provider that offers it, and without one
  it is refused with an `UnsupportedAlgorithmException` whose hint says so; no browser offers it. The policies
  `Modern`, `PostQuantum`, `Compatible` and `Fips` permit it, `Cnsa2` does not, as CNSA 2.0 names ML-DSA and LMS
  and XMSS. X.509 and the certificate authority sign and verify with it, and its keys are permitted by the default
  issuance policy; CMS signs over the digest of RFC 9814, SHA-256 for SLH-DSA-SHA2-128s and -128f and SHA-512
  otherwise, and refuses signed attributes over a digest shorter than twice the strength of the signature. TLS 1.3
  has no signature scheme for it, so a TLS identity never offers an SLH-DSA key, and JOSE and COSE refuse its keys
  until IANA registers its identifiers.

- **`Keysets.migrate`** moves a signing or hybrid key set to a new purpose of its kind, such as Ed25519 to ML-DSA or
  composite ML-DSA, or a hybrid key set of X25519 to a suite of ML-KEM: a new key of the new purpose becomes the
  primary key, and every key before it is retired with its own algorithm, so it still verifies or decrypts what it
  protected but never signs or encrypts again. No key is deleted or disabled. `Keyset.purposeOf` tells the purpose
  of each key, and `KeysetAction.Migrated` is audited and emitted. A migrated key set is encoded in version 2, which
  krypt before 2.0.0 cannot read; a key set that was never migrated keeps version 1. Decoding refuses a retired
  primary key, a retired purpose of another kind or equal to the purpose of the key set, and version 2 without a
  retired key.

### Changed

- **Breaking: built with Kotlin 2.5.0 on Kore 3.4.1, konfetti 2.1.1, kollect 3.0.0, kontinuity 3.0.0 and Konnect
  2.0.0**, the new majors of the Davils libraries, with Kreate 5.12.0 and Gradle 9.9.4. An application moves to these
  majors together with krypt.
- **Breaking: `EventSink` takes a third parameter**, `describe`, which writes the fields of an event to its log
  record. It is `@DavilsInternal`, so only the modules of krypt use it.
- **Sealed results are read with an exhaustive `when`** instead of a cast throughout; the behaviour is unchanged.
- **The Wasm tests run on Node.js 24.22.1**, the default of Kotlin 2.5.0.
- **The SHA-3 digests, ChaCha20-Poly1305, Ed448 and X448** run on the JVM and on Kotlin/Native, not on WebAssembly;
  ML-DSA and ML-KEM on the JVM and on Kotlin/Native with OpenSSL 3.5 or newer.
- **Breaking: the defaults follow the policy.** `Modern`, `PostQuantum` and `Fips` default to SHA-384, HMAC-SHA-384,
  HKDF-SHA-384 and PBKDF2-SHA-512 instead of the SHA-256 family, to AES-256-GCM and AES-256-KW, to composite
  ML-DSA-87 with ECDSA over P-384 and to composite ML-KEM-1024 with ECDH over P-384; `Cnsa2` to pure ML-DSA-87 and
  ML-KEM-1024, and accepts the composites only for verification; `Compatible` keeps the SHA-256 family, Ed25519 and
  DHKEM over X25519. A call that names no algorithm, such as `digests.digest(data)` or `passwords.hash(password)`,
  therefore produces another result than in 1.x; every format of krypt names its algorithms and reads what 1.x
  wrote. A policy that forbids one of its defaults must name another in `defaults { }`.
- **Under Node.js ML-DSA, ML-KEM, the composites and SHA3-256 run** on the experimental WebCrypto of Node.js after a
  probe at runtime. A browser offers none of them, so there krypt refuses them with `UnsupportedAlgorithmException`
  and never falls back to a traditional algorithm; `Compatible` keeps traditional defaults for browsers.
- **A composite private key is checked component by component** when it is decoded or paired, so the JVM checks a
  composite ML-DSA key even where it cannot sign with it.
- **Breaking: key sets default to post-quantum keys.** `KeyPurpose.Signing()` makes composite ML-DSA-87 with ECDSA
  over P-384 keys instead of Ed25519, `KeyPurpose.Hybrid()` encrypts with the suite `MlKem1024P384Aes256Gcm`
  instead of DHKEM over X25519 and `KeyPurpose.Mac()` authenticates with HMAC-SHA-384 instead of HMAC-SHA-256. A
  stored key set keeps the purpose it names, so existing key sets read and work as before; signatures and
  encryption to existing keys are unchanged.
- **Breaking: an issuance policy permits composite ML-DSA and composite and pure ML-KEM keys by default.** The
  authority refuses with `KeyNotPermitted` a KEM key for a profile that signs and a key that only signs for a profile
  of key encipherment alone.
- **`OcspLimits.DEFAULT_MAXIMUM_BYTES` grows to 128 KiB**, room for a response with eight certificates of
  post-quantum keys.
- **Breaking: a manifest hashes with the digest of the policy**, SHA-384 under `Modern`, unless the caller names
  one. A manifest names its digest, so existing manifests verify as before.
- **Breaking: CMS protects keys post-quantum first.** `Recipient.Kem` takes composite ML-KEM keys of
  draft-ietf-lamps-pq-composite-kem-24, ML-KEM-768 with X25519 and ML-KEM-1024 with ECDH on P-384, beside pure ML-KEM,
  and derives with HKDF-SHA-384 by default; ML-KEM recipients now work on native targets and Node.js too.
  `Recipient.KeyTransport` has no default algorithm any more, so RSA key transport is always an explicit choice.
- **Breaking: TLS offers only hybrid post-quantum groups by default.** `namedGroups` is null by default and then
  means `SecP384r1MLKEM1024`, `X25519MLKEM768` and `SecP256r1MLKEM768`, as far as the JSSE provider offers them, and
  the classical groups after them only under a policy whose default KEM is classical, such as `Compatible`. A provider
  with none of them makes `TlsContext` throw `UnsupportedAlgorithmException` instead of falling back to a classical key
  exchange, and TLS 1.2, which has no hybrid group, needs its classical groups named.
  `TlsCapabilities.isHybridKeyExchangeAvailable` counts every hybrid group.
- **Breaking: a time-stamp request hashes with SHA-384 by default.** A time-stamping authority that accepts only
  SHA-256 needs `digest = DigestAlgorithm.Sha256`.
- **Breaking: RSA encryption has no default scheme.** `AsymmetricEncryptions.encrypt` and `decrypt` take the
  scheme as a required argument, so RSA, which a quantum computer breaks and NIST IR 8547 deprecates at 2048 bits
  after 2030 and disallows at every size after 2035, is always an explicit choice. A caller that relied on the default names
  `AsymmetricEncryptionAlgorithm.RsaOaepSha256`. New data is encrypted with HPKE.
- **HPKE takes its suite from the policy.** `Hpke.sender`, `recipient`, `seal` and `open` use `HpkeSuite.of(policy)`,
  the KEM, KDF and AEAD of the defaults of the policy, when no suite is named: composite ML-KEM-1024 with ECDH over
  P-384 under `Modern`, ML-KEM-1024 under `Cnsa2` and DHKEM over X25519 under `Compatible`.
- **Breaking: `PrivateKey` no longer overrides `equals` and `hashCode`.** Both restated the identity of `Any`, which
  a private key still has: two keys are equal only if they are the same object, and no comparison reads the key.
- **`Keys.fromJca` checks the key pair against the policy** of the crypto object, as every other way of reading a key
  does: an RSA key below the size the policy verifies, or a key on a curve it forbids, is refused with
  `PolicyViolationException`. Before, such a key of the JCA passed unchecked.
- **Upgrading from 1.x.** Data and key sets of 1.x read and verify as before, because every format names its
  algorithms. To move to post-quantum cryptography:
  - Move key sets with `Keysets.migrate(keyset, KeyPurpose.Signing())` or `KeyPurpose.Hybrid()`; the old keys keep
    verifying and decrypting. Store the migrated key set only once every reader runs krypt 2.0.0, since it is written
    in version 2 of the encoding.
  - Name `AsymmetricEncryptionAlgorithm.RsaOaepSha256` where RSA encryption relied on its default, and move new data
    to HPKE.
  - Name an algorithm or a suite where 1.x defaults must stay, such as SHA-256 for a peer that expects it.
  - Serve browsers with `Compatible`: they have no ML-DSA or ML-KEM, and krypt never falls back by itself.
  - Give TLS 1.2 its classical groups by name, and a time-stamping authority that knows only SHA-256 its digest.

## 1.2.1 - 2026-12-03

### Changed

- **Built with Kreate 5.6.3 and Gradle 9.9.3 on Kore 2.5.2, konfetti 1.1.3, kollect 1.1.2, kontinuity 1.2.1 and Konnect
  1.2.1.** The API and the behaviour of every module are unchanged from 1.2.0.
- **Clean inspections.** The code and the tests of every module pass the inspections of IntelliJ without a warning;
  the module descriptors keep the `module` suppression only where javac needs it, in `krypt-asn1`.
- **The errata of RFC 5280, RFC 8259 and RFC 8288 are reviewed.** Path validation already refuses an end-entity
  certificate with an unknown critical extension, as erratum 9259 makes explicit, and the Link parser of
  `krypt-acme` already reads every link-value of a combined field, as erratum 9381 asks.

## 1.2.0 - 2026-11-27

### Added

- **A converter for secrets.** `Converters.secretText` reads a `SecretText` for the options of Kore, the environment
  reads of Knot and the properties of Kontext, with a constant reason that never repeats the text it refused.
- **An ACME client retries a failed transport.** `AcmeClient` takes `transportRetry`, a retry of kontinuity, and
  defaults to `AcmeClient.DEFAULT_TRANSPORT_RETRY`: 3 attempts with an exponential backoff from 200 milliseconds to 2
  seconds and a proportional jitter. A request sent again carries its nonce, so the server refuses a repeat it saw
  already with `badNonce` and nothing acts twice; `null` tries each request once.

### Changed

- **The conflicts of a key set vault wait before they try again.** `KeysetVault.update` spreads its attempts by a
  jittered exponential backoff of kontinuity from 10 to 500 milliseconds, so processes that collide do not collide
  again at once.
- **A watch of a `MaterialReloader` tries a reload again** whose material is missing or unavailable, as while a file
  is being replaced, up to three times with a jittered backoff from one to thirty seconds.
- **krypt-core builds on kontinuity-core**, so every module reports its retries through the tracer, meters and event
  bus of its environment.

## 1.1.0 - 2026-11-26

### Added

- **A `MaterialReloader` is a health indicator of kollect.** It is Down while a certificate in use has expired or is
  not valid yet, Degraded while one expires within the warning time, and Up otherwise.

### Changed

- **The OCSP response cache keeps its entries in a cache of kontinuity.** Every operation takes constant time however
  full the cache is, instead of searching three lists, and the entry used least recently makes room when it is full.
- **IP addresses in names, name constraints, service identities and ACME identifiers are read by Konnect 1.1.0.** The
  canonical text of an IPv4-mapped IPv6 address ends in its IPv4 address, such as `IP:::ffff:192.0.2.1`.
- **Secure randomness comes from `SecureEntropy` of Kore 2.5.0** behind the unchanged `RandomSource`, instead of a copy
  of the platform code of the JVM and of WebCrypto.
- **Events reach the bus through the `Emitter` of konfetti 1.1.0.** A bus that declares the topic of a component for
  another event type no longer fails the component; its events then reach the flow only.
- **Built with Kreate 5.5.2 and Gradle 9.9.2 on Kore 2.5.0, konfetti 1.1.0, kollect 1.1.0, kontinuity 1.1.0 and
  Konnect 1.1.0**, with kotlinx-io 0.9.3 and the version floors of the build tools raised.

## 1.0.0 - 2026-11-23

The first version of krypt: the cryptography and security library of Davils as an open source library under the
Apache License 2.0, for Kotlin on the JVM and on `wasmJs`, built with Kreate 5.4.1 on Kore 2.3.2, konfetti 1.0.0 and
kollect 1.0.0 and published to `https://repo.davils.com`. The code comes from the security library of an internal
Davils project and is hardened for critical infrastructure on the way, including an independent security audit of
every module before this release.

### Added

- **The build** of krypt with Kreate 5.4.1: one module per concern and a bill of materials, one convention plugin per
  concern, strict dependency locking and verification, Detekt with every rule over main and test sources, Kover at
  97 %, the API and semver check, Trivy, the standards audit and the assurance gate.
- **The core**: `SecretBytes` and `SecretText` that wipe themselves, compare in constant time and never show their
  content, constant-time comparison, strict constant-time hex and Base64 codecs, `RandomSource` over the secure
  randomness of the platform, the catalogue of algorithms, key types and curves, the `CryptoPolicy` with the `Modern`,
  `Compatible`, `Cnsa2` and `Fips` profiles and a DSL of its own, `@LegacyCryptography`, bounded byte sources and
  sinks, the environment with randomness, clock, policy, konfetti events, kollect meters and a tracer, and the audit
  trail over an `AuditSink` of the application.
- **ASN.1**: a strict DER reader and writer that refuses every non-canonical encoding within `DerLimits`, object
  identifiers, integers, bit strings, every string type, UTCTime and GeneralizedTime by RFC 5280, and PEM by RFC 7468.
- **The primitives** behind one `Crypto` facade over JCA with a selectable provider and over WebCrypto: key generation
  and SPKI, PKCS #8, PKCS #1 and SEC 1 keys, encrypted PKCS #8 with PBES2 and bounded iterations, keys of a JCA
  provider such as an HSM, fingerprints and a proof that two keys form a pair; SHA-2 and SHA-3 digests, HMAC, HKDF and
  PBKDF2; AES-GCM and ChaCha20-Poly1305 with sealed boxes, AES key wrap and RSA-OAEP, AES-192 included; Ed25519,
  Ed448, ECDSA, RSA-PSS, RSA PKCS #1 and ML-DSA signatures in DER and raw form; X25519, X448 and ECDH key agreement,
  ML-KEM and DHKEM, HPKE of RFC 9180 in every mode; password hashing with PBKDF2 in the PHC format; and the
  capabilities of the platform.
- **Key sets**: keys with ids, a primary key and the lifecycle enabled, disabled and destroyed; rotation, staged keys
  and promotion; authenticated encryption, MACs, signatures and HPKE that name their key in every output; keys derived
  per purpose with HKDF; envelope encryption; key management services over a master key, a key set or, on the JVM, a
  key of a JCA provider such as an HSM; encrypted key sets bound to their name in a vault with optimistic concurrency;
  every change audited and sent as an event.
- **Bulk data**: the `KRYPT/1` container with segmented streaming encryption by the STREAM construction, AES-256-GCM
  or ChaCha20-Poly1305, a fresh data key for several recipients (key sets, HPKE, key management services and
  passwords), key commitment, a MAC over the header, random access to any segment, rewrapping for new recipients
  without encrypting again, a Merkle tree of the encrypted segments, and signed manifests for containers and plain
  data with several signers, countersignatures and time-stamp tokens.
- **Encrypted storage**: a blob store over a store of the application with names blinded by a MAC, encrypted
  metadata, objects bound to their name and version, rollback detection with a version ledger and rewrapping after a
  rotation; field encryption bound to table, column and row; blind indexes per column; and one key set per subject
  for shredding by crypto.
- **X.509**: a strict parser and builder of certificates with every common extension, distinguished names by RFC 4514
  compared by RFC 5280, every general name, certification requests of PKCS #10, revocation lists with delta lists
  and issuing distribution points, path building and validation by RFC 5280 with policies, name constraints,
  purposes and a revocation checker, revocation by CRL, service identity by RFC 9525, pins and key identifiers by
  RFC 7093.
- **Key stores**: PKCS #12 read and written strictly with PBES2, a classic MAC or PBMAC1 by RFC 9579, the legacy
  protection refused; PEM bundles; identities of a key and its chain, proven to belong together; and the loading and
  writing of material through sources and sinks of the application, so krypt never opens a file.
- **OCSP**: requests with nonces by RFC 9654, strict responses, their verification against the issuer or a delegated
  responder, a revocation checker for path validation with stapled responses, the encodings for GET and POST and the
  logic of a responder with a bounded cache.
- **Certificate Transparency**: signed certificate timestamps from the certificate, TLS and OCSP, their verification
  against log lists with a rebuilt precertificate, and a CT policy by the number of logs and operators.
- **A certificate authority** without state of its own: roots and intermediates whose keys stay behind a signer,
  profiles for TLS servers and clients, mutual TLS, code signing, OCSP responders, time stamping, email and SPIFFE,
  an issuance policy for names, keys and validity, enrollment by request, 159-bit random serial numbers, revocation
  with full and delta lists, the status source of an OCSP responder, a repository of the application and an audit
  of every issuance and revocation.
- **JOSE**: a strict and bounded JSON parser by RFC 8259 and I-JSON; JSON Web Keys and key sets of RFC 7517 and RFC
  8037 converted to and from the keys of krypt, with `x5c` chains, thumbprints by RFC 7638 and thumbprint URIs by RFC
  9278; JSON Web Signatures in the compact and JSON serializations with detached and unencoded payloads, verified
  with an algorithm allowlist and optionally with an `x5c` chain; JSON Web Encryption with `dir`, AES key wrap, AES-GCM
  key wrap, ECDH-ES, RSA-OAEP-256 and, behind an opt-in, PBES2, and AES-GCM and AES-CBC-HMAC content encryption with
  one failure for every wrong key, tag or padding; and JSON Web Tokens, signed, encrypted or nested, validated by the
  best current practice of RFC 8725.
- **TLS** for the JVM over JSSE: a `tls { }` DSL for clients and servers with TLS 1.3 by default and TLS 1.2 by
  opt-in, allowlists of cipher suites, groups and signature schemes from the crypto policy with the hybrid group
  `X25519MLKEM768` first where the JDK offers it, ALPN, server name indication and session settings; rotating key
  and trust managers that choose identities by server name and key type and validate peers with the path validation
  of krypt, with the anchors of the JDK only on request and together with those of the application; revocation by
  stapled OCSP, OCSP and CRL sources and a bounded cache, soft or hard, with must-staple; Certificate Transparency;
  mutual TLS with a peer policy for SPIFFE ids and names; hot reload of material with debounce, hold-down and the
  last good version kept; contexts, engines, socket factories and STARTTLS over sockets of the application.
- **CMS**: signed data of RFC 5652 with ECDSA, RSA-PSS, RSA PKCS #1, Ed25519, Ed448 and ML-DSA through a `Signer`,
  attached or detached, signed attributes with the ESS signing-certificate-v2, several signers, countersignatures,
  certificates and revocation lists, and its verification with a path validator; enveloped and authenticated-enveloped
  data with AES-CBC and AES-GCM for RSA-OAEP, ECDH, X25519, X448, key-encryption-key, password and ML-KEM recipients,
  with one failure for every wrong key; encrypted data; and RFC 3161 time stamps with requests, verified responses,
  the logic of an authority and signature time stamps. Every message is read as strict DER within limits. PBKDF2 with
  HMAC-SHA-1 of krypt-primitive reads the password recipients OpenSSL writes, behind `@LegacyCryptography`.
- **COSE**: a strict, bounded CBOR codec that writes the deterministic encoding of RFC 8949 and refuses every other
  encoding by default; COSE_Sign1, COSE_Sign, COSE_Mac0, COSE_Mac, COSE_Encrypt0 and COSE_Encrypt by RFC 9052, tagged
  or untagged, with detached content, external data, crit and the certificates of RFC 9360; ECDSA, EdDSA and the fully
  specified algorithms of RFC 9864, RSA-PSS, HMAC, AES-GCM and ChaCha20-Poly1305, and recipients by direct keys, AES
  key wrap and ECDH-ES with HKDF; verification and decryption with an explicit allowlist of algorithms and one failure
  for every wrong key or tag; COSE_Key and COSE_KeySet with thumbprints by RFC 9679; and CBOR Web Tokens by RFC 8392,
  validated by a DSL of algorithms, issuer, audience, required claims and clock skew.
- **SPIFFE**: SPIFFE ids and trust domains by a strict hand-written parser of the SPIFFE ID specification;
  X.509-SVIDs checked by the rules of the X509-SVID specification and validated by RFC 5280 against the X.509
  authorities of the bundle of their own trust domain only; JWT-SVIDs over krypt-jose, compact JWS with RSA, RSA-PSS
  and ECDSA only, a required `kid` looked up in the bundle of the trust domain of `sub`, `aud`, `exp` and a bounded
  clock skew, and their signing; SPIFFE bundles and bundle maps as JWK sets of RFC 7517 with `x509-svid` and
  `jwt-svid` keys, `spiffe_sequence` and `spiffe_refresh_hint`, a bounded `BundleSet` per trust domain for
  federation, `SvidSource` and `BundleSource` the application implements and an `X509Source` that swaps the SVIDs and
  bundles it is pushed atomically and refuses rollbacks; and a `SpiffeAuthorizer` for mutual TLS in krypt-tls.
- **ACME**: the client logic of RFC 8555 over an `AcmeTransport` of the application, so krypt opens no socket: the
  directory with its meta object, a bounded nonce pool with a bounded retry after `badNonce`, flattened JWS requests
  with `kid` or `jwk`, accounts with contacts, terms agreement, external account binding, lookup by key, update,
  deactivation and key rollover; orders for DNS names and IP addresses of RFC 8738 with `notBefore` and `notAfter`,
  authorizations and their deactivation, the key authorization, the `http-01` path, the `dns-01` record and the
  `tls-alpn-01` validation certificate of RFC 8737; finalization with a certification request of krypt-x509, the
  download of PEM chains with their alternates, revocation by the account or by the key of the certificate, polling
  by `Retry-After` in helpers the caller invokes, and the renewal information of RFC 9773 with certificate
  identifiers and `replaces`. Problem documents of RFC 9457 become typed failures, every response and URL is checked
  against limits, and test support gains an in-memory ACME server.
- **Test support**: deterministic and replayed randomness, an audit log, test environments and an in-memory ACME
  server.
- **Benchmarks**: `krypt-benchmark`, a module that is never published, measures with JMH on the JVM the throughput of
  the `KRYPT/1` container (encryption, decryption and random access with AES-256-GCM and ChaCha20-Poly1305 at 1 MiB
  and 64 MiB), the encrypted blob store, field encryption and blind indexes, and the raw AES-256-GCM and SHA-256
  beneath them. It runs through Kreate's benchmark support with a `main` and a `smoke` profile and a regression gate
  against a recorded baseline; `check` compiles the benchmarks but never runs them.

### Security

- **Core, ASN.1 and primitives hardened after an audit**: a refusal of JCA or WebCrypto for a key or an input, such as
  an HPKE encapsulation of small order or an RSA key JCA does not take, is the documented failure (null,
  `Verification.Invalid` or a `CryptoException` without the message of the platform), never an exception of the
  platform; RSA keys with a negative or even modulus, an exponent outside 3 to 2^256 or other than NULL parameters are
  malformed; `Keys.decodePrivate` is suspending and refuses a PKCS #8 whose embedded public key does not belong to it,
  and derives the public key of X25519 and X448, so `CoseKeys.decode` and `decodeSet` are suspending too; the key types
  have private constructors only; `Cnsa2` permits exactly the CNSA 2.0 suite, with RSA for verification only; a policy
  that demands a FIPS provider refuses to run without one; a key is generated only if the policy permits an algorithm
  that uses it; the DER reader refuses an unsorted SET OF, with `readSetInAnyOrder` and `readListInAnyOrder` for the
  SETs the JDK writes unsorted, and object identifiers padded with 0x80; passwords with an unpaired surrogate are
  refused and PHC parameters must be canonical.
- **Bulk data and storage** after an audit: the blob store treats its version ledger as the authority, so an old,
  deleted or rotated-away object put back under any blinded key is a rollback, and a put after a rotation of the names
  key set works; the key set vault binds the revision and takes an optional `RevisionLedger`, so a destroyed or deleted
  key does not come back; a container holds at most one password recipient and asks a key management service at most
  once, which bounds the work a hostile container causes, and `StreamLimits.maximumIterations` has a hard ceiling; a
  container of a suite the policy forbids is refused instead of thrown; hostile public key sets with a password KDF or
  AES-192-GCM in their HPKE suite are refused; failures of the store, the ledger, the repository and the key management
  service become the typed failures `StorageFailure.Unavailable` and `KeysetFailure.Unavailable`; and key sets, keys
  and their primitives check their invariants however they are built.
- **PKI hardening** (X.509, key stores, OCSP, CT, authority): path building is bounded in work, deduplicates and
  orders its candidates and refuses more than `maximumIntermediates`; certificate policies run through the policy
  tree of RFC 5280 within `maximumPolicyNodes`; a revocation list counts only where its distribution point covers
  the certificate, a revocation in any applicable list wins, and lists with unknown critical extensions are not used;
  name constraints cover every name a wildcard stands for and ignore trailing dots; a trust anchor as the end entity
  is checked for validity, purpose and key usage, and the key usage of every end entity must suit `serverAuth` and
  `clientAuth`; explicitly encoded DER defaults are refused; the password work of a PKCS #12 file is bounded by
  `maximumPasswordIterations`; sources, sinks and repositories of the application are contained; the authority
  checks the subject of a request against `subjectAttributes` and `fixedAttribute` of its policy, validates DNS
  names, wildcards and URI prefixes strictly and lets delta lists reach back `DEFAULT_OVERLAP`; and the
  constructors of decoded values and results are no longer reachable from Java.
- **Message formats hardened after an audit**: CWT validation requires a signature, a MAC or an encryption under a
  pre-shared key (`isAuthenticationRequired`) and `exp` (`isExpirationRequired`) by default, COSE reads `alg` only from
  the protected bucket and HMAC keys must be as long as the hash; `Jwt.validate` accepts only the compact
  serialization, a JWS needs `b64` in `crit` to use an unencoded payload, a JWK keeps `use`, `key_ops` and `alg` on its
  `JoseKey`, and PBES2 and PWRI derive at most once per password and message; CMS requires signed attributes and
  authenticated attributes for content other than id-data, binds the content type and tag length of
  AuthEnvelopedData, verifies time stamps without throwing, and reads or writes AES-CBC only with
  `isUnauthenticatedCbcAllowed`.
- **Identity and transport**: a cached revocation status in krypt-tls keeps the expiry it got when its source decided
  it, capped at the `nextUpdate` of the OCSP response or revocation list, so later handshakes no longer extend it;
  every `SpiffeAuthorizer` takes the bundles and binds a SPIFFE id to the bundle of its own trust domain; a path to an
  anchor of the JDK must also pass the PKIX trust manager of the JDK, so its CA distrust policies and disabled
  algorithms keep applying; `X509Source` keeps a high-water mark of `spiffe_sequence` per trust domain and refuses a
  bundle without a sequence after one with a sequence; an `x509-svid` key whose `x5c` holds more than one certificate
  refuses the bundle; and Java can no longer construct checked SPIFFE values, `PeerIdentity`, `RotatingTrustManager`
  or `AcmeSession` around their validation.
