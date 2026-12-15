/*
 * Copyright 2026 Davils
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package com.davils.krypt.core.policy

/**
 * The starting point of a [CryptoPolicy].
 *
 * @since 1.0.0
 */
public enum class CryptoProfile {
    /**
     * Current best practice and the default: every algorithm that is not legacy, RSA keys of at least 3072 bits for
     * anything new and 2048 bits for verification, RSA-PSS rather than PKCS #1 v1.5 for new signatures, and at least
     * 600,000 PBKDF2 iterations for a new password derivation.
     *
     * Its [defaults][CryptoPolicy.defaults] are post-quantum hybrids at the level of CNSA 2.0: composite ML-DSA-87
     * with ECDSA on P-384 for signatures, composite ML-KEM-1024 with ECDH on P-384 for key encapsulation, and AES-256,
     * SHA-384, HMAC-SHA-384, HKDF-SHA-384 and PBKDF2-SHA-512. A traditional algorithm such as Ed25519 still runs when a
     * caller names it; [PostQuantum] refuses it for anything new.
     *
     * @since 1.0.0
     */
    Modern,

    /**
     * [Modern] without a traditional asymmetric algorithm for anything new: a new signature, key encapsulation, key
     * agreement or asymmetric encryption is permitted only with an algorithm that resists a quantum computer, alone or
     * in a composite. Traditional signatures and keys are still accepted to verify and to decrypt what exists, so data
     * moves over without a flag day. Its defaults are those of [Modern].
     *
     * @since 2.0.0
     */
    PostQuantum,

    /**
     * [Modern] widened for interoperation with older peers: new RSA keys of 2048 bits and new RSA PKCS #1 v1.5
     * signatures. Its defaults are traditional (Ed25519, DHKEM over X25519, SHA-256), so it suits a peer, such as a
     * browser, that has no post-quantum algorithm; it gives up the protection against a quantum computer.
     *
     * @since 1.0.0
     */
    Compatible,

    /**
     * The Commercial National Security Algorithm Suite 2.0 of the NSA, with the CNSA 1.0 algorithms it permits during
     * the transition, and nothing else.
     *
     * For something new it permits exactly: AES-256 in GCM and as key wrap; SHA-384 and SHA-512, HMAC, HKDF and
     * PBKDF2 over them (PBKDF2 only with SHA-512, the one of the two krypt offers); ML-KEM-1024 and ML-DSA-87; and, on
     * P-384 only, ECDH, the DHKEM of HPKE and ECDSA with SHA-384. For verification it accepts these and, as CNSA 1.0
     * does, RSA-PSS and RSA PKCS #1 v1.5 signatures with SHA-384 or SHA-512 under RSA keys of at least 3072 bits; RSA
     * is never permitted for anything new. SHA-256, SHA-3, AES-128, ChaCha20-Poly1305, X25519, X448, Ed25519, Ed448,
     * every other curve, ML-KEM-768, ML-DSA-44, ML-DSA-65 and RSA-OAEP are refused for every use. CNSA 2.0 asks for
     * the pure post-quantum algorithms, so its defaults are ML-DSA-87 and ML-KEM-1024; the composites with P-384 are
     * accepted to verify and to decapsulate, never for anything new.
     *
     * @since 1.0.0
     */
    Cnsa2,

    /**
     * The algorithms FIPS 140-3 approves, and nothing else. The policy also demands a FIPS validated provider: every
     * operation is refused unless the environment names a provider, so nothing silently runs on the default providers
     * of the JVM, and on WebAssembly, where no provider can be named, every operation is refused. krypt cannot prove
     * the validation of a provider and relies on the one the caller configures.
     *
     * @since 1.0.0
     */
    Fips,
}
