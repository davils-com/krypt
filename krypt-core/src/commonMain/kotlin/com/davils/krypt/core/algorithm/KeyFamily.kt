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

package com.davils.krypt.core.algorithm

/**
 * The family of an asymmetric key, which decides the algorithms the key can be used with.
 *
 * @since 1.0.0
 */
public enum class KeyFamily {
    /**
     * An Ed25519 signing key of RFC 8032.
     *
     * @since 1.0.0
     */
    Ed25519,

    /**
     * An Ed448 signing key of RFC 8032.
     *
     * @since 1.0.0
     */
    Ed448,

    /**
     * An elliptic curve key on a NIST curve, for ECDSA or ECDH.
     *
     * @since 1.0.0
     */
    Ec,

    /**
     * An RSA key, for RSA-PSS, RSA PKCS #1 signatures or RSA-OAEP. NIST IR 8547 deprecates RSA-2048 after 2030
     * and disallows RSA of every size after 2035, because a quantum computer breaks it.
     *
     * @since 1.0.0
     */
    Rsa,

    /**
     * An X25519 key agreement key of RFC 7748.
     *
     * @since 1.0.0
     */
    X25519,

    /**
     * An X448 key agreement key of RFC 7748.
     *
     * @since 1.0.0
     */
    X448,

    /**
     * An ML-DSA signing key of FIPS 204.
     *
     * @since 1.0.0
     */
    MlDsa,

    /**
     * An ML-KEM decapsulation key of FIPS 203.
     *
     * @since 1.0.0
     */
    MlKem,

    /**
     * A composite ML-DSA signing key of RFC 10073: an ML-DSA key and a traditional ECDSA or Ed25519 key that always
     * sign together, so a signature holds as long as one of the two holds.
     *
     * @since 2.0.0
     */
    CompositeMlDsa,

    /**
     * A composite ML-KEM decapsulation key of draft-ietf-lamps-pq-composite-kem: an ML-KEM key and a traditional ECDH
     * or X25519 key whose shared secrets are combined, so a secret stays secret as long as one of the two holds.
     *
     * @since 2.0.0
     */
    CompositeMlKem,

    /**
     * An SLH-DSA signing key of FIPS 205, the stateless hash-based signature, in one of its twelve parameter sets.
     *
     * @since 2.0.0
     */
    SlhDsa,
}
