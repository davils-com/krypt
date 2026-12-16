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

package com.davils.krypt.keyset

import com.davils.krypt.core.algorithm.AeadAlgorithm
import com.davils.krypt.core.algorithm.KeyType
import com.davils.krypt.core.algorithm.MacAlgorithm
import com.davils.krypt.core.policy.CryptoPolicy
import com.davils.krypt.keyset.internal.KeyTypes
import com.davils.krypt.primitive.exchange.HpkeSuite

/**
 * What the keys of a [Keyset] are for; every key of a key set has the same purpose.
 *
 * @since 1.0.0
 */
public sealed class KeyPurpose {
    /**
     * The type of the key pairs of an asymmetric purpose, or null for symmetric keys.
     *
     * @since 1.0.0
     */
    public abstract val keyType: KeyType?

    internal abstract val secretBytes: Int

    internal abstract val hpkeSuite: HpkeSuite?

    /**
     * Authenticated encryption with symmetric keys of [algorithm].
     *
     * @property algorithm the AEAD; AES-256-GCM by default, and [of] follows the defaults of a policy.
     * @constructor Encrypts with [algorithm].
     * @since 1.0.0
     */
    public class Aead(public val algorithm: AeadAlgorithm = AeadAlgorithm.Aes256Gcm) : KeyPurpose() {
        override val keyType: KeyType? get() = null

        override val secretBytes: Int get() = algorithm.keyBytes

        override val hpkeSuite: HpkeSuite? get() = null

        /**
         * Compares the algorithm.
         *
         * @param other the other object.
         * @return true if [other] is the same purpose.
         * @since 1.0.0
         */
        override fun equals(other: Any?): Boolean = other is Aead && algorithm == other.algorithm

        /**
         * Hashes the algorithm.
         *
         * @return the hash.
         * @since 1.0.0
         */
        override fun hashCode(): Int = algorithm.hashCode()

        /**
         * Shows the algorithm.
         *
         * @return the purpose as text.
         * @since 1.0.0
         */
        override fun toString(): String = "Aead(${algorithm.algorithmName})"

        /**
         * The AEAD that [policy] defaults to.
         *
         * @since 2.0.0
         */
        public companion object {
            /**
             * The purpose of the defaults of [policy], such as the AEAD of the profile `Modern` by default.
             *
             * @param policy the crypto policy, usually the one of the environment.
             * @return the purpose.
             * @since 2.0.0
             */
            public fun of(policy: CryptoPolicy): Aead {
                val defaults = policy.defaults
                return Aead(defaults.aead)
            }
        }
    }

    /**
     * Message authentication with symmetric keys of [algorithm], also the root of derived keys and blind indexes.
     *
     * @property algorithm the MAC; HMAC-SHA-384 by default, and [of] follows the defaults of a policy.
     * @constructor Authenticates with [algorithm].
     * @since 1.0.0
     */
    public class Mac(public val algorithm: MacAlgorithm = MacAlgorithm.HmacSha384) : KeyPurpose() {
        override val keyType: KeyType? get() = null

        override val secretBytes: Int get() = algorithm.tagBytes

        override val hpkeSuite: HpkeSuite? get() = null

        /**
         * Compares the algorithm.
         *
         * @param other the other object.
         * @return true if [other] is the same purpose.
         * @since 1.0.0
         */
        override fun equals(other: Any?): Boolean = other is Mac && algorithm == other.algorithm

        /**
         * Hashes the algorithm.
         *
         * @return the hash.
         * @since 1.0.0
         */
        override fun hashCode(): Int = algorithm.hashCode()

        /**
         * Shows the algorithm.
         *
         * @return the purpose as text.
         * @since 1.0.0
         */
        override fun toString(): String = "Mac(${algorithm.algorithmName})"

        /**
         * The MAC that [policy] defaults to.
         *
         * @since 2.0.0
         */
        public companion object {
            /**
             * The purpose of the defaults of [policy], such as the MAC of the profile `Modern` by default.
             *
             * @param policy the crypto policy, usually the one of the environment.
             * @return the purpose.
             * @since 2.0.0
             */
            public fun of(policy: CryptoPolicy): Mac {
                val defaults = policy.defaults
                return Mac(defaults.mac)
            }
        }
    }

    /**
     * Digital signatures with key pairs of [type], with the default signature algorithm of the key.
     *
     * Without an argument the keys are composite ML-DSA-87 with ECDSA over P-384 of RFC 10073, the default of the
     * profile `Modern`, which stays secure as long as either of its components does; [of] follows the defaults of a
     * policy. The providers of the JDK cannot sign with it, see `SignatureAlgorithm.MlDsa87EcdsaP384Sha512`.
     *
     * @property type the type of the key pairs.
     * @constructor Signs with keys of [type].
     * @throws IllegalArgumentException if keys of [type] do not sign.
     * @since 1.0.0
     */
    public class Signing(public val type: KeyType = KeyType.MlDsa87EcdsaP384) : KeyPurpose() {
        override val keyType: KeyType get() = type

        override val secretBytes: Int get() = 0

        override val hpkeSuite: HpkeSuite? get() = null

        init {
            require(type in KeyTypes.SIGNING) { "A key of $type does not sign" }
        }

        /**
         * Compares the key type.
         *
         * @param other the other object.
         * @return true if [other] is the same purpose.
         * @since 1.0.0
         */
        override fun equals(other: Any?): Boolean = other is Signing && type == other.type

        /**
         * Hashes the key type.
         *
         * @return the hash.
         * @since 1.0.0
         */
        override fun hashCode(): Int = type.hashCode()

        /**
         * Shows the key type.
         *
         * @return the purpose as text.
         * @since 1.0.0
         */
        override fun toString(): String = "Signing($type)"

        /**
         * The signature that [policy] defaults to.
         *
         * @since 2.0.0
         */
        public companion object {
            /**
             * The purpose of the defaults of [policy], such as the signature of the profile `Modern` by default.
             *
             * @param policy the crypto policy, usually the one of the environment.
             * @return the purpose.
             * @since 2.0.0
             */
            public fun of(policy: CryptoPolicy): Signing {
                val defaults = policy.defaults
                return Signing(KeyTypes.ofSignature(defaults.signature))
            }
        }
    }

    /**
     * Hybrid public key encryption of RFC 9180 with [suite], whose KEM decides the type of the key pairs.
     *
     * Without an argument the suite is composite ML-KEM-1024 with ECDH over P-384, the default of the profile
     * `Modern`, which stays secure as long as either of its components does; [of] follows the defaults of a policy.
     *
     * @property suite the cipher suite, which must have an AEAD.
     * @constructor Encrypts to keys of [suite].
     * @throws IllegalArgumentException if [suite] exports only.
     * @since 1.0.0
     */
    public class Hybrid(public val suite: HpkeSuite = HpkeSuite.MlKem1024P384Aes256Gcm) : KeyPurpose() {
        override val keyType: KeyType = KeyTypes.ofKem(suite.kem)

        override val secretBytes: Int get() = 0

        override val hpkeSuite: HpkeSuite get() = suite

        internal val aead: AeadAlgorithm = requireNotNull(suite.aead) { "An export-only suite encrypts nothing" }

        /**
         * Compares the suite.
         *
         * @param other the other object.
         * @return true if [other] is the same purpose.
         * @since 1.0.0
         */
        override fun equals(other: Any?): Boolean = other is Hybrid && suite == other.suite

        /**
         * Hashes the suite.
         *
         * @return the hash.
         * @since 1.0.0
         */
        override fun hashCode(): Int = suite.hashCode()

        /**
         * Shows the suite.
         *
         * @return the purpose as text.
         * @since 1.0.0
         */
        override fun toString(): String = "Hybrid($suite)"

        /**
         * The KEM that [policy] defaults to.
         *
         * @since 2.0.0
         */
        public companion object {
            /**
             * The purpose of the defaults of [policy], such as the KEM of the profile `Modern` by default.
             *
             * @param policy the crypto policy, usually the one of the environment.
             * @return the purpose.
             * @since 2.0.0
             */
            public fun of(policy: CryptoPolicy): Hybrid = Hybrid(HpkeSuite.of(policy))
        }
    }
}
