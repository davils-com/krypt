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

import com.davils.kore.core.annotation.DavilsDsl
import com.davils.kore.core.dsl.ValidatingBuilder
import com.davils.krypt.core.LegacyCryptography
import com.davils.krypt.core.algorithm.AeadAlgorithm
import com.davils.krypt.core.algorithm.Algorithm
import com.davils.krypt.core.algorithm.AsymmetricEncryptionAlgorithm
import com.davils.krypt.core.algorithm.DigestAlgorithm
import com.davils.krypt.core.algorithm.EllipticCurve
import com.davils.krypt.core.algorithm.KdfAlgorithm
import com.davils.krypt.core.algorithm.KemAlgorithm
import com.davils.krypt.core.algorithm.KeyAgreementAlgorithm
import com.davils.krypt.core.algorithm.KeyWrapAlgorithm
import com.davils.krypt.core.algorithm.MacAlgorithm
import com.davils.krypt.core.algorithm.SignatureAlgorithm

private const val MODERN_RSA_BITS: Int = 3_072
private const val COMPATIBLE_RSA_BITS: Int = 2_048
private const val MODERN_ITERATIONS: Int = 600_000
private const val VERIFIED_ITERATIONS: Int = 1_000
private const val DEFAULT_MAXIMUM_ITERATIONS: Int = 5_000_000
private const val DEFAULT_MAXIMUM_RSA_BITS: Int = 8_192

/**
 * Builds a [CryptoPolicy] from the settings of a [CryptoProfile]; see [cryptoPolicy].
 *
 * @since 1.0.0
 */
@DavilsDsl
public class CryptoPolicyBuilder internal constructor(
    /**
     * The profile the settings start from.
     *
     * @since 1.0.0
     */
    public val profile: CryptoProfile,
) : ValidatingBuilder<CryptoPolicy>() {
    override val subject: String get() = "policy"

    internal val protecting: MutableSet<Algorithm> = protectingOf(profile).toMutableSet()

    internal val verifying: MutableSet<Algorithm> = verifyingOf(profile).toMutableSet()

    internal val curves: MutableSet<EllipticCurve> = curvesOf(profile).toMutableSet()

    internal val defaults: AlgorithmDefaultsBuilder = AlgorithmDefaultsBuilder(profile)

    /**
     * See [CryptoPolicy.minimumRsaBits].
     *
     * @since 1.0.0
     */
    public var minimumRsaBits: Int = rsaBitsOf(profile)
        set(value) {
            checkOpen()
            field = value
        }

    /**
     * See [CryptoPolicy.minimumVerifiedRsaBits].
     *
     * @since 1.0.0
     */
    public var minimumVerifiedRsaBits: Int = verifiedRsaBitsOf(profile)
        set(value) {
            checkOpen()
            field = value
        }

    /**
     * See [CryptoPolicy.maximumRsaBits].
     *
     * @since 1.0.0
     */
    public var maximumRsaBits: Int = DEFAULT_MAXIMUM_RSA_BITS
        set(value) {
            checkOpen()
            field = value
        }

    /**
     * See [CryptoPolicy.minimumIterations].
     *
     * @since 1.0.0
     */
    public var minimumIterations: Int = MODERN_ITERATIONS
        set(value) {
            checkOpen()
            field = value
        }

    /**
     * See [CryptoPolicy.minimumVerifiedIterations].
     *
     * @since 1.0.0
     */
    public var minimumVerifiedIterations: Int = VERIFIED_ITERATIONS
        set(value) {
            checkOpen()
            field = value
        }

    /**
     * See [CryptoPolicy.maximumIterations].
     *
     * @since 1.0.0
     */
    public var maximumIterations: Int = DEFAULT_MAXIMUM_ITERATIONS
        set(value) {
            checkOpen()
            field = value
        }

    /**
     * See [CryptoPolicy.isFipsProviderRequired].
     *
     * @since 1.0.0
     */
    public var isFipsProviderRequired: Boolean = profile == CryptoProfile.Fips
        set(value) {
            checkOpen()
            field = value
        }

    /**
     * Permits [algorithms] for something new and for verification.
     *
     * @param algorithms the algorithms, none of them legacy.
     * @throws IllegalArgumentException if one of them is legacy; see [acceptLegacy].
     * @throws IllegalStateException if this builder was evaluated already.
     * @since 1.0.0
     */
    public fun permit(vararg algorithms: Algorithm) {
        checkOpen()
        val legacy = algorithms.filter { algorithm -> algorithm.isLegacy }
        require(legacy.isEmpty()) { "Legacy algorithms are never permitted for new protection: $legacy" }
        protecting += algorithms
        verifying += algorithms
    }

    /**
     * Permits [algorithms] for verification only, so that old data stays readable.
     *
     * @param algorithms the algorithms, none of them legacy.
     * @throws IllegalArgumentException if one of them is legacy; see [acceptLegacy].
     * @throws IllegalStateException if this builder was evaluated already.
     * @since 1.0.0
     */
    public fun accept(vararg algorithms: Algorithm) {
        checkOpen()
        val legacy = algorithms.filter { algorithm -> algorithm.isLegacy }
        require(legacy.isEmpty()) { "Legacy algorithms are accepted only through acceptLegacy: $legacy" }
        verifying += algorithms
    }

    /**
     * Accepts the legacy [algorithms] for verification only, such as SHA-1 to verify an old certificate.
     *
     * @param algorithms the legacy algorithms.
     * @throws IllegalStateException if this builder was evaluated already.
     * @since 1.0.0
     */
    @LegacyCryptography
    public fun acceptLegacy(vararg algorithms: Algorithm) {
        checkOpen()
        verifying += algorithms
    }

    /**
     * Forbids [algorithms] for every use.
     *
     * @param algorithms the algorithms.
     * @throws IllegalStateException if this builder was evaluated already.
     * @since 1.0.0
     */
    public fun forbid(vararg algorithms: Algorithm) {
        checkOpen()
        protecting -= algorithms.toSet()
        verifying -= algorithms.toSet()
    }

    /**
     * Restricts elliptic curve keys to [permitted].
     *
     * @param permitted the curves.
     * @throws IllegalStateException if this builder was evaluated already.
     * @since 1.0.0
     */
    public fun curves(vararg permitted: EllipticCurve) {
        checkOpen()
        curves.clear()
        curves += permitted
    }

    /**
     * Changes the algorithms krypt takes when a caller names none. The policy must permit each of them for anything
     * new, or [build] fails.
     *
     * @since 2.0.0
     */
    public fun defaults(configure: AlgorithmDefaultsBuilder.() -> Unit) {
        checkOpen()
        defaults.configure()
    }

    override fun assemble(): CryptoPolicy = CryptoPolicy(this)

    private companion object {
        val ALL: List<Algorithm> = buildList {
            addAll(DigestAlgorithm.entries)
            addAll(MacAlgorithm.entries)
            addAll(AeadAlgorithm.entries)
            addAll(KeyWrapAlgorithm.entries)
            addAll(KdfAlgorithm.entries)
            addAll(SignatureAlgorithm.entries)
            addAll(KeyAgreementAlgorithm.entries)
            addAll(AsymmetricEncryptionAlgorithm.entries)
            addAll(KemAlgorithm.entries)
        }

        val CURRENT: List<Algorithm> = ALL.filterNot { algorithm -> algorithm.isLegacy }

        val PKCS1_SIGNATURES: Set<Algorithm> = setOf(
            SignatureAlgorithm.RsaPkcs1Sha256,
            SignatureAlgorithm.RsaPkcs1Sha384,
            SignatureAlgorithm.RsaPkcs1Sha512,
        )

        val CNSA_PROTECTING: Set<Algorithm> = setOf(
            AeadAlgorithm.Aes256Gcm,
            KeyWrapAlgorithm.Aes256Kw,
            DigestAlgorithm.Sha384,
            DigestAlgorithm.Sha512,
            MacAlgorithm.HmacSha384,
            MacAlgorithm.HmacSha512,
            KdfAlgorithm.HkdfSha384,
            KdfAlgorithm.HkdfSha512,
            KdfAlgorithm.Pbkdf2Sha512,
            KemAlgorithm.MlKem1024,
            KemAlgorithm.DhkemP384,
            SignatureAlgorithm.MlDsa87,
            SignatureAlgorithm.EcdsaSha384,
            KeyAgreementAlgorithm.EcdhP384,
        )

        val CNSA_RSA_SIGNATURES: Set<Algorithm> = setOf(
            SignatureAlgorithm.RsaPssSha384,
            SignatureAlgorithm.RsaPssSha512,
            SignatureAlgorithm.RsaPkcs1Sha384,
            SignatureAlgorithm.RsaPkcs1Sha512,
        )

        val CNSA_COMPOSITES: Set<Algorithm> = setOf(
            SignatureAlgorithm.MlDsa87EcdsaP384Sha512,
            KemAlgorithm.MlKem1024P384,
        )

        val CNSA_VERIFYING: Set<Algorithm> = CNSA_PROTECTING + CNSA_RSA_SIGNATURES + CNSA_COMPOSITES

        fun isTraditionalAsymmetric(algorithm: Algorithm): Boolean = when (algorithm) {
            is SignatureAlgorithm -> !algorithm.isPostQuantum
            is KemAlgorithm -> !algorithm.isPostQuantum
            is KeyAgreementAlgorithm -> !algorithm.isPostQuantum
            is AsymmetricEncryptionAlgorithm -> !algorithm.isPostQuantum
            is DigestAlgorithm -> false
            is MacAlgorithm -> false
            is AeadAlgorithm -> false
            is KeyWrapAlgorithm -> false
            is KdfAlgorithm -> false
        }

        fun protectingOf(profile: CryptoProfile): Set<Algorithm> = when (profile) {
            CryptoProfile.Modern -> CURRENT.toSet() - PKCS1_SIGNATURES
            CryptoProfile.PostQuantum -> CURRENT.filterNot(::isTraditionalAsymmetric).toSet() - PKCS1_SIGNATURES
            CryptoProfile.Compatible -> CURRENT.toSet()
            CryptoProfile.Cnsa2 -> CNSA_PROTECTING
            CryptoProfile.Fips -> CURRENT.filter { algorithm -> algorithm.isFipsApproved }.toSet()
        }

        fun verifyingOf(profile: CryptoProfile): Set<Algorithm> = when (profile) {
            CryptoProfile.Modern -> CURRENT.toSet()
            CryptoProfile.PostQuantum -> CURRENT.toSet()
            CryptoProfile.Compatible -> CURRENT.toSet()
            CryptoProfile.Cnsa2 -> CNSA_VERIFYING
            CryptoProfile.Fips -> protectingOf(profile)
        }

        fun curvesOf(profile: CryptoProfile): Set<EllipticCurve> = when (profile) {
            CryptoProfile.Cnsa2 -> setOf(EllipticCurve.P384)
            CryptoProfile.Modern -> EllipticCurve.entries.toSet()
            CryptoProfile.PostQuantum -> EllipticCurve.entries.toSet()
            CryptoProfile.Compatible -> EllipticCurve.entries.toSet()
            CryptoProfile.Fips -> EllipticCurve.entries.toSet()
        }

        fun rsaBitsOf(profile: CryptoProfile): Int = when (profile) {
            CryptoProfile.Compatible -> COMPATIBLE_RSA_BITS
            CryptoProfile.Modern -> MODERN_RSA_BITS
            CryptoProfile.PostQuantum -> MODERN_RSA_BITS
            CryptoProfile.Cnsa2 -> MODERN_RSA_BITS
            CryptoProfile.Fips -> MODERN_RSA_BITS
        }

        fun verifiedRsaBitsOf(profile: CryptoProfile): Int = when (profile) {
            CryptoProfile.Cnsa2 -> MODERN_RSA_BITS
            CryptoProfile.Modern -> COMPATIBLE_RSA_BITS
            CryptoProfile.PostQuantum -> COMPATIBLE_RSA_BITS
            CryptoProfile.Compatible -> COMPATIBLE_RSA_BITS
            CryptoProfile.Fips -> COMPATIBLE_RSA_BITS
        }
    }
}
