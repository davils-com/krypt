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

package com.davils.krypt.primitive

import com.davils.krypt.core.algorithm.KemAlgorithm
import com.davils.krypt.core.algorithm.SignatureAlgorithm

/**
 * How ready the running platform is for post-quantum cryptography: which signatures and KEMs that resist a quantum
 * computer it runs, pure and composite, and whether it runs the defaults of the crypto policy.
 *
 * A platform that is not [isReady] refuses the default operations of the policy with an
 * [UnsupportedAlgorithmException]; krypt never falls back to a classical algorithm by itself. A browser without ML-DSA
 * and ML-KEM in its WebCrypto, or a JVM whose provider signs ML-DSA without a context, which composite ML-DSA needs,
 * is not ready under `Modern`.
 *
 * @param signatures the post-quantum and composite signature algorithms the platform runs.
 * @param kems the post-quantum and hybrid KEMs the platform runs.
 * @property isDefaultSignatureAvailable whether the platform runs the default signature algorithm of the policy.
 * @property isDefaultKemAvailable whether the platform runs the default KEM of the policy.
 * @since 2.0.0
 */
public class PostQuantumReadiness internal constructor(
    signatures: List<SignatureAlgorithm>,
    kems: List<KemAlgorithm>,
    public val isDefaultSignatureAvailable: Boolean,
    public val isDefaultKemAvailable: Boolean,
) {
    /**
     * The post-quantum and composite signature algorithms the platform runs, in catalogue order.
     *
     * @since 2.0.0
     */
    public val signatures: List<SignatureAlgorithm> = signatures.toList()

    /**
     * The post-quantum and hybrid KEMs the platform runs, in catalogue order.
     *
     * @since 2.0.0
     */
    public val kems: List<KemAlgorithm> = kems.toList()

    /**
     * Whether the platform runs both the default signature algorithm and the default KEM of the policy.
     *
     * @since 2.0.0
     */
    public val isReady: Boolean get() = isDefaultSignatureAvailable && isDefaultKemAvailable

    private val values: List<Any> get() = listOf(signatures, kems, isDefaultSignatureAvailable, isDefaultKemAvailable)

    /**
     * Compares every property.
     *
     * @param other the other object.
     * @return true if [other] reports the same readiness.
     * @since 2.0.0
     */
    override fun equals(other: Any?): Boolean = other is PostQuantumReadiness && values == other.values

    /**
     * Hashes every property.
     *
     * @return the hash code.
     * @since 2.0.0
     */
    override fun hashCode(): Int = values.hashCode()

    /**
     * Shows the readiness.
     *
     * @return the readiness as text.
     * @since 2.0.0
     */
    override fun toString(): String {
        val signatureNames = signatures.map { algorithm -> algorithm.algorithmName }
        val kemNames = kems.map { algorithm -> algorithm.algorithmName }
        return "PostQuantumReadiness(isReady=$isReady, signatures=$signatureNames, kems=$kemNames)"
    }
}
