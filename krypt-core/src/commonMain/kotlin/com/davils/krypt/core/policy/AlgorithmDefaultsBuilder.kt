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
import com.davils.krypt.core.algorithm.AeadAlgorithm
import com.davils.krypt.core.algorithm.DigestAlgorithm
import com.davils.krypt.core.algorithm.KdfAlgorithm
import com.davils.krypt.core.algorithm.KemAlgorithm
import com.davils.krypt.core.algorithm.KeyWrapAlgorithm
import com.davils.krypt.core.algorithm.MacAlgorithm
import com.davils.krypt.core.algorithm.SignatureAlgorithm

/**
 * Changes the [AlgorithmDefaults] of a policy inside [CryptoPolicyBuilder.defaults]; each property starts at the
 * default of the profile.
 *
 * @since 2.0.0
 */
@DavilsDsl
public class AlgorithmDefaultsBuilder internal constructor(profile: CryptoProfile) {
    private val isTraditional: Boolean = profile == CryptoProfile.Compatible

    /**
     * See [AlgorithmDefaults.signature].
     *
     * @since 2.0.0
     */
    public var signature: SignatureAlgorithm = signatureOf(profile)

    /**
     * See [AlgorithmDefaults.kem].
     *
     * @since 2.0.0
     */
    public var kem: KemAlgorithm = kemOf(profile)

    /**
     * See [AlgorithmDefaults.aead].
     *
     * @since 2.0.0
     */
    public var aead: AeadAlgorithm = AeadAlgorithm.Aes256Gcm

    /**
     * See [AlgorithmDefaults.keyWrap].
     *
     * @since 2.0.0
     */
    public var keyWrap: KeyWrapAlgorithm = KeyWrapAlgorithm.Aes256Kw

    /**
     * See [AlgorithmDefaults.digest].
     *
     * @since 2.0.0
     */
    public var digest: DigestAlgorithm = DigestAlgorithm.Sha256.takeIf { isTraditional } ?: DigestAlgorithm.Sha384

    /**
     * See [AlgorithmDefaults.mac].
     *
     * @since 2.0.0
     */
    public var mac: MacAlgorithm = MacAlgorithm.HmacSha256.takeIf { isTraditional } ?: MacAlgorithm.HmacSha384

    /**
     * See [AlgorithmDefaults.kdf].
     *
     * @since 2.0.0
     */
    public var kdf: KdfAlgorithm = KdfAlgorithm.HkdfSha256.takeIf { isTraditional } ?: KdfAlgorithm.HkdfSha384

    /**
     * See [AlgorithmDefaults.passwordKdf].
     *
     * @since 2.0.0
     */
    public var passwordKdf: KdfAlgorithm =
        KdfAlgorithm.Pbkdf2Sha256.takeIf { isTraditional } ?: KdfAlgorithm.Pbkdf2Sha512

    internal fun build(): AlgorithmDefaults = AlgorithmDefaults(this)

    private companion object {
        fun signatureOf(profile: CryptoProfile): SignatureAlgorithm = when (profile) {
            CryptoProfile.Modern -> SignatureAlgorithm.MlDsa87EcdsaP384Sha512
            CryptoProfile.PostQuantum -> SignatureAlgorithm.MlDsa87EcdsaP384Sha512
            CryptoProfile.Fips -> SignatureAlgorithm.MlDsa87EcdsaP384Sha512
            CryptoProfile.Cnsa2 -> SignatureAlgorithm.MlDsa87
            CryptoProfile.Compatible -> SignatureAlgorithm.Ed25519
        }

        fun kemOf(profile: CryptoProfile): KemAlgorithm = when (profile) {
            CryptoProfile.Modern -> KemAlgorithm.MlKem1024P384
            CryptoProfile.PostQuantum -> KemAlgorithm.MlKem1024P384
            CryptoProfile.Fips -> KemAlgorithm.MlKem1024P384
            CryptoProfile.Cnsa2 -> KemAlgorithm.MlKem1024
            CryptoProfile.Compatible -> KemAlgorithm.DhkemX25519
        }
    }
}
