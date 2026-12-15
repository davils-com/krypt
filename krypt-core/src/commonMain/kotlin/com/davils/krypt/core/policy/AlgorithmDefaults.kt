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

import com.davils.krypt.core.algorithm.AeadAlgorithm
import com.davils.krypt.core.algorithm.Algorithm
import com.davils.krypt.core.algorithm.DigestAlgorithm
import com.davils.krypt.core.algorithm.KdfAlgorithm
import com.davils.krypt.core.algorithm.KemAlgorithm
import com.davils.krypt.core.algorithm.KeyWrapAlgorithm
import com.davils.krypt.core.algorithm.MacAlgorithm
import com.davils.krypt.core.algorithm.SignatureAlgorithm

/**
 * The algorithms krypt takes when a caller names none, one for each kind of operation.
 *
 * Every module asks these defaults instead of a constant of its own, so one policy decides what a whole application
 * uses. The [profile][CryptoProfile] sets them, [CryptoPolicyBuilder.defaults] changes them, and a policy is refused
 * when it does not permit one of its own defaults for anything new.
 *
 * @since 2.0.0
 */
public class AlgorithmDefaults internal constructor(builder: AlgorithmDefaultsBuilder) {
    /**
     * The signature of a new signing key and of a signer that names no algorithm.
     *
     * @since 2.0.0
     */
    public val signature: SignatureAlgorithm = builder.signature

    /**
     * The key encapsulation of a new recipient key, of HPKE and of the recipients of CMS and KRYPT/1.
     *
     * @since 2.0.0
     */
    public val kem: KemAlgorithm = builder.kem

    /**
     * The authenticated encryption of new data.
     *
     * @since 2.0.0
     */
    public val aead: AeadAlgorithm = builder.aead

    /**
     * The key wrap of a new wrapped key.
     *
     * @since 2.0.0
     */
    public val keyWrap: KeyWrapAlgorithm = builder.keyWrap

    /**
     * The digest of a new hash, fingerprint or pre-hash.
     *
     * @since 2.0.0
     */
    public val digest: DigestAlgorithm = builder.digest

    /**
     * The MAC of a new MAC key.
     *
     * @since 2.0.0
     */
    public val mac: MacAlgorithm = builder.mac

    /**
     * The key derivation of a new derived key.
     *
     * @since 2.0.0
     */
    public val kdf: KdfAlgorithm = builder.kdf

    /**
     * The password derivation of a new password hash or password based encryption.
     *
     * @since 2.0.0
     */
    public val passwordKdf: KdfAlgorithm = builder.passwordKdf

    /**
     * Every default, in the order of the properties.
     *
     * @since 2.0.0
     */
    public val all: List<Algorithm> =
        listOf(signature, kem, aead, keyWrap, digest, mac, kdf, passwordKdf)

    /**
     * Names every default.
     *
     * @since 2.0.0
     */
    override fun toString(): String =
        "AlgorithmDefaults(signature=${signature.algorithmName}, kem=${kem.algorithmName}, " +
            "aead=${aead.algorithmName}, keyWrap=${keyWrap.algorithmName}, digest=${digest.algorithmName}, " +
            "mac=${mac.algorithmName}, kdf=${kdf.algorithmName}, passwordKdf=${passwordKdf.algorithmName})"
}
