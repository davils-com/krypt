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

package com.davils.krypt.jose.internal

import com.davils.krypt.asn1.ObjectIdentifier
import com.davils.krypt.core.algorithm.KeyType

private const val SEED_BYTES: Int = 32

internal enum class AkpKey(
    val algorithmName: String,
    val objectIdentifier: ObjectIdentifier,
    val type: KeyType,
    val publicBytes: Int,
    val isComposite: Boolean,
) {
    MlDsa44(
        algorithmName = "ML-DSA-44",
        objectIdentifier = ObjectIdentifier.of("2.16.840.1.101.3.4.3.17"),
        type = KeyType.MlDsa44,
        publicBytes = 1_312,
        isComposite = false,
    ),
    MlDsa65(
        algorithmName = "ML-DSA-65",
        objectIdentifier = ObjectIdentifier.of("2.16.840.1.101.3.4.3.18"),
        type = KeyType.MlDsa65,
        publicBytes = 1_952,
        isComposite = false,
    ),
    MlDsa87(
        algorithmName = "ML-DSA-87",
        objectIdentifier = ObjectIdentifier.of("2.16.840.1.101.3.4.3.19"),
        type = KeyType.MlDsa87,
        publicBytes = 2_592,
        isComposite = false,
    ),
    MlDsa44Es256(
        algorithmName = "ML-DSA-44-ES256",
        objectIdentifier = ObjectIdentifier.of("1.3.6.1.5.5.7.6.40"),
        type = KeyType.MlDsa44EcdsaP256,
        publicBytes = 1_377,
        isComposite = true,
    ),
    MlDsa65Es256(
        algorithmName = "ML-DSA-65-ES256",
        objectIdentifier = ObjectIdentifier.of("1.3.6.1.5.5.7.6.45"),
        type = KeyType.MlDsa65EcdsaP256,
        publicBytes = 2_017,
        isComposite = true,
    ),
    MlDsa65Es384(
        algorithmName = "ML-DSA-65-ES384",
        objectIdentifier = ObjectIdentifier.of("1.3.6.1.5.5.7.6.46"),
        type = KeyType.MlDsa65EcdsaP384,
        publicBytes = 2_049,
        isComposite = true,
    ),
    MlDsa87Es384(
        algorithmName = "ML-DSA-87-ES384",
        objectIdentifier = ObjectIdentifier.of("1.3.6.1.5.5.7.6.49"),
        type = KeyType.MlDsa87EcdsaP384,
        publicBytes = 2_689,
        isComposite = true,
    ),
    MlDsa44Ed25519(
        algorithmName = "ML-DSA-44-Ed25519",
        objectIdentifier = ObjectIdentifier.of("1.3.6.1.5.5.7.6.39"),
        type = KeyType.MlDsa44Ed25519,
        publicBytes = 1_344,
        isComposite = true,
    ),
    ;

    val seedBytes: Int get() = SEED_BYTES

    fun isPrivateSized(size: Int): Boolean = when (isComposite) {
        true -> size in SEED_BYTES + 1..SEED_BYTES + MAXIMUM_TRADITIONAL_BYTES
        false -> size == SEED_BYTES
    }

    companion object {
        private const val MAXIMUM_TRADITIONAL_BYTES: Int = 128

        fun of(name: String?): AkpKey? = entries.firstOrNull { key -> key.algorithmName == name }

        fun of(objectIdentifier: ObjectIdentifier): AkpKey? =
            entries.firstOrNull { key -> key.objectIdentifier == objectIdentifier }
    }
}
