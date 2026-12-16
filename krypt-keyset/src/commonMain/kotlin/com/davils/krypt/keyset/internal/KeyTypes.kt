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

package com.davils.krypt.keyset.internal

import com.davils.krypt.core.algorithm.DigestAlgorithm
import com.davils.krypt.core.algorithm.KemAlgorithm
import com.davils.krypt.core.algorithm.KeyFamily
import com.davils.krypt.core.algorithm.KeyType
import com.davils.krypt.core.algorithm.SignatureAlgorithm
import com.davils.krypt.primitive.key.PublicKey

internal object KeyTypes {
    val SIGNING: Set<KeyType> = setOf(
        KeyType.Ed25519,
        KeyType.Ed448,
        KeyType.P256,
        KeyType.P384,
        KeyType.P521,
        KeyType.Rsa2048,
        KeyType.Rsa3072,
        KeyType.Rsa4096,
        KeyType.MlDsa44,
        KeyType.MlDsa65,
        KeyType.MlDsa87,
        KeyType.MlDsa44EcdsaP256,
        KeyType.MlDsa44Ed25519,
        KeyType.MlDsa65EcdsaP256,
        KeyType.MlDsa65EcdsaP384,
        KeyType.MlDsa65Ed25519,
        KeyType.MlDsa87EcdsaP384,
        KeyType.SlhDsaSha2Small128,
        KeyType.SlhDsaSha2Fast128,
        KeyType.SlhDsaSha2Small192,
        KeyType.SlhDsaSha2Fast192,
        KeyType.SlhDsaSha2Small256,
        KeyType.SlhDsaSha2Fast256,
        KeyType.SlhDsaShakeSmall128,
        KeyType.SlhDsaShakeFast128,
        KeyType.SlhDsaShakeSmall192,
        KeyType.SlhDsaShakeFast192,
        KeyType.SlhDsaShakeSmall256,
        KeyType.SlhDsaShakeFast256,
    )

    private val CURVES: Map<DigestAlgorithm?, KeyType> = mapOf(
        DigestAlgorithm.Sha256 to KeyType.P256,
        DigestAlgorithm.Sha384 to KeyType.P384,
        DigestAlgorithm.Sha512 to KeyType.P521,
    )

    private val KEMS: Map<KemAlgorithm, KeyType> = mapOf(
        KemAlgorithm.DhkemX25519 to KeyType.X25519,
        KemAlgorithm.DhkemP256 to KeyType.P256,
        KemAlgorithm.DhkemP384 to KeyType.P384,
        KemAlgorithm.DhkemP521 to KeyType.P521,
        KemAlgorithm.MlKem768 to KeyType.MlKem768,
        KemAlgorithm.MlKem1024 to KeyType.MlKem1024,
        KemAlgorithm.MlKem768X25519 to KeyType.MlKem768X25519,
        KemAlgorithm.MlKem1024P384 to KeyType.MlKem1024P384,
    )

    fun ofKem(kem: KemAlgorithm): KeyType = KEMS.getValue(kem)

    fun ofSignature(algorithm: SignatureAlgorithm): KeyType {
        val named = SIGNING.firstOrNull { type ->
            type.family == algorithm.family && algorithm.name.startsWith(type.name)
        }
        val found = named ?: CURVES[algorithm.digest].takeIf { algorithm.family == KeyFamily.Ec }
            ?: KeyType.Rsa3072.takeIf { algorithm.family == KeyFamily.Rsa }
        return requireNotNull(found) { "No key type signs with ${algorithm.algorithmName}" }
    }

    fun matches(type: KeyType, key: PublicKey): Boolean = matches(
        type = type,
        family = key.family,
        bits = key.bits,
        curve = key.curve,
    )

    fun matches(type: KeyType, family: Any, bits: Int, curve: Any?): Boolean =
        listOf(type.family, type.bits, type.curve) == listOf(family, bits, curve)
}
