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

import com.davils.krypt.core.algorithm.KeyFamily
import com.davils.krypt.jose.JoseKey
import com.davils.krypt.jose.jwk.KeyOperation
import com.davils.krypt.primitive.key.PrivateKey
import com.davils.krypt.primitive.key.PublicKey
import com.davils.krypt.primitive.key.SecretKey

private const val BYTE_BITS: Int = 8

internal fun isPairOf(privateKey: PrivateKey, publicKey: PublicKey): Boolean =
    privateKey.family == publicKey.family && privateKey.curve == publicKey.curve

internal fun publicOf(key: JoseKey): PublicKey? = when (key) {
    is JoseKey.Public -> key.key
    is JoseKey.Private, is JoseKey.Secret, is JoseKey.Password -> null
}

internal fun privateOf(key: JoseKey): PrivateKey? = when (key) {
    is JoseKey.Private -> key.key
    is JoseKey.Public, is JoseKey.Secret, is JoseKey.Password -> null
}

internal fun secretOf(key: JoseKey): SecretKey? = when (key) {
    is JoseKey.Secret -> key.key
    is JoseKey.Public, is JoseKey.Private, is JoseKey.Password -> null
}

internal fun rsaKey(key: JoseKey): PrivateKey? = privateOf(key)?.takeIf { found -> found.family == KeyFamily.Rsa }

internal fun fittingSecret(key: JoseKey, bytes: Int): SecretKey? =
    secretOf(key)?.takeIf { found -> found.bits == bytes * BYTE_BITS }

internal val SIGNING: Set<KeyOperation> = setOf(KeyOperation.Sign)

internal val VERIFYING: Set<KeyOperation> = setOf(KeyOperation.Verify)

internal val ENCRYPTING: Set<KeyOperation> =
    setOf(KeyOperation.Encrypt, KeyOperation.WrapKey, KeyOperation.DeriveKey, KeyOperation.DeriveBits)

internal val DECRYPTING: Set<KeyOperation> =
    setOf(KeyOperation.Decrypt, KeyOperation.UnwrapKey, KeyOperation.DeriveKey, KeyOperation.DeriveBits)

internal fun isUsable(key: JoseKey, operations: Set<KeyOperation>, algorithms: Set<String>): Boolean {
    val use = key.use
    val isUseFit = use == null || operations.all { operation -> operation.use == use }
    val isOperationFit = key.operations.isEmpty() || key.operations.any { operation -> operation in operations }
    val algorithm = key.algorithm
    return isUseFit && isOperationFit && (algorithm == null || algorithm in algorithms)
}
