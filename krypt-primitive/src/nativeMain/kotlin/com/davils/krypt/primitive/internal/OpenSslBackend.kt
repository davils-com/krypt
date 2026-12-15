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

package com.davils.krypt.primitive.internal

import com.davils.krypt.core.SecretBytes
import com.davils.krypt.core.SecretText
import com.davils.krypt.core.algorithm.AeadAlgorithm
import com.davils.krypt.core.algorithm.Algorithm
import com.davils.krypt.core.algorithm.AsymmetricEncryptionAlgorithm
import com.davils.krypt.core.algorithm.DigestAlgorithm
import com.davils.krypt.core.algorithm.KemAlgorithm
import com.davils.krypt.core.algorithm.KeyAgreementAlgorithm
import com.davils.krypt.core.algorithm.KeyFamily
import com.davils.krypt.core.algorithm.KeyType
import com.davils.krypt.core.algorithm.KeyWrapAlgorithm
import com.davils.krypt.core.algorithm.MacAlgorithm
import com.davils.krypt.core.algorithm.SignatureAlgorithm
import com.davils.krypt.primitive.key.KeyPair
import com.davils.krypt.primitive.key.PrivateKey
import com.davils.krypt.primitive.key.PublicKey
import com.davils.krypt.primitive.key.SecretKey

internal class OpenSslBackend : Backend {
    init {
        OpenSslRuntime.requireModern()
    }

    override val name: String = "OpenSSL"

    override val platform: String = OpenSslRuntime.version

    override val hasIncrementalDigest: Boolean = true

    override suspend fun supports(algorithm: Algorithm): Boolean = OpenSslProbes.supports(algorithm)

    override suspend fun supports(type: KeyType): Boolean = OpenSslProbes.supports(type)

    override suspend fun digest(algorithm: DigestAlgorithm, data: ByteArray): ByteArray =
        OpenSslDigests.digest(algorithm, data)

    override fun incrementalDigest(algorithm: DigestAlgorithm): IncrementalDigest = OpenSslDigest(algorithm)

    override suspend fun mac(algorithm: MacAlgorithm, key: SecretKey, data: ByteArray): ByteArray =
        OpenSslDigests.mac(algorithm, key, data)

    override suspend fun seal(
        algorithm: AeadAlgorithm,
        key: SecretKey,
        nonce: ByteArray,
        aad: ByteArray,
        plaintext: ByteArray,
    ): ByteArray = OpenSslCiphers.seal(
        algorithm = algorithm,
        key = key,
        nonce = nonce,
        aad = aad,
        plaintext = plaintext,
    )

    override suspend fun open(
        algorithm: AeadAlgorithm,
        key: SecretKey,
        nonce: ByteArray,
        aad: ByteArray,
        ciphertext: ByteArray,
    ): ByteArray? =
        OpenSslCiphers.open(algorithm = algorithm, key = key, nonce = nonce, aad = aad, ciphertext = ciphertext)

    override suspend fun aesCbcEncrypt(key: SecretBytes, iv: ByteArray, data: ByteArray): ByteArray =
        OpenSslCiphers.cbcEncrypt(key = key, iv = iv, data = data)

    override suspend fun aesCbcDecrypt(key: SecretBytes, iv: ByteArray, data: ByteArray): ByteArray? =
        OpenSslCiphers.cbcDecrypt(key = key, iv = iv, data = data)

    override suspend fun wrap(algorithm: KeyWrapAlgorithm, kek: SecretKey, key: ByteArray): ByteArray =
        OpenSslCiphers.wrap(algorithm, kek, key)

    override suspend fun unwrap(algorithm: KeyWrapAlgorithm, kek: SecretKey, wrapped: ByteArray): ByteArray? =
        OpenSslCiphers.unwrap(algorithm, kek, wrapped)

    override suspend fun pbkdf2(
        digest: DigestAlgorithm,
        password: SecretText,
        salt: ByteArray,
        iterations: Int,
        length: Int,
    ): ByteArray = OpenSslDigests.pbkdf2(
        digest = digest,
        password = password,
        salt = salt,
        iterations = iterations,
        length = length,
    )

    override suspend fun generate(type: KeyType): KeyPair = OpenSslPairs.generate(type)

    override suspend fun sign(algorithm: SignatureAlgorithm, key: PrivateKey, data: ByteArray): ByteArray =
        OpenSslSignatures.sign(algorithm, key, data)

    override suspend fun verify(
        algorithm: SignatureAlgorithm,
        key: PublicKey,
        data: ByteArray,
        signature: ByteArray,
    ): Boolean = OpenSslSignatures.verify(algorithm = algorithm, key = key, data = data, signature = signature)

    override suspend fun supportsContext(algorithm: SignatureAlgorithm): Boolean =
        algorithm.family == KeyFamily.MlDsa && supports(algorithm)

    override suspend fun signWithContext(
        algorithm: SignatureAlgorithm,
        key: PrivateKey,
        data: ByteArray,
        context: ByteArray,
    ): ByteArray = OpenSslSignatures.sign(algorithm = algorithm, key = key, data = data, context = context)

    override suspend fun verifyWithContext(
        algorithm: SignatureAlgorithm,
        key: PublicKey,
        data: ByteArray,
        signature: ByteArray,
        context: ByteArray,
    ): Boolean = OpenSslSignatures.verify(
        algorithm = algorithm,
        key = key,
        data = data,
        signature = signature,
        context = context,
    )

    override suspend fun agree(
        algorithm: KeyAgreementAlgorithm,
        privateKey: PrivateKey,
        publicKey: PublicKey,
    ): ByteArray? = OpenSslExchanges.agree(privateKey, publicKey)

    override suspend fun encapsulate(algorithm: KemAlgorithm, publicKey: PublicKey): Pair<ByteArray, ByteArray> =
        OpenSslExchanges.encapsulate(publicKey)

    override suspend fun decapsulate(
        algorithm: KemAlgorithm,
        privateKey: PrivateKey,
        encapsulated: ByteArray,
    ): ByteArray? = OpenSslExchanges.decapsulate(privateKey, encapsulated)

    override suspend fun encrypt(
        algorithm: AsymmetricEncryptionAlgorithm,
        publicKey: PublicKey,
        data: ByteArray,
    ): ByteArray = OpenSslExchanges.encrypt(algorithm, publicKey, data)

    override suspend fun decrypt(
        algorithm: AsymmetricEncryptionAlgorithm,
        privateKey: PrivateKey,
        data: ByteArray,
    ): ByteArray? = OpenSslExchanges.decrypt(algorithm, privateKey, data)
}
