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

@file:OptIn(ExperimentalForeignApi::class)

package com.davils.krypt.primitive.internal

import com.davils.krypt.core.LegacyCryptography
import com.davils.krypt.core.algorithm.AeadAlgorithm
import com.davils.krypt.core.algorithm.Algorithm
import com.davils.krypt.core.algorithm.AsymmetricEncryptionAlgorithm
import com.davils.krypt.core.algorithm.DigestAlgorithm
import com.davils.krypt.core.algorithm.KdfAlgorithm
import com.davils.krypt.core.algorithm.KemAlgorithm
import com.davils.krypt.core.algorithm.KeyAgreementAlgorithm
import com.davils.krypt.core.algorithm.KeyFamily
import com.davils.krypt.core.algorithm.KeyType
import com.davils.krypt.core.algorithm.KeyWrapAlgorithm
import com.davils.krypt.core.algorithm.MacAlgorithm
import com.davils.krypt.core.algorithm.SignatureAlgorithm
import com.davils.krypt.primitive.internal.openssl.EVP_ASYM_CIPHER_fetch
import com.davils.krypt.primitive.internal.openssl.EVP_ASYM_CIPHER_free
import com.davils.krypt.primitive.internal.openssl.EVP_CIPHER_fetch
import com.davils.krypt.primitive.internal.openssl.EVP_CIPHER_free
import com.davils.krypt.primitive.internal.openssl.EVP_KDF_fetch
import com.davils.krypt.primitive.internal.openssl.EVP_KDF_free
import com.davils.krypt.primitive.internal.openssl.EVP_KEM_fetch
import com.davils.krypt.primitive.internal.openssl.EVP_KEM_free
import com.davils.krypt.primitive.internal.openssl.EVP_KEYEXCH_fetch
import com.davils.krypt.primitive.internal.openssl.EVP_KEYEXCH_free
import com.davils.krypt.primitive.internal.openssl.EVP_KEYMGMT_fetch
import com.davils.krypt.primitive.internal.openssl.EVP_KEYMGMT_free
import com.davils.krypt.primitive.internal.openssl.EVP_MAC_fetch
import com.davils.krypt.primitive.internal.openssl.EVP_MAC_free
import com.davils.krypt.primitive.internal.openssl.EVP_MD_fetch
import com.davils.krypt.primitive.internal.openssl.EVP_MD_free
import com.davils.krypt.primitive.internal.openssl.EVP_SIGNATURE_fetch
import com.davils.krypt.primitive.internal.openssl.EVP_SIGNATURE_free
import kotlinx.cinterop.CPointed
import kotlinx.cinterop.CPointer
import kotlinx.cinterop.ExperimentalForeignApi

@OptIn(LegacyCryptography::class)
internal object OpenSslProbes {
    fun supports(algorithm: Algorithm): Boolean = when (algorithm) {
        is DigestAlgorithm -> digest(algorithm)
        is MacAlgorithm -> hmac(algorithm.digest)
        is AeadAlgorithm -> cipher(OpenSslNames.aead(algorithm))
        is KeyWrapAlgorithm -> cipher(OpenSslNames.keyWrap(algorithm))
        is KdfAlgorithm -> kdf(algorithm)
        is SignatureAlgorithm -> signature(algorithm)
        is KeyAgreementAlgorithm -> exchange(OpenSslNames.exchange(algorithm))
        is AsymmetricEncryptionAlgorithm -> encryption(algorithm)
        is KemAlgorithm -> kem(algorithm)
    }

    fun supports(type: KeyType): Boolean =
        available(EVP_KEYMGMT_fetch(null, OpenSslNames.keyType(type), null), ::EVP_KEYMGMT_free)

    private fun digest(algorithm: DigestAlgorithm): Boolean =
        available(EVP_MD_fetch(null, OpenSslNames.digest(algorithm), null), ::EVP_MD_free)

    private fun hmac(digest: DigestAlgorithm): Boolean =
        digest(digest) && available(EVP_MAC_fetch(null, OpenSslNames.HMAC, null), ::EVP_MAC_free)

    private fun cipher(name: String): Boolean = available(EVP_CIPHER_fetch(null, name, null), ::EVP_CIPHER_free)

    private fun kdf(algorithm: KdfAlgorithm): Boolean {
        val isBased = !algorithm.isPasswordBased ||
            available(
                EVP_KDF_fetch(null, OpenSslNames.PBKDF2, null),
                ::EVP_KDF_free,
            )
        return isBased && hmac(algorithm.digest)
    }

    private fun signature(algorithm: SignatureAlgorithm): Boolean {
        val hasDigest = algorithm.digest?.let(::digest) ?: true
        val signature = EVP_SIGNATURE_fetch(null, OpenSslNames.signature(algorithm), null)
        return available(signature, ::EVP_SIGNATURE_free) && hasDigest
    }

    private fun exchange(name: String): Boolean = available(EVP_KEYEXCH_fetch(null, name, null), ::EVP_KEYEXCH_free)

    private fun encryption(algorithm: AsymmetricEncryptionAlgorithm): Boolean {
        val hasDigest = algorithm.digest?.let(::digest) ?: true
        val cipher = EVP_ASYM_CIPHER_fetch(null, OpenSslNames.RSA, null)
        return available(cipher, ::EVP_ASYM_CIPHER_free) && hasDigest
    }

    private fun kem(algorithm: KemAlgorithm): Boolean {
        val name = OpenSslNames.kem(algorithm)
        val isLattice = algorithm.family == KeyFamily.MlKem
        return available(EVP_KEM_fetch(null, name, null), ::EVP_KEM_free).takeIf { isLattice } ?: exchange(name)
    }

    private inline fun <T : CPointed> available(fetched: CPointer<T>?, free: (CPointer<T>) -> Unit): Boolean {
        val found = fetched ?: return false
        free(found)
        return true
    }
}
