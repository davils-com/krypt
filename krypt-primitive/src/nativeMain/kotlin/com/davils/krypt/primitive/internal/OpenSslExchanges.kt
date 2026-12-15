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
import com.davils.krypt.core.algorithm.AsymmetricEncryptionAlgorithm
import com.davils.krypt.primitive.internal.openssl.EVP_PKEY_CTX
import com.davils.krypt.primitive.internal.openssl.EVP_PKEY_decapsulate
import com.davils.krypt.primitive.internal.openssl.EVP_PKEY_decapsulate_init
import com.davils.krypt.primitive.internal.openssl.EVP_PKEY_decrypt
import com.davils.krypt.primitive.internal.openssl.EVP_PKEY_decrypt_init_ex
import com.davils.krypt.primitive.internal.openssl.EVP_PKEY_derive
import com.davils.krypt.primitive.internal.openssl.EVP_PKEY_derive_init
import com.davils.krypt.primitive.internal.openssl.EVP_PKEY_derive_set_peer_ex
import com.davils.krypt.primitive.internal.openssl.EVP_PKEY_encapsulate
import com.davils.krypt.primitive.internal.openssl.EVP_PKEY_encapsulate_init
import com.davils.krypt.primitive.internal.openssl.EVP_PKEY_encrypt
import com.davils.krypt.primitive.internal.openssl.EVP_PKEY_encrypt_init_ex
import com.davils.krypt.primitive.internal.openssl.OSSL_ASYM_CIPHER_PARAM_MGF1_DIGEST
import com.davils.krypt.primitive.internal.openssl.OSSL_ASYM_CIPHER_PARAM_OAEP_DIGEST
import com.davils.krypt.primitive.internal.openssl.OSSL_ASYM_CIPHER_PARAM_PAD_MODE
import com.davils.krypt.primitive.internal.openssl.OSSL_PARAM
import com.davils.krypt.primitive.internal.openssl.OSSL_PKEY_RSA_PAD_MODE_OAEP
import com.davils.krypt.primitive.internal.openssl.OSSL_PKEY_RSA_PAD_MODE_PKCSV15
import com.davils.krypt.primitive.key.PrivateKey
import com.davils.krypt.primitive.key.PublicKey
import kotlinx.cinterop.CPointer
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.MemScope
import kotlinx.cinterop.ULongVar
import kotlinx.cinterop.alloc
import kotlinx.cinterop.memScoped
import kotlinx.cinterop.ptr
import kotlinx.cinterop.value

internal object OpenSslExchanges {
    private const val AGREE: String = "agree on a secret"
    private const val ENCAPSULATE: String = "encapsulate a secret"
    private const val DECAPSULATE: String = "decapsulate a secret"
    private const val ENCRYPT: String = "encrypt"
    private const val DECRYPT: String = "decrypt"

    fun agree(privateKey: PrivateKey, publicKey: PublicKey): ByteArray? = refusing {
        OpenSslKeys.withPrivate(privateKey) { own ->
            OpenSslKeys.withPublic(publicKey) { peer ->
                OpenSslPairs.withContext(own, AGREE) { context ->
                    succeeded(EVP_PKEY_derive_init(context), AGREE)
                    succeeded(EVP_PKEY_derive_set_peer_ex(context, peer, 1), AGREE)
                    measured(AGREE) { output, length -> EVP_PKEY_derive(context, output, length) }
                }
            }
        }
    }

    fun encapsulate(publicKey: PublicKey): Pair<ByteArray, ByteArray> {
        val encapsulated = refusing {
            OpenSslKeys.withPublic(publicKey) { pkey ->
                OpenSslPairs.withContext(pkey, ENCAPSULATE) { context ->
                    succeeded(EVP_PKEY_encapsulate_init(context, null), ENCAPSULATE)
                    encapsulateWith(context)
                }
            }
        }
        return encapsulated ?: throw platformRefusal()
    }

    fun decapsulate(privateKey: PrivateKey, encapsulated: ByteArray): ByteArray? = refusing {
        OpenSslKeys.withPrivate(privateKey) { pkey ->
            OpenSslPairs.withContext(pkey, DECAPSULATE) { context ->
                succeeded(EVP_PKEY_decapsulate_init(context, null), DECAPSULATE)
                encapsulated.pinnedBytes { input ->
                    measured(DECAPSULATE) { output, length ->
                        EVP_PKEY_decapsulate(context, output, length, input, encapsulated.length)
                    }
                }
            }
        }
    }

    fun encrypt(algorithm: AsymmetricEncryptionAlgorithm, publicKey: PublicKey, data: ByteArray): ByteArray {
        val encrypted = refusing {
            OpenSslKeys.withPublic(publicKey) { pkey ->
                OpenSslPairs.withContext(pkey, ENCRYPT) { context ->
                    memScoped { succeeded(EVP_PKEY_encrypt_init_ex(context, paddingOf(algorithm)), ENCRYPT) }
                    data.pinnedBytes { input ->
                        measured(ENCRYPT) { output, length ->
                            EVP_PKEY_encrypt(context, output, length, input, data.length)
                        }
                    }
                }
            }
        }
        return encrypted ?: throw platformRefusal()
    }

    fun decrypt(algorithm: AsymmetricEncryptionAlgorithm, privateKey: PrivateKey, data: ByteArray): ByteArray? =
        refusing {
            OpenSslKeys.withPrivate(privateKey) { pkey ->
                OpenSslPairs.withContext(pkey, DECRYPT) { context ->
                    memScoped { succeeded(EVP_PKEY_decrypt_init_ex(context, paddingOf(algorithm)), DECRYPT) }
                    data.pinnedBytes { input ->
                        measured(DECRYPT) { output, length ->
                            EVP_PKEY_decrypt(context, output, length, input, data.length)
                        }
                    }
                }
            }
        }

    private fun encapsulateWith(context: CPointer<EVP_PKEY_CTX>): Pair<ByteArray, ByteArray> = memScoped {
        val wrappedLength = alloc<ULongVar>()
        val secretLength = alloc<ULongVar>()
        succeeded(EVP_PKEY_encapsulate(context, null, wrappedLength.ptr, null, secretLength.ptr), ENCAPSULATE)
        val wrapped = ByteArray(wrappedLength.value.toInt())
        val secret = ByteArray(secretLength.value.toInt())
        wrapped.pinnedBytes { wrappedBytes ->
            secret.pinnedBytes { secretBytes ->
                val filled = EVP_PKEY_encapsulate(
                    ctx = context,
                    wrappedkey = wrappedBytes,
                    wrappedkeylen = wrappedLength.ptr,
                    genkey = secretBytes,
                    genkeylen = secretLength.ptr,
                )
                succeeded(filled, ENCAPSULATE)
            }
        }
        secret to wrapped
    }

    @OptIn(LegacyCryptography::class)
    private fun MemScope.paddingOf(algorithm: AsymmetricEncryptionAlgorithm): CPointer<OSSL_PARAM> {
        val values = OpenSslParams(this)
        val digest = algorithm.digest
        val mode = digest?.let { OSSL_PKEY_RSA_PAD_MODE_OAEP } ?: OSSL_PKEY_RSA_PAD_MODE_PKCSV15
        values.text(OSSL_ASYM_CIPHER_PARAM_PAD_MODE, mode)
        digest?.let { found ->
            values.text(OSSL_ASYM_CIPHER_PARAM_OAEP_DIGEST, OpenSslNames.digest(found))
            values.text(OSSL_ASYM_CIPHER_PARAM_MGF1_DIGEST, OpenSslNames.digest(found))
        }
        return values.build()
    }
}
