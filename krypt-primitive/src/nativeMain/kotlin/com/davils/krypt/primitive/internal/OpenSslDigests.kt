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

import com.davils.krypt.core.SecretText
import com.davils.krypt.core.algorithm.DigestAlgorithm
import com.davils.krypt.core.algorithm.MacAlgorithm
import com.davils.krypt.primitive.UnsupportedAlgorithmException
import com.davils.krypt.primitive.internal.openssl.EVP_KDF_CTX
import com.davils.krypt.primitive.internal.openssl.EVP_KDF_CTX_free
import com.davils.krypt.primitive.internal.openssl.EVP_KDF_CTX_new
import com.davils.krypt.primitive.internal.openssl.EVP_KDF_derive
import com.davils.krypt.primitive.internal.openssl.EVP_KDF_fetch
import com.davils.krypt.primitive.internal.openssl.EVP_KDF_free
import com.davils.krypt.primitive.internal.openssl.EVP_MAC_CTX_free
import com.davils.krypt.primitive.internal.openssl.EVP_MAC_CTX_new
import com.davils.krypt.primitive.internal.openssl.EVP_MAC_fetch
import com.davils.krypt.primitive.internal.openssl.EVP_MAC_final
import com.davils.krypt.primitive.internal.openssl.EVP_MAC_free
import com.davils.krypt.primitive.internal.openssl.EVP_MAC_init
import com.davils.krypt.primitive.internal.openssl.EVP_MAC_update
import com.davils.krypt.primitive.internal.openssl.OSSL_KDF_PARAM_DIGEST
import com.davils.krypt.primitive.internal.openssl.OSSL_KDF_PARAM_ITER
import com.davils.krypt.primitive.internal.openssl.OSSL_KDF_PARAM_PASSWORD
import com.davils.krypt.primitive.internal.openssl.OSSL_KDF_PARAM_PKCS5
import com.davils.krypt.primitive.internal.openssl.OSSL_KDF_PARAM_SALT
import com.davils.krypt.primitive.internal.openssl.OSSL_MAC_PARAM_DIGEST
import com.davils.krypt.primitive.key.SecretKey
import kotlinx.cinterop.CPointer
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.ULongVar
import kotlinx.cinterop.alloc
import kotlinx.cinterop.memScoped
import kotlinx.cinterop.ptr

internal object OpenSslDigests {
    private const val MAC: String = "compute a MAC"
    private const val DERIVE: String = "derive a key"

    fun digest(algorithm: DigestAlgorithm, data: ByteArray): ByteArray = OpenSslDigest(algorithm).use { digest ->
        digest.update(bytes = data, offset = 0, length = data.size)
        digest.finish()
    }

    fun mac(algorithm: MacAlgorithm, key: SecretKey, data: ByteArray): ByteArray {
        val fetched = EVP_MAC_fetch(null, OpenSslNames.HMAC, null)
            ?: throw UnsupportedAlgorithmException(algorithm.algorithmName)
        return fetched.freeing(::EVP_MAC_free) { mac ->
            val context = EVP_MAC_CTX_new(mac).orRefuse(MAC)
            context.freeing(::EVP_MAC_CTX_free) { macContext ->
                memScoped {
                    val digest = OpenSslNames.digest(algorithm.digest)
                    val settings = OpenSslParams(this)
                    settings.text(OSSL_MAC_PARAM_DIGEST, digest)
                    val parameters = settings.build()
                    key.reveal { secret ->
                        secret.pinnedBytes { bytes ->
                            succeeded(EVP_MAC_init(macContext, bytes, secret.length, parameters), MAC)
                        }
                    }
                    data.pinnedBytes { bytes ->
                        succeeded(EVP_MAC_update(macContext, bytes, data.length), MAC)
                    }
                    val output = ByteArray(algorithm.digest.outputBytes)
                    val written = alloc<ULongVar>()
                    output.pinnedBytes { bytes ->
                        succeeded(EVP_MAC_final(macContext, bytes, written.ptr, output.length), MAC)
                    }
                    output
                }
            }
        }
    }

    fun pbkdf2(
        digest: DigestAlgorithm,
        password: SecretText,
        salt: ByteArray,
        iterations: Int,
        length: Int,
    ): ByteArray {
        val fetched = EVP_KDF_fetch(null, OpenSslNames.PBKDF2, null)
            ?: throw UnsupportedAlgorithmException(OpenSslNames.PBKDF2)
        return fetched.freeing(::EVP_KDF_free) { kdf ->
            val context = EVP_KDF_CTX_new(kdf).orRefuse(DERIVE)
            context.freeing(::EVP_KDF_CTX_free) { kdfContext ->
                password.utf8().use { encoded ->
                    encoded.reveal { secret ->
                        derive(
                            kdfContext = kdfContext,
                            secret = secret,
                            salt = salt,
                            settings = Pbkdf2Settings(digest = digest, iterations = iterations, length = length),
                        )
                    }
                }
            }
        }
    }

    private fun derive(
        kdfContext: CPointer<EVP_KDF_CTX>,
        secret: ByteArray,
        salt: ByteArray,
        settings: Pbkdf2Settings,
    ): ByteArray = memScoped {
        secret.pinnedBytes { passwordBytes ->
            salt.pinnedBytes { saltBytes ->
                val values = OpenSslParams(this)
                values.bytes(OSSL_KDF_PARAM_PASSWORD, passwordBytes, secret.size)
                values.bytes(OSSL_KDF_PARAM_SALT, saltBytes, salt.size)
                values.unsigned(OSSL_KDF_PARAM_ITER, settings.iterations)
                values.text(OSSL_KDF_PARAM_DIGEST, OpenSslNames.digest(settings.digest))
                values.integer(OSSL_KDF_PARAM_PKCS5, 1)
                val parameters = values.build()
                val output = ByteArray(settings.length)
                output.pinnedBytes { bytes ->
                    succeeded(EVP_KDF_derive(kdfContext, bytes, output.length, parameters), DERIVE)
                }
                output
            }
        }
    }
}
