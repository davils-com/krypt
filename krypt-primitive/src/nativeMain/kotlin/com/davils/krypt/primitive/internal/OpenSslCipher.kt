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

import com.davils.krypt.primitive.UnsupportedAlgorithmException
import com.davils.krypt.primitive.internal.openssl.EVP_CIPHER
import com.davils.krypt.primitive.internal.openssl.EVP_CIPHER_CTX
import com.davils.krypt.primitive.internal.openssl.EVP_CIPHER_CTX_FLAG_WRAP_ALLOW
import com.davils.krypt.primitive.internal.openssl.EVP_CIPHER_CTX_free
import com.davils.krypt.primitive.internal.openssl.EVP_CIPHER_CTX_get_params
import com.davils.krypt.primitive.internal.openssl.EVP_CIPHER_CTX_new
import com.davils.krypt.primitive.internal.openssl.EVP_CIPHER_CTX_set_flags
import com.davils.krypt.primitive.internal.openssl.EVP_CIPHER_CTX_set_params
import com.davils.krypt.primitive.internal.openssl.EVP_CIPHER_fetch
import com.davils.krypt.primitive.internal.openssl.EVP_CIPHER_free
import com.davils.krypt.primitive.internal.openssl.EVP_CIPHER_get_iv_length
import com.davils.krypt.primitive.internal.openssl.EVP_CIPHER_get_key_length
import com.davils.krypt.primitive.internal.openssl.EVP_CipherFinal_ex
import com.davils.krypt.primitive.internal.openssl.EVP_CipherInit_ex2
import com.davils.krypt.primitive.internal.openssl.EVP_CipherUpdate
import com.davils.krypt.primitive.internal.openssl.OSSL_CIPHER_PARAM_AEAD_TAG
import kotlinx.cinterop.CPointer
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.IntVar
import kotlinx.cinterop.UByteVar
import kotlinx.cinterop.alloc
import kotlinx.cinterop.memScoped
import kotlinx.cinterop.ptr
import kotlinx.cinterop.value

internal class OpenSslCipher private constructor(
    private val cipher: CPointer<EVP_CIPHER>,
    private val context: CPointer<EVP_CIPHER_CTX>,
) {
    fun start(key: ByteArray, iv: ByteArray?, isEncrypting: Boolean) {
        require(key.size == EVP_CIPHER_get_key_length(cipher)) { "The key has the wrong length" }
        val ivLength = iv?.size ?: EVP_CIPHER_get_iv_length(cipher)
        require(ivLength == EVP_CIPHER_get_iv_length(cipher)) { "The IV has the wrong length" }
        val direction = when (isEncrypting) {
            true -> 1
            false -> 0
        }
        key.pinnedBytes { keyBytes ->
            iv.pinnedOrNull { ivBytes ->
                succeeded(EVP_CipherInit_ex2(context, cipher, keyBytes, ivBytes, direction, null), OPERATION)
            }
        }
    }

    fun allowWrapping() {
        EVP_CIPHER_CTX_set_flags(context, EVP_CIPHER_CTX_FLAG_WRAP_ALLOW)
    }

    fun authenticate(aad: ByteArray) {
        val _ = aad.pinnedBytes { bytes -> update(output = null, input = bytes, length = aad.size) }
    }

    fun update(output: CPointer<UByteVar>?, input: CPointer<UByteVar>, length: Int): Int {
        if (length == 0) return 0
        return memScoped {
            val written = alloc<IntVar>()
            succeeded(EVP_CipherUpdate(context, output, written.ptr, input, length), OPERATION)
            written.value
        }
    }

    fun finish(output: CPointer<UByteVar>): Int = memScoped {
        val written = alloc<IntVar>()
        succeeded(EVP_CipherFinal_ex(context, output, written.ptr), OPERATION)
        written.value
    }

    fun readTag(target: CPointer<UByteVar>, length: Int) {
        memScoped {
            val values = OpenSslParams(this)
            values.bytes(OSSL_CIPHER_PARAM_AEAD_TAG, target, length)
            succeeded(EVP_CIPHER_CTX_get_params(context, values.build()), OPERATION)
        }
    }

    fun expectTag(tag: CPointer<UByteVar>, length: Int) {
        memScoped {
            val values = OpenSslParams(this)
            values.bytes(OSSL_CIPHER_PARAM_AEAD_TAG, tag, length)
            succeeded(EVP_CIPHER_CTX_set_params(context, values.build()), OPERATION)
        }
    }

    internal companion object {
        private const val OPERATION: String = "run a cipher"

        fun <R> with(name: String, algorithmName: String, block: (OpenSslCipher) -> R): R {
            val fetched = EVP_CIPHER_fetch(null, name, null) ?: throw UnsupportedAlgorithmException(algorithmName)
            return fetched.freeing(::EVP_CIPHER_free) { cipher ->
                val created = EVP_CIPHER_CTX_new().orRefuse(OPERATION)
                created.freeing(::EVP_CIPHER_CTX_free) { context ->
                    block(OpenSslCipher(cipher = cipher, context = context))
                }
            }
        }
    }
}
