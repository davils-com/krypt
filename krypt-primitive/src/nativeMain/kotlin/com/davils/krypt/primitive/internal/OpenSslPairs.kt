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

import com.davils.krypt.core.algorithm.KeyFamily
import com.davils.krypt.core.algorithm.KeyType
import com.davils.krypt.primitive.UnsupportedAlgorithmException
import com.davils.krypt.primitive.internal.openssl.EVP_PKEY
import com.davils.krypt.primitive.internal.openssl.EVP_PKEY_CTX
import com.davils.krypt.primitive.internal.openssl.EVP_PKEY_CTX_free
import com.davils.krypt.primitive.internal.openssl.EVP_PKEY_CTX_new_from_name
import com.davils.krypt.primitive.internal.openssl.EVP_PKEY_CTX_new_from_pkey
import com.davils.krypt.primitive.internal.openssl.EVP_PKEY_CTX_set_params
import com.davils.krypt.primitive.internal.openssl.EVP_PKEY_free
import com.davils.krypt.primitive.internal.openssl.EVP_PKEY_generate
import com.davils.krypt.primitive.internal.openssl.EVP_PKEY_keygen_init
import com.davils.krypt.primitive.internal.openssl.OSSL_PKEY_PARAM_GROUP_NAME
import com.davils.krypt.primitive.internal.openssl.OSSL_PKEY_PARAM_RSA_BITS
import com.davils.krypt.primitive.key.KeyPair
import kotlinx.cinterop.CPointer
import kotlinx.cinterop.CPointerVar
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.alloc
import kotlinx.cinterop.cstr
import kotlinx.cinterop.memScoped
import kotlinx.cinterop.ptr
import kotlinx.cinterop.value

internal object OpenSslPairs {
    private const val GENERATE: String = "generate a key"

    fun generate(type: KeyType): KeyPair {
        val generated = memScoped {
            val name = OpenSslNames.keyType(type).cstr.getPointer(this)
            val created = EVP_PKEY_CTX_new_from_name(null, name, null) ?: throw UnsupportedAlgorithmException(type.name)
            created.freeing(::EVP_PKEY_CTX_free) { context -> generateWith(context, type) }
        }
        return generated.freeing(::EVP_PKEY_free) { pkey -> OpenSslKeys.pairOf(pkey) }
    }

    inline fun <R> withContext(pkey: CPointer<EVP_PKEY>, operation: String, block: (CPointer<EVP_PKEY_CTX>) -> R): R {
        val created = EVP_PKEY_CTX_new_from_pkey(null, pkey, null).orRefuse(operation)
        return created.freeing(::EVP_PKEY_CTX_free, block)
    }

    private fun generateWith(context: CPointer<EVP_PKEY_CTX>, type: KeyType): CPointer<EVP_PKEY> = memScoped {
        succeeded(EVP_PKEY_keygen_init(context), GENERATE)
        val values = OpenSslParams(this)
        type.curve?.let { curve -> values.text(OSSL_PKEY_PARAM_GROUP_NAME, curve.curveName) }
        type.takeIf { candidate -> candidate.family == KeyFamily.Rsa }?.let { rsa ->
            values.size(OSSL_PKEY_PARAM_RSA_BITS, rsa.bits)
        }
        succeeded(EVP_PKEY_CTX_set_params(context, values.build()), GENERATE)
        val slot = alloc<CPointerVar<EVP_PKEY>>()
        slot.value = null
        succeeded(EVP_PKEY_generate(context, slot.ptr), GENERATE)
        slot.value.orRefuse(GENERATE)
    }
}
