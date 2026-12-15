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
import com.davils.krypt.core.algorithm.SignatureAlgorithm
import com.davils.krypt.primitive.internal.openssl.EVP_DigestSign
import com.davils.krypt.primitive.internal.openssl.EVP_DigestSignInit_ex
import com.davils.krypt.primitive.internal.openssl.EVP_DigestVerify
import com.davils.krypt.primitive.internal.openssl.EVP_DigestVerifyInit_ex
import com.davils.krypt.primitive.internal.openssl.EVP_MD_CTX_free
import com.davils.krypt.primitive.internal.openssl.EVP_MD_CTX_new
import com.davils.krypt.primitive.internal.openssl.EVP_PKEY
import com.davils.krypt.primitive.internal.openssl.EVP_PKEY_is_a
import com.davils.krypt.primitive.internal.openssl.OSSL_PARAM
import com.davils.krypt.primitive.internal.openssl.OSSL_PKEY_RSA_PAD_MODE_PSS
import com.davils.krypt.primitive.internal.openssl.OSSL_PKEY_RSA_PSS_SALT_LEN_DIGEST
import com.davils.krypt.primitive.internal.openssl.OSSL_SIGNATURE_PARAM_CONTEXT_STRING
import com.davils.krypt.primitive.internal.openssl.OSSL_SIGNATURE_PARAM_MGF1_DIGEST
import com.davils.krypt.primitive.internal.openssl.OSSL_SIGNATURE_PARAM_PAD_MODE
import com.davils.krypt.primitive.internal.openssl.OSSL_SIGNATURE_PARAM_PSS_SALTLEN
import com.davils.krypt.primitive.key.PrivateKey
import com.davils.krypt.primitive.key.PublicKey
import kotlinx.cinterop.CPointer
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.MemScope
import kotlinx.cinterop.UByteVar
import kotlinx.cinterop.memScoped

internal object OpenSslSignatures {
    private const val SIGN: String = "sign"
    private const val VERIFY: String = "verify"

    fun sign(algorithm: SignatureAlgorithm, key: PrivateKey, data: ByteArray, context: ByteArray? = null): ByteArray {
        val signed = refusing {
            OpenSslKeys.withPrivate(key) { pkey -> signWith(algorithm, pkey, data, context) }
        }
        val signature = signed ?: throw platformRefusal()
        val fieldBytes = key.curve?.fieldBytes?.takeIf { algorithm.family == KeyFamily.Ec } ?: return signature
        return EcdsaSignatures.rawOf(der = signature, fieldBytes = fieldBytes) ?: throw platformRefusal()
    }

    fun verify(
        algorithm: SignatureAlgorithm,
        key: PublicKey,
        data: ByteArray,
        signature: ByteArray,
        context: ByteArray? = null,
    ): Boolean {
        val fieldBytes = key.curve?.fieldBytes?.takeIf { algorithm.family == KeyFamily.Ec }
        val isSized = fieldBytes == null || signature.size == fieldBytes * 2
        val encoded = fieldBytes?.let { EcdsaSignatures.derOf(signature) } ?: signature
        val isValid = isSized &&
            refusing {
                OpenSslKeys.withPublic(key) { pkey ->
                    verifyWith(algorithm = algorithm, pkey = pkey, data = data, signature = encoded, context = context)
                }
            } == true
        return isValid
    }

    private fun signWith(
        algorithm: SignatureAlgorithm,
        pkey: CPointer<EVP_PKEY>,
        data: ByteArray,
        context: ByteArray?,
    ): ByteArray = memScoped {
        requireType(algorithm, pkey)
        val created = EVP_MD_CTX_new().orRefuse(SIGN)
        created.freeing(::EVP_MD_CTX_free) { digestContext ->
            context.pinnedOrNull { label ->
                val initialized = EVP_DigestSignInit_ex(
                    ctx = digestContext,
                    pctx = null,
                    mdname = algorithm.digest?.let(OpenSslNames::digest),
                    libctx = null,
                    props = null,
                    pkey = pkey,
                    params = parametersOf(algorithm = algorithm, context = label, contextLength = context?.size ?: 0),
                )
                succeeded(initialized, SIGN)
            }
            data.pinnedBytes { input ->
                measured(SIGN) { output, length -> EVP_DigestSign(digestContext, output, length, input, data.length) }
            }
        }
    }

    private fun verifyWith(
        algorithm: SignatureAlgorithm,
        pkey: CPointer<EVP_PKEY>,
        data: ByteArray,
        signature: ByteArray,
        context: ByteArray?,
    ): Boolean = memScoped {
        requireType(algorithm, pkey)
        val created = EVP_MD_CTX_new().orRefuse(VERIFY)
        created.freeing(::EVP_MD_CTX_free) { digestContext ->
            context.pinnedOrNull { label ->
                val initialized = EVP_DigestVerifyInit_ex(
                    ctx = digestContext,
                    pctx = null,
                    mdname = algorithm.digest?.let(OpenSslNames::digest),
                    libctx = null,
                    props = null,
                    pkey = pkey,
                    params = parametersOf(algorithm = algorithm, context = label, contextLength = context?.size ?: 0),
                )
                succeeded(initialized, VERIFY)
            }
            data.pinnedBytes { input ->
                signature.pinnedBytes { tag ->
                    EVP_DigestVerify(digestContext, tag, signature.length, input, data.length) == 1
                }
            }
        }
    }

    private fun MemScope.parametersOf(
        algorithm: SignatureAlgorithm,
        context: CPointer<UByteVar>?,
        contextLength: Int,
    ): CPointer<OSSL_PARAM>? = context?.let { label -> contextOf(label, contextLength) } ?: pssOf(algorithm)

    private fun MemScope.contextOf(context: CPointer<UByteVar>, length: Int): CPointer<OSSL_PARAM> {
        val values = OpenSslParams(this)
        values.bytes(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, context, length)
        return values.build()
    }

    private fun MemScope.pssOf(algorithm: SignatureAlgorithm): CPointer<OSSL_PARAM>? {
        val digest = algorithm.digest?.takeIf { OpenSslNames.isPss(algorithm) } ?: return null
        val values = OpenSslParams(this)
        values.text(OSSL_SIGNATURE_PARAM_PAD_MODE, OSSL_PKEY_RSA_PAD_MODE_PSS)
        values.text(OSSL_SIGNATURE_PARAM_MGF1_DIGEST, OpenSslNames.digest(digest))
        values.text(OSSL_SIGNATURE_PARAM_PSS_SALTLEN, OSSL_PKEY_RSA_PSS_SALT_LEN_DIGEST)
        return values.build()
    }

    private fun requireType(algorithm: SignatureAlgorithm, pkey: CPointer<EVP_PKEY>) {
        if (EVP_PKEY_is_a(pkey, OpenSslNames.signatureKey(algorithm)) != 1) refuse("match the key")
    }
}
