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

import com.davils.kore.core.outcome.getOrNull
import com.davils.krypt.core.SecretBytes
import com.davils.krypt.primitive.internal.openssl.CRYPTO_clear_free
import com.davils.krypt.primitive.internal.openssl.EVP_PKEY
import com.davils.krypt.primitive.internal.openssl.EVP_PKEY_KEYPAIR
import com.davils.krypt.primitive.internal.openssl.EVP_PKEY_PUBLIC_KEY
import com.davils.krypt.primitive.internal.openssl.EVP_PKEY_free
import com.davils.krypt.primitive.internal.openssl.OSSL_DECODER_CTX_free
import com.davils.krypt.primitive.internal.openssl.OSSL_DECODER_CTX_new_for_pkey
import com.davils.krypt.primitive.internal.openssl.OSSL_DECODER_from_data
import com.davils.krypt.primitive.internal.openssl.OSSL_ENCODER_CTX_free
import com.davils.krypt.primitive.internal.openssl.OSSL_ENCODER_CTX_new_for_pkey
import com.davils.krypt.primitive.internal.openssl.OSSL_ENCODER_to_data
import com.davils.krypt.primitive.key.KeyPair
import com.davils.krypt.primitive.key.PrivateKey
import com.davils.krypt.primitive.key.PublicKey
import kotlinx.cinterop.ByteVar
import kotlinx.cinterop.CPointer
import kotlinx.cinterop.CPointerVar
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.UByteVar
import kotlinx.cinterop.ULongVar
import kotlinx.cinterop.alloc
import kotlinx.cinterop.cstr
import kotlinx.cinterop.memScoped
import kotlinx.cinterop.ptr
import kotlinx.cinterop.readBytes
import kotlinx.cinterop.reinterpret
import kotlinx.cinterop.value
import kotlinx.io.bytestring.ByteString

internal object OpenSslKeys {
    private const val DER: String = "DER"
    private const val DECODE: String = "decode a key"
    private const val ENCODE: String = "encode a key"
    private const val SPKI: String = "SubjectPublicKeyInfo"
    private const val PKCS8: String = "PrivateKeyInfo"

    inline fun <R> withPublic(key: PublicKey, block: (CPointer<EVP_PKEY>) -> R): R {
        val decoded = decode(der = key.encoded.toByteArray(), structure = SPKI, selection = EVP_PKEY_PUBLIC_KEY)
        return decoded.freeing(::EVP_PKEY_free, block)
    }

    inline fun <R> withPrivate(key: PrivateKey, block: (CPointer<EVP_PKEY>) -> R): R {
        key.checkAlive()
        val encoding = key.encodingOrNull() ?: throw platformRefusal()
        val decoded = encoding.reveal { der -> decode(der = der, structure = PKCS8, selection = EVP_PKEY_KEYPAIR) }
        return decoded.freeing(::EVP_PKEY_free, block)
    }

    fun pairOf(pkey: CPointer<EVP_PKEY>): KeyPair {
        val spki = encode(pkey = pkey, structure = SPKI, selection = EVP_PKEY_PUBLIC_KEY)
        val publicKey = checkNotNull(KeyCodec.publicKeyOf(ByteString(spki)).getOrNull()) {
            "OpenSSL made a public key krypt does not read"
        }
        val pkcs8 = encode(pkey = pkey, structure = PKCS8, selection = EVP_PKEY_KEYPAIR)
        val parsed = SecretBytes.adopt(pkcs8).use { secret ->
            checkNotNull(KeyCodec.privateKeyOf(secret).getOrNull()) { "OpenSSL made a private key krypt does not read" }
        }
        val privateKey = parsed.withPublic(publicKey)
        parsed.destroy()
        return KeyPair(publicKey = publicKey, privateKey = privateKey)
    }

    fun decode(der: ByteArray, structure: String, selection: Int): CPointer<EVP_PKEY> = memScoped {
        val slot = alloc<CPointerVar<EVP_PKEY>>()
        slot.value = null
        val context = OSSL_DECODER_CTX_new_for_pkey(
            pkey = slot.ptr,
            input_type = DER.cstr.getPointer(this),
            input_struct = structure.cstr.getPointer(this),
            keytype = null,
            selection = selection,
            libctx = null,
            propquery = null,
        ).orRefuse(DECODE)
        context.freeing(::OSSL_DECODER_CTX_free) { decoder ->
            der.pinnedBytes { bytes ->
                val cursor = alloc<CPointerVar<UByteVar>>()
                cursor.value = bytes
                val remaining = alloc<ULongVar>()
                remaining.value = der.length
                succeeded(OSSL_DECODER_from_data(decoder, cursor.ptr, remaining.ptr), DECODE)
            }
        }
        slot.value.orRefuse(DECODE)
    }

    private fun encode(pkey: CPointer<EVP_PKEY>, structure: String, selection: Int): ByteArray = memScoped {
        val context = OSSL_ENCODER_CTX_new_for_pkey(
            pkey = pkey,
            selection = selection,
            output_type = DER.cstr.getPointer(this),
            output_struct = structure.cstr.getPointer(this),
            propquery = null,
        ).orRefuse(ENCODE)
        context.freeing(::OSSL_ENCODER_CTX_free) { encoder ->
            val data = alloc<CPointerVar<UByteVar>>()
            data.value = null
            val length = alloc<ULongVar>()
            length.value = 0u
            succeeded(OSSL_ENCODER_to_data(encoder, data.ptr, length.ptr), ENCODE)
            val encoded = data.value.orRefuse(ENCODE)
            try {
                encoded.reinterpret<ByteVar>().readBytes(length.value.toInt())
            } finally {
                CRYPTO_clear_free(ptr = encoded, num = length.value, file = "krypt", line = 0)
            }
        }
    }
}
