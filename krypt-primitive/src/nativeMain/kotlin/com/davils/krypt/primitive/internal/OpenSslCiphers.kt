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

import com.davils.krypt.core.SecretBytes
import com.davils.krypt.core.algorithm.AeadAlgorithm
import com.davils.krypt.core.algorithm.KeyWrapAlgorithm
import com.davils.krypt.primitive.key.SecretKey
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.usePinned

internal object OpenSslCiphers {
    private const val BLOCK: Int = 16
    private const val SEMIBLOCK: Int = 8
    private const val CBC: String = "AES-CBC"

    fun seal(
        algorithm: AeadAlgorithm,
        key: SecretKey,
        nonce: ByteArray,
        aad: ByteArray,
        plaintext: ByteArray,
    ): ByteArray = OpenSslCipher.with(OpenSslNames.aead(algorithm), algorithm.algorithmName) { cipher ->
        key.reveal { secret -> cipher.start(key = secret, iv = nonce, isEncrypting = true) }
        cipher.authenticate(aad)
        val output = ByteArray(plaintext.size + algorithm.tagBytes)
        output.usePinned { target ->
            val written = plaintext.pinnedBytes { input ->
                cipher.update(output = target.at(0), input = input, length = plaintext.size)
            }
            val _ = cipher.finish(target.at(written))
            cipher.readTag(target = target.at(plaintext.size), length = algorithm.tagBytes)
        }
        output
    }

    fun open(
        algorithm: AeadAlgorithm,
        key: SecretKey,
        nonce: ByteArray,
        aad: ByteArray,
        ciphertext: ByteArray,
    ): ByteArray? {
        require(ciphertext.size >= algorithm.tagBytes) { "The ciphertext is shorter than its tag" }
        return OpenSslCipher.with(OpenSslNames.aead(algorithm), algorithm.algorithmName) { cipher ->
            key.reveal { secret -> cipher.start(key = secret, iv = nonce, isEncrypting = false) }
            val bodySize = ciphertext.size - algorithm.tagBytes
            val output = ByteArray(bodySize + BLOCK)
            val opened = refusing {
                cipher.authenticate(aad)
                ciphertext.usePinned { input ->
                    output.usePinned { target ->
                        val written = cipher.update(output = target.at(0), input = input.at(0), length = bodySize)
                        cipher.expectTag(tag = input.at(bodySize), length = algorithm.tagBytes)
                        written + cipher.finish(target.at(written))
                    }
                }
            }
            revealed(output, opened)
        }
    }

    fun cbcEncrypt(key: SecretBytes, iv: ByteArray, data: ByteArray): ByteArray {
        val name = requireNotNull(OpenSslNames.cbc(key.size)) { "AES needs a key of 16, 24 or 32 bytes" }
        return OpenSslCipher.with(name, CBC) { cipher ->
            key.reveal { secret -> cipher.start(key = secret, iv = iv, isEncrypting = true) }
            val output = ByteArray(data.size + BLOCK)
            val written = run(cipher = cipher, input = data, output = output)
            output.copyOf(written)
        }
    }

    fun cbcDecrypt(key: SecretBytes, iv: ByteArray, data: ByteArray): ByteArray? {
        val name = requireNotNull(OpenSslNames.cbc(key.size)) { "AES needs a key of 16, 24 or 32 bytes" }
        return OpenSslCipher.with(name, CBC) { cipher ->
            key.reveal { secret -> cipher.start(key = secret, iv = iv, isEncrypting = false) }
            val output = ByteArray(data.size + BLOCK)
            val written = refusing { run(cipher = cipher, input = data, output = output) }
            revealed(output, written)
        }
    }

    fun wrap(algorithm: KeyWrapAlgorithm, kek: SecretKey, key: ByteArray): ByteArray =
        OpenSslCipher.with(OpenSslNames.keyWrap(algorithm), algorithm.algorithmName) { cipher ->
            cipher.allowWrapping()
            kek.reveal { secret -> cipher.start(key = secret, iv = null, isEncrypting = true) }
            val output = ByteArray(key.size + SEMIBLOCK + BLOCK)
            val written = run(cipher = cipher, input = key, output = output)
            output.copyOf(written)
        }

    fun unwrap(algorithm: KeyWrapAlgorithm, kek: SecretKey, wrapped: ByteArray): ByteArray? =
        OpenSslCipher.with(OpenSslNames.keyWrap(algorithm), algorithm.algorithmName) { cipher ->
            cipher.allowWrapping()
            kek.reveal { secret -> cipher.start(key = secret, iv = null, isEncrypting = false) }
            val output = ByteArray(wrapped.size + BLOCK)
            val written = refusing { run(cipher = cipher, input = wrapped, output = output) }
            revealed(output, written)
        }

    private fun run(cipher: OpenSslCipher, input: ByteArray, output: ByteArray): Int = output.usePinned { target ->
        val written = input.pinnedBytes { bytes ->
            cipher.update(
                output = target.at(0),
                input = bytes,
                length = input.size,
            )
        }
        written + cipher.finish(target.at(written))
    }

    private fun revealed(output: ByteArray, written: Int?): ByteArray? {
        val result = written?.let { length -> output.copyOf(length) }
        output.cleanse()
        return result
    }
}
