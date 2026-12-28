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

package com.davils.krypt.primitive.internal.foreign

import com.davils.krypt.core.SecretText
import com.davils.krypt.core.algorithm.DigestAlgorithm
import com.davils.krypt.primitive.Crypto

internal class ForeignDerivations(private val crypto: Crypto) {
    suspend fun derive(password: SecretText, hash: ForeignHash): ByteArray = when (hash) {
        is ForeignHash.Bcrypt -> bcrypt(password, hash)
        is ForeignHash.Scrypt -> scrypt(password, hash)
        is ForeignHash.Argon2 -> argon2(password, hash)
        is ForeignHash.Pbkdf2 -> pbkdf2(password, hash)
    }

    private suspend fun pbkdf2(password: SecretText, hash: ForeignHash.Pbkdf2): ByteArray = crypto.backend.pbkdf2(
        digest = hash.function.digest,
        password = password,
        salt = hash.content.salt,
        iterations = hash.iterations.toInt(),
        length = hash.content.hash.size,
    )

    private suspend fun bcrypt(password: SecretText, hash: ForeignHash.Bcrypt): ByteArray =
        password.utf8().use { encoded ->
            encoded.reveal { bytes ->
                Bcrypt().derive(password = bytes, salt = hash.content.salt, cost = hash.cost)
            }
        }

    private suspend fun argon2(password: SecretText, hash: ForeignHash.Argon2): ByteArray {
        val parameters = Argon2Parameters(
            variant = hash.variant,
            version = hash.version,
            memoryKib = hash.memoryKib.toInt(),
            passes = hash.passes.toInt(),
            lanes = hash.lanes.toInt(),
        )
        return password.utf8().use { encoded ->
            encoded.reveal { bytes ->
                val input = Argon2Input(password = bytes, salt = hash.content.salt)
                Argon2(parameters).derive(input = input, length = hash.content.hash.size)
            }
        }
    }

    private suspend fun scrypt(password: SecretText, hash: ForeignHash.Scrypt): ByteArray {
        val blockSize = hash.blockSize.toInt()
        val lanes = hash.parallelism.toInt()
        val laneBytes = Scrypt.BLOCK_BYTES * blockSize
        val mixed = stretch(password = password, salt = hash.content.salt, length = lanes * laneBytes)
        val scrypt = Scrypt(cost = 1 shl hash.exponent, blockSize = blockSize)
        try {
            for (lane in 0 until lanes) scrypt.mix(bytes = mixed, at = lane * laneBytes)
            return stretch(password = password, salt = mixed, length = hash.content.hash.size)
        } finally {
            scrypt.wipe()
            mixed.fill(0)
        }
    }

    private suspend fun stretch(password: SecretText, salt: ByteArray, length: Int): ByteArray = crypto.backend.pbkdf2(
        digest = DigestAlgorithm.Sha256,
        password = password,
        salt = salt,
        iterations = 1,
        length = length,
    )
}
