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

import com.davils.kore.core.outcome.Outcome
import com.davils.krypt.primitive.password.ForeignPasswordFailure
import com.davils.krypt.primitive.password.ForeignPasswordFormat
import com.davils.krypt.primitive.password.ForeignPasswordLimits

private const val SEPARATOR: Char = '$'
private const val BCRYPT_FIELDS: Int = 4
private const val BCRYPT_COST_DIGITS: Int = 2
private const val BCRYPT_SALT_CHARS: Int = 22
private const val BCRYPT_BODY_CHARS: Int = 53
private const val PHC_FIELDS: Int = 5
private const val SCRYPT_MAXIMUM_EXPONENT: Long = 63L
private const val SCRYPT_EXPONENTS_PER_BLOCK: Int = 16
private const val ARGON2_MINIMUM_SALT: Int = 8
private const val ARGON2_BLOCKS_PER_LANE: Long = 8L
private const val DJANGO_FIELDS: Int = 4

internal object ForeignHashes {
    private val BCRYPT_COSTS: IntRange = 4..31

    private val VISIBLE_ASCII: CharRange = '!'..'~'

    private val VERSIONS: Map<String, Int> = mapOf(
        "v=16" to Argon2Parameters.VERSION_10,
        "v=19" to Argon2Parameters.VERSION_13,
    )

    private val VARIANTS: Map<String, Pair<Argon2Variant, ForeignPasswordFormat>> = mapOf(
        "argon2d" to (Argon2Variant.DataDependent to ForeignPasswordFormat.Argon2d),
        "argon2i" to (Argon2Variant.DataIndependent to ForeignPasswordFormat.Argon2i),
        "argon2id" to (Argon2Variant.Hybrid to ForeignPasswordFormat.Argon2id),
    )

    private val PHC_FUNCTIONS: Map<String, ForeignPbkdf2> = mapOf(
        "pbkdf2-sha1" to ForeignPbkdf2.Sha1,
        "pbkdf2-sha256" to ForeignPbkdf2.Sha256,
        "pbkdf2-sha512" to ForeignPbkdf2.Sha512,
    )

    private val PASSLIB_FUNCTIONS: Map<String, ForeignPbkdf2> = mapOf(
        "pbkdf2" to ForeignPbkdf2.Sha1,
        "pbkdf2-sha256" to ForeignPbkdf2.Sha256,
        "pbkdf2-sha512" to ForeignPbkdf2.Sha512,
    )

    private val DJANGO_FUNCTIONS: Map<String, ForeignPbkdf2> = mapOf(
        "pbkdf2_sha1" to ForeignPbkdf2.Sha1,
        "pbkdf2_sha256" to ForeignPbkdf2.Sha256,
    )

    fun read(encoded: String, limits: ForeignPasswordLimits): Outcome<ForeignHash, ForeignPasswordFailure> {
        if (encoded.length > limits.maximumEncodedLength) return Outcome.Failure(ForeignPasswordFailure.LimitExceeded)
        val fields = encoded.split(SEPARATOR)
        val identifier = when (fields[0].isEmpty()) {
            true -> fields.take(2).joinToString(SEPARATOR.toString())
            false -> fields[0]
        }
        return when (ForeignScheme.of(identifier)) {
            null -> Outcome.Failure(ForeignPasswordFailure.UnknownFormat)
            ForeignScheme.Bcrypt -> bounded(bcrypt(fields), limits)
            ForeignScheme.Scrypt -> bounded(scrypt(fields), limits)
            ForeignScheme.Argon2 -> bounded(argon2(fields), limits)
            ForeignScheme.Pbkdf2 -> bounded(pbkdf2(fields), limits)
            ForeignScheme.Django -> bounded(django(fields), limits)
        }
    }

    private fun bounded(
        hash: ForeignHash?,
        limits: ForeignPasswordLimits,
    ): Outcome<ForeignHash, ForeignPasswordFailure> = when (hash?.isWithin(limits)) {
        null -> Outcome.Failure(ForeignPasswordFailure.Malformed)
        true -> Outcome.Success(hash)
        false -> Outcome.Failure(ForeignPasswordFailure.LimitExceeded)
    }

    private fun bcrypt(fields: List<String>): ForeignHash? {
        val body = fields.last()
        val digits = fields.getOrNull(2).orEmpty()
        val cost = ForeignFields.decimal(digits.removePrefix("0"))?.toInt()
        val isShaped = fields.size == BCRYPT_FIELDS &&
            digits.length == BCRYPT_COST_DIGITS &&
            body.length == BCRYPT_BODY_CHARS
        if (cost == null || cost !in BCRYPT_COSTS || !isShaped) return null
        val content = ForeignSalted.of(
            salt = ForeignFields.bcryptBase64(body.take(BCRYPT_SALT_CHARS)),
            hash = ForeignFields.bcryptBase64(body.drop(BCRYPT_SALT_CHARS)),
        )
        return content?.let { found -> ForeignHash.Bcrypt(cost = cost, content = found) }
    }

    private fun scrypt(fields: List<String>): ForeignHash? {
        val values = parametersOf(fields = fields, at = 2, names = listOf("ln=", "r=", "p="))
        if (fields.size != PHC_FIELDS || values == null) return null
        val (cost, blockSize, parallelism) = values
        val isRaw = cost > SCRYPT_MAXIMUM_EXPONENT
        val exponent = when (isRaw) {
            true -> cost.countTrailingZeroBits()
            false -> cost.toInt()
        }
        val isPowerOfTwo = !isRaw || cost.countOneBits() == 1
        val isDefined = isPowerOfTwo && parallelism > 0 && exponent / SCRYPT_EXPONENTS_PER_BLOCK < blockSize
        val content = contentOf(fields = fields, padding = isRaw).takeIf { isDefined && exponent > 0 }
        return content?.let { found ->
            ForeignHash.Scrypt(
                exponent = exponent,
                blockSize = blockSize,
                parallelism = parallelism,
                content = found,
            )
        }
    }

    private fun argon2(fields: List<String>): ForeignHash? {
        val hasVersion = fields.getOrNull(2)?.startsWith("v=") == true
        val shift = hasVersion.compareTo(false)
        val version = when (hasVersion) {
            true -> VERSIONS[fields[2]]
            false -> Argon2Parameters.VERSION_10
        }
        val values = parametersOf(fields = fields, at = 2 + shift, names = listOf("m=", "t=", "p="))
        val content = contentOf(fields = fields, padding = false)
        if (version == null || values == null || content == null) return null
        val (memoryKib, passes, lanes) = values
        val (variant, format) = VARIANTS.getValue(fields[1])
        val hash = ForeignHash.Argon2(
            format = format,
            variant = variant,
            version = version,
            memoryKib = memoryKib,
            passes = passes,
            lanes = lanes,
            content = content,
        )
        val isShaped = fields.size == PHC_FIELDS + shift && content.salt.size >= ARGON2_MINIMUM_SALT
        val isDefined = passes > 0 && lanes > 0 && memoryKib / ARGON2_BLOCKS_PER_LANE >= lanes
        return hash.takeIf { isShaped && isDefined }
    }

    private fun pbkdf2(fields: List<String>): ForeignHash? {
        if (fields.size != PHC_FIELDS) return null
        return when (fields[2].startsWith("i=")) {
            true -> phcPbkdf2(fields)
            false -> passlibPbkdf2(fields)
        }
    }

    private fun phcPbkdf2(fields: List<String>): ForeignHash? {
        val values = parametersOf(fields = fields, at = 2, names = listOf("i=", "l="))
        val content = contentOf(fields = fields, padding = false)
        return pbkdf2Of(
            function = PHC_FUNCTIONS[fields[1]],
            iterations = values?.first(),
            hashBytes = values?.last(),
            content = content,
        )
    }

    private fun passlibPbkdf2(fields: List<String>): ForeignHash? {
        val function = PASSLIB_FUNCTIONS[fields[1]]
        val content = ForeignSalted.of(
            salt = ForeignFields.adaptedBase64(fields[PHC_FIELDS - 2]),
            hash = ForeignFields.adaptedBase64(fields[PHC_FIELDS - 1]),
        )
        return pbkdf2Of(
            function = function,
            iterations = ForeignFields.decimal(fields[2]),
            hashBytes = function?.hashBytes,
            content = content,
        )
    }

    private fun django(fields: List<String>): ForeignHash? {
        if (fields.size != DJANGO_FIELDS) return null
        val function = DJANGO_FUNCTIONS.getValue(fields[0])
        val salt = fields[2].takeIf { text -> text.all { char -> char in VISIBLE_ASCII } }
        val content = ForeignSalted.of(
            salt = salt?.encodeToByteArray(),
            hash = ForeignFields.base64(text = fields[DJANGO_FIELDS - 1], padding = true),
        )
        return pbkdf2Of(
            function = function,
            iterations = ForeignFields.decimal(fields[1]),
            hashBytes = function.hashBytes,
            content = content,
        )
    }

    private fun pbkdf2Of(
        function: ForeignPbkdf2?,
        iterations: Long?,
        hashBytes: Long?,
        content: ForeignSalted?,
    ): ForeignHash? {
        val isComplete = function != null && content != null && iterations != null && iterations > 0
        if (!isComplete || content.hash.size.toLong() != hashBytes) return null
        return ForeignHash.Pbkdf2(function = function, iterations = iterations, content = content)
    }

    private fun parametersOf(fields: List<String>, at: Int, names: List<String>): List<Long>? =
        fields.getOrNull(at)?.let { text -> ForeignFields.decimals(text, names) }

    private fun contentOf(fields: List<String>, padding: Boolean): ForeignSalted? = ForeignSalted.of(
        salt = ForeignFields.base64(text = fields[fields.lastIndex - 1], padding = padding),
        hash = ForeignFields.base64(text = fields.last(), padding = padding),
    )
}
