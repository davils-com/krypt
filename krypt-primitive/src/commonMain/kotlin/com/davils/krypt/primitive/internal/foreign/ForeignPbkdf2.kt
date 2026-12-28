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

@file:OptIn(LegacyCryptography::class)

package com.davils.krypt.primitive.internal.foreign

import com.davils.krypt.core.LegacyCryptography
import com.davils.krypt.core.algorithm.Algorithm
import com.davils.krypt.core.algorithm.DigestAlgorithm
import com.davils.krypt.core.algorithm.KdfAlgorithm
import com.davils.krypt.primitive.password.ForeignPasswordFormat

internal enum class ForeignPbkdf2(
    val format: ForeignPasswordFormat,
    val algorithm: Algorithm,
    val digest: DigestAlgorithm,
) {
    Sha1(
        format = ForeignPasswordFormat.Pbkdf2Sha1,
        algorithm = DigestAlgorithm.Sha1,
        digest = DigestAlgorithm.Sha1,
    ),
    Sha256(
        format = ForeignPasswordFormat.Pbkdf2Sha256,
        algorithm = KdfAlgorithm.Pbkdf2Sha256,
        digest = DigestAlgorithm.Sha256,
    ),
    Sha512(
        format = ForeignPasswordFormat.Pbkdf2Sha512,
        algorithm = KdfAlgorithm.Pbkdf2Sha512,
        digest = DigestAlgorithm.Sha512,
    ),
    ;

    val hashBytes: Long get() = digest.outputBytes.toLong()
}
