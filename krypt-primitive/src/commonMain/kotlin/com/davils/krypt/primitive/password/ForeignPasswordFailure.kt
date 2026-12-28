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

package com.davils.krypt.primitive.password

/**
 * Why [ForeignPasswordVerifier] does not check a password against a foreign hash.
 *
 * @since 2.1.0
 */
public enum class ForeignPasswordFailure {
    /**
     * The text does not start like any [ForeignPasswordFormat], such as `$2x$`, `$1$` or plain text.
     *
     * @since 2.1.0
     */
    UnknownFormat,

    /**
     * The text starts like a [ForeignPasswordFormat] but is not one, such as a missing field, a number with a leading
     * zero, a non-canonical Base64 or parameters the algorithm does not define.
     *
     * @since 2.1.0
     */
    Malformed,

    /**
     * The text or the password is too long, or the hash demands more memory or work, or has a shorter or longer salt or
     * hash, than [ForeignPasswordLimits] permits. Nothing was allocated or computed for it.
     *
     * @since 2.1.0
     */
    LimitExceeded,

    /**
     * The crypto policy forbids the algorithm or the iterations: PBKDF2 outside what it verifies, SHA-1 unless it is
     * accepted as legacy, and bcrypt, scrypt and Argon2 under a FIPS or CNSA 2.0 policy.
     *
     * @since 2.1.0
     */
    Refused,
}
