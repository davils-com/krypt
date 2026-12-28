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
 * A password hash of another system that [ForeignPasswordVerifier] checks. krypt never creates one of them.
 *
 * @since 2.1.0
 */
public enum class ForeignPasswordFormat {
    /**
     * bcrypt in the modular crypt format: `$2a$`, `$2b$` or `$2y$`, a cost of two digits and 53 characters of salt and
     * hash.
     *
     * @since 2.1.0
     */
    Bcrypt,

    /**
     * scrypt of RFC 7914 in the PHC format, `$scrypt$ln=16,r=8,p=1$<salt>$<hash>`, or in the form of Ory Kratos, whose
     * `ln` is the cost itself and whose Base64 is padded.
     *
     * @since 2.1.0
     */
    Scrypt,

    /**
     * Argon2d of RFC 9106 in the PHC format, `$argon2d$v=19$m=65536,t=3,p=4$<salt>$<hash>`.
     *
     * @since 2.1.0
     */
    Argon2d,

    /**
     * Argon2i of RFC 9106 in the PHC format, `$argon2i$v=19$m=65536,t=3,p=4$<salt>$<hash>`.
     *
     * @since 2.1.0
     */
    Argon2i,

    /**
     * Argon2id of RFC 9106 in the PHC format, `$argon2id$v=19$m=65536,t=3,p=4$<salt>$<hash>`.
     *
     * @since 2.1.0
     */
    Argon2id,

    /**
     * PBKDF2 with HMAC-SHA-1, which the crypto policy must accept: `$pbkdf2-sha1$i=...,l=...$<salt>$<hash>`,
     * `$pbkdf2$<iterations>$<salt>$<hash>` of passlib or `pbkdf2_sha1$<iterations>$<salt>$<hash>` of Django.
     *
     * @since 2.1.0
     */
    Pbkdf2Sha1,

    /**
     * PBKDF2 with HMAC-SHA-256: `$pbkdf2-sha256$i=...,l=...$<salt>$<hash>`,
     * `$pbkdf2-sha256$<iterations>$<salt>$<hash>` of passlib or `pbkdf2_sha256$<iterations>$<salt>$<hash>` of Django.
     *
     * @since 2.1.0
     */
    Pbkdf2Sha256,

    /**
     * PBKDF2 with HMAC-SHA-512: `$pbkdf2-sha512$i=...,l=...$<salt>$<hash>` or
     * `$pbkdf2-sha512$<iterations>$<salt>$<hash>` of passlib.
     *
     * @since 2.1.0
     */
    Pbkdf2Sha512,
}
