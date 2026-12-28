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

import com.davils.kore.core.outcome.Outcome
import com.davils.kore.core.outcome.map
import com.davils.krypt.core.ConstantTime
import com.davils.krypt.core.SecretText
import com.davils.krypt.core.policy.AlgorithmUse
import com.davils.krypt.core.policy.CryptoPolicy
import com.davils.krypt.core.policy.CryptoProfile
import com.davils.krypt.primitive.Crypto
import com.davils.krypt.primitive.Verification
import com.davils.krypt.primitive.internal.foreign.ForeignDerivations
import com.davils.krypt.primitive.internal.foreign.ForeignHash
import com.davils.krypt.primitive.internal.foreign.ForeignHashes
import com.davils.krypt.primitive.internal.isWellFormed

/**
 * Checks passwords against hashes that another system made, so that its accounts can be imported and move to
 * [PasswordHasher] at their first login.
 *
 * It reads the formats of [ForeignPasswordFormat] and never creates a hash in any of them. After a
 * [Verification.Valid], the application hashes the password with [PasswordHasher.hash], stores that hash and deletes
 * the foreign one; a foreign hash is never the permanent storage of a password. The exception is bcrypt with a password
 * of more than 72 bytes in UTF-8: bcrypt does not check the rest, so a new hash could keep a typing error as the only
 * right password. Keep the foreign hash then until the user chooses a new password.
 *
 * bcrypt, scrypt and Argon2 are computed by krypt itself, because no platform offers them; this is the only place
 * where krypt implements a primitive. They run on one thread, so a check takes longer than in the system that made the
 * hash. Their memory accesses depend on the password, except for Argon2i and the first half of the first pass of
 * Argon2id, so code that shares the processor caches may observe them. PBKDF2 runs on the platform. The final
 * comparison takes constant time, but the time of a check reveals the format and the parameters of the hash; an
 * application that hides which accounts exist or were imported evens out the time itself.
 *
 * Everything runs on the caller's thread, so a check belongs on `Dispatchers.Default`. bcrypt, scrypt and Argon2 yield
 * regularly and end soon after the coroutine is cancelled; PBKDF2 runs to its end. Working memory and copies of the
 * password are wiped at the end, also after a failure or a cancellation. If the platform cannot provide the memory the
 * limits permit, its out of memory error passes through.
 *
 * bcrypt, scrypt and Argon2 are refused under a policy of [CryptoProfile.Fips] or [CryptoProfile.Cnsa2] and under every
 * policy that demands a FIPS validated provider. PBKDF2 obeys the algorithms and the iterations the policy verifies.
 *
 * A verifier holds no secrets and is thread safe.
 *
 * @param crypto the primitives and their policy.
 * @property limits the bounds of the hashes and the passwords.
 * @since 2.1.0
 */
public class ForeignPasswordVerifier(
    crypto: Crypto,
    public val limits: ForeignPasswordLimits = ForeignPasswordLimits.Default,
) {
    private val policy: CryptoPolicy = crypto.environment.policy

    private val derivations: ForeignDerivations = ForeignDerivations(crypto)

    private val isOwnCodePermitted: Boolean = when (policy.profile) {
        CryptoProfile.Modern -> !policy.isFipsProviderRequired
        CryptoProfile.PostQuantum -> !policy.isFipsProviderRequired
        CryptoProfile.Compatible -> !policy.isFipsProviderRequired
        CryptoProfile.Cnsa2 -> false
        CryptoProfile.Fips -> false
    }

    /**
     * Tells whether [verify] would check a password against [encoded], without the expensive work, so that an import
     * refuses a bad row at once.
     *
     * @param encoded the foreign hash.
     * @return the format of the hash, or why it is refused.
     * @since 2.1.0
     */
    public fun inspect(encoded: String): Outcome<ForeignPasswordFormat, ForeignPasswordFailure> =
        read(encoded).map { hash -> hash.format }

    /**
     * Checks [password] against [encoded].
     *
     * The password is encoded in UTF-8. bcrypt reads only the first 72 bytes of the password and its terminating zero
     * byte, as the original does, so passwords that agree in their first 72 bytes are equally right; `$2a$`, `$2b$` and
     * `$2y$` are computed alike, without the defects of old implementations.
     *
     * @param password the password. One with an unpaired UTF-16 surrogate is never right, and neither is one with a
     *   NUL character, except for Argon2: implementations of bcrypt disagree on it, and PBKDF2 and scrypt cannot tell
     *   a password from the same one with NUL characters at its end.
     * @param encoded the foreign hash.
     * @return [Verification.Valid] if the password is right, [Verification.Invalid] if it is wrong, or why it was not
     *   checked.
     * @throws com.davils.krypt.primitive.CryptoException if the policy demands a FIPS validated provider for PBKDF2 and
     *   the environment names none.
     * @throws IllegalStateException if [password] was destroyed.
     * @since 2.1.0
     */
    public suspend fun verify(password: SecretText, encoded: String): Outcome<Verification, ForeignPasswordFailure> =
        when (val hash = read(encoded)) {
            is Outcome.Success -> check(password, hash.value)
            is Outcome.Failure -> hash
        }

    private fun read(encoded: String): Outcome<ForeignHash, ForeignPasswordFailure> {
        val hash = ForeignHashes.read(encoded = encoded, limits = limits)
        val isRefused = hash is Outcome.Success && !isPermitted(hash.value)
        return when (isRefused) {
            true -> Outcome.Failure(ForeignPasswordFailure.Refused)
            false -> hash
        }
    }

    private fun isPermitted(hash: ForeignHash): Boolean = when (hash) {
        is ForeignHash.Bcrypt -> isOwnCodePermitted
        is ForeignHash.Scrypt -> isOwnCodePermitted
        is ForeignHash.Argon2 -> isOwnCodePermitted
        is ForeignHash.Pbkdf2 -> isPbkdf2Permitted(hash)
    }

    private fun isPbkdf2Permitted(hash: ForeignHash.Pbkdf2): Boolean =
        policy.permits(hash.function.algorithm, AlgorithmUse.Verify) &&
            policy.permitsIterations(hash.iterations.toInt(), AlgorithmUse.Verify)

    private suspend fun check(password: SecretText, hash: ForeignHash): Outcome<Verification, ForeignPasswordFailure> {
        if (password.length > limits.maximumPasswordLength) return Outcome.Failure(ForeignPasswordFailure.LimitExceeded)
        val isRight = isReadable(password, hash) && matches(password, hash)
        return Outcome.Success(Verification.of(isRight))
    }

    private fun isReadable(password: SecretText, hash: ForeignHash): Boolean {
        val isComplete = hash is ForeignHash.Argon2 || password.reveal { chars -> Char.MIN_VALUE !in chars }
        return isComplete && isWellFormed(password)
    }

    private suspend fun matches(password: SecretText, hash: ForeignHash): Boolean {
        val derived = derivations.derive(password, hash)
        val isRight = ConstantTime.equals(first = derived, second = hash.content.hash)
        derived.fill(0)
        return isRight
    }
}
