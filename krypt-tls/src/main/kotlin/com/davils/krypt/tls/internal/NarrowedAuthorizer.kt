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

package com.davils.krypt.tls.internal

import com.davils.krypt.tls.peer.Authorization
import com.davils.krypt.tls.peer.PeerAuthorizer
import com.davils.krypt.tls.peer.PeerIdentity

internal class NarrowedAuthorizer(
    private val original: PeerAuthorizer,
    private val narrowing: PeerAuthorizer,
) : PeerAuthorizer {
    override suspend fun authorize(peer: PeerIdentity): Authorization {
        val first = original.authorize(peer)
        if (first != Authorization.Granted) return Authorization.Denied
        return narrowing.authorize(peer)
    }

    companion object {
        fun of(original: PeerAuthorizer?, narrowing: PeerAuthorizer): PeerAuthorizer {
            val existing = original ?: return narrowing
            return NarrowedAuthorizer(original = existing, narrowing = narrowing)
        }
    }
}
