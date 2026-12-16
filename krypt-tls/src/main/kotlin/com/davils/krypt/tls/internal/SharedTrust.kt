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

@file:OptIn(ExperimentalAtomicApi::class)

package com.davils.krypt.tls.internal

import com.davils.krypt.x509.path.TrustAnchor
import kotlin.concurrent.atomics.AtomicLong
import kotlin.concurrent.atomics.AtomicReference
import kotlin.concurrent.atomics.ExperimentalAtomicApi

internal class SharedTrust(val system: SystemTrust, anchors: List<TrustAnchor>, val log: TlsLog) {
    private val ring = AtomicReference(TrustRing.of(application = anchors, system = system.anchors))

    private val rotations = AtomicLong(0L)

    val current: TrustRing get() = ring.load()

    val generation: Long get() = rotations.load()

    fun rotate(anchors: List<TrustAnchor>): Long {
        ring.store(TrustRing.of(application = anchors, system = system.anchors))
        return advance()
    }

    fun advance(): Long = rotations.addAndFetch(1L)
}
