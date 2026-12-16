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

@file:OptIn(DavilsInternal::class, ExperimentalAtomicApi::class)

package com.davils.krypt.tls

import com.davils.kore.core.annotation.DavilsInternal
import com.davils.krypt.keystore.Identity
import com.davils.krypt.primitive.UnsupportedAlgorithmException
import com.davils.krypt.primitive.secureRandom
import com.davils.krypt.tls.internal.ConfiguredServerSocketFactory
import com.davils.krypt.tls.internal.ConfiguredSocketFactory
import com.davils.krypt.tls.internal.Derivation
import com.davils.krypt.tls.internal.HostNames
import com.davils.krypt.tls.internal.Jsse
import com.davils.krypt.tls.internal.NarrowedAuthorizer
import com.davils.krypt.tls.internal.SharedTrust
import com.davils.krypt.tls.internal.SystemTrust
import com.davils.krypt.tls.internal.TlsLog
import com.davils.krypt.tls.peer.PeerAuthorizer
import com.davils.krypt.tls.trust.RotatingTrustManager
import com.davils.krypt.x509.Certificates
import com.davils.krypt.x509.path.TrustAnchor
import java.io.InputStream
import java.net.Socket
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLEngine
import javax.net.ssl.SSLParameters
import javax.net.ssl.SSLServerSocketFactory
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import kotlin.concurrent.atomics.AtomicLong
import kotlin.concurrent.atomics.ExperimentalAtomicApi

private const val DERIVED_MARKER: String = "derived, "

/**
 * The JSSE objects of a [TlsConfiguration]: an [SSLContext] with the [keyManager] and the [trustManager] of krypt, and
 * the engines, parameters and socket factories configured from it.
 *
 * krypt never opens a socket: the application creates and connects them, through the factories or by itself, and
 * hands an existing plain socket to [startTlsClient] or [startTlsServer] to upgrade it. Identities and anchors are
 * rotated in place by [rotate], without a new context.
 *
 * A client that calls several services with one identity but accepts a different peer for each derives a context per
 * peer with [withAuthorizer]: the derived contexts share the [keyManager] and the anchors of this context, so one
 * [rotate] reaches all of them.
 *
 * Safe to share between threads.
 *
 * @property configuration the configuration.
 * @since 1.0.0
 */
public class TlsContext private constructor(
    public val configuration: TlsConfiguration,
    private val derivation: Derivation?,
) {
    private val crypto = configuration.crypto

    private val isClient: Boolean = configuration.role == TlsRole.Client

    private val shared: SharedTrust = derivation?.shared ?: SharedTrust(
        system = SystemTrust.load(
            codec = Certificates(crypto, configuration.trust.limits),
            isIncluded = configuration.trust.isSystemIncluded,
        ),
        anchors = configuration.trust.anchors,
        log = TlsLog(crypto.environment),
    )

    private val seenGeneration = AtomicLong(shared.generation)

    /**
     * The authorizer this context applies after the path validation: that of the configuration, and for a context
     * made by [withAuthorizer] in addition every authorizer it was derived with, all of which must grant the peer.
     * Null admits every peer whose path is valid.
     *
     * @since 2.0.0
     */
    public val authorizer: PeerAuthorizer? = derivation?.authorizer ?: configuration.authorizer

    /**
     * The key manager, which offers the identities. A context made by [withAuthorizer] has the very key manager of the
     * context it was derived from.
     *
     * @since 1.0.0
     */
    public val keyManager: RotatingKeyManager =
        derivation?.keyManager ?: RotatingKeyManager(crypto, configuration.identities)

    /**
     * The trust manager, which checks the peer against the anchors this context shares with every context derived from
     * it and applies [authorizer].
     *
     * @since 1.0.0
     */
    public val trustManager: RotatingTrustManager = RotatingTrustManager(
        crypto = crypto,
        settings = configuration.trust,
        peer = TlsRole.entries[1 - configuration.role.ordinal],
        serverName = configuration.serverName,
        isHostnameVerified = configuration.isHostnameVerified,
        authorizer = authorizer,
        shared = shared,
    )

    /**
     * The context of JSSE.
     *
     * @since 1.0.0
     */
    public val sslContext: SSLContext = Jsse.context(configuration.provider)

    /**
     * What the JSSE provider offers.
     *
     * @since 1.0.0
     */
    public val capabilities: TlsCapabilities

    private val versions: List<TlsVersion>

    private val cipherSuites: List<CipherSuite>

    private val namedGroups: List<NamedGroup>

    init {
        sslContext.init(arrayOf(keyManager), arrayOf(trustManager), crypto.secureRandom())
        capabilities = TlsCapabilities.of(sslContext)
        versions = configuration.versions.filter { version -> version in capabilities.versions }
        cipherSuites = configuration.cipherSuites.filter { suite -> suite in capabilities.cipherSuites }
        namedGroups = configuration.namedGroups.filter { group -> group in capabilities.namedGroups }
        if (namedGroups.isEmpty()) throw groupsMissing(configuration.namedGroups)
        val missing = listOf(versions, cipherSuites, namedGroups).count { offered -> offered.isEmpty() }
        check(missing == 0) { "The JSSE provider offers none of the configured versions, cipher suites or groups" }
        val timeout = configuration.sessionTimeout.inWholeSeconds.toInt()
        listOf(sslContext.clientSessionContext, sslContext.serverSessionContext).forEach { sessions ->
            sessions.sessionCacheSize = configuration.sessionCacheSize
            sessions.sessionTimeout = timeout
        }
    }

    /**
     * Creates the context.
     *
     * @param configuration the configuration.
     * @throws java.security.NoSuchAlgorithmException if the JSSE provider offers no TLS.
     * @throws UnsupportedAlgorithmException if the provider offers none of the configured groups, such as a provider
     *   without a hybrid post-quantum group under the default groups; krypt never falls back to a classical key
     *   exchange.
     * @throws IllegalStateException if the provider offers none of the configured versions or cipher suites, or the
     *   key of an identity was destroyed.
     * @since 1.0.0
     */
    public constructor(configuration: TlsConfiguration) : this(configuration = configuration, derivation = null)

    /**
     * Returns the parameters of a new connection: the versions, cipher suites, groups and signature schemes, ALPN, for
     * a client the server name indication of [host] or of [TlsConfiguration.serverName] if it is a DNS name, and for a
     * server the client authentication.
     *
     * @param host the host a client connects to, or null.
     * @return fresh parameters.
     * @since 1.0.0
     */
    public fun parameters(host: String? = null): SSLParameters {
        forgetStaleSessions()
        val parameters = SSLParameters()
        parameters.protocols = versions.map { version -> version.protocolName }.toTypedArray()
        parameters.cipherSuites = cipherSuites.map { suite -> suite.suiteName }.toTypedArray()
        parameters.namedGroups = namedGroups.map { group -> group.groupName }.toTypedArray()
        parameters.signatureSchemes = configuration.signatureSchemes.map { scheme -> scheme.schemeName }.toTypedArray()
        parameters.applicationProtocols = configuration.applicationProtocols.toTypedArray()
        parameters.useCipherSuitesOrder = true
        parameters.needClientAuth = configuration.clientAuthentication == ClientAuthentication.Required
        if (configuration.clientAuthentication == ClientAuthentication.Requested) parameters.wantClientAuth = true
        val name = (configuration.serverName ?: host)?.takeIf { found -> isClient && HostNames.isDnsName(found) }
        if (name != null) parameters.serverNames = listOf(SNIHostName(name.lowercase().removeSuffix(".")))
        return parameters
    }

    /**
     * Creates an engine for one connection, in client mode for a client and in server mode for a server.
     *
     * A client engine created for a [host] and [port] can resume an earlier session with that peer; one created
     * without cannot.
     *
     * @param host the host of the peer, or null.
     * @param port the port of the peer, or -1.
     * @return the engine.
     * @since 1.0.0
     */
    public fun createEngine(host: String? = null, port: Int = -1): SSLEngine {
        val engine = engineFor(host, port)
        engine.useClientMode = isClient
        engine.sslParameters = parameters(host)
        return engine
    }

    /**
     * Returns a factory of client sockets that configures every socket it creates; the application connects them.
     *
     * @return the factory.
     * @throws IllegalStateException if this is the context of a server.
     * @since 1.0.0
     */
    public fun socketFactory(): SSLSocketFactory {
        check(isClient) { "Only a client creates client sockets" }
        return ConfiguredSocketFactory(
            delegate = sslContext.socketFactory,
            suites = cipherSuites.map { suite -> suite.suiteName },
            configure = ::configured,
        )
    }

    /**
     * Returns a factory of server sockets that configures every socket it creates; the application binds them.
     *
     * @return the factory.
     * @throws IllegalStateException if this is the context of a client.
     * @since 1.0.0
     */
    public fun serverSocketFactory(): SSLServerSocketFactory {
        check(!isClient) { "Only a server creates server sockets" }
        return ConfiguredServerSocketFactory(sslContext.serverSocketFactory) { parameters() }
    }

    /**
     * Upgrades a connected plain socket of the application to TLS as a client, such as after STARTTLS. The handshake
     * starts with the first read or write, or with [SSLSocket.startHandshake].
     *
     * @param socket the connected socket, which the application owns.
     * @param host the host of the server, for the server name indication and the host name check.
     * @param port the port of the server.
     * @param autoClose whether closing the TLS socket closes [socket].
     * @return the TLS socket over [socket].
     * @throws IllegalStateException if this is the context of a server.
     * @throws java.io.IOException if [socket] is not connected.
     * @since 1.0.0
     */
    public fun startTlsClient(
        socket: Socket,
        host: String,
        port: Int = socket.port,
        autoClose: Boolean = true,
    ): SSLSocket {
        check(isClient) { "Only a client upgrades as a client" }
        return configured(sslContext.socketFactory.createSocket(socket, host, port, autoClose) as SSLSocket, host)
    }

    /**
     * Upgrades a connected plain socket of the application to TLS as a server, such as after STARTTLS.
     *
     * @param socket the connected socket, which the application owns.
     * @param consumed the bytes the application already read from [socket] that belong to the handshake, or null.
     * @param autoClose whether closing the TLS socket closes [socket].
     * @return the TLS socket over [socket].
     * @throws IllegalStateException if this is the context of a client.
     * @throws java.io.IOException if [socket] is not connected.
     * @since 1.0.0
     */
    public fun startTlsServer(socket: Socket, consumed: InputStream? = null, autoClose: Boolean = true): SSLSocket {
        check(!isClient) { "Only a server upgrades as a server" }
        return configured(sslContext.socketFactory.createSocket(socket, consumed, autoClose) as SSLSocket, null)
    }

    /**
     * Replaces the identities, the anchors or both for every later full handshake and invalidates the sessions JSSE
     * keeps, so they are not resumed. A connection already established keeps working.
     *
     * The rotation reaches every context derived from this one by [withAuthorizer]: they share the key manager and the
     * anchors, and each forgets its sessions before its next connection, so no peer is resumed past the rotation
     * without the authorizer.
     *
     * @param identities the new identities, or null to keep them.
     * @param anchors the new anchors of the application, or null to keep them.
     * @throws IllegalArgumentException if a bound of [TlsConfiguration] or [com.davils.krypt.tls.trust.TrustSettings]
     *   is exceeded.
     * @throws IllegalStateException if the key of an identity was destroyed, or this context was made by
     *   [withAuthorizer]: only the context it was derived from rotates.
     * @since 1.0.0
     */
    public fun rotate(identities: List<Identity>? = null, anchors: List<TrustAnchor>? = null) {
        check(derivation == null) { "A derived context is rotated through the context it was derived from" }
        identities?.let { found ->
            keyManager.rotate(found)
            shared.log.identities(found)
        }
        anchors?.let { found ->
            trustManager.rotate(found)
            shared.log.anchors(found.size)
        }
        seenGeneration.store(shared.advance())
        Jsse.invalidate(sslContext.clientSessionContext)
        Jsse.invalidate(sslContext.serverSessionContext)
    }

    /**
     * Returns a client context that admits only the peers both [authorizer] of this context and [authorizer] grant,
     * for a client that calls several services with one identity but accepts a different peer for each, such as the
     * SPIFFE id of the service it calls.
     *
     * The derived context shares the [keyManager] and the anchors of this context, so [rotate] on this context reaches
     * it at once; it never rotates on its own. It never accepts more than this context: the versions, cipher suites,
     * groups, signature schemes, path validation, revocation, Certificate Transparency, pins and host name check stay
     * those of the [configuration], and the authorizer of this context still applies before [authorizer]. It has its
     * own [sslContext], so a session one authorizer admitted is never resumed under another. A failing authorizer
     * refuses the peer. A derived context can be derived again, narrowing further.
     *
     * Deriving holds no reference to the derived context in this one; a context that is no longer used is collected.
     *
     * @param authorizer the authorizer that narrows the peers, such as one that admits a single SPIFFE id.
     * @return the derived context.
     * @throws IllegalStateException if this is the context of a server.
     * @since 2.0.0
     */
    public fun withAuthorizer(authorizer: PeerAuthorizer): TlsContext {
        check(isClient) { "Only a client context is derived with its own authorizer" }
        val narrowed = NarrowedAuthorizer.of(original = this.authorizer, narrowing = authorizer)
        val derived = Derivation(shared = shared, keyManager = keyManager, authorizer = narrowed)
        return TlsContext(configuration = configuration, derivation = derived)
    }

    /**
     * Shows the configuration, and whether the context was made by [withAuthorizer].
     *
     * @return the context as text.
     * @since 1.0.0
     */
    override fun toString(): String {
        val marker = DERIVED_MARKER.takeIf { derivation != null }.orEmpty()
        return "TlsContext($marker$configuration)"
    }

    private fun forgetStaleSessions() {
        val current = shared.generation
        val previous = seenGeneration.exchange(current)
        if (previous == current) return
        Jsse.invalidate(sslContext.clientSessionContext)
        Jsse.invalidate(sslContext.serverSessionContext)
    }

    private fun engineFor(host: String?, port: Int): SSLEngine {
        if (host == null) return sslContext.createSSLEngine()
        return sslContext.createSSLEngine(host, port)
    }

    private fun configured(socket: SSLSocket, host: String?): SSLSocket {
        socket.useClientMode = isClient
        socket.sslParameters = parameters(host)
        return socket
    }

    private fun groupsMissing(configured: List<NamedGroup>): UnsupportedAlgorithmException =
        UnsupportedAlgorithmException(
            algorithmName = configured.joinToString(separator = ", ") { group -> group.groupName },
            cause = null,
            hint = "The JSSE provider offers none of these groups. krypt never falls back to a classical key " +
                "exchange by itself: use a JSSE provider with a hybrid group such as X25519MLKEM768, or name the " +
                "classical groups in namedGroups for a peer without a hybrid group",
        )
}
