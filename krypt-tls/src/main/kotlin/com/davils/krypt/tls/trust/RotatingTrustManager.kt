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

package com.davils.krypt.tls.trust

import com.davils.krypt.primitive.Crypto
import com.davils.krypt.tls.TlsRole
import com.davils.krypt.tls.internal.Handshake
import com.davils.krypt.tls.internal.JcaCertificates
import com.davils.krypt.tls.internal.Sessions
import com.davils.krypt.tls.internal.SharedTrust
import com.davils.krypt.tls.internal.TrustCheck
import com.davils.krypt.tls.peer.PeerAuthorizer
import com.davils.krypt.tls.peer.PeerIdentity
import com.davils.krypt.x509.Certificates
import com.davils.krypt.x509.extension.KeyPurposes
import com.davils.krypt.x509.path.TrustAnchor
import kotlinx.coroutines.runBlocking
import kotlinx.io.bytestring.ByteString
import java.net.Socket
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import javax.net.ssl.SSLEngine
import javax.net.ssl.SSLSession
import javax.net.ssl.X509ExtendedTrustManager

/**
 * The trust manager of krypt: it validates the certificates of a TLS peer with the path validation of krypt-x509 by
 * RFC 5280 against anchors it reads atomically, so [rotate] changes the trust of every later handshake without a new
 * SSLContext.
 *
 * A path that ends in an anchor of the JDK, included by [TrustSettings.isSystemIncluded], must in addition be accepted
 * by the default PKIX trust manager of the JDK over its own trust store, for the same side, so that the restrictions
 * the JDK places on its roots still apply: the distrust of authorities by `jdk.security.caDistrustPolicies`, the
 * algorithms of `jdk.certpath.disabledAlgorithms` and the constraints of the anchors. Both must accept such a path; a
 * refusal of the JDK ends the handshake with [TrustFailure.NoTrustedPath]. A path to an anchor of the application,
 * even one the JDK also holds, is validated by krypt alone.
 *
 * A manager checks one side, the [peer]: a server with the purpose serverAuth, a client with clientAuth, each
 * required in the extended key usage of the peer and of every authority on the path that has one. After the path it
 * checks, in this order, the host name of a server by RFC 9525, the pins, the TLS feature status_request of RFC 7633,
 * the Certificate Transparency and the authorizer; the first refusal ends the handshake with a
 * [TrustRefusedException], whose [TrustFailure] the application reads with [TrustFailure.of]. The identity of an
 * accepted peer is recorded in the session for [PeerIdentity.of].
 *
 * The revocation of every certificate on the path is decided, unless the mode is [RevocationMode.Off], by the OCSP
 * response the peer stapled for it (TLS 1.3 staples one per certificate), the [TrustSettings.cache], the
 * [TrustSettings.ocspSource] and the [TrustSettings.revocationListSource], in this order.
 *
 * JSSE calls a trust manager synchronously, so the suspending checks run in `runBlocking` on the thread of JSSE; the
 * JCA backend of krypt does not really suspend, but a source of the application that does, such as one that fetches
 * a response, blocks the handshake while it waits. krypt starts no thread, opens no connection of its own and sets no
 * timeout: such a source bounds its own time, such as with `withTimeout`, and must never resume on a single-threaded
 * dispatcher whose thread runs the handshake, or the handshake deadlocks.
 *
 * Safe to share between threads.
 *
 * @property settings the trust settings.
 * @property peer the side this manager checks.
 * @since 1.0.0
 */
public class RotatingTrustManager internal constructor(
    crypto: Crypto,
    public val settings: TrustSettings,
    public val peer: TlsRole,
    private val serverName: String?,
    private val isHostnameVerified: Boolean,
    authorizer: PeerAuthorizer?,
    private val shared: SharedTrust,
) : X509ExtendedTrustManager() {
    private val certificates: Certificates = Certificates(crypto, settings.limits)

    private val purpose = listOf(KeyPurposes.ClientAuth, KeyPurposes.ServerAuth)[peer.ordinal]

    private val trustCheck: TrustCheck = TrustCheck(
        crypto = crypto,
        settings = settings,
        purpose = purpose,
        authorizer = authorizer,
        peer = peer,
        log = shared.log,
    )

    /**
     * The anchors every new handshake is checked against: those of the application and, if included, those of the
     * JDK.
     *
     * @since 1.0.0
     */
    public val anchors: List<TrustAnchor> get() = shared.current.anchors

    /**
     * Replaces the anchors of the application for every later handshake; the anchors of the JDK stay if they were
     * included. A handshake in progress finishes with the anchors it started with. The anchors are shared with every
     * context derived by [com.davils.krypt.tls.TlsContext.withAuthorizer], so the rotation reaches all of them, and
     * none of them resumes a session made before it.
     *
     * @param anchors the new anchors of the application.
     * @throws IllegalArgumentException if there are more than [TrustSettings.HARD_MAXIMUM_ANCHORS] anchors.
     * @since 1.0.0
     */
    public fun rotate(anchors: List<TrustAnchor>) {
        require(anchors.size <= TrustSettings.HARD_MAXIMUM_ANCHORS) {
            "At most ${TrustSettings.HARD_MAXIMUM_ANCHORS} anchors are trusted"
        }
        shared.rotate(anchors)
    }

    @Throws(CertificateException::class)
    override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) {
        verify(side = TlsRole.Client, chain = chain, authType = authType, session = null)
    }

    @Throws(CertificateException::class)
    override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?, socket: Socket?) {
        verify(side = TlsRole.Client, chain = chain, authType = authType, session = Sessions.of(socket))
    }

    @Throws(CertificateException::class)
    override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?, engine: SSLEngine?) {
        verify(side = TlsRole.Client, chain = chain, authType = authType, session = Sessions.of(engine))
    }

    @Throws(CertificateException::class)
    override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {
        verify(side = TlsRole.Server, chain = chain, authType = authType, session = null)
    }

    @Throws(CertificateException::class)
    override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?, socket: Socket?) {
        verify(side = TlsRole.Server, chain = chain, authType = authType, session = Sessions.of(socket))
    }

    @Throws(CertificateException::class)
    override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?, engine: SSLEngine?) {
        verify(side = TlsRole.Server, chain = chain, authType = authType, session = Sessions.of(engine))
    }

    override fun getAcceptedIssuers(): Array<X509Certificate> = shared.current.issuers.toTypedArray()

    /**
     * Shows the side and the number of anchors.
     *
     * @return the manager as text.
     * @since 1.0.0
     */
    override fun toString(): String = "RotatingTrustManager(peer=$peer, anchors=${anchors.size})"

    private fun verify(side: TlsRole, chain: Array<out X509Certificate>?, authType: String?, session: SSLSession?) {
        try {
            verified(side = side, chain = chain, authType = authType, session = session)
        } catch (refusal: TrustRefusedException) {
            val failure = refusal.failure.takeUnless { found -> found == TrustFailure.Unauthorized }
            failure?.let { found -> shared.log.refused(peer = peer, failure = found) }
            throw refusal
        }
    }

    private fun verified(side: TlsRole, chain: Array<out X509Certificate>?, authType: String?, session: SSLSession?) {
        if (side != peer) throw TrustRefusedException(TrustFailure.WrongSide)
        val decoded = JcaCertificates.fromJca(certificates, chain)
        val presented = decoded ?: throw TrustRefusedException(TrustFailure.Malformed)
        val jca = chain.orEmpty()
        val handshake = Handshake(
            chain = presented,
            staples = Sessions.staples(session).map { response -> ByteString(response) },
            host = serverName ?: Sessions.requestedHost(session) ?: session?.peerHost,
            isHostVerified = isHostnameVerified && peer == TlsRole.Server,
        )
        val current = shared.current
        val system = shared.system
        val identity = runBlocking {
            trustCheck.check(handshake = handshake, anchors = current.anchors) { anchor ->
                val isSystemOnly = anchor in system.anchors && anchor !in current.application
                !isSystemOnly || system.isAccepted(chain = jca, authType = authType, side = side)
            }
        }
        session?.putValue(PeerIdentity.SESSION_KEY, identity)
    }
}
