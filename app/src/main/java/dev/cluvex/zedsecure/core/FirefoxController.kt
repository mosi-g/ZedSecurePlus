package dev.cluvex.zedsecure.core

import dev.cluvex.zedsecure.core.AppLog as Log
import dev.cluvex.zedsecure.domain.config.FirefoxApi
import dev.cluvex.zedsecure.domain.config.FirefoxException
import dev.cluvex.zedsecure.domain.config.FirefoxQuota
import dev.cluvex.zedsecure.domain.config.FirefoxServer
import dev.cluvex.zedsecure.domain.config.FirefoxStoredAuth
import dev.cluvex.zedsecure.domain.config.LocalProxyAuth
import java.io.BufferedInputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.Collections
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch

/**
 * Firefox VPN data plane: a loopback SOCKS5 server whose TCP CONNECTs
 * are forwarded through TLS HTTP CONNECT to the chosen Fastly edge,
 * authenticated with the Guardian ProxyPass JWT
 * ("Proxy-Authorization: Bearer …"). The TUN front bridges onto the
 * SOCKS port exactly like Lantern/Psiphon.
 *
 * TCP only. SOCKS UDP ASSOCIATE (and BIND) are refused and logged:
 * HTTP CONNECT cannot carry UDP, so UDP must be blocked/dropped by
 * the routing front, never leaked direct. DNS should arrive as TCP
 * or be resolved by the front (socks5h-style hostnames are passed
 * through to the edge unresolved).
 *
 * The ProxyPass is rotated before its JWT expiry (and once on a
 * 401/407 from the edge); every refreshed [FirefoxStoredAuth] is
 * handed to [onAuthUpdated] so the parent can re-seal and persist it.
 * Control-plane calls go through [apiSocksPort] when set (Over
 * Aether), which is also how a Guardian 451 is avoided.
 *
 * [protectSocket] must VpnService.protect() the raw edge socket
 * before connect, or the edge connection loops into the TUN.
 */
class FirefoxController(
    private val protectSocket: (Socket) -> Boolean,
    private val onAuthUpdated: (FirefoxStoredAuth) -> Unit = {},
    private val onQuota: (FirefoxQuota) -> Unit = {},
    private val onStopped: (String?) -> Unit = {},
    /** Require LocalProxyAuth user/pass on the loopback SOCKS. */
    private val requireLocalAuth: Boolean = false,
) {
    private val active = AtomicBoolean(false)
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val clients: MutableSet<Socket> = Collections.synchronizedSet(mutableSetOf())
    private val pool = Executors.newCachedThreadPool { r ->
        Thread(r, "firefox-socks").apply { isDaemon = true }
    }

    @Volatile private var serverSocket: ServerSocket? = null
    @Volatile private var rotationJob: Job? = null
    @Volatile private var server: FirefoxServer? = null
    @Volatile private var auth: FirefoxStoredAuth? = null
    @Volatile private var api: FirefoxApi = FirefoxApi()
    @Volatile private var socksPort: Int = 0

    /** Carrier SOCKS the edge itself is dialed through (Over Aether). */
    @Volatile private var upstreamSocksPort: Int? = null

    val isRunning: Boolean get() = active.get()
    val currentAuth: FirefoxStoredAuth? get() = auth
    val currentServer: FirefoxServer? get() = server

    /**
     * Ensures a fresh ProxyPass, binds the SOCKS listener and starts
     * accepting + rotating. False (with [onStopped] reason) on any
     * failure; nothing is left half-bound.
     */
    suspend fun start(
        socksPort: Int,
        server: FirefoxServer,
        auth: FirefoxStoredAuth,
        apiSocksPort: Int? = null,
        upstreamSocksPort: Int? = null,
    ): Boolean {
        stop()
        this.socksPort = socksPort
        this.server = server
        this.api = FirefoxApi(apiSocksPort)
        // Over Aether the edge connection itself rides the carrier:
        // without this the protected socket would dial the edge
        // direct around Aether while only the control plane used it.
        this.upstreamSocksPort = upstreamSocksPort
        val readyAuth = try {
            if (auth.proxyPassFresh) auth else refreshPass(auth)
        } catch (e: Exception) {
            Log.e(TAG, "ProxyPass fetch failed", e)
            onStopped((e as? FirefoxException)?.message ?: e.message ?: "Firefox token failed")
            return false
        }
        this.auth = readyAuth
        val listener = try {
            ServerSocket().apply {
                reuseAddress = true
                bind(InetSocketAddress(InetAddress.getByName("127.0.0.1"), socksPort), 128)
            }
        } catch (e: Exception) {
            Log.e(TAG, "SOCKS bind on $socksPort failed", e)
            onStopped(e.message ?: "Firefox SOCKS bind failed")
            return false
        }
        serverSocket = listener
        active.set(true)
        Log.i(
            TAG,
            "SOCKS5 on 127.0.0.1:$socksPort -> ${server.hostname}:${server.port} " +
                "(${server.label}); TCP only, UDP unsupported",
        )
        pool.execute { acceptLoop(listener) }
        rotationJob = scope.launch { rotationLoop() }
        return true
    }

    /** Proves real traffic flows, like LanternController.awaitReady. */
    fun awaitReady(timeoutMs: Int = 20_000): Boolean =
        active.get() && TunnelReadiness.verify(socksPort, timeoutMs)

    @Synchronized
    fun stop() {
        if (!active.getAndSet(false) && serverSocket == null) return
        rotationJob?.cancel()
        rotationJob = null
        runCatching { serverSocket?.close() }
        serverSocket = null
        synchronized(clients) {
            clients.forEach { runCatching { it.close() } }
            clients.clear()
        }
        Log.i(TAG, "stopped")
    }

    /** Release the coroutine scope; call when the owner is done. */
    fun shutdown() {
        stop()
        scope.cancel()
        pool.shutdownNow()
    }

    // -- ProxyPass rotation -------------------------------------------

    private suspend fun refreshPass(current: FirefoxStoredAuth): FirefoxStoredAuth {
        val (updated, pass) = api.fetchProxyPass(current)
        auth = updated
        onAuthUpdated(updated)
        pass.quota?.let(onQuota)
        Log.i(TAG, "ProxyPass rotated, expires in ${(pass.expiresAtMs - System.currentTimeMillis()) / 1000}s")
        return updated
    }

    private suspend fun rotationLoop() {
        while (scope.isActive && active.get()) {
            val current = auth ?: return
            val waitMs = (current.proxyPassExpiresAtMs - System.currentTimeMillis() - ROTATE_EARLY_MS)
                .coerceIn(5_000, 10 * 60_000)
            delay(waitMs)
            if (!active.get()) return
            runCatching { refreshPass(auth ?: return) }
                .onFailure { e ->
                    // Keep serving on the old pass until it truly
                    // expires; the edge 401 path retries once too.
                    Log.w(TAG, "ProxyPass rotation failed: ${e.message}")
                    if ((auth?.proxyPassExpiresAtMs ?: 0) < System.currentTimeMillis()) {
                        fail("Firefox ProxyPass expired and refresh failed: ${e.message}")
                        return
                    }
                }
        }
    }

    private fun fail(message: String) {
        if (active.get()) {
            Log.e(TAG, message)
            stop()
            onStopped(message)
        }
    }

    // -- SOCKS5 front ---------------------------------------------------

    private fun acceptLoop(listener: ServerSocket) {
        while (active.get()) {
            val client = try {
                listener.accept()
            } catch (e: Exception) {
                if (active.get()) Log.w(TAG, "accept failed: ${e.message}")
                return
            }
            clients += client
            pool.execute {
                try {
                    handleClient(client)
                } catch (e: Exception) {
                    Log.d(TAG, "client ended: ${e.message}")
                } finally {
                    clients -= client
                    runCatching { client.close() }
                }
            }
        }
    }

    private fun handleClient(client: Socket) {
        client.tcpNoDelay = true
        client.soTimeout = HANDSHAKE_TIMEOUT_MS
        val input = BufferedInputStream(client.getInputStream())
        val output = client.getOutputStream()
        if (!socksHandshake(input, output)) return
        val header = readExactly(input, 4) ?: return
        if (header[0].toInt() != 0x05) return
        val command = header[1].toInt() and 0xff
        val addressType = header[3].toInt() and 0xff
        val host = when (addressType) {
            0x01 -> readExactly(input, 4)?.joinToString(".") { (it.toInt() and 0xff).toString() }
            0x03 -> {
                val length = input.read()
                if (length <= 0) null else readExactly(input, length)?.decodeToString()
            }
            0x04 -> readExactly(input, 16)?.let { bytes ->
                InetAddress.getByAddress(bytes).hostAddress
            }
            else -> null
        }
        val portBytes = readExactly(input, 2)
        if (host.isNullOrBlank() || portBytes == null) {
            socksReply(output, 0x08)
            return
        }
        val port = ((portBytes[0].toInt() and 0xff) shl 8) or (portBytes[1].toInt() and 0xff)
        if (command != 0x01) {
            // 0x03 UDP ASSOCIATE / 0x02 BIND: HTTP CONNECT is TCP-only.
            Log.w(TAG, "refusing SOCKS command $command to $host:$port — Firefox VPN carries TCP only, UDP unsupported")
            socksReply(output, 0x07)
            return
        }
        val edge = connectEdge(host, port)
        if (edge == null) {
            socksReply(output, 0x05)
            return
        }
        clients += edge
        try {
            socksReply(output, 0x00)
            client.soTimeout = 0
            edge.soTimeout = 0
            relay(client, input, output, edge)
        } finally {
            clients -= edge
            runCatching { edge.close() }
        }
    }

    private fun socksHandshake(input: InputStream, output: OutputStream): Boolean {
        val greeting = readExactly(input, 2) ?: return false
        if (greeting[0].toInt() != 0x05) return false
        val methods = readExactly(input, greeting[1].toInt() and 0xff) ?: return false
        val offered = methods.map { it.toInt() and 0xff }.toSet()
        val credentials = LocalProxyAuth.current
        return when {
            requireLocalAuth && credentials != null -> {
                if (0x02 !in offered) {
                    output.write(byteArrayOf(0x05, 0xff.toByte())); output.flush(); false
                } else {
                    output.write(byteArrayOf(0x05, 0x02)); output.flush()
                    socksUserPass(input, output, credentials)
                }
            }
            0x00 in offered -> {
                output.write(byteArrayOf(0x05, 0x00)); output.flush(); true
            }
            credentials != null && 0x02 in offered -> {
                output.write(byteArrayOf(0x05, 0x02)); output.flush()
                socksUserPass(input, output, credentials)
            }
            else -> {
                output.write(byteArrayOf(0x05, 0xff.toByte())); output.flush(); false
            }
        }
    }

    private fun socksUserPass(
        input: InputStream,
        output: OutputStream,
        credentials: LocalProxyAuth.Credentials,
    ): Boolean {
        val head = readExactly(input, 2) ?: return false
        val user = readExactly(input, head[1].toInt() and 0xff)?.decodeToString() ?: return false
        val passLength = input.read()
        if (passLength < 0) return false
        val pass = readExactly(input, passLength)?.decodeToString() ?: return false
        val ok = user == credentials.user && pass == credentials.pass
        output.write(byteArrayOf(0x01, if (ok) 0x00 else 0x01))
        output.flush()
        return ok
    }

    private fun socksReply(output: OutputStream, code: Int) {
        runCatching {
            output.write(byteArrayOf(0x05, code.toByte(), 0x00, 0x01, 0, 0, 0, 0, 0, 0))
            output.flush()
        }
    }

    // -- Fastly CONNECT edge --------------------------------------------

    /**
     * TLS to the edge + HTTP CONNECT with the ProxyPass. One retry
     * with a freshly minted pass on 401/407 (Firefox does the same
     * token rotation on proxy auth errors).
     */
    private fun connectEdge(host: String, port: Int): Socket? {
        repeat(2) { attempt ->
            val currentAuth = auth ?: return null
            val edgeServer = server ?: return null
            var raw: Socket? = null
            try {
                raw = Socket()
                raw.tcpNoDelay = true
                val upstream = upstreamSocksPort
                if (upstream != null) {
                    // Loopback carrier: no protect() (it must stay
                    // inside the carrier, not bypass the TUN), and
                    // the edge hostname is resolved by the carrier.
                    raw.connect(InetSocketAddress("127.0.0.1", upstream), CONNECT_TIMEOUT_MS)
                    socksConnect(raw, edgeServer.hostname, edgeServer.port)
                } else {
                    if (!protectSocket(raw)) throw IOException("VpnService.protect failed")
                    raw.connect(
                        InetSocketAddress(edgeServer.hostname, edgeServer.port),
                        CONNECT_TIMEOUT_MS,
                    )
                }
                val tls = (SSLSocketFactory.getDefault() as SSLSocketFactory)
                    .createSocket(raw, edgeServer.hostname, edgeServer.port, true) as SSLSocket
                tls.useClientMode = true
                tls.sslParameters = tls.sslParameters.apply {
                    endpointIdentificationAlgorithm = "HTTPS"
                    serverNames = listOf(SNIHostName(edgeServer.hostname))
                    // HTTP/1.1 CONNECT; h2 CONNECT needs a real h2
                    // stack this controller deliberately does not fake.
                    if (android.os.Build.VERSION.SDK_INT >= 29) {
                        applicationProtocols = arrayOf("http/1.1")
                    }
                }
                tls.soTimeout = CONNECT_TIMEOUT_MS
                tls.startHandshake()
                val authority = if (host.contains(':') && !host.startsWith("[")) {
                    "[$host]:$port"
                } else {
                    "$host:$port"
                }
                val request = "CONNECT $authority HTTP/1.1\r\n" +
                    "Host: $authority\r\n" +
                    "Proxy-Authorization: Bearer ${currentAuth.proxyPass}\r\n" +
                    "Proxy-Connection: keep-alive\r\n\r\n"
                tls.outputStream.write(request.encodeToByteArray())
                tls.outputStream.flush()
                val status = readHttpStatus(BufferedInputStream(tls.inputStream), tls)
                when {
                    status in 200..299 -> return tls
                    (status == 401 || status == 407) && attempt == 0 -> {
                        Log.w(TAG, "edge answered $status; rotating ProxyPass and retrying once")
                        runCatching { tls.close() }
                        val refreshed = kotlinx.coroutines.runBlocking {
                            runCatching { refreshPass(auth ?: currentAuth) }.getOrNull()
                        }
                        if (refreshed == null) return null
                    }
                    else -> {
                        Log.w(TAG, "edge CONNECT to $authority answered HTTP $status")
                        runCatching { tls.close() }
                        return null
                    }
                }
            } catch (e: Exception) {
                Log.w(TAG, "edge connect to $host:$port failed: ${e.message}")
                runCatching { raw?.close() }
                return null
            }
        }
        return null
    }

    /**
     * Reads the CONNECT response head. Any bytes already buffered
     * past the head belong to the tunneled stream, so the buffered
     * stream is stashed on the socket via [edgeInputs] for relay.
     */
    private val edgeInputs = Collections.synchronizedMap(mutableMapOf<Socket, InputStream>())

    /** SOCKS5 CONNECT to [host]:[port] over an already-connected carrier socket. */
    private fun socksConnect(socket: Socket, host: String, port: Int) {
        val out = socket.getOutputStream()
        // Unbuffered on purpose: the TLS layer wraps this socket
        // next and must not lose bytes a buffered reader read ahead.
        val input = socket.getInputStream()
        socket.soTimeout = CONNECT_TIMEOUT_MS
        out.write(byteArrayOf(0x05, 0x01, 0x00))
        out.flush()
        val greeting = readExactly(input, 2) ?: throw IOException("carrier SOCKS greeting failed")
        if (greeting[0].toInt() != 0x05 || greeting[1].toInt() != 0x00) {
            throw IOException("carrier SOCKS refused no-auth")
        }
        val hostBytes = host.encodeToByteArray()
        require(hostBytes.size <= 255) { "edge hostname too long" }
        out.write(
            byteArrayOf(0x05, 0x01, 0x00, 0x03, hostBytes.size.toByte()) + hostBytes +
                byteArrayOf((port ushr 8).toByte(), port.toByte()),
        )
        out.flush()
        val head = readExactly(input, 4) ?: throw IOException("carrier SOCKS reply failed")
        if (head[1].toInt() != 0x00) throw IOException("carrier SOCKS CONNECT refused (${head[1]})")
        val skip = when (head[3].toInt() and 0xff) {
            0x01 -> 4
            0x04 -> 16
            0x03 -> input.read().takeIf { it >= 0 } ?: throw IOException("carrier SOCKS reply truncated")
            else -> throw IOException("carrier SOCKS bad address type")
        }
        if (readExactly(input, skip + 2) == null) throw IOException("carrier SOCKS reply truncated")
    }

    private fun readHttpStatus(input: BufferedInputStream, socket: Socket): Int {
        val head = StringBuilder()
        var matched = 0
        while (head.length < MAX_HEAD_BYTES) {
            val b = input.read()
            if (b < 0) break
            head.append(b.toChar())
            matched = when {
                matched == 0 && b == '\r'.code -> 1
                matched == 1 && b == '\n'.code -> 2
                matched == 2 && b == '\r'.code -> 3
                matched == 3 && b == '\n'.code -> 4
                else -> 0
            }
            if (matched == 4) break
        }
        edgeInputs[socket] = input
        val statusLine = head.lineSequence().firstOrNull().orEmpty()
        return statusLine.split(' ').getOrNull(1)?.toIntOrNull() ?: -1
    }

    private fun relay(client: Socket, clientIn: InputStream, clientOut: OutputStream, edge: Socket) {
        val edgeIn = edgeInputs.remove(edge) ?: edge.getInputStream()
        val edgeOut = edge.getOutputStream()
        val upstream = pool.submit {
            runCatching { pump(clientIn, edgeOut) }
            runCatching { edge.shutdownOutput() }
        }
        try {
            pump(edgeIn, clientOut)
        } finally {
            runCatching { client.shutdownOutput() }
            upstream.cancel(true)
        }
    }

    private fun pump(input: InputStream, output: OutputStream) {
        val buffer = ByteArray(32 * 1024)
        while (true) {
            val read = input.read(buffer)
            if (read < 0) return
            output.write(buffer, 0, read)
            output.flush()
        }
    }

    private fun readExactly(input: InputStream, count: Int): ByteArray? {
        if (count == 0) return ByteArray(0)
        val out = ByteArray(count)
        var offset = 0
        while (offset < count) {
            val read = input.read(out, offset, count - offset)
            if (read < 0) return null
            offset += read
        }
        return out
    }

    private companion object {
        const val TAG = "Firefox"
        const val CONNECT_TIMEOUT_MS = 15_000
        const val HANDSHAKE_TIMEOUT_MS = 15_000
        const val ROTATE_EARLY_MS = 90_000L
        const val MAX_HEAD_BYTES = 16 * 1024
    }
}
