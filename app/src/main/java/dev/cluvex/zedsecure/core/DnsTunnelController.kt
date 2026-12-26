package dev.cluvex.zedsecure.core

import dev.cluvex.zedsecure.core.AppLog as Log
import dev.cluvex.zedsecure.domain.config.DnsTunnelEngineConfig
import dev.cluvex.zedsecure.domain.config.DnsTunnelProfile
import java.io.File
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket

/**
 * DNS-tunnel engines, two ways:
 * - dnstt runs in-process through the zeddns AAR;
 * - soar / cottendns run as native process cores
 *   (lib<engine>.so in nativeLibraryDir, built by tools/get-cores.sh
 *   from native/dnscore wrappers) with the uniform argument contract
 *   --domain --resolvers --listen --pubkey --workdir, serving SOCKS5 on
 *   the listen port. Those cores ship for arm64-v8a and armeabi-v7a;
 *   where the .so is absent the engine reports unavailable instead of failing obscurely.
 */
class DnsTunnelController(
    private val settings: DnsTunnelProfile,
    private val listenPort: Int,

    private val maxListenPort: Int = listenPort + 9,
    private val listenHost: String = "127.0.0.1",

    private val upstreamSocks: String? = null,
    private val upstreamSocksUser: String = "",
    private val upstreamSocksPass: String = "",

    /** Where the process cores live; null = process engines unavailable. */
    private val nativeLibDir: File? = null,

    /** Scratch dir for process cores (generated configs); null = cache-less default. */
    private val workDir: File? = null,

    /** CottenDNS: called with the encryption method that actually
     *  opened SOCKS when auto-try found a different one than stored,
     *  so the caller can persist it on the profile. */
    private val onEncryptionMethodProven: ((Int) -> Unit)? = null,
) {
    private var session: zeddns.Session? = null
    @Volatile private var process: Process? = null
    @Volatile private var boundPort: Int = 0

    val isRunning: Boolean
        get() = runCatching { session?.active() }.getOrNull() == true ||
            process?.let { p -> runCatching { p.exitValue(); false }.getOrDefault(true) } == true

    @Volatile var lastError: String? = null

    /** Set by stop() from any thread; start() polls it so a user
     *  disconnect cancels a core still scanning/retrying at once
     *  instead of waiting out the ready timeout. */
    @Volatile private var cancelled = false

    /** CottenDNS MTU-failure rounds seen in core output (UDP, then
     *  TCP). Two rounds with no valid resolver means this encryption
     *  method does not match the server; abort the attempt instead
     *  of waiting out the core's retry loop / ready timeout. */
    @Volatile private var mtuFailureRounds = 0

    /** Full configured resolver list, handed to soar as discovery
     *  candidates: its own authenticated vetting replaces paths that
     *  stop answering, which a one-shot plain-DNS probe cannot. */
    @Volatile private var discoveryCandidates: String = ""

    @Synchronized
    fun start(): Int {
        cancelled = false
        lastError = null
        val processCore = PROCESS_CORES[normalizeEngine(settings.engine)]
        if (!settings.isSupported) {
            lastError = "this tunnel engine is not supported"
            Log.e(TAG, lastError!!)
            return -1
        }
        if (settings.domain.isBlank() || settings.publicKey.isBlank()) {
            lastError = "domain and public key are required"
            Log.e(TAG, lastError!!)
            return -1
        }
        val port = firstFreePort(listenPort)
        if (port < 0) {
            lastError = "no free local port near $listenPort"
            Log.e(TAG, lastError!!)
            return -1
        }
        val listenAddr = "$listenHost:$port"

        // Resolvers are per-config: each profile carries its own list
        // (filled by hand or by the scanner's add-first-100). No pool,
        // no silent fallback: an empty list is an explicit failure.
        // The one exception is a tunnel dialing over a DoH transport,
        // which needs no resolver IPs at all.
        val configured = settings.resolvers.split(',', '\n')
            .map { it.trim() }.filter { it.isNotEmpty() && !it.startsWith("#") }.distinct()
        if (configured.isEmpty() && settings.dnsTransport != DnsTunnelProfile.TRANSPORT_DOH) {
            lastError = "no resolvers in this config: open it and add resolvers (scan button) first"
            Log.e(TAG, lastError!!)
            return -1
        }
        val effective = if (configured.isNotEmpty() &&
            settings.dnsTransport != DnsTunnelProfile.TRANSPORT_DOH
        ) {
            // Process cores fan out over resolvers themselves, so hand
            // them a wider verified slice than zeddns gets. The probe
            // only ranks NOERROR answers, so forged fast replies from
            // filtering resolvers cannot win the slice.
            val want = when {
                // Soar uses every resolver as a path at once; 32 paths
                // (mostly one operator) flood resolvers into rate
                // limiting until no authenticated answer returns and
                // the session is presumed lost. Start with the best
                // slice and let discovery vet replacements.
                normalizeEngine(settings.engine) == ENGINE_SOAR -> RESOLVERS_FOR_SOAR
                processCore != null -> RESOLVERS_FOR_CORE
                else -> RESOLVERS_FOR_ZEDDNS
            }
            discoveryCandidates = configured.joinToString(",")
            val fastest = DnsProbe.fastest(
                configured,
                count = want,
                tunnelDomain = settings.domain,
            )
            // A probe that answers nothing can be a false negative on
            // a filtered network; still hand the core config entries.
            val picked = fastest.ifEmpty { configured.take(want) }
            Log.i(TAG, "config resolvers picked ${picked.size}/${configured.size}: ${picked.joinToString()}")
            settings.copy(resolvers = picked.joinToString(","))
        } else settings.copy(resolvers = "")

        val dnsAddr = resolveResolverHosts(effective).dnsAddress()
        if (processCore != null) {
            return startProcessCore(processCore, listenAddr, port, dnsAddr)
        }
        return try {
            val via = upstreamSocks?.let { DnsTunnelEngineConfig.Via(it, upstreamSocksUser, upstreamSocksPass) }
            session = zeddns.Zeddns.open(DnsTunnelEngineConfig.build(settings, listenAddr, dnsAddr, via))
            boundPort = port
            Log.i(TAG, "${settings.engine} started on $listenAddr (resolver=$dnsAddr, domain=${settings.domain})")
            port
        } catch (e: Throwable) {
            lastError = e.message?.takeIf { it.isNotBlank() } ?: e.javaClass.simpleName
            Log.e(TAG, "${settings.engine} failed to start", e)
            stop()
            -1
        }
    }

    /**
     * Launches a native process core and waits for its SOCKS port.
     * CottenDNS opens the port only after its resolver scan + MTU tests,
     * hence the long budget; the other cores listen at once (their
     * tunnel handshake is lazy, so an open port is not proof of traffic).
     */
    private fun startProcessCore(coreFile: String, listenAddr: String, port: Int, dnsAddr: String): Int {
        val engine = normalizeEngine(settings.engine)
        if (engine != ENGINE_COTTENDNS) {
            return startProcessCoreAttempt(coreFile, listenAddr, port, dnsAddr, settings.encryptionMethod)
        }
        // CottenDNS encryption-method auto-try: the stored/manual
        // method first, then 5 (panel default), then the rest. A
        // method whose MTU tests find no valid resolver is aborted
        // early; the first that opens SOCKS wins and is persisted.
        val stored = settings.encryptionMethod.coerceIn(0, 5)
        // Panel default 5 first: a stored 1 is usually the old import
        // default, not a real choice, and trying it first wasted the
        // whole connect on a method the server drops.
        val order = (listOf(5, stored) + (0..5)).distinct()
        for ((index, method) in order.withIndex()) {
            if (cancelled) {
                lastError = "$engine start cancelled"
                Log.i(TAG, lastError!!)
                return -1
            }
            Log.i(TAG, "cottendns encryption-method attempt ${index + 1}/${order.size}: method=$method")
            val result = startProcessCoreAttempt(coreFile, listenAddr, port, dnsAddr, method)
            if (result >= 0) {
                if (method != stored) {
                    Log.i(TAG, "cottendns encryption-method $method proven (stored was $stored); persisting")
                    runCatching { onEncryptionMethodProven?.invoke(method) }
                }
                return result
            }
            if (cancelled) return -1
            // Only MTU/no-valid-resolver failure is a method mismatch
            // signal; other failures (core missing, launch error)
            // would repeat identically for every method.
            if (!lastAttemptMtuFailed) return -1
            Log.w(TAG, "cottendns encryption-method $method failed MTU tests; trying next")
        }
        lastError = "cottendns: no encryption method (tried ${order.joinToString()}) passed MTU tests; " +
            "check this config's resolvers and re-import the profile link"
        Log.e(TAG, lastError!!)
        return -1
    }

    @Volatile private var lastAttemptMtuFailed = false

    private fun startProcessCoreAttempt(
        coreFile: String,
        listenAddr: String,
        port: Int,
        dnsAddr: String,
        encryptionMethod: Int,
    ): Int {
        val engine = normalizeEngine(settings.engine)
        lastAttemptMtuFailed = false
        mtuFailureRounds = 0
        if (upstreamSocks != null) {
            // Process cores cannot chain through a SOCKS5; starting them
            // direct would bypass the cross-chain carrier, so refuse.
            lastError = "$engine cannot run behind an upstream SOCKS (cross-chain inner); use dnstt there"
            Log.e(TAG, lastError!!)
            return -1
        }
        val bin = nativeLibDir?.let { File(it, coreFile) }
        if (bin == null || !bin.isFile || !bin.canExecute()) {
            lastError = "$engine core unavailable: $coreFile is not in this build " +
                "(process cores ship for arm64-v8a and armeabi-v7a)"
            Log.e(TAG, lastError!!)
            return -1
        }
        val dir = (workDir?.let { File(it, engine) } ?: File(System.getProperty("java.io.tmpdir"), "dnscore-$engine"))
            .apply { mkdirs() }
        val cmd = mutableListOf(
            bin.absolutePath,
            "--domain", settings.domain.trim(),
            "--resolvers", dnsAddr,
            "--listen", listenAddr,
            "--pubkey", settings.publicKey.trim(),
            "--workdir", dir.absolutePath,
        )
        if (engine == ENGINE_SOAR && discoveryCandidates.isNotBlank()) {
            cmd += listOf(
                "--candidates", discoveryCandidates,
                "--discovery-country", "IR",
            )
        }
        if (engine == ENGINE_COTTENDNS) {
            // Must match the server's DATA_ENCRYPTION_METHOD, carried
            // in the whitedns.profile encryption_method field.
            cmd += listOf(
                "--encryption-method",
                encryptionMethod.coerceIn(0, 5).toString(),
            )
        }
        Log.i(TAG, "starting $engine core $coreFile on $listenAddr (resolvers=$dnsAddr, domain=${settings.domain}" +
            (if (engine == ENGINE_COTTENDNS) ", encryption-method=$encryptionMethod" else "") + ")")
        val tail = ArrayDeque<String>()
        val started = try {
            val pb = ProcessBuilder(cmd).directory(dir).redirectErrorStream(true)
            pb.environment()["TMPDIR"] = dir.absolutePath
            pb.environment()["HOME"] = dir.absolutePath
            // The loader must find any bundled .so next to the cores.
            pb.environment()["LD_LIBRARY_PATH"] = bin.parentFile.absolutePath
            pb.start()
        } catch (e: Throwable) {
            lastError = e.message?.takeIf { it.isNotBlank() } ?: e.javaClass.simpleName
            Log.e(TAG, "$engine core failed to launch", e)
            return -1
        }
        process = started
        Thread({
            runCatching {
                started.inputStream.bufferedReader().forEachLine { line ->
                    if (line.isNotBlank()) {
                        synchronized(tail) {
                            tail.addLast(line.take(300))
                            while (tail.size > 8) tail.removeFirst()
                        }
                        if (line.contains("no valid connections", ignoreCase = true)) {
                            mtuFailureRounds++
                        }
                        Log.i(TAG, line.take(300))
                    }
                }
            }
        }, "$engine-reader").apply { isDaemon = true }.start()

        val deadline = System.currentTimeMillis() + CORE_READY_TIMEOUT_MS
        while (System.currentTimeMillis() < deadline) {
            if (cancelled) {
                lastError = "$engine start cancelled"
                Log.i(TAG, lastError!!)
                killProcess()
                return -1
            }
            if (engine == ENGINE_COTTENDNS && mtuFailureRounds >= 2) {
                // UDP and TCP MTU rounds both found no valid
                // resolver: this encryption method does not match
                // the server. Abort now instead of the core's
                // endless retry / the 90s ready timeout.
                lastAttemptMtuFailed = true
                lastError = "$engine encryption-method $encryptionMethod: MTU tests found no valid resolver"
                Log.w(TAG, lastError!!)
                killProcess()
                return -1
            }
            if (!isRunning) {
                val detail = synchronized(tail) { tail.lastOrNull() }
                lastError = "$engine core exited during startup" + (detail?.let { ": $it" } ?: "")
                Log.e(TAG, lastError!!)
                killProcess()
                return -1
            }
            val ok = runCatching {
                Socket().use { it.connect(InetSocketAddress(listenHost, port), 500) }
                true
            }.getOrDefault(false)
            if (ok) {
                boundPort = port
                Log.i(TAG, "$engine core SOCKS listening on $listenAddr")
                return port
            }
            Thread.sleep(250)
        }
        lastError = "$engine core did not open its SOCKS port in ${CORE_READY_TIMEOUT_MS / 1000}s" +
            if (engine == ENGINE_COTTENDNS) {
                " (MTU tests found no valid resolver: check this config's resolvers" +
                    " and that encryption-method $encryptionMethod matches the server;" +
                    " re-import the profile link if it was created before the method was stored)"
            } else ""
        if (engine == ENGINE_COTTENDNS) lastAttemptMtuFailed = mtuFailureRounds > 0
        Log.e(TAG, lastError!!)
        killProcess()
        return -1
    }

    /** Kill the process core without marking the start cancelled
     *  (auto-try moves on to the next method). */
    private fun killProcess() {
        val p = process
        process = null
        boundPort = 0
        if (p != null) {
            runCatching { p.destroy() }
            runCatching {
                if (!p.waitFor(2, java.util.concurrent.TimeUnit.SECONDS)) p.destroyForcibly()
            }
        }
    }

    // NOT @Synchronized: start() holds the monitor for up to the
    // ready timeout (CottenDNS scan+MTU), and stop() must interrupt
    // it immediately, not queue behind it for ~90s.
    fun stop() {
        cancelled = true
        val s = session
        session = null
        val p = process
        process = null
        boundPort = 0

        // zeddns close() can block for minutes while sessions keep
        // spawning (DNSTT phone test: teardown took 435s and the user
        // had to force-stop). Never block disconnect on it.
        if (s != null) Thread({ runCatching { s.close() } }, "zeddns-close")
            .apply { isDaemon = true }.start()
        if (p != null) {
            runCatching { p.destroy() }
            runCatching {
                if (!p.waitFor(2, java.util.concurrent.TimeUnit.SECONDS)) p.destroyForcibly()
            }
        }
    }

    private fun resolveResolverHosts(p: DnsTunnelProfile): DnsTunnelProfile {
        if (p.dnsTransport == DnsTunnelProfile.TRANSPORT_DOH || p.resolvers.isBlank()) return p
        val resolved = p.resolvers.split(',', '\n').map { it.trim() }.filter { it.isNotEmpty() }.map { hp ->
            val ipv6 = hp.startsWith("[")
            val sep = if (ipv6) hp.indexOf("]:") else hp.lastIndexOf(':')
            val host = if (sep >= 0) (if (ipv6) hp.substring(1, sep) else hp.substring(0, sep)) else hp.trim('[', ']')
            val portSuffix = if (sep >= 0) hp.substring(if (ipv6) sep + 1 else sep) else ""
            if (isNumericHost(host)) hp
            else runCatching { java.net.InetAddress.getByName(host).hostAddress }.getOrNull()?.let { "$it$portSuffix" } ?: hp
        }
        return p.copy(resolvers = resolved.joinToString(","))
    }

    private fun isNumericHost(h: String): Boolean =
        h.isNotEmpty() && (h.all { it.isDigit() || it == '.' } || h.contains(':'))

    private fun firstFreePort(preferred: Int): Int {
        if (!isPortInUse(preferred)) return preferred
        for (p in (preferred + 1)..maxListenPort) if (!isPortInUse(p)) return p
        return -1
    }

    private fun isPortInUse(port: Int): Boolean = try {
        ServerSocket().use { it.reuseAddress = true; it.bind(InetSocketAddress("127.0.0.1", port)); false }
    } catch (e: Exception) {
        true
    }

    companion object {
        private const val TAG = "DnsTunnel"

        // Engine ids for the process cores. The profile/UI layer owns
        // the user-facing list; these strings are the wire contract.
        const val ENGINE_SOAR = "soar"
        const val ENGINE_COTTENDNS = "cottendns"

        /** Engine id -> process-core file in nativeLibraryDir. */
        val PROCESS_CORES: Map<String, String> = mapOf(
            ENGINE_SOAR to "libsoar.so",
            ENGINE_COTTENDNS to "libcottedns.so",
        )

        private const val RESOLVERS_FOR_CORE = 32
        private const val RESOLVERS_FOR_SOAR = 16
        private const val RESOLVERS_FOR_ZEDDNS = 8
        private const val CORE_READY_TIMEOUT_MS = 90_000L

        /** Canonical engine id, accepting the aliases other apps use
         *  in share links (cotten/cottondns). */
        fun normalizeEngine(engine: String): String = when (engine.trim().lowercase()) {
            ENGINE_COTTENDNS, "cotten", "cotton", "cottondns" -> ENGINE_COTTENDNS
            else -> engine.trim().lowercase()
        }

        /** True when this build actually carries the engine's core. */
        fun isCoreAvailable(engine: String, nativeLibDir: File?): Boolean {
            val core = PROCESS_CORES[normalizeEngine(engine)] ?: return true // zeddns engines
            val bin = nativeLibDir?.let { File(it, core) } ?: return false
            return bin.isFile && bin.canExecute()
        }
    }
}
