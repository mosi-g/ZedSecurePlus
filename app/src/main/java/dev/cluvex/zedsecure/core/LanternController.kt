package dev.cluvex.zedsecure.core

import android.content.Context
import android.net.ConnectivityManager
import dev.cluvex.zedsecure.R
import dev.cluvex.zedsecure.core.AppLog as Log
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader
import java.io.OutputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.TimeUnit

/**
 * Lantern's client backend (liblantern.so, radiance compiled as one child
 * process, see native/lantern) as a local SOCKS5/HTTP proxy, modelled on
 * AetherController's external-process shape.
 *
 * The core prints `[lantern] listening` once its mixed inbound is up, but
 * that only means an outbound was chosen -- not that a byte has flowed --
 * so [awaitReady] additionally proves real traffic through the port with
 * [TunnelReadiness] before the TUN is bridged onto it. Its stdin is held
 * open (`-control`): closing it stops the core, so a killed app never
 * leaves a core holding the port.
 */
class LanternController(context: Context) {
    private val appContext = context.applicationContext

    enum class Failure { Missing, Exited, Timeout }

    @Volatile
    var failure: Failure? = null
        private set

    @Volatile
    var failureText: String = ""
        private set

    @Volatile private var process: Process? = null
    @Volatile private var stdin: OutputStream? = null
    @Volatile private var stopping = false
    @Volatile private var listening = false
    @Volatile private var socksPort: Int = 0

    /** The pinned radiance server tag for this run; blank = auto-select. */
    @Volatile private var serverTag: String = ""

    val isRunning: Boolean
        get() = process?.let { p -> runCatching { p.exitValue(); false }.getOrDefault(true) } ?: false

    /**
     * Starts the core. A non-blank [serverTag] pins it to that one
     * radiance server (`-server <tag>`); blank lets radiance auto-select.
     * A pinned server that fails is reported as exactly that — the core
     * is never silently restarted on auto behind the user's back.
     */
    fun start(socksPort: Int, httpPort: Int, serverTag: String = ""): Boolean {
        stop()
        stopping = false
        listening = false
        failure = null
        failureText = ""
        this.socksPort = socksPort
        this.serverTag = serverTag.trim()
        Log.i(
            TAG,
            if (this.serverTag.isBlank()) {
                "starting with auto server selection"
            } else {
                "starting pinned to selected server ${this.serverTag}"
            },
        )
        val bin = binary(appContext)
        if (!bin.isFile || !bin.canExecute()) {
            failure = Failure.Missing
            return false
        }
        val dir = File(appContext.filesDir, "lantern").apply { mkdirs() }
        val tmp = File(appContext.cacheDir, "lantern-tmp").apply { mkdirs() }
        val dns = networkDns()
        val cmd = listOf(
            bin.absolutePath,
            "-socks", "127.0.0.1:$socksPort",
            "-http", "127.0.0.1:$httpPort",
            "-configdir", dir.absolutePath,
            "-control",
            // Part of the upstream flag set; the wrapper's novpn box
            // resolves through radiance's own DNS servers, so these are
            // only accepted, not applied.
            "-sysdns", dns.joinToString(","),
            "-localdns", dns.firstOrNull { !it.startsWith("[") } ?: dns.first(),
        ) + if (this.serverTag.isBlank()) {
            emptyList()
        } else {
            listOf("-server", this.serverTag)
        }
        return runCatching {
            val pb = ProcessBuilder(cmd).directory(dir).redirectErrorStream(true)
            pb.environment()["TMPDIR"] = tmp.absolutePath
            pb.environment()["HOME"] = appContext.filesDir.absolutePath
            // A CGO build of liblantern.so needs libc++_shared.so, which
            // ships next to it in nativeLibraryDir; the linker only looks
            // there when the directory is on its search path.
            pb.environment()["LD_LIBRARY_PATH"] = appContext.applicationInfo.nativeLibraryDir
            val started = pb.start()
            process = started
            stdin = started.outputStream
            Thread({ read(started) }, "lantern-reader").apply { isDaemon = true }.start()
            true
        }.getOrElse {
            failure = Failure.Exited
            failureText = it.message.orEmpty()
            Log.e(TAG, "start failed", it)
            false
        }
    }

    /**
     * Waits until the tunnel provably carries traffic. Radiance may spend
     * a while fetching its config and server list before the port even
     * opens, hence the generous default budget.
     */
    fun awaitReady(budgetMs: Long = READY_BUDGET_MS): Boolean {
        val end = System.currentTimeMillis() + budgetMs
        var announced = false
        var tries = 0
        while (System.currentTimeMillis() < end) {
            if (stopping || !isRunning) return false
            if (listening || accepting(socksPort)) {
                if (!announced) {
                    announced = true
                    Log.i(TAG, "local port open; proving traffic through the tunnel")
                }
                if (TunnelReadiness.verify(socksPort, timeoutMs = PROBE_TIMEOUT_MS)) return true
                tries++
                if (tries % 3 == 0) Log.i(TAG, "tunnel carries nothing yet (probe $tries)")
            }
            runCatching { Thread.sleep(POLL_MS) }
        }
        if (failure == null && !stopping) {
            failure = Failure.Timeout
            if (serverTag.isNotBlank()) {
                Log.e(TAG, "selected server $serverTag carried no traffic in time; not falling back to auto")
            }
        }
        return false
    }

    fun stop() {
        val running = process ?: return
        stopping = true
        process = null
        runCatching { stdin?.close() }
        stdin = null
        runCatching {
            if (!running.waitFor(1_500, TimeUnit.MILLISECONDS)) {
                running.destroy()
                if (!running.waitFor(1_000, TimeUnit.MILLISECONDS)) running.destroyForcibly()
            }
        }
    }

    fun failureMessage(): String {
        // A pinned server failing is its own honest message: the user
        // chose that server, so say it did not connect (with the core's
        // reason when it gave one) instead of a generic timeout.
        if (serverTag.isNotBlank() && (failure == Failure.Timeout || failure == Failure.Exited)) {
            val base = appContext.getString(R.string.lantern_selected_failed, serverTag)
            return if (failureText.isNotBlank()) "$base\n${failureText.take(200)}" else base
        }
        return when (failure) {
            Failure.Missing -> appContext.getString(R.string.lantern_missing)
            Failure.Timeout -> appContext.getString(R.string.lantern_timeout)
            Failure.Exited, null ->
                if (failureText.isNotBlank()) {
                    appContext.getString(R.string.lantern_failed_reason, failureText.take(200))
                } else {
                    appContext.getString(R.string.lantern_stopped)
                }
        }
    }

    /** The resolvers of the network the phone is on right now, before the tunnel exists. */
    private fun networkDns(): List<String> {
        val cm = appContext.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
        val found = runCatching {
            cm?.getLinkProperties(cm.activeNetwork)?.dnsServers.orEmpty().mapNotNull { it.hostAddress }
        }.getOrDefault(emptyList())
        return found.filter { !it.contains(':') }.ifEmpty { listOf("8.8.8.8", "1.1.1.1") }
    }

    private fun read(p: Process) {
        runCatching {
            BufferedReader(InputStreamReader(p.inputStream, Charsets.UTF_8)).use { reader ->
                while (true) {
                    val line = reader.readLine()?.trim() ?: break
                    if (line.isEmpty()) continue
                    Log.i(TAG, line.take(400))
                    val event = CONTRACT.find(line)?.groupValues?.get(1) ?: continue
                    when {
                        event.startsWith("listening") -> listening = true
                        event.startsWith("error") -> failureText = event.removePrefix("error").trim()
                    }
                }
            }
        }
        val code = runCatching { p.waitFor() }.getOrDefault(-1)
        if (!stopping && failure == null) {
            failure = Failure.Exited
            if (failureText.isEmpty()) failureText = "exit $code"
        }
        Log.i(TAG, "the core stopped (exit $code)")
    }

    private fun accepting(port: Int): Boolean = port > 0 && runCatching {
        Socket().use { it.connect(InetSocketAddress("127.0.0.1", port), 300) }
    }.isSuccess

    companion object {
        private const val TAG = "Lantern"

        /** Radiance fetches config/servers on first run; give it room. */
        const val READY_BUDGET_MS = 90_000L

        private const val PROBE_TIMEOUT_MS = 6_000
        private const val POLL_MS = 1_500L
        private val CONTRACT = Regex("^\\[lantern]\\s*(.*)$")

        fun binary(context: Context): File =
            File(context.applicationInfo.nativeLibraryDir, "liblantern.so")

        fun isSupported(context: Context): Boolean =
            binary(context).let { it.isFile && it.canExecute() }

        /**
         * Connects the core on its own (Auto) just to fetch its server
         * list, for the Lantern sheet's fetch-servers button: no saved
         * profile and no VPN connection needed first. Blocking — call
         * it off the main thread. True when `servers.json` afterwards
         * holds at least one server.
         *
         * When a Lantern tunnel is already up its core owns the config
         * dir and is fetching already, so this only waits for its list
         * instead of starting a second core on top of it.
         */
        fun fetchServers(context: Context): Boolean {
            val appContext = context.applicationContext
            val listFile = File(appContext.filesDir, "lantern/servers.json")
            fun fetched(): Boolean = runCatching {
                dev.cluvex.zedsecure.domain.config.LanternServers
                    .parse(listFile.takeIf { it.isFile }?.readText()).isNotEmpty()
            }.getOrDefault(false)

            if (dev.cluvex.zedsecure.core.VpnManager.activeKind.value ==
                dev.cluvex.zedsecure.core.VpnManager.KIND_LANTERN
            ) {
                val end = System.currentTimeMillis() + READY_BUDGET_MS
                while (System.currentTimeMillis() < end) {
                    if (fetched()) return true
                    runCatching { Thread.sleep(POLL_MS) }
                }
                return fetched()
            }
            if (!isSupported(appContext)) return false
            val controller = LanternController(appContext)
            val port = LocalPortPicker.pick(
                dev.cluvex.zedsecure.domain.config.LocalPorts.LANTERN,
            )
            val httpPort = LocalPortPicker.pick(
                dev.cluvex.zedsecure.domain.config.LocalPorts.LANTERN_HTTP, setOf(port),
            )
            try {
                if (!controller.start(port, httpPort, serverTag = "")) return false
                val end = System.currentTimeMillis() + READY_BUDGET_MS
                while (System.currentTimeMillis() < end) {
                    if (fetched()) {
                        // The list is in; give the tunnel a short
                        // chance to prove itself too, so radiance
                        // flushes real per-server delays into the
                        // file, but never hold the button hostage to
                        // a slow first connect.
                        controller.awaitReady(budgetMs = FETCH_READY_GRACE_MS)
                        return true
                    }
                    if (!controller.isRunning) break
                    runCatching { Thread.sleep(POLL_MS) }
                }
                return fetched()
            } finally {
                controller.stop()
            }
        }

        private const val FETCH_READY_GRACE_MS = 20_000L
    }
}
