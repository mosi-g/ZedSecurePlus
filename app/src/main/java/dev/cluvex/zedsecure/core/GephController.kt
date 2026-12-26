package dev.cluvex.zedsecure.core

import android.content.Context
import android.net.LocalSocket
import android.net.LocalSocketAddress
import dev.cluvex.zedsecure.core.AppLog as Log
import dev.cluvex.zedsecure.domain.config.GephAccount
import dev.cluvex.zedsecure.domain.config.GephConfigBuilder
import dev.cluvex.zedsecure.domain.config.GephExit
import dev.cluvex.zedsecure.domain.config.GephProfile
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader
import java.security.MessageDigest
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicLong
import org.json.JSONArray
import org.json.JSONObject

/**
 * Geph's client backend (libgeph.so, the upstream geph5-client binary,
 * see native/geph) as a local SOCKS5/HTTP proxy, modelled on
 * LanternController's external-process shape. The TUN bridges onto the
 * SOCKS port exactly like Lantern once [awaitReady] proves traffic.
 *
 * Differences from Lantern, all from the core itself:
 * - Configuration is a JSON file (the account secret lives in it), so
 *   the file is owner-only in noBackupFilesDir and deleted on stop.
 *   The secret is scrubbed from every log line the core prints.
 * - Control is newline JSON-RPC 2.0 over a unix socket
 *   (conn_info / net_status / start_registration / poll_registration /
 *   broker_rpc / stop), not stdout markers or stdin EOF: closing
 *   stdin does not stop this core, the `stop` RPC (then SIGTERM) does.
 * - There is no upstream-proxy setting in the core's config, so Geph
 *   only ever dials direct: no Over Aether, never a chain inner. It
 *   can carry a chain through its SOCKS port, like Lantern.
 */
class GephController(context: Context) {
    private val appContext = context.applicationContext

    enum class Failure { Missing, InvalidSecret, Exited, Timeout }

    @Volatile
    var failure: Failure? = null
        private set

    @Volatile
    var failureText: String = ""
        private set

    @Volatile private var process: Process? = null
    @Volatile private var stopping = false
    @Volatile private var socksPort: Int = 0
    @Volatile private var secret: String = ""
    @Volatile private var configFile: File? = null
    @Volatile private var controlSocket: File? = null

    private val rpcLock = Any()
    private val rpcIds = AtomicLong(0)

    val isRunning: Boolean
        get() = process?.let { p -> runCatching { p.exitValue(); false }.getOrDefault(true) } ?: false

    /**
     * Starts the tunnel engine for [profile] on loopback
     * [socksPort]/[httpPort] (picked by the caller near
     * LocalPorts.GEPH, like Lantern). False means it never started;
     * [failure] says why. Readiness is [awaitReady]'s job.
     */
    fun start(profile: GephProfile, socksPort: Int, httpPort: Int): Boolean {
        if (!profile.isValid) {
            failure = Failure.InvalidSecret
            failureText = "no Geph account secret in the profile"
            return false
        }
        Log.i(
            TAG,
            "starting (exit ${profile.exitLabel}); Geph has no upstream-proxy " +
                "setting, so it dials DIRECT -- Over Aether is not possible",
        )
        return startInternal(profile, socksPort, httpPort, dryRun = false)
    }

    /**
     * Starts the secret-less dry-run query engine: control/broker RPC
     * only (registration, exit list, secret validation), no tunnel
     * and no proxy listeners. Used by the companion helpers; the
     * tunnel engine and a query engine use different config/socket
     * files, so they can coexist.
     */
    private fun startQuery(): Boolean =
        startInternal(GephProfile(), socksPort = 0, httpPort = 0, dryRun = true)

    private fun startInternal(
        profile: GephProfile,
        socksPort: Int,
        httpPort: Int,
        dryRun: Boolean,
    ): Boolean {
        stop()
        stopping = false
        failure = null
        failureText = ""
        this.socksPort = socksPort
        secret = if (dryRun) "" else profile.secret.trim()
        val bin = binary(appContext)
        if (!bin.isFile || !bin.canExecute()) {
            failure = Failure.Missing
            return false
        }
        // noBackupFilesDir: the cache holds auth tokens and the config
        // holds the secret; neither belongs in a backup.
        val dir = File(appContext.noBackupFilesDir, "geph").apply { mkdirs() }
        val stem = if (dryRun) "query" else "tunnel"
        val config = File(dir, "$stem-config.json")
        val socket = File(dir, "$stem.sock")
        // The cache is keyed by credential hash so two accounts never
        // share an auth token (the core stores it under a fixed key).
        val cache = if (dryRun) {
            File(dir, "query-cache.db")
        } else {
            File(dir, "cache-${credentialTag(secret)}.db")
        }
        socket.delete()
        val json = GephConfigBuilder.build(
            profile = profile,
            socksPort = socksPort,
            httpPort = httpPort,
            controlUnixPath = socket.absolutePath,
            cachePath = cache.absolutePath,
            dryRun = dryRun,
        )
        val written = runCatching {
            config.writeText(json, Charsets.UTF_8)
            // Owner-only: the runtime config holds the account secret.
            config.setReadable(false, false); config.setReadable(true, true)
            config.setWritable(false, false); config.setWritable(true, true)
        }
        if (written.isFailure) {
            failure = Failure.Exited
            failureText = "config could not be written"
            Log.e(TAG, "config write failed", written.exceptionOrNull())
            config.delete()
            return false
        }
        configFile = config
        controlSocket = socket
        val tmp = File(appContext.cacheDir, "geph-tmp").apply { mkdirs() }
        return runCatching {
            val pb = ProcessBuilder(bin.absolutePath, "--config", config.absolutePath)
                .directory(dir)
                .redirectErrorStream(true)
            pb.environment()["TMPDIR"] = tmp.absolutePath
            pb.environment()["HOME"] = dir.absolutePath
            pb.environment()["LD_LIBRARY_PATH"] = appContext.applicationInfo.nativeLibraryDir
            val started = pb.start()
            process = started
            Thread({ read(started) }, "geph-reader").apply { isDaemon = true }.start()
            true
        }.getOrElse {
            failure = Failure.Exited
            failureText = scrub(it.message.orEmpty())
            Log.e(TAG, "start failed", it)
            config.delete()
            socket.delete()
            false
        }
    }

    /**
     * Waits until the tunnel provably carries traffic: the control
     * socket reports Connected and a real probe through the SOCKS
     * port succeeds (conn_info alone only means a session exists).
     * First runs fetch routes from the broker, hence the budget.
     */
    fun awaitReady(budgetMs: Long = READY_BUDGET_MS): Boolean {
        val end = System.currentTimeMillis() + budgetMs
        var announced = false
        var tries = 0
        while (System.currentTimeMillis() < end) {
            if (stopping || !isRunning) return false
            if (connState() == STATE_CONNECTED) {
                if (!announced) {
                    announced = true
                    Log.i(TAG, "session connected; proving traffic through the tunnel")
                }
                if (TunnelReadiness.verify(socksPort, timeoutMs = PROBE_TIMEOUT_MS)) return true
                tries++
                if (tries % 3 == 0) Log.i(TAG, "tunnel carries nothing yet (probe $tries)")
            }
            runCatching { Thread.sleep(POLL_MS) }
        }
        if (failure == null && !stopping) failure = Failure.Timeout
        return false
    }

    fun stop() {
        val running = process
        stopping = true
        process = null
        if (running != null) {
            // Graceful first: the core's own stop RPC. stdin EOF does
            // nothing to this core, unlike Lantern's wrapper.
            runCatching { controlRpc("stop", "[]", timeoutMs = STOP_RPC_TIMEOUT_MS) }
            runCatching {
                if (!running.waitFor(1_500, TimeUnit.MILLISECONDS)) {
                    running.destroy()
                    if (!running.waitFor(1_000, TimeUnit.MILLISECONDS)) {
                        running.destroyForcibly()
                    }
                }
            }
        }
        // The config holds the secret; it does not outlive the run.
        configFile?.delete()
        controlSocket?.delete()
        configFile = null
        controlSocket = null
        secret = ""
    }

    /**
     * Plain-English failure text. The parent wiring owns the string
     * resources; this stays usable before they exist.
     */
    fun failureMessage(): String = when (failure) {
        Failure.Missing -> "Geph core is not available on this device (arm64/armv7 only)"
        Failure.InvalidSecret -> "Geph profile has no account secret"
        Failure.Timeout -> "Geph did not connect in time"
        Failure.Exited, null ->
            if (failureText.isNotBlank()) "Geph stopped: ${failureText.take(200)}"
            else "Geph stopped"
    }

    /** "Connected" / "Connecting" / "Disconnected", null if unreachable. */
    fun connState(): String? {
        val result = runCatching { controlRpc("conn_info", "[]") }.getOrNull() ?: return null
        return runCatching { JSONObject(result).optString("state").ifBlank { null } }
            .getOrNull()
    }

    /** Exit list from the running engine's broker connection. */
    fun netStatusExits(): List<GephExit> {
        val result = runCatching { controlRpc("net_status", "[]", RPC_TIMEOUT_MS) }
            .getOrNull() ?: return emptyList()
        return GephConfigBuilder.parseNetStatus(result)
    }

    /**
     * Raw broker RPC through the running engine, e.g.
     * brokerRpc("get_user_info_by_cred", params) with params built by
     * [GephConfigBuilder.paramsArray]. Returns the result JSON.
     * Throws [GephRpcException] with the core/broker error message;
     * messages are secret-scrubbed.
     */
    fun brokerRpc(method: String, paramsJson: String): String =
        controlRpc("broker_rpc", JSONArray().put(method).put(JSONArray(paramsJson)).toString())

    /**
     * One newline JSON-RPC 2.0 call over the control unix socket.
     * Returns the result as JSON text. The core's Result-returning
     * methods wrap it as {"Ok": …} / {"Err": "…"}; both are unwrapped
     * here, Err becoming [GephRpcException].
     */
    fun controlRpc(method: String, paramsJson: String, timeoutMs: Int = RPC_TIMEOUT_MS): String {
        val path = controlSocket?.absolutePath
            ?: throw GephRpcException("Geph control socket is not configured")
        val request = JSONObject()
            .put("jsonrpc", "2.0")
            .put("method", method)
            .put("params", JSONArray(paramsJson))
            .put("id", rpcIds.incrementAndGet())
            .toString()
        val line = synchronized(rpcLock) {
            LocalSocket().use { socket ->
                socket.connect(
                    LocalSocketAddress(path, LocalSocketAddress.Namespace.FILESYSTEM),
                )
                socket.soTimeout = timeoutMs
                socket.outputStream.write((request + "\n").toByteArray(Charsets.UTF_8))
                socket.outputStream.flush()
                BufferedReader(InputStreamReader(socket.inputStream, Charsets.UTF_8))
                    .readLine()
            }
        } ?: throw GephRpcException("Geph control socket closed without a reply")
        val response = JSONObject(line)
        response.optJSONObject("error")?.let { error ->
            throw GephRpcException(scrub(error.optString("message", "Geph RPC error")))
        }
        val result = response.opt("result")
            ?: throw GephRpcException("Geph RPC reply had no result")
        if (result is JSONObject && result.length() == 1) {
            if (result.has("Ok")) return result.get("Ok").toString()
            if (result.has("Err")) {
                throw GephRpcException(scrub(result.optString("Err", "Geph RPC error")))
            }
        }
        return result.toString()
    }

    /** Waits until the control socket answers conn_info. */
    private fun awaitControl(budgetMs: Long): Boolean {
        val end = System.currentTimeMillis() + budgetMs
        while (System.currentTimeMillis() < end) {
            if (!isRunning) return false
            if (connState() != null) return true
            runCatching { Thread.sleep(POLL_MS) }
        }
        return false
    }

    private fun read(p: Process) {
        runCatching {
            BufferedReader(InputStreamReader(p.inputStream, Charsets.UTF_8)).use { reader ->
                while (true) {
                    val line = reader.readLine()?.trim() ?: break
                    if (line.isEmpty()) continue
                    Log.i(TAG, scrub(line).take(400))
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

    /** The secret never reaches a log, even if the core prints it. */
    private fun scrub(text: String): String =
        if (secret.isEmpty()) text else text.replace(secret, "<redacted>")

    companion object {
        private const val TAG = "Geph"
        private const val STATE_CONNECTED = "Connected"

        /** First run fetches routes/auth from the broker; give it room. */
        const val READY_BUDGET_MS = 90_000L

        private const val PROBE_TIMEOUT_MS = 6_000
        private const val POLL_MS = 1_500L
        private const val RPC_TIMEOUT_MS = 30_000
        private const val STOP_RPC_TIMEOUT_MS = 2_000
        private const val CONTROL_BUDGET_MS = 30_000L

        fun binary(context: Context): File =
            File(context.applicationInfo.nativeLibraryDir, "libgeph.so")

        fun isSupported(context: Context): Boolean =
            binary(context).let { it.isFile && it.canExecute() }

        /** Cache-file tag for a credential: SHA-256 hex, truncated. */
        fun credentialTag(secret: String): String =
            MessageDigest.getInstance("SHA-256")
                .digest(secret.trim().toByteArray(Charsets.UTF_8))
                .joinToString("") { "%02x".format(it) }
                .take(32)

        /**
         * Registers a fresh free account through a temporary dry-run
         * query engine (proof-of-work puzzle solved by the core) and
         * returns its secret, or null on failure/timeout. Blocking,
         * potentially minutes -- call off the main thread;
         * [onProgress] receives 0.0..1.0. The returned secret is the
         * account: hand it to the profile store, never to a log.
         */
        fun registerFreeAccount(
            context: Context,
            budgetMs: Long = 15 * 60_000L,
            onProgress: (Double) -> Unit = {},
        ): String? {
            val controller = GephController(context)
            try {
                if (!controller.startQuery() || !controller.awaitControl(CONTROL_BUDGET_MS)) {
                    return null
                }
                val idx = runCatching {
                    controller.controlRpc("start_registration", "[]", RPC_TIMEOUT_MS).toInt()
                }.getOrElse {
                    Log.w(TAG, "registration could not start: ${it.message}")
                    return null
                }
                val end = System.currentTimeMillis() + budgetMs
                while (System.currentTimeMillis() < end) {
                    if (!controller.isRunning) return null
                    val progress = runCatching {
                        JSONObject(
                            controller.controlRpc(
                                "poll_registration",
                                JSONArray().put(idx).toString(),
                            ),
                        )
                    }.getOrNull()
                    if (progress != null) {
                        onProgress(progress.optDouble("progress", 0.0))
                        val registered = progress.optString("secret")
                        if (registered.isNotBlank() && registered != "null") {
                            Log.i(TAG, "free account registered")
                            return registered
                        }
                    }
                    runCatching { Thread.sleep(2_000) }
                }
                Log.w(TAG, "registration timed out")
                return null
            } finally {
                controller.stop()
            }
        }

        /**
         * Exit list for the picker, via a temporary dry-run query
         * engine; no saved profile or connection needed. Blocking --
         * call off the main thread. Empty on any failure.
         */
        fun fetchExits(context: Context): List<GephExit> {
            val controller = GephController(context)
            try {
                if (!controller.startQuery() || !controller.awaitControl(CONTROL_BUDGET_MS)) {
                    return emptyList()
                }
                return controller.netStatusExits()
            } finally {
                controller.stop()
            }
        }

        /**
         * Checks a pasted secret against the broker via a temporary
         * dry-run query engine, distinguishing a wrong secret from an
         * unreachable broker. Blocking -- call off the main thread.
         */
        fun validateSecret(context: Context, secret: String): SecretCheck {
            if (secret.isBlank()) return SecretCheck.WrongSecret
            val controller = GephController(context)
            try {
                if (!controller.startQuery() || !controller.awaitControl(CONTROL_BUDGET_MS)) {
                    return SecretCheck.Unreachable("Geph core did not start")
                }
                val params = GephConfigBuilder.paramsArray(
                    GephConfigBuilder.credentialParam(secret),
                )
                val result = try {
                    controller.brokerRpc("get_user_info_by_cred", params)
                } catch (e: Exception) {
                    return SecretCheck.Unreachable(e.message ?: "broker unreachable")
                }
                val account = GephConfigBuilder.parseAccount(result)
                return if (account == null) SecretCheck.WrongSecret
                else SecretCheck.Valid(account)
            } finally {
                controller.stop()
            }
        }
    }

    sealed interface SecretCheck {
        data class Valid(val account: GephAccount) : SecretCheck
        data object WrongSecret : SecretCheck
        data class Unreachable(val reason: String) : SecretCheck
    }
}

class GephRpcException(message: String) : Exception(message)
