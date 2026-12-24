package dev.cluvex.zedsecure.core

import android.content.Context
import dev.cluvex.zedsecure.core.AppLog as Log
import dev.cluvex.zedsecure.domain.config.WsTunnelProfile
import java.io.File
import java.net.InetSocketAddress
import java.net.Socket

/**
 * Windscribe's wstunnel proxy core (libwstunnel.so, built in CI from
 * github.com/Windscribe/wstunnel) as a child process: listens on
 * 127.0.0.1:[WsTunnelProfile.LOCAL_PORT] and forwards the OpenVPN TCP
 * stream inside a WebSocket (WStunnel, type 1) or TLS (Stealth,
 * type 2) to the server. Killing the process is the stop; the core
 * has no upstream-proxy option, so it always dials direct.
 */
class WsTunnelController(context: Context) {
    private val appContext = context.applicationContext

    @Volatile private var process: Process? = null

    val isRunning: Boolean
        get() = process?.let { p -> runCatching { p.exitValue(); false }.getOrDefault(true) } ?: false

    fun start(settings: WsTunnelProfile): Boolean {
        stop()
        val bin = binary(appContext)
        if (!bin.isFile || !bin.canExecute()) {
            Log.e(TAG, "libwstunnel.so missing or not executable")
            return false
        }
        val dir = File(appContext.filesDir, "wstunnel").apply { mkdirs() }
        val cmd = listOf(
            bin.absolutePath,
            "-l", "127.0.0.1:${WsTunnelProfile.LOCAL_PORT}",
            "-r", settings.remoteUrl(),
            "-t", settings.tunnelType.toString(),
            "-m", "1500",
            "-f", File(dir, "proxy.log").absolutePath,
        )
        Log.i(TAG, "starting ${settings.mode} proxy to ${settings.serverHost}:${settings.serverPort}")
        return runCatching {
            val pb = ProcessBuilder(cmd).directory(dir).redirectErrorStream(true)
            pb.environment()["TMPDIR"] = appContext.cacheDir.absolutePath
            pb.environment()["HOME"] = appContext.filesDir.absolutePath
            val started = pb.start()
            process = started
            Thread({
                runCatching {
                    started.inputStream.bufferedReader().forEachLine { line ->
                        if (line.isNotBlank()) Log.i(TAG, line.take(300))
                    }
                }
            }, "wstunnel-reader").apply { isDaemon = true }.start()
            true
        }.getOrElse {
            Log.e(TAG, "start failed", it)
            false
        }
    }

    /** Waits until the local proxy port accepts, or the core exits. */
    fun awaitListening(timeoutMs: Long = 15_000): Boolean {
        val deadline = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < deadline) {
            if (!isRunning) return false
            val ok = runCatching {
                Socket().use { it.connect(InetSocketAddress("127.0.0.1", WsTunnelProfile.LOCAL_PORT), 500) }
                true
            }.getOrDefault(false)
            if (ok) return true
            Thread.sleep(200)
        }
        return false
    }

    fun stop() {
        process?.let { p ->
            runCatching { p.destroy() }
            runCatching {
                if (!p.waitFor(2, java.util.concurrent.TimeUnit.SECONDS)) p.destroyForcibly()
            }
        }
        process = null
    }

    companion object {
        private const val TAG = "WsTunnel"

        fun binary(context: Context): File =
            File(context.applicationInfo.nativeLibraryDir, "libwstunnel.so")

        fun isSupported(context: Context): Boolean =
            binary(context).let { it.isFile && it.canExecute() }
    }
}
