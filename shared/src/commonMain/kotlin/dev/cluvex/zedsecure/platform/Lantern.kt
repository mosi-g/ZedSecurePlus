package dev.cluvex.zedsecure.platform

import kotlin.concurrent.Volatile

/**
 * Where the Lantern core keeps its fetched server list
 * (`<filesDir>/lantern/servers.json`, the `-configdir` LanternController
 * passes liblantern.so). Shared code has no filesDir of its own, so the
 * Android entry point registers the absolute path once at startup and
 * [lanternServersJson] reads through it. Unregistered (desktop, iOS, or
 * before registration) reads as no list.
 */
object LanternServersFile {
    @Volatile
    var path: String? = null
        private set

    fun register(path: String) {
        this.path = path
    }
}

/**
 * The raw contents of radiance's `servers.json`, or null when there is
 * no registered path or the file does not exist yet (the core writes it
 * on its first connect). Parsing lives with the UI that shows it; this
 * only crosses the platform boundary. Blocking file IO on JVM — call it
 * off the main thread.
 */
internal expect fun lanternServersJson(): String?
