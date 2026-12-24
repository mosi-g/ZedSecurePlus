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

/**
 * The Lantern sheet's fetch-servers action, installed by the Android
 * entry point (the only place with both a Context for the core and the
 * repository): [fetch] connects the radiance core on its own, waits
 * for it to fetch its server list into `servers.json`, and stops it
 * again — no profile has to be saved or connected first. [install]
 * then installs/refreshes the Lantern subscription from that list
 * (selected tag, blank = Auto) and returns its server count, so the
 * servers land in the list without waiting for the sheet's Save.
 * Null on platforms without the core (desktop, iOS): the sheet says
 * fetching is unavailable there instead of pretending.
 */
object LanternFetch {
    @Volatile
    var fetch: (suspend () -> Boolean)? = null

    @Volatile
    var install: ((selectedTag: String) -> Int)? = null
}
