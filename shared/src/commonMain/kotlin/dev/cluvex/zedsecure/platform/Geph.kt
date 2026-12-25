package dev.cluvex.zedsecure.platform

import dev.cluvex.zedsecure.domain.config.GephAccount
import dev.cluvex.zedsecure.domain.config.GephExit
import kotlin.concurrent.Volatile

/**
 * The Geph sheet's core actions, installed by the Android entry point
 * (the only place with a Context for the geph5 core), mirroring
 * [LanternFetch]: register a free account through a temporary dry-run
 * query engine (proof-of-work, [register] reports 0..1 progress and
 * returns the account secret), fetch the broker exit list for the
 * picker, and validate a pasted secret against the broker. All three
 * are blocking and must be called off the main thread. Null on
 * platforms without the core (desktop, iOS, non-arm64): the sheet
 * says Geph is unavailable there instead of pretending. The secret
 * returned by [register] is the whole account: hand it straight to
 * the repository's sealed store, never to a log.
 */
object GephBridge {
    @Volatile
    var register: ((onProgress: (Double) -> Unit) -> String?)? = null

    @Volatile
    var fetchExits: (() -> List<GephExit>)? = null

    @Volatile
    var validateSecret: ((secret: String) -> GephSecretCheck)? = null

    /** Whether the geph5 core binary is present on this device. */
    @Volatile
    var isSupported: (() -> Boolean)? = null
}

/** Outcome of checking a pasted Geph secret (mirrors the controller). */
sealed interface GephSecretCheck {
    data class Valid(val account: GephAccount) : GephSecretCheck
    data object WrongSecret : GephSecretCheck
    data class Unreachable(val reason: String) : GephSecretCheck
}
