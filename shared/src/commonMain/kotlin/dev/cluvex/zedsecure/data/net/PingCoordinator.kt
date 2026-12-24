package dev.cluvex.zedsecure.data.net

import dev.cluvex.zedsecure.domain.config.AetherProfile
import dev.cluvex.zedsecure.domain.config.LanternServers
import dev.cluvex.zedsecure.domain.config.VpnProfile
import dev.cluvex.zedsecure.platform.lanternServersJson
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.sync.withPermit

object PingCoordinator {
    data class Progress(val done: Int, val total: Int, val real: Boolean)

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val _progress = MutableStateFlow<Progress?>(null)

    val progress: StateFlow<Progress?> = _progress.asStateFlow()

    private var job: Job? = null

    private var generation = 0

    fun start(
        profiles: List<VpnProfile>,
        useRealDelay: Boolean,
        concurrency: Int,
        delayUrl: String,
        chainConfig: (VpnProfile, Int?) -> String?,
        carrierFor: (VpnProfile) -> AetherProfile?,
        clearPings: (List<String>) -> Unit,
        detectCountry: Boolean = false,
        onResult: (id: String, ms: Int?, countryCode: String?) -> Unit,
        flush: () -> Unit,

        onFinished: () -> Unit = {},
    ) {
        job?.cancel()
        val mine = ++generation
        _progress.value = Progress(0, profiles.size, useRealDelay)
        job = scope.launch {
            try {
                clearPings(profiles.map { it.id })
                // Lantern profiles never reach a result through
                // PingService.measureAll: it filters managed tunnels
                // out, and a Lantern profile has no Xray config to
                // real-delay through. Probe them here instead — TCP
                // to the pinned server's endpoint, radiance's own
                // measured round trip where TCP cannot speak (UDP
                // outbounds, and Auto, which has no single endpoint).
                val lantern = profiles.filter { it.isLantern }
                val rakhsh = profiles.filter { it.isRakhsh }
                val rest = profiles.filterNot { it.isLantern || it.isRakhsh }
                var lanternDone = 0
                var rakhshDone = 0
                var restDone = 0
                val progressLock = Mutex()
                fun report() {
                    if (mine == generation) {
                        _progress.value = Progress(
                            lanternDone + rakhshDone + restDone, profiles.size, useRealDelay,
                        )
                    }
                }
                coroutineScope {
                    val lanternJob = async {
                        measureLantern(lantern, useRealDelay, onResult) {
                            progressLock.withLock {
                                lanternDone++
                                report()
                            }
                        }
                    }
                    val rakhshJob = async {
                        measureRakhsh(rakhsh, useRealDelay, delayUrl, onResult) {
                            progressLock.withLock {
                                rakhshDone++
                                report()
                            }
                        }
                    }
                    val restJob = async {
                        PingService.measureAll(
                            profiles = rest,
                            useRealDelay = useRealDelay,
                            concurrency = concurrency,
                            delayUrl = delayUrl,
                            chainConfig = chainConfig,
                            carrierFor = carrierFor,
                            detectCountry = detectCountry,
                            onProgress = { done, _ ->
                                restDone = done
                                report()
                            },
                            onResult = onResult,
                        )
                    }
                    lanternJob.await()
                    rakhshJob.await()
                    restJob.await()
                    // measureAll silently skips other managed tunnels;
                    // they are done (untested) once it returns.
                    restDone = rest.size
                    report()
                }
            } finally {
                flush()
                if (mine == generation) {
                    _progress.value = null
                    onFinished()
                }
            }
        }
    }

    private suspend fun measureLantern(
        profiles: List<VpnProfile>,
        useRealDelay: Boolean,
        onResult: (id: String, ms: Int?, countryCode: String?) -> Unit,
        onDone: suspend () -> Unit,
    ) {
        if (profiles.isEmpty()) return
        val servers = LanternServers.parse(
            runCatching { lanternServersJson() }.getOrNull(),
        )
        val byTag = servers.associateBy { it.tag }
        val permits = Semaphore(16)
        coroutineScope {
            profiles.map { profile ->
                async(Dispatchers.IO) {
                    val tag = profile.lanternSettings()?.serverTag.orEmpty()
                    val server = byTag[tag]
                    val ms: Int = when {
                        // Auto: the fastest round trip radiance itself
                        // measured is the honest figure for "fastest".
                        tag.isBlank() -> servers
                            .filter { it.realMs != null && !it.realFailed }
                            .minOfOrNull { it.realMs!! }
                            ?: PingService.FAILED_PING
                        server == null -> PingService.FAILED_PING
                        // Real-delay mode, or a UDP/QUIC outbound a TCP
                        // connect cannot judge: radiance's own figure.
                        useRealDelay || server.udpOnly ->
                            if (server.realFailed) {
                                PingService.FAILED_PING
                            } else {
                                server.realMs ?: PingService.FAILED_PING
                            }
                        else -> {
                            val host = server.host ?: profile.address
                                .takeIf { it.isNotBlank() && it != "lantern" }
                            val port = server.port ?: profile.port.takeIf { it in 1..65535 }
                            if (host == null || port == null) {
                                PingService.FAILED_PING
                            } else {
                                val tcp = permits.withPermit {
                                    PingService.tcpPing(host, port, timeoutMs = 3_000)
                                }
                                if (tcp > 0) tcp.toInt() else PingService.FAILED_PING
                            }
                        }
                    }
                    onResult(
                        profile.id, ms,
                        server?.countryCode?.takeIf { it.length == 2 } ?: profile.countryCode,
                    )
                    onDone()
                }
            }.awaitAll()
        }
    }

    /** Rakhsh routes: TCP carriers (wss/tcp) answer a plain TCP
     * connect in TCP mode; real-delay mode and the UDP carriers
     * (quicv2/kcp) go through the embedded core probe, one route
     * at a time because the native runtime is a singleton. */
    private suspend fun measureRakhsh(
        profiles: List<VpnProfile>,
        useRealDelay: Boolean,
        delayUrl: String,
        onResult: (id: String, ms: Int?, countryCode: String?) -> Unit,
        onDone: suspend () -> Unit,
    ) {
        for (profile in profiles) {
            val carrier = profile.transportLabel.lowercase()
            val udpCarrier = carrier.startsWith("quic") || carrier.startsWith("kcp") ||
                carrier.startsWith("udp")
            val ms: Int = when {
                !useRealDelay && !udpCarrier -> {
                    val tcp = PingService.tcpPing(profile.address, profile.port, timeoutMs = 3_000)
                    if (tcp > 0) tcp.toInt() else PingService.FAILED_PING
                }
                else -> {
                    val probe = PingService.rakhshProbe
                    val real = if (probe == null) -1L else runCatching {
                        probe(profile, delayUrl)
                    }.getOrDefault(-1L)
                    if (real > 0) real.toInt() else PingService.FAILED_PING
                }
            }
            onResult(profile.id, ms, profile.countryCode)
            onDone()
        }
    }

    fun cancel() {
        generation++
        job?.cancel()
        job = null
        _progress.value = null
    }
}
