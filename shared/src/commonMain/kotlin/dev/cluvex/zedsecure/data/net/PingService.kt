package dev.cluvex.zedsecure.data.net

import dev.cluvex.zedsecure.core.CoreProbe
import dev.cluvex.zedsecure.core.LogBus
import dev.cluvex.zedsecure.core.VpnManager
import dev.cluvex.zedsecure.domain.config.AetherProfile
import dev.cluvex.zedsecure.domain.config.CustomConfig
import dev.cluvex.zedsecure.domain.config.VpnProfile
import dev.cluvex.zedsecure.platform.currentTimeMillis
import dev.cluvex.zedsecure.platform.httpTimedTransfer
import dev.cluvex.zedsecure.platform.socks5ConnectMillis
import dev.cluvex.zedsecure.platform.tcpConnectMillis
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.joinAll
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull

object PingService {
    /** A running Aether carrier for over-Aether ping probes: its local
     * SOCKS5 [port], and [close] to stop it. Installed per platform via
     * [aetherCarrierStarter]; null starter (or a null handle) means the
     * carrier cannot run here and its profiles simply fail the ping —
     * they are never probed direct, which would measure a path the
     * connection itself never takes. */
    class CarrierHandle(val port: Int, val close: () -> Unit)

    @kotlin.concurrent.Volatile
    var aetherCarrierStarter: (suspend (AetherProfile) -> CarrierHandle?)? = null

    /** Real-delay probe for a Rakhsh route, installed per platform:
     * starts the embedded core on that route and measures through
     * its SOCKS front (the mosi VPN way). A Rakhsh profile has no
     * Xray config, so the generic probe always timed out, and its
     * QUIC/KCP routes cannot be TCP-pinged at all. Null = no core
     * on this platform; those routes then fail honestly. */
    @kotlin.concurrent.Volatile
    var rakhshProbe: (suspend (VpnProfile, String) -> Long)? = null

    @kotlin.concurrent.Volatile
    var probeOptions: () -> dev.cluvex.zedsecure.domain.config.XrayJsonBuilder.BuildOptions =
        { dev.cluvex.zedsecure.domain.config.XrayJsonBuilder.BuildOptions() }

    private const val TCP_TIMEOUT_MS = 2_500

    private const val REAL_PING_CONCURRENCY = 16

    private const val GEO_CONCURRENCY = 8

    const val FAILED_PING = -1

    private const val PRECHECK_TIMEOUT_MS = 2_500

    private const val PROBE_TIMEOUT_MS = 8_000L

    private const val QUICK_FAILURE_MS = 3_000L

    private const val REQUEST_PROBE_TIMEOUT_MS = 8_000

    private const val CUSTOM_PROBE_CONCURRENCY = 8

    private val geoScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    /** Xray's real-delay method, applied everywhere a ping number is
     * produced: two attempts, report the minimum. Xray itself does
     * this inside Libv2ray.measureOutboundDelay (two GETs on one
     * keep-alive connection); every other engine gets the same
     * two-attempt minimum here so numbers are comparable across
     * sections instead of one cold attempt against Xray's warm best. */
    private suspend fun bestOfTwo(attempt: suspend () -> Long): Long {
        val first = attempt()
        val second = attempt()
        return when {
            first > 0 && second > 0 -> minOf(first, second)
            first > 0 -> first
            else -> second
        }
    }

    suspend fun tcpPing(host: String, port: Int, timeoutMs: Int = TCP_TIMEOUT_MS): Long =
        withContext(Dispatchers.IO) { bestOfTwo { tcpConnectMillis(host, port, timeoutMs) } }

    /** Real delay through a local SOCKS front (Rakhsh, Psiphon, Tor,
     * DNS engines, cross-chains): GET [url] twice and report the
     * faster first-byte time, mirroring Xray's two keep-alive GETs.
     * The platform transfer returns its connection to the pool when
     * the body is fully read, so the second GET reuses the warm
     * connection where the transport allows it. -1 when both fail. */
    suspend fun socksHttpDelay(
        url: String,
        socksPort: Int?,
        timeoutMs: Int = REQUEST_PROBE_TIMEOUT_MS,
    ): Long = withContext(Dispatchers.IO) {
        bestOfTwo {
            try {
                val timing = httpTimedTransfer(
                    url,
                    socksPort = socksPort,
                    upload = false,
                    uploadBytes = 0,
                    connectTimeoutMs = timeoutMs,
                    readTimeoutMs = timeoutMs,
                )
                (timing.ttfbNanos / 1_000_000).coerceAtLeast(1)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                -1L
            }
        }
    }

    suspend fun realDelay(
        profile: VpnProfile,
        url: String = NetworkInfoRepository.DELAY_TEST_URL,
        chainConfig: (VpnProfile, Int?) -> String? = { _, _ -> null },
        carrierFor: (VpnProfile) -> AetherProfile? = { null },
    ): Long = withContext(Dispatchers.IO) {
        val carrier = carrierSettingsOf(profile, carrierFor)
        val settings = carrier.settings
        when {
            carrier.failed -> -1L
            settings == null -> measureProfile(profile, url, chainConfig, carrierPort = null)
            else -> withCarrier(settings) { handle ->
                if (handle == null) -1L
                else measureProfile(profile, url, chainConfig, carrierPort = handle.port)
            }
        }
    }

    /** Outcome of asking [carrierFor]: the carrier settings, null for a
     * plain profile, or [failed] when the lookup itself blew up — that
     * profile may still be over-Aether, so it must not fall back to a
     * direct probe. */
    private class CarrierLookup(val settings: AetherProfile?, val failed: Boolean = false)

    private fun carrierSettingsOf(
        profile: VpnProfile,
        carrierFor: (VpnProfile) -> AetherProfile?,
    ): CarrierLookup = try {
        CarrierLookup(carrierFor(profile))
    } catch (e: CancellationException) {
        throw e
    } catch (e: Exception) {
        LogBus.append("W/PingService carrier lookup failed for ${profile.name}: ${e.message}")
        CarrierLookup(null, failed = true)
    }

    /** Starts one carrier, runs [block] with its handle (null when the
     * platform has no starter or the carrier failed to come up), and
     * always closes the carrier afterwards, cancellation included. */
    private suspend fun <T> withCarrier(
        settings: AetherProfile,
        block: suspend (CarrierHandle?) -> T,
    ): T {
        val starter = aetherCarrierStarter
        val handle = if (starter == null) {
            null
        } else {
            try {
                starter(settings)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                LogBus.append("W/PingService Aether carrier failed to start: ${e.message}")
                null
            }
        }
        try {
            return block(handle)
        } finally {
            if (handle != null) runCatching { handle.close() }
        }
    }

    suspend fun activeConnectionHealth(
        url: String = NetworkInfoRepository.DELAY_TEST_URL,
    ): CoreProbe.DelayOutcome = withContext(Dispatchers.IO) {
        val first = probeActiveConnection(url)
        if (first.ok) return@withContext first
        if (url != NetworkInfoRepository.DELAY_TEST_URL2) {
            val second = probeActiveConnection(NetworkInfoRepository.DELAY_TEST_URL2)
            if (second.ok) return@withContext second
            return@withContext CoreProbe.DelayOutcome(-1L, second.error ?: first.error)
        }
        first
    }

    private suspend fun probeActiveConnection(url: String): CoreProbe.DelayOutcome {
        if (runsXrayCore(VpnManager.activeKind.value)) {
            return runCatching { CoreProbe.measureDelayDetailed(url) }
                .getOrElse { CoreProbe.DelayOutcome(-1L, it.message) }
        }
        // No local SOCKS front yet (chain still bridging): no verdict,
        // rather than probing direct and faulting a connecting tunnel.
        if (VpnManager.activeSocksPort == null) return CoreProbe.DelayOutcome(-1L, null)
        val ms = socksHttpDelay(url, VpnManager.activeSocksPort)
        return if (ms > 0) {
            CoreProbe.DelayOutcome(ms, null)
        } else {
            CoreProbe.DelayOutcome(-1L, "delay probe failed")
        }
    }

    // Cross-chains are probed through the local SOCKS front like every other
    // engine kind: in an engine-to-engine chain (e.g. Psiphon through
    // Aether) the main Xray core never runs, so measuring delay on it always
    // failed and the home screen showed a health fault ("connected, but
    // traffic is not getting through") on a working tunnel.
    fun runsXrayCore(kind: String?): Boolean =
        kind == null || kind == VpnManager.KIND_XRAY || kind == VpnManager.KIND_SNISPOOF

    suspend fun realDelayOfActiveConnection(
        url: String = NetworkInfoRepository.DELAY_TEST_URL,
    ): Long = withContext(Dispatchers.IO) {
        if (runsXrayCore(VpnManager.activeKind.value)) {
            val viaCore = runCatching { CoreProbe.measureDelay(url) }.getOrDefault(-1L)
            if (viaCore > 0) return@withContext viaCore

            if (url != NetworkInfoRepository.DELAY_TEST_URL2) {
                val viaSecond =
                    runCatching { CoreProbe.measureDelay(NetworkInfoRepository.DELAY_TEST_URL2) }
                        .getOrDefault(-1L)
                if (viaSecond > 0) return@withContext viaSecond
            }
        } else if (VpnManager.activeSocksPort != null) {
            // Engine and cross-chain tunnels: measure through the local
            // SOCKS front, the same path the health probe uses.
            val viaSocks = probeActiveConnection(url)
            if (viaSocks.ok) return@withContext viaSocks.ms
            if (url != NetworkInfoRepository.DELAY_TEST_URL2) {
                val viaSecond = probeActiveConnection(NetworkInfoRepository.DELAY_TEST_URL2)
                if (viaSecond.ok) return@withContext viaSecond.ms
            }
            return@withContext -1L
        }
        val host = url.substringAfter("://", url).substringBefore('/').substringBefore(':')
        val port = if (url.startsWith("http://", true)) 80 else 443
        if (host.isBlank()) -1L else tcpPing(host, port)
    }

    suspend fun measureAll(
        profiles: List<VpnProfile>,
        useRealDelay: Boolean,

        concurrency: Int = REAL_PING_CONCURRENCY,
        delayUrl: String = NetworkInfoRepository.DELAY_TEST_URL,

        chainConfig: (VpnProfile, Int?) -> String? = { _, _ -> null },
        carrierFor: (VpnProfile) -> AetherProfile? = { null },
        detectCountry: Boolean = false,
        onProgress: (done: Int, total: Int) -> Unit = { _, _ -> },
        onResult: (id: String, ms: Int?, countryCode: String?) -> Unit,

    ) = withContext(Dispatchers.IO) {
        val realPermits = concurrency.takeIf { it in 1..128 } ?: REAL_PING_CONCURRENCY
        val url = delayUrl.ifBlank { NetworkInfoRepository.DELAY_TEST_URL }
        val permits = Semaphore(if (useRealDelay) realPermits else realPermits * 2)

        val customPermits = Semaphore(minOf(realPermits, CUSTOM_PROBE_CONCURRENCY))
        val geoPermits = Semaphore(GEO_CONCURRENCY)
        val udpPermits = Semaphore(8)
        // Dozens of simultaneous handshakes would choke the Aether tunnel.
        val carrierPermits = Semaphore(4)

        val targets = profiles.filterNot { p ->
            val real = p.unsealed()
            (real.isManagedTunnel && !real.isSingBoxConfig) || real.isDnsBasedTunnel
        }
        val total = targets.size
        var done = 0
        val doneLock = Semaphore(1)
        onProgress(0, total)

        suspend fun measureBatch(batch: List<VpnProfile>, carrierPort: Int?, carrierFailed: Boolean) =
            coroutineScope {
                batch.map { profile ->
                    launch(Dispatchers.IO) {
                        val udp = isUdpOnly(profile)
                        val heavy = useRealDelay || profile.isProxyChain || udp
                        val pool = when {
                            carrierPort != null -> carrierPermits
                            heavy && profile.isCustom -> customPermits
                            udp -> udpPermits
                            else -> permits
                        }
                        val ms = pool.withPermit {
                            when {
                                // No carrier, no probe: an over-Aether profile
                                // measured direct would report a path its
                                // connection never takes.
                                carrierFailed -> -1L
                                heavy -> measureProfile(profile, url, chainConfig, carrierPort)
                                carrierPort != null -> bestOfTwo {
                                    socks5ConnectMillis(
                                        profile.address, profile.port, carrierPort, TCP_TIMEOUT_MS,
                                    )
                                }
                                else -> tcpPing(profile.address, profile.port)
                            }
                        }

                        val latency = if (ms > 0) ms.toInt() else FAILED_PING

                        onResult(profile.id, latency, profile.countryCode)
                        doneLock.withPermit { onProgress(++done, total) }

                        // No country lookup for carrier profiles: it
                        // resolves the server host direct, outside the
                        // carrier the profile is meant to travel through.
                        if (detectCountry && carrierPort == null && profile.countryCode == null) {
                            geoScope.launch {
                                val country = geoPermits.withPermit { GeoLookup.countryOf(profile.address) }
                                if (country != null) onResult(profile.id, latency, country)
                            }
                        }
                    }
                }.joinAll()
            }

        // Over-Aether profiles are grouped by carrier settings (equal
        // settings share one carrier): each carrier starts once, its
        // profiles are measured through it, then it closes before the
        // next group. Plain profiles go first so a slow carrier scan
        // does not hold up the rest of the list.
        val plain = ArrayList<VpnProfile>()
        val unprobeable = ArrayList<VpnProfile>()
        val carrierGroups = LinkedHashMap<AetherProfile, MutableList<VpnProfile>>()
        for (profile in targets) {
            val carrier = carrierSettingsOf(profile, carrierFor)
            val settings = carrier.settings
            when {
                carrier.failed -> unprobeable += profile
                settings == null -> plain += profile
                else -> carrierGroups.getOrPut(settings) { ArrayList() } += profile
            }
        }
        measureBatch(plain, carrierPort = null, carrierFailed = false)
        measureBatch(unprobeable, carrierPort = null, carrierFailed = true)
        for ((settings, batch) in carrierGroups) {
            withCarrier(settings) { handle ->
                measureBatch(batch, carrierPort = handle?.port, carrierFailed = handle == null)
            }
        }
    }

    private suspend fun measureProfile(
        profile: VpnProfile,
        url: String,
        chainConfig: (VpnProfile, Int?) -> String? = { _, _ -> null },
        carrierPort: Int? = null,
    ): Long {
        val config = if (carrierPort != null || profile.isProxyChain) {
            // Over-Aether: the probe config dials through the carrier
            // SOCKS, and there is no direct precheck — the server may
            // only be reachable inside the carrier. A null config
            // fails the ping rather than probing direct.
            runCatching { chainConfig(profile, carrierPort) }.getOrNull() ?: return -1L
        } else {
            if (shouldPrecheck(profile)) {
                if (tcpConnectMillis(profile.address, profile.port, PRECHECK_TIMEOUT_MS) < 0) return -1L
            }

            runCatching { profile.unsealed().toXrayConfigJson(options = probeOptions(), forSpeedtest = true) }.getOrElse { return -1L }
        }
        val limit = if (carrierPort != null) 15_000L else PROBE_TIMEOUT_MS
        val started = currentTimeMillis()
        val first = probeWithTimeout(profile, config, url, limit)
        if (first >= 0 || currentTimeMillis() - started > QUICK_FAILURE_MS) return first
        return probeWithTimeout(profile, config, url, limit)
    }

    /** UDP-only servers (WireGuard etc.) cannot be TCP-pinged: they must
     * go through the real-delay probe even in TCP-ping mode. */
    private fun isUdpOnly(profile: VpnProfile): Boolean {
        val p = profile.unsealed()
        (p.source as? dev.cluvex.zedsecure.domain.config.ProfileSource.SingBox)?.let {
            return dev.cluvex.zedsecure.domain.config.SingBoxJson.servers(it.json)
                .firstOrNull()?.udp == true
        }
        (p.source as? dev.cluvex.zedsecure.domain.config.ProfileSource.SingBoxConfig)?.let {
            return dev.cluvex.zedsecure.domain.config.SingBoxJson.servers(it.json)
                .firstOrNull()?.udp == true
        }
        return !p.isSystemIkev2 && p.protocol.uppercase() in UDP_OUTBOUND_PROTOCOLS
    }

    fun shouldPrecheck(profile: VpnProfile): Boolean {
        if (profile.address.isBlank() || profile.address == "-") return false
        if (profile.port !in 1..65535) return false
        if (profile.isCustom) {
            val raw = profile.rawPayload() ?: return false
            return CustomConfig.tcpProbeable(raw)
        }

        (profile.source as? dev.cluvex.zedsecure.domain.config.ProfileSource.SingBox)?.let { src ->
            val servers = dev.cluvex.zedsecure.domain.config.SingBoxJson.servers(src.json)
            val server = servers.firstOrNull() ?: return false
            return !server.udp && !src.json.contains("\"detour\"")
        }
        if (profile.isSingBoxConfig) return false
        return profile.protocol.uppercase() !in UDP_OUTBOUND_PROTOCOLS
    }

    private val UDP_OUTBOUND_PROTOCOLS = setOf("WIREGUARD", "AMNEZIAWG", "HYSTERIA", "MASQUE", "IKEV2")

    private suspend fun probeWithTimeout(
        profile: VpnProfile,
        config: String,
        url: String,
        timeoutMs: Long = PROBE_TIMEOUT_MS,
    ): Long =
        withContext(Dispatchers.IO) {
            val job = async(Dispatchers.IO) {
                runCatching { CoreProbe.measureOutboundDelay(config, url) }
                    .getOrElse {
                        LogBus.append("W/PingService real delay failed for ${profile.name}: ${it.message}")
                        -1L
                    }
            }
            withTimeoutOrNull(timeoutMs) { job.await() } ?: run {
                job.cancel()
                LogBus.append("W/PingService real delay timed out for ${profile.name}")
                -1L
            }
        }
}
