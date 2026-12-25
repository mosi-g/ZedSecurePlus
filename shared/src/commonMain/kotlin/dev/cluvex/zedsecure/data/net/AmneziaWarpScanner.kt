package dev.cluvex.zedsecure.data.net

import dev.cluvex.zedsecure.core.CoreProbe
import dev.cluvex.zedsecure.domain.config.AmneziaEndpoint
import dev.cluvex.zedsecure.domain.config.AmneziaScanSettings
import dev.cluvex.zedsecure.domain.config.AmneziaWarpIdentity
import dev.cluvex.zedsecure.domain.config.AmneziaWarpPool
import dev.cluvex.zedsecure.domain.config.ShareLink
import dev.cluvex.zedsecure.domain.config.VpnProfile
import dev.cluvex.zedsecure.platform.Guard
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import kotlin.coroutines.coroutineContext
import kotlin.math.abs

data class AmneziaScoredEndpoint(
    val endpoint: AmneziaEndpoint,
    val attempts: Int,
    val successes: Int,
    val medianMs: Double,
    val jitterMs: Double,
) {
    val lossPercent: Double
        get() = if (attempts == 0) 100.0 else (attempts - successes) * 100.0 / attempts

    /** Lower is better: mostly delay, with loss and jitter penalties. */
    val score: Double get() = medianMs + lossPercent * 4.0 + jitterMs * 0.5
}

data class AmneziaScanProgress(
    val stage: Int,
    val done: Int,
    val total: Int,
    val found: Int,
)

/**
 * BPB-style endpoint scanner: every candidate is tested the way BPB
 * Warp Scanner tests it — a real WireGuard tunnel through the Xray
 * core, measuring an HTTP request inside the tunnel
 * (CoreProbe.measureOutboundDelay, the same probe the real-ping
 * feature uses) — not ICMP ping and not a bare handshake. An
 * endpoint only counts when traffic actually flows through it.
 *
 * Stage 1 probes each candidate once. Stage 2 re-tests the fastest
 * finalists and ranks by median delay, loss and jitter, so the top
 * five are stable, not just lucky once.
 */
object AmneziaWarpScanner {
    // BPB measures against generate_204 over plain HTTP inside the tunnel.
    private const val DELAY_URL = "http://www.gstatic.com/generate_204"

    suspend fun scan(
        identity: AmneziaWarpIdentity,
        settings: AmneziaScanSettings,
        onProgress: (AmneziaScanProgress) -> Unit = {},
    ): List<AmneziaScoredEndpoint> = withContext(Dispatchers.IO) {
        val opts = settings.sanitized()
        val candidates = AmneziaWarpPool.candidates(opts)

        // ---- Stage 1: one real-delay probe per candidate ----
        val stage1 = ArrayList<Pair<AmneziaEndpoint, Double>>()
        val guard = Guard()
        val semaphore = Semaphore(opts.concurrency)
        var done = 0
        coroutineScope {
            val jobs = candidates.map { endpoint ->
                async {
                    semaphore.withPermit {
                        coroutineContext.ensureActive()
                        val delay = probeOnce(identity, endpoint, opts)
                        guard.locked {
                            done++
                            if (delay != null) stage1.add(endpoint to delay)
                            onProgress(
                                AmneziaScanProgress(1, done, candidates.size, stage1.size),
                            )
                        }
                    }
                }
            }
            jobs.awaitAll()
        }
        if (stage1.isEmpty()) return@withContext emptyList()

        // ---- Stage 2: re-test the fastest finalists ----
        val finalists = stage1.sortedBy { it.second }
            .take(maxOf(opts.topCount * 5, opts.topCount))
            .map { it.first }
        val scored = ArrayList<AmneziaScoredEndpoint>()
        val stage2Semaphore = Semaphore(minOf(8, opts.concurrency))
        var done2 = 0
        coroutineScope {
            val jobs = finalists.map { endpoint ->
                async {
                    stage2Semaphore.withPermit {
                        val delays = ArrayList<Double>()
                        repeat(opts.finalistAttempts) {
                            coroutineContext.ensureActive()
                            probeOnce(identity, endpoint, opts)?.let { delays.add(it) }
                        }
                        guard.locked {
                            done2++
                            if (delays.isNotEmpty()) {
                                scored.add(
                                    AmneziaScoredEndpoint(
                                        endpoint = endpoint,
                                        attempts = opts.finalistAttempts,
                                        successes = delays.size,
                                        medianMs = median(delays),
                                        jitterMs = jitter(delays),
                                    ),
                                )
                            }
                            onProgress(
                                AmneziaScanProgress(2, done2, finalists.size, scored.size),
                            )
                        }
                    }
                }
            }
            jobs.awaitAll()
        }
        // Finalists that passed stage 1 but flaked in stage 2 keep
        // their stage-1 result instead of vanishing.
        if (scored.isEmpty()) {
            return@withContext stage1.sortedBy { it.second }
                .take(opts.topCount)
                .map { (endpoint, delay) ->
                    AmneziaScoredEndpoint(endpoint, 1, 1, delay, 0.0)
                }
        }
        scored.sortedBy { it.score }.take(opts.topCount)
    }

    /**
     * One BPB-style probe: build the AmneziaWG profile for this
     * endpoint, hand its Xray config to the core, measure the delay
     * of an HTTP request through the tunnel. Null = no traffic.
     */
    private suspend fun probeOnce(
        identity: AmneziaWarpIdentity,
        endpoint: AmneziaEndpoint,
        opts: AmneziaScanSettings,
    ): Double? {
        val config = runCatching {
            val server = identity.serverConfig(
                endpoint,
                remark = "Amnezia ${endpoint.display}",
                junkPacketCount = if (opts.junkPackets) opts.junkPacketCount else 0,
            )
            val profile = VpnProfile.fromLink(
                ShareLink.build(server),
                id = "amnezia-probe",
                addedAt = 0,
            )
            profile.toXrayConfigJson(
                options = PingService.probeOptions(),
                forSpeedtest = true,
            )
        }.getOrNull() ?: return null

        val delay = withTimeoutOrNull(opts.timeoutMs.toLong()) {
            withContext(Dispatchers.IO) {
                runCatching { CoreProbe.measureOutboundDelay(config, DELAY_URL) }
                    .getOrDefault(-1L)
            }
        } ?: return null
        return delay.takeIf { it > 0 }?.toDouble()
    }

    private fun median(values: List<Double>): Double {
        val sorted = values.sorted()
        val mid = sorted.size / 2
        return if (sorted.size % 2 == 1) {
            sorted[mid]
        } else {
            (sorted[mid - 1] + sorted[mid]) / 2.0
        }
    }

    private fun jitter(values: List<Double>): Double {
        if (values.size < 2) return 0.0
        return values.zipWithNext { a, b -> abs(a - b) }.average()
    }
}
