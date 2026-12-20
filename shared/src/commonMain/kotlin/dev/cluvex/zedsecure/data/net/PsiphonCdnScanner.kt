package dev.cluvex.zedsecure.data.net

import dev.cluvex.zedsecure.domain.config.PsiphonConfigBuilder
import dev.cluvex.zedsecure.platform.tcpConnectMillis
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.ensureActive
import kotlin.coroutines.coroutineContext
import kotlin.random.Random

/**
 * Lightweight CDN fronting IP scan for Psiphon.
 *
 * The scan is intentionally small: previously saved IPs are probed first (they
 * act as the cache), then a spread sample of Cloudflare ranges. Probing stops
 * as soon as enough fast endpoints are known instead of walking every range.
 */
object PsiphonCdnScanner {
    data class Hit(val ip: String, val millis: Long)

    data class Progress(val tested: Int, val total: Int, val found: Int)

    private const val PORT = 443
    private const val TIMEOUT_MS = 1_200
    private const val CONCURRENCY = 8
    private const val MAX_CANDIDATES = 96
    private const val WANTED_HITS = 6
    private const val KEEP_HITS = 8
    private const val FAST_ENOUGH_MS = 250L

    // Cloudflare IPv4 ranges (https://www.cloudflare.com/ips-v4). Only a few
    // spread addresses per range are sampled; the whole range is never walked.
    private val CLOUDFLARE_RANGES = listOf(
        "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
        "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
        "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
        "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
    )

    fun candidates(savedIps: String, random: Random = Random.Default): List<String> {
        val saved = PsiphonConfigBuilder.ipCandidates(savedIps)
            .flatMap { expand(it, perRange = 16, random = random) }
        val sampled = CLOUDFLARE_RANGES.flatMap { expand(it, perRange = 6, random = random) }
            .shuffled(random)
        return (saved + sampled).distinct().take(MAX_CANDIDATES)
    }

    suspend fun scan(
        savedIps: String,
        onProgress: (Progress) -> Unit = {},
    ): List<Hit> = coroutineScope {
        val targets = candidates(savedIps)
        val hits = mutableListOf<Hit>()
        var tested = 0
        onProgress(Progress(0, targets.size, 0))
        for (batch in targets.chunked(CONCURRENCY)) {
            coroutineContext.ensureActive()
            val results = batch.map { ip ->
                async { tcpConnectMillis(ip, PORT, TIMEOUT_MS).takeIf { it >= 0 }?.let { Hit(ip, it) } }
            }.map { it.await() }
            tested += batch.size
            hits += results.filterNotNull()
            onProgress(Progress(tested, targets.size, hits.size))
            val fastest = hits.minOfOrNull { it.millis }
            if (hits.size >= WANTED_HITS || (fastest != null && fastest <= FAST_ENOUGH_MS && hits.size >= 3)) break
        }
        hits.sortedBy { it.millis }.take(KEEP_HITS)
    }

    private fun expand(value: String, perRange: Int, random: Random): List<String> {
        val slash = value.indexOf('/')
        if (slash < 0) return listOf(value)
        val base = ipv4ToLong(value.substring(0, slash)) ?: return emptyList()
        val prefix = value.substring(slash + 1).toIntOrNull() ?: return emptyList()
        if (prefix !in 0..32) return emptyList()
        val hostBits = 32 - prefix
        val size = 1L shl hostBits
        val network = base and (if (hostBits == 32) 0L else (-1L shl hostBits))
        if (size <= 2) return listOf(longToIpv4(network))
        val picks = linkedSetOf<Long>()
        // Spread deterministically across the range, then jitter inside each
        // slice so repeated scans do not always hammer the same addresses.
        val slices = minOf(perRange.toLong(), size - 2)
        for (i in 0 until slices) {
            val sliceStart = 1 + (size - 2) * i / slices
            val sliceEnd = 1 + (size - 2) * (i + 1) / slices
            val offset = if (sliceEnd > sliceStart) random.nextLong(sliceStart, sliceEnd) else sliceStart
            picks += network + offset
        }
        return picks.map(::longToIpv4)
    }

    private fun ipv4ToLong(value: String): Long? {
        val parts = value.split('.')
        if (parts.size != 4) return null
        var result = 0L
        for (part in parts) {
            val octet = part.toIntOrNull() ?: return null
            if (octet !in 0..255) return null
            result = (result shl 8) or octet.toLong()
        }
        return result
    }

    private fun longToIpv4(value: Long): String =
        (24 downTo 0 step 8).joinToString(".") { ((value shr it) and 0xFF).toString() }
}
