package dev.cluvex.zedsecure.data.net

import dev.cluvex.zedsecure.domain.config.PsiphonConfigBuilder
import dev.cluvex.zedsecure.platform.resolveHostAddress
import dev.cluvex.zedsecure.platform.tlsProbe
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.ensureActive
import kotlin.coroutines.coroutineContext
import kotlin.random.Random

/**
 * MahsaNG-style CDN IP scanner for Psiphon CDN fronting.
 *
 * This is an independent reimplementation of the observed Mahsa IP Scanner
 * behaviour (provider choice, probing SNI, certificate check and
 * match/valid/failed results); no MahsaNG scanner code is copied. Akamai is
 * the default because Psiphon CDN fronting uses Akamai edge addresses: its
 * candidates come first from resolving Akamai edge hostnames with the system
 * resolver (the Psiphon/Mahsa hostname pattern), which returns addresses that
 * are reachable from the user's own network, and only then from a spread
 * sample of Akamai's published address blocks.
 *
 * The scan stays deliberately small for battery/CPU: previously saved IPs are
 * retested first, at most [MAX_CANDIDATES] addresses are probed with bounded
 * concurrency and timeouts, and probing stops early once enough fast matches
 * are known. Only the fastest [KEEP_HITS] results are applied to the profile.
 */
object PsiphonMahsaScanner {
    enum class Category { MATCH, VALID, FAILED }

    data class Hit(val ip: String, val millis: Long, val category: Category)

    data class Progress(
        val tested: Int,
        val total: Int,
        val match: Int,
        val valid: Int,
        val failed: Int,
    )

    data class Result(val hits: List<Hit>, val failed: Int, val tested: Int, val total: Int)

    private const val PORT = 443
    private const val TIMEOUT_MS = 1_800
    private const val CONCURRENCY = 6
    private const val RESOLVE_CONCURRENCY = 8
    private const val MAX_CANDIDATES = 96
    private const val MAX_SAVED = 16
    private const val AKAMAI_HOSTNAMES = 56
    private const val WANTED_MATCHES = 8
    private const val KEEP_HITS = 8
    private const val FAST_ENOUGH_MS = 250L

    // Akamai's published IPv4 blocks (Origin IP ACL list). Used only as a
    // fallback sample when hostname resolution returns too few addresses.
    private val AKAMAI_RANGES = listOf(
        "23.32.0.0/11", "23.192.0.0/11", "23.0.0.0/12",
        "2.16.0.0/13", "95.100.0.0/15", "184.24.0.0/13",
    )

    // Fastly's published public IP ranges (api.fastly.com/public-ip-list),
    // largest blocks first; only a spread sample is ever probed.
    private val FASTLY_RANGES = listOf(
        "151.101.0.0/16", "199.232.0.0/16", "146.75.0.0/16",
        "140.248.128.0/17", "167.82.0.0/17", "90.98.0.0/17",
        "172.111.64.0/18", "104.156.80.0/20", "143.55.64.0/20",
        "23.235.32.0/20", "185.31.16.0/22", "199.27.72.0/21",
        "43.249.72.0/22", "149.143.184.0/22", "162.219.224.0/22",
        "103.245.222.0/23", "103.245.224.0/24", "103.244.50.0/24",
    )

    // Bunny's announced edge blocks (AS200325).
    private val BUNNY_RANGES = listOf(
        "109.224.228.0/22", "103.180.114.0/23", "109.104.146.0/23",
        "107.150.176.0/24", "157.53.226.0/24", "185.190.83.0/24",
        "193.162.131.0/24", "194.156.156.0/24", "38.92.173.0/24",
        "91.200.176.0/24",
    )

    // Cloudflare IPv4 ranges (https://www.cloudflare.com/ips-v4).
    private val CLOUDFLARE_RANGES = listOf(
        "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
        "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
        "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
        "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
    )

    private fun rangesFor(provider: String): List<String> = when (provider) {
        PsiphonConfigBuilder.CDN_FASTLY -> FASTLY_RANGES
        PsiphonConfigBuilder.CDN_BUNNY -> BUNNY_RANGES
        PsiphonConfigBuilder.CDN_CLOUDFLARE -> CLOUDFLARE_RANGES
        else -> AKAMAI_RANGES
    }

    /**
     * Akamai edge hostnames matching the Psiphon/Mahsa pattern
     * `a([1-9]|1[0-9])([0-9]{2})\.(dsc)?(b|d|g|g2|na|r|w7)\.akamai\.net`,
     * plus the canonical a248.e.akamai.net.
     */
    fun akamaiHostnames(count: Int = AKAMAI_HOSTNAMES, random: Random = Random.Default): List<String> {
        val zones = listOf("b", "d", "g", "g2", "na", "r", "w7")
        val names = linkedSetOf("a248.e.akamai.net")
        while (names.size < count + 1) {
            val head = random.nextInt(1, 20)
            val tail = random.nextInt(0, 100).toString().padStart(2, '0')
            val dsc = if (random.nextBoolean()) "dsc" else ""
            names += "a$head$tail.$dsc${zones.random(random)}.akamai.net"
        }
        return names.toList()
    }

    suspend fun candidates(
        provider: String,
        savedIps: String,
        customIps: String,
        random: Random = Random.Default,
    ): List<String> {
        if (provider == PsiphonConfigBuilder.CDN_CUSTOM) {
            return PsiphonConfigBuilder.ipCandidates(customIps)
                .flatMap { expand(it, perRange = 32, random = random) }
                .distinct()
                .take(MAX_CANDIDATES)
        }
        val saved = PsiphonConfigBuilder.ipCandidates(savedIps)
            .flatMap { expand(it, perRange = 8, random = random) }
            .distinct()
            .take(MAX_SAVED)
        val discovered = if (provider == PsiphonConfigBuilder.CDN_AKAMAI) {
            resolveAkamai(random)
        } else {
            emptyList()
        }
        val sampled = rangesFor(provider)
            .flatMap { expand(it, perRange = 6, random = random) }
            .shuffled(random)
        return (saved + discovered + sampled).distinct().take(MAX_CANDIDATES)
    }

    private suspend fun resolveAkamai(random: Random): List<String> = coroutineScope {
        val found = mutableListOf<String>()
        for (batch in akamaiHostnames(random = random).chunked(RESOLVE_CONCURRENCY)) {
            coroutineContext.ensureActive()
            val resolved = batch.map { host -> async { resolveHostAddress(host) } }
                .map { it.await() }
            found += resolved.filterNotNull()
                .filter { PsiphonConfigBuilder.ipCandidates(it).isNotEmpty() }
            if (found.distinct().size >= 48) break
        }
        found.distinct()
    }

    suspend fun scan(
        provider: String,
        savedIps: String,
        customIps: String,
        probeSni: String,
        checkCertificate: Boolean,
        onProgress: (Progress) -> Unit = {},
    ): Result = coroutineScope {
        val targets = candidates(provider, savedIps, customIps)
        val verifyNames = PsiphonConfigBuilder.cdnVerifyHostnames(provider)
        val hits = mutableListOf<Hit>()
        var failed = 0
        var tested = 0
        onProgress(Progress(0, targets.size, 0, 0, 0))
        for (batch in targets.chunked(CONCURRENCY)) {
            coroutineContext.ensureActive()
            val results = batch.map { ip ->
                async {
                    val probe = tlsProbe(ip, PORT, probeSni, verifyNames, checkCertificate, TIMEOUT_MS)
                    when {
                        probe == null -> Hit(ip, -1, Category.FAILED)
                        probe.certificateMatches -> Hit(ip, probe.millis, Category.MATCH)
                        else -> Hit(ip, probe.millis, Category.VALID)
                    }
                }
            }.map { it.await() }
            tested += batch.size
            hits += results.filter { it.category != Category.FAILED }
            failed += results.count { it.category == Category.FAILED }
            onProgress(
                Progress(
                    tested = tested,
                    total = targets.size,
                    match = hits.count { it.category == Category.MATCH },
                    valid = hits.count { it.category == Category.VALID },
                    failed = failed,
                ),
            )
            val matches = hits.filter { it.category == Category.MATCH }
            val fastestMatch = matches.minOfOrNull { it.millis }
            if (matches.size >= WANTED_MATCHES ||
                (fastestMatch != null && fastestMatch <= FAST_ENOUGH_MS && matches.size >= 3)
            ) break
        }
        val sorted = hits.sortedWith(
            compareBy<Hit> { if (it.category == Category.MATCH) 0 else 1 }
                .thenBy { it.millis },
        )
        Result(hits = sorted, failed = failed, tested = tested, total = targets.size)
    }

    /** The small fastest set that gets written into the profile. */
    fun appliedIps(result: Result): List<String> = result.hits.take(KEEP_HITS).map { it.ip }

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
