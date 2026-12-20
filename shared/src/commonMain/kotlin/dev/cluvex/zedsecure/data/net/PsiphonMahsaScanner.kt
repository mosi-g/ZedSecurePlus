package dev.cluvex.zedsecure.data.net

import dev.cluvex.zedsecure.domain.config.PsiphonConfigBuilder
import dev.cluvex.zedsecure.platform.tlsProbe
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.sync.withPermit
import kotlin.coroutines.coroutineContext
import kotlin.random.Random

/**
 * MahsaNG-style CDN IP scanner for Psiphon CDN fronting.
 *
 * This is an independent reimplementation of the observed Mahsa IP Scanner
 * behaviour (provider choice, probing SNI, certificate check and
 * match/valid/failed results); no MahsaNG scanner code is copied, and its
 * implementation and range lists are not in MahsaNG's public source.
 *
 * Like MahsaNG, a scan tests exactly [TOTAL_TESTS] candidate addresses:
 * unique IPs drawn at random from the provider's published address ranges,
 * spread evenly across the ranges so every block is sampled, then shuffled
 * so no single block is probed first. Previously saved IPs (at most
 * [MAX_SAVED]) are retested as part of that total. There is no early stop:
 * all 1024 probes run unless the user cancels. Probing is a real TLS
 * handshake to port 443 with the probing SNI; results are categorised
 * match (certificate covers the SNI or a provider verify name), valid (TLS
 * works, certificate does not match) or failed.
 *
 * Concurrency is bounded at [CONCURRENCY] simultaneous handshakes with a
 * [TIMEOUT_MS] timeout each, so a full 1024-probe scan finishes in well
 * under a minute on a typical connection without opening an unbounded
 * number of sockets. Only the fastest [KEEP_HITS] results (matches first)
 * are applied to the profile, matching MahsaNG's top-16 copy and the core's
 * candidate cycling through the dial-override addresses.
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
    private const val TIMEOUT_MS = 1_500
    private const val CONCURRENCY = 32
    const val TOTAL_TESTS = 1024
    private const val MAX_SAVED = 16
    private const val KEEP_HITS = 16

    // Akamai's published IPv4 blocks (Origin IP ACL list). MahsaNG's working
    // Akamai IPs sit in the 23.x blocks; every block is sampled evenly.
    private val AKAMAI_RANGES = listOf(
        "23.32.0.0/11", "23.192.0.0/11", "23.0.0.0/12",
        "2.16.0.0/13", "95.100.0.0/15", "184.24.0.0/13",
    )

    // Fastly's published public IP ranges (api.fastly.com/public-ip-list).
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
     * The candidate list for one scan. Provider scans always contain exactly
     * [TOTAL_TESTS] unique addresses (saved IPs included in the total);
     * custom scans test the pasted set, expanding CIDRs and capping the
     * total at [TOTAL_TESTS].
     */
    fun candidates(
        provider: String,
        savedIps: String,
        customIps: String,
        random: Random = Random.Default,
    ): List<String> {
        if (provider == PsiphonConfigBuilder.CDN_CUSTOM) {
            return customCandidates(customIps, random)
        }
        val saved = PsiphonConfigBuilder.ipCandidates(savedIps)
            .filter { '/' !in it }
            .distinct()
            .take(MAX_SAVED)
        val picked = linkedSetOf<String>()
        picked += saved
        val ranges = rangesFor(provider).mapNotNull { parseRange(it) }
        // Round-robin across ranges with a random address from each, so the
        // 1024 draws are spread evenly over every published block instead of
        // clustering in the largest one.
        var guard = 0
        while (picked.size < TOTAL_TESTS && guard < TOTAL_TESTS * 20) {
            for (range in ranges) {
                if (picked.size >= TOTAL_TESTS) break
                picked += randomAddress(range, random)
                guard++
            }
        }
        // Saved IPs keep their head start; the random draws are shuffled so
        // probing does not walk one block at a time.
        val randomDraws = picked.drop(saved.size).shuffled(random)
        return saved + randomDraws
    }

    private fun customCandidates(customIps: String, random: Random): List<String> {
        val picked = linkedSetOf<String>()
        for (entry in PsiphonConfigBuilder.ipCandidates(customIps)) {
            if (picked.size >= TOTAL_TESTS) break
            if ('/' !in entry) {
                picked += entry
                continue
            }
            val range = parseRange(entry) ?: continue
            val hosts = range.size - 2
            if (hosts <= TOTAL_TESTS) {
                // Small CIDR: test every host address, shuffled.
                val all = (1..hosts).map { longToIpv4(range.network + it) }.shuffled(random)
                for (ip in all) {
                    if (picked.size >= TOTAL_TESTS) break
                    picked += ip
                }
            } else {
                // Large CIDR: random sample, like a provider scan.
                var guard = 0
                while (picked.size < TOTAL_TESTS && guard < TOTAL_TESTS * 20) {
                    picked += randomAddress(range, random)
                    guard++
                }
            }
        }
        return picked.toList()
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
        val semaphore = Semaphore(CONCURRENCY)
        val progressMutex = Mutex()
        var tested = 0
        var match = 0
        var valid = 0
        var failed = 0
        onProgress(Progress(0, targets.size, 0, 0, 0))
        val results = targets.map { ip ->
            async {
                semaphore.withPermit {
                    coroutineContext.ensureActive()
                    val probe = tlsProbe(ip, PORT, probeSni, verifyNames, checkCertificate, TIMEOUT_MS)
                    val hit = when {
                        probe == null -> Hit(ip, -1, Category.FAILED)
                        probe.certificateMatches -> Hit(ip, probe.millis, Category.MATCH)
                        else -> Hit(ip, probe.millis, Category.VALID)
                    }
                    progressMutex.withLock {
                        tested++
                        when (hit.category) {
                            Category.MATCH -> match++
                            Category.VALID -> valid++
                            Category.FAILED -> failed++
                        }
                        onProgress(Progress(tested, targets.size, match, valid, failed))
                    }
                    hit
                }
            }
        }.awaitAll()
        val hits = results.filter { it.category != Category.FAILED }
        val sorted = hits.sortedWith(
            compareBy<Hit> { if (it.category == Category.MATCH) 0 else 1 }
                .thenBy { it.millis },
        )
        Result(
            hits = sorted,
            failed = results.count { it.category == Category.FAILED },
            tested = results.size,
            total = targets.size,
        )
    }

    /** The fastest set that gets written into the profile (top 16). */
    fun appliedIps(result: Result): List<String> = result.hits.take(KEEP_HITS).map { it.ip }

    private class Ipv4Range(val network: Long, val size: Long)

    private fun parseRange(value: String): Ipv4Range? {
        val slash = value.indexOf('/')
        if (slash < 0) return null
        val base = ipv4ToLong(value.substring(0, slash)) ?: return null
        val prefix = value.substring(slash + 1).toIntOrNull() ?: return null
        if (prefix !in 0..32) return null
        val hostBits = 32 - prefix
        val size = 1L shl hostBits
        val network = base and (if (hostBits == 32) 0L else (-1L shl hostBits))
        return Ipv4Range(network, size)
    }

    private fun randomAddress(range: Ipv4Range, random: Random): String {
        if (range.size <= 2) return longToIpv4(range.network)
        // Uniform random host address inside the range, skipping the network
        // and broadcast addresses.
        return longToIpv4(range.network + random.nextLong(1, range.size - 1))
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
