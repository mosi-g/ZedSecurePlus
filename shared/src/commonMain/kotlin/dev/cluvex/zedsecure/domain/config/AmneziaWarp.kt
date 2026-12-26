package dev.cluvex.zedsecure.domain.config

import dev.cluvex.zedsecure.crypto.WireGuardKeys
import dev.cluvex.zedsecure.platform.currentTimeMillis
import dev.cluvex.zedsecure.platform.httpJson
import dev.cluvex.zedsecure.platform.httpPatchJson
import kotlinx.serialization.Serializable
import kotlinx.serialization.decodeFromString
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi
import kotlin.random.Random

/**
 * Amnezia account = a free Cloudflare WARP identity created on this
 * device, scanned BPB-style (see AmneziaWarpScanner) and installed as
 * AmneziaWG profiles. The WireGuard keypair is generated locally and
 * only the public half is registered; the private key never leaves
 * the device. Registration tries Cloudflare's current client host
 * first and the older one second, with the same keypair, so a
 * filtered domain does not create orphan registrations.
 *
 * This is the same undocumented client API wgcf / BPB Warp Scanner
 * use. The version path and client headers must stay in sync with
 * the official 1.1.1.1 app; Cloudflare answers 429 to requests that
 * do not look like it.
 */
@Serializable
data class AmneziaWarpIdentity(
    val deviceId: String = "",
    val token: String = "",
    val accountType: String = "free",
    val license: String = "",
    val privateKey: String = "",
    val publicKey: String = "",
    val peerPublicKey: String = "",
    val clientId: String = "",
    val addressV4: String = "",
    val addressV6: String = "",
    val registeredViaHost: String = "",
    val createdAtEpochMs: Long = 0,
) {
    val isUsable: Boolean
        get() = privateKey.isNotBlank() && peerPublicKey.isNotBlank() && addressV4.isNotBlank()

    /** The 3 reserved bytes (client_id), as a decimal list. */
    @OptIn(ExperimentalEncodingApi::class)
    val reserved: List<Int>
        get() = runCatching {
            Base64.decode(clientId).take(3).map { it.toInt() and 0xff }
        }.getOrDefault(listOf(0, 0, 0))

    /**
     * One AmneziaWG server config for [endpoint]. Junk packets only
     * (S1/S2 = 0, H1-H4 standard): the WARP peer is stock WireGuard
     * and drops anything else, while the junk breaks the fixed-size
     * handshake signature DPI looks for.
     */
    fun serverConfig(
        endpoint: AmneziaEndpoint,
        remark: String,
        junkPacketCount: Int = 5,
    ): ServerConfig = ServerConfig(
        protocol = Protocol.AMNEZIAWG,
        remark = remark,
        address = endpoint.ip,
        port = endpoint.port,
        secretKey = privateKey,
        peerPublicKey = peerPublicKey,
        reserved = clientId.takeIf { it.isNotBlank() },
        wireguardMtu = 1280,
        awg = if (junkPacketCount > 0) {
            AwgConfig.warpDefaults(junkPacketCount)
        } else {
            AwgConfig()
        },
        localAddresses = buildList {
            if (addressV4.isNotBlank()) add("$addressV4/32")
            if (addressV6.isNotBlank()) add("$addressV6/128")
        },
        dnsServers = listOf("1.1.1.1", "2606:4700:4700::1111"),
        wireguardKeepalive = 25,
        allowedIps = listOf("0.0.0.0/0", "::/0"),
    )

    fun toStoredJson(): String = Json.encodeToString(this)

    companion object {
        fun fromStoredJson(text: String): AmneziaWarpIdentity? =
            runCatching { Json.decodeFromString<AmneziaWarpIdentity>(text) }
                .getOrNull()?.takeIf { it.isUsable }
    }
}

data class AmneziaEndpoint(val ip: String, val port: Int, val isV6: Boolean = false) {
    val display: String get() = if (isV6) "[$ip]:$port" else "$ip:$port"
}

enum class AmneziaIpVersion { IPV4, IPV6, BOTH }

enum class AmneziaPortMode { ALL_BPB, WELL_KNOWN, FIXED_2408 }

/**
 * Scanner settings, persisted with the sealed identity so a refresh
 * rescans the same way. Defaults follow BPB's Normal scan scaled to
 * what an on-device Xray probe can do: every candidate is a real
 * WireGuard tunnel through the Xray core (BPB's method), so counts
 * are lower than a ping scan.
 */
@Serializable
data class AmneziaScanSettings(
    val candidateCount: Int = 500,
    val topCount: Int = 10,
    val ipVersion: String = AmneziaIpVersion.BOTH.name,
    val randomFromPool: Boolean = true,
    val randomSeed: Long? = null,
    val pool162: Boolean = true,
    val pool188: Boolean = false,
    val pool8: Boolean = false,
    val portMode: String = AmneziaPortMode.ALL_BPB.name,
    val junkPackets: Boolean = true,
    val junkPacketCount: Int = 2,
    val concurrency: Int = 24,
    val timeoutMs: Int = 2_000,
    val finalistAttempts: Int = 3,
) {
    val ipVersionMode: AmneziaIpVersion
        get() = AmneziaIpVersion.entries.firstOrNull { it.name == ipVersion }
            ?: AmneziaIpVersion.IPV4

    val portModeValue: AmneziaPortMode
        get() = AmneziaPortMode.entries.firstOrNull { it.name == portMode }
            ?: AmneziaPortMode.ALL_BPB

    fun sanitized(): AmneziaScanSettings = copy(
        candidateCount = candidateCount.coerceIn(10, 3_000),
        topCount = topCount.coerceIn(1, 20),
        junkPacketCount = junkPacketCount.coerceIn(0, 20),
        concurrency = concurrency.coerceIn(1, 32),
        timeoutMs = timeoutMs.coerceIn(1_000, 10_000),
        finalistAttempts = finalistAttempts.coerceIn(1, 5),
    )
}

/** Sealed record: the identity plus the scan settings that made it. */
@Serializable
data class AmneziaWarpStored(
    val identity: AmneziaWarpIdentity,
    val settings: AmneziaScanSettings = AmneziaScanSettings(),
) {
    fun toStoredJson(): String = Json.encodeToString(this)

    companion object {
        fun fromStoredJson(text: String): AmneziaWarpStored? =
            runCatching { Json.decodeFromString<AmneziaWarpStored>(text) }
                .getOrNull()?.takeIf { it.identity.isUsable }
                ?: AmneziaWarpIdentity.fromStoredJson(text)
                    ?.let { AmneziaWarpStored(it) }
    }
}

class AmneziaWarpException(val error: Error, message: String) : Exception(message) {
    enum class Error { NETWORK, RATE_LIMITED, REJECTED, BAD_RESPONSE }
}

object AmneziaWarpApi {
    // Keep these three in sync with the official 1.1.1.1 Android app.
    private const val API_VERSION = "v0a5641"
    private const val USER_AGENT = "1.1.1.1/6.38.9-5641 (Android 16.0.0)"
    private const val CF_CLIENT_VERSION = "a-6.38.9-5641"

    /** Current host first, older host second; same backend, same payload. */
    val HOSTS = listOf("api.devices.cloudflare.com", "api.cloudflareclient.com")

    /**
     * Register a fresh identity. [onHost] reports each host as it is
     * tried. Fallback happens only on network errors / non-JSON
     * block pages, never on a real Cloudflare answer such as 429.
     */
    suspend fun register(onHost: (String) -> Unit = {}): AmneziaWarpIdentity {
        val keys = WireGuardKeys.generate()
        var lastError = "unknown"
        for (host in HOSTS) {
            onHost(host)
            try {
                return attemptHost(host, keys)
            } catch (e: AmneziaWarpException) {
                if (e.error != AmneziaWarpException.Error.NETWORK) throw e
                lastError = e.message.orEmpty()
            }
        }
        throw AmneziaWarpException(
            AmneziaWarpException.Error.NETWORK,
            "both registration hosts unreachable: $lastError",
        )
    }

    private suspend fun attemptHost(
        host: String,
        keys: WireGuardKeys.KeyPair,
    ): AmneziaWarpIdentity {
        val payload = buildJsonObject {
            put("key", keys.publicKey)
            put("install_id", "")
            put("fcm_token", "")
            put("tos", iso8601Utc(currentTimeMillis()))
            put("type", "Android")
            put("model", "Android")
            put("locale", "en_US")
            put("key_type", "curve25519")
            put("tunnel_type", "wireguard")
            put("warp_enabled", true)
        }.toString()
        val response = try {
            httpJson(
                "POST", "https://$host/$API_VERSION/reg",
                headers(), payload,
                connectTimeoutMs = 8_000, readTimeoutMs = 10_000,
            )
        } catch (e: Exception) {
            throw AmneziaWarpException(
                AmneziaWarpException.Error.NETWORK,
                "${e::class.simpleName}: ${e.message}",
            )
        }
        if (response.code == 429) {
            throw AmneziaWarpException(
                AmneziaWarpException.Error.RATE_LIMITED,
                "Cloudflare rate limited the registration (429)",
            )
        }
        if (response.code !in 200..299) {
            // A JSON answer is Cloudflare itself; anything else is a
            // filtering block page, so the other host may still work.
            val jsonAnswer = response.body.trimStart().startsWith("{")
            throw AmneziaWarpException(
                if (jsonAnswer) {
                    AmneziaWarpException.Error.REJECTED
                } else {
                    AmneziaWarpException.Error.NETWORK
                },
                "HTTP ${response.code} from $host",
            )
        }
        val identity = parseIdentity(response.body, host, keys)
            ?: throw AmneziaWarpException(
                AmneziaWarpException.Error.BAD_RESPONSE,
                "registration response from $host had no usable config",
            )
        // Best effort: enable WARP and refresh on the host that
        // answered. Failure does not invalidate the identity.
        return enableAndRefresh(host, identity) ?: identity
    }

    private suspend fun enableAndRefresh(
        host: String,
        identity: AmneziaWarpIdentity,
    ): AmneziaWarpIdentity? {
        if (identity.deviceId.isBlank() || identity.token.isBlank()) return null
        return runCatching {
            val auth = headers() + ("Authorization" to "Bearer ${identity.token}")
            httpPatchJson(
                "https://$host/$API_VERSION/reg/${identity.deviceId}",
                auth, """{"warp_enabled":true}""",
                connectTimeoutMs = 8_000, readTimeoutMs = 10_000,
            )
            val response = httpJson(
                "GET", "https://$host/$API_VERSION/reg/${identity.deviceId}",
                auth, null,
                connectTimeoutMs = 8_000, readTimeoutMs = 10_000,
            )
            if (response.code !in 200..299) return@runCatching null
            parseIdentity(
                response.body, host,
                WireGuardKeys.KeyPair(identity.privateKey, identity.publicKey),
                fallback = identity,
            )
        }.getOrNull()
    }

    private fun headers(): Map<String, String> = mapOf(
        "User-Agent" to USER_AGENT,
        "CF-Client-Version" to CF_CLIENT_VERSION,
        "Content-Type" to "application/json; charset=utf-8",
    )

    private fun parseIdentity(
        body: String,
        host: String,
        keys: WireGuardKeys.KeyPair,
        fallback: AmneziaWarpIdentity? = null,
    ): AmneziaWarpIdentity? {
        val root = runCatching {
            Json.parseToJsonElement(body).jsonObject
        }.getOrNull() ?: return null
        val account = root["account"] as? JsonObject
        val config = root["config"] as? JsonObject ?: return null
        val addresses = (config["interface"] as? JsonObject)
            ?.get("addresses") as? JsonObject
        val peer = runCatching {
            config["peers"]?.jsonArray?.firstOrNull() as? JsonObject
        }.getOrNull() ?: return null

        fun JsonObject?.str(key: String, default: String = ""): String =
            this?.get(key)?.let {
                runCatching { it.jsonPrimitive.contentOrNull }.getOrNull()
            }?.takeIf { it.isNotBlank() } ?: default

        val identity = AmneziaWarpIdentity(
            deviceId = root.str("id", fallback?.deviceId.orEmpty()),
            token = root.str("token", fallback?.token.orEmpty()),
            accountType = account.str("account_type", fallback?.accountType ?: "free"),
            license = account.str("license", fallback?.license.orEmpty()),
            privateKey = keys.privateKey,
            publicKey = keys.publicKey,
            peerPublicKey = peer.str("public_key", fallback?.peerPublicKey.orEmpty()),
            clientId = config.str("client_id", fallback?.clientId.orEmpty()),
            addressV4 = addresses.str("v4", fallback?.addressV4.orEmpty()),
            addressV6 = addresses.str("v6", fallback?.addressV6.orEmpty()),
            registeredViaHost = host,
            createdAtEpochMs = fallback?.createdAtEpochMs ?: currentTimeMillis(),
        )
        return identity.takeIf { it.isUsable }
    }

    /** Epoch millis -> "2026-12-26T00:00:00.000Z" (civil-from-days). */
    internal fun iso8601Utc(epochMs: Long): String {
        val days = epochMs.floorDiv(86_400_000L)
        var rem = epochMs.mod(86_400_000L)
        val hour = rem / 3_600_000L; rem %= 3_600_000L
        val minute = rem / 60_000L; rem %= 60_000L
        val second = rem / 1_000L
        val millis = rem % 1_000L
        // Howard Hinnant's civil_from_days, epoch shifted to 0000-03-01.
        val z = days + 719_468L
        val era = z.floorDiv(146_097L)
        val doe = z - era * 146_097L
        val yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365
        val doy = doe - (365 * yoe + yoe / 4 - yoe / 100)
        val mp = (5 * doy + 2) / 153
        val day = doy - (153 * mp + 2) / 5 + 1
        val month = if (mp < 10) mp + 3 else mp - 9
        val year = yoe + era * 400 + if (month <= 2) 1 else 0
        fun pad(v: Long, n: Int) = v.toString().padStart(n, '0')
        return "${pad(year, 4)}-${pad(month, 2)}-${pad(day, 2)}" +
            "T${pad(hour, 2)}:${pad(minute, 2)}:${pad(second, 2)}.${pad(millis, 3)}Z"
    }
}

/**
 * BPB Warp Scanner candidate pool: endpoint ranges and ports are
 * BPB's (github.com/bia-pain-bache/BPB-Warp-Scanner, GPL-3.0).
 * Candidates are drawn randomly from the pool by default, without
 * duplicates; a fixed seed reproduces the same sample, and turning
 * random off walks the pool in order.
 */
object AmneziaWarpPool {
    val PORTS = listOf(
        500, 854, 859, 864, 878, 880, 890, 891, 894, 903, 908, 928,
        934, 939, 942, 943, 945, 946, 955, 968, 987, 988, 1002, 1010,
        1014, 1018, 1070, 1074, 1180, 1387, 1701, 1843, 2371, 2408,
        2506, 3138, 3476, 3581, 3854, 4177, 4198, 4233, 4500, 5279,
        5956, 7103, 7152, 7156, 7281, 7559, 8319, 8742, 8854, 8886,
    )

    private val PREFIXES_162 = listOf("162.159.192.", "162.159.193.", "162.159.195.")
    private val PREFIXES_188 = listOf(
        "188.114.96.", "188.114.97.", "188.114.98.", "188.114.99.",
    )
    private val PREFIXES_8 = listOf(
        "8.34.146.", "8.39.214.", "8.39.204.", "8.6.112.",
        "8.35.211.", "8.39.125.", "8.47.69.",
    )
    private val PREFIXES_V6 = listOf("2606:4700:d0::", "2606:4700:d1::")

    /** Well-known seeds, also the no-scan fallback install. */
    val SEEDS = listOf(
        AmneziaEndpoint("162.159.192.1", 2408),
        AmneziaEndpoint("162.159.193.1", 2408),
        AmneziaEndpoint("188.114.96.1", 2408),
        AmneziaEndpoint("188.114.97.1", 2408),
        AmneziaEndpoint("162.159.195.1", 2408),
    )

    fun candidates(settings: AmneziaScanSettings): List<AmneziaEndpoint> {
        val opts = settings.sanitized()
        val ports = when (opts.portModeValue) {
            AmneziaPortMode.ALL_BPB -> PORTS
            AmneziaPortMode.WELL_KNOWN -> listOf(2408, 500, 1701, 4500)
            AmneziaPortMode.FIXED_2408 -> listOf(2408)
        }
        val prefixes = buildList {
            if (opts.pool162) addAll(PREFIXES_162)
            if (opts.pool188) addAll(PREFIXES_188)
            if (opts.pool8) addAll(PREFIXES_8)
        }.ifEmpty { PREFIXES_162 + PREFIXES_188 + PREFIXES_8 }

        val total = opts.candidateCount
        val v6Count = when (opts.ipVersionMode) {
            AmneziaIpVersion.IPV4 -> 0
            AmneziaIpVersion.IPV6 -> total
            AmneziaIpVersion.BOTH -> total / 2
        }
        val v4Count = total - v6Count
        val seen = LinkedHashSet<AmneziaEndpoint>()
        if (v4Count > 0) seen.addAll(SEEDS)
        if (v6Count > 0) {
            seen.add(AmneziaEndpoint("2606:4700:d0::1", 2408, isV6 = true))
            seen.add(AmneziaEndpoint("2606:4700:d1::1", 2408, isV6 = true))
        }

        if (opts.randomFromPool) {
            val random = Random(opts.randomSeed ?: currentTimeMillis())
            var guard = 0
            while (seen.count { !it.isV6 } < v4Count && guard++ < v4Count * 50) {
                val ip = prefixes[random.nextInt(prefixes.size)] + random.nextInt(256)
                seen.add(AmneziaEndpoint(ip, ports[random.nextInt(ports.size)]))
            }
            guard = 0
            while (seen.count { it.isV6 } < v6Count && guard++ < v6Count * 50) {
                val prefix = PREFIXES_V6[random.nextInt(PREFIXES_V6.size)]
                val host = random.nextInt(0x10000).toString(16)
                seen.add(
                    AmneziaEndpoint(
                        prefix + host,
                        ports[random.nextInt(ports.size)],
                        isV6 = true,
                    ),
                )
            }
        } else {
            var host = 0
            while (seen.count { !it.isV6 } < v4Count && host < 256) {
                for (prefix in prefixes) {
                    for (port in ports) {
                        if (seen.count { !it.isV6 } >= v4Count) break
                        seen.add(AmneziaEndpoint(prefix + host, port))
                    }
                }
                host++
            }
            var v6Host = 0
            while (seen.count { it.isV6 } < v6Count && v6Host < 0x10000) {
                for (prefix in PREFIXES_V6) {
                    for (port in ports) {
                        if (seen.count { it.isV6 } >= v6Count) break
                        seen.add(
                            AmneziaEndpoint(prefix + v6Host.toString(16), port, isV6 = true),
                        )
                    }
                }
                v6Host++
            }
        }
        return seen.toList()
    }
}
