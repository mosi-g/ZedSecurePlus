package dev.cluvex.zedsecure.domain.config

import dev.cluvex.zedsecure.crypto.WireGuardKeys
import dev.cluvex.zedsecure.platform.currentTimeMillis
import dev.cluvex.zedsecure.platform.httpJson
import dev.cluvex.zedsecure.platform.secureRandomBytes
import dev.cluvex.zedsecure.platform.tcpConnectMillis
import dev.cluvex.zedsecure.platform.udpProbeMillis
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.put

/**
 * Free AmneziaWG configs built on a free Cloudflare WARP WireGuard
 * registration, mechanism learned from public WARP registrars
 * (wgcf-style): generate a WireGuard keypair locally, register its
 * public half with the WARP client API, and turn the issued
 * interface addresses / peer / client_id into a WireGuard profile.
 * Code written from scratch.
 *
 * Plain WARP is fingerprintable and blocked on some networks, so
 * the profile is AmneziaWG with junk packets before the handshake
 * (Jc/Jmin/Jmax). The WARP peer is a stock WireGuard server, so
 * S1/S2 stay 0 and H1-H4 stay the standard 1/2/3/4: padding or
 * magic headers would make the peer drop the handshake. Junk
 * packets are ignored by the peer but break the fixed-size
 * handshake signature DPI looks for.
 *
 * The account is per-user: it is registered inside the app when
 * the user creates Amnezia Free, never shared or baked in.
 * Registration is anonymous and free; refresh registers a fresh
 * account/keypair and rescans. Known WARP endpoint IPs are scanned
 * and the five best-responding endpoints become the configs.
 */
object AmneziaFree {
    const val REGISTRATION_URL = "https://api.cloudflareclient.com/v0a2158/reg"
    const val CLIENT_VERSION = "a-6.10-2158"
    val ENDPOINT_PORTS = listOf(2408, 500, 1701, 4500)
    const val TOP_ENDPOINTS = 5

    /** Known WARP anycast endpoint ranges scanned for the best five. */
    val ENDPOINT_IPS: List<String> = buildList {
        for (last in 1..10) add("162.159.192.$last")
        for (last in 1..10) add("162.159.193.$last")
        for (third in 96..99) for (last in 1..5) add("188.114.$third.$last")
    }
}

enum class AmneziaFreeError { NETWORK, RATE_LIMITED, HTTP, CONFIG }

class AmneziaFreeException(
    val error: AmneziaFreeError,
    val detail: String = "",
) : Exception("Amnezia Free $error" + if (detail.isBlank()) "" else ": $detail")

class AmneziaFreeResult(
    /** One AWG profile per WARP endpoint port, same account. */
    val serverConfigs: List<ServerConfig>,
    val hostName: String,
) {
    override fun toString(): String =
        "AmneziaFreeResult(host=$hostName, profiles=${serverConfigs.size})"
}

@OptIn(ExperimentalEncodingApi::class)
class AmneziaWarpApi {
    private val json = Json { ignoreUnknownKeys = true; isLenient = true }

    suspend fun register(): AmneziaFreeResult {
        val keyPair = WireGuardKeys.generate()
        val body = Json.encodeToString(
            JsonObject.serializer(),
            buildJsonObject {
                put("key", keyPair.publicKey)
                put("install_id", Base64.encode(secureRandomBytes(16)))
                put("fcm_token", "")
                put("tos", tosTimestamp(currentTimeMillis()))
                put("model", "Pixel")
                put("type", "Android")
                put("locale", "en_US")
            },
        )
        val response = try {
            httpJson(
                "POST",
                AmneziaFree.REGISTRATION_URL,
                mapOf(
                    "Content-Type" to "application/json",
                    "User-Agent" to "okhttp/3.12.1",
                    "CF-Client-Version" to AmneziaFree.CLIENT_VERSION,
                ),
                body,
            )
        } catch (e: Exception) {
            throw AmneziaFreeException(AmneziaFreeError.NETWORK, e.message.orEmpty())
        }
        if (response.code == 429) {
            throw AmneziaFreeException(AmneziaFreeError.RATE_LIMITED, "WARP registration rate limited")
        }
        if (response.code !in 200..299) {
            throw AmneziaFreeException(AmneziaFreeError.HTTP, "HTTP ${response.code}")
        }
        val root = runCatching {
            json.parseToJsonElement(response.body) as? JsonObject
        }.getOrNull() ?: throw AmneziaFreeException(AmneziaFreeError.CONFIG, "reply is not JSON")
        val config = root["config"] as? JsonObject
            ?: throw AmneziaFreeException(AmneziaFreeError.CONFIG, "reply has no config")
        val addresses = (config["interface"] as? JsonObject)
            ?.get("addresses") as? JsonObject
        val v4 = addresses?.string("v4")?.takeIf { it.isNotBlank() }
            ?: throw AmneziaFreeException(AmneziaFreeError.CONFIG, "no IPv4 interface address")
        val v6 = addresses.string("v6")?.takeIf { it.isNotBlank() }
        val peer = (config["peers"] as? JsonArray)
            ?.firstOrNull() as? JsonObject
            ?: throw AmneziaFreeException(AmneziaFreeError.CONFIG, "reply has no peer")
        val peerPublicKey = peer.string("public_key")?.takeIf { it.isNotBlank() }
            ?: throw AmneziaFreeException(AmneziaFreeError.CONFIG, "peer has no public key")
        val endpoint = peer["endpoint"] as? JsonObject
        val host = endpoint?.string("host")?.substringBeforeLast(':')
            ?.takeIf { it.isNotBlank() } ?: "engage.cloudflareclient.com"
        val ports = (endpoint?.get("ports") as? JsonArray)
            ?.mapNotNull { (it as? JsonPrimitive)?.intOrNull }
            ?.filter { it in 1..65535 }
            ?.distinct()
            ?.takeIf { it.isNotEmpty() }
            ?: AmneziaFree.ENDPOINT_PORTS
        // client_id is the 3 reserved bytes WARP expects in every
        // WireGuard header; without them the peer drops traffic.
        val reservedBytes = config.string("client_id")
            ?.let { runCatching { Base64.decode(it) }.getOrNull() }
            ?.takeIf { it.size == 3 }
        val reserved = reservedBytes
            ?.joinToString(",") { (it.toInt() and 0xff).toString() }
        val localAddresses = buildList {
            add("$v4/32")
            if (v6 != null) add("$v6/128")
        }
        val endpoints = scanEndpoints(host, ports, reservedBytes)
        val configs = endpoints.map { (endpointHost, port) ->
            ServerConfig(
                protocol = Protocol.AMNEZIAWG,
                remark = "Amnezia Free · $endpointHost:$port",
                address = endpointHost,
                port = port,
                secretKey = keyPair.privateKey,
                peerPublicKey = peerPublicKey,
                reserved = reserved,
                wireguardMtu = 1280,
                awg = AwgConfig.warpDefaults(),
                localAddresses = localAddresses,
                dnsServers = listOf("1.1.1.1", "1.0.0.1"),
                wireguardKeepalive = 25,
                allowedIps = listOf("0.0.0.0/0", "::/0"),
            )
        }
        return AmneziaFreeResult(configs, host)
    }

    /**
     * Scan known WARP endpoints and return the [AmneziaFree.TOP_ENDPOINTS]
     * best. Each candidate IP is probed on the issued ports with a
     * WireGuard-shaped initiation datagram (type 1 + reserved bytes);
     * endpoints that answer rank by reply time. When nothing answers
     * (some networks drop the probe), candidates rank by TCP connect
     * time to the same anycast IP, and the issued host fills any gap,
     * so five configs are always produced.
     */
    private suspend fun scanEndpoints(
        issuedHost: String,
        ports: List<Int>,
        reservedBytes: ByteArray?,
    ): List<Pair<String, Int>> = coroutineScope {
        val payload = ByteArray(148).also { packet ->
            secureRandomBytes(148).copyInto(packet)
            packet[0] = 1
            packet[1] = 0
            reservedBytes?.copyInto(packet, destinationOffset = 1)
            packet[4] = 0
        }
        val scanPorts = ports.take(2).ifEmpty { listOf(2408) }
        val candidates = AmneziaFree.ENDPOINT_IPS.flatMap { ip ->
            scanPorts.map { port -> ip to port }
        }
        val permits = Semaphore(16)
        val probed = candidates.map { (ip, port) ->
            async {
                permits.withPermit {
                    Triple(ip, port, udpProbeMillis(ip, port, payload, 1_500))
                }
            }
        }.awaitAll()
        val answered = probed.filter { it.third >= 0 }
            .sortedBy { it.third }
            .map { it.first to it.second }
        val ranked = if (answered.size >= AmneziaFree.TOP_ENDPOINTS) {
            answered
        } else {
            val tcpRanked = AmneziaFree.ENDPOINT_IPS.map { ip ->
                async {
                    permits.withPermit { ip to tcpConnectMillis(ip, 443, 1_500) }
                }
            }.awaitAll()
                .filter { it.second >= 0 }
                .sortedBy { it.second }
                .flatMap { (ip, _) -> scanPorts.map { port -> ip to port } }
            (answered + tcpRanked).distinct()
        }
        val top = ranked.take(AmneziaFree.TOP_ENDPOINTS).toMutableList()
        var fill = 0
        while (top.size < AmneziaFree.TOP_ENDPOINTS) {
            val port = ports[fill % ports.size]
            val candidate = issuedHost to port
            if (candidate !in top) top.add(candidate)
            fill++
            if (fill > ports.size * 2) break
        }
        top
    }

    private fun JsonObject.string(key: String): String? =
        (this[key] as? JsonPrimitive)?.contentOrNull

    companion object {
        /** Epoch ms to an ISO-8601 UTC timestamp for the tos field. */
        fun tosTimestamp(epochMs: Long): String {
            val seconds = epochMs / 1000
            val days = seconds / 86_400
            val secsOfDay = (seconds % 86_400).toInt()
            // Civil-from-days (Howard Hinnant's algorithm).
            val z = days + 719_468
            val era = (if (z >= 0) z else z - 146_096) / 146_097
            val dayOfEra = z - era * 146_097
            val yearOfEra = (dayOfEra - dayOfEra / 1460 + dayOfEra / 36_524 - dayOfEra / 146_096) / 365
            val year = yearOfEra + era * 400
            val dayOfYear = dayOfEra - (365 * yearOfEra + yearOfEra / 4 - yearOfEra / 100)
            val monthPrime = (5 * dayOfYear + 2) / 153
            val day = dayOfYear - (153 * monthPrime + 2) / 5 + 1
            val month = if (monthPrime < 10) monthPrime + 3 else monthPrime - 9
            val fullYear = if (month <= 2) year + 1 else year
            fun pad(v: Long, n: Int = 2) = v.toString().padStart(n, '0')
            return "${pad(fullYear, 4)}-${pad(month)}-${pad(day)}T" +
                "${pad((secsOfDay / 3600).toLong())}:${pad(((secsOfDay % 3600) / 60).toLong())}:" +
                "${pad((secsOfDay % 60).toLong())}Z"
        }
    }
}

/**
 * Note meta for Amnezia Free profiles:
 * `amneziafree|<hostName>|direct` or `...|aether`.
 */
object AmneziaFreeMeta {
    const val PREFIX = "amneziafree"

    data class Meta(val hostName: String, val overAether: Boolean)

    fun encode(hostName: String, overAether: Boolean): String =
        listOf(PREFIX, hostName.replace('|', '/'), if (overAether) "aether" else "direct")
            .joinToString("|")

    fun parse(note: String?): Meta? {
        val parts = note?.trim()?.split('|') ?: return null
        if (parts.size < 3 || parts[0] != PREFIX) return null
        return Meta(parts[1], parts[2] == "aether")
    }
}
