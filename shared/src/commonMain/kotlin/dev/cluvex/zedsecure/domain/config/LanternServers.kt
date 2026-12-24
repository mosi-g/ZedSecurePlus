package dev.cluvex.zedsecure.domain.config

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.doubleOrNull

/**
 * One server radiance has fetched for Lantern, as it appears in the
 * core's own `servers.json`. [realMs] is not a probe of ours: radiance's
 * auto-select group URL-tests every member on its background probe cycle
 * and flushes the last successful RTT to that file while connected, so
 * it is a real exchange through that server, measured by Lantern.
 * [host]/[port] are the outbound's dial endpoint, which is what a TCP
 * ping of the installed profile connects to.
 */
data class LanternServerInfo(
    val tag: String,
    val type: String = "",
    val host: String? = null,
    val port: Int? = null,
    val city: String? = null,
    val country: String? = null,
    val countryCode: String? = null,
    val realMs: Int? = null,
    val realFailed: Boolean = false,
) {
    val label: String
        get() = listOfNotNull(city, country).distinct().joinToString(" · ").ifBlank { tag }

    /** The dial address, bracketed when the host is IPv6. */
    val endpoint: String
        get() {
            val h = host ?: return ""
            val p = port ?: return h
            return when {
                h.startsWith("[") -> "$h:$p"
                h.contains(':') -> "[$h]:$p"
                else -> "$h:$p"
            }
        }

    /** WireGuard, Hysteria2 and TUIC speak UDP/QUIC, so a TCP probe would fail on a healthy server. */
    val udpOnly: Boolean
        get() {
            val t = type.lowercase()
            return t == "wireguard" || t.startsWith("hysteria") || t == "tuic" || t == "quic"
        }
}

object LanternServers {
    /**
     * Parses radiance's `servers.json`: a bare array of `Server` objects,
     * each carrying a sing-box outbound (or endpoint) plus its `location`
     * and `selection_history`. A wrapper object with a `servers` array is
     * accepted too, in case that shape changes.
     */
    fun parse(raw: String?): List<LanternServerInfo> {
        val text = raw?.takeIf { it.isNotBlank() } ?: return emptyList()
        val root = runCatching { Json.parseToJsonElement(text) }.getOrNull() ?: return emptyList()
        val array = when (root) {
            is JsonArray -> root
            is JsonObject -> root["servers"] as? JsonArray ?: return emptyList()
            else -> return emptyList()
        }
        val out = ArrayList<LanternServerInfo>(array.size)
        for (element in array) {
            val obj = element as? JsonObject ?: continue
            val tag = obj.text("tag") ?: continue
            val location = obj["location"] as? JsonObject
            val options = (obj["outbound"] as? JsonObject) ?: (obj["endpoint"] as? JsonObject)
            val (host, port) = endpointOf(options)
            val history = obj["selection_history"] as? JsonObject
            val storedMs = history?.number("last_success_delay_ms") ?: 0
            val failures = history?.number("consecutive_failures") ?: 0
            val demoted = (history?.get("hard_demoted") as? JsonPrimitive)?.booleanOrNull == true
            val tested = history != null && (storedMs > 0 || failures > 0 || demoted)
            out += LanternServerInfo(
                tag = tag,
                type = obj.text("type").orEmpty(),
                host = host,
                port = port,
                city = location?.text("city"),
                country = location?.text("country"),
                countryCode = location?.text("country_code"),
                realMs = storedMs.takeIf { it > 0 },
                realFailed = tested && (failures > 0 || demoted),
            )
        }
        // One stable order: by location, then tag. Latency is shown per row
        // but never reorders it, so a history flush cannot make the list
        // jump while it is being read.
        return out.sortedWith(
            compareBy<LanternServerInfo>(
                { it.country.orEmpty().lowercase() },
                { it.city.orEmpty().lowercase() },
                { it.tag.lowercase() },
            ),
        )
    }

    /** `server`/`server_port` covers every outbound; `peers` covers sing-box endpoints. */
    private fun endpointOf(options: JsonObject?): Pair<String?, Int?> {
        if (options == null) return null to null
        options.text("server")?.let { return it to options.port("server_port") }
        options.text("address")?.let { return it to options.port("port") }
        val peers = options["peers"] as? JsonArray ?: return null to null
        for (element in peers) {
            val peer = element as? JsonObject ?: continue
            val address = peer.text("address") ?: (peer["address"] as? JsonArray)?.let { list ->
                list.firstNotNullOfOrNull { item ->
                    (item as? JsonPrimitive)?.contentOrNull?.trim()?.takeIf { it.isNotEmpty() }
                }
            } ?: continue
            return address to peer.port("port")
        }
        return null to null
    }

    private fun JsonObject.text(name: String): String? =
        (this[name] as? JsonPrimitive)?.takeIf { it.isString }?.contentOrNull?.trim()?.takeIf { it.isNotEmpty() }

    private fun JsonObject.number(name: String): Int =
        ((this[name] as? JsonPrimitive)?.doubleOrNull ?: 0.0).toInt().coerceAtLeast(0)

    private fun JsonObject.port(name: String): Int? = number(name).takeIf { it in 1..65535 }
}
