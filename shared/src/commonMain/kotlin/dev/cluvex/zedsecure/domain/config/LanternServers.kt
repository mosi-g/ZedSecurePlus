package dev.cluvex.zedsecure.domain.config

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull

/** One server from radiance's own `servers.json`, for the Lantern account sub. */
data class LanternServerInfo(
    val tag: String,
    val city: String?,
    val country: String?,
    val countryCode: String?,
) {
    val label: String
        get() = listOfNotNull(city, country).distinct().joinToString(" · ").ifBlank { tag }
}

object LanternServers {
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
            out += LanternServerInfo(
                tag = tag,
                city = location?.text("city"),
                country = location?.text("country"),
                countryCode = location?.text("country_code"),
            )
        }
        return out.sortedWith(
            compareBy<LanternServerInfo>(
                { it.country.orEmpty().lowercase() },
                { it.city.orEmpty().lowercase() },
                { it.tag.lowercase() },
            ),
        )
    }

    private fun JsonObject.text(name: String): String? =
        (this[name] as? JsonPrimitive)?.takeIf { it.isString }?.contentOrNull?.trim()?.takeIf { it.isNotEmpty() }
}
