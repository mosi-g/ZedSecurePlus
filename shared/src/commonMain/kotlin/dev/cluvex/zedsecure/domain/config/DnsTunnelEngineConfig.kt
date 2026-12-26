package dev.cluvex.zedsecure.domain.config

import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonObject

object DnsTunnelEngineConfig {
    data class Via(val address: String, val user: String = "", val pass: String = "")

    fun build(profile: DnsTunnelProfile, listen: String, resolvers: String, via: Via? = null): String =
        buildJsonObject {
            put("listen", listen)
            put("domain", profile.domain.trim())
            put("serverKey", profile.publicKey.trim())
            put("resolvers", buildJsonArray {
                resolvers.split(',').map { it.trim() }.filter { it.isNotEmpty() }.forEach { add(JsonPrimitive(it)) }
            })
            put("strategy", if (profile.resolverMode == DnsTunnelProfile.MODE_ROUND_ROBIN) "rotate" else "all")
            put("perQuery", profile.rrSpreadCount)
            put("wire", "dnstt")
            if (profile.socksUser.isNotEmpty()) {
                putJsonObject("exitAuth") {
                    put("user", profile.socksUser)
                    put("pass", profile.socksPass)
                }
            }
            if (via != null) {
                putJsonObject("via") {
                    put("address", via.address)
                    put("user", via.user)
                    put("pass", via.pass)
                }
            }
            put("authoritative", profile.authoritative)
            if (profile.dnsPayloadSize > 0) put("payloadLimit", profile.dnsPayloadSize)
        }.toString()
}
