package dev.cluvex.zedsecure.domain.config

import kotlinx.serialization.Serializable

@Serializable
data class Subscription(
    val id: String,
    val name: String,
    val url: String,
    val enabled: Boolean = true,
    val lastUpdated: Long = 0,
    val serverCount: Int = 0,

    val userAgent: String? = null,

    val upload: Long? = null,

    val download: Long? = null,

    val total: Long? = null,

    val expireAt: Long? = null,

    val title: String? = null,

    val updateIntervalHours: Int? = null,

    val preset: SubscriptionPreset = SubscriptionPreset(),

    val supportUrl: String? = null,

    val webPageUrl: String? = null,

    /** "" for a normal link subscription; otherwise the account kind (see KIND_*). */
    val kind: String = "",
    val windscribeUsername: String = "",
    val windscribePremium: Boolean = false,
    val windscribeOverAether: Boolean = false,
    // Chosen Aether carrier profile id for Windscribe/Proton over-Aether;
    // blank = first Aether profile / auto-created MASQUE-HTTP3 default.
    val aetherProfileId: String = "",
    // Windscribe split-by-protocol bucket: "WireGuard" / "OpenVPN" /
    // "IKEv2" / "Stealth" / "WStunnel"; "" = legacy single sub (adopted
    // as the WireGuard bucket on next install).
    val windscribeProtocol: String = "",
    // Amnezia Free: country codes the gateway config was issued for
    // (user country is sent on every request; server country is the
    // one the gateway picked, sent back on refresh). The auth_data
    // api_key is NOT here: it is stored sealed, keyed by sub id
    // (see ConfigRepository), like the Proton/Windscribe sessions.
    // Expiry reuses [expireAt]. VPN Gate needs no extra fields: the
    // added hostnames live in each profile's note meta.
    val amneziaUserCountryCode: String = "",
    val amneziaServerCountryCode: String = "",
) {
    val used: Long? get() = if (upload == null && download == null) null else (upload ?: 0L) + (download ?: 0L)
    val isWindscribe: Boolean get() = kind == KIND_WINDSCRIBE
    val isProton: Boolean get() = kind == KIND_PROTON
    val isLantern: Boolean get() = kind == KIND_LANTERN

    /** WhiteDNS/Soar panel account: [url] is the panel subscription link. */
    val isWhiteDns: Boolean get() = kind == KIND_WHITEDNS

    /** Rakhsh (mosi VPN) account: profiles carry the entry TOML in their note. */
    val isRakhsh: Boolean get() = kind == KIND_RAKHSH

    /** VPN Gate volunteer OpenVPN nodes picked from the public list. */
    val isVpnGate: Boolean get() = kind == KIND_VPNGATE

    /** Amnezia Free: one gateway-issued AmneziaWG profile. */
    val isAmneziaFree: Boolean get() = kind == KIND_AMNEZIA_FREE

    /** Geph: one geph5 account (secret sealed in the repository). */
    val isGeph: Boolean get() = kind == KIND_GEPH

    /** Firefox VPN: one Mozilla account (session sealed in the repository). */
    val isFirefox: Boolean get() = kind == KIND_FIREFOX
    val isAccount: Boolean get() =
        isWindscribe || isProton || isLantern || isWhiteDns || isRakhsh || isVpnGate ||
            isAmneziaFree || isGeph || isFirefox

    companion object {
        const val KIND_WINDSCRIBE = "windscribe"
        const val KIND_PROTON = "proton"
        const val KIND_LANTERN = "lantern"
        const val KIND_WHITEDNS = "whitedns"
        const val KIND_RAKHSH = "rakhsh"
        const val KIND_VPNGATE = "vpngate"
        const val KIND_AMNEZIA_FREE = "amnezia-free"
        const val KIND_GEPH = "geph"
        const val KIND_FIREFOX = "firefox"
    }
}

object SubscriptionParser {
    fun extractLinks(body: String): List<String> {
        val direct = splitLines(body)
        if (direct.isNotEmpty()) return direct

        val decoded = runCatching { ConfigParser.decodeBase64Utf8(body) }.getOrNull() ?: return emptyList()
        return splitLines(decoded)
    }

    private fun splitLines(text: String): List<String> =
        text.lineSequence()
            .map { it.trim() }
            .filter { it.isNotEmpty() && ConfigParser.isSupportedLink(it) }
            .toList()
}
