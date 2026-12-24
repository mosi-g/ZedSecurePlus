package dev.cluvex.zedsecure.domain.config

import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObjectBuilder
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.add
import kotlinx.serialization.json.addJsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray

@Serializable
data class PsiphonProfile(

    val country: String = "",

    val mode: String = PsiphonConfigBuilder.MODE_AUTO,

    val cdnIps: String = "",

    val cdnSni: String = "",

    // Simultaneous tunnel-establishment workers (Psiphon's TunnelPoolSize).
    // Defaulted so profiles saved before this field existed still load.
    val workers: Int = PsiphonConfigBuilder.DEFAULT_WORKERS,

    // Run Psiphon itself inside the Aether tunnel (the planners chain it
    // over Aether internally; no chain profile is shown). Defaulted so
    // profiles saved before this field existed still load, as direct.
    val overAether: Boolean = false,

    // Which existing Aether profile carries it when [overAether]; blank =
    // first Aether profile, or an auto-created MASQUE/HTTP3 default when
    // there is none. Defaulted so older saved profiles still load.
    val aetherProfileId: String = "",
)

object PsiphonConfigBuilder {
    const val MODE_AUTO = "auto"
    const val MODE_CDN_AUTO = "cdn-auto"
    const val MODE_CDN = "cdn"
    const val MODE_DIRECT = "direct"

    val MODES = listOf(MODE_AUTO, MODE_CDN_AUTO, MODE_CDN, MODE_DIRECT)

    const val DEFAULT_WORKERS = 30

    /** Worker counts the sheet offers; anything else snaps to the nearest. */
    val WORKERS = listOf(30, 50, 70, 100, 150, 200, 300)

    fun snapWorkers(raw: Int): Int =
        WORKERS.minByOrNull { kotlin.math.abs(it - raw) } ?: DEFAULT_WORKERS

    private val CDN_PROTOCOLS = listOf(
        "FRONTED-MEEK-CDN-OSSH",
        "FRONTED-MEEK-CDN-HTTP-OSSH",
        "FRONTED-MEEK-CDN-QUIC-OSSH",
    )

    private val NON_INPROXY_PROTOCOLS = listOf(
        "SSH", "OSSH", "TLS-OSSH",
        "UNFRONTED-MEEK-OSSH", "UNFRONTED-MEEK-HTTPS-OSSH", "UNFRONTED-MEEK-SESSION-TICKET-OSSH",
        "QUIC-OSSH", "SHADOWSOCKS-OSSH",
        "FRONTED-MEEK-OSSH", "FRONTED-MEEK-CDN-OSSH", "FRONTED-MEEK-HTTP-OSSH",
        "FRONTED-MEEK-CDN-HTTP-OSSH", "FRONTED-MEEK-QUIC-OSSH", "FRONTED-MEEK-CDN-QUIC-OSSH",
    )

    private const val PROPAGATION_CHANNEL_ID = "FFFFFFFFFFFFFFFF"
    private const val SPONSOR_ID = "FFFFFFFFFFFFFFFF"

    private const val SERVER_LIST_URL =
        "https://s3.amazonaws.com//psiphon/web/mjr4-p23r-puwl/server_list_compressed"

    private const val SERVER_LIST_SIGNATURE_KEY =
        "MIICIDANBgkqhkiG9w0BAQEFAAOCAg0AMIICCAKCAgEAt7Ls+/39r+T6zNW7GiVpJfzq/xvL9SBH" +
            "5rIFnk0RXYEYavax3WS6HOD35eTAqn8AniOwiH+DOkvgSKF2caqk/y1dfq47Pdymtwzp9ikpB1C5" +
            "OfAysXzBiwVJlCdajBKvBZDerV1cMvRzCKvKwRmvDmHgphQQ7WfXIGbRbmmk6opMBh3roE42Kcot" +
            "LFtqp0RRwLtcBRNtCdsrVsjiI1Lqz/lH+T61sGjSjQ3CHMuZYSQJZo/KrvzgQXpkaCTdbObxHqb6" +
            "/+i1qaVOfEsvjoiyzTxJADvSytVtcTjijhPEV6XskJVHE1Zgl+7rATr/pDQkw6DPCNBS1+Y6fy7G" +
            "stZALQXwEDN/qhQI9kWkHijT8ns+i1vGg00Mk/6J75arLhqcodWsdeG/M/moWgqQAnlZAGVtJI1O" +
            "geF5fsPpXu4kctOfuZlGjVZXQNW34aOzm8r8S0eVZitPlbhcPiR4gT/aSMz/wd8lZlzZYsje/Jr8" +
            "u/YtlwjjreZrGRmG8KMOzukV3lLmMppXFMvl4bxv6YFEmIuTsOhbLTwFgh7KYNjodLj/LsqRVfwz" +
            "31PgWQFTEPICV7GCvgVlPRxnofqKSjgTWI4mxDhBpVcATvaoBl1L/6WLbFvBsoAUBItWwctO2xal" +
            "KxF5szhGm8lccoc5MZr8kfE0uxMgsxz4er68iCID+rsCAQM="

    // Unknown/legacy values fall back to auto, so profiles saved before
    // cdn-auto existed (auto/cdn/direct) keep parsing unchanged.
    fun mode(raw: String): String = when (raw.trim()) {
        MODE_CDN_AUTO -> MODE_CDN_AUTO
        MODE_CDN -> MODE_CDN
        MODE_DIRECT -> MODE_DIRECT
        else -> MODE_AUTO
    }

    /**
     * Manual CDN mode is the only mode that needs user input: at least one
     * valid CDN IP or SNI hostname. Every other mode is always valid
     * (cdn-auto uses the built-in edges and ignores the manual fields).
     */
    fun isValid(rawMode: String, cdnIps: String, cdnSni: String): Boolean =
        mode(rawMode) != MODE_CDN ||
            ipCandidates(cdnIps).isNotEmpty() ||
            sniCandidates(cdnSni).isNotEmpty()

    fun isValid(profile: PsiphonProfile): Boolean =
        isValid(profile.mode, profile.cdnIps, profile.cdnSni)

    @OptIn(ExperimentalEncodingApi::class)
    fun build(profile: PsiphonProfile, dataDirPath: String, socksPort: Int, httpPort: Int): String {
        val region = profile.country.trim().uppercase()
        val config = buildJsonObject {
            put("PropagationChannelId", PROPAGATION_CHANNEL_ID)
            put("SponsorId", SPONSOR_ID)
            put("ClientVersion", "1")
            put("DataRootDirectory", dataDirPath)
            put("LocalSocksProxyPort", socksPort)
            put("LocalHttpProxyPort", httpPort)
            put("EmitDiagnosticNotices", true)
            put("EmitDiagnosticNetworkParameters", true)

            if (region.isNotEmpty()) put("EgressRegion", region)

            putJsonArray("RemoteServerListURLs") {
                addJsonObject {
                    put("URL", Base64.encode(SERVER_LIST_URL.encodeToByteArray()))
                }
            }
            put("RemoteServerListSignaturePublicKey", SERVER_LIST_SIGNATURE_KEY)

            put("InproxyTunnelProtocolPreferProbability", 0.0)
            put("InproxyTunnelProtocolSelectionProbability", 0.0)

            // TunnelPoolSize is the pool of simultaneous tunnel
            // establishments: more workers race more servers/protocols at
            // once, so a working tunnel is usually found (and tested)
            // faster, at the cost of more dials, battery and data. Applied
            // in every mode -- establishment racing helps auto/direct just
            // as much as the CDN modes.
            put("TunnelPoolSize", snapWorkers(profile.workers))

            when (mode(profile.mode)) {
                MODE_CDN_AUTO -> {
                    // CDN protocols only, fronted through the built-in
                    // edges/scan; any manual IP/SNI left on the profile is
                    // ignored. Limiting to the CDN family (as Shir o
                    // Khorshid's cdn_fronting mode does) keeps establishment
                    // fast: racing every direct/unfronted protocol too made
                    // the core burn dial timeouts on blocked paths before
                    // the CDN tunnels won. Tactics off for the same reason
                    // (no tactics round-trip delaying establishment), and
                    // aggressive establishment races servers in parallel.
                    putCdnFronting(profile, includeUserFields = false)
                    putJsonArray("LimitTunnelProtocols") { CDN_PROTOCOLS.forEach { add(it) } }
                    put("DisableTactics", true)
                    put("AggressiveEstablishment", true)
                }
                MODE_CDN -> {
                    // CDN protocols only, fronted via the user's own
                    // SNI/IP (required; see isValid).
                    putCdnFronting(profile, includeUserFields = true)
                    putJsonArray("LimitTunnelProtocols") { CDN_PROTOCOLS.forEach { add(it) } }
                    put("DisableTactics", true)
                    put("AggressiveEstablishment", true)
                }
                MODE_DIRECT -> {
                    putJsonArray("LimitTunnelProtocols") { NON_INPROXY_PROTOCOLS.forEach { add(it) } }
                    put("DisableTactics", true)
                }
                // Auto: Psiphon picks the protocol, no forced CDN fronting.
                else -> putJsonArray("LimitTunnelProtocols") { NON_INPROXY_PROTOCOLS.forEach { add(it) } }
            }
        }
        return config.toString()
    }

    fun withUpstreamProxy(configJson: String, socksPort: Int): String {
        val root = Json.parseToJsonElement(configJson).jsonObject
        val filtered = (root["LimitTunnelProtocols"] as? JsonArray)
            ?.mapNotNull { it.jsonPrimitive.contentOrNull }
            ?.filterNot { it.contains("QUIC") }
            .orEmpty()
        return buildJsonObject {
            root.forEach { (k, v) -> if (k != "LimitTunnelProtocols") put(k, v) }
            put("UpstreamProxyURL", "socks5://127.0.0.1:$socksPort")
            if (filtered.isNotEmpty()) putJsonArray("LimitTunnelProtocols") { filtered.forEach { add(it) } }
        }.toString()
    }

    fun protocolsLostToUpstreamProxy(profile: PsiphonProfile): List<String> =
        when (mode(profile.mode)) {
            MODE_CDN, MODE_CDN_AUTO -> CDN_PROTOCOLS
            else -> NON_INPROXY_PROTOCOLS
        }.filter { it.contains("QUIC") }

    // CDN fronting, modelled on Shir o Khorshid (GPL-3.0,
    // shirokhorshid/shirokhorshid-android TunnelManager.putCdnFrontingConfig):
    // every fronted-meek dial is rewritten to a CDN edge that is hard to
    // block (Fastly via pypi.org, plus built-in Akamai edge IPs) with a safe
    // SNI, and the core scans CDN candidates using its built-in spec.
    // cdn-auto uses only those built-in edges/scan (includeUserFields=false,
    // manual fields ignored); manual cdn mode layers the user's required
    // IPs/SNI on top.
    private val CDN_EDGE_IPS = listOf(
        "23.215.0.206", "23.215.0.203", "23.212.250.91", "23.212.250.78",
        "23.12.147.13", "23.12.147.29", "23.73.207.8", "23.73.207.15",
        "92.123.102.43",
    )

    private val FASTLY_VERIFY_NAMES = listOf(
        "www.python.org", "pypi.org", "fastly.com", "www.fastly.com",
        "developer.fastly.com", "githubassets.com", "github.com",
        "github.io", "githubusercontent.com",
    )

    private val AKAMAI_VERIFY_NAMES = listOf(
        "a248.e.akamai.net", "a.akamaized.net", "a.akamaized-staging.net",
        "a.akamaihd.net", "a.akamaihd-staging.net", "www.akamai.com",
    )

    private fun JsonObjectBuilder.putCdnFronting(profile: PsiphonProfile, includeUserFields: Boolean) {
        val addresses = if (includeUserFields) ipCandidates(profile.cdnIps) else emptyList()
        val serverNames = if (includeUserFields) sniCandidates(profile.cdnSni) else emptyList()
        val edgeSni = serverNames.firstOrNull()

        // Built-in CDN scan always on; a custom spec is added only when
        // the user supplied candidate IPs (manual cdn mode).
        put("FrontedMeekCDNScanUseBuiltInSpec", true)
        if (addresses.isNotEmpty()) {
            put("FrontedMeekCDNScanSpec", buildJsonObject {
                putJsonArray("IPCandidates") { addresses.forEach { add(it) } }
                if (serverNames.isNotEmpty()) putJsonArray("SNIServerNames") { serverNames.forEach { add(it) } }
            })
        }

        put("FrontedMeekDialOverridesProbability", 1.0)
        putJsonArray("FrontedMeekDialOverrides") {
            // Fastly fronting through pypi.org.
            addJsonObject {
                put("OverrideID", "fastly-provider")
                putJsonArray("MatchFrontingProviderIDRegexes") { add("(?i)fastly") }
                putJsonArray("DialAddresses") { add("pypi.org") }
                put("SNIServerName", "pypi.org")
                putJsonArray("VerifyServerNames") { FASTLY_VERIFY_NAMES.forEach { add(it) } }
                putJsonArray("ALPNProtocols") { add("h2"); add("http/1.1") }
                put("TLSProfile", "Chrome-83")
            }
            addJsonObject {
                put("OverrideID", "fastly-address")
                putJsonArray("MatchDialAddressRegexes") { add("(?i)(fastly|pypi|python|github)") }
                putJsonArray("DialAddresses") { add("pypi.org") }
                put("SNIServerName", "pypi.org")
                putJsonArray("VerifyServerNames") { FASTLY_VERIFY_NAMES.forEach { add(it) } }
                putJsonArray("ALPNProtocols") { add("h2"); add("http/1.1") }
                put("TLSProfile", "Chrome-83")
            }
            // Built-in Akamai edges, then any user-supplied edge IPs.
            (CDN_EDGE_IPS + addresses.filter { it.contains('.') && '/' !in it }).distinct()
                .forEachIndexed { index, ip ->
                    addJsonObject {
                        put("OverrideID", "edge-$index")
                        putJsonArray("MatchDialAddressRegexes") { add(".*") }
                        putJsonArray("DialAddresses") { add(ip) }
                        put("SNIServerName", edgeSni ?: ip)
                        putJsonArray("VerifyServerNames") {
                            (listOfNotNull(edgeSni) + ip + AKAMAI_VERIFY_NAMES).distinct()
                                .forEach { add(it) }
                        }
                        putJsonArray("ALPNProtocols") { add("http/1.1") }
                        put("TLSProfile", "Chrome-83")
                    }
                }
        }
    }

    private val SEPARATORS = charArrayOf(' ', '\t', '\n', '\r', ',', ';')

    fun ipCandidates(raw: String): List<String> = raw.split(*SEPARATORS)
        .map { it.trim() }.filter { it.isNotEmpty() && (isIpv4(it) || isIpv4Cidr(it)) }.distinct()

    fun sniCandidates(raw: String): List<String> = raw.split(*SEPARATORS)
        .map { normalizeHostname(it) }.filter { it.isNotEmpty() }.distinct()

    private fun isIpv4(value: String): Boolean {
        val parts = value.split('.')
        if (parts.size != 4) return false
        return parts.all { p -> p.isNotEmpty() && p.length <= 3 && p.all { it.isDigit() } && (p.toIntOrNull() ?: 256) <= 255 }
    }

    private fun isIpv4Cidr(value: String): Boolean {
        val parts = value.split('/')
        if (parts.size != 2) return false
        return isIpv4(parts[0]) && parts[1].isNotEmpty() && parts[1].all { it.isDigit() } && (parts[1].toIntOrNull() ?: 33) <= 32
    }

    private fun normalizeHostname(raw: String): String {
        var v = raw.trim().lowercase()
        for (prefix in listOf("https://", "http://")) v = v.removePrefix(prefix)
        v = v.substringBefore('/').trim('.')
        if (v.isEmpty() || !v.contains('.')) return ""
        if (v.any { it.code > 127 || !(it.isLetterOrDigit() || it == '.' || it == '-') }) return ""
        return v
    }
}
