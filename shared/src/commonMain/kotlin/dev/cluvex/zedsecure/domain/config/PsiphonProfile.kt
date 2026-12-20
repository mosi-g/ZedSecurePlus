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

    /** Mahsa-style scanner provider: akamai (default), fastly, bunny, cloudflare or custom. */
    val cdnProvider: String = PsiphonConfigBuilder.CDN_AKAMAI,

    /** Verify the CDN edge certificate chain while scanning. */
    val cdnCheckCertificate: Boolean = true,

    /** Cap parallel establishment workers and buffer/CPU thread use. */
    val lowPower: Boolean = true,

    /** MahsaNG-style aggressive establishment: faster, but hungrier. */
    val aggressive: Boolean = false,
)

object PsiphonConfigBuilder {
    const val MODE_AUTO = "auto"
    const val MODE_CDN = "cdn"
    const val MODE_DIRECT = "direct"

    val MODES = listOf(MODE_AUTO, MODE_CDN, MODE_DIRECT)

    const val CDN_AKAMAI = "akamai"
    const val CDN_FASTLY = "fastly"
    const val CDN_BUNNY = "bunny"
    const val CDN_CLOUDFLARE = "cloudflare"
    const val CDN_CUSTOM = "custom"

    val CDN_PROVIDERS = listOf(CDN_AKAMAI, CDN_FASTLY, CDN_BUNNY, CDN_CLOUDFLARE, CDN_CUSTOM)

    fun cdnProvider(raw: String): String =
        raw.trim().lowercase().takeIf { it in CDN_PROVIDERS } ?: CDN_AKAMAI

    /** Probing SNI used when the profile does not carry one yet. */
    fun defaultProbeSni(provider: String): String = "www.python.org"

    /**
     * Hostnames the edge certificate is expected to cover. Akamai edges serve
     * the generic a248.e.akamai.net certificate regardless of the probing SNI,
     * so that name — not the SNI — is what a match is checked against, and it
     * is also handed to the core as a verify name.
     */
    fun cdnVerifyHostnames(provider: String): List<String> = when (cdnProvider(provider)) {
        CDN_AKAMAI -> listOf("a248.e.akamai.net")
        CDN_FASTLY -> listOf("fastly.net", "*.fastly.net")
        CDN_BUNNY -> listOf("b-cdn.net", "*.b-cdn.net", "bunnycdn.com")
        CDN_CLOUDFLARE -> listOf("cloudflare.com", "*.cloudflare.com")
        else -> emptyList()
    }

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

    fun mode(raw: String): String = when (raw.trim()) {
        MODE_CDN -> MODE_CDN
        MODE_DIRECT -> MODE_DIRECT
        else -> MODE_AUTO
    }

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
            // Network parameter notices are verbose and not needed for the
            // in-app log; skipping them trims core -> UI chatter.
            put("EmitDiagnosticNetworkParameters", false)
            put("TunnelPoolSize", 1)
            if (profile.aggressive) {
                put("AggressiveEstablishment", true)
            } else if (profile.lowPower) {
                // Core defaults to 10 parallel connection workers with no cap
                // on intensive protocols. Six workers (also as a tactics cap),
                // at most two intensive attempts at once, and the core's own
                // small-buffer / few-thread switches cut establishment CPU and
                // radio wakeups without serialising reconnects.
                put("ConnectionWorkerPoolSize", 6)
                put("ConnectionWorkerPoolMaxSize", 6)
                put("LimitIntensiveConnectionWorkers", 2)
                put("StaggerConnectionWorkersMilliseconds", 150)
                put("LimitMeekBufferSizes", true)
                put("LimitCPUThreads", true)
                put("LimitRelayBufferSizes", true)
            }

            if (region.isNotEmpty()) put("EgressRegion", region)

            putJsonArray("RemoteServerListURLs") {
                addJsonObject {
                    put("URL", Base64.encode(SERVER_LIST_URL.encodeToByteArray()))
                }
            }
            put("RemoteServerListSignaturePublicKey", SERVER_LIST_SIGNATURE_KEY)

            put("InproxyTunnelProtocolPreferProbability", 0.0)
            put("InproxyTunnelProtocolSelectionProbability", 0.0)

            putCdnFronting(profile)

            when (mode(profile.mode)) {
                MODE_CDN -> {
                    putJsonArray("LimitTunnelProtocols") { CDN_PROTOCOLS.forEach { add(it) } }
                    put("DisableTactics", true)
                }
                MODE_DIRECT -> {
                    putJsonArray("LimitTunnelProtocols") { NON_INPROXY_PROTOCOLS.forEach { add(it) } }
                    put("DisableTactics", true)
                }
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
            MODE_CDN -> CDN_PROTOCOLS
            else -> NON_INPROXY_PROTOCOLS
        }.filter { it.contains("QUIC") }

    private fun JsonObjectBuilder.putCdnFronting(profile: PsiphonProfile) {
        // The in-app scanner stores its top 16 winners fastest-first. The
        // core tries, in order: cached working candidates, these user scan
        // candidates (each IP with the SNI and again with SNI omitted), the
        // dial override below, and finally its built-in CDN corpus.
        val addresses = ipCandidates(profile.cdnIps).take(16)
        val serverNames = sniCandidates(profile.cdnSni)
            .ifEmpty { listOf(defaultProbeSni(profile.cdnProvider)) }
        if (addresses.isNotEmpty()) {
            put("FrontedMeekCDNScanSpec", buildJsonObject {
                putJsonArray("IPCandidates") { addresses.forEach { add(it) } }
                if (serverNames.isNotEmpty()) putJsonArray("SNIServerNames") { serverNames.forEach { add(it) } }
            })
        }
        // MahsaNG's "add built-in configs" stays on even when scanned IPs are
        // present, so the core still has its built-in Akamai/Fastly/Bunny/
        // Cloudflare candidate corpus to fall back to after the user's IPs.
        put("FrontedMeekCDNScanUseBuiltInSpec", true)
        val dialAddresses = addresses.ifEmpty { serverNames }
        if (dialAddresses.isEmpty() || serverNames.isEmpty()) return
        putJsonArray("FrontedMeekDialOverrides") {
            addJsonObject {
                put("OverrideID", "user")
                putJsonArray("MatchDialAddressRegexes") { add(".*") }
                putJsonArray("DialAddresses") { dialAddresses.forEach { add(it) } }
                put("SNIServerName", serverNames.first())
                putJsonArray("VerifyServerNames") {
                    (cdnVerifyHostnames(profile.cdnProvider) + serverNames)
                        .distinct().forEach { add(it) }
                }
                // MahsaNG runs with "skip cert verification" on: an Akamai
                // edge answering for SNI www.python.org presents a generic
                // Akamai certificate that does not cover that SNI (or
                // a248.e.akamai.net), so verifying against those names
                // rejects working edges and CDN fronting never connects.
                // The meek Host header and the SSH handshake inside still
                // authenticate the Psiphon server.
                put("SkipCertVerify", true)
                putJsonArray("ALPNProtocols") { add("http/1.1") }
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
