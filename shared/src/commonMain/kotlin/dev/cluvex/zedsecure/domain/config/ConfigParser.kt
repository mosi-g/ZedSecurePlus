package dev.cluvex.zedsecure.domain.config

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi

class ConfigParseException(
    message: String,

    val reason: Reason? = null,
) : Exception(message) {
    enum class Reason {
        UnsupportedSsCipher,

        MissingSsCipher,

        UnsupportedSsPlugin,
    }
}

object ConfigParser {
    private val json = Json { ignoreUnknownKeys = true; isLenient = true }

    private val UNSUPPORTED_SS_METHODS = setOf("none", "plain")

    fun parse(link: String): ServerConfig {
        val parsed = parseScheme(link)
        return if (parsed.runOnSingBox && (!parsed.protocol.sharedWithSingBox || parsed.isWarp)) parsed.copy(runOnSingBox = false) else parsed
    }

    private fun wantsSingBox(value: String?): Boolean =
        value?.trim()?.lowercase()?.let { it == "singbox" || it == "sing-box" } == true

    private fun parseScheme(link: String): ServerConfig {
        val trimmed = link.trim()
        val scheme = trimmed.substringBefore("://", "").lowercase()
        return when (val protocol = Protocol.fromScheme(scheme)) {
            Protocol.VLESS -> parseVless(trimmed)
            Protocol.VMESS -> parseVmess(trimmed)
            Protocol.TROJAN -> parseTrojan(trimmed)
            Protocol.SHADOWSOCKS -> parseShadowsocks(trimmed)
            Protocol.SOCKS, Protocol.HTTP -> parseUserPass(trimmed, protocol, scheme)
            Protocol.HYSTERIA -> parseHysteria(trimmed)
            Protocol.WIREGUARD, Protocol.AMNEZIAWG -> parseWireguard(trimmed, protocol)
            Protocol.MASQUE -> parseMasque(trimmed)
            null -> throw ConfigParseException("Unsupported or invalid link scheme")
        }
    }

    fun isSupportedLink(link: String): Boolean {
        val scheme = link.trim().substringBefore("://", "").lowercase()
        return Protocol.fromScheme(scheme) != null || SingBoxLinks.handles(link) || AetherLink.handles(link) ||
            DnsTunnelLink.handles(link)
    }

    private fun parseVless(link: String): ServerConfig {
        val p = parseLink(link.removePrefix("vless://"))
        if (p.userInfo.isBlank() || p.host.isBlank()) throw ConfigParseException("Invalid vless link")
        val q = p.query
        val flow = q["flow"].orEmpty()
        return ServerConfig(
            protocol = Protocol.VLESS,
            remark = p.fragment,
            address = p.host,
            port = p.port ?: 443,
            userId = p.userInfo,
            encryption = q["encryption"] ?: "none",
            flow = flow.ifEmpty { null },
            transport = transportFrom(q),

            pinnedCertSha256 = q["pcs"]?.takeIf { it.isNotBlank() },
            tls = securityFrom(q, defaultSecurity = q["security"] ?: ""),
            runOnSingBox = wantsSingBox(q["core"]),
        )
    }

    private fun parseVmess(link: String): ServerConfig {
        val payload = link.removePrefix("vmess://")

        if (payload.contains('@') || (payload.contains('?') && payload.contains('&'))) {
            return parseVmessStd(payload)
        }
        val fragment = payload.substringAfter('#', "")
        val obj = runCatching {
            json.parseToJsonElement(decodeBase64Utf8(payload.substringBefore('#'))) as JsonObject
        }.getOrElse { throw ConfigParseException("Invalid vmess payload") }

        fun str(key: String): String? = obj[key]?.jsonPrimitive?.contentOrNull()
        val net = str("net")?.substringBefore('#')?.trim()?.takeUnless { it.isEmpty() || it.equals("none", ignoreCase = true) } ?: "tcp"
        val type = str("type")
        val host = str("host")
        val path = str("path")
        val tls = str("tls").orEmpty()
        val scy = str("scy").orEmpty()
        val isGrpc = net == "grpc"
        val isKcp = net == "kcp" || net == "mkcp"

        return ServerConfig(
            protocol = Protocol.VMESS,
            remark = str("ps")?.takeIf { it.isNotBlank() } ?: decodeRemark(fragment),
            address = str("add").orEmpty(),
            port = str("port")?.toIntOrNull() ?: 443,
            userId = str("id").orEmpty(),
            alterId = str("aid")?.toIntOrNull() ?: 0,
            encryption = "",
            vmessSecurity = scy.ifEmpty { "auto" },

            transport = TransportConfig(
                network = net,
                headerType = if (isGrpc || net == "xhttp") null else type,
                host = if (isGrpc) null else host,
                path = if (isGrpc || isKcp) null else path,
                seed = if (isKcp) path else null,
                serviceName = if (isGrpc) path else null,
                authority = if (isGrpc) host else str("authority"),
                mode = if (isGrpc) type else str("mode"),
                xhttpExtra = str("extra")?.takeIf { it.isNotBlank() },
                finalMask = str("fm")?.takeIf { it.isNotBlank() },
            ),
            tls = SecurityConfig(
                security = tls,
                sni = str("sni"),
                fingerprint = str("fp"),
                alpn = str("alpn"),
                cipherSuites = str("cs")?.takeIf { it.isNotBlank() },
                publicKey = str("pbk")?.takeIf { it.isNotBlank() },
                shortId = str("sid")?.takeIf { it.isNotBlank() },
                spiderX = str("spx")?.takeIf { it.isNotBlank() },
                mldsa65Verify = str("pqv")?.takeIf { it.isNotBlank() },
                echConfigList = str("ech")?.takeIf { it.isNotBlank() },
                verifyPeerCertByName = str("vcn")?.takeIf { it.isNotBlank() },
                allowInsecure = str("allowInsecure") == "1" || str("allowInsecure")?.lowercase() == "true",
            ),
            pinnedCertSha256 = str("pcs")?.takeIf { it.isNotBlank() },
            runOnSingBox = wantsSingBox(str("core")),
        )
    }

    private fun parseVmessStd(payload: String): ServerConfig {
        val p = parseLink(payload)
        if (p.userInfo.isBlank() || p.host.isBlank()) throw ConfigParseException("Invalid vmess link")
        val q = p.query
        return ServerConfig(
            protocol = Protocol.VMESS,
            remark = p.fragment,
            address = p.host,
            port = p.port ?: 443,
            userId = p.userInfo,
            alterId = q["aid"]?.toIntOrNull() ?: 0,
            encryption = "",
            vmessSecurity = (q["encryption"] ?: q["scy"])?.takeIf { it.isNotBlank() } ?: "auto",
            transport = transportFrom(q),

            pinnedCertSha256 = q["pcs"]?.takeIf { it.isNotBlank() },
            tls = securityFrom(q, defaultSecurity = q["security"].orEmpty()),
            runOnSingBox = wantsSingBox(q["core"]),
        )
    }

    private fun parseTrojan(link: String): ServerConfig {
        val p = parseLink(link.removePrefix("trojan://"))
        if (p.userInfo.isBlank() || p.host.isBlank()) throw ConfigParseException("Invalid trojan link")
        val q = p.query

        return ServerConfig(
            protocol = Protocol.TROJAN,
            remark = p.fragment,
            address = p.host,
            port = p.port ?: 443,
            userId = p.userInfo,
            flow = null,
            transport = transportFrom(q),

            pinnedCertSha256 = q["pcs"]?.takeIf { it.isNotBlank() },
            tls = securityFrom(q, defaultSecurity = q["security"] ?: "tls"),
            runOnSingBox = wantsSingBox(q["core"]),
        )
    }

    private fun parseShadowsocks(link: String): ServerConfig {
        var body = link.removePrefix("ss://")
        val fragment = body.substringAfter('#', "").let { decodeRemark(it) }
        body = body.substringBefore('#')

        var method = ""
        var password = ""
        val p: LinkParts
        if (body.contains('@')) {
            p = parseLink(body)
            val decoded = runCatching { decodeBase64Utf8(p.userInfo) }.getOrDefault(p.userInfo)
            if (decoded.contains(':')) {
                method = decoded.substringBefore(':')

                password = decoded.substringAfter(':')
            }
        } else {
            val decoded = decodeBase64Utf8(body.substringBefore('?'))
            p = parseLink(decoded + body.substringAfter('?', "").let { if (it.isEmpty()) "" else "?$it" })

            val creds = decoded.substringBeforeLast('@')
            if (creds.contains(':')) {
                method = creds.substringBefore(':')
                password = creds.substringAfter(':')
            }
        }
        if (p.host.isBlank()) throw ConfigParseException("Invalid shadowsocks link")

        val normalisedMethod = method.trim().lowercase()
        if (normalisedMethod.isBlank()) {
            throw ConfigParseException(
                "Shadowsocks link carries no cipher",
                ConfigParseException.Reason.MissingSsCipher,
            )
        }
        if (normalisedMethod in UNSUPPORTED_SS_METHODS) {
            throw ConfigParseException(
                "Unsupported Shadowsocks cipher: $method",
                ConfigParseException.Reason.UnsupportedSsCipher,
            )
        }

        val q = p.query
        val plugin = q["plugin"]?.takeIf { it.isNotBlank() }
        val mapped = plugin?.let { sip003Transport(it) }
        return ServerConfig(
            protocol = Protocol.SHADOWSOCKS,
            remark = fragment,
            address = p.host,
            port = p.port ?: 443,
            userId = password,
            shadowsocksMethod = method,
            transport = mapped?.transport ?: transportFrom(q),

            pinnedCertSha256 = q["pcs"]?.takeIf { it.isNotBlank() },
            tls = securityFrom(q, defaultSecurity = q["security"] ?: if (mapped?.tls == true) "tls" else ""),
            runOnSingBox = wantsSingBox(q["core"]),
        )
    }

    private data class PluginTransport(val transport: TransportConfig, val tls: Boolean)

    private fun sip003Transport(plugin: String): PluginTransport {
        val segments = plugin.split(';').map { it.trim() }.filter { it.isNotEmpty() }
        val name = segments.firstOrNull()?.lowercase().orEmpty()
        val opts = HashMap<String, String>()
        val flags = HashSet<String>()
        segments.drop(1).forEach { seg ->
            val i = seg.indexOf('=')
            if (i >= 0) opts[seg.substring(0, i).lowercase()] = seg.substring(i + 1) else flags += seg.lowercase()
        }

        fun unsupported(what: String): Nothing = throw ConfigParseException(
            "Unsupported Shadowsocks plugin: $what",
            ConfigParseException.Reason.UnsupportedSsPlugin,
        )

        return when (name) {
            "obfs-local", "simple-obfs", "obfs" -> when (opts["obfs"]?.lowercase()) {
                "http" -> PluginTransport(
                    TransportConfig(
                        network = "tcp",
                        headerType = "http",
                        host = opts["obfs-host"]?.takeIf { it.isNotBlank() },

                        path = (opts["obfs-uri"] ?: opts["path"])?.takeIf { it.isNotBlank() } ?: "/",
                    ),
                    tls = false,
                )

                "tls" -> unsupported("obfs=tls")
                else -> unsupported(plugin)
            }

            "v2ray-plugin" -> {
                val mode = opts["mode"]?.lowercase() ?: "websocket"
                if (mode != "websocket" && mode != "ws") unsupported("v2ray-plugin mode=$mode")
                PluginTransport(
                    TransportConfig(
                        network = "ws",
                        host = opts["host"]?.takeIf { it.isNotBlank() },
                        path = opts["path"]?.takeIf { it.isNotBlank() } ?: "/",
                    ),
                    tls = flags.contains("tls"),
                )
            }

            "shadow-tls", "restls" -> unsupported(name)
            else -> unsupported(plugin)
        }
    }

    private fun parseUserPass(link: String, protocol: Protocol, scheme: String): ServerConfig {
        val body = link.substringAfter("://")
        if (protocol == Protocol.HTTP && hasPath(body)) {
            throw ConfigParseException("A web address, not an HTTP proxy")
        }
        val p = parseLink(body)
        if (p.host.isBlank()) throw ConfigParseException("Invalid ${protocol.id} link")

        var user = ""
        var pass = ""
        if (p.userInfo.isNotBlank()) {
            val raw = p.userInfo
            if (raw.contains(':')) {
                user = raw.substringBefore(':')
                pass = raw.substringAfter(':')
            } else {
                val decoded = runCatching { decodeBase64Utf8(raw) }.getOrNull()
                if (decoded != null && decoded.contains(':')) {
                    user = decoded.substringBefore(':')
                    pass = decoded.substringAfter(':')
                } else {
                    user = raw
                }
            }
        }
        return ServerConfig(
            protocol = protocol,
            remark = p.fragment,
            address = p.host,
            port = p.port ?: if (protocol == Protocol.HTTP) 80 else 1080,
            userId = pass,
            username = user,
            transport = transportFrom(p.query).copy(
                headers = p.query["headers"]?.takeIf { protocol == Protocol.HTTP && it.isNotBlank() },
            ),

            pinnedCertSha256 = p.query["pcs"]?.takeIf { it.isNotBlank() },
            tls = securityFrom(p.query, defaultSecurity = p.query["security"] ?: if (scheme == "https") "tls" else ""),
            runOnSingBox = wantsSingBox(p.query["core"]),
        )
    }

    private fun parseHysteria(link: String): ServerConfig {
        val body = link.substringAfter("://")
        val p = parseLink(body)
        if (p.host.isBlank()) throw ConfigParseException("Invalid hysteria link")
        val portSpec = rawPortSpec(body)
        val multiPort = portSpec?.takeIf { spec -> spec.any { it == '-' || it == ',' } }
        val firstPort = multiPort?.split(',', '-')?.firstNotNullOfOrNull { it.trim().toIntOrNull() }
        return ServerConfig(
            protocol = Protocol.HYSTERIA,
            remark = p.fragment,
            address = p.host,
            port = p.port ?: firstPort ?: 443,
            userId = p.userInfo,
            secretKey = p.userInfo,
            tls = securityFrom(p.query, defaultSecurity = "tls"),
            transport = TransportConfig(finalMask = p.query["fm"]?.takeIf { it.isNotBlank() }),
            runOnSingBox = wantsSingBox(p.query["core"]),

            obfsPassword = p.query["obfs-password"]?.takeIf { it.isNotBlank() },
            portHopping = p.query["mport"]?.takeIf { it.isNotBlank() } ?: multiPort,
            hopInterval = (p.query["hopInterval"] ?: p.query["hop_interval"] ?: p.query["mportHopInt"])
                ?.trim()?.removeSuffix("s")?.takeIf { it.isNotBlank() },
            pinnedCertSha256 = p.query["pinSHA256"]?.takeIf { it.isNotBlank() },
            bandwidthUp = p.query["upmbps"]?.takeIf { it.isNotBlank() },
            bandwidthDown = p.query["downmbps"]?.takeIf { it.isNotBlank() },
        )
    }

    private fun rawPortSpec(body: String): String? {
        val authority = body.substringBefore('#').substringBefore('?').substringBefore('/').substringAfterLast('@')
        val spec = if (authority.startsWith("[")) authority.substringAfter("]:", "") else authority.substringAfter(':', "")
        return spec.trim().takeIf { it.isNotEmpty() }
    }

    private fun parseMasque(link: String): ServerConfig {
        val p = parseLink(link.substringAfter("://"))
        if (p.host.isBlank()) throw ConfigParseException("Invalid masque link")
        val q = p.query
        val user = if (p.userInfo.contains(':')) p.userInfo.substringBefore(':') else p.userInfo
        val pass = if (p.userInfo.contains(':')) p.userInfo.substringAfter(':') else ""
        fun list(key: String) = q[key]?.split(",")?.map { it.trim() }?.filter { it.isNotEmpty() }.orEmpty()
        return ServerConfig(
            protocol = Protocol.MASQUE,
            remark = p.fragment,
            address = p.host,
            port = p.port ?: 443,
            username = user,
            userId = pass,
            secretKey = q["privatekey"]?.trim().orEmpty(),
            peerPublicKey = q["publickey"]?.trim().orEmpty(),
            localAddresses = list("address"),
            dnsServers = list("dns"),
            pinnedCertSha256 = q["pcs"]?.takeIf { it.isNotBlank() },
            transport = TransportConfig(
                network = "masque",
                host = q["host"]?.takeIf { it.isNotBlank() },
                path = q["path"]?.takeIf { it.isNotBlank() },
                headers = q["headers"]?.takeIf { it.isNotBlank() },
                xhttpExtra = q["extra"]?.takeIf { it.isNotBlank() },
                finalMask = q["fm"]?.takeIf { it.isNotBlank() },
            ),
            tls = securityFrom(q, defaultSecurity = "tls"),
        )
    }

    private fun parseWireguard(link: String, protocol: Protocol = Protocol.WIREGUARD): ServerConfig {
        val p = parseLink(link.substringAfter("://"))
        if (p.host.isBlank()) throw ConfigParseException("Invalid wireguard link")
        val param = { names: List<String> ->
            names.firstNotNullOfOrNull { name ->
                p.query.entries.firstOrNull { linkKey(it.key) == name }?.value?.trim()?.takeIf { it.isNotEmpty() }
            }
        }
        val addresses = param(listOf("address", "ip", "localaddress", "addresses"))
            ?.split(",")
            ?.map { it.trim() }
            ?.filter { it.isNotEmpty() }
            .orEmpty()
        val awg = AwgConfig.from(p.query)
        return ServerConfig(

            protocol = if (protocol == Protocol.AMNEZIAWG || !awg.isEmpty) Protocol.AMNEZIAWG else Protocol.WIREGUARD,
            remark = p.fragment,
            address = p.host,
            port = p.port ?: 51820,
            secretKey = p.userInfo.ifBlank { param(listOf("privatekey", "secretkey", "key")).orEmpty() },
            peerPublicKey = param(listOf("publickey", "pbk", "peerpublickey", "serverpublickey")).orEmpty(),
            preSharedKey = param(listOf("presharedkey", "psk")),
            localAddresses = addresses,
            reserved = param(listOf("reserved")),
            wireguardMtu = param(listOf("mtu"))?.toIntOrNull(),
            wireguardKeepalive = keepaliveSeconds(
                param(listOf("keepalive", "persistentkeepalive", "persistentkeepaliveinterval")),
            ),
            allowedIps = param(listOf("allowedips"))
                ?.split(",")?.map { it.trim() }?.filter { it.isNotEmpty() }.orEmpty(),
            dnsServers = param(listOf("dns"))?.split(",")?.map { it.trim() }?.filter { it.isNotEmpty() }.orEmpty(),
            awg = awg,
            transport = TransportConfig(finalMask = p.query["fm"]?.takeIf { it.isNotBlank() }),
            runOnSingBox = wantsSingBox(p.query["core"]),
        )
    }

    fun parseWireguardConf(text: String, remark: String = ""): ServerConfig {
        var section = ""
        var peers = 0
        val iface = LinkedHashMap<String, String>()
        val peer = LinkedHashMap<String, String>()
        text.lineSequence().forEach { rawLine ->
            val line = rawLine.substringBefore('#').substringBefore(';').trim()
            when {
                line.isEmpty() -> Unit
                line.startsWith("[") && line.endsWith("]") -> {
                    section = line.trim('[', ']').lowercase()
                    if (section == "peer") peers++
                }
                else -> {
                    val k = line.substringBefore('=', "").trim().lowercase()
                    val v = line.substringAfter('=', "").trim()
                    if (k.isNotEmpty() && v.isNotEmpty() && !(section == "peer" && peers > 1)) {
                        val target = if (section == "peer") peer else iface
                        val previous = target[k]
                        target[k] = if (previous != null && k in REPEATABLE_WG_KEYS) "$previous, $v" else v
                    }
                }
            }
        }
        val endpoint = peer["endpoint"].orEmpty()
        if (endpoint.isBlank()) throw ConfigParseException("Config has no [Peer] Endpoint")

        val host: String
        val portText: String
        if (endpoint.startsWith("[")) {
            host = endpoint.substringAfter('[').substringBefore(']')
            portText = endpoint.substringAfterLast(':', "")
        } else {
            host = endpoint.substringBeforeLast(':', endpoint)
            portText = endpoint.substringAfterLast(':', "")
        }
        if (host.isBlank()) throw ConfigParseException("Config has an invalid Endpoint")

        val awg = AwgConfig.from(iface + peer)
        return ServerConfig(
            protocol = if (awg.isEmpty) Protocol.WIREGUARD else Protocol.AMNEZIAWG,
            remark = remark.ifBlank { wireguardConfName(text) }.ifBlank { host },
            address = host,
            port = portText.toIntOrNull() ?: 51820,
            secretKey = iface["privatekey"].orEmpty(),
            peerPublicKey = peer["publickey"].orEmpty(),
            preSharedKey = peer["presharedkey"]?.takeIf { it.isNotBlank() },
            localAddresses = iface["address"]?.split(",")?.map { it.trim() }?.filter { it.isNotEmpty() }.orEmpty(),
            dnsServers = iface["dns"]?.split(",")?.map { it.trim() }?.filter { it.isNotEmpty() }.orEmpty(),
            wireguardMtu = iface["mtu"]?.toIntOrNull(),
            wireguardKeepalive = keepaliveSeconds(peer["persistentkeepalive"]),
            allowedIps = peer["allowedips"]?.split(",")?.map { it.trim() }?.filter { it.isNotEmpty() }.orEmpty(),
            awg = awg,
        )
    }

    private val REPEATABLE_WG_KEYS = setOf("address", "allowedips", "dns")

    private fun linkKey(raw: String): String = raw.trim().lowercase().replace("_", "").replace("-", "")

    fun keepaliveSeconds(value: String?): Int? =
        value?.trim()?.substringBefore('-')?.trim()?.toIntOrNull()?.takeIf { it > 0 }

    fun looksLikeWireguardConf(text: String): Boolean {
        var iface = false
        var peer = false
        text.lineSequence().forEach { raw ->
            when (raw.trim().trim(BOM).lowercase()) {
                "[interface]" -> iface = true
                "[peer]" -> peer = true
            }
        }
        return iface && peer
    }

    fun wireguardConfName(text: String): String = text.lineSequence()
        .map { it.trim().trim(BOM) }
        .filter { it.startsWith("#") || it.startsWith(";") }
        .firstNotNullOfOrNull { line ->
            val body = line.drop(1).trim()
            val sep = body.indexOfFirst { it == '=' || it == ':' }
            if (sep <= 0) return@firstNotNullOfOrNull null
            body.drop(sep + 1).trim()
                .takeIf { it.isNotEmpty() && body.take(sep).trim().equals("name", ignoreCase = true) }
        }
        .orEmpty()

    private const val BOM = '\uFEFF'

    private fun transportFrom(q: Map<String, String>) = TransportConfig(
        network = q["type"]?.substringBefore('#')?.trim()?.takeUnless { it.isEmpty() } ?: "tcp",
        headerType = q["headerType"],
        host = q["host"] ?: q["sni"].takeIf { q["type"] == "ws" },
        path = q["path"],
        seed = q["seed"],
        quicSecurity = q["quicSecurity"],
        quicKey = q["key"],
        mode = q["mode"],
        serviceName = q["serviceName"],
        authority = q["authority"],
        xhttpExtra = q["extra"],
        kcpMtu = q["mtu"]?.toIntOrNull(),
        kcpTti = q["tti"]?.toIntOrNull(),

        finalMask = q["fm"]?.takeIf { it.isNotBlank() },

        xdriveSettings = q["xdrive"]?.takeIf { it.isNotBlank() },
    )

    private fun securityFrom(q: Map<String, String>, defaultSecurity: String) = SecurityConfig(

        security = defaultSecurity.takeIf { it == "tls" || it == "reality" } ?: "",
        sni = q["sni"],
        fingerprint = q["fp"],
        alpn = q["alpn"],
        publicKey = q["pbk"],
        shortId = q["sid"],
        spiderX = q["spx"],

        echConfigList = (q["ech"] ?: q["echConfigList"])?.takeIf { it.isNotBlank() },

        cipherSuites = q["cs"]?.takeIf { it.isNotBlank() },

        verifyPeerCertByName = q["vcn"]?.takeIf { it.isNotBlank() },

        mldsa65Verify = q["pqv"]?.takeIf { it.isNotBlank() },

        allowInsecure = listOf("insecure", "allowInsecure", "allow_insecure")
            .any { q[it] == "1" || q[it]?.lowercase() == "true" },
    )

    data class LinkParts(
        val userInfo: String,
        val host: String,
        val port: Int?,
        val query: Map<String, String>,
        val fragment: String,
    )

    private fun hasPath(body: String): Boolean =
        body.substringBefore('#').substringBefore('?').substringAfterLast('@').substringAfter('/', "").isNotEmpty()

    fun parseLink(input: String): LinkParts {
        var rest = input
        val fragment = if (rest.contains('#')) decodeRemark(rest.substringAfter('#')) else ""
        rest = rest.substringBefore('#')

        val queryStr = if (rest.contains('?')) rest.substringAfter('?') else ""
        rest = rest.substringBefore('?')

        val userInfo: String
        var hostPort: String
        if (rest.contains('@')) {
            userInfo = percentDecode(rest.substringBeforeLast('@'))
            hostPort = rest.substringAfterLast('@')
        } else {
            userInfo = ""
            hostPort = rest
        }

        hostPort = hostPort.substringBefore('/')

        val host: String
        val port: Int?
        if (hostPort.startsWith("[")) {
            host = hostPort.substringAfter('[').substringBefore(']')
            port = hostPort.substringAfter("]:", "").toIntOrNull()
        } else if (hostPort.contains(':')) {
            host = hostPort.substringBeforeLast(':')
            port = hostPort.substringAfterLast(':').toIntOrNull()
        } else {
            host = hostPort
            port = null
        }

        val query = if (queryStr.isEmpty()) emptyMap() else queryStr.split('&').mapNotNull {
            if (it.isEmpty()) null else {
                val k = percentDecode(it.substringBefore('='))
                val v = percentDecode(it.substringAfter('=', ""))
                k to v
            }
        }.toMap()

        return LinkParts(userInfo, host, port, query, fragment)
    }

    private fun decodeRemark(s: String): String = percentDecode(s)

    fun percentDecode(s: String): String {
        if (!s.contains('%')) return s
        val out = ArrayList<Byte>(s.length)
        var i = 0
        while (i < s.length) {
            val c = s[i]
            if (c == '%' && i + 2 < s.length) {
                val hex = s.substring(i + 1, i + 3).toIntOrNull(16)
                if (hex != null) {
                    out.add(hex.toByte()); i += 3; continue
                }
            }
            out.addAll(c.toString().encodeToByteArray().toList())
            i++
        }
        return out.toByteArray().decodeToString()
    }

    @OptIn(ExperimentalEncodingApi::class)
    fun decodeBase64Utf8(raw: String): String {
        val cleaned = raw.trim().replace('-', '+').replace('_', '/').filterNot { it == '\n' || it == '\r' }
        val padded = when (cleaned.length % 4) {
            2 -> "$cleaned=="
            3 -> "$cleaned="
            else -> cleaned
        }
        return Base64.Default.decode(padded).decodeToString()
    }

    private fun kotlinx.serialization.json.JsonPrimitive.contentOrNull(): String? =
        if (this.isString) this.content else this.content.ifBlank { null }
}

/**
 * DNS-tunnel share links from other apps:
 *  - `slipnet://<base64>` — pipe-delimited `v|tunnelType|name|domain|resolvers|...`
 *    with the DNSTT public key at field index 10 (v >= 1).
 *  - `soar://`, `cottendns://`, `masterdns://<base64url JSON>` — whitedns.profile
 *    v1 payloads; the exact nesting varies, so fields are hunted defensively
 *    through nested objects.
 * DoH in either format is a transport, not an engine: it lands on
 * [DnsTunnelProfile.TRANSPORT_DOH] with the DoH URL filled in.
 */
object DnsTunnelLink {
    val SCHEMES = setOf("slipnet", "soar", "cottendns", "masterdns")

    sealed interface Parsed {
        val name: String

        data class Tunnel(override val name: String, val settings: DnsTunnelProfile) : Parsed
        data class Master(override val name: String, val settings: MasterDnsProfile) : Parsed
    }

    fun handles(link: String): Boolean =
        link.trim().substringBefore("://", "").lowercase() in SCHEMES

    fun parse(link: String): Parsed? {
        val trimmed = link.trim()
        val scheme = trimmed.substringBefore("://", "").lowercase()
        if (scheme !in SCHEMES) return null
        val rest = trimmed.substringAfter("://")
        val fragment = rest.substringAfter('#', "").takeIf { it.isNotEmpty() }
            ?.let { ConfigParser.percentDecode(it).trim() }?.takeIf { it.isNotEmpty() }
        val payload = rest.substringBefore('#').substringBefore('?').trim()
        if (payload.isEmpty()) return null
        return runCatching {
            if (scheme == "slipnet") parseSlipnet(payload, fragment)
            else parseWhiteDns(scheme, payload, fragment)
        }.getOrNull()
    }

    // ---- slipnet:// -------------------------------------------------------

    private fun parseSlipnet(payload: String, fragment: String?): Parsed? {
        val decoded = ConfigParser.decodeBase64Utf8(ConfigParser.percentDecode(payload))
        val fields = decoded.split('|')
        if (fields.size < 4) return null
        val version = fields[0].trim().toIntOrNull() ?: return null
        if (version < 1) return null
        val tunnelType = fields[1].trim().lowercase()
        val name = fields[2].trim().ifBlank { fragment.orEmpty() }
        val domain = fields[3].trim()
        if (domain.isBlank()) return null
        val resolvers = splitResolvers(fields.getOrNull(4).orEmpty())
        // Field 10 is the DNSTT public key; if it is blank, fall back to any
        // later field that looks like a hex key.
        val publicKey = fields.getOrNull(10)?.trim()?.takeIf { it.isNotEmpty() }
            ?: fields.drop(5).firstOrNull { it.trim().let { f -> f.length >= 32 && f.all { c -> c.isHex() } } }
                ?.trim().orEmpty()

        if ("master" in tunnelType) {
            return Parsed.Master(
                name = name.ifBlank { "MasterDNS" },
                settings = MasterDnsProfile(
                    domains = domain,
                    encryptionKey = publicKey,
                    resolvers = resolvers.joinToString("\n"),
                ),
            )
        }
        val engine = when {
            "noiz" in tunnelType -> DnsTunnelProfile.ENGINE_NOIZDNS
            "cott" in tunnelType -> DnsTunnelProfile.ENGINE_COTTENDNS
            "soar" in tunnelType -> DnsTunnelProfile.ENGINE_SOAR
            "vay" in tunnelType -> DnsTunnelProfile.ENGINE_VAYDNS
            "slip" in tunnelType -> DnsTunnelProfile.ENGINE_SLIPSTREAM
            "dnstt" in tunnelType -> DnsTunnelProfile.ENGINE_DNSTT
            // slipnet is Slipstream's own format; an unrecognised type is
            // most likely its native engine (possibly spelled differently).
            else -> DnsTunnelProfile.ENGINE_SLIPSTREAM
        }
        val dohUrl = resolvers.firstOrNull { it.startsWith("http", ignoreCase = true) }.orEmpty()
        val isDoh = "doh" in tunnelType || dohUrl.isNotEmpty()
        return Parsed.Tunnel(
            name = name.ifBlank { DnsTunnelProfile.labelOf(engine) },
            settings = DnsTunnelProfile(
                engine = engine,
                domain = domain,
                publicKey = publicKey,
                dnsTransport = if (isDoh) DnsTunnelProfile.TRANSPORT_DOH else DnsTunnelProfile.TRANSPORT_UDP,
                resolvers = resolvers.filterNot { it.startsWith("http", ignoreCase = true) }.joinToString(","),
                dohUrl = dohUrl,
            ),
        )
    }

    // ---- soar:// cottendns:// masterdns:// (whitedns.profile v1) ----------

    private fun parseWhiteDns(scheme: String, payload: String, fragment: String?): Parsed? {
        val text = ConfigParser.percentDecode(payload).trim()
        val jsonText = if (text.startsWith("{")) text else ConfigParser.decodeBase64Utf8(text)
        val root = Json { ignoreUnknownKeys = true; isLenient = true }.parseToJsonElement(jsonText)
        val objects = collectObjects(root)
        if (objects.isEmpty()) return null

        val domains = stringListOf(objects, "domains", "domain", "tunneldomain", "serverdomain", "hostname", "host")
        if (domains.isEmpty()) return null
        val resolvers = stringListOf(
            objects, "resolvers", "resolver", "dnsservers", "dnsserver", "nameservers", "nameserver", "dns",
        )
        val name = stringOf(objects, "name", "remark", "remarks", "title", "profilename")
            ?.ifBlank { null } ?: fragment
        val dohUrl = stringOf(objects, "dohurl", "dohserver", "doh")
            ?.takeIf { it.startsWith("http", ignoreCase = true) }
            ?: resolvers.firstOrNull { it.startsWith("http", ignoreCase = true) }.orEmpty()
        val transportText = stringOf(objects, "transport", "dnstransport", "mode", "protocol").orEmpty().lowercase()
        val isDoh = "doh" in transportText || dohUrl.isNotEmpty()
        val plainResolvers = resolvers.filterNot { it.startsWith("http", ignoreCase = true) }

        if (scheme == "masterdns") {
            val key = stringOf(
                objects, "encryptionkey", "enckey", "encryptionpassword", "password", "secret",
                "publickey", "key",
            ).orEmpty()
            return Parsed.Master(
                name = name?.ifBlank { null } ?: "MasterDNS",
                settings = MasterDnsProfile(
                    domains = domains.joinToString(","),
                    encryptionKey = key,
                    encryptionMethod = encryptionMethodOf(objects),
                    resolvers = plainResolvers.joinToString("\n"),
                ),
            )
        }
        val engine = if (scheme == "soar") DnsTunnelProfile.ENGINE_SOAR else DnsTunnelProfile.ENGINE_COTTENDNS
        val publicKey = stringOf(
            objects, "publickey", "dnsttpublickey", "serverpublickey", "pubkey",
            "encryptionkey", "enckey", "key",
        ).orEmpty()
        return Parsed.Tunnel(
            name = name?.ifBlank { null } ?: DnsTunnelProfile.labelOf(engine),
            settings = DnsTunnelProfile(
                engine = engine,
                domain = domains.first(),
                publicKey = publicKey,
                dnsTransport = if (isDoh) DnsTunnelProfile.TRANSPORT_DOH else DnsTunnelProfile.TRANSPORT_UDP,
                resolvers = plainResolvers.joinToString(","),
                dohUrl = dohUrl,
                // CottenDNS carries encryption_method in the profile;
                // dropping it left the core on its default (1) while
                // the panel server runs e.g. 5, so it never connected.
                encryptionMethod = encryptionMethodOf(objects),
            ),
        )
    }

    private fun encryptionMethodOf(objects: List<JsonObject>): Int {
        val raw = stringOf(objects, "encryptionmethod", "encryption", "method", "cipher") ?: return MasterDnsProfile.ENC_XOR
        raw.trim().toIntOrNull()?.let { return it.coerceIn(MasterDnsProfile.ENC_NONE, MasterDnsProfile.ENC_AES256) }
        val t = raw.lowercase()
        return when {
            "none" in t -> MasterDnsProfile.ENC_NONE
            "chacha" in t -> MasterDnsProfile.ENC_CHACHA20
            "aes" in t && "192" in t -> MasterDnsProfile.ENC_AES192
            "aes" in t && "256" in t -> MasterDnsProfile.ENC_AES256
            "aes" in t -> MasterDnsProfile.ENC_AES128
            else -> MasterDnsProfile.ENC_XOR
        }
    }

    /** All JSON objects in the payload, shallowest first, so top-level fields
     *  win over same-named fields buried in nested profile/config objects. */
    private fun collectObjects(root: JsonElement): List<JsonObject> {
        val out = mutableListOf<JsonObject>()
        val queue = ArrayDeque<JsonElement>()
        queue.add(root)
        while (queue.isNotEmpty()) {
            when (val el = queue.removeFirst()) {
                is JsonObject -> {
                    out += el
                    el.values.forEach { queue.add(it) }
                }
                is JsonArray -> el.forEach { queue.add(it) }
                else -> Unit
            }
        }
        return out
    }

    private fun normKey(key: String): String = key.lowercase().filter { it.isLetterOrDigit() }

    private fun valueOf(objects: List<JsonObject>, vararg keys: String): JsonElement? {
        for (key in keys) {
            for (obj in objects) {
                for ((k, v) in obj) if (normKey(k) == key) return v
            }
        }
        return null
    }

    private fun stringOf(objects: List<JsonObject>, vararg keys: String): String? {
        for (key in keys) {
            val v = valueOf(objects, key) as? kotlinx.serialization.json.JsonPrimitive ?: continue
            v.content.trim().takeIf { it.isNotEmpty() }?.let { return it }
        }
        return null
    }

    /** A field that may be a string ("a, b"), an array of strings, or an
     *  array of objects carrying the value under address/ip/host/url/value. */
    private fun stringListOf(objects: List<JsonObject>, vararg keys: String): List<String> {
        for (key in keys) {
            val found = stringListValue(valueOf(objects, key))
            if (found.isNotEmpty()) return found
        }
        return emptyList()
    }

    private fun stringListValue(value: JsonElement?): List<String> {
        if (value == null) return emptyList()
        return when (value) {
            is JsonArray -> value.flatMap { item ->
                when (item) {
                    is JsonObject -> listOfNotNull(
                        stringOf(listOf(item), "address", "ip", "host", "hostname", "url", "value", "domain", "name"),
                    )
                    is kotlinx.serialization.json.JsonPrimitive -> splitResolvers(item.content)
                    else -> emptyList()
                }
            }
            is kotlinx.serialization.json.JsonPrimitive -> splitResolvers(value.content)
            else -> emptyList()
        }.distinct()
    }

    private fun splitResolvers(raw: String): List<String> =
        raw.split(',', ';', '\n', ' ', '\t').map { it.trim() }.filter { it.isNotEmpty() }

    private fun Char.isHex(): Boolean = this in '0'..'9' || this in 'a'..'f' || this in 'A'..'F'
}
