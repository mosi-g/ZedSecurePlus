package dev.cluvex.zedsecure.domain.config

import dev.cluvex.zedsecure.platform.AppInfo
import dev.cluvex.zedsecure.platform.httpGetResponse
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi

/**
 * VPN Gate (https://www.vpngate.net) public relay list: volunteer-run
 * OpenVPN servers published as a CSV at /api/iphone/ with the whole
 * .ovpn profile base64-encoded in the last column.
 *
 * These are strangers' machines. The sheet must show [WARNING] (or a
 * localized version of it) before anything is installed: the operator
 * can see destination IPs and any unencrypted traffic, most relays
 * keep connection logs (the list itself says so, see [Server.logType],
 * typically "2weeks"), and there is no account, no SLA and no abuse
 * desk. Profiles are validated before install (see [validateConfig]):
 * the OpenVPN remote must be exactly the IP the list advertises, the
 * device must be tun, the CA must be inline, and script/plugin/proxy
 * directives are refused outright, so a hostile or sloppy relay
 * cannot redirect the client somewhere else or run anything locally.
 * The shared VPN Gate login (vpn / vpn) is sent when the profile asks
 * for auth-user-pass without inline credentials.
 */
object VpnGate {
    const val API_URL = "https://www.vpngate.net/api/iphone/"

    /** Same official list on the bare host; tried when www is filtered. */
    val API_URLS = listOf(API_URL, "https://vpngate.net/api/iphone/")

    /** Shown by the sheet before install; keep the meaning if localized. */
    const val WARNING =
        "VPN Gate servers are run by volunteers, not by a VPN company. " +
            "The operator of the server you pick can see which sites you connect to " +
            "and anything you send without HTTPS, and most of them keep connection " +
            "logs (the list marks them, usually for two weeks). Speed and uptime " +
            "are whatever that volunteer machine gives you. Do not use these " +
            "servers for anything sensitive."

    const val WARNING_SHORT =
        "Volunteer-run servers: the operator can see your traffic destinations " +
            "and most keep logs. Not for sensitive use."

    const val USERNAME = "vpn"
    const val PASSWORD = "vpn"

    /** Caps: the live list is ~300 rows / ~3 MB; anything far beyond is refused. */
    const val MAX_BODY_CHARS = 16 * 1024 * 1024
    const val MAX_ROWS = 2000
    const val MAX_FIELD_CHARS = 96 * 1024
    const val MAX_CONFIG_BASE64_CHARS = 64 * 1024
    const val MAX_CONFIG_BYTES = 48 * 1024
    const val DEFAULT_TOP_N = 10
    const val MAX_INSTALL = 50

    enum class Sort { SCORE, PING, SPEED }

    enum class Error { NETWORK, BAD_LIST, NO_SERVERS, BAD_CONFIG }

    class VpnGateException(val error: Error, val detail: String = "") :
        Exception("VPN Gate $error" + if (detail.isBlank()) "" else ": $detail")

    data class Server(
        val hostName: String,
        val ip: String,
        val score: Long,
        /** Milliseconds as reported by VPN Gate; null when unreported. */
        val pingMs: Int?,
        /** Bits per second as reported by VPN Gate. */
        val speedBps: Long,
        val countryLong: String,
        val countryShort: String,
        val sessions: Int,
        val uptimeMs: Long,
        val totalUsers: Long,
        val totalTrafficBytes: Long,
        /** e.g. "2weeks": how long the operator says logs are kept. */
        val logType: String,
        val operator: String,
        val message: String,
        val openVpnConfigBase64: String,
    ) {
        /** Stable identity across refreshes (hostnames are unique in the list). */
        val id: String get() = hostName

        val speedMbps: Double get() = speedBps / 1_000_000.0

        val displayName: String
            get() = listOf("VPN Gate", countryShort, hostName)
                .filter { it.isNotBlank() }.joinToString(" · ")

        /** Decoded + validated .ovpn text; throws [VpnGateException]. */
        fun validatedConfig(): String = validateConfig(this)

        override fun toString(): String =
            "VpnGate.Server($hostName, $ip, $countryShort, score=$score)"
    }

    /**
     * Fetch and parse the live list. [countryShort] filters by ISO
     * country code when given. Sorted by [sort]; the caller picks
     * which rows to install (selected rows, or the top N).
     */
    suspend fun fetch(
        sort: Sort = Sort.SCORE,
        countryShort: String? = null,
    ): List<Server> {
        // Short timeouts + both official hosts: on a filtered line the
        // old 15s+30s single-host fetch looked hung forever and the
        // sheet stayed locked. Each host gets one bounded try.
        var lastError = ""
        var response: dev.cluvex.zedsecure.platform.HttpTextResponse? = null
        for (url in API_URLS) {
            try {
                val attempt = httpGetResponse(
                    url,
                    userAgent = AppInfo.userAgent,
                    connectTimeoutMs = 8_000,
                    readTimeoutMs = 20_000,
                )
                if (attempt.code in 200..299) { response = attempt; break }
                lastError = "HTTP ${attempt.code}"
            } catch (e: Exception) {
                lastError = e.message.orEmpty()
            }
        }
        val response = response
            ?: throw VpnGateException(Error.NETWORK, lastError)
        val servers = parseCsv(response.body)
        val filtered = if (countryShort.isNullOrBlank()) {
            servers
        } else {
            servers.filter { it.countryShort.equals(countryShort.trim(), ignoreCase = true) }
        }
        if (filtered.isEmpty()) throw VpnGateException(Error.NO_SERVERS)
        return sorted(filtered, sort)
    }

    fun sorted(servers: List<Server>, sort: Sort): List<Server> = when (sort) {
        Sort.SCORE -> servers.sortedWith(
            compareByDescending<Server> { it.score }
                .thenBy { it.pingMs ?: Int.MAX_VALUE }
                .thenByDescending { it.speedBps },
        )
        Sort.PING -> servers.sortedWith(
            compareBy<Server> { it.pingMs ?: Int.MAX_VALUE }
                .thenByDescending { it.score }
                .thenByDescending { it.speedBps },
        )
        Sort.SPEED -> servers.sortedWith(
            compareByDescending<Server> { it.speedBps }
                .thenByDescending { it.score }
                .thenBy { it.pingMs ?: Int.MAX_VALUE },
        )
    }

    private val HEADER = listOf(
        "hostname", "ip", "score", "ping", "speed", "countrylong", "countryshort",
        "numvpnsessions", "uptime", "totalusers", "totaltraffic", "logtype",
        "operator", "message", "openvpn_configdata_base64",
    )

    /**
     * Parse the /api/iphone/ CSV: a "*vpn_servers" banner line, a
     * "#HostName,IP,..." header with exactly 15 columns, one row per
     * relay, and a trailing "*" line. Proper RFC 4180 quoting is
     * honoured (operator/message may contain commas and newlines).
     * Malformed rows are skipped, never guessed at; a wrong header or
     * an oversized body is a hard [Error.BAD_LIST].
     */
    fun parseCsv(body: String): List<Server> {
        if (body.length > MAX_BODY_CHARS) {
            throw VpnGateException(Error.BAD_LIST, "list is larger than ${MAX_BODY_CHARS / 1024} KB")
        }
        val records = readCsvRecords(body.removePrefix("\uFEFF"))
        var headerSeen = false
        val byHost = LinkedHashMap<String, Server>()
        for (record in records) {
            if (record.size == 1) {
                val marker = record[0].trim()
                if (marker.isEmpty() || marker == "*" || marker == "*vpn_servers") continue
                throw VpnGateException(Error.BAD_LIST, "unexpected line in list")
            }
            if (!headerSeen) {
                val names = record.map { it.trim().removePrefix("#").lowercase() }
                if (names != HEADER) {
                    throw VpnGateException(Error.BAD_LIST, "unexpected column header")
                }
                headerSeen = true
                continue
            }
            if (byHost.size >= MAX_ROWS) break
            val server = parseRow(record) ?: continue
            val previous = byHost[server.hostName]
            if (previous == null || server.score > previous.score) {
                byHost[server.hostName] = server
            }
        }
        if (!headerSeen) throw VpnGateException(Error.BAD_LIST, "no column header")
        if (byHost.isEmpty()) throw VpnGateException(Error.NO_SERVERS)
        return byHost.values.toList()
    }

    private fun parseRow(record: List<String>): Server? {
        if (record.size != HEADER.size) return null
        val hostName = record[0].trim()
        val ip = record[1].trim()
        if (!isHostName(hostName) || !isIpv4(ip)) return null
        val countryShort = record[6].trim().uppercase()
        if (countryShort.length != 2 || countryShort.any { it !in 'A'..'Z' }) return null
        val config = record[14].trim()
        if (config.isEmpty() || config.length > MAX_CONFIG_BASE64_CHARS) return null
        return Server(
            hostName = hostName,
            ip = ip,
            score = record[2].trim().toLongOrNull()?.takeIf { it >= 0 } ?: return null,
            pingMs = record[3].trim().toIntOrNull()?.takeIf { it in 0..60_000 },
            speedBps = record[4].trim().toLongOrNull()?.takeIf { it >= 0 } ?: 0L,
            countryLong = record[5].trim().take(80),
            countryShort = countryShort,
            sessions = record[7].trim().toIntOrNull()?.takeIf { it >= 0 } ?: 0,
            uptimeMs = record[8].trim().toLongOrNull()?.takeIf { it >= 0 } ?: 0L,
            totalUsers = record[9].trim().toLongOrNull()?.takeIf { it >= 0 } ?: 0L,
            totalTrafficBytes = record[10].trim().toLongOrNull()?.takeIf { it >= 0 } ?: 0L,
            logType = record[11].trim().take(40),
            operator = record[12].trim().take(200),
            message = record[13].trim().take(500),
            openVpnConfigBase64 = config,
        )
    }

    /** RFC 4180 reader with field/record caps; returns raw records. */
    private fun readCsvRecords(body: String): List<List<String>> {
        val records = mutableListOf<List<String>>()
        var record = mutableListOf<String>()
        val field = StringBuilder()
        var inQuotes = false
        var fieldQuoted = false
        var i = 0

        fun endField() {
            if (field.length > MAX_FIELD_CHARS) {
                throw VpnGateException(Error.BAD_LIST, "field is too large")
            }
            record += field.toString()
            field.clear()
            fieldQuoted = false
        }

        fun endRecord() {
            endField()
            records += record
            record = mutableListOf()
            if (records.size > MAX_ROWS + 16) {
                throw VpnGateException(Error.BAD_LIST, "too many rows")
            }
        }

        while (i < body.length) {
            val c = body[i]
            when {
                inQuotes -> {
                    if (c == '"') {
                        if (i + 1 < body.length && body[i + 1] == '"') {
                            field.append('"')
                            i++
                        } else {
                            inQuotes = false
                        }
                    } else {
                        field.append(c)
                    }
                }
                c == '"' && field.isEmpty() && !fieldQuoted -> {
                    inQuotes = true
                    fieldQuoted = true
                }
                c == ',' -> endField()
                c == '\r' -> {
                    if (i + 1 < body.length && body[i + 1] == '\n') i++
                    endRecord()
                }
                c == '\n' -> endRecord()
                else -> field.append(c)
            }
            if (field.length > MAX_FIELD_CHARS) {
                throw VpnGateException(Error.BAD_LIST, "field is too large")
            }
            i++
        }
        if (inQuotes) throw VpnGateException(Error.BAD_LIST, "unterminated quoted field")
        if (field.isNotEmpty() || record.isNotEmpty()) endRecord()
        return records
    }

    private fun isHostName(value: String): Boolean =
        value.length in 1..80 &&
            value.all { it in 'a'..'z' || it in 'A'..'Z' || it in '0'..'9' || it == '-' || it == '.' || it == '_' }

    private fun isIpv4(value: String): Boolean {
        val parts = value.split('.')
        if (parts.size != 4) return false
        return parts.all { part ->
            part.length in 1..3 && part.all { it.isDigit() } &&
                (part.length == 1 || part[0] != '0') &&
                (part.toIntOrNull() ?: -1) in 0..255
        }
    }

    // ── OpenVPN profile validation ───────────────────────────────────

    private val SCRIPT_DIRECTIVES = setOf(
        "up", "down", "route-up", "route-pre-down", "ipchange",
        "client-connect", "client-disconnect", "learn-address",
        "auth-user-pass-verify", "tls-verify", "plugin", "script-security",
        "management", "management-query-passwords", "management-hold",
        "management-signal", "management-forget-disconnect", "management-log-cache",
        "log", "log-append", "status", "writepid", "daemon", "chroot", "cd",
        "config", "setenv", "foreign-option", "http-proxy", "socks-proxy",
        "proxy", "http-proxy-retry", "http-proxy-option", "http-proxy-user-pass",
        "askpass", "key-direction-file", "crl-verify", "extra-certs",
        "pkcs12", "cryptoapicert", "pkcs11-id", "engine", "providers",
    )

    private val FILE_DIRECTIVES = setOf(
        "ca", "cert", "key", "dh", "tls-auth", "tls-crypt", "tls-crypt-v2", "secret",
    )

    private val INLINE_BLOCKS = setOf(
        "ca", "cert", "key", "tls-auth", "tls-crypt", "tls-crypt-v2",
        "secret", "auth-user-pass", "peer-fingerprint",
    )

    /**
     * Decode the base64 .ovpn and refuse anything that is not exactly
     * the advertised relay: every `remote` must be the CSV IP, the
     * device must be tun (never tap), a CA certificate must be inline,
     * and no script/plugin/proxy/management directive or external file
     * reference may appear. Returns the profile text for
     * [OvpnConfig.toSingBoxFragment] (which re-checks tap/external
     * files on its own path).
     */
    @OptIn(ExperimentalEncodingApi::class)
    fun validateConfig(server: Server): String {
        val raw = try {
            Base64.decode(server.openVpnConfigBase64)
        } catch (e: Exception) {
            throw VpnGateException(Error.BAD_CONFIG, "${server.hostName}: config is not base64")
        }
        if (raw.isEmpty() || raw.size > MAX_CONFIG_BYTES) {
            throw VpnGateException(Error.BAD_CONFIG, "${server.hostName}: config size out of range")
        }
        val text = raw.decodeToString()
        if (text.contains('\u0000')) {
            throw VpnGateException(Error.BAD_CONFIG, "${server.hostName}: config is not text")
        }

        var remotes = 0
        var sawTun = false
        var inlineCa = false
        var block: String? = null
        var caHasCertificate = false

        for (rawLine in text.lineSequence()) {
            val line = rawLine.trim()
            if (block != null) {
                if (line.equals("</$block>", ignoreCase = true)) {
                    if (block == "ca" && caHasCertificate) inlineCa = true
                    block = null
                } else if (block == "ca" && line.contains("BEGIN CERTIFICATE")) {
                    caHasCertificate = true
                }
                continue
            }
            if (line.isEmpty() || line.startsWith("#") || line.startsWith(";")) continue
            if (line.equals("<connection>", ignoreCase = true) ||
                line.equals("</connection>", ignoreCase = true)
            ) {
                continue
            }
            if (line.startsWith("<") && line.endsWith(">") && !line.startsWith("</")) {
                val name = line.trim('<', '>').trim().lowercase()
                if (name !in INLINE_BLOCKS) {
                    throw VpnGateException(
                        Error.BAD_CONFIG,
                        "${server.hostName}: inline block <$name> is not allowed",
                    )
                }
                block = name
                if (name == "ca") caHasCertificate = false
                continue
            }
            val tokens = line.split(Regex("\\s+")).filter { it.isNotEmpty() }
            if (tokens.isEmpty()) continue
            val directive = tokens[0].lowercase().removePrefix("--")
            val args = tokens.drop(1)
            when {
                directive in SCRIPT_DIRECTIVES -> throw VpnGateException(
                    Error.BAD_CONFIG,
                    "${server.hostName}: directive '$directive' is not allowed",
                )
                directive == "remote" -> {
                    val host = args.getOrNull(0).orEmpty()
                    val port = args.getOrNull(1)?.toIntOrNull()
                    if (host != server.ip) {
                        throw VpnGateException(
                            Error.BAD_CONFIG,
                            "${server.hostName}: remote $host is not the listed IP ${server.ip}",
                        )
                    }
                    if (port != null && port !in 1..65535) {
                        throw VpnGateException(Error.BAD_CONFIG, "${server.hostName}: bad remote port")
                    }
                    remotes++
                }
                directive == "dev" || directive == "dev-type" -> {
                    val device = args.getOrNull(0).orEmpty().lowercase()
                    if (device.startsWith("tap")) {
                        throw VpnGateException(Error.BAD_CONFIG, "${server.hostName}: tap device")
                    }
                    if (device.startsWith("tun")) sawTun = true
                }
                directive in FILE_DIRECTIVES -> {
                    // A bare directive naming an inline block is fine;
                    // naming a file is not (nothing may be read from disk).
                    val arg = args.firstOrNull()
                    if (arg != null && arg != "[inline]") {
                        throw VpnGateException(
                            Error.BAD_CONFIG,
                            "${server.hostName}: '$directive' references an external file",
                        )
                    }
                }
                directive == "auth-user-pass" -> {
                    if (args.isNotEmpty()) {
                        throw VpnGateException(
                            Error.BAD_CONFIG,
                            "${server.hostName}: auth-user-pass references an external file",
                        )
                    }
                }
            }
        }
        if (block != null) {
            throw VpnGateException(Error.BAD_CONFIG, "${server.hostName}: unterminated <$block> block")
        }
        if (remotes == 0) {
            throw VpnGateException(Error.BAD_CONFIG, "${server.hostName}: no remote")
        }
        if (!sawTun) {
            throw VpnGateException(Error.BAD_CONFIG, "${server.hostName}: no tun device")
        }
        if (!inlineCa) {
            throw VpnGateException(Error.BAD_CONFIG, "${server.hostName}: no inline CA certificate")
        }
        return text
    }
}

/**
 * Note meta for a VPN Gate profile: `vpngate|<hostName>|<ip>|direct`
 * or `...|aether`. The hostname is the refresh identity: refresh
 * re-fetches the list and updates exactly the added hostnames.
 */
object VpnGateMeta {
    const val PREFIX = "vpngate"

    data class Meta(val hostName: String, val ip: String, val overAether: Boolean)

    fun encode(hostName: String, ip: String, overAether: Boolean): String =
        listOf(
            PREFIX,
            hostName.replace('|', '/'),
            ip.replace('|', '/'),
            if (overAether) "aether" else "direct",
        ).joinToString("|")

    fun encode(server: VpnGate.Server, overAether: Boolean): String =
        encode(server.hostName, server.ip, overAether)

    fun parse(note: String?): Meta? {
        val parts = note?.trim()?.split('|') ?: return null
        if (parts.size < 4 || parts[0] != PREFIX) return null
        if (parts[1].isBlank() || parts[2].isBlank()) return null
        return Meta(parts[1], parts[2], parts[3] == "aether")
    }
}
