package dev.cluvex.zedsecure.platform

internal expect suspend fun httpGetViaSocks(
    url: String,
    socksPort: Int?,
    userAgent: String = "ZedSecure",
    connectTimeoutMs: Int = 8_000,
    readTimeoutMs: Int = 8_000,
    closeConnection: Boolean = false,
): String

class HttpTiming(
    val bytes: Long,
    val wallNanos: Long,
    val ttfbNanos: Long,
    val serverMillis: Double,
)

expect suspend fun httpTimedTransfer(
    url: String,
    socksPort: Int?,
    upload: Boolean,
    uploadBytes: Int,
    connectTimeoutMs: Int,
    readTimeoutMs: Int,
): HttpTiming

internal expect suspend fun resolveHostAddress(host: String): String?

internal expect suspend fun dnsOverTcp(
    server: String,
    port: Int,
    query: ByteArray,
    socksPort: Int?,
    timeoutMs: Int,
): ByteArray

internal expect suspend fun tcpConnectMillis(host: String, port: Int, timeoutMs: Int): Long

/**
 * Sends [payload] as one UDP datagram to [host]:[port] and waits for
 * any reply datagram. Returns elapsed milliseconds (>= 1), or -1 on
 * timeout/failure. Used to rank UDP endpoints (WARP) by response.
 */
internal expect suspend fun udpProbeMillis(
    host: String,
    port: Int,
    payload: ByteArray,
    timeoutMs: Int,
): Long

/**
 * Times a SOCKS5 CONNECT to [host]:[port] through the local SOCKS5
 * server at 127.0.0.1:[socksPort] (greeting + CONNECT handshake, until
 * the reply is read). A domain [host] is sent as a domain address so
 * the proxy resolves it — nothing is resolved or dialled direct.
 * Returns elapsed milliseconds (>= 1), or -1 on any failure/timeout.
 */
internal expect suspend fun socks5ConnectMillis(
    host: String,
    port: Int,
    socksPort: Int,
    timeoutMs: Int,
): Long


/** SOCKS5 CONNECT request bytes for [host]:[port], or null when the
 * host cannot be encoded. IP literals use their address type; any
 * other host goes as a domain name for the proxy to resolve. */
internal fun socks5ConnectRequest(host: String, port: Int): ByteArray? {
    if (port !in 1..65_535) return null
    val name = host.trim().removeSurrounding("[", "]").substringBefore('%')
    if (name.isEmpty()) return null
    val address: ByteArray = when {
        name.contains(':') -> byteArrayOf(4) + (parseIpv6Literal(name) ?: return null)
        else -> parseIpv4Literal(name)?.let { byteArrayOf(1) + it } ?: run {
            val encoded = name.encodeToByteArray()
            if (encoded.size > 255) return null
            byteArrayOf(3, encoded.size.toByte()) + encoded
        }
    }
    return byteArrayOf(5, 1, 0) + address +
        byteArrayOf((port shr 8).toByte(), port.toByte())
}

/** Bytes still to read after a SOCKS5 reply's 4-byte head, given its
 * address type and (for a domain bound address) the length byte that
 * follows the head. Null for an unknown address type. */
internal fun socks5ReplyTailLength(atyp: Int, domainLength: Int = 0): Int? = when (atyp) {
    1 -> 4 + 2
    3 -> domainLength + 2
    4 -> 16 + 2
    else -> null
}

private fun parseIpv4Literal(host: String): ByteArray? {
    val parts = host.split('.')
    if (parts.size != 4) return null
    val out = ByteArray(4)
    for ((index, part) in parts.withIndex()) {
        if (part.isEmpty() || part.length > 3 || !part.all { it.isDigit() }) return null
        val value = part.toInt()
        if (value > 255) return null
        out[index] = value.toByte()
    }
    return out
}

private fun parseIpv6Literal(host: String): ByteArray? {
    val halves = host.split("::")
    if (halves.size > 2) return null

    fun groupsOf(text: String): List<Int>? {
        if (text.isEmpty()) return emptyList()
        val pieces = text.split(':')
        val groups = ArrayList<Int>(pieces.size + 1)
        for ((index, piece) in pieces.withIndex()) {
            if (piece.contains('.')) {
                if (index != pieces.lastIndex) return null
                val v4 = parseIpv4Literal(piece) ?: return null
                groups += ((v4[0].toInt() and 0xff) shl 8) or (v4[1].toInt() and 0xff)
                groups += ((v4[2].toInt() and 0xff) shl 8) or (v4[3].toInt() and 0xff)
            } else {
                if (piece.isEmpty() || piece.length > 4) return null
                groups += piece.toIntOrNull(16) ?: return null
            }
        }
        return groups
    }

    val head = groupsOf(halves[0]) ?: return null
    val tail = if (halves.size == 2) groupsOf(halves[1]) ?: return null else emptyList()
    val groups = when {
        halves.size == 1 -> head.takeIf { it.size == 8 } ?: return null
        head.size + tail.size < 8 -> head + List(8 - head.size - tail.size) { 0 } + tail
        else -> return null
    }
    val out = ByteArray(16)
    for ((index, group) in groups.withIndex()) {
        out[index * 2] = (group shr 8).toByte()
        out[index * 2 + 1] = group.toByte()
    }
    return out
}
