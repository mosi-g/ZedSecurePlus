package dev.cluvex.zedsecure.platform

internal expect suspend fun httpGetViaSocks(
    url: String,
    socksPort: Int?,
    userAgent: String = "ZedSecure",
    connectTimeoutMs: Int = 8_000,
    readTimeoutMs: Int = 8_000,
    closeConnection: Boolean = false,
): String

internal class HttpTiming(
    val bytes: Long,
    val wallNanos: Long,
    val ttfbNanos: Long,
    val serverMillis: Double,
)

internal expect suspend fun httpTimedTransfer(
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


internal class TlsProbe(
    val millis: Long,
    /** The peer certificate covers the probing SNI or a provider verify name. */
    val certificateMatches: Boolean,
)

/**
 * One TLS handshake to [host]:[port] sending [sni] (blank sends no SNI).
 * When [checkCertificate] is set the platform trust store must accept the
 * chain; otherwise any certificate is accepted and only inspected. Returns
 * null when TCP or the handshake fails or times out.
 */
internal expect suspend fun tlsProbe(
    host: String,
    port: Int,
    sni: String,
    verifyHostnames: List<String>,
    checkCertificate: Boolean,
    timeoutMs: Int,
): TlsProbe?
