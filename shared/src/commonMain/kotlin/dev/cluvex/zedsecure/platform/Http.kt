package dev.cluvex.zedsecure.platform

internal expect fun httpGetText(
    url: String,
    userAgent: String,
    connectTimeoutMs: Int = 15_000,
    readTimeoutMs: Int = 20_000,
): String

internal class HttpTextResponse(
    val code: Int,
    val body: String,
    val headers: Map<String, String>,
)

internal expect fun httpGetResponse(
    url: String,
    userAgent: String,
    socksPort: Int? = null,
    connectTimeoutMs: Int = 15_000,
    readTimeoutMs: Int = 20_000,
): HttpTextResponse

internal expect suspend fun httpJson(
    method: String,
    url: String,
    headers: Map<String, String>,
    body: String?,
    connectTimeoutMs: Int = 20_000,
    readTimeoutMs: Int = 180_000,

    socksPort: Int? = null,
): HttpTextResponse

internal expect suspend fun httpPatchJson(
    url: String,
    headers: Map<String, String>,
    body: String,
    connectTimeoutMs: Int = 20_000,
    readTimeoutMs: Int = 30_000,
    socksPort: Int? = null,
): HttpTextResponse

/** Raw-bytes reply for endpoints whose body is not text (Amnezia gateway). */
internal class HttpBytesResponse(
    val code: Int,
    val body: ByteArray,
    val headers: Map<String, String>,
)

/**
 * POST with a text body and a bytes reply, undecoded. Redirects are
 * NOT followed: the caller names the exact endpoint (the Amnezia
 * gateway), and a redirect would carry the encrypted request
 * somewhere else. Bodies are capped like the text helpers.
 */
internal expect suspend fun httpPostBytes(
    url: String,
    headers: Map<String, String>,
    body: String,
    connectTimeoutMs: Int = 20_000,
    readTimeoutMs: Int = 60_000,
): HttpBytesResponse
