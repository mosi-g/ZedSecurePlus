package dev.cluvex.zedsecure.domain.config

import dev.cluvex.zedsecure.platform.currentTimeMillis
import dev.cluvex.zedsecure.platform.httpJson
import dev.cluvex.zedsecure.platform.secureRandomBytes
import dev.cluvex.zedsecure.platform.sha256
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.longOrNull

/**
 * Firefox VPN (the free IP Protection built into Firefox), written from
 * scratch from the mechanism, not from any client's code:
 *
 *   1. FxA sign-in by the onepw protocol: PBKDF2-HMAC-SHA256 (1000
 *      rounds, salt "identity.mozilla.com/picl/v1/quickStretch:<email>")
 *      then HKDF-SHA256 (info ".../authPW") gives authPW; the password
 *      itself is never sent and never stored. POST /account/login on
 *      api.accounts.firefox.com returns a long-lived sessionToken.
 *   2. The sessionToken mints an OAuth access token (HAWK-signed
 *      POST /oauth/token) with scopes "profile" +
 *      "https://identity.mozilla.com/apps/vpn".
 *   3. Guardian (https://vpn.mozilla.org — the production host; the
 *      .com spelling in some Firefox fallbacks is a known bug) answers
 *      GET /api/v1/fpn/status (entitlement + 50 GB/mo quota) and
 *      GET /api/v1/fpn/token (a short-lived ProxyPass JWT).
 *   4. The exit list is the Remote Settings "main/vpn-serverlist"
 *      collection: country -> city -> server (hostname, port,
 *      protocols, quarantined/locked flags).
 *   5. Data plane (app module, FirefoxController): a local SOCKS5
 *      server forwarding TCP through TLS HTTP CONNECT to the chosen
 *      Fastly edge with "Proxy-Authorization: Bearer <ProxyPass>".
 *      This is not WireGuard and carries no UDP.
 *
 * There is deliberately no account creation here: a Mozilla account
 * needs real email verification, so the UI only opens the official
 * signup page ([FirefoxMeta.SIGNUP_URL]) and the user signs in after.
 *
 * Guardian may answer 451 from sanctioned regions (Iran included);
 * every control-plane call therefore takes an optional SOCKS port so
 * the parent can run it Over Aether. platform/Http.kt already
 * supports that (httpJson socksPort, raw SOCKS on JVM/Android).
 *
 * UNVERIFIED against a live account (no credentials were available
 * when this was written): the exact /oauth/token request shape, the
 * Guardian status/token JSON field names and quota header names, the
 * email-code/TOTP verify endpoints, and the vpn-serverlist record
 * nesting. Parsers below are deliberately tolerant of field-name and
 * nesting variants; the first live sign-in should be checked against
 * the log and the parsers tightened.
 */

enum class FirefoxError {
    BAD_CREDENTIALS, EMAIL_UNVERIFIED, VERIFICATION_REQUIRED, EXPIRED,
    NOT_ENTITLED, QUOTA_EXHAUSTED, REGION_BLOCKED, NO_SERVERS, NETWORK, CONFIG,
}

/** FxA wants a second factor / confirmation before the session is usable. */
class FirefoxVerificationException(
    /** "totp", "email-code" or "email-confirm". */
    val kind: String,
    /** Session obtained so far, so the UI can verify then continue. */
    val auth: FirefoxStoredAuth,
) : Exception("Firefox verification required: $kind")

class FirefoxException(val error: FirefoxError, val detail: String = "") :
    Exception("Firefox $error" + if (detail.isBlank()) "" else ": $detail")

object FirefoxMeta {
    const val PREFIX = "firefox"

    /** Preferred local SOCKS port; parent still runs LocalPortPicker. */
    const val SOCKS_PORT = 10950

    const val FXA_BASE = "https://api.accounts.firefox.com/v1"
    const val GUARDIAN_BASE = "https://vpn.mozilla.org"
    const val SERVER_LIST_URL =
        "https://firefox.settings.services.mozilla.com/v1/buckets/main/collections/vpn-serverlist/records"

    /** Mozilla VPN's public FxA OAuth client id (not a secret). */
    const val CLIENT_ID = "e6eb0d1e856335fc"
    const val SCOPE = "profile https://identity.mozilla.com/apps/vpn"

    /** Official pages only; account creation is never automated. */
    const val SIGNUP_URL = "https://accounts.firefox.com/signup?service=vpn"
    const val LOGIN_URL = "https://accounts.firefox.com/signin?service=vpn"

    /** Free tier quota, for display before Guardian answers. */
    const val FREE_QUOTA_BYTES = 53_687_091_200L // 50 GiB

    fun encode(settings: FirefoxProfileSettings): String = listOf(
        PREFIX,
        settings.countryCode.replace('|', '/'),
        settings.city.replace('|', '/'),
        settings.hostname.replace('|', '/'),
        settings.port.toString(),
        if (settings.overAether) "aether" else "direct",
    ).joinToString("|")

    /** Settings from a profile note, or null for a non-Firefox note. */
    fun parse(note: String?): FirefoxProfileSettings? {
        val parts = note?.trim()?.split('|') ?: return null
        if (parts.size < 6 || parts[0] != PREFIX) return null
        return FirefoxProfileSettings(
            countryCode = parts[1],
            city = parts[2],
            hostname = parts[3],
            port = parts[4].toIntOrNull()?.takeIf { it in 1..65535 } ?: 443,
            overAether = parts[5] == "aether",
        )
    }
}

/**
 * Per-profile choice, shaped like ProfileSource.Lantern so the parent
 * can embed it in a new ProfileSource.Firefox without changes here.
 * Blank country/city/hostname = auto (first non-quarantined exit).
 */
@Serializable
data class FirefoxProfileSettings(
    val countryCode: String = "",
    val city: String = "",
    val hostname: String = "",
    val port: Int = 443,
    val overAether: Boolean = false,
    val aetherProfileId: String = "",
)

/**
 * Persisted Firefox session, like ProtonStoredAuth: stored sealed in
 * app-private storage by the parent (Ikev2Profile.sealSecret), never
 * a password. The sessionToken alone can re-mint OAuth tokens and
 * ProxyPasses, so treat the sealed blob as a credential.
 */
@Serializable
data class FirefoxStoredAuth(
    val email: String = "",
    val uid: String = "",
    /** Hex sessionToken from /account/login. */
    val sessionToken: String = "",
    val oauthToken: String = "",
    val oauthExpiresAtMs: Long = 0,
    val proxyPass: String = "",
    val proxyPassExpiresAtMs: Long = 0,
    val quotaMaxBytes: Long = 0,
    val quotaRemainingBytes: Long = -1,
    val quotaResetIso: String = "",
) {
    val isUsable: Boolean get() = sessionToken.isNotBlank()
    val oauthFresh: Boolean
        get() = oauthToken.isNotBlank() && oauthExpiresAtMs > currentTimeMillis() + 60_000
    val proxyPassFresh: Boolean
        get() = proxyPass.isNotBlank() && proxyPassExpiresAtMs > currentTimeMillis() + 60_000

    fun toStoredJson(): String = Json.encodeToString(this)

    companion object {
        fun fromStoredJson(raw: String): FirefoxStoredAuth? = runCatching {
            Json { ignoreUnknownKeys = true }.decodeFromString<FirefoxStoredAuth>(raw)
        }.getOrNull()?.takeIf { it.isUsable }
    }
}

data class FirefoxQuota(
    val maxBytes: Long,
    val remainingBytes: Long,
    val resetIso: String = "",
) {
    /** Guardian reports max=0 for unmetered (paid Mozilla VPN). */
    val unlimited: Boolean get() = maxBytes <= 0
    val exhausted: Boolean get() = !unlimited && remainingBytes <= 0
}

data class FirefoxStatus(
    val entitled: Boolean,
    val quota: FirefoxQuota?,
)

data class FirefoxProxyPass(
    val token: String,
    val expiresAtMs: Long,
    val quota: FirefoxQuota?,
)

data class FirefoxServer(
    val countryCode: String,
    val countryName: String,
    val city: String,
    val hostname: String,
    val port: Int = 443,
    val protocols: List<String> = emptyList(),
    val quarantined: Boolean = false,
    val locked: Boolean = false,
) {
    val label: String
        get() = listOf(countryName.ifBlank { countryCode }, city)
            .filter { it.isNotBlank() }.joinToString(" · ")

    /** Local SOCKS endpoint the TUN bridges onto (FirefoxController). */
    fun toServerConfig(socksPort: Int = FirefoxMeta.SOCKS_PORT): ServerConfig = ServerConfig(
        protocol = Protocol.SOCKS,
        remark = "Firefox · $label",
        address = "127.0.0.1",
        port = socksPort,
    )
}

class FirefoxResult(
    val auth: FirefoxStoredAuth,
    val status: FirefoxStatus,
    val servers: List<FirefoxServer>,
)

/**
 * Control plane. [socksPort] routes every call through a local SOCKS5
 * (Over Aether) — needed where Guardian/FxA answer 451 or are
 * filtered; null = direct.
 */
@OptIn(ExperimentalEncodingApi::class)
class FirefoxApi(private val socksPort: Int? = null) {

    /**
     * Email + password sign-in. Throws [FirefoxVerificationException]
     * when FxA demands TOTP / an emailed code / email confirmation;
     * verify via [verifyTotp] / [verifyEmailCode] / polling
     * [emailVerified], then continue with the carried auth.
     */
    suspend fun login(email: String, password: String): FirefoxStoredAuth {
        val cleanEmail = email.trim().lowercase()
        if (!cleanEmail.contains('@') || password.isEmpty()) {
            throw FirefoxException(FirefoxError.BAD_CREDENTIALS, "email/password missing")
        }
        val authPw = fxAuthPw(cleanEmail, password)
        val body = """{"email":${fxJsonString(cleanEmail)},"authPW":"${authPw.toHex()}",""" +
            """"reason":"login"}"""
        val response = call("POST", "${FirefoxMeta.FXA_BASE}/account/login", jsonHeaders(), body)
        val parsed = fxParseObject(response.body)
        if (response.code !in 200..299 || parsed == null) {
            throw fxLoginError(response.code, parsed)
        }
        val sessionToken = parsed.fxStr("sessionToken")
        if (sessionToken.isBlank()) throw FirefoxException(FirefoxError.CONFIG, "no sessionToken")
        val auth = FirefoxStoredAuth(
            email = cleanEmail,
            uid = parsed.fxStr("uid"),
            sessionToken = sessionToken,
        )
        val verificationMethod = parsed.fxStr("verificationMethod")
        val verified = (parsed["verified"] as? JsonPrimitive)?.booleanOrNull ?: true
        when {
            verificationMethod.contains("totp", ignoreCase = true) ->
                throw FirefoxVerificationException("totp", auth)
            verificationMethod.contains("email", ignoreCase = true) ->
                throw FirefoxVerificationException("email-code", auth)
            !verified -> throw FirefoxVerificationException("email-confirm", auth)
        }
        return auth
    }

    /** TOTP second factor for a session from [login]. UNVERIFIED shape. */
    suspend fun verifyTotp(auth: FirefoxStoredAuth, code: String): FirefoxStoredAuth {
        val body = """{"code":${fxJsonString(code.trim())}}"""
        val response = hawkCall(auth, "POST", "/session/verify/totp", body)
        if (response.code !in 200..299) {
            throw FirefoxException(FirefoxError.VERIFICATION_REQUIRED, "HTTP ${response.code}")
        }
        return auth
    }

    /** Emailed sign-in code for a session from [login]. UNVERIFIED shape. */
    suspend fun verifyEmailCode(auth: FirefoxStoredAuth, code: String): FirefoxStoredAuth {
        val body = """{"code":${fxJsonString(code.trim())}}"""
        val response = hawkCall(auth, "POST", "/session/verify/email", body)
        if (response.code !in 200..299) {
            throw FirefoxException(FirefoxError.VERIFICATION_REQUIRED, "HTTP ${response.code}")
        }
        return auth
    }

    /** True once the account email is confirmed (poll after signup). */
    suspend fun emailVerified(auth: FirefoxStoredAuth): Boolean {
        val response = hawkCall(auth, "GET", "/recovery_email/status", null)
        val parsed = fxParseObject(response.body) ?: return false
        if (response.code == 401) throw FirefoxException(FirefoxError.EXPIRED)
        return (parsed["verified"] as? JsonPrimitive)?.booleanOrNull ?: false
    }

    /** Mint (or reuse) the OAuth token Guardian accepts. */
    suspend fun ensureOAuth(auth: FirefoxStoredAuth, force: Boolean = false): FirefoxStoredAuth {
        if (!force && auth.oauthFresh) return auth
        val body = """{"client_id":"${FirefoxMeta.CLIENT_ID}",""" +
            """"scope":${fxJsonString(FirefoxMeta.SCOPE)},"ttl":3600}"""
        val response = hawkCall(auth, "POST", "/oauth/token", body)
        val parsed = fxParseObject(response.body)
        if (response.code == 401) throw FirefoxException(FirefoxError.EXPIRED, "session rejected")
        val token = parsed?.fxStr("access_token").orEmpty()
            .ifBlank { parsed?.fxStr("accessToken").orEmpty() }
        if (response.code !in 200..299 || token.isBlank()) {
            throw FirefoxException(
                FirefoxError.CONFIG,
                "oauth mint HTTP ${response.code} ${parsed?.fxStr("message").orEmpty()}",
            )
        }
        val ttlSec = parsed?.fxLong("expires_in") ?: parsed?.fxLong("ttl") ?: 3600
        return auth.copy(
            oauthToken = token,
            oauthExpiresAtMs = currentTimeMillis() + ttlSec * 1000,
        )
    }

    /**
     * Entitlement + quota. 404 = account unknown to Guardian (not
     * enrolled / not entitled); 451 = region blocked, retry Over
     * Aether. Returns the (possibly re-minted) auth alongside.
     */
    suspend fun status(authIn: FirefoxStoredAuth): Pair<FirefoxStoredAuth, FirefoxStatus> {
        var auth = ensureOAuth(authIn)
        var response = guardianCall(auth, "/api/v1/fpn/status")
        if (response.code == 401) {
            auth = ensureOAuth(auth, force = true)
            response = guardianCall(auth, "/api/v1/fpn/status")
        }
        fxGuardianError(response.code)?.let { throw it }
        val parsed = fxParseObject(response.body)
        val quota = fxQuotaFrom(parsed, response.headers)
        val entitled = when {
            response.code == 404 -> false
            parsed == null -> response.code in 200..299
            else -> fxEntitled(parsed)
        }
        return fxWithQuota(auth, quota) to FirefoxStatus(entitled, quota)
    }

    /** Fresh ProxyPass JWT for the Fastly CONNECT data plane. */
    suspend fun fetchProxyPass(authIn: FirefoxStoredAuth): Pair<FirefoxStoredAuth, FirefoxProxyPass> {
        var auth = ensureOAuth(authIn)
        var response = guardianCall(auth, "/api/v1/fpn/token")
        if (response.code == 401) {
            auth = ensureOAuth(auth, force = true)
            response = guardianCall(auth, "/api/v1/fpn/token")
        }
        fxGuardianError(response.code)?.let { throw it }
        val parsed = fxParseObject(response.body)
        val token = listOf("token", "proxyPass", "proxy_pass", "pass", "jwt")
            .firstNotNullOfOrNull { key -> parsed?.fxStr(key)?.takeIf { it.isNotBlank() } }
            ?: response.body.trim().takeIf { it.count { c -> c == '.' } == 2 }.orEmpty()
        if (token.isBlank()) {
            throw FirefoxException(FirefoxError.CONFIG, "no ProxyPass in HTTP ${response.code}")
        }
        val expiresAtMs = fxJwtExpiryMs(token)
            ?: (currentTimeMillis() + 15 * 60_000)
        val quota = fxQuotaFrom(parsed, response.headers)
        if (quota?.exhausted == true) throw FirefoxException(FirefoxError.QUOTA_EXHAUSTED)
        val updated = fxWithQuota(auth, quota).copy(
            proxyPass = token,
            proxyPassExpiresAtMs = expiresAtMs,
        )
        return updated to FirefoxProxyPass(token, expiresAtMs, quota)
    }

    /** Remote Settings exit list; no auth needed. */
    suspend fun fetchServers(): List<FirefoxServer> {
        val response = call(
            "GET", FirefoxMeta.SERVER_LIST_URL,
            mapOf("Accept" to "application/json", "User-Agent" to FX_USER_AGENT), null,
        )
        if (response.code !in 200..299) {
            throw FirefoxException(FirefoxError.NETWORK, "serverlist HTTP ${response.code}")
        }
        val servers = parseServerList(response.body)
        if (servers.isEmpty()) throw FirefoxException(FirefoxError.NO_SERVERS)
        return servers
    }

    /** Status + servers in one go, for the account sheet / refresh. */
    suspend fun refresh(auth: FirefoxStoredAuth): FirefoxResult {
        val (updated, status) = status(auth)
        if (!status.entitled) throw FirefoxException(FirefoxError.NOT_ENTITLED)
        return FirefoxResult(updated, status, fetchServers())
    }

    // -- transport ----------------------------------------------------

    private fun jsonHeaders(): Map<String, String> = mapOf(
        "Content-Type" to "application/json",
        "Accept" to "application/json",
        // FxA answers 406 to locales it does not serve; pin en-US.
        // Origin/Referer make the call look like the official
        // accounts page, which is what onepw login expects.
        "Accept-Language" to "en-US",
        "Origin" to "https://accounts.firefox.com",
        "Referer" to "https://accounts.firefox.com/",
        "User-Agent" to FX_USER_AGENT,
    )

    private suspend fun call(
        method: String,
        url: String,
        headers: Map<String, String>,
        body: String?,
    ) = try {
        httpJson(method, url, headers, body, socksPort = socksPort)
    } catch (e: Exception) {
        throw FirefoxException(FirefoxError.NETWORK, e.message.orEmpty())
    }

    private suspend fun guardianCall(auth: FirefoxStoredAuth, path: String) = call(
        "GET", FirefoxMeta.GUARDIAN_BASE + path,
        mapOf(
            "Authorization" to "Bearer ${auth.oauthToken}",
            "Accept" to "application/json",
            "User-Agent" to FX_USER_AGENT,
        ),
        null,
    )

    private suspend fun hawkCall(
        auth: FirefoxStoredAuth,
        method: String,
        path: String,
        body: String?,
    ): dev.cluvex.zedsecure.platform.HttpTextResponse {
        val headers = jsonHeaders().toMutableMap()
        headers["Authorization"] = fxHawkHeader(auth.sessionToken, method, path, body)
        return call(method, FirefoxMeta.FXA_BASE + path, headers, body)
    }

    private fun fxGuardianError(code: Int): FirefoxException? = when (code) {
        451 -> FirefoxException(
            FirefoxError.REGION_BLOCKED,
            "Guardian answered 451; retry Over Aether",
        )
        403 -> FirefoxException(FirefoxError.NOT_ENTITLED, "Guardian HTTP 403")
        429 -> FirefoxException(FirefoxError.QUOTA_EXHAUSTED, "Guardian HTTP 429")
        in 500..599 -> FirefoxException(FirefoxError.NETWORK, "Guardian HTTP $code")
        else -> null
    }

    private fun fxLoginError(code: Int, parsed: JsonObject?): FirefoxException {
        val errno = parsed?.fxLong("errno") ?: 0
        val message = parsed?.fxStr("message").orEmpty()
        return when {
            code == 451 || code == 406 -> FirefoxException(
                FirefoxError.REGION_BLOCKED,
                "FxA HTTP $code; try Over Aether or another tunnel first",
            )
            // FxA errno: 102 unknown account, 103 incorrect password,
            // 104 unconfirmed account, 125 blocked, 149 cannot login.
            errno == 102L || errno == 103L ->
                FirefoxException(FirefoxError.BAD_CREDENTIALS, message.ifBlank { "HTTP $code" })
            errno == 104L -> FirefoxException(FirefoxError.EMAIL_UNVERIFIED, message)
            errno == 125L || errno == 149L || code == 429 ->
                FirefoxException(FirefoxError.REGION_BLOCKED, message.ifBlank { "HTTP $code" })
            else -> FirefoxException(FirefoxError.CONFIG, message.ifBlank { "HTTP $code errno $errno" })
        }
    }

    private fun fxWithQuota(auth: FirefoxStoredAuth, quota: FirefoxQuota?): FirefoxStoredAuth =
        if (quota == null) auth else auth.copy(
            quotaMaxBytes = quota.maxBytes,
            quotaRemainingBytes = quota.remainingBytes,
            quotaResetIso = quota.resetIso,
        )

    companion object {
        private const val FX_USER_AGENT =
            "Mozilla/5.0 (Android 15; Mobile; rv:140.0) Gecko/140.0 Firefox/140.0"

        /**
         * Tolerant vpn-serverlist parser. Expected nesting is
         * records[].countries[] -> cities[] -> servers[], but field
         * names/nesting have shifted before, so this walks any
         * object tree carrying country/city context down to objects
         * with a hostname. Quarantined/locked exits are kept (the UI
         * may show them) but [selectServer] skips them.
         */
        fun parseServerList(body: String): List<FirefoxServer> {
            val root = runCatching { Json.parseToJsonElement(body) }.getOrNull() ?: return emptyList()
            val out = mutableListOf<FirefoxServer>()
            fun walk(
                element: JsonElement,
                countryCode: String,
                countryName: String,
                city: String,
                locked: Boolean,
            ) {
                when (element) {
                    is JsonArray -> element.forEach { walk(it, countryCode, countryName, city, locked) }
                    is JsonObject -> {
                        val code = element.fxStr("countryCode").ifBlank { element.fxStr("code") }
                            .ifBlank { countryCode }
                        val name = element.fxStr("countryName")
                            .ifBlank { if (element.containsKey("cities")) element.fxStr("name") else "" }
                            .ifBlank { countryName }
                        val cityHere = element.fxStr("city").ifBlank {
                            if (element.containsKey("servers")) element.fxStr("name") else ""
                        }.ifBlank { city }
                        val lockedHere = locked ||
                            (element["locked"] as? JsonPrimitive)?.booleanOrNull == true
                        val hostname = element.fxStr("hostname").ifBlank { element.fxStr("host") }
                        if (hostname.isNotBlank() && hostname.contains('.')) {
                            out += FirefoxServer(
                                countryCode = code.uppercase(),
                                countryName = name,
                                city = cityHere,
                                hostname = hostname,
                                port = (element.fxLong("port") ?: 443).toInt()
                                    .takeIf { it in 1..65535 } ?: 443,
                                protocols = (element["protocols"] as? JsonArray)
                                    .orEmpty().mapNotNull {
                                        (it as? JsonPrimitive)?.contentOrNull
                                    },
                                quarantined =
                                    (element["quarantined"] as? JsonPrimitive)?.booleanOrNull == true,
                                locked = lockedHere,
                            )
                        }
                        element.values.forEach { walk(it, code, name, cityHere, lockedHere) }
                    }
                    else -> Unit
                }
            }
            walk(root, "", "", "", false)
            return out.distinctBy { it.hostname to it.port }
                .sortedWith(compareBy({ it.countryCode }, { it.city }, { it.hostname }))
        }

        /**
         * Pick an exit for [settings]: exact hostname, else
         * country+city, else country, else first usable. Null when
         * the list has nothing usable (all quarantined/locked).
         */
        fun selectServer(
            servers: List<FirefoxServer>,
            settings: FirefoxProfileSettings,
        ): FirefoxServer? {
            val usable = servers.filter { !it.quarantined && !it.locked }
            if (usable.isEmpty()) return null
            if (settings.hostname.isNotBlank()) {
                usable.firstOrNull { it.hostname.equals(settings.hostname, ignoreCase = true) }
                    ?.let { return it }
            }
            val byCountry = usable.filter {
                settings.countryCode.isBlank() ||
                    it.countryCode.equals(settings.countryCode, ignoreCase = true)
            }
            if (settings.city.isNotBlank()) {
                byCountry.firstOrNull { it.city.equals(settings.city, ignoreCase = true) }
                    ?.let { return it }
            }
            return byCountry.firstOrNull() ?: usable.first()
        }
    }
}

// -- onepw / HAWK crypto (pure, on the platform sha256) ---------------

private fun fxHmacSha256(key: ByteArray, data: ByteArray): ByteArray {
    val block = if (key.size > 64) sha256(key) else key
    val padded = ByteArray(64)
    block.copyInto(padded)
    val inner = ByteArray(64) { (padded[it].toInt() xor 0x36).toByte() }
    val outer = ByteArray(64) { (padded[it].toInt() xor 0x5c).toByte() }
    return sha256(outer + sha256(inner + data))
}

private fun fxPbkdf2Sha256(password: ByteArray, salt: ByteArray, rounds: Int, size: Int): ByteArray {
    val out = ByteArray(size)
    var blockIndex = 1
    var offset = 0
    while (offset < size) {
        var u = fxHmacSha256(
            password,
            salt + byteArrayOf(
                (blockIndex ushr 24).toByte(), (blockIndex ushr 16).toByte(),
                (blockIndex ushr 8).toByte(), blockIndex.toByte(),
            ),
        )
        val t = u.copyOf()
        repeat(rounds - 1) {
            u = fxHmacSha256(password, u)
            for (i in t.indices) t[i] = (t[i].toInt() xor u[i].toInt()).toByte()
        }
        val take = minOf(t.size, size - offset)
        t.copyInto(out, offset, 0, take)
        offset += take
        blockIndex++
    }
    return out
}

private fun fxHkdfSha256(ikm: ByteArray, info: String, size: Int): ByteArray {
    val prk = fxHmacSha256(ByteArray(32), ikm)
    val infoBytes = info.encodeToByteArray()
    val out = ByteArray(size)
    var t = ByteArray(0)
    var offset = 0
    var counter = 1
    while (offset < size) {
        t = fxHmacSha256(prk, t + infoBytes + byteArrayOf(counter.toByte()))
        val take = minOf(t.size, size - offset)
        t.copyInto(out, offset, 0, take)
        offset += take
        counter++
    }
    return out
}

/** onepw authPW; validated against Mozilla's published test vector. */
internal fun fxAuthPw(email: String, password: String): ByteArray {
    val quickStretched = fxPbkdf2Sha256(
        password.encodeToByteArray(),
        "identity.mozilla.com/picl/v1/quickStretch:$email".encodeToByteArray(),
        rounds = 1000,
        size = 32,
    )
    return fxHkdfSha256(quickStretched, "identity.mozilla.com/picl/v1/authPW", 32)
}

@OptIn(ExperimentalEncodingApi::class)
private fun fxHawkHeader(
    sessionTokenHex: String,
    method: String,
    path: String,
    body: String?,
): String {
    val token = sessionTokenHex.hexToBytes()
    val derived = fxHkdfSha256(token, "identity.mozilla.com/picl/v1/sessionToken", 64)
    val tokenId = derived.copyOfRange(0, 32).toHex()
    val reqHmacKey = derived.copyOfRange(32, 64)
    val ts = currentTimeMillis() / 1000
    val nonce = secureRandomBytes(6).toHex()
    val payloadHash = if (body == null) "" else Base64.encode(
        sha256("hawk.1.payload\napplication/json\n$body\n".encodeToByteArray()),
    )
    val normalized = "hawk.1.header\n$ts\n$nonce\n${method.uppercase()}\n$path\n" +
        "api.accounts.firefox.com\n443\n$payloadHash\n\n"
    val mac = Base64.encode(fxHmacSha256(reqHmacKey, normalized.encodeToByteArray()))
    return "Hawk id=\"$tokenId\", ts=\"$ts\", nonce=\"$nonce\"" +
        (if (payloadHash.isEmpty()) "" else ", hash=\"$payloadHash\"") +
        ", mac=\"$mac\""
}

// -- tolerant JSON helpers ---------------------------------------------

private fun fxParseObject(body: String): JsonObject? =
    runCatching { Json.parseToJsonElement(body) as? JsonObject }.getOrNull()

private fun JsonObject.fxStr(key: String): String =
    (this[key] as? JsonPrimitive)?.contentOrNull.orEmpty()

private fun JsonObject.fxLong(key: String): Long? {
    val primitive = this[key] as? JsonPrimitive ?: return null
    return primitive.longOrNull ?: primitive.contentOrNull?.toLongOrNull()
}

private fun JsonArray?.orEmpty(): JsonArray = this ?: JsonArray(emptyList())

private fun fxJsonString(value: String): String = buildString {
    append('"')
    for (c in value) {
        when (c) {
            '"' -> append("\\\"")
            '\\' -> append("\\\\")
            '\n' -> append("\\n")
            '\r' -> append("\\r")
            '\t' -> append("\\t")
            else -> if (c.code < 0x20) append("\\u").append(c.code.toString(16).padStart(4, '0'))
            else append(c)
        }
    }
    append('"')
}

private fun fxEntitled(obj: JsonObject): Boolean {
    for (key in listOf("entitled", "isEntitled", "active", "subscribed", "enrolled")) {
        (obj[key] as? JsonPrimitive)?.booleanOrNull?.let { return it }
    }
    val entitlement = obj["entitlement"] as? JsonObject
    if (entitlement != null) return fxEntitled(entitlement)
    // A status object carrying quota/usage implies entitlement.
    return fxQuotaFrom(obj, emptyMap()) != null
}

private fun fxQuotaFrom(obj: JsonObject?, headers: Map<String, String>): FirefoxQuota? {
    fun longIn(source: JsonObject?, keys: List<String>): Long? {
        if (source == null) return null
        for (key in keys) source.fxLong(key)?.let { return it }
        for (nestedKey in listOf("usage", "quota", "bandwidth", "entitlement")) {
            (source[nestedKey] as? JsonObject)?.let { nested ->
                for (key in keys) nested.fxLong(key)?.let { return it }
            }
        }
        return null
    }
    fun strIn(source: JsonObject?, keys: List<String>): String {
        if (source == null) return ""
        for (key in keys) source.fxStr(key).takeIf { it.isNotBlank() }?.let { return it }
        for (nestedKey in listOf("usage", "quota", "bandwidth", "entitlement")) {
            (source[nestedKey] as? JsonObject)?.let { nested ->
                for (key in keys) nested.fxStr(key).takeIf { it.isNotBlank() }?.let { return it }
            }
        }
        return ""
    }
    fun headerLong(needles: List<String>): Long? {
        for ((name, value) in headers) {
            val lower = name.lowercase()
            if (needles.all { lower.contains(it) }) value.trim().toLongOrNull()?.let { return it }
        }
        return null
    }
    val max = longIn(obj, listOf("max", "maxBytes", "maxDataBytes", "limit", "total"))
        ?: headerLong(listOf("max"))
    val remaining = longIn(
        obj,
        listOf("remaining", "remainingBytes", "remainingDataBytes", "bytesRemaining"),
    ) ?: headerLong(listOf("remaining"))
    if (max == null && remaining == null) return null
    val reset = strIn(obj, listOf("reset", "resetDate", "resetsAt", "reset_at"))
        .ifBlank {
            headers.entries.firstOrNull { it.key.lowercase().contains("reset") }?.value.orEmpty()
        }
    return FirefoxQuota(
        maxBytes = max ?: FirefoxMeta.FREE_QUOTA_BYTES,
        remainingBytes = remaining ?: (max ?: FirefoxMeta.FREE_QUOTA_BYTES),
        resetIso = reset,
    )
}

@OptIn(ExperimentalEncodingApi::class)
private fun fxJwtExpiryMs(jwt: String): Long? {
    val parts = jwt.split('.')
    if (parts.size != 3) return null
    val payload = runCatching {
        val padded = parts[1].replace('-', '+').replace('_', '/')
            .let { it + "=".repeat((4 - it.length % 4) % 4) }
        Base64.decode(padded).decodeToString()
    }.getOrNull() ?: return null
    val exp = fxParseObject(payload)?.fxLong("exp") ?: return null
    return exp * 1000
}

private fun ByteArray.toHex(): String =
    joinToString("") { (it.toInt() and 0xff).toString(16).padStart(2, '0') }

private fun String.hexToBytes(): ByteArray {
    val clean = trim()
    if (clean.length % 2 != 0) return ByteArray(0)
    return ByteArray(clean.length / 2) { i ->
        clean.substring(i * 2, i * 2 + 2).toIntOrNull(16)?.toByte() ?: 0
    }
}
