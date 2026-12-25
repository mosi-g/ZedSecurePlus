package dev.cluvex.zedsecure.domain.config

import dev.cluvex.zedsecure.crypto.GatewayCrypto
import dev.cluvex.zedsecure.crypto.WireGuardKeys
import dev.cluvex.zedsecure.platform.AppInfo
import dev.cluvex.zedsecure.platform.secureRandomBytes
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.put

/**
 * Amnezia Free through the Amnezia API gateway, mechanism learned
 * from the current amnezia-client (gatewayController /
 * subscriptionController / gatewayPayloadBuilder) and its libagw
 * gateway SDK (v1.0.8, envelope.go / client.go / transport.go),
 * code written from scratch:
 *
 *   POST http://gw.amnezia.org:80/v1/config
 *   body  {"key_payload": base64(RSA-PKCS1v15(gatewayPub, keysJson)),
 *          "api_payload": base64(AES-256-CBC(key, iv[0..16], payloadJson))}
 *   keysJson = {"aes_key": b64(32 random bytes),
 *               "aes_iv":  b64(32 random bytes, only first 16 used),
 *               "aes_salt": b64(8 random bytes, transmitted, unused)}
 *   reply body is raw AES-256-CBC ciphertext under the same key/IV
 *   (not base64, not JSON), decrypting to a JSON document. API errors
 *   ride inside that document as {"http_status": N, "message": ...}:
 *   402 + captcha_id/captcha_image = solve the captcha and re-POST
 *   with captcha_id/captcha_solution, 402 invalid_captcha /
 *   refresh_captcha, 428 = email sign-in required, 429 rate limited.
 *
 *   payloadJson (import): os_version, app_version, cli_name,
 *   app_language, installation_uuid, user_country_code,
 *   service_type="amnezia-free", service_protocol="awg",
 *   public_key=<locally generated WireGuard public key>.
 *   Refresh adds server_country_code, auth_data={"api_key": ...}
 *   from the issued config, and a fresh public_key.
 *
 *   Success: {"config": "<vpn key>", "service_info": {...}}. The vpn
 *   key decodes (base64url, optional 4-byte prefix + zlib) to the
 *   server-config JSON; "$WIREGUARD_CLIENT_PRIVATE_KEY" in it is
 *   replaced with the local private key, whose public half was sent.
 *   The AWG container's native conf is taken verbatim, so the split
 *   AllowedIPs the gateway issued are preserved exactly.
 *
 * NOT verifiable from public source, by design of upstream: the
 * production gateway RSA public key and the S3 proxy-failover
 * endpoints are injected into amnezia-client at build time
 * (PROD_AGW_PUBLIC_KEY_B64 / PROD_S3_ENDPOINT env in
 * client/CMakeLists.txt) and are not in the repository. This layer
 * therefore takes the PEM as configuration ([AmneziaFreeApi]
 * constructor / ConfigRepository.setAmneziaGatewayPublicKeyPem) and
 * fails with [AmneziaFreeError.MISSING_PUBLIC_KEY] when it is absent
 * instead of guessing a key. Direct gateway access only: the
 * proxy-failover machinery needs those same unpublished endpoints.
 *
 * The reply is binary, so the text HTTP helpers cannot carry it
 * (they UTF-8-decode the body). The transport is injected
 * ([AmneziaGatewayTransport]); without one the call fails with
 * [AmneziaFreeError.TRANSPORT_UNAVAILABLE]. The platform layer needs
 * a bytes-returning POST (see the wiring notes for the parent).
 */
object AmneziaFree {
    const val GATEWAY_BASE_URL = "http://gw.amnezia.org:80/"
    const val CONFIG_PATH = "v1/config"
    const val SERVICE_TYPE = "amnezia-free"
    const val SERVICE_PROTOCOL = "awg"
    const val PRIVATE_KEY_PLACEHOLDER = "\$WIREGUARD_CLIENT_PRIVATE_KEY"

    /**
     * Production gateway RSA public key (PKIX PEM). Empty on purpose:
     * upstream injects it at build time and does not publish it in
     * source. Supply it through configuration, never by guessing.
     */
    const val GATEWAY_PUBLIC_KEY_PEM = ""

    const val MAX_RESPONSE_BYTES = 4 * 1024 * 1024
    const val MAX_CONFIG_CHARS = 2 * 1024 * 1024
    const val MAX_CAPTCHA_IMAGE_CHARS = 2 * 1024 * 1024
}

enum class AmneziaFreeError {
    MISSING_PUBLIC_KEY,
    TRANSPORT_UNAVAILABLE,
    NETWORK,
    DECRYPT,
    CAPTCHA_REQUIRED,
    CAPTCHA_INVALID,
    CAPTCHA_REFRESH,
    EMAIL_REQUIRED,
    RATE_LIMITED,
    SUBSCRIPTION_NOT_ACTIVE,
    EXPIRED,
    CONFIG_LIMIT,
    NOT_FOUND,
    HTTP,
    CONFIG,
}

class AmneziaFreeException(
    val error: AmneziaFreeError,
    val detail: String = "",
    val captcha: AmneziaCaptcha? = null,
) : Exception("Amnezia Free $error" + if (detail.isBlank()) "" else ": $detail")

/** A captcha the user must solve; [imageBase64] is shown by the sheet. */
data class AmneziaCaptcha(
    val id: String,
    val imageBase64: String,
    val hint: String = "",
)

/**
 * State that must survive a captcha round-trip: the locally generated
 * WireGuard keypair (the gateway issues the config for its public
 * half, so the same pair must be reused after solving) plus the
 * request context. Held by the sheet in memory only, never persisted.
 */
class AmneziaFreePending internal constructor(
    val userCountryCode: String,
    val serverCountryCode: String,
    val authDataJson: String,
    internal val privateKey: String,
    internal val publicKey: String,
) {
    override fun toString(): String =
        "AmneziaFreePending(user=$userCountryCode, server=$serverCountryCode, key=redacted)"
}

/** Thrown by refresh paths that cannot show a captcha themselves. */
class AmneziaCaptchaRequiredException(
    val captcha: AmneziaCaptcha,
    val pending: AmneziaFreePending,
) : Exception("Amnezia Free captcha required")

data class AmneziaCountry(
    val code: String,
    val name: String,
    val protocols: List<String>,
)

class AmneziaFreeResult(
    /** Ready-to-install AWG server config (split AllowedIPs preserved). */
    val serverConfig: ServerConfig,
    val description: String,
    val hostName: String,
    val userCountryCode: String,
    val serverCountryCode: String,
    /** auth_data object JSON from the issued config; store sealed. */
    val authDataJson: String,
    /** public_key.expires_at (or subscription end), epoch ms; null if absent. */
    val expiresAtMs: Long?,
    val availableCountries: List<AmneziaCountry>,
) {
    override fun toString(): String =
        "AmneziaFreeResult(host=$hostName, server=$serverCountryCode, expiresAtMs=$expiresAtMs)"
}

sealed interface AmneziaFreeOutcome {
    data class Done(val result: AmneziaFreeResult) : AmneziaFreeOutcome

    /**
     * The gateway wants a captcha (first ask, a wrong answer, or a
     * refresh of the image). Show [captcha] to the user, then call
     * again with the same [pending] and the solved text.
     */
    data class Captcha(
        val captcha: AmneziaCaptcha,
        val pending: AmneziaFreePending,
        val invalid: Boolean = false,
    ) : AmneziaFreeOutcome
}

/** Raw gateway reply: HTTP status plus the still-encrypted body bytes. */
class AmneziaGatewayResponse(val code: Int, val body: ByteArray)

/**
 * Bytes-carrying POST to the gateway. Implementations must return the
 * response body undecoded (it is AES-CBC ciphertext) and must not
 * follow the request anywhere else. Throwing is reported as
 * [AmneziaFreeError.NETWORK].
 */
fun interface AmneziaGatewayTransport {
    suspend fun post(
        url: String,
        headers: Map<String, String>,
        body: String,
    ): AmneziaGatewayResponse
}

@OptIn(ExperimentalEncodingApi::class)
class AmneziaFreeApi(
    private val gatewayPublicKeyPem: String = AmneziaFree.GATEWAY_PUBLIC_KEY_PEM,
    private val transport: AmneziaGatewayTransport? = null,
    private val installationUuid: String,
    private val cliName: String = "ZedSecure",
    private val appVersion: String = AppInfo.versionName,
    private val osVersion: String = "android",
    private val appLanguage: String = "en",
    private val gatewayBaseUrl: String = AmneziaFree.GATEWAY_BASE_URL,
) {
    private val json = Json { ignoreUnknownKeys = true; isLenient = true }

    /**
     * Import (no [authDataJson]) or refresh (with the stored
     * auth_data) one Amnezia Free AWG config. A fresh WireGuard
     * keypair is generated unless [pending] carries one from a
     * captcha round-trip. [userCountryCode] is the user's country
     * (ISO, e.g. "IR"); [serverCountryCode] is only sent when
     * non-blank (refresh / explicit pick), matching upstream import.
     */
    suspend fun requestConfig(
        userCountryCode: String,
        serverCountryCode: String = "",
        authDataJson: String = "",
        isConnectEvent: Boolean = false,
        captchaId: String = "",
        captchaSolution: String = "",
        pending: AmneziaFreePending? = null,
    ): AmneziaFreeOutcome {
        val userCountry = userCountryCode.trim().uppercase()
        if (userCountry.length != 2 || userCountry.any { it !in 'A'..'Z' }) {
            throw AmneziaFreeException(AmneziaFreeError.CONFIG, "user_country_code is required")
        }
        if (gatewayPublicKeyPem.isBlank()) {
            throw AmneziaFreeException(
                AmneziaFreeError.MISSING_PUBLIC_KEY,
                "gateway public key is not configured (upstream injects it at build time)",
            )
        }
        val sender = transport ?: throw AmneziaFreeException(
            AmneziaFreeError.TRANSPORT_UNAVAILABLE,
            "no bytes-carrying HTTP transport is wired for the gateway",
        )
        val state = pending ?: run {
            val keyPair = WireGuardKeys.generate()
            AmneziaFreePending(
                userCountryCode = userCountry,
                serverCountryCode = serverCountryCode.trim().uppercase(),
                authDataJson = authDataJson,
                privateKey = keyPair.privateKey,
                publicKey = keyPair.publicKey,
            )
        }

        val payload = buildPayload(
            state = state,
            isConnectEvent = isConnectEvent,
            captchaId = captchaId,
            captchaSolution = captchaSolution,
        )
        val envelope = buildEnvelope(payload)
        val url = gatewayBaseUrl.trimEnd('/') + "/" + AmneziaFree.CONFIG_PATH
        val response = try {
            sender.post(
                url,
                mapOf(
                    "Content-Type" to "application/json",
                    "X-Client-Request-ID" to newUuid(),
                ),
                envelope.body,
            )
        } catch (e: AmneziaFreeException) {
            throw e
        } catch (e: Exception) {
            throw AmneziaFreeException(AmneziaFreeError.NETWORK, e.message.orEmpty())
        }
        if (response.body.size > AmneziaFree.MAX_RESPONSE_BYTES) {
            throw AmneziaFreeException(AmneziaFreeError.CONFIG, "gateway reply is too large")
        }
        val plain = try {
            GatewayCrypto.aesCbcDecrypt(envelope.key, envelope.iv, response.body)
        } catch (e: Exception) {
            throw AmneziaFreeException(
                AmneziaFreeError.DECRYPT,
                "gateway reply did not decrypt (HTTP ${response.code})",
            )
        }
        val root = runCatching {
            json.parseToJsonElement(plain.decodeToString()) as? JsonObject
        }.getOrNull() ?: throw AmneziaFreeException(
            AmneziaFreeError.CONFIG,
            "gateway reply is not a JSON object",
        )
        return handleResponse(root, state)
    }

    private fun buildPayload(
        state: AmneziaFreePending,
        isConnectEvent: Boolean,
        captchaId: String,
        captchaSolution: String,
    ): String {
        val payload = buildJsonObject {
            put("os_version", osVersion)
            put("app_version", appVersion)
            put("cli_name", cliName)
            if (appLanguage.isNotBlank()) put("app_language", appLanguage)
            if (installationUuid.isNotBlank()) put("installation_uuid", installationUuid)
            put("user_country_code", state.userCountryCode)
            if (state.serverCountryCode.isNotBlank()) {
                put("server_country_code", state.serverCountryCode)
            }
            put("service_type", AmneziaFree.SERVICE_TYPE)
            put("service_protocol", AmneziaFree.SERVICE_PROTOCOL)
            put("public_key", state.publicKey)
            val authData = state.authDataJson.trim()
            if (authData.isNotEmpty()) {
                val parsed = runCatching { json.parseToJsonElement(authData) as? JsonObject }
                    .getOrNull()
                if (parsed != null && parsed.isNotEmpty()) put("auth_data", parsed)
            }
            if (captchaId.isNotBlank()) put("captcha_id", captchaId)
            if (captchaSolution.isNotBlank()) {
                put("captcha_solution", normalizeCaptchaSolution(captchaSolution))
            }
            if (isConnectEvent) put("is_connect_event", true)
        }
        return Json.encodeToString(JsonObject.serializer(), payload)
    }

    private class Envelope(val body: String, val key: ByteArray, val iv: ByteArray)

    private fun buildEnvelope(payloadJson: String): Envelope {
        val publicKey = try {
            GatewayCrypto.parseRsaPublicKeyPem(gatewayPublicKeyPem)
        } catch (e: Exception) {
            throw AmneziaFreeException(
                AmneziaFreeError.MISSING_PUBLIC_KEY,
                "configured gateway public key does not parse: ${e.message.orEmpty()}",
            )
        }
        // libagw envelope.go: 32-byte key, 32-byte IV (CBC uses the
        // first 16), 8-byte salt that is transmitted but unused.
        val key = secureRandomBytes(32)
        val iv = secureRandomBytes(32)
        val salt = secureRandomBytes(8)
        val keysJson = Json.encodeToString(
            JsonObject.serializer(),
            buildJsonObject {
                put("aes_key", Base64.encode(key))
                put("aes_iv", Base64.encode(iv))
                put("aes_salt", Base64.encode(salt))
            },
        )
        val encryptedKeys = try {
            GatewayCrypto.rsaPkcs1v15Encrypt(publicKey, keysJson.encodeToByteArray())
        } catch (e: Exception) {
            throw AmneziaFreeException(AmneziaFreeError.CONFIG, "RSA envelope failed: ${e.message.orEmpty()}")
        }
        val encryptedPayload = GatewayCrypto.aesCbcEncrypt(
            key, iv, payloadJson.encodeToByteArray(),
        )
        val body = Json.encodeToString(
            JsonObject.serializer(),
            buildJsonObject {
                put("key_payload", Base64.encode(encryptedKeys))
                put("api_payload", Base64.encode(encryptedPayload))
            },
        )
        return Envelope(body, key, iv)
    }

    private fun handleResponse(root: JsonObject, state: AmneziaFreePending): AmneziaFreeOutcome {
        val httpStatus = (root["http_status"] as? JsonPrimitive)?.intOrNull ?: -1
        if (httpStatus >= 300) {
            val message = root.string("message").orEmpty()
            when {
                httpStatus == 402 && message.contains("refresh_captcha", ignoreCase = true) ->
                    return captchaOutcome(root, state, invalid = false, refresh = true)
                httpStatus == 402 && message.contains("invalid_captcha", ignoreCase = true) ->
                    return captchaOutcome(root, state, invalid = true, refresh = false)
                httpStatus == 402 && (root.containsKey("captcha_id") ||
                    root.containsKey("captcha_image") ||
                    message.contains("rate_limit_exceeded", ignoreCase = true)) ->
                    return captchaOutcome(root, state, invalid = false, refresh = false)
                httpStatus == 402 -> throw AmneziaFreeException(
                    AmneziaFreeError.SUBSCRIPTION_NOT_ACTIVE, message,
                )
                httpStatus == 428 -> throw AmneziaFreeException(
                    AmneziaFreeError.EMAIL_REQUIRED,
                    "the gateway requires email sign-in for Amnezia Free",
                )
                httpStatus == 429 -> throw AmneziaFreeException(
                    AmneziaFreeError.RATE_LIMITED, message,
                )
                httpStatus == 401 -> throw AmneziaFreeException(
                    AmneziaFreeError.EXPIRED, message.ifBlank { "session not accepted" },
                )
                httpStatus == 409 -> throw AmneziaFreeException(
                    AmneziaFreeError.CONFIG_LIMIT, message,
                )
                httpStatus == 404 -> throw AmneziaFreeException(
                    AmneziaFreeError.NOT_FOUND, message,
                )
                httpStatus == 422 -> throw AmneziaFreeException(
                    AmneziaFreeError.EXPIRED, message,
                )
                else -> throw AmneziaFreeException(
                    AmneziaFreeError.HTTP, "http_status $httpStatus $message".trim(),
                )
            }
        }
        return AmneziaFreeOutcome.Done(parseIssuedConfig(root, state))
    }

    private fun captchaOutcome(
        root: JsonObject,
        state: AmneziaFreePending,
        invalid: Boolean,
        refresh: Boolean,
    ): AmneziaFreeOutcome {
        val id = root.string("captcha_id").orEmpty()
        val image = root.string("captcha_image").orEmpty()
        if (id.isBlank() || image.isBlank() || image.length > AmneziaFree.MAX_CAPTCHA_IMAGE_CHARS) {
            throw AmneziaFreeException(
                when {
                    refresh -> AmneziaFreeError.CAPTCHA_REFRESH
                    invalid -> AmneziaFreeError.CAPTCHA_INVALID
                    else -> AmneziaFreeError.CAPTCHA_REQUIRED
                },
                "gateway asked for a captcha but sent no usable image",
            )
        }
        return AmneziaFreeOutcome.Captcha(
            captcha = AmneziaCaptcha(id = id, imageBase64 = image, hint = root.string("hint").orEmpty()),
            pending = state,
            invalid = invalid,
        )
    }

    private fun parseIssuedConfig(root: JsonObject, state: AmneziaFreePending): AmneziaFreeResult {
        val configField = root.string("config")?.takeIf { it.isNotBlank() }
            ?: throw AmneziaFreeException(AmneziaFreeError.CONFIG, "gateway reply has no config")
        if (configField.length > AmneziaFree.MAX_CONFIG_CHARS) {
            throw AmneziaFreeException(AmneziaFreeError.CONFIG, "issued config is too large")
        }
        val decoded = decodeVpnKey(configField)
            ?: throw AmneziaFreeException(AmneziaFreeError.CONFIG, "issued config does not decode")
        // Upstream substitutes the placeholder in the whole document
        // before parsing; do the same so every copy is filled.
        val substituted = decoded.replace(AmneziaFree.PRIVATE_KEY_PLACEHOLDER, state.privateKey)
        val serverJson = runCatching {
            json.parseToJsonElement(substituted) as? JsonObject
        }.getOrNull() ?: throw AmneziaFreeException(
            AmneziaFreeError.CONFIG, "issued config is not a JSON object",
        )

        val confText = extractAwgConf(substituted)
            ?: throw AmneziaFreeException(AmneziaFreeError.CONFIG, "issued config has no AWG profile")
        val parsed = runCatching { ConfigParser.parseWireguardConf(confText) }.getOrNull()
            ?: throw AmneziaFreeException(AmneziaFreeError.CONFIG, "issued AWG profile does not parse")
        if (parsed.peerPublicKey.isBlank() || parsed.address.isBlank()) {
            throw AmneziaFreeException(AmneziaFreeError.CONFIG, "issued AWG profile is incomplete")
        }
        // The private half is ours by construction; never trust a
        // different one coming back, and never drop the split
        // AllowedIPs or the AWG obfuscation parameters.
        val awg = if (parsed.awg.isEmpty) {
            AwgConfig.from(awgFieldsOf(serverJson))
        } else {
            parsed.awg
        }
        val serverConfig = parsed.copy(
            protocol = Protocol.AMNEZIAWG,
            secretKey = state.privateKey,
            awg = awg,
        )

        val apiConfig = serverJson["api_config"] as? JsonObject
        val authData = serverJson["auth_data"] as? JsonObject
        val expiresAt = parseIso8601Ms(
            ((apiConfig?.get("public_key") as? JsonObject)?.string("expires_at"))
                ?: ((apiConfig?.get("subscription") as? JsonObject)?.string("end_date")),
        )
        return AmneziaFreeResult(
            serverConfig = serverConfig,
            description = serverJson.string("description").orEmpty(),
            hostName = serverJson.string("hostName")?.takeIf { it.isNotBlank() }
                ?: serverConfig.address,
            userCountryCode = apiConfig?.string("user_country_code")
                ?.takeIf { it.isNotBlank() } ?: state.userCountryCode,
            serverCountryCode = apiConfig?.string("server_country_code").orEmpty()
                .uppercase().ifBlank { state.serverCountryCode },
            authDataJson = authData?.takeIf { it.isNotEmpty() }
                ?.let { Json.encodeToString(JsonObject.serializer(), it) }
                ?: state.authDataJson,
            expiresAtMs = expiresAt,
            availableCountries = availableCountriesOf(apiConfig),
        )
    }

    /**
     * The AWG native conf inside the issued server-config JSON, via
     * the existing Amnezia container reader. Falls back to building a
     * conf from the container fields when no native conf is present;
     * either way AllowedIPs come from the issued config verbatim.
     */
    private fun extractAwgConf(serverConfigJson: String): String? {
        val payload = AmneziaLink.parse(serverConfigJson)
        val items = (payload as? AmneziaLink.Payload.Configs)?.items.orEmpty()
        return items.map { it.text }
            .firstOrNull { ConfigParser.looksLikeWireguardConf(it) }
    }

    /** AWG obfuscation fields from containers[].awg and its last_config. */
    private fun awgFieldsOf(serverJson: JsonObject): Map<String, String> {
        val containers = (serverJson["containers"] as? JsonArray)
            ?.mapNotNull { it as? JsonObject }.orEmpty()
        val out = LinkedHashMap<String, String>()
        for (container in containers) {
            val awg = container["awg"] as? JsonObject ?: continue
            fun collect(obj: JsonObject) {
                for ((key, value) in obj) {
                    val text = (value as? JsonPrimitive)?.contentOrNull ?: continue
                    if (text.isNotBlank() && !text.contains('$')) out[key] = text
                }
            }
            collect(awg)
            val lastConfig = awg.string("last_config")
                ?.let { runCatching { json.parseToJsonElement(it) as? JsonObject }.getOrNull() }
            if (lastConfig != null) collect(lastConfig)
            if (out.isNotEmpty()) break
        }
        return out
    }

    private fun availableCountriesOf(apiConfig: JsonObject?): List<AmneziaCountry> {
        val array = apiConfig?.get("available_countries") as? JsonArray ?: return emptyList()
        return array.mapNotNull { element ->
            val obj = element as? JsonObject ?: return@mapNotNull null
            val code = obj.string("server_country_code")?.uppercase()
                ?.takeIf { it.length == 2 } ?: return@mapNotNull null
            AmneziaCountry(
                code = code,
                name = obj.string("server_country_name").orEmpty(),
                protocols = (obj["available_protocols"] as? JsonArray)
                    ?.mapNotNull { (it as? JsonPrimitive)?.contentOrNull }
                    .orEmpty(),
            )
        }
    }

    /**
     * decodeVpnKey, upstream shape: strip vpn://, base64url-decode,
     * then qUncompress (4-byte big-endian length + zlib) when that
     * works, else the raw bytes. A plain JSON config passes through.
     * [AmneziaLink.decode] already implements exactly this.
     */
    private fun decodeVpnKey(configField: String): String? {
        val trimmed = configField.trim()
        if (trimmed.startsWith("{")) return trimmed
        return AmneziaLink.decode(trimmed)
    }

    private fun normalizeCaptchaSolution(solution: String): String {
        val digits = buildString {
            for (c in solution) {
                when {
                    c in '0'..'9' -> append(c)
                    c in '\uFF10'..'\uFF19' -> append('0' + (c - '\uFF10'))
                }
            }
        }
        return digits.ifEmpty { solution.trim() }
    }

    private fun newUuid(): String {
        val bytes = secureRandomBytes(16)
        bytes[6] = ((bytes[6].toInt() and 0x0f) or 0x40).toByte()
        bytes[8] = ((bytes[8].toInt() and 0x3f) or 0x80).toByte()
        val hex = "0123456789abcdef"
        return buildString {
            bytes.forEachIndexed { index, byte ->
                if (index == 4 || index == 6 || index == 8 || index == 10) append('-')
                val v = byte.toInt() and 0xff
                append(hex[v ushr 4])
                append(hex[v and 0x0f])
            }
        }
    }

    private fun JsonObject.string(key: String): String? =
        (this[key] as? JsonPrimitive)?.contentOrNull

    companion object {
        /**
         * ISO-8601 ("2026-12-25T10:00:00Z", with optional fractional
         * seconds and ±hh:mm offset) to epoch milliseconds, or null.
         * Date-only values are treated as midnight UTC.
         */
        fun parseIso8601Ms(value: String?): Long? {
            val text = value?.trim()?.takeIf { it.isNotEmpty() } ?: return null
            val datePart = text.substringBefore('T').substringBefore(' ')
            val dateFields = datePart.split('-')
            if (dateFields.size != 3) return null
            val year = dateFields[0].toIntOrNull() ?: return null
            val month = dateFields[1].toIntOrNull() ?: return null
            val day = dateFields[2].toIntOrNull() ?: return null
            if (month !in 1..12 || day !in 1..31) return null

            var secondsOfDay = 0L
            var offsetSeconds = 0L
            val timePart = when {
                'T' in text -> text.substringAfter('T')
                ' ' in text -> text.substringAfter(' ')
                else -> ""
            }
            if (timePart.isNotEmpty()) {
                var time = timePart
                when {
                    time.endsWith("Z", ignoreCase = true) -> time = time.dropLast(1)
                    else -> {
                        val signIndex = maxOf(time.lastIndexOf('+'), time.lastIndexOf('-'))
                        if (signIndex > 0) {
                            val offset = time.substring(signIndex)
                            time = time.substring(0, signIndex)
                            val sign = if (offset.startsWith("-")) -1 else 1
                            val fields = offset.drop(1).split(':')
                            val hours = fields.getOrNull(0)?.toIntOrNull() ?: return null
                            val minutes = fields.getOrNull(1)?.toIntOrNull() ?: 0
                            offsetSeconds = sign * (hours * 3600L + minutes * 60L)
                        }
                    }
                }
                val fields = time.split(':')
                if (fields.size < 2) return null
                val hour = fields[0].toIntOrNull() ?: return null
                val minute = fields[1].toIntOrNull() ?: return null
                val second = fields.getOrNull(2)?.substringBefore('.')?.toIntOrNull() ?: 0
                if (hour !in 0..23 || minute !in 0..59 || second !in 0..60) return null
                secondsOfDay = hour * 3600L + minute * 60L + second
            }
            val days = daysFromCivil(year, month, day)
            return (days * 86_400L + secondsOfDay - offsetSeconds) * 1000L
        }

        /** Days since 1970-01-01 for a civil date (Howard Hinnant's algorithm). */
        private fun daysFromCivil(yearIn: Int, month: Int, day: Int): Long {
            val year = if (month <= 2) yearIn - 1 else yearIn
            val era = if (year >= 0) year else year - 399
            val eraYears = era / 400
            val yearOfEra = year - eraYears * 400
            val monthPrime = if (month > 2) month - 3 else month + 9
            val dayOfYear = (153 * monthPrime + 2) / 5 + day - 1
            val dayOfEra = yearOfEra * 365 + yearOfEra / 4 - yearOfEra / 100 + dayOfYear
            return eraYears * 146_097L + dayOfEra - 719_468L
        }
    }
}

/**
 * Note meta for the Amnezia Free profile:
 * `amneziafree|<hostName>|direct` or `...|aether`.
 */
object AmneziaFreeMeta {
    const val PREFIX = "amneziafree"

    data class Meta(val hostName: String, val overAether: Boolean)

    fun encode(hostName: String, overAether: Boolean): String =
        listOf(PREFIX, hostName.replace('|', '/'), if (overAether) "aether" else "direct")
            .joinToString("|")

    fun parse(note: String?): Meta? {
        val parts = note?.trim()?.split('|') ?: return null
        if (parts.size < 3 || parts[0] != PREFIX) return null
        return Meta(parts[1], parts[2] == "aether")
    }
}
