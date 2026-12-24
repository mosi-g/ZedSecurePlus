package dev.cluvex.zedsecure.domain.config

import dev.cluvex.zedsecure.crypto.WireGuardKeys
import dev.cluvex.zedsecure.platform.currentTimeMillis
import dev.cluvex.zedsecure.platform.httpJson
import dev.cluvex.zedsecure.platform.secureRandomBytes
import dev.cluvex.zedsecure.platform.sha256
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull

/**
 * Windscribe account login -> WireGuard profile, replicating the request
 * shape of Windscribe's own open-source clients (wsnet / Android-App /
 * browser extension), the same calls Mlm VPN makes through the closed
 * wsnet library:
 *
 *   POST AuthToken/login   username, captcha_type=ascii
 *                          -> { token, captcha? { ascii_art } }
 *   POST Session           username, password, 2fa_code?, session_type_id=4,
 *                          secure_token, secure_token_sig, captcha_solution
 *                          -> { session_auth_hash, is_premium, alc, ... }
 *   GET  Inventory/locations, Inventory/servers   (Bearer session hash)
 *   GET  PortMap?version=6                        (protocol ports)
 *   GET  ServerCredentials?type=openvpn|ikev2     -> { username, password }
 *        (separate pairs per protocol, both base64-encoded)
 *   GET  ServerConfigs?ovpn_version=2.6           -> base64 OpenVPN
 *        template (CA + tls-auth inside, no remote)
 *   POST WgConfigs/init    wg_pubkey, device_id
 *                          -> { config: { PresharedKey, HashedCIDR, ... } }
 *
 * The Session reply does NOT carry the OpenVPN/IKEv2 service
 * credentials; the official clients fetch them separately from
 * ServerCredentials (one pair per protocol type, base64-encoded) and
 * the OpenVPN template — CA and tls-auth included — from
 * ServerConfigs. The inventory's `ovpn_x509` is NOT that CA: it is
 * the server certificate name to pin with `verify-x509-name`
 * (e.g. `bos-87.windscribe.dev`). Treating it as a CA bundle made
 * CA validation fail for every datacenter, which silently skipped
 * OpenVPN, Stealth and WStunnel and left only the unconditional
 * WireGuard and IKEv2 entries — [provisionAll] now fetches the
 * template and credentials the way the official clients do.
 *
 * Every call also carries platform/app_version/time and
 * client_auth_hash = md5(sharedKey + time), as wsnet's addAuthQueryItems
 * does. The shared key and captcha signature token below are the public
 * client constants published in wsnet's settings.h (also the default in
 * snawoot's windscribe-proxy); they identify the client family, they are
 * not user credentials. The user's password is only ever sent to
 * Windscribe over HTTPS in the Session call and is never stored or
 * logged; what lands in the profile is the WireGuard keypair + preshared
 * key, like any imported WireGuard link.
 *
 * Not verified against a live account (none was available): endpoint and
 * field names follow the open-source clients and Mlm's contract parsing,
 * and every failure surfaces as a typed [WindscribeException] instead of
 * a half-made profile.
 */
enum class WindscribeError {
    NETWORK, AUTH, TWO_FA, CAPTCHA, CAPTCHA_PICTURE, ACCOUNT_UNAVAILABLE,
    RATE_LIMITED, KEY_LIMIT, NO_SERVERS, COUNTRY_UNAVAILABLE, CONFIG, GOOGLE_SSO,
}

class WindscribeException(
    val error: WindscribeError,
    val apiCode: Int = 0,
    cause: Throwable? = null,
) : Exception("Windscribe $error" + if (apiCode != 0) " ($apiCode)" else "", cause)

data class WindscribeServer(
    val countryCode: String,
    val city: String,
    val nick: String,
    val hostname: String,
    /** ikev2Ip in the official client; also the WStunnel proxy host. */
    val ip: String = "",
    /** udpIp/tcpIp in the official client (OpenVPN). */
    val ip2: String = "",
    /** stealthIp in the official client; also the WireGuard endpoint. */
    val ip3: String,
    val wgPublicKey: String,
    val load: Int?,
    /**
     * Datacenter ovpn_x509: the OpenVPN server certificate name to
     * pin with `verify-x509-name <name> name` — a hostname, not a CA
     * bundle. The CA itself comes from ServerConfigs.
     */
    val ovpnX509: String = "",
)

sealed interface WindscribeLogin {
    data class Captcha(val token: String, val asciiArt: String) : WindscribeLogin
    data class Done(val session: WindscribeSession) : WindscribeLogin
}

data class WindscribeSession(
    val authHash: String,
    val username: String,
    val premium: Boolean,
    val allowedLocationIds: Set<String>,
    // Account details, present only when the Session reply carried them;
    // the sheet displays exactly what is non-null and invents nothing.
    val email: String? = null,
    val trafficUsedBytes: Long? = null,
    val trafficMaxBytes: Long? = null,
    val plan: String? = null,
    val expiry: String? = null,
    val isNewUser: Boolean = false,
    /** Service credentials, only when the Session reply carried them. */
    val ovpnUsername: String? = null,
    val ovpnPassword: String? = null,
    val ikev2Username: String? = null,
    val ikev2Password: String? = null,
) {
    override fun toString(): String = "WindscribeSession($username, premium=$premium)"
}

/**
 * Persisted form of a [WindscribeSession] so a refresh reuses the
 * saved session instead of asking for the password again. Stored
 * sealed (see ConfigRepository) in app-private storage; the login
 * password is never part of it. Only an AUTH failure from the API
 * (expired/revoked hash) drops it and asks for a fresh login.
 */
@Serializable
private data class StoredWindscribeSession(
    val authHash: String = "",
    val username: String = "",
    val premium: Boolean = false,
    val allowedLocationIds: List<String> = emptyList(),
    val email: String? = null,
    val trafficUsedBytes: Long? = null,
    val trafficMaxBytes: Long? = null,
    val plan: String? = null,
    val expiry: String? = null,
    val ovpnUsername: String? = null,
    val ovpnPassword: String? = null,
    val ikev2Username: String? = null,
    val ikev2Password: String? = null,
)

fun WindscribeSession.toStoredJson(): String = Json.encodeToString(
    StoredWindscribeSession(
        authHash = authHash,
        username = username,
        premium = premium,
        allowedLocationIds = allowedLocationIds.toList(),
        email = email,
        trafficUsedBytes = trafficUsedBytes,
        trafficMaxBytes = trafficMaxBytes,
        plan = plan,
        expiry = expiry,
        ovpnUsername = ovpnUsername,
        ovpnPassword = ovpnPassword,
        ikev2Username = ikev2Username,
        ikev2Password = ikev2Password,
    ),
)

fun windscribeSessionFromStoredJson(raw: String): WindscribeSession? {
    val stored = runCatching {
        Json { ignoreUnknownKeys = true }.decodeFromString<StoredWindscribeSession>(raw)
    }.getOrNull() ?: return null
    if (stored.authHash.isBlank()) return null
    return WindscribeSession(
        authHash = stored.authHash,
        username = stored.username,
        premium = stored.premium,
        allowedLocationIds = stored.allowedLocationIds.toSet(),
        email = stored.email,
        trafficUsedBytes = stored.trafficUsedBytes,
        trafficMaxBytes = stored.trafficMaxBytes,
        plan = stored.plan,
        expiry = stored.expiry,
        ovpnUsername = stored.ovpnUsername,
        ovpnPassword = stored.ovpnPassword,
        ikev2Username = stored.ikev2Username,
        ikev2Password = stored.ikev2Password,
    )
}

class WindscribeProvisioned(
    val serverConfig: ServerConfig,
    val countryCode: String,
    val city: String,
    val server: WindscribeServer? = null,
    val wgPort: Int = 443,
)

/** One PortMap entry: a protocol Windscribe offers and its ports. */
data class WindscribePortProtocol(
    val name: String,
    val ports: List<Int>,
    val isWireGuard: Boolean,
)

/**
 * Everything the server picker needs after login: every server this
 * account may use (nearest/least-loaded first), the WireGuard port from
 * PortMap, and the other protocols PortMap advertised. Installing
 * generates every supported protocol per server (see [provisionAll]).
 */
/** One installable config from [WindscribeApi.provisionAll]. */
class WindscribeEntry(
    val server: WindscribeServer,
    val protocol: String,
    val name: String,
    val wg: ServerConfig? = null,
    val ovpnText: String? = null,
    val ovpnUsername: String? = null,
    val ovpnPassword: String? = null,
    val ikev2: Ikev2Profile? = null,
    val wsTunnel: WsTunnelProfile? = null,
)

class WindscribeCatalog(
    val servers: List<WindscribeServer>,
    val wgPort: Int,
    val protocols: List<WindscribePortProtocol>,
)

/**
 * What a saved Windscribe profile remembers about its account/server,
 * stored in [VpnProfile.note] as
 * `windscribe|<user>|<premium|free>|<city>|<hostname>|<direct|aether>`.
 * No password or session hash goes in the note (the session itself is
 * kept sealed in app-private storage, keyed by subscription, so a
 * refresh does not ask for the password again). The trailing mode is the
 * whole over-Aether feature: the profile stays a single WireGuard link
 * in the list, and ConfigRepository.aetherShape() wraps it in Aether
 * internally at start time when the mode is `aether` — no visible
 * cross-chain, inner or outer profile is created.
 */
data class WindscribeMeta(
    val username: String,
    val premium: Boolean,
    val city: String,
    val hostname: String,
    val overAether: Boolean,
    val protocol: String = PROTOCOL_WIREGUARD,
) {
    fun encode(): String = listOf(
        PREFIX,
        clean(username),
        if (premium) "premium" else "free",
        clean(city),
        clean(hostname),
        if (overAether) MODE_AETHER else MODE_DIRECT,
        clean(protocol).ifBlank { PROTOCOL_WIREGUARD },
    ).joinToString("|")

    companion object {
        const val PREFIX = "windscribe"
        const val MODE_DIRECT = "direct"
        const val MODE_AETHER = "aether"
        const val PROTOCOL_WIREGUARD = "WireGuard"
        const val PROTOCOL_OPENVPN_UDP = "OpenVPN UDP"
        const val PROTOCOL_OPENVPN_TCP = "OpenVPN TCP"
        const val PROTOCOL_IKEV2 = "IKEv2"
        const val PROTOCOL_WSTUNNEL = "WStunnel"
        const val PROTOCOL_STEALTH = "Stealth"

        private fun clean(field: String): String =
            field.replace('|', '/').replace('\n', ' ').replace('\r', ' ').trim()

        /** Null for any note that is not a Windscribe meta string. */
        fun parse(note: String?): WindscribeMeta? {
            val parts = note?.trim()?.split('|') ?: return null
            if (parts.size < 6 || parts[0] != PREFIX) return null
            return WindscribeMeta(
                username = parts[1],
                premium = parts[2] in setOf("premium", "1", "true"),
                city = parts[3],
                hostname = parts[4],
                overAether = parts[5] in setOf(MODE_AETHER, "over_aether", "over-aether", "1", "true"),
                protocol = parts.getOrNull(6)?.takeIf { it.isNotBlank() } ?: PROTOCOL_WIREGUARD,
            )
        }
    }
}

@OptIn(ExperimentalEncodingApi::class)
class WindscribeApi {

    // wsnet failover: primary domain, then the backup domain. The host
    // that answered is kept for the rest of this login.
    private var host = HOSTS[0]

    /** Step 1: auth token; either a captcha to solve or the finished login. */
    suspend fun beginLogin(username: String, password: String, twoFa: String): WindscribeLogin {
        val data = call(
            "POST", "AuthToken/login",
            listOf("username" to username.trim(), "captcha_type" to "ascii"),
            bearer = null,
        )
        val token = data.str("token").takeIf { it.isNotBlank() }
            ?: throw WindscribeException(WindscribeError.CONFIG)
        val captcha = data["captcha"] as? JsonObject
        if (captcha != null) {
            val art = captcha.str("ascii_art").takeIf { it.isNotBlank() }?.let(::decodeCaptchaArt)
            if (art.isNullOrBlank()) throw WindscribeException(WindscribeError.CAPTCHA_PICTURE)
            return WindscribeLogin.Captcha(token, art)
        }
        return WindscribeLogin.Done(finishLogin(username, password, twoFa, token, ""))
    }

    /** Step 2 (after a captcha): the Session call itself. */
    suspend fun finishLogin(
        username: String,
        password: String,
        twoFa: String,
        token: String,
        captchaSolution: String,
    ): WindscribeSession {
        val data = call(
            "POST", "Session",
            listOf(
                "username" to username.trim(),
                "password" to password,
                "2fa_code" to normalizeCode(twoFa),
                "session_type_id" to SESSION_TYPE_ID,
                "secure_token" to token,
                "secure_token_sig" to sha256Hex((token + SIGNATURE_TOKEN).encodeToByteArray()),
                "captcha_solution" to normalizeCode(captchaSolution),
            ),
            bearer = null,
        )
        val authHash = data.str("session_auth_hash").takeIf { it.isNotBlank() }
            ?: throw WindscribeException(WindscribeError.CONFIG)
        return parseSession(data, authHash, fallbackUsername = username.trim())
    }

    /**
     * Google SSO, exactly as the official Android app does it after the
     * Google account picker: POST Sso/google with the Google ID token
     * (wsnet serverapi_requests_factory::sso), which creates the account
     * on first use, then GET Session for the account details.
     *
     * Honest limit: obtaining that ID token needs Windscribe's own
     * Google client — the official app requests it for its private
     * WEB_CLIENT_ID (injected at their build time, absent from the
     * open-source tree) from an app package + signing certificate
     * registered in Windscribe's Google project, and sends a Play
     * Integrity attestation token alongside. ZedSecure is not that app,
     * so Google will not issue it a Windscribe-audience ID token and
     * the native account picker cannot be reproduced here; the sheet
     * therefore opens Windscribe's official web sign-up instead. This
     * exchange is implemented and ready for any ID token that is
     * legitimately obtained, and fails typed rather than faking a login.
     */
    suspend fun loginWithGoogleIdToken(idToken: String): WindscribeSession {
        if (idToken.isBlank()) throw WindscribeException(WindscribeError.GOOGLE_SSO)
        val data = try {
            call(
                "POST", "Sso/google",
                listOf("token" to idToken, "installer" to "none"),
                bearer = null,
            )
        } catch (e: WindscribeException) {
            if (e.error == WindscribeError.NETWORK) throw e
            throw WindscribeException(WindscribeError.GOOGLE_SSO, e.apiCode)
        }
        val authHash = data.str("session_auth_hash").takeIf { it.isNotBlank() }
            ?: throw WindscribeException(WindscribeError.GOOGLE_SSO)
        val isNewUser = (data["is_new_user"] as? JsonPrimitive)?.content
            ?.let { it == "true" || it == "1" } ?: false
        val account = call("GET", "Session", emptyList(), authHash)
        return parseSession(account, authHash, fallbackUsername = "", isNewUser = isNewUser)
    }

    /**
     * Revalidate a persisted session (GET Session, the same call the
     * official clients make on launch) and return it with fresh
     * account details. Throws [WindscribeError.AUTH] when the saved
     * hash has expired or been revoked — only then must the user log
     * in again; a NETWORK failure keeps the saved session usable.
     */
    suspend fun refreshSession(stored: WindscribeSession): WindscribeSession {
        val data = call("GET", "Session", emptyList(), stored.authHash)
        val fresh = parseSession(data, stored.authHash, fallbackUsername = stored.username)
        return fresh.copy(
            // Fields the refresh reply omitted keep their saved values
            // rather than silently downgrading the account.
            allowedLocationIds = fresh.allowedLocationIds.ifEmpty { stored.allowedLocationIds },
            email = fresh.email ?: stored.email,
            trafficUsedBytes = fresh.trafficUsedBytes ?: stored.trafficUsedBytes,
            trafficMaxBytes = fresh.trafficMaxBytes ?: stored.trafficMaxBytes,
            plan = fresh.plan ?: stored.plan,
            expiry = fresh.expiry ?: stored.expiry,
            ovpnUsername = fresh.ovpnUsername ?: stored.ovpnUsername,
            ovpnPassword = fresh.ovpnPassword ?: stored.ovpnPassword,
            ikev2Username = fresh.ikev2Username ?: stored.ikev2Username,
            ikev2Password = fresh.ikev2Password ?: stored.ikev2Password,
        )
    }

    /**
     * The OpenVPN/IKEv2 service credentials, fetched exactly as the
     * official clients do after login (wsnet serverCredentials):
     * GET ServerCredentials?type=openvpn|ikev2 with the session hash.
     * Each protocol has its own pair — the untyped call returns the
     * browser-extension proxy pair, which the VPN gateways reject —
     * and both fields arrive base64-encoded, so they are decoded
     * before use. Neither pair is in the Session reply.
     */
    suspend fun fetchServerCredentials(
        session: WindscribeSession,
        type: String,
    ): Pair<String, String> {
        val data = call(
            "GET", "ServerCredentials", listOf("type" to type), session.authHash,
        )
        val username = listOf("username", "ovpn_username", "user")
            .firstNotNullOfOrNull { data.str(it).takeIf { v -> v.isNotBlank() } }
        val password = listOf("password", "ovpn_password", "pass")
            .firstNotNullOfOrNull { data.str(it).takeIf { v -> v.isNotBlank() } }
        if (username == null || password == null) {
            throw WindscribeException(WindscribeError.CONFIG)
        }
        return decodeCredential(username) to decodeCredential(password)
    }

    /** ServerCredentials fields are base64; a value that is not stays as-is. */
    private fun decodeCredential(raw: String): String {
        val compact = raw.filterNot { it.isWhitespace() }
        val padded = compact + "=".repeat((4 - compact.length % 4) % 4)
        val decoded = runCatching {
            Base64.decode(padded).decodeToString()
        }.getOrNull()
        return decoded?.takeIf { it.isNotBlank() && it.all { c -> c.code in 33..126 } } ?: raw
    }

    /**
     * The OpenVPN template every OpenVPN-family profile is built
     * from, fetched as the official clients do (wsnet serverConfigs):
     * GET ServerConfigs?ovpn_version=… returns the template
     * base64-encoded — CA and tls-auth inline, no remote — and the
     * client inserts `remote <ip> <port> <proto>` plus
     * `verify-x509-name <ovpn_x509> name` per server. This template
     * is the only source of the CA; the inventory carries none.
     */
    suspend fun fetchOpenVpnTemplate(session: WindscribeSession): String {
        val body = callRaw(
            "GET", "ServerConfigs",
            listOf("ovpn_version" to OVPN_VERSION), session.authHash,
        )
        val template = decodeServerConfig(body)
            ?: throw WindscribeException(WindscribeError.CONFIG)
        if ("BEGIN CERTIFICATE" !in template) {
            throw WindscribeException(WindscribeError.CONFIG)
        }
        return template
    }

    /**
     * ServerConfigs answers either the bare base64 template or a JSON
     * envelope carrying it in `data`; accept both, and a template
     * that arrives already decoded.
     */
    internal fun decodeServerConfig(body: String): String? {
        val trimmed = body.trim()
        val candidate = if (trimmed.startsWith("{")) {
            val root = runCatching { Json.parseToJsonElement(trimmed) as? JsonObject }
                .getOrNull() ?: return null
            (root["data"] as? JsonPrimitive)?.contentOrNull?.trim() ?: return null
        } else {
            trimmed.removeSurrounding("\"")
        }
        if (candidate.isBlank()) return null
        if ("BEGIN CERTIFICATE" in candidate) return candidate
        val compact = candidate.filterNot { it.isWhitespace() }
        val padded = compact + "=".repeat((4 - compact.length % 4) % 4)
        return runCatching { Base64.decode(padded).decodeToString() }
            .getOrNull()?.takeIf { it.isNotBlank() }
    }

    private fun parseSession(
        data: JsonObject,
        authHash: String,
        fallbackUsername: String,
        isNewUser: Boolean = false,
    ): WindscribeSession {
        val alc = (data["alc"] as? JsonArray)
            ?.mapNotNull { (it as? JsonPrimitive)?.content?.takeIf { s -> s.isNotBlank() } }
            ?.toSet().orEmpty()
        return WindscribeSession(
            authHash = authHash,
            username = data.str("username").ifBlank { fallbackUsername },
            premium = data.int("is_premium") == 1,
            allowedLocationIds = alc,
            // Optional account fields: several spellings exist across
            // Windscribe's clients, so accept any of them and keep null
            // (hidden in the UI) when the reply did not carry the field.
            // traffic_used/traffic_max are byte counts as strings in the
            // official UserSessionResponse; -1 (unlimited) stays hidden.
            email = data.str("email").takeIf { it.isNotBlank() },
            trafficUsedBytes = data.longOrNull("traffic_used"),
            trafficMaxBytes = data.longOrNull("traffic_max"),
            plan = listOf("plan", "plan_name", "billing_plan")
                .firstNotNullOfOrNull { key ->
                    data.str(key).takeIf { it.isNotBlank() && it.toLongOrNull() == null }
                },
            expiry = listOf("premium_expiry_date", "expiry_date", "expiry", "expire_date")
                .firstNotNullOfOrNull { key -> data.str(key).takeIf { it.isNotBlank() } },
            isNewUser = isNewUser,
            ovpnUsername = listOf("ovpn_username", "openvpn_username")
                .firstNotNullOfOrNull { data.str(it).takeIf { v -> v.isNotBlank() } },
            ovpnPassword = listOf("ovpn_password", "openvpn_password")
                .firstNotNullOfOrNull { data.str(it).takeIf { v -> v.isNotBlank() } },
            ikev2Username = listOf("ikev2_username", "ike_username")
                .firstNotNullOfOrNull { data.str(it).takeIf { v -> v.isNotBlank() } },
            ikev2Password = listOf("ikev2_password", "ike_password")
                .firstNotNullOfOrNull { data.str(it).takeIf { v -> v.isNotBlank() } },
        )
    }

    /**
     * Every server this account may use plus the PortMap protocols, for
     * the picker. Servers come back nearest/least-loaded first, so the
     * first entry is the sensible preselection.
     */
    suspend fun fetchCatalog(session: WindscribeSession): WindscribeCatalog {
        val servers = fetchServers(session)
        if (servers.isEmpty()) throw WindscribeException(WindscribeError.NO_SERVERS)
        val protocols = fetchPortMap(session)
        return WindscribeCatalog(
            servers = servers.sortedWith(SERVER_ORDER),
            wgPort = wgPortOf(protocols),
            protocols = protocols,
        )
    }

    /**
     * Provisioning for the server the user picked: register a fresh
     * WireGuard key -> a ready ServerConfig on the existing WireGuard
     * engine, dialing [server] on [wgPort] (from [fetchCatalog]).
     */
    suspend fun provision(
        session: WindscribeSession,
        server: WindscribeServer,
        wgPort: Int,
        profileName: String,
    ): WindscribeProvisioned {
        val port = wgPort.takeIf { it in 1..65535 } ?: WG_PORT

        val keys = WireGuardKeys.generate()
        val init = call(
            "POST", "WgConfigs/init",
            listOf("wg_pubkey" to keys.publicKey, "device_id" to deviceId()),
            bearer = session.authHash,
        )
        val config = init["config"] as? JsonObject
            ?: throw WindscribeException(WindscribeError.CONFIG)
        val preshared = config.str("PresharedKey").takeIf { isWgKey(it) }
            ?: throw WindscribeException(WindscribeError.CONFIG)
        val cidr4 = config.strList("HashedCIDR").firstOrNull()
            ?: throw WindscribeException(WindscribeError.CONFIG)
        val addresses = mutableListOf(clientAddressV4(keys.publicKey, cidr4))
        config.strList("HashedCIDRv6").firstOrNull()?.let { cidr6 ->
            runCatching { clientAddressV6(keys.publicKey, cidr6) }.getOrNull()?.let { addresses += it }
        }
        val allowedIps = config.str("AllowedIPs")
            .split(',').map { it.trim() }.filter { it.isNotEmpty() }
            .ifEmpty { listOf("0.0.0.0/0") }

        return WindscribeProvisioned(
            serverConfig = ServerConfig(
                protocol = Protocol.WIREGUARD,
                remark = profileName,
                address = server.ip3,
                port = port,
                secretKey = keys.privateKey,
                peerPublicKey = server.wgPublicKey,
                preSharedKey = preshared,
                localAddresses = addresses,
                dnsServers = listOf(TUNNEL_DNS),
                wireguardMtu = 1280,
                wireguardKeepalive = 25,
                allowedIps = allowedIps,
            ),
            countryCode = server.countryCode,
            city = server.city,
            server = server,
            wgPort = port,
        )
    }

    /**
     * Every config this account may use, for the subscription install:
     * one WireGuard key is registered once and reused for every server
     * (peer key differs per datacenter), plus OpenVPN UDP, OpenVPN TCP,
     * IKEv2, Stealth and WStunnel per server. The OpenVPN family is
     * built from the ServerConfigs template (CA + tls-auth) with the
     * datacenter's ovpn_x509 pinned as verify-x509-name, and the
     * service credentials are fetched per protocol type — all exactly
     * as the official clients do, so all six protocols install for
     * every catalog server. A credential/template failure is thrown,
     * never silently downgraded to WireGuard/IKEv2 only. Only catalog
     * servers are used, and the catalog is already account-filtered
     * (free account -> free locations only).
     */
    suspend fun provisionAll(
        session: WindscribeSession,
        catalog: WindscribeCatalog,
    ): List<WindscribeEntry> {
        // Fetched fresh every install: pairs stored by older builds
        // may be the untyped proxy pair, still base64-encoded.
        val (ovpnUser, ovpnPass) = fetchServerCredentials(session, "openvpn")
        val (ikeUser, ikePass) = fetchServerCredentials(session, "ikev2")
        val template = fetchOpenVpnTemplate(session)
        // Prove the template converts before registering a WireGuard
        // key or installing anything: a template sing-box cannot use
        // must fail the whole install loudly, not drop four protocols.
        val probe = catalog.servers.firstOrNull()
            ?: throw WindscribeException(WindscribeError.NO_SERVERS)
        runCatching {
            OvpnConfig.toSingBoxFragment(
                ovpnText(template, "udp", probe.ip2.ifBlank { probe.hostname }, 443, probe.ovpnX509),
                name = "Windscribe", username = ovpnUser, password = ovpnPass,
            )
        }.getOrElse { throw WindscribeException(WindscribeError.CONFIG, cause = it) }

        val keys = WireGuardKeys.generate()
        val init = call(
            "POST", "WgConfigs/init",
            listOf("wg_pubkey" to keys.publicKey, "device_id" to deviceId()),
            bearer = session.authHash,
        )
        val config = init["config"] as? JsonObject
            ?: throw WindscribeException(WindscribeError.CONFIG)
        val preshared = config.str("PresharedKey").takeIf { isWgKey(it) }
            ?: throw WindscribeException(WindscribeError.CONFIG)
        val cidr4 = config.strList("HashedCIDR").firstOrNull()
            ?: throw WindscribeException(WindscribeError.CONFIG)
        val addresses = mutableListOf(clientAddressV4(keys.publicKey, cidr4))
        config.strList("HashedCIDRv6").firstOrNull()?.let { cidr6 ->
            runCatching { clientAddressV6(keys.publicKey, cidr6) }.getOrNull()?.let { addresses += it }
        }
        val allowedIps = config.str("AllowedIPs")
            .split(',').map { it.trim() }.filter { it.isNotEmpty() }
            .ifEmpty { listOf("0.0.0.0/0") }
        val ovpnPorts = catalog.protocols
        fun portFor(vararg names: String, fallback: Int): Int =
            ovpnPorts.firstOrNull { p -> names.any { p.name.equals(it, true) } }
                ?.ports?.firstOrNull { it == 443 } ?: ovpnPorts.firstOrNull { p ->
                    names.any { p.name.equals(it, true) }
                }?.ports?.firstOrNull() ?: fallback

        val out = mutableListOf<WindscribeEntry>()
        for (server in catalog.servers) {
            val place = listOf(server.countryCode, server.city, server.nick)
                .filter { it.isNotBlank() }.distinct().joinToString(" · ")
            out += WindscribeEntry(
                server = server,
                protocol = WindscribeMeta.PROTOCOL_WIREGUARD,
                name = "Windscribe $place · WireGuard",
                wg = ServerConfig(
                    protocol = Protocol.WIREGUARD,
                    remark = "Windscribe $place · WireGuard",
                    address = server.ip3,
                    port = catalog.wgPort,
                    secretKey = keys.privateKey,
                    peerPublicKey = server.wgPublicKey,
                    preSharedKey = preshared,
                    localAddresses = addresses,
                    dnsServers = listOf(TUNNEL_DNS),
                    wireguardMtu = 1280,
                    wireguardKeepalive = 25,
                    allowedIps = allowedIps,
                ),
            )
            // ip2 is the node's OpenVPN address (udpIp/tcpIp in the
            // official client); the hostname may resolve elsewhere.
            val ovpnHost = server.ip2.ifBlank { server.hostname }
            for ((label, network, port) in listOf(
                Triple(WindscribeMeta.PROTOCOL_OPENVPN_UDP, "udp", portFor("udp", "openvpn udp", fallback = 443)),
                Triple(WindscribeMeta.PROTOCOL_OPENVPN_TCP, "tcp", portFor("tcp", "openvpn tcp", fallback = 443)),
            )) {
                out += WindscribeEntry(
                    server = server,
                    protocol = label,
                    name = "Windscribe $place · $label",
                    ovpnText = ovpnText(template, network, ovpnHost, port, server.ovpnX509),
                    ovpnUsername = ovpnUser,
                    ovpnPassword = ovpnPass,
                )
            }
            // WStunnel + Stealth: OpenVPN TCP through Windscribe's own
            // wstunnel proxy core, exactly as the official client does
            // (ProxyTunnelManager): WStunnel dials wss://<ip>:443/tcp/
            // 127.0.0.1/1194, Stealth dials https://<ip3>:443, and the
            // OpenVPN inside connects to the local proxy port.
            val localOvpn = ovpnText(
                template, "tcp", "127.0.0.1", WsTunnelProfile.LOCAL_PORT, server.ovpnX509,
            )
            for ((label, mode, host) in listOf(
                Triple(WindscribeMeta.PROTOCOL_WSTUNNEL, WsTunnelProfile.MODE_WSTUNNEL, server.ip),
                Triple(WindscribeMeta.PROTOCOL_STEALTH, WsTunnelProfile.MODE_STEALTH, server.ip3),
            )) {
                if (host.isBlank()) continue
                val fragment = OvpnConfig.toSingBoxFragment(
                    localOvpn, name = "Windscribe $place · $label",
                    username = ovpnUser, password = ovpnPass,
                )
                out += WindscribeEntry(
                    server = server,
                    protocol = label,
                    name = "Windscribe $place · $label",
                    wsTunnel = WsTunnelProfile(
                        mode = mode,
                        serverHost = host,
                        serverPort = 443,
                        ovpnFragment = fragment,
                    ),
                )
            }
            // IKEv2 dials the node's ikev2Ip and identifies it by
            // hostname, with its own service pair. No CA is pinned:
            // the IKEv2 gateway presents a publicly trusted
            // certificate (the official client pins none either), and
            // the OpenVPN template CA is a different trust root.
            out += WindscribeEntry(
                server = server,
                protocol = WindscribeMeta.PROTOCOL_IKEV2,
                name = "Windscribe $place · IKEv2",
                ikev2 = Ikev2Profile(
                    server = server.ip.ifBlank { server.hostname },
                    remoteId = server.hostname,
                    caCertPem = "",
                    username = ikeUser,
                    password = Ikev2Profile.sealPassword(ikePass),
                ),
            )
        }
        return out
    }

    /**
     * One OpenVPN profile from the ServerConfigs [template]: the
     * template's own remote/proto/auth lines (it carries none, but a
     * tailored reply might) and anything that would run a script or
     * open a management socket are dropped outside inline blocks,
     * then this server's remote, protocol and x509 name pin are
     * added — the same assembly the official client performs.
     */
    internal fun ovpnText(
        template: String,
        network: String,
        host: String,
        port: Int,
        x509Name: String,
    ): String {
        val dropped = setOf(
            "remote", "proto", "port", "verify-x509-name", "auth-user-pass",
            "management", "management-client", "management-query-passwords",
            "management-hold", "script-security", "up", "down", "route-up",
            "route-pre-down", "plugin", "setenv", "auth-user-pass-verify",
            "tls-verify", "client-connect", "client-disconnect",
        )
        val kept = mutableListOf<String>()
        var inBlock = false
        for (raw in template.lineSequence()) {
            val line = raw.trim()
            when {
                line.startsWith("<") && line.endsWith(">") && !line.startsWith("</") -> {
                    inBlock = true
                    kept += line
                }
                line.startsWith("</") -> {
                    inBlock = false
                    kept += line
                }
                inBlock -> kept += raw.trimEnd()
                line.isEmpty() || line.startsWith("#") || line.startsWith(";") -> Unit
                line.substringBefore(' ').substringBefore('\t').lowercase() in dropped -> Unit
                else -> kept += line
            }
        }
        return buildString {
            kept.forEach { appendLine(it) }
            appendLine("proto $network")
            appendLine("remote $host $port")
            if (x509Name.isNotBlank()) appendLine("verify-x509-name $x509Name name")
            appendLine("auth-user-pass")
        }
    }

    /**
     * Country-code provisioning kept for callers without a picker:
     * nearest usable node (or the asked country), then as above.
     */
    suspend fun provision(
        session: WindscribeSession,
        countryCode: String,
        profileName: String,
    ): WindscribeProvisioned {
        val catalog = fetchCatalog(session)
        val wanted = countryCode.trim().uppercase()
        val pool = if (wanted.isEmpty()) catalog.servers
            else catalog.servers.filter { it.countryCode == wanted }
        if (pool.isEmpty()) throw WindscribeException(WindscribeError.COUNTRY_UNAVAILABLE)
        return provision(session, pool.first(), catalog.wgPort, profileName)
    }

    private suspend fun fetchServers(session: WindscribeSession): List<WindscribeServer> {
        val locations = call("GET", "Inventory/locations", emptyList(), session.authHash)
        val inventory = call("GET", "Inventory/servers", emptyList(), session.authHash)
        return parseServers(locations, inventory, session.premium, session.allowedLocationIds)
    }

    private suspend fun fetchPortMap(session: WindscribeSession): List<WindscribePortProtocol> {
        // The Android client dials WireGuard on 443; PortMap is asked so a
        // changed port map is honoured and the other offered protocols can
        // be shown, but its failure must not sink the login when 443 is
        // the documented default.
        val data = runCatching {
            call("GET", "PortMap", listOf("version" to "6"), session.authHash)
        }.getOrNull() ?: return emptyList()
        return parsePortMap(data)
    }

    private fun wgPortOf(protocols: List<WindscribePortProtocol>): Int {
        val ports = protocols.firstOrNull { it.isWireGuard }?.ports.orEmpty()
        return when {
            ports.isEmpty() -> WG_PORT
            WG_PORT in ports -> WG_PORT
            else -> ports.first()
        }
    }

    // ── transport ────────────────────────────────────────────────────────

    private suspend fun call(
        method: String,
        endpoint: String,
        fields: List<Pair<String, String>>,
        bearer: String?,
    ): JsonObject {
        val body = callRaw(method, endpoint, fields, bearer)
        val root = runCatching { Json.parseToJsonElement(body) as? JsonObject }.getOrNull()
            ?: throw IllegalStateException("Windscribe $endpoint: unreadable reply")
        return root["data"] as? JsonObject
            ?: throw WindscribeException(WindscribeError.CONFIG)
    }

    /**
     * One API call returning the raw body, for ServerConfigs, whose
     * reply is the base64 template rather than the usual data
     * envelope (wsnet marks it ignore-JSON-parse). A JSON error
     * envelope is still surfaced as the typed exception.
     */
    private suspend fun callRaw(
        method: String,
        endpoint: String,
        fields: List<Pair<String, String>>,
        bearer: String?,
    ): String {
        var lastFailure: Exception? = null
        for (candidate in listOf(host) + HOSTS.filter { it != host }) {
            try {
                val body = callOn(candidate, method, endpoint, fields, bearer)
                host = candidate
                return body
            } catch (e: WindscribeException) {
                // A typed API answer (auth, captcha, ...) is final: the
                // same credentials must not be replayed on the backup host.
                throw e
            } catch (e: Exception) {
                lastFailure = e
            }
        }
        throw WindscribeException(WindscribeError.NETWORK, cause = lastFailure)
    }

    private suspend fun callOn(
        host: String,
        method: String,
        endpoint: String,
        fields: List<Pair<String, String>>,
        bearer: String?,
    ): String {
        val time = (currentTimeMillis() / 1000).toString()
        val params = fields.filter { it.second.isNotEmpty() }.sortedBy { it.first } + listOf(
            "time" to time,
            "client_auth_hash" to md5Hex(CLIENT_AUTH_SECRET + time),
            "platform" to PLATFORM,
            "app_version" to APP_VERSION,
        )
        val encoded = params.joinToString("&") { (k, v) -> "${formEncode(k)}=${formEncode(v)}" }
        val hasBody = method == "POST" || method == "PUT"
        val url = "https://$host/$endpoint" + if (hasBody) "" else "?$encoded"
        val headers = buildMap {
            put("User-Agent", USER_AGENT)
            put("Accept", "*/*")
            if (hasBody) put("Content-Type", "application/x-www-form-urlencoded")
            if (!bearer.isNullOrBlank()) put("Authorization", "Bearer $bearer")
        }
        val response = httpJson(
            method = method,
            url = url,
            headers = headers,
            body = if (hasBody) encoded else null,
            connectTimeoutMs = 15_000,
            readTimeoutMs = 30_000,
        )
        val root = runCatching { Json.parseToJsonElement(response.body) as? JsonObject }.getOrNull()
        val errorCode = root?.int("errorCode") ?: 0
        if (errorCode != 0) throw WindscribeException(errorOf(errorCode), errorCode)
        if (response.body.isBlank()) {
            throw IllegalStateException("Windscribe $endpoint: empty reply (HTTP ${response.code})")
        }
        return response.body
    }

    private fun errorOf(code: Int): WindscribeError = when (code) {
        701 -> WindscribeError.AUTH
        702, 502 -> WindscribeError.AUTH
        703, 706, 1700 -> WindscribeError.ACCOUNT_UNAVAILABLE
        707 -> WindscribeError.RATE_LIMITED
        708 -> WindscribeError.CAPTCHA
        1310, 1311, 1312 -> WindscribeError.CONFIG
        1313 -> WindscribeError.KEY_LIMIT
        1340, 1341 -> WindscribeError.TWO_FA
        else -> WindscribeError.AUTH
    }

    companion object {
        private const val PLATFORM = "android"
        private const val APP_VERSION = "4.4"
        private const val SESSION_TYPE_ID = "4"
        private const val USER_AGENT = "Windscribe/$APP_VERSION ($PLATFORM)"
        private const val WG_PORT = 443
        // Sent as ovpn_version on ServerConfigs; the server tailors
        // the returned template to it (official clients send their
        // bundled OpenVPN version).
        private const val OVPN_VERSION = "2.6"
        private const val TUNNEL_DNS = "10.255.255.1"
        private val HOSTS = listOf("api.windscribe.com", "api.totallyacdn.com")

        // Public wsnet client constants (settings.h serverSharedKey /
        // signatureToken), published in Windscribe's open-source clients.
        private const val CLIENT_AUTH_SECRET = "952b4412f002315aa50751032fcaab03"
        private const val SIGNATURE_TOKEN = "if_you_copy_this_you_might_die_a_painful_death"

        /** Nearest to Iran first (Mlm's ordering), then least loaded. */
        private val NEAR = listOf(
            "TR", "AE", "BG", "RO", "GR", "AT", "HU", "DE", "CH", "NL",
            "FR", "GB", "BE", "IT", "PL", "CZ", "NO", "SE", "DK", "FI", "ES",
        )

        private val SERVER_ORDER: Comparator<WindscribeServer> = Comparator { a, b ->
            val ra = NEAR.indexOf(a.countryCode).let { if (it < 0) NEAR.size else it / 4 }
            val rb = NEAR.indexOf(b.countryCode).let { if (it < 0) NEAR.size else it / 4 }
            ra.compareTo(rb).takeIf { it != 0 }
                ?: (a.load ?: 100).compareTo(b.load ?: 100)
        }

        internal fun parseServers(
            locations: JsonObject,
            inventory: JsonObject,
            premium: Boolean,
            alc: Set<String>,
        ): List<WindscribeServer> {
            // datacenter id -> (location, datacenter), free/premium aware
            // exactly as Mlm's WsContract.servers.
            val centers = mutableMapOf<String, Pair<JsonObject, JsonObject>>()
            for (location in locations.objList("locations")) {
                val locationId = location.str("id")
                val locationAllowed = premium || location.int("premium_only") == 0 || locationId in alc
                if (!locationAllowed) continue
                for (dc in location.objList("datacenters")) {
                    if (dc.int("status") == 1 &&
                        (premium || dc.int("premium") == 0 || locationId in alc)
                    ) {
                        centers[dc.str("id")] = location to dc
                    }
                }
            }
            val out = mutableListOf<WindscribeServer>()
            val seen = mutableSetOf<String>()
            for (node in inventory.objList("servers")) {
                val (location, dc) = centers[node.str("dc_id")] ?: continue
                if (node.int("fd") == 1) continue
                val host = node.str("host")
                val ip3 = node.str("ip3")
                val pubkey = dc.str("wg_pubkey")
                if (host.isBlank() || ip3.isBlank() || !isWgKey(pubkey)) continue
                if (!seen.add(node.str("id").ifBlank { host })) continue
                out += WindscribeServer(
                    countryCode = location.str("country_code").uppercase(),
                    city = dc.str("city"),
                    nick = dc.str("nick"),
                    hostname = host,
                    ip = node.str("ip"),
                    ip2 = node.str("ip2"),
                    ip3 = ip3,
                    wgPublicKey = pubkey,
                    load = node.str("net_load").toIntOrNull(),
                    // The datacenter's OpenVPN certificate name
                    // (verify-x509-name pin), not a CA bundle.
                    ovpnX509 = dc.str("ovpn_x509"),
                )
            }
            return out
        }

        /** PortMap reply -> every advertised protocol with its ports. */
        internal fun parsePortMap(data: JsonObject): List<WindscribePortProtocol> {
            val entries = data["portmap"] as? JsonArray ?: return emptyList()
            val out = mutableListOf<WindscribePortProtocol>()
            for (entry in entries) {
                val obj = entry as? JsonObject ?: continue
                val rawName = obj.str("protocol").ifBlank { obj.str("heading") }
                if (rawName.isBlank()) continue
                val ports = (obj["ports"] as? JsonArray)
                    ?.mapNotNull { (it as? JsonPrimitive)?.content?.toIntOrNull() }
                    ?.filter { it in 1..65535 }
                    ?.distinct().orEmpty()
                val isWg = rawName.equals("wg", true) || rawName.equals("wireguard", true)
                out += WindscribePortProtocol(
                    name = if (isWg) "WireGuard" else rawName,
                    ports = ports,
                    isWireGuard = isWg,
                )
            }
            return out
        }

        /** Official WireguardUtil: SHA256(public key), first 32 bits masked into the CIDR. */
        internal fun clientAddressV4(publicKeyBase64: String, cidr: String): String {
            val parts = cidr.split('/')
            require(parts.size == 2) { "bad CIDR" }
            val prefix = parts[1].toInt()
            require(prefix in 1..32) { "bad CIDR prefix" }
            val octets = parts[0].split('.').map { it.toInt().also { b -> require(b in 0..255) } }
            require(octets.size == 4) { "bad CIDR address" }
            val network = octets.fold(0L) { acc, b -> (acc shl 8) or b.toLong() }
            val hash = sha256(Base64.decode(publicKeyBase64)).take(4)
                .fold(0L) { acc, b -> (acc shl 8) or (b.toLong() and 0xFF) }
            val hostMask = (1L shl (32 - prefix)) - 1
            val ip = (network and hostMask.inv()) or (hash and hostMask)
            return listOf(24, 16, 8, 0).joinToString(".") { ((ip shr it) and 0xFF).toString() } + "/32"
        }

        internal fun clientAddressV6(publicKeyBase64: String, cidr: String): String {
            val parts = cidr.split('/')
            require(parts.size == 2) { "bad CIDR" }
            val prefix = parts[1].toInt()
            require(prefix in 1..128) { "bad CIDR prefix" }
            val groups = expandIpv6(parts[0])
            val hash = sha256(Base64.decode(publicKeyBase64))
            val bytes = ByteArray(16)
            for (i in 0 until 8) {
                bytes[2 * i] = (groups[i] shr 8).toByte()
                bytes[2 * i + 1] = groups[i].toByte()
            }
            for (bit in prefix until 128) {
                val source = bit - prefix
                val set = source < 256 &&
                    (hash[source / 8].toInt() and (1 shl (7 - source % 8))) != 0
                if (set) {
                    bytes[bit / 8] = (bytes[bit / 8].toInt() or (1 shl (7 - bit % 8))).toByte()
                } else {
                    bytes[bit / 8] = (bytes[bit / 8].toInt() and (1 shl (7 - bit % 8)).inv()).toByte()
                }
            }
            val outGroups = (0 until 8).map {
                ((bytes[2 * it].toInt() and 0xFF) shl 8) or (bytes[2 * it + 1].toInt() and 0xFF)
            }
            return outGroups.joinToString(":") { it.toString(16) } + "/128"
        }

        private fun expandIpv6(text: String): List<Int> {
            val halves = text.split("::")
            require(halves.size in 1..2) { "bad IPv6" }
            fun parse(part: String): List<Int> =
                if (part.isEmpty()) emptyList()
                else part.split(':').map { it.toInt(16).also { g -> require(g in 0..0xFFFF) } }
            val head = parse(halves[0])
            val tail = if (halves.size == 2) parse(halves[1]) else emptyList()
            val missing = 8 - head.size - tail.size
            require(missing >= 0 && (halves.size == 1) == (missing == 0)) { "bad IPv6" }
            return head + List(missing) { 0 } + tail
        }

        internal fun decodeCaptchaArt(raw: String): String {
            val compact = raw.filterNot { it.isWhitespace() }
            val decoded = runCatching {
                val padded = when (compact.length % 4) {
                    2 -> "$compact=="
                    3 -> "$compact="
                    else -> compact
                }
                Base64.decode(padded).decodeToString()
            }.getOrNull()
            val printable = decoded != null && decoded.isNotBlank() &&
                decoded.all { it == '\n' || it == '\r' || it == '\t' || it in ' '..'~' }
            return if (printable && decoded!!.contains('\n')) decoded.replace("\r\n", "\n") else raw
        }

        /** Captcha/2FA answers: strip spaces and fold Persian/Arabic digits to ASCII. */
        internal fun normalizeCode(raw: String): String {
            val out = StringBuilder(raw.length)
            for (ch in raw) {
                when {
                    ch.isWhitespace() -> Unit
                    ch in '\u06F0'..'\u06F9' -> out.append('0' + (ch - '\u06F0'))
                    ch in '\u0660'..'\u0669' -> out.append('0' + (ch - '\u0660'))
                    else -> out.append(ch)
                }
            }
            return out.toString()
        }

        private fun isWgKey(key: String): Boolean =
            key.length == 44 && key.endsWith('=') &&
                runCatching { Base64.decode(key).size == 32 }.getOrDefault(false)

        private fun deviceId(): String {
            val b = secureRandomBytes(16)
            b[6] = ((b[6].toInt() and 0x0F) or 0x40).toByte()
            b[8] = ((b[8].toInt() and 0x3F) or 0x80).toByte()
            val hex = b.joinToString("") { (it.toInt() and 0xFF).toString(16).padStart(2, '0') }
            return "${hex.substring(0, 8)}-${hex.substring(8, 12)}-${hex.substring(12, 16)}" +
                "-${hex.substring(16, 20)}-${hex.substring(20)}"
        }

        private fun formEncode(text: String): String {
            val out = StringBuilder()
            for (byte in text.encodeToByteArray()) {
                val c = byte.toInt() and 0xFF
                when {
                    c in 'A'.code..'Z'.code || c in 'a'.code..'z'.code ||
                        c in '0'.code..'9'.code || c == '*'.code || c == '-'.code ||
                        c == '.'.code || c == '_'.code -> out.append(c.toChar())
                    c == ' '.code -> out.append('+')
                    else -> out.append('%').append(c.toString(16).uppercase().padStart(2, '0'))
                }
            }
            return out.toString()
        }

        private fun sha256Hex(data: ByteArray): String =
            sha256(data).joinToString("") { (it.toInt() and 0xFF).toString(16).padStart(2, '0') }
    }
}

private fun JsonObject.str(key: String): String =
    (this[key] as? JsonPrimitive)?.contentOrNull.orEmpty()

private fun JsonObject.int(key: String): Int =
    (this[key] as? JsonPrimitive)?.content?.toIntOrNull() ?: 0

private fun JsonObject.longOrNull(key: String): Long? =
    (this[key] as? JsonPrimitive)?.content?.toLongOrNull()?.takeIf { it >= 0 }

private fun JsonObject.objList(key: String): List<JsonObject> =
    (this[key] as? JsonArray)?.mapNotNull { it as? JsonObject }.orEmpty()

private fun JsonObject.strList(key: String): List<String> =
    (this[key] as? JsonArray)
        ?.mapNotNull { (it as? JsonPrimitive)?.content?.takeIf { s -> s.isNotBlank() } }
        .orEmpty()

/** MD5 (RFC 1321), needed only for wsnet's client_auth_hash. */
internal fun md5Hex(text: String): String {
    val s = intArrayOf(
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
        5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
        4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
        6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    )
    val k = intArrayOf(
        0xd76aa478.toInt(), 0xe8c7b756.toInt(), 0x242070db, 0xc1bdceee.toInt(),
        0xf57c0faf.toInt(), 0x4787c62a, 0xa8304613.toInt(), 0xfd469501.toInt(),
        0x698098d8, 0x8b44f7af.toInt(), 0xffff5bb1.toInt(), 0x895cd7be.toInt(),
        0x6b901122, 0xfd987193.toInt(), 0xa679438e.toInt(), 0x49b40821,
        0xf61e2562.toInt(), 0xc040b340.toInt(), 0x265e5a51, 0xe9b6c7aa.toInt(),
        0xd62f105d.toInt(), 0x02441453, 0xd8a1e681.toInt(), 0xe7d3fbc8.toInt(),
        0x21e1cde6, 0xc33707d6.toInt(), 0xf4d50d87.toInt(), 0x455a14ed,
        0xa9e3e905.toInt(), 0xfcefa3f8.toInt(), 0x676f02d9, 0x8d2a4c8a.toInt(),
        0xfffa3942.toInt(), 0x8771f681.toInt(), 0x6d9d6122, 0xfde5380c.toInt(),
        0xa4beea44.toInt(), 0x4bdecfa9, 0xf6bb4b60.toInt(), 0xbebfbc70.toInt(),
        0x289b7ec6, 0xeaa127fa.toInt(), 0xd4ef3085.toInt(), 0x04881d05,
        0xd9d4d039.toInt(), 0xe6db99e5.toInt(), 0x1fa27cf8, 0xc4ac5665.toInt(),
        0xf4292244.toInt(), 0x432aff97, 0xab9423a7.toInt(), 0xfc93a039.toInt(),
        0x655b59c3, 0x8f0ccc92.toInt(), 0xffeff47d.toInt(), 0x85845dd1.toInt(),
        0x6fa87e4f, 0xfe2ce6e0.toInt(), 0xa3014314.toInt(), 0x4e0811a1,
        0xf7537e82.toInt(), 0xbd3af235.toInt(), 0x2ad7d2bb, 0xeb86d391.toInt(),
    )
    val input = text.encodeToByteArray()
    val bitLen = input.size.toLong() * 8
    val paddedSize = ((input.size + 9 + 63) / 64) * 64
    val msg = ByteArray(paddedSize)
    input.copyInto(msg)
    msg[input.size] = 0x80.toByte()
    for (i in 0 until 8) msg[paddedSize - 8 + i] = (bitLen shr (8 * i)).toByte()

    var a0 = 0x67452301
    var b0 = 0xefcdab89.toInt()
    var c0 = 0x98badcfe.toInt()
    var d0 = 0x10325476
    val m = IntArray(16)
    for (chunk in 0 until paddedSize step 64) {
        for (i in 0 until 16) {
            val o = chunk + i * 4
            m[i] = (msg[o].toInt() and 0xFF) or ((msg[o + 1].toInt() and 0xFF) shl 8) or
                ((msg[o + 2].toInt() and 0xFF) shl 16) or ((msg[o + 3].toInt() and 0xFF) shl 24)
        }
        var a = a0
        var b = b0
        var c = c0
        var d = d0
        for (i in 0 until 64) {
            val f: Int
            val g: Int
            when (i / 16) {
                0 -> { f = (b and c) or (b.inv() and d); g = i }
                1 -> { f = (d and b) or (d.inv() and c); g = (5 * i + 1) % 16 }
                2 -> { f = b xor c xor d; g = (3 * i + 5) % 16 }
                else -> { f = c xor (b or d.inv()); g = (7 * i) % 16 }
            }
            val tmp = d
            d = c
            c = b
            val sum = a + f + k[i] + m[g]
            b += (sum shl s[i]) or (sum ushr (32 - s[i]))
            a = tmp
        }
        a0 += a
        b0 += b
        c0 += c
        d0 += d
    }
    val out = StringBuilder()
    for (word in intArrayOf(a0, b0, c0, d0)) {
        for (i in 0 until 4) {
            out.append(((word shr (8 * i)) and 0xFF).toString(16).padStart(2, '0'))
        }
    }
    return out.toString()
}
