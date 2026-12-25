package dev.cluvex.zedsecure.domain.config

import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.add
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.doubleOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.longOrNull
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject

/**
 * Geph (گف) profile: one geph5 account secret plus an optional exit
 * pin. The core is the upstream geph5-client binary (libgeph.so, see
 * native/geph/README.md); it fetches its own exit list from the broker,
 * so there is no server list to store here -- only the constraint the
 * user picked.
 *
 * The [secret] is the whole account credential. It must never appear
 * in logs, share links or exports: [toString] is redacted, and the
 * profile-source wiring must keep this source out of share-link
 * building entirely (unlike Lantern, whose tag is not a credential).
 *
 * Geph has no upstream-proxy setting in its client config, so a Geph
 * profile can only ever dial direct: no Over Aether, and it cannot be
 * a chain inner. It can carry a chain (its SOCKS port is a normal
 * local proxy), like Lantern.
 */
@Serializable
data class GephProfile(
    val secret: String = "",
    /** ISO country code of the pinned exit, blank = auto. */
    val exitCountry: String = "",
    /** City code within [exitCountry], blank = any city there. */
    val exitCity: String = "",
    /** Exact exit hostname; wins over country/city when set. */
    val exitHostname: String = "",
    /**
     * Upstream `allow_direct`: when the tunnel cannot be established
     * the core may connect directly instead of failing. Off by
     * default -- silently leaking around the tunnel is never the
     * right default for this app.
     */
    val allowDirect: Boolean = false,
) {
    val isValid: Boolean get() = secret.isNotBlank()

    /** Human label for the pin, for sheets/rows; never the secret. */
    val exitLabel: String
        get() = when {
            exitHostname.isNotBlank() -> exitHostname
            exitCountry.isNotBlank() && exitCity.isNotBlank() ->
                "${exitCountry.uppercase()} · $exitCity"
            exitCountry.isNotBlank() -> exitCountry.uppercase()
            else -> "Auto"
        }

    // Redacted on purpose: the generated toString would print the
    // account secret into any log line that interpolates a profile.
    override fun toString(): String =
        "GephProfile(secret=<redacted>, exit=$exitLabel, allowDirect=$allowDirect)"
}

/** One exit from the broker's net_status, for the exit picker. */
data class GephExit(
    val hostname: String,
    val country: String,
    val city: String,
    /** 0..1-ish load figure reported by the broker; lower is emptier. */
    val load: Double,
    /** Account levels allowed on this exit, e.g. ["free", "plus"]. */
    val allowedLevels: List<String>,
    val category: String,
) {
    val isFree: Boolean get() = allowedLevels.any { it.equals("free", ignoreCase = true) }
}

/** Account facts behind a secret, from broker_rpc get_user_info_by_cred. */
data class GephAccount(
    val userId: Long,
    /** Unix seconds when Plus expires; null/0 = free account. */
    val plusExpiresUnix: Long?,
    val recurring: Boolean,
    val mbUsed: Long?,
    val mbLimit: Long?,
) {
    val isPlus: Boolean get() = (plusExpiresUnix ?: 0L) > 0L
}

/**
 * Builds the geph5-client config JSON and parses its control-protocol
 * replies. The config struct upstream is `deny_unknown_fields`, so the
 * key set here is exactly the pinned core's field set -- adding a key
 * the core does not know makes it refuse to start.
 *
 * The broker endpoints and broker_keys below are the public values
 * from upstream's own default-config.yaml at the pinned commit
 * (binaries/geph5-app/default-config.yaml in geph-official/geph5):
 * they are how every Geph client finds and authenticates the broker,
 * not credentials. When the pinned commit moves, re-check that file
 * and update these together with it.
 */
object GephConfigBuilder {

    /**
     * @param socksPort loopback SOCKS5 port the TUN bridge dials;
     *   0 = bind no SOCKS listener (dry-run query engine).
     * @param httpPort loopback HTTP proxy port; 0 = none.
     * @param controlUnixPath filesystem path of the control socket
     *   (newline JSON-RPC: conn_info, net_status, registration,
     *   broker_rpc). Always set: it is the only control channel.
     * @param cachePath SQLite cache file, keyed by credential hash by
     *   the caller so accounts never share auth tokens.
     * @param dryRun query engine: control/broker RPC only, no tunnel,
     *   no proxy listeners, secret-less (registration, exit list,
     *   secret validation).
     */
    fun build(
        profile: GephProfile,
        socksPort: Int,
        httpPort: Int,
        controlUnixPath: String,
        cachePath: String,
        dryRun: Boolean = false,
    ): String {
        val config = buildJsonObject {
            if (!dryRun && socksPort > 0) put("socks5_listen", "127.0.0.1:$socksPort")
            else put("socks5_listen", JsonNull)
            if (!dryRun && httpPort > 0) put("http_proxy_listen", "127.0.0.1:$httpPort")
            else put("http_proxy_listen", JsonNull)
            // No PAC file: nothing here autoconfigures a system proxy.
            put("pac_listen", JsonNull)
            // Control is unix-socket only; a TCP control port would be
            // reachable by every app on the phone.
            put("control_listen", JsonNull)
            put("control_listen_unix", controlUnixPath)
            put("exit_constraint", exitConstraint(profile))
            put("allow_direct", profile.allowDirect)
            put("cache", cachePath)
            put("broker", brokerSource())
            putJsonObject("tunneled_broker") { put("direct", "https://broker.geph.io") }
            put("broker_keys", brokerKeys())
            putJsonArray("port_forward") { }
            put("spoof_dns", false)
            put("passthrough_china", false)
            // Strict: private/LAN destinations go through the tunnel
            // too. The upstream default (true) would let LAN traffic
            // bypass it, which is wrong behind a full-tunnel TUN.
            put("allow_lan", false)
            put("dry_run", dryRun)
            putJsonObject("credentials") {
                put("secret", if (dryRun) "" else profile.secret.trim())
            }
            putJsonObject("sess_metadata") { }
            put("task_limit", JsonNull)
        }
        return config.toString()
    }

    /** Upstream ExitConstraint, externally tagged snake_case. */
    fun exitConstraint(profile: GephProfile): JsonElement = when {
        profile.exitHostname.isNotBlank() -> buildJsonObject {
            put("hostname", profile.exitHostname.trim())
        }
        profile.exitCountry.isNotBlank() && profile.exitCity.isNotBlank() -> buildJsonObject {
            putJsonArray("country_city") {
                add(profile.exitCountry.trim().uppercase())
                add(profile.exitCity.trim())
            }
        }
        profile.exitCountry.isNotBlank() -> buildJsonObject {
            put("country", profile.exitCountry.trim().uppercase())
        }
        else -> JsonPrimitive("auto")
    }

    // priority_race: delay-ms -> broker source, raced in that order.
    // Verbatim public endpoints from upstream default-config.yaml at
    // the pinned commit (see the object doc).
    private fun brokerSource(): JsonObject = buildJsonObject {
        putJsonObject("priority_race") {
            putJsonObject("1500") {
                putJsonObject("aws_lambda") {
                    put("function_name", "geph-lambda-bouncer")
                    put("region", "us-east-1")
                    put(
                        "obfs_key",
                        "855MJGAMB58MCPJBB97NADJ36D64WM2T:" +
                            "C4TN2M1H68VNMRVCCH57GDV2C5VN6V3RB8QMWP235D0P4RT2ACV7GVTRCHX3EC37",
                    )
                }
            }
            putJsonObject("1000") {
                putJsonObject("fronted") {
                    put("front", "https://gcore.com/")
                    put("host", "broker-gcore.geph.io")
                }
            }
            putJsonObject("0") {
                putJsonObject("fronted") {
                    put("front", "https://fonts.bunny.net/")
                    put("host", "geph-broker-d5ff98b7.b-cdn.net")
                }
            }
            putJsonObject("500") {
                putJsonObject("fronted") {
                    put("front", "https://www.cdn77.com/")
                    put("host", "1826209743.rsc.cdn77.org")
                }
            }
        }
    }

    // Public broker verification keys, same source as above.
    private fun brokerKeys(): JsonObject = buildJsonObject {
        put("master", "88c1d2d4197bed815b01a22cadfc6c35aa246dddb553682037a118aebfaa3954")
        put("mizaru_free", "0558216cbab7a9c46f298f4c26e171add9af87d0694988b8a8fe52ee932aa754")
        put("mizaru_plus", "cf6f58868c6d9459b3a63bc2bd86165631b3e916bad7f62b578cd9614e0bcb3b")
        put(
            "mizaru_bw",
            "3082010a0282010100d0ae53a794ea37bf2e100cb3a872177ec6c11e8375fdcbf92960ce0293465674" +
                "eb1426a1841b7622a58979a5ff3f8aa2301a621545e9b90bb39d1a6bfda19d6ca1aae74a3192ddfd2" +
                "b9558eb652c3c2c22f42bdde272852fb67d93cae5846213512c474bf799844aee019bf718f6fa6422" +
                "3be06364459fc8dec66796b141d450d730c4fffe1cac7df8f05591560afa44bcf274f6c0e2303b39c" +
                "21ab09d19b459ee594512b8341f3d407c026e2509f42c6d89f82f6a3a36fd5c05ad423cd99ad39089" +
                "403eb9122ea60ef6648afff65438e8e26ce41fa55b9b18741965c77a627bae947bd38fc345e9adab42" +
                "d6c458f6e194e4232cfd3f04924d5a5e932fe769610203010001",
        )
    }

    /**
     * Parses a net_status result: `{exits: {hostname: [pubkey,
     * {country, city, load, expiry}, {allowed_levels, category}]}}`.
     * Sorted by country, then city, then load, for the picker.
     */
    fun parseNetStatus(resultJson: String): List<GephExit> {
        val exits = runCatching {
            Json.parseToJsonElement(resultJson).jsonObject["exits"]?.jsonObject
        }.getOrNull() ?: return emptyList()
        return exits.entries.mapNotNull { (hostname, value) ->
            val parts = runCatching { value.jsonArray }.getOrNull() ?: return@mapNotNull null
            val descriptor = parts.getOrNull(1)?.let { runCatching { it.jsonObject }.getOrNull() }
                ?: return@mapNotNull null
            val meta = parts.getOrNull(2)?.let { runCatching { it.jsonObject }.getOrNull() }
            GephExit(
                hostname = hostname,
                country = descriptor["country"]?.jsonPrimitive?.contentOrNull.orEmpty(),
                city = descriptor["city"]?.jsonPrimitive?.contentOrNull.orEmpty(),
                load = descriptor["load"]?.jsonPrimitive?.doubleOrNull ?: 0.0,
                allowedLevels = meta?.get("allowed_levels")
                    ?.let { runCatching { it.jsonArray }.getOrNull() }
                    ?.mapNotNull { it.jsonPrimitive.contentOrNull }
                    .orEmpty(),
                category = meta?.get("category")?.jsonPrimitive?.contentOrNull.orEmpty(),
            )
        }.sortedWith(compareBy({ it.country }, { it.city }, { it.load }))
    }

    /**
     * Parses a get_user_info_by_cred result. Null result = the broker
     * does not know that secret (wrong secret), which is distinct
     * from a transport failure the caller reports separately.
     */
    fun parseAccount(resultJson: String): GephAccount? {
        val obj = runCatching {
            Json.parseToJsonElement(resultJson).takeIf { it !is JsonNull }?.jsonObject
        }.getOrNull() ?: return null
        val bw = obj["bw_consumption"]?.let { runCatching { it.jsonObject }.getOrNull() }
        return GephAccount(
            userId = obj["user_id"]?.jsonPrimitive?.longOrNull ?: 0L,
            plusExpiresUnix = obj["plus_expires_unix"]?.jsonPrimitive?.longOrNull,
            recurring = obj["recurring"]?.jsonPrimitive?.contentOrNull == "true",
            mbUsed = bw?.get("mb_used")?.jsonPrimitive?.longOrNull,
            mbLimit = bw?.get("mb_limit")?.jsonPrimitive?.longOrNull,
        )
    }

    /** Credential parameter for broker_rpc calls: `{"secret": …}`. */
    fun credentialParam(secret: String): JsonObject =
        buildJsonObject { put("secret", secret.trim()) }

    /** Wraps raw JSON values as a JSON-RPC params array string. */
    fun paramsArray(vararg values: JsonElement): String =
        JsonArray(values.toList()).toString()
}
