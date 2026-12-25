@file:OptIn(kotlin.io.encoding.ExperimentalEncodingApi::class)

package dev.cluvex.zedsecure.data.config

import dev.cluvex.zedsecure.core.LogBus
import dev.cluvex.zedsecure.platform.AppInfo
import dev.cluvex.zedsecure.platform.KeyValueStore
import dev.cluvex.zedsecure.platform.currentTimeMillis
import dev.cluvex.zedsecure.platform.HttpTextResponse
import dev.cluvex.zedsecure.platform.httpGetResponse
import dev.cluvex.zedsecure.platform.httpPostBytes
import dev.cluvex.zedsecure.platform.newId
import dev.cluvex.zedsecure.platform.secureRandomBytes
import dev.cluvex.zedsecure.crypto.ZsxCrypto
import dev.cluvex.zedsecure.crypto.ZsxExpiredException
import dev.cluvex.zedsecure.crypto.ZsxMetadata
import dev.cluvex.zedsecure.crypto.ZsxSealRequest
import dev.cluvex.zedsecure.domain.config.AmneziaCaptcha
import dev.cluvex.zedsecure.domain.config.AmneziaCaptchaRequiredException
import dev.cluvex.zedsecure.domain.config.AmneziaFree
import dev.cluvex.zedsecure.domain.config.AmneziaFreeApi
import dev.cluvex.zedsecure.domain.config.AmneziaFreeMeta
import dev.cluvex.zedsecure.domain.config.AmneziaFreeOutcome
import dev.cluvex.zedsecure.domain.config.AmneziaFreePending
import dev.cluvex.zedsecure.domain.config.AmneziaFreeResult
import dev.cluvex.zedsecure.domain.config.AmneziaGatewayResponse
import dev.cluvex.zedsecure.domain.config.AmneziaGatewayTransport
import dev.cluvex.zedsecure.domain.config.FirefoxApi
import dev.cluvex.zedsecure.domain.config.FirefoxError
import dev.cluvex.zedsecure.domain.config.FirefoxException
import dev.cluvex.zedsecure.domain.config.FirefoxProfileSettings
import dev.cluvex.zedsecure.domain.config.FirefoxServer
import dev.cluvex.zedsecure.domain.config.FirefoxStoredAuth
import dev.cluvex.zedsecure.domain.config.GephProfile
import dev.cluvex.zedsecure.domain.config.AmneziaLink
import dev.cluvex.zedsecure.domain.config.VpnGate
import dev.cluvex.zedsecure.domain.config.VpnGateMeta
import dev.cluvex.zedsecure.domain.config.AutoMember
import dev.cluvex.zedsecure.domain.config.AutoSelectNoMembersException
import dev.cluvex.zedsecure.domain.config.AutoSelectBuild
import dev.cluvex.zedsecure.domain.config.AutoSelectIds
import dev.cluvex.zedsecure.domain.config.AutoSelectTuning
import dev.cluvex.zedsecure.domain.config.RuleGroup
import dev.cluvex.zedsecure.domain.config.SniSpoofLink
import dev.cluvex.zedsecure.domain.config.ZedLink
import dev.cluvex.zedsecure.domain.config.ConfigParser
import dev.cluvex.zedsecure.domain.config.AwgConfig
import dev.cluvex.zedsecure.domain.config.ShareLink
import dev.cluvex.zedsecure.domain.config.CustomConfig
import dev.cluvex.zedsecure.domain.config.ConfigParseException
import dev.cluvex.zedsecure.domain.config.ProfileSource
import dev.cluvex.zedsecure.domain.config.OvpnConfig
import dev.cluvex.zedsecure.domain.config.Protocol
import dev.cluvex.zedsecure.domain.config.ServerConfig
import dev.cluvex.zedsecure.domain.config.SsdLink
import dev.cluvex.zedsecure.domain.config.SshLink
import dev.cluvex.zedsecure.domain.config.SingBoxJson
import dev.cluvex.zedsecure.domain.config.SingBoxLinks
import dev.cluvex.zedsecure.domain.config.ServerIdentity
import dev.cluvex.zedsecure.domain.config.ClashYaml
import dev.cluvex.zedsecure.domain.config.SingBoxOnlyServers
import dev.cluvex.zedsecure.domain.config.SubscriptionPreset
import dev.cluvex.zedsecure.domain.config.Subscription
import dev.cluvex.zedsecure.domain.config.SubscriptionHeaders
import dev.cluvex.zedsecure.domain.config.SubscriptionMeta
import dev.cluvex.zedsecure.domain.config.Ikev2Profile
import dev.cluvex.zedsecure.domain.config.ProtonApi
import dev.cluvex.zedsecure.domain.config.ProtonError
import dev.cluvex.zedsecure.domain.config.ProtonException
import dev.cluvex.zedsecure.domain.config.ProtonStoredAuth
import dev.cluvex.zedsecure.domain.config.SubscriptionParser
import dev.cluvex.zedsecure.domain.config.WindscribeApi
import dev.cluvex.zedsecure.domain.config.WindscribeError
import dev.cluvex.zedsecure.domain.config.WindscribeException
import dev.cluvex.zedsecure.domain.config.WindscribeSession
import dev.cluvex.zedsecure.domain.config.toStoredJson
import dev.cluvex.zedsecure.domain.config.windscribeSessionFromStoredJson
import dev.cluvex.zedsecure.domain.config.SubscriptionSchedule
import dev.cluvex.zedsecure.domain.config.VpnProfile
import dev.cluvex.zedsecure.domain.config.XrayJsonBuilder
import kotlin.io.encoding.Base64
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject

class ProxyChainMemberMissingException(val missing: List<String>) :
    Exception("Proxy chain is missing ${missing.size} member(s): ${missing.joinToString(", ")}")

class CrossChainUnsupportedException(val reason: String, val engine: String) :
    Exception("Cross chain unsupported ($reason): $engine") {
    companion object {
        const val CARRIER = "carrier"
        const val DIALER = "dialer"
    }
}

class CrossChainUdpUnsupportedException(val protocol: String, val carrier: String) :
    Exception("$protocol needs UDP, which $carrier cannot relay")

/** Result of installing/refreshing Amnezia Free (captcha may intervene). */
sealed interface AmneziaInstallOutcome {
    data class Installed(
        val subscription: Subscription,
        val result: AmneziaFreeResult,
    ) : AmneziaInstallOutcome

    /** Show [captcha] to the user, then re-call with [pending] + solution. */
    data class Captcha(
        val captcha: AmneziaCaptcha,
        val pending: AmneziaFreePending,
    ) : AmneziaInstallOutcome
}

class ConfigRepository(private val store: KeyValueStore) {
    private val json = Json { ignoreUnknownKeys = true }
    private val lenientJson = Json { ignoreUnknownKeys = true; isLenient = true }
    private val prettyJson = Json { prettyPrint = true }

    private val writer = CoroutineScope(SupervisorJob() + Dispatchers.Default.limitedParallelism(1))
    private val profileWrites = Channel<List<VpnProfile>>(Channel.CONFLATED)
    private val subscriptionWrites = Channel<List<Subscription>>(Channel.CONFLATED)

    init {
        writer.launch {
            for (snapshot in profileWrites) runCatching { store.putString(KEY_PROFILES, json.encodeToString(snapshot)) }
        }
        writer.launch {
            for (snapshot in subscriptionWrites) runCatching { store.putString(KEY_SUBS, json.encodeToString(snapshot)) }
        }
    }

    private val _profiles = MutableStateFlow(loadProfiles())
    val profiles: StateFlow<List<VpnProfile>> = _profiles.asStateFlow()

    private val _subscriptions = MutableStateFlow(loadSubscriptions())
    val subscriptions: StateFlow<List<Subscription>> = _subscriptions.asStateFlow()

    private val _activeId = MutableStateFlow(store.getString(KEY_ACTIVE))
    val activeId: StateFlow<String?> = _activeId.asStateFlow()

    fun activeProfile(): VpnProfile? = _activeId.value?.let { profile(it) }

    fun profile(id: String): VpnProfile? =
        _profiles.value.firstOrNull { it.id == id } ?: autoSelectProfile(id)

    private fun activeExists(): Boolean = _activeId.value?.let { profile(it) } != null

    fun importText(text: String, subscriptionId: String = ""): Result<Int> = runCatching {
        val trimmed = text.trim()
        require(trimmed.isNotEmpty()) { "empty" }

        val sshLines = trimmed.lines().map { it.trim() }.filter { SshLink.isSshLink(it) }
        if (sshLines.isNotEmpty()) {
            var added = 0
            sshLines.forEach { line ->
                SshLink.parse(line)?.let { (nm, prof) -> addSsh(prof, nm); added++ }
            }
            if (added > 0) return@runCatching added
            throw IllegalArgumentException("no usable ssh:// config found")
        }

        if (ZedLink.isZedLink(trimmed)) return@runCatching importZedLink(trimmed)

        if (SniSpoofLink.isSniSpoofLink(trimmed)) {
            val (nm, prof) = SniSpoofLink.parse(trimmed)
                ?: throw IllegalArgumentException("invalid snispoof:// link")
            addSniSpoof(prof, nm)
            return@runCatching 1
        }

        if (SsdLink.isSsdLink(trimmed)) {
            val links = SsdLink.parse(trimmed)
            require(links.isNotEmpty()) { "no servers in this ssd:// subscription" }
            return@runCatching importText(links.joinToString("\n"), subscriptionId).getOrThrow()
        }

        if (AmneziaLink.isAmneziaLink(trimmed) || AmneziaLink.isAmneziaJson(trimmed) ||
            AmneziaLink.isAmneziaBlob(trimmed)
        ) {
            when (val payload = AmneziaLink.parse(trimmed)) {
                is AmneziaLink.Payload.Configs -> {
                    var added = 0
                    var lastError: Throwable? = null
                    payload.items.forEach { item ->

                        importText(item.text, subscriptionId)
                            .onSuccess { added += it }
                            .onFailure { lastError = it }
                    }
                    if (added == 0) {
                        throw IllegalArgumentException(
                            lastError?.message?.takeIf { it.isNotBlank() } ?: "unsupported vpn:// config",
                        )
                    }
                    return@runCatching added
                }

                AmneziaLink.Payload.Backup -> throw AmneziaLink.UnsupportedException(
                    AmneziaLink.Reason.Backup,
                    "this is an Amnezia backup - restore it, don't import it",
                )
                AmneziaLink.Payload.Subscription -> throw AmneziaLink.UnsupportedException(
                    AmneziaLink.Reason.Subscription,
                    "Amnezia Free/Premium subscriptions need Amnezia's own servers",
                )
                is AmneziaLink.Payload.Unusable -> throw AmneziaLink.UnsupportedException(
                    AmneziaLink.Reason.NoRunnableContainer,
                    "no runnable protocol in this Amnezia config (${payload.reason})",
                )
                AmneziaLink.Payload.Unsupported ->
                    throw IllegalArgumentException("unsupported vpn:// config")
            }
        }

        if (OvpnConfig.looksLikeOvpn(trimmed)) {
            addOvpn(trimmed, subscriptionId = subscriptionId).getOrThrow()
            return@runCatching 1
        }

        if (ConfigParser.looksLikeWireguardConf(trimmed)) {
            val link = ShareLink.build(ConfigParser.parseWireguardConf(trimmed))
            return@runCatching importText(link, subscriptionId).getOrThrow()
        }

        if (ClashYaml.looksLike(trimmed)) {
            val items = ClashYaml.parse(trimmed)
            if (items.isEmpty()) throw IllegalArgumentException("no supported proxies in this Clash config")
            return@runCatching importClash(items, subscriptionId)
        }

        val bodies = buildList {
            runCatching { ConfigParser.decodeBase64Utf8(trimmed) }
                .getOrNull()
                ?.trim()
                ?.takeIf { it.isNotEmpty() }
                ?.let { add(it) }
            add(trimmed)
        }.distinct()

        bodies.forEach { body ->

            importSingBoxJson(body, subscriptionId)?.let { return@runCatching it }
        }

        bodies.forEach { body ->
            val custom = importCustomJson(body, subscriptionId)
            if (custom > 0) return@runCatching custom
        }

        val links = bodies.map { SubscriptionParser.extractLinks(it) }
            .firstOrNull { it.isNotEmpty() }
            ?: throw IllegalArgumentException("no supported links found")

        val current = _profiles.value
        val fresh = mutableListOf<VpnProfile>()
        var duplicates = 0
        val preset = presetFor(subscriptionId)
        links.map { preset?.apply(it) ?: it }.forEach { link ->
            runCatching {
                VpnProfile.fromAnyLink(
                    link = link,
                    id = newId(),
                    addedAt = currentTimeMillis(),
                    subscriptionId = subscriptionId,
                )
            }.onSuccess { profile ->
                val duplicate = (current + fresh).any {
                    it.rawPayload() == link && it.subscriptionId == subscriptionId
                }
                if (duplicate) duplicates++ else fresh += profile
            }
        }

        lastImportDuplicates = duplicates

        _profiles.value =
            if (subscriptionId.isBlank()) fresh + current else current + fresh
        persistProfiles()
        if (_activeId.value == null) setActive(_profiles.value.firstOrNull()?.id)
        fresh.size
    }

    private var lastImportDuplicates: Int = 0

    private fun presetFor(subscriptionId: String): SubscriptionPreset? = subscriptionId.takeIf { it.isNotBlank() }
        ?.let { id -> _subscriptions.value.firstOrNull { it.id == id.removePrefix(STAGING).removePrefix(EXTRA) }?.preset }
        ?.takeUnless { it.isEmpty }

    private fun importClash(items: List<ClashYaml.Item>, subscriptionId: String): Int {
        val current = _profiles.value
        val fresh = mutableListOf<VpnProfile>()
        var duplicates = 0
        val preset = presetFor(subscriptionId)
        items.forEach { item ->
            runCatching {
                when (item) {
                    is ClashYaml.Link -> VpnProfile.fromAnyLink(
                        link = preset?.apply(item.link) ?: item.link,
                        id = newId(),
                        addedAt = currentTimeMillis(),
                        subscriptionId = subscriptionId,
                    )
                    is ClashYaml.SingBox -> VpnProfile.fromSingBox(
                        server = SingBoxJson.servers(item.fragment).first(),
                        id = newId(),
                        addedAt = currentTimeMillis(),
                        subscriptionId = subscriptionId,
                        name = item.name,
                    )
                }
            }.onSuccess { profile ->
                val payload = profile.rawPayload()
                val duplicate = (current + fresh).any { it.subscriptionId == subscriptionId && it.rawPayload() == payload }
                if (duplicate) duplicates++ else fresh += profile
            }
        }
        lastImportDuplicates = duplicates
        if (fresh.isEmpty()) {
            if (duplicates > 0) return 0
            throw IllegalArgumentException("no supported proxies in this Clash config")
        }
        _profiles.value = if (subscriptionId.isBlank()) fresh + current else current + fresh
        persistProfiles()
        if (_activeId.value == null) setActive(_profiles.value.firstOrNull()?.id)
        return fresh.size
    }

    private fun importSingBoxJson(body: String, subscriptionId: String): Int? {
        val shape = SingBoxJson.shapeOf(body)
        if (shape == SingBoxJson.Shape.None) return null
        if (shape == SingBoxJson.Shape.FullConfig && subscriptionId.isBlank()) {
            addSingBoxConfig(body).getOrThrow()
            return 1
        }
        val servers = SingBoxJson.servers(body)
        if (servers.isEmpty()) throw IllegalArgumentException("no sing-box servers found")
        val current = _profiles.value
        val fresh = mutableListOf<VpnProfile>()
        var duplicates = 0
        servers.forEach { server ->
            val profile = VpnProfile.fromSingBox(
                server = server,
                id = newId(),
                addedAt = currentTimeMillis(),
                subscriptionId = subscriptionId,
            )
            val duplicate = (current + fresh).any {
                it.subscriptionId == subscriptionId && (it.source as? ProfileSource.SingBox)?.json == server.fragment
            }
            if (duplicate) duplicates++ else fresh += profile
        }
        lastImportDuplicates = duplicates
        _profiles.value = if (subscriptionId.isBlank()) fresh + current else current + fresh
        persistProfiles()
        if (_activeId.value == null) setActive(_profiles.value.firstOrNull()?.id)
        return fresh.size
    }

    fun addOvpn(
        text: String,
        name: String? = null,
        username: String? = null,
        password: String? = null,
        subscriptionId: String = "",
    ): Result<VpnProfile> = runCatching {
        val fragment = OvpnConfig.toSingBoxFragment(text, name = name, username = username, password = password)
        val server = SingBoxJson.servers(fragment).firstOrNull()
            ?: throw IllegalArgumentException("no OpenVPN server in the profile")
        val profile = VpnProfile.fromSingBox(
            server = server,
            id = newId(),
            addedAt = currentTimeMillis(),
            subscriptionId = subscriptionId,
            name = name,
        )
        profile.toXrayConfigJson()
        _profiles.value =
            if (subscriptionId.isBlank()) listOf(profile) + _profiles.value else _profiles.value + profile
        persistProfiles()
        if (_activeId.value == null) setActive(profile.id)
        profile
    }

    fun addSingBoxConfig(json: String, name: String? = null, subscriptionId: String = ""): Result<VpnProfile> = runCatching {
        require(SingBoxJson.shapeOf(json) != SingBoxJson.Shape.None) { "not a sing-box config" }
        val profile = VpnProfile.fromSingBoxConfig(
            json = json,
            id = newId(),
            addedAt = currentTimeMillis(),
            name = name,
            subscriptionId = subscriptionId,
        )
        _profiles.value = if (subscriptionId.isBlank()) listOf(profile) + _profiles.value else _profiles.value + profile
        persistProfiles()
        if (_activeId.value == null) setActive(profile.id)
        profile
    }

    fun updateSingBox(id: String, json: String): Result<VpnProfile> = runCatching {
        val existing = profile(id) ?: throw IllegalArgumentException("unknown profile")
        val rebuilt = when (existing.source) {
            is ProfileSource.SingBox -> {
                val server = SingBoxJson.servers(json).firstOrNull()
                    ?: throw IllegalArgumentException("no sing-box server in the JSON")
                VpnProfile.fromSingBox(server, existing.id, existing.addedAt, existing.subscriptionId, existing.name)
            }
            is ProfileSource.SingBoxConfig -> {
                require(SingBoxJson.shapeOf(json) != SingBoxJson.Shape.None) { "not a sing-box config" }
                VpnProfile.fromSingBoxConfig(json, existing.id, existing.addedAt, existing.name, existing.subscriptionId)
            }
            else -> throw IllegalArgumentException("not a sing-box profile")
        }.copy(lastPingMs = existing.lastPingMs, countryCode = existing.countryCode)
        _profiles.value = _profiles.value.map { if (it.id == id) rebuilt else it }
        persistProfiles()
        rebuilt
    }

    private fun importCustomJson(body: String, subscriptionId: String): Int {
        if (!CustomConfig.looksLikeCustomJson(body)) return 0

        val clean = dev.cluvex.zedsecure.domain.config.Jsonc.strip(body)
        val element = runCatching { lenientJson.parseToJsonElement(clean) }.getOrNull() ?: return 0

        val objects: List<JsonObject> = when (element) {
            is JsonArray -> element.mapNotNull { it as? JsonObject }
            is JsonObject -> listOf(element)
            else -> emptyList()
        }
        if (objects.isEmpty()) return 0

        var added = 0
        objects.forEach { obj ->
            val raw = prettyJson.encodeToString(JsonObject.serializer(), obj)
            runCatching { addRawJson(raw, subscriptionId = subscriptionId).getOrThrow() }
                .onSuccess { added++ }
        }
        return added
    }

    fun addRawJson(
        rawJson: String,
        name: String? = null,
        subscriptionId: String = "",
    ): Result<VpnProfile> = runCatching {
        val profile = VpnProfile.fromRawJson(
            rawJson = rawJson,
            id = newId(),
            addedAt = currentTimeMillis(),
            fallbackName = name,
            subscriptionId = subscriptionId,
        )

        profile.toXrayConfigJson()

        _profiles.value =
            if (subscriptionId.isBlank()) listOf(profile) + _profiles.value
            else _profiles.value + profile
        persistProfiles()
        if (_activeId.value == null) setActive(profile.id)
        profile
    }

    fun updateRawJson(id: String, rawJson: String): Result<VpnProfile> = runCatching {
        val existing = profile(id) ?: throw IllegalArgumentException("unknown profile")
        val rebuilt = VpnProfile.fromRawJson(
            rawJson = rawJson,
            id = existing.id,
            addedAt = existing.addedAt,
            fallbackName = existing.name,
            subscriptionId = existing.subscriptionId,
        ).copy(lastPingMs = existing.lastPingMs, countryCode = existing.countryCode)
        rebuilt.toXrayConfigJson()
        _profiles.value = _profiles.value.map { if (it.id == id) rebuilt else it }
        persistProfiles()
        rebuilt
    }

    private fun carryOver(existing: VpnProfile?, built: VpnProfile): VpnProfile =
        if (existing == null) built else built.copy(
            subscriptionId = existing.subscriptionId,
            lastPingMs = existing.lastPingMs,
            countryCode = existing.countryCode,
            bytesDown = existing.bytesDown,
            bytesUp = existing.bytesUp,
        )

    fun addPsiphon(
        settings: dev.cluvex.zedsecure.domain.config.PsiphonProfile,
        name: String,
        id: String? = null,
    ): VpnProfile {
        val existing = id?.let { profile(it) }
        val profile = VpnProfile.fromPsiphon(
            settings = settings,
            id = existing?.id ?: newId(),
            addedAt = existing?.addedAt ?: currentTimeMillis(),
            name = name,
        ).let { carryOver(existing, it) }
        _profiles.value = if (existing != null) {
            _profiles.value.map { if (it.id == profile.id) profile else it }
        } else {
            listOf(profile) + _profiles.value
        }
        persistProfiles()
        if (_activeId.value == null) setActive(profile.id)
        return profile
    }

    fun addDnsTunnel(
        settings: dev.cluvex.zedsecure.domain.config.DnsTunnelProfile,
        name: String,
        id: String? = null,
    ): VpnProfile {
        val existing = id?.let { profile(it) }
        val profile = VpnProfile.fromDnsTunnel(
            settings = settings,
            id = existing?.id ?: newId(),
            addedAt = existing?.addedAt ?: currentTimeMillis(),
            name = name,
        ).let { carryOver(existing, it) }
        _profiles.value = if (existing != null) {
            _profiles.value.map { if (it.id == profile.id) profile else it }
        } else {
            listOf(profile) + _profiles.value
        }
        persistProfiles()
        if (_activeId.value == null) setActive(profile.id)
        return profile
    }

    fun addMasterDns(
        settings: dev.cluvex.zedsecure.domain.config.MasterDnsProfile,
        name: String,
        id: String? = null,
    ): VpnProfile {
        val existing = id?.let { profile(it) }
        val profile = VpnProfile.fromMasterDns(
            settings = settings,
            id = existing?.id ?: newId(),
            addedAt = existing?.addedAt ?: currentTimeMillis(),
            name = name,
        ).let { carryOver(existing, it) }
        _profiles.value = if (existing != null) {
            _profiles.value.map { if (it.id == profile.id) profile else it }
        } else {
            listOf(profile) + _profiles.value
        }
        persistProfiles()
        if (_activeId.value == null) setActive(profile.id)
        return profile
    }

    fun addAether(
        settings: dev.cluvex.zedsecure.domain.config.AetherProfile,
        name: String,
        id: String? = null,
    ): VpnProfile {
        val existing = id?.let { profile(it) }
        val profile = VpnProfile.fromAether(
            settings = settings.normalized(),
            id = existing?.id ?: newId(),
            addedAt = existing?.addedAt ?: currentTimeMillis(),
            name = name,
            subscriptionId = existing?.subscriptionId.orEmpty(),
        ).let { carryOver(existing, it) }
        _profiles.value = if (existing != null) {
            _profiles.value.map { if (it.id == profile.id) profile else it }
        } else {
            listOf(profile) + _profiles.value
        }
        persistProfiles()
        if (_activeId.value == null) setActive(profile.id)
        return profile
    }

    fun addOpenConnect(
        settings: dev.cluvex.zedsecure.domain.config.OpenConnectProfile,
        name: String,
        id: String? = null,
    ): VpnProfile {
        val existing = id?.let { profile(it) }
        val profile = VpnProfile.fromOpenConnect(
            settings = settings,
            id = existing?.id ?: newId(),
            addedAt = existing?.addedAt ?: currentTimeMillis(),
            name = name,
        ).let { carryOver(existing, it) }
        _profiles.value = if (existing != null) {
            _profiles.value.map { if (it.id == profile.id) profile else it }
        } else {
            listOf(profile) + _profiles.value
        }
        persistProfiles()
        if (_activeId.value == null) setActive(profile.id)
        return profile
    }

    fun rememberOpenConnectCert(id: String, pin: String): Boolean {
        val target = profile(id) ?: return false
        val settings = target.openConnectSettings() ?: return false
        if (pin.isBlank() || settings.serverCertSha256 == pin) return false
        addOpenConnect(settings.copy(serverCertSha256 = pin), target.name, target.id)
        return true
    }

    fun addIkev2(
        settings: dev.cluvex.zedsecure.domain.config.Ikev2Profile,
        name: String,
        id: String? = null,
    ): VpnProfile {
        val existing = id?.let { profile(it) }
        val profile = VpnProfile.fromIkev2(
            settings = settings,
            id = existing?.id ?: newId(),
            addedAt = existing?.addedAt ?: currentTimeMillis(),
            name = name,
        ).let { carryOver(existing, it) }
        _profiles.value = if (existing != null) {
            _profiles.value.map { if (it.id == profile.id) profile else it }
        } else {
            listOf(profile) + _profiles.value
        }
        persistProfiles()
        if (_activeId.value == null) setActive(profile.id)
        return profile
    }

    fun addProxyChain(memberIds: List<String>, name: String, id: String? = null): VpnProfile {
        val existing = id?.let { profile(it) }
        val profile = VpnProfile.fromProxyChain(
            memberIds = memberIds,
            id = existing?.id ?: newId(),
            addedAt = existing?.addedAt ?: currentTimeMillis(),
            name = name,
        ).let { built ->

            if (existing == null) built else built.copy(
                lastPingMs = existing.lastPingMs,
                countryCode = existing.countryCode,
                bytesDown = existing.bytesDown,
                bytesUp = existing.bytesUp,
                subscriptionId = existing.subscriptionId,
            )
        }
        _profiles.value = if (existing != null) {
            _profiles.value.map { if (it.id == profile.id) profile else it }
        } else {
            listOf(profile) + _profiles.value
        }
        persistProfiles()
        if (_activeId.value == null) setActive(profile.id)
        return profile
    }

    fun addCrossChain(
        innerId: String,
        outerId: String,
        name: String,
        id: String? = null,
    ): VpnProfile {
        val existing = id?.let { profile(it) }
        val profile = VpnProfile.fromCrossChain(
            innerId = innerId,
            outerId = outerId,
            id = existing?.id ?: newId(),
            addedAt = existing?.addedAt ?: currentTimeMillis(),
            name = name,
            innerName = profile(innerId)?.name.orEmpty(),
            outerName = profile(outerId)?.name.orEmpty(),
        ).let { built ->
            if (existing == null) built else built.copy(
                lastPingMs = existing.lastPingMs,
                countryCode = existing.countryCode,
                bytesDown = existing.bytesDown,
                bytesUp = existing.bytesUp,
                subscriptionId = existing.subscriptionId,
            )
        }
        _profiles.value = if (existing != null) {
            _profiles.value.map { if (it.id == profile.id) profile else it }
        } else {
            listOf(profile) + _profiles.value
        }
        persistProfiles()
        if (_activeId.value == null) setActive(profile.id)
        return profile
    }

    sealed interface AetherShape {
        data object Alone : AetherShape
        data class Replaced(val profile: VpnProfile) : AetherShape
        data class Chained(val inner: VpnProfile, val outer: VpnProfile) : AetherShape
    }

    /**
     * Whether this tunnel carries its own over-Aether switch (Psiphon /
     * Tor today). Windscribe's note-meta mode is checked separately in
     * [aetherShape]; a future tunnel kind adds its branch here.
     */
    private fun runsOverAether(profile: VpnProfile): Boolean = when (val src = profile.source) {
        is ProfileSource.Psiphon -> src.settings.overAether
        is ProfileSource.Tor -> src.overAether
        // Firefox dials its control plane and CONNECT edge through
        // the carrier SOCKS, so it chains exactly like Psiphon.
        // Geph deliberately has no branch: no upstream-proxy setting.
        is ProfileSource.Firefox -> src.settings.overAether
        else -> false
    }

    /** Existing Aether profiles, in list order, for the over-Aether picker. */
    fun aetherProfiles(): List<VpnProfile> = _profiles.value.filter { it.isAether }

    /** The Aether carrier id the user picked for [profile], if any. */
    private fun chosenAetherId(profile: VpnProfile): String = when (val src = profile.source) {
        is ProfileSource.Psiphon -> src.settings.aetherProfileId
        is ProfileSource.Tor -> src.aetherProfileId
        is ProfileSource.Firefox -> src.settings.aetherProfileId
        else -> _subscriptions.value.firstOrNull { it.id == profile.subscriptionId }
            ?.aetherProfileId.orEmpty()
    }

    /**
     * The Aether carrier for an over-Aether tunnel: the Aether profile
     * the user picked in the sheet when it still exists, otherwise the
     * first existing Aether profile, otherwise a synthetic MASQUE over
     * HTTP/3 default that is NOT added to the profiles list. (The old
     * synthetic default was plain WireGuard protocol, not MASQUE/H3.)
     */
    private fun aetherCarrierFor(profile: VpnProfile, syntheticId: String): VpnProfile {
        val candidates = _profiles.value.filter { it.isAether && it.id != profile.id }
        val chosen = chosenAetherId(profile)
        return candidates.firstOrNull { it.id == chosen }
            ?: candidates.firstOrNull()
            ?: VpnProfile.fromAether(
                settings = dev.cluvex.zedsecure.domain.config.AetherProfile(
                    protocol = dev.cluvex.zedsecure.domain.config.Aether.PROTOCOL_MASQUE,
                    transport = dev.cluvex.zedsecure.domain.config.Aether.TRANSPORT_H3,
                ).normalized(),
                id = syntheticId,
                addedAt = profile.addedAt,
                name = "Aether",
            )
    }

    fun aetherShape(profile: VpnProfile): AetherShape {
        // Psiphon / Tor over-Aether: the switch lives inside the tunnel
        // profile itself, so it is wrapped here, internally, and the list
        // never shows a chain config. Both inners canDialThroughProxy
        // (Psiphon takes an upstream SOCKS, Tor an upstream proxy) and
        // Aether canCarryChain, so the planners' cross-chain wrapper runs
        // them exactly like a hand-built cross-chain.
        if (runsOverAether(profile)) {
            val outer = aetherCarrierFor(profile, syntheticId = "over-aether-carrier")
            if (!outer.canCarryChain) {
                throw CrossChainUnsupportedException(CrossChainUnsupportedException.CARRIER, outer.name)
            }
            if (!profile.canDialThroughProxy) {
                throw CrossChainUnsupportedException(CrossChainUnsupportedException.DIALER, profile.name)
            }
            udpMismatch(profile, outer)?.let { throw it }
            return AetherShape.Chained(inner = profile, outer = outer)
        }
        // Windscribe over-Aether: the profile is a single WireGuard link
        // whose note meta carries mode=aether (see WindscribeMeta). It is
        // wrapped here, internally, so the list never shows a cross-chain
        // plus inner/outer profiles. The carrier is the user's existing
        // Aether profile when there is one, otherwise a synthetic default
        // Aether profile that is NOT added to the list. Aether's SOCKS
        // relays UDP (carrierRelaysUdp), so the WireGuard inner dials
        // through it exactly as the old visible cross-chain did.
        val windscribe = dev.cluvex.zedsecure.domain.config.WindscribeMeta.parse(profile.note)
        // WStunnel/Stealth always dial direct: the wstunnel core takes
        // no upstream proxy, and the wrapper itself is the bypass.
        val protonOverAether = dev.cluvex.zedsecure.domain.config.ProtonMeta.parse(profile.note)?.second == true
        val vpnGateOverAether = VpnGateMeta.parse(profile.note)?.overAether == true
        val amneziaOverAether = AmneziaFreeMeta.parse(profile.note)?.overAether == true
        if (((windscribe != null && windscribe.overAether) || protonOverAether ||
                vpnGateOverAether || amneziaOverAether) &&
            !profile.isAether && !profile.isCrossChain && !profile.isWsTunnel
        ) {
            val outer = aetherCarrierFor(profile, syntheticId = "windscribe-aether-carrier")
            return AetherShape.Chained(inner = profile, outer = outer)
        }
        // Aether itself always runs alone. Psiphon / Tor / another profile
        // around it is a chain or cross-engine profile, which the planners
        // already handle for every tunnel kind, Aether included.
        return AetherShape.Alone
    }

    fun crossChainMembers(profile: VpnProfile): Pair<VpnProfile, VpnProfile> {
        val (innerId, outerId) = profile.crossChainSettings()
            ?: throw IllegalStateException("not a cross-chain profile")
        val missing = mutableListOf<String>()
        val inner = profile(innerId) ?: run { missing += innerId.take(8); null }
        val outer = profile(outerId) ?: run { missing += outerId.take(8); null }
        if (missing.isNotEmpty()) throw ProxyChainMemberMissingException(missing)
        inner!!; outer!!
        if (!outer.canCarryChain) {
            throw CrossChainUnsupportedException(CrossChainUnsupportedException.CARRIER, outer.name)
        }
        if (!inner.canDialThroughProxy) {
            throw CrossChainUnsupportedException(CrossChainUnsupportedException.DIALER, inner.name)
        }
        udpMismatch(inner, outer)?.let { throw it }
        return inner.runnable() to outer.runnable()
    }

    fun udpMismatch(inner: VpnProfile, outer: VpnProfile): CrossChainUdpUnsupportedException? {
        // Aether's --upstream is TCP-only, so a WireGuard-family Aether inner
        // cannot ride a Psiphon/Tor carrier even though Psiphon's SOCKS
        // relays UDP for other inners. Reject at creation/plan time instead
        // of after the carrier has already connected.
        val aether = inner.aetherSettings()
        if (aether != null && !aether.overMasque &&
            (outer.isPsiphon || outer.isTor || outer.isLantern || outer.isGeph || outer.isFirefox)
        ) {
            return CrossChainUdpUnsupportedException("WireGuard", outer.name)
        }
        if (outer.carrierRelaysUdp) return null
        val offending = udpProtocolsOf(inner) ?: return null
        return CrossChainUdpUnsupportedException(offending, outer.name)
    }

    private val SEALED_UNKNOWN = "locked config"

    private fun udpProtocolsOf(profile: VpnProfile): String? {
        fun offending(c: ServerConfig): String? {
            val udpProtocol = c.protocol.isUdpBased
            val udpTransport = c.transport.network.lowercase() in setOf("kcp", "mkcp")
            return when {
                udpProtocol -> c.protocol.label
                udpTransport -> c.transport.network.uppercase()
                else -> null
            }
        }
        profile.proxyChainSettings()?.let { ids ->
            return ids.asSequence()
                .mapNotNull { profile(it)?.rawPayload() }
                .mapNotNull { runCatching { ConfigParser.parse(it) }.getOrNull() }
                .mapNotNull { offending(it) }
                .firstOrNull()
        }

        if (profile.source is ProfileSource.Sealed) return SEALED_UNKNOWN

        profile.aetherSettings()?.let { return if (it.overMasque) null else "WireGuard" }

        (profile.runnable().source as? ProfileSource.SingBox)?.let { src ->
            val server = SingBoxJson.servers(src.json).firstOrNull() ?: return null
            return server.label.takeIf { server.udp }
        }
        val payload = profile.rawPayload() ?: return null
        runCatching { ConfigParser.parse(payload) }.getOrNull()?.let { return offending(it) }

        val lower = payload.lowercase()
        return when {
            "\"protocol\": \"wireguard\"" in lower || "\"protocol\":\"wireguard\"" in lower -> "WireGuard"
            "\"protocol\": \"hysteria\"" in lower || "\"protocol\":\"hysteria\"" in lower -> "Hysteria2"
            "\"network\": \"kcp\"" in lower || "\"network\":\"kcp\"" in lower -> "mKCP"
            else -> null
        }
    }

    fun buildChainConfig(
        profile: VpnProfile,
        options: XrayJsonBuilder.BuildOptions,
        forSpeedtest: Boolean = false,
    ): String {
        val ids = profile.proxyChainSettings()
            ?: throw IllegalStateException("not a proxy-chain profile")
        val missing = mutableListOf<String>()
        val servers = ids.mapNotNull { memberId ->
            val member = profile(memberId)
            if (member == null) {
                missing += memberId.take(8)
                return@mapNotNull null
            }

            (member.runnable().source as? ProfileSource.SingBox)?.let { src ->
                val server = SingBoxJson.servers(src.json).firstOrNull()
                    ?: run { missing += member.name; return@mapNotNull null }
                return@mapNotNull XrayJsonBuilder.ChainHop.SingBox(src.json, src.carrier, server)
            }
            (member.source as? ProfileSource.RawJson)?.takeIf { member.isServerless }?.let { src ->
                return@mapNotNull XrayJsonBuilder.ChainHop.Serverless(src.json)
            }
            val payload = member.rawPayload()
            if (payload == null) {
                missing += member.name
                return@mapNotNull null
            }
            if (SingBoxLinks.handles(payload)) {
                val parsed = runCatching { SingBoxLinks.parse(payload) }.getOrNull()
                val server = parsed?.let { SingBoxJson.servers(it.fragment).firstOrNull() }
                    ?: run { missing += member.name; return@mapNotNull null }
                return@mapNotNull XrayJsonBuilder.ChainHop.SingBox(parsed.fragment, parsed.name, server)
            }
            runCatching { ConfigParser.parse(payload) }.getOrNull()?.let { XrayJsonBuilder.ChainHop.Xray(it) }
                ?: run { missing += member.name; null }
        }
        if (missing.isNotEmpty()) throw ProxyChainMemberMissingException(missing)
        require(servers.isNotEmpty()) { "proxy chain has no usable members" }
        return XrayJsonBuilder.buildChainHops(servers, options = options, forSpeedtest = forSpeedtest)
    }

    /**
     * The Aether carrier settings for an over-Aether profile, or null
     * when the profile does not run over Aether (or cannot: WsTunnel
     * cores take no upstream proxy and always dial direct).
     */
    fun overAetherCarrierSettings(
        profile: VpnProfile,
    ): dev.cluvex.zedsecure.domain.config.AetherProfile? {
        val shape = runCatching { aetherShape(profile.unsealed()) }.getOrNull() ?: return null
        val chained = shape as? AetherShape.Chained ?: return null
        return chained.outer.aetherSettings()
    }

    /**
     * Probe config for ping/real-delay. Proxy chains build their chain
     * config; over-Aether profiles build the inner config patched to
     * dial through the carrier SOCKS at [carrierPort] (started by the
     * ping batch), so the test travels the same path as the
     * connection instead of going direct. Null carrier port for an
     * over-Aether profile means no probe — never a direct fallback.
     */
    fun chainProbeConfig(profile: VpnProfile, carrierPort: Int? = null): String? {
        if (profile.isProxyChain) {
            return runCatching {
                buildChainConfig(profile, XrayJsonBuilder.BuildOptions(), forSpeedtest = true)
            }.onFailure {
                dev.cluvex.zedsecure.core.LogBus.append("W/Ping chain: ${it.message}")
            }.getOrNull()
        }
        val shape = runCatching { aetherShape(profile.unsealed()) }.getOrNull() ?: return null
        val chained = shape as? AetherShape.Chained ?: return null
        val port = carrierPort ?: return null
        return runCatching {
            val inner = chained.inner.runnable()
            val config = inner.toXrayConfigJson(
                options = XrayJsonBuilder.BuildOptions(),
                forSpeedtest = true,
            )
            XrayJsonBuilder.withCarrierProxy(config, port)
        }.onFailure {
            dev.cluvex.zedsecure.core.LogBus.append("W/Ping over-Aether: ${it.message}")
        }.getOrNull()
    }

    fun resolveRuleOutbounds(
        rulesets: List<dev.cluvex.zedsecure.domain.model.RulesetItem>,
    ): Map<String, ServerConfig> = rulesets
        .asSequence()
        .filter { it.enabled }
        .mapNotNull { rule ->
            val id = dev.cluvex.zedsecure.domain.model.RulesetItem.profileIdOf(rule.outboundTag)
                ?: return@mapNotNull null
            profile(id)?.linkServer?.let { rule.outboundTag to it }
        }
        .toMap()

    fun plainWireguardAmong(ids: Collection<String>): List<String> =
        _profiles.value.filter { p ->
            p.id in ids && p.protocol == Protocol.WIREGUARD.name &&
                runCatching { ConfigParser.parse(p.rawPayload().orEmpty()).awg.isEmpty }
                    .getOrDefault(false)
        }.map { it.id }

    fun enableWireguardObfuscation(ids: Collection<String>): Int {
        var changed = 0
        _profiles.value = _profiles.value.map { p ->
            if (p.id !in ids) return@map p
            val link = p.rawPayload() ?: return@map p
            val parsed = runCatching { ConfigParser.parse(link) }.getOrNull() ?: return@map p
            if (parsed.protocol != Protocol.WIREGUARD || !parsed.awg.isEmpty) return@map p
            val obfuscated = parsed.copy(
                protocol = Protocol.AMNEZIAWG,
                awg = AwgConfig.amneziaDefaults(),
                runOnSingBox = false,
            )
            changed++
            p.copy(
                protocol = Protocol.AMNEZIAWG.name,
                transportLabel = obfuscated.transportLabel,
                source = ProfileSource.Link(ShareLink.build(obfuscated)),
            )
        }
        if (changed > 0) persistProfiles()
        return changed
    }

    fun shareLinkOf(profile: VpnProfile): String? {
        val src = profile.source
        val memberIds = when (src) {
            is ProfileSource.ProxyChain -> src.memberIds
            is ProfileSource.CrossChain -> listOf(src.innerId, src.outerId)
            else -> return profile.rawPayload()
        }
        val byId = _profiles.value.associateBy { it.id }
        val members = memberIds.map { id ->
            val member = byId[id] ?: return null

            shareLinkOf(member) ?: return null
        }
        return ZedLink.build(profile.name, src, members)
    }

    private fun importZedLink(text: String): Int {
        val payload = ZedLink.parse(text)
            ?: throw IllegalArgumentException("invalid zedsecure:// link")
        val name = payload.name
        return when (val src = payload.source) {
            is ProfileSource.Psiphon -> { addPsiphon(src.settings, name); 1 }
            is ProfileSource.DnsTunnel -> { addDnsTunnel(src.settings, name); 1 }
            is ProfileSource.Tor -> { addTor(name, overAether = src.overAether, aetherProfileId = src.aetherProfileId); 1 }
            is ProfileSource.Lantern -> { addLantern(name, src.serverTag, src.serverLabel); 1 }
            is ProfileSource.Ssh -> { addSsh(src.settings, name); 1 }
            is ProfileSource.MasterDns -> { addMasterDns(src.settings, name); 1 }
            is ProfileSource.OpenConnect -> { addOpenConnect(src.settings, name); 1 }
            is ProfileSource.Ikev2 -> { addIkev2(src.settings, name); 1 }
            is ProfileSource.ProxyChain, is ProfileSource.CrossChain -> {
                val wanted = if (src is ProfileSource.CrossChain) 2 else payload.members.size
                require(payload.members.size == wanted && wanted >= 2) { "this chain link is missing its servers" }
                val created = mutableListOf<String>()
                val ids = try {
                    payload.members.map { link -> importChainMember(link, created) }
                } catch (e: Throwable) {
                    created.forEach { remove(it) }
                    throw e
                }
                if (src is ProfileSource.ProxyChain) addProxyChain(ids, name)
                else addCrossChain(ids[0], ids[1], name)
                lastImportDuplicates = 0
                1
            }
            else -> throw IllegalArgumentException("unsupported zedsecure:// payload")
        }
    }

    private fun importChainMember(link: String, created: MutableList<String>): String {
        val before = _profiles.value.map { it.id }.toSet()
        importText(link).getOrThrow()
        _profiles.value.firstOrNull { it.id !in before }?.let { fresh ->
            created += fresh.id
            return fresh.id
        }
        return existingMemberId(link) ?: throw IllegalArgumentException("chain member did not import")
    }

    private fun existingMemberId(link: String): String? {
        val trimmed = link.trim()
        val payloads = buildSet {
            add(trimmed)
            runCatching { VpnProfile.fromAnyLink(link = trimmed, id = "", addedAt = 0L) }
                .getOrNull()?.rawPayload()?.let { add(it) }
        }
        val matches = _profiles.value.filter { it.rawPayload() in payloads }
        return (matches.firstOrNull { it.subscriptionId.isBlank() } ?: matches.firstOrNull())?.id
    }

    fun autoSelectProfile(id: String): VpnProfile? {
        if (!AutoSelectIds.isAuto(id)) return null
        val subscriptionId = AutoSelectIds.subscriptionOf(id)
        val groupName = when (subscriptionId) {
            null, "" -> ""
            else -> _subscriptions.value.firstOrNull { it.id == subscriptionId }?.name ?: return null
        }
        return VpnProfile.fromAutoSelect(subscriptionId, groupName, autoSelectMembers(subscriptionId).size)
    }

    fun autoSelectMembers(subscriptionId: String?, excluded: Set<String> = emptySet()): List<VpnProfile> = _profiles.value.filter { p ->
        !p.isLocked &&
            (subscriptionId == null || p.subscriptionId == subscriptionId) &&
            (p.source is ProfileSource.Link || p.source is ProfileSource.RawJson || p.source is ProfileSource.SingBox || p.ikev2OnSingBox) &&
            (excluded.isEmpty() || dev.cluvex.zedsecure.domain.config.ProfileCountry.of(p) !in excluded)
    }

    private fun autoMembersOf(members: List<VpnProfile>): List<AutoMember> = members.mapNotNull { p ->
        when (val src = p.runnable().source) {
            is ProfileSource.Link -> if (SingBoxLinks.handles(src.link)) {
                runCatching { SingBoxLinks.parse(src.link) }.getOrNull()
                    ?.let { AutoMember.SingBox(p.id, it.fragment, it.name) }
            } else {
                runCatching { ConfigParser.parse(src.link) }.getOrNull()
                    ?.let { AutoMember.Server(p.id, it) }
            }
            is ProfileSource.RawJson -> AutoMember.Custom(p.id, src.json)
            is ProfileSource.SingBox -> AutoMember.SingBox(p.id, src.json, src.carrier)
            else -> null
        }
    }

    private fun fastestOf(members: List<VpnProfile>): String? =
        members.filter { (it.lastPingMs ?: -1) > 0 }.minByOrNull { it.lastPingMs!! }?.id

    fun resolveRuleGroups(
        rulesets: List<dev.cluvex.zedsecure.domain.model.RulesetItem>,
        excluded: Set<String> = emptySet(),
    ): Map<String, RuleGroup> = rulesets
        .asSequence()
        .filter { it.enabled && AutoSelectIds.isAuto(it.outboundTag) }
        .map { it.outboundTag }
        .distinct()
        .mapNotNull { tag ->
            val subscriptionId = AutoSelectIds.subscriptionOf(tag)
            if (!subscriptionId.isNullOrEmpty() && _subscriptions.value.none { it.id == subscriptionId }) return@mapNotNull null
            val members = autoSelectMembers(subscriptionId, excluded)
            val built = autoMembersOf(members)
            if (built.isEmpty()) return@mapNotNull null
            tag to RuleGroup(built, fastestOf(members))
        }
        .toMap()

    fun buildAutoSelectConfig(
        profile: VpnProfile,
        options: XrayJsonBuilder.BuildOptions,
        tuning: AutoSelectTuning,
    ): AutoSelectBuild {
        val group = profile.autoSelectSettings() ?: throw IllegalStateException("not an auto-select profile")
        val members = autoSelectMembers(group.subscriptionId, tuning.excludedCountries)
        if (members.isEmpty() && tuning.excludedCountries.isNotEmpty()) {
            val all = autoSelectMembers(group.subscriptionId).size
            if (all > 0) throw AutoSelectNoMembersException(skipped = 0, excluded = all)
        }
        val built = autoMembersOf(members)
        val remembered = lastAutoSelectPick(profile.id)?.takeIf { id -> members.any { it.id == id } }
        val fastest = fastestOf(members)
        return XrayJsonBuilder.buildAutoSelect(
            members = built,
            tuning = tuning.copy(initialProfileId = tuning.initialProfileId ?: remembered ?: fastest),
            options = options,
        )
    }

    fun rememberAutoSelectPick(autoId: String, memberProfileId: String) {
        if (lastAutoSelectPick(autoId) != memberProfileId) store.putString(KEY_AUTO_PICK + autoId, memberProfileId)
    }

    fun lastAutoSelectPick(autoId: String): String? = store.getString(KEY_AUTO_PICK + autoId)

    fun addSniSpoof(
        settings: dev.cluvex.zedsecure.domain.config.SniSpoofProfile,
        name: String,
        id: String? = null,
    ): VpnProfile {
        val existing = id?.let { profile(it) }
        val profile = VpnProfile.fromSniSpoof(
            settings = settings,
            id = existing?.id ?: newId(),
            addedAt = existing?.addedAt ?: currentTimeMillis(),
            name = name,
        ).let { carryOver(existing, it) }

        _profiles.value = if (existing != null) {
            _profiles.value.map { if (it.id == profile.id) profile else it }
        } else {
            listOf(profile) + _profiles.value
        }
        persistProfiles()
        if (_activeId.value == null) setActive(profile.id)
        return profile
    }

    fun addSsh(settings: dev.cluvex.zedsecure.domain.config.SshProfile, name: String): VpnProfile {
        val profile = VpnProfile.fromSsh(
            settings = settings,
            id = newId(),
            addedAt = currentTimeMillis(),
            name = name,
        )
        _profiles.value = listOf(profile) + _profiles.value
        persistProfiles()
        if (_activeId.value == null) setActive(profile.id)
        return profile
    }

    /**
     * Adds a Tor profile, or edits the one with [id] in place (same id
     * and addedAt, ping/traffic carried over) when the Tor sheet saves a
     * name / direct-vs-over-Aether choice.
     */
    fun addTor(name: String, overAether: Boolean = false, id: String? = null, aetherProfileId: String = ""): VpnProfile {
        val existing = id?.let { profile(it) }
        val profile = VpnProfile.fromTor(
            id = existing?.id ?: newId(),
            addedAt = existing?.addedAt ?: currentTimeMillis(),
            name = name,
            overAether = overAether,
            aetherProfileId = aetherProfileId,
        ).let { carryOver(existing, it) }
        _profiles.value = if (existing != null) {
            _profiles.value.map { if (it.id == profile.id) profile else it }
        } else {
            listOf(profile) + _profiles.value
        }
        persistProfiles()
        if (_activeId.value == null) setActive(profile.id)
        return profile
    }

    /**
     * Adds a Lantern profile, or edits the one with [id] in place (same
     * id and addedAt, ping/traffic carried over) when the edit sheet
     * saves a name/server selection. A blank [serverTag] is auto-select.
     */
    fun addLantern(
        name: String,
        serverTag: String = "",
        serverLabel: String = "",
        id: String? = null,
    ): VpnProfile {
        val existing = id?.let { profile(it) }
        // The pinned server's endpoint, so a TCP ping of this profile
        // dials the real server instead of the "lantern" placeholder.
        val pinned = serverTag.takeIf { it.isNotBlank() }?.let { tag ->
            dev.cluvex.zedsecure.domain.config.LanternServers.parse(
                runCatching { dev.cluvex.zedsecure.platform.lanternServersJson() }.getOrNull(),
            ).firstOrNull { it.tag == tag }
        }
        val profile = VpnProfile.fromLantern(
            id = existing?.id ?: newId(),
            addedAt = existing?.addedAt ?: currentTimeMillis(),
            name = name,
            serverTag = serverTag,
            serverLabel = serverLabel,
            address = pinned?.host ?: existing?.address?.takeIf { serverTag.isNotBlank() } ?: "lantern",
            port = pinned?.port ?: existing?.port?.takeIf { serverTag.isNotBlank() } ?: 0,
        ).let { carryOver(existing, it) }
        _profiles.value = if (existing != null) {
            _profiles.value.map { if (it.id == profile.id) profile else it }
        } else {
            listOf(profile) + _profiles.value
        }
        persistProfiles()
        if (_activeId.value == null) setActive(profile.id)
        return profile
    }

    /** Adds/edits a manual WS tunnel (WStunnel/Stealth) profile. */
    fun addWsTunnel(
        settings: dev.cluvex.zedsecure.domain.config.WsTunnelProfile,
        name: String,
        id: String? = null,
    ): VpnProfile {
        val existing = id?.let { profile(it) }
        val profile = VpnProfile.fromWsTunnel(
            settings = settings,
            id = existing?.id ?: newId(),
            addedAt = existing?.addedAt ?: currentTimeMillis(),
            name = name,
        ).let { carryOver(existing, it) }
        _profiles.value = if (existing != null) {
            _profiles.value.map { if (it.id == profile.id) profile else it }
        } else {
            listOf(profile) + _profiles.value
        }
        persistProfiles()
        if (_activeId.value == null) setActive(profile.id)
        return profile
    }

    /**
     * Windscribe lands as ONE plain WireGuard link profile (the account
     * login already happened in the sheet; no password or session is
     * stored), in both modes. Over-Aether is only the mode flag inside
     * the [meta] note string: [aetherShape] wraps the profile in Aether
     * internally at start time, so no cross-chain / inner / outer
     * profiles ever appear in the list.
     *
     * With [replaceId] (Edit) the profile is replaced in place, keeping
     * its id, position, traffic counters and a user-chosen name that
     * does not start with "Windscribe". Replacing an old-style visible
     * Windscribe cross-chain collapses it into the single profile (same
     * id as the old cross-chain) and drops its now-orphaned inner
     * profile; the user's Aether profile is left untouched. An unknown
     * [replaceId] simply adds. The saved profile becomes active.
     */
    fun addWindscribe(
        server: ServerConfig,
        countryCode: String?,
        overAether: Boolean,
        meta: dev.cluvex.zedsecure.domain.config.WindscribeMeta? = null,
        replaceId: String? = null,
    ): VpnProfile {
        val existing = replaceId?.let { profile(it) }
        val effectiveMeta = meta?.copy(overAether = overAether)
            ?: dev.cluvex.zedsecure.domain.config.WindscribeMeta(
                username = "", premium = false, city = "",
                hostname = server.address, overAether = overAether,
            ).takeIf { overAether }
        val built = VpnProfile.fromAnyLink(
            link = ShareLink.build(server),
            id = existing?.id ?: newId(),
            addedAt = existing?.addedAt ?: currentTimeMillis(),
            name = existing?.name?.takeIf { !it.startsWith("Windscribe") } ?: server.remark,
        ).let {
            // Carry counters/subscription from the replaced profile, but
            // country, note and ping describe the NEW server.
            carryOver(existing, it).copy(
                countryCode = countryCode?.takeIf { code -> code.length == 2 },
                note = effectiveMeta?.encode(),
                lastPingMs = null,
            )
        }
        built.toXrayConfigJson()
        if (existing == null) {
            _profiles.value = listOf(built) + _profiles.value
        } else {
            // Old-style cross-chain: its inner is orphaned by the collapse.
            val orphanInnerId = existing.crossChainSettings()?.first
                ?.takeIf { innerId ->
                    _profiles.value.none { other ->
                        other.id != existing.id &&
                            (other.crossChainSettings()?.let { innerId == it.first || innerId == it.second } == true ||
                                other.proxyChainSettings()?.contains(innerId) == true)
                    }
                }
            _profiles.value = _profiles.value.mapNotNull { current ->
                when (current.id) {
                    existing.id -> built
                    orphanInnerId -> null
                    else -> current
                }
            }
        }
        persistProfiles()
        setActive(built.id)
        return built
    }

    /**
     * Install/refresh a Windscribe account as a subscription: one
     * subscription row (like a sub link) holding every config the
     * account may use. Refresh replaces that subscription's profiles
     * in place, keeping the active server when it still exists. The
     * session (never the password) is stored sealed in app-private
     * storage so the next refresh needs no login; only an expired
     * session asks for one again.
     */
    fun installWindscribeSubscription(
        username: String,
        premium: Boolean,
        overAether: Boolean,
        entries: List<dev.cluvex.zedsecure.domain.config.WindscribeEntry>,
        trafficUsedBytes: Long? = null,
        trafficMaxBytes: Long? = null,
        existingSubId: String? = null,
        session: WindscribeSession? = null,
        aetherProfileId: String = "",
    ): Subscription {
        // Split by protocol bucket: one subscription per protocol
        // (WireGuard / OpenVPN / IKEv2 / Stealth / WStunnel), like
        // separate subs, so each protocol lists, tests and auto-selects
        // on its own. The legacy single sub (no bucket) is adopted as
        // the WireGuard bucket, keeping its id and saved session.
        fun bucketOf(protocol: String): String = when {
            protocol.startsWith("OpenVPN") -> "OpenVPN"
            else -> protocol
        }
        val accountSubs = _subscriptions.value.filter {
            it.isWindscribe && it.windscribeUsername == username
        }
        val anchorSub = existingSubId?.let { id -> _subscriptions.value.firstOrNull { it.id == id } }
            ?: accountSubs.firstOrNull()
        val previousAll = _profiles.value.filter { p ->
            accountSubs.any { it.id == p.subscriptionId } ||
                (anchorSub != null && p.subscriptionId == anchorSub.id)
        }
        val previousActive = previousAll.firstOrNull { it.id == _activeId.value }
        val now = currentTimeMillis()
        // Only WireGuard + OpenVPN-over-WS-tunnel are kept; any
        // other protocol bucket from older installs disappears.
        val buckets = entries.filter {
            it.protocol == "WireGuard" || it.protocol == "WStunnel"
        }.groupBy { bucketOf(it.protocol) }
        val bucketOrder = listOf("WireGuard", "WStunnel")
        val orderedBuckets = bucketOrder.filter { it in buckets } +
            buckets.keys.filter { it !in bucketOrder }
        val newSubs = mutableListOf<Subscription>()
        val builtAll = mutableListOf<VpnProfile>()
        for (bucket in orderedBuckets) {
            val existing = accountSubs.firstOrNull { it.windscribeProtocol == bucket }
                ?: if (bucket == "WireGuard") {
                    accountSubs.firstOrNull { it.windscribeProtocol.isBlank() }
                } else {
                    null
                }
            val subId = existing?.id ?: newId()
            val built = buckets.getValue(bucket).mapNotNull { entry ->
                val meta = dev.cluvex.zedsecure.domain.config.WindscribeMeta(
                    username = username,
                    premium = premium,
                    city = entry.server.city,
                    hostname = entry.server.hostname,
                    overAether = overAether,
                    protocol = entry.protocol,
                ).encode()
                val old = previousAll.firstOrNull {
                    val m = dev.cluvex.zedsecure.domain.config.WindscribeMeta.parse(it.note)
                    m?.hostname == entry.server.hostname && m.protocol == entry.protocol
                }
                val profile = when {
                    entry.wg != null -> VpnProfile.fromAnyLink(
                        link = ShareLink.build(entry.wg),
                        id = old?.id ?: newId(),
                        addedAt = old?.addedAt ?: now,
                        name = entry.name,
                        subscriptionId = subId,
                    )
                    entry.ovpnText != null -> {
                        val fragment = OvpnConfig.toSingBoxFragment(
                            entry.ovpnText, name = entry.name,
                            username = entry.ovpnUsername, password = entry.ovpnPassword,
                        )
                        val server = SingBoxJson.servers(fragment).firstOrNull()
                            ?: return@mapNotNull null
                        VpnProfile.fromSingBox(server, old?.id ?: newId(), old?.addedAt ?: now, subId, entry.name)
                    }
                    entry.wsTunnel != null -> VpnProfile.fromWsTunnel(
                        settings = entry.wsTunnel,
                        id = old?.id ?: newId(),
                        addedAt = old?.addedAt ?: now,
                        name = entry.name,
                    ).copy(subscriptionId = subId)
                    entry.ikev2 != null -> VpnProfile.fromIkev2(
                        settings = entry.ikev2,
                        id = old?.id ?: newId(),
                        addedAt = old?.addedAt ?: now,
                        name = entry.name,
                    ).copy(subscriptionId = subId)
                    else -> return@mapNotNull null
                }
                profile.copy(
                    countryCode = entry.server.countryCode.takeIf { it.length == 2 },
                    note = meta,
                    lastPingMs = old?.lastPingMs,
                    bytesDown = old?.bytesDown ?: 0,
                    bytesUp = old?.bytesUp ?: 0,
                )
            }
            if (built.isEmpty()) continue
            builtAll += built
            newSubs += (existing ?: Subscription(
                id = subId,
                name = "Windscribe · $username · $bucket",
                url = "windscribe://$username#${bucket.lowercase()}",
            )).copy(
                name = "Windscribe · $username · $bucket",
                url = "windscribe://$username#${bucket.lowercase()}",
                kind = Subscription.KIND_WINDSCRIBE,
                windscribeUsername = username,
                windscribePremium = premium,
                windscribeOverAether = overAether,
                windscribeProtocol = bucket,
                aetherProfileId = aetherProfileId.ifBlank { existing?.aetherProfileId.orEmpty() },
                lastUpdated = now,
                serverCount = built.size,
                // Traffic counted once, on the WireGuard bucket.
                download = if (bucket == "WireGuard") trafficUsedBytes else null,
                total = if (bucket == "WireGuard") trafficMaxBytes else null,
            )
        }
        val oldSubIds = accountSubs.map { it.id }.toSet() +
            listOfNotNull(anchorSub?.id)
        val anchor = _profiles.value.indexOfFirst { it.subscriptionId in oldSubIds }
        val rest = _profiles.value.filterNot { it.subscriptionId in oldSubIds }
        _profiles.value = if (anchor < 0) rest + builtAll
            else rest.subList(0, anchor.coerceAtMost(rest.size)) + builtAll +
                rest.subList(anchor.coerceAtMost(rest.size), rest.size)
        persistProfiles()
        // Replace the account's subs with the bucket subs, keeping the
        // position of the first old one; empty buckets disappear.
        val subAnchor = _subscriptions.value.indexOfFirst { it.id in oldSubIds }
        val restSubs = _subscriptions.value.filterNot { it.id in oldSubIds }
        _subscriptions.value = if (subAnchor < 0) restSubs + newSubs
            else restSubs.subList(0, subAnchor.coerceAtMost(restSubs.size)) + newSubs +
                restSubs.subList(subAnchor.coerceAtMost(restSubs.size), restSubs.size)
        persistSubscriptions()
        val primary = newSubs.firstOrNull { it.windscribeProtocol == "WireGuard" }
            ?: newSubs.firstOrNull()
        if (session != null && primary != null) {
            store.putString(
                windscribeSessionKey(primary.id),
                Ikev2Profile.sealSecret(session.toStoredJson()),
            )
        }
        val keepActive = previousActive?.let { old -> builtAll.firstOrNull { it.id == old.id } }
        if (keepActive != null) setActive(keepActive.id)
        else if (_activeId.value == null || profile(_activeId.value!!) == null) {
            setActive(builtAll.firstOrNull()?.id ?: _profiles.value.firstOrNull()?.id)
        }
        return primary ?: anchorSub ?: Subscription(
            id = newId(), name = "Windscribe · $username", url = "windscribe://$username",
            kind = Subscription.KIND_WINDSCRIBE, windscribeUsername = username,
        )
    }

    /**
     * Install/refresh a Proton account as a subscription, like
     * Windscribe: one row holding every WireGuard config the account
     * may use. Refresh replaces them in place, reusing the persisted
     * guest/account auth (stored sealed, never a password); only an
     * expired session signs in or mints a fresh guest again.
     */
    fun installProtonSubscription(
        entries: List<dev.cluvex.zedsecure.domain.config.ProtonEntry>,
        premium: Boolean,
        overAether: Boolean,
        existingSubId: String? = null,
        auth: ProtonStoredAuth? = null,
        aetherProfileId: String = "",
    ): Subscription {
        val existing = existingSubId?.let { id -> _subscriptions.value.firstOrNull { it.id == id } }
            ?: _subscriptions.value.firstOrNull { it.isProton }
        val subId = existing?.id ?: newId()
        val previous = _profiles.value.filter { it.subscriptionId == subId }
        val previousActive = previous.firstOrNull { it.id == _activeId.value }
        val now = currentTimeMillis()
        val built = entries.map { entry ->
            val old = previous.firstOrNull { it.name == entry.name }
            VpnProfile.fromAnyLink(
                link = ShareLink.build(entry.wg),
                id = old?.id ?: newId(),
                addedAt = old?.addedAt ?: now,
                name = entry.name,
                subscriptionId = subId,
            ).copy(
                countryCode = entry.countryCode.takeIf { it.length == 2 },
                note = dev.cluvex.zedsecure.domain.config.ProtonMeta.encode(entry.wg.address, overAether),
                lastPingMs = old?.lastPingMs,
                bytesDown = old?.bytesDown ?: 0,
                bytesUp = old?.bytesUp ?: 0,
            )
        }
        val anchor = _profiles.value.indexOfFirst { it.isLantern }
        val rest = _profiles.value.filterNot { it.isLantern }
        _profiles.value = if (anchor < 0) rest + built
            else rest.subList(0, anchor.coerceAtMost(rest.size)) + built +
                rest.subList(anchor.coerceAtMost(rest.size), rest.size)
        persistProfiles()
        val sub = (existing ?: Subscription(
            id = subId,
            name = "Proton VPN",
            url = "proton://account",
        )).copy(
            name = existing?.name?.takeIf { it.isNotBlank() } ?: "Proton VPN",
            url = "proton://account",
            kind = Subscription.KIND_PROTON,
            windscribePremium = premium,
            windscribeOverAether = overAether,
            aetherProfileId = aetherProfileId.ifBlank { existing?.aetherProfileId.orEmpty() },
            lastUpdated = now,
            serverCount = built.size,
        )
        _subscriptions.value = if (existing == null) _subscriptions.value + sub
            else _subscriptions.value.map { if (it.id == subId) sub else it }
        persistSubscriptions()
        if (auth != null && auth.isUsable) {
            store.putString(protonAuthKey(subId), Ikev2Profile.sealSecret(auth.toStoredJson()))
        }
        val keepActive = previousActive?.let { old -> built.firstOrNull { it.id == old.id } }
        if (keepActive != null) setActive(keepActive.id)
        else if (_activeId.value == null || profile(_activeId.value!!) == null) {
            setActive(built.firstOrNull()?.id ?: _profiles.value.firstOrNull()?.id)
        }
        return sub
    }

    /**
     * Add Lantern: only the Auto profile is installed (no sub, no
     * pinned profiles from the fetched list).
     */
    fun installLanternSubscription(selectedTag: String = ""): Subscription {
        // Adding Lantern adds only the Auto profile (user request):
        // fetched servers are not installed as pinned profiles; the
        // sheet's list is for testing/picking, and pinning happens
        // by editing that one profile. Any old Lantern sub row and
        // previously installed pins are dropped.
        val existing = _subscriptions.value.firstOrNull { it.isLantern }
        val subId = existing?.id ?: newId()
        val previous = _profiles.value.filter { it.isLantern }
        val previousActive = previous.firstOrNull { it.id == _activeId.value }
        val now = currentTimeMillis()
        val oldAuto = previous.firstOrNull { it.lanternSettings()?.serverTag.isNullOrBlank() }
        val auto = VpnProfile.fromLantern(
            id = oldAuto?.id ?: newId(),
            addedAt = oldAuto?.addedAt ?: now,
            name = "Lantern · Auto",
            serverTag = "",
            serverLabel = "",
        ).copy(
            subscriptionId = "",
            lastPingMs = oldAuto?.lastPingMs,
            bytesDown = oldAuto?.bytesDown ?: 0,
            bytesUp = oldAuto?.bytesUp ?: 0,
        )
        val anchor = _profiles.value.indexOfFirst { it.isLantern }
        val rest = _profiles.value.filterNot { it.isLantern }
        _profiles.value = if (anchor < 0) rest + auto
            else rest.subList(0, anchor.coerceAtMost(rest.size)) + auto +
                rest.subList(anchor.coerceAtMost(rest.size), rest.size)
        persistProfiles()
        val sub = (existing ?: Subscription(
            id = subId,
            name = "Lantern",
            url = "lantern://free-access",
        )).copy(
            name = "Lantern",
            url = "lantern://free-access",
            kind = Subscription.KIND_LANTERN,
            lastUpdated = now,
            serverCount = 0,
        )
        _subscriptions.value = _subscriptions.value.filterNot { it.isLantern }
        persistSubscriptions()
        when {
            previousActive != null && previousActive.id == auto.id -> setActive(auto.id)
            _activeId.value == null || profile(_activeId.value!!) == null ->
                setActive(auto.id)
        }
        return sub
    }

    // ── WhiteDNS / Rakhsh accounts ───────────────────────────────────
    // WhiteDNS (Soar) is a panel subscription link held as an account:
    // the link is fetched (base64 or plain soar:// / cottendns:// /
    // masterdns:// lines) and the configs go through the normal import
    // path, exactly like a link subscription, but under kind=whitedns
    // so it lives in Accounts and refresh re-fetches the same link.
    // Rakhsh is the mosi VPN entry config: one subscription holding
    // one profile per route (wss / quicv2 / kcp / tcp …), each profile
    // carrying the full entry TOML plus its route in the note meta
    // (see RakhshMeta); the Android planner starts the embedded core
    // from that TOML with the profile's route promoted to primary.

    /**
     * Add or refresh a WhiteDNS/Soar account from its panel
     * subscription [url] (`https://panel/sub/<token>`). Re-adding the
     * same link (or passing [existingSubId]) refreshes that account in
     * place, keeping profile identities, pings and traffic counters.
     * A failed fetch/import leaves any existing servers untouched and
     * does not leave a new empty account behind.
     */
    suspend fun installWhiteDnsSubscription(
        url: String,
        existingSubId: String? = null,
    ): Result<Subscription> = withContext(Dispatchers.IO) {
        runCatching {
            val link = url.trim()
            // The panel hands out two shapes: an https subscription
            // link to fetch, and a direct profile link
            // (soar:// / cottendns:// / masterdns:// + base64 JSON)
            // that IS the config. A direct link is imported as-is,
            // never fetched; it is stored as the account url so a
            // refresh simply re-imports the same profile.
            val directLines = link.lines().map { it.trim() }.filter { it.isNotEmpty() }
            val direct = directLines.isNotEmpty() && directLines.all { line ->
                line.substringBefore("://", "").lowercase() in
                    setOf("soar", "cottendns", "masterdns")
            }
            require(
                direct ||
                    link.startsWith("https://", ignoreCase = true) ||
                    link.startsWith("http://", ignoreCase = true),
            ) { "whitedns subscription: paste the panel subscription or profile link" }
            val existing = existingSubId?.let { id -> _subscriptions.value.firstOrNull { it.id == id } }
                ?: _subscriptions.value.firstOrNull { it.isWhiteDns && it.url == link }
            val subId = existing?.id ?: newId()
            val host = if (direct) {
                "WhiteDNS"
            } else {
                link.substringAfter("://").substringBefore('/')
                    .substringBefore('?').substringBefore('#').substringAfter('@')
            }
            val sub = (existing ?: Subscription(
                id = subId,
                name = host.ifBlank { "WhiteDNS" },
                url = link,
            )).copy(
                url = link,
                kind = Subscription.KIND_WHITEDNS,
            )
            if (existing == null) {
                _subscriptions.value = _subscriptions.value + sub
                persistSubscriptions()
            }
            try {
                val body: String
                val meta: SubscriptionMeta
                if (direct) {
                    body = directLines.joinToString("\n")
                    meta = SubscriptionMeta()
                } else {
                    val response = runCatching { fetch(link, sub.userAgent) }
                        .getOrElse { throw SubscriptionUnreachableException(it) }
                    body = response.body
                    meta = SubscriptionHeaders.parse(response.headers)
                }
                val previous = _profiles.value.filter { it.subscriptionId == subId }
                val previousActive = _activeId.value
                val staging = STAGING + subId
                val added = try {
                    importText(body, subscriptionId = staging).getOrThrow()
                } catch (e: Exception) {
                    _profiles.update { list -> list.filterNot { it.subscriptionId == staging } }
                    persistProfiles()
                    throw e
                }
                if (added == 0) {
                    _profiles.update { list -> list.filterNot { it.subscriptionId == staging } }
                    persistProfiles()
                    throw IllegalArgumentException(
                        "whitedns subscription: no supported configs in the panel answer",
                    )
                }
                commitStaged(subId, staging, previous)
                if (previousActive != null && profile(previousActive) == null) {
                    val name = previous.firstOrNull { it.id == previousActive }?.name
                    val fresh = _profiles.value.filter { it.subscriptionId == subId }
                    setActive(
                        (fresh.firstOrNull { it.name == name } ?: fresh.firstOrNull()
                            ?: _profiles.value.firstOrNull())?.id,
                    )
                } else if (_activeId.value == null) {
                    setActive(
                        _profiles.value.firstOrNull { it.subscriptionId == subId }?.id
                            ?: _profiles.value.firstOrNull()?.id,
                    )
                }
                val installed = sub.withMeta(meta).copy(
                    name = existing?.name?.takeIf { it.isNotBlank() && it != host }
                        ?: meta.title?.takeIf { it.isNotBlank() }
                        ?: existing?.name?.takeIf { it.isNotBlank() }
                        ?: host.ifBlank { "WhiteDNS" },
                    url = link,
                    kind = Subscription.KIND_WHITEDNS,
                    lastUpdated = currentTimeMillis(),
                    serverCount = added,
                )
                _subscriptions.value = _subscriptions.value.map {
                    if (it.id == subId) installed else it
                }
                persistSubscriptions()
                installed
            } catch (e: Exception) {
                if (existing == null) {
                    _subscriptions.value = _subscriptions.value.filterNot { it.id == subId }
                    persistSubscriptions()
                }
                throw e
            }
        }
    }

    /**
     * Add or replace the Rakhsh account from a pasted mosi VPN entry
     * config ([toml]). Creates one profile per route found in the
     * config (primary carrier + `backup_connect` + every `[[link]]`),
     * each storing the full TOML and its route in the note meta.
     * Re-installing keeps profile identities per route.
     */
    fun installRakhshSubscription(
        toml: String,
        existingSubId: String? = null,
    ): Result<Subscription> = runCatching {
        val text = toml.trim()
        RakhshToml.validate(text)?.let { throw IllegalArgumentException(it) }
        val routes = RakhshToml.parseRoutes(text)
        require(routes.isNotEmpty()) {
            "rakhsh config: no carrier/tunnel_connect route found"
        }
        val existing = existingSubId?.let { id -> _subscriptions.value.firstOrNull { it.id == id } }
            ?: _subscriptions.value.firstOrNull { it.isRakhsh }
        val subId = existing?.id ?: newId()
        val previous = _profiles.value.filter { it.subscriptionId == subId }
        val previousActive = previous.firstOrNull { it.id == _activeId.value }
        val now = currentTimeMillis()
        val carrierCounts = routes.groupingBy { it.carrier.lowercase() }.eachCount()
        val built = routes.map { route ->
            val old = previous.firstOrNull {
                RakhshMeta.parse(it.note)?.route?.key == route.key
            }
            val label = route.carrier.uppercase()
            VpnProfile(
                id = old?.id ?: newId(),
                name = if ((carrierCounts[route.carrier.lowercase()] ?: 0) > 1) {
                    "Rakhsh · $label · ${route.address}"
                } else {
                    "Rakhsh · $label"
                },
                protocol = "RAKHSH",
                address = route.host,
                port = route.port,
                transportLabel = label,
                source = ProfileSource.Link("rakhsh://${route.carrier.lowercase()}"),
                addedAt = old?.addedAt ?: now,
                subscriptionId = subId,
                lastPingMs = old?.lastPingMs,
                countryCode = old?.countryCode,
                bytesDown = old?.bytesDown ?: 0,
                bytesUp = old?.bytesUp ?: 0,
                note = RakhshMeta.encode(route, text),
            )
        }
        val anchor = _profiles.value.indexOfFirst { it.subscriptionId == subId }
        val rest = _profiles.value.filterNot { it.subscriptionId == subId }
        _profiles.value = if (anchor < 0) rest + built
            else rest.subList(0, anchor.coerceAtMost(rest.size)) + built +
                rest.subList(anchor.coerceAtMost(rest.size), rest.size)
        persistProfiles()
        val sub = (existing ?: Subscription(
            id = subId,
            name = "Rakhsh",
            url = "rakhsh://account",
        )).copy(
            name = existing?.name?.takeIf { it.isNotBlank() } ?: "Rakhsh",
            url = "rakhsh://account",
            kind = Subscription.KIND_RAKHSH,
            lastUpdated = now,
            serverCount = built.size,
        )
        _subscriptions.value = if (existing == null) _subscriptions.value + sub
            else _subscriptions.value.map { if (it.id == subId) sub else it }
        persistSubscriptions()
        val keepActive = previousActive?.let { old -> built.firstOrNull { it.id == old.id } }
        if (keepActive != null) setActive(keepActive.id)
        else if (_activeId.value == null || profile(_activeId.value!!) == null) {
            setActive(built.firstOrNull()?.id ?: _profiles.value.firstOrNull()?.id)
        }
        sub
    }

    /**
     * Refresh a Rakhsh account: there is no server to re-fetch from,
     * so the stored entry TOML is re-parsed and the route profiles
     * rebuilt in place. Returns the route count.
     */
    fun reinstallRakhshSubscription(subId: String): Int {
        val stored = _profiles.value
            .filter { it.subscriptionId == subId }
            .firstNotNullOfOrNull { RakhshMeta.parse(it.note) }
            ?: throw IllegalStateException(
                "rakhsh subscription: paste the entry config again to refresh",
            )
        return installRakhshSubscription(stored.toml, existingSubId = subId)
            .getOrThrow().serverCount
    }

    // ── VPN Gate / Amnezia Free accounts ─────────────────────────────
    // VPN Gate: volunteer OpenVPN relays from the public CSV list.
    // The sheet fetches the list, shows VpnGate.WARNING, and installs
    // the rows the user picked (or the top N); refresh re-fetches and
    // updates exactly the added hostnames. Amnezia Free: one AWG
    // profile issued by the Amnezia gateway (see AmneziaFree.kt for
    // the envelope and for what upstream does not publish). Both are
    // account subscriptions, so refresh runs through
    // refreshAccountSubscription and background auto-update skips them.

    /** Fetch the live VPN Gate relay list for the sheet to display. */
    suspend fun fetchVpnGateServers(
        sort: VpnGate.Sort = VpnGate.Sort.SCORE,
        countryShort: String? = null,
    ): List<VpnGate.Server> = withContext(Dispatchers.IO) {
        VpnGate.fetch(sort, countryShort)
    }

    /**
     * Install the picked VPN Gate relays as one subscription,
     * replacing any previous VPN Gate install in place (profile
     * identities, pings and counters survive per hostname). Each
     * profile is validated by [VpnGate.validateConfig] and built
     * through the normal OpenVPN -> sing-box path with the shared
     * vpn/vpn login; relays that fail validation are skipped, and
     * if none survive the previous install is left untouched.
     * [overAether] null keeps the current Direct/Over-Aether mode.
     */
    fun installVpnGateSubscription(
        servers: List<VpnGate.Server>,
        overAether: Boolean? = null,
        existingSubId: String? = null,
        aetherProfileId: String = "",
    ): Subscription {
        val picked = servers.distinctBy { it.hostName }.take(VpnGate.MAX_INSTALL)
        require(picked.isNotEmpty()) { "vpngate subscription: no servers selected" }
        val existing = existingSubId?.let { id -> _subscriptions.value.firstOrNull { it.id == id } }
            ?: _subscriptions.value.firstOrNull { it.isVpnGate }
        val subId = existing?.id ?: newId()
        val previous = _profiles.value.filter { it.subscriptionId == subId }
        val previousActive = previous.firstOrNull { it.id == _activeId.value }
        val now = currentTimeMillis()
        val effectiveOverAether = overAether ?: existing?.windscribeOverAether ?: false
        val built = picked.mapNotNull { server ->
            val old = previous.firstOrNull {
                VpnGateMeta.parse(it.note)?.hostName == server.hostName
            }
            runCatching {
                val fragment = OvpnConfig.toSingBoxFragment(
                    server.validatedConfig(),
                    name = server.displayName,
                    username = VpnGate.USERNAME,
                    password = VpnGate.PASSWORD,
                )
                val singBoxServer = SingBoxJson.servers(fragment).firstOrNull()
                    ?: throw IllegalArgumentException("no OpenVPN server in the profile")
                VpnProfile.fromSingBox(
                    server = singBoxServer,
                    id = old?.id ?: newId(),
                    addedAt = old?.addedAt ?: now,
                    subscriptionId = subId,
                    name = server.displayName,
                ).copy(
                    countryCode = server.countryShort.takeIf { it.length == 2 },
                    note = VpnGateMeta.encode(server, effectiveOverAether),
                    lastPingMs = old?.lastPingMs ?: server.pingMs,
                    bytesDown = old?.bytesDown ?: 0,
                    bytesUp = old?.bytesUp ?: 0,
                )
            }.getOrNull()
        }
        if (built.isEmpty()) {
            throw VpnGate.VpnGateException(
                VpnGate.Error.BAD_CONFIG,
                "none of the selected relays passed validation",
            )
        }
        val anchor = _profiles.value.indexOfFirst { it.subscriptionId == subId }
        val rest = _profiles.value.filterNot { it.subscriptionId == subId }
        _profiles.value = if (anchor < 0) rest + built
            else rest.subList(0, anchor.coerceAtMost(rest.size)) + built +
                rest.subList(anchor.coerceAtMost(rest.size), rest.size)
        persistProfiles()
        val sub = (existing ?: Subscription(
            id = subId,
            name = "VPN Gate",
            url = "vpngate://public",
        )).copy(
            name = existing?.name?.takeIf { it.isNotBlank() } ?: "VPN Gate",
            url = "vpngate://public",
            kind = Subscription.KIND_VPNGATE,
            windscribeOverAether = effectiveOverAether,
            aetherProfileId = aetherProfileId.ifBlank { existing?.aetherProfileId.orEmpty() },
            lastUpdated = now,
            serverCount = built.size,
        )
        _subscriptions.value = if (existing == null) _subscriptions.value + sub
            else _subscriptions.value.map { if (it.id == subId) sub else it }
        persistSubscriptions()
        val keepActive = previousActive?.let { old -> built.firstOrNull { it.id == old.id } }
        if (keepActive != null) setActive(keepActive.id)
        else if (_activeId.value == null || profile(_activeId.value!!) == null) {
            setActive(built.firstOrNull()?.id ?: _profiles.value.firstOrNull()?.id)
        }
        return sub
    }

    /** Fetch the list and install its top [topN] relays in one call. */
    suspend fun installVpnGateTopN(
        topN: Int = VpnGate.DEFAULT_TOP_N,
        sort: VpnGate.Sort = VpnGate.Sort.SCORE,
        countryShort: String? = null,
        overAether: Boolean? = null,
        existingSubId: String? = null,
        aetherProfileId: String = "",
    ): Subscription {
        val servers = fetchVpnGateServers(sort, countryShort)
        return installVpnGateSubscription(
            servers = servers.take(topN.coerceIn(1, VpnGate.MAX_INSTALL)),
            overAether = overAether,
            existingSubId = existingSubId,
            aetherProfileId = aetherProfileId,
        )
    }

    /**
     * Refresh VPN Gate: re-fetch the list and update the relays that
     * were added (matched by hostname). Relays that vanished from the
     * list are dropped; if every added relay vanished, the old
     * install is kept and the refresh fails instead of emptying it.
     */
    private suspend fun refreshVpnGateSubscription(sub: Subscription): Int {
        val addedHosts = _profiles.value
            .filter { it.subscriptionId == sub.id }
            .mapNotNull { VpnGateMeta.parse(it.note)?.hostName }
        if (addedHosts.isEmpty()) {
            throw IllegalStateException("vpngate subscription: no added relays to refresh")
        }
        val fetched = fetchVpnGateServers()
        val byHost = fetched.associateBy { it.hostName }
        val matched = addedHosts.mapNotNull { byHost[it] }
        if (matched.isEmpty()) {
            throw VpnGate.VpnGateException(
                VpnGate.Error.NO_SERVERS,
                "the added relays are no longer in the VPN Gate list",
            )
        }
        return installVpnGateSubscription(matched, existingSubId = sub.id).serverCount
    }

    /**
     * Bytes-carrying gateway transport (the text HTTP helpers
     * UTF-8-decode bodies and would corrupt the encrypted reply).
     * Defaults to the platform bytes POST; a per-call transport can
     * also be passed to [installAmneziaFreeSubscription]. The
     * gateway public key is still not public (see AmneziaFree), so
     * installs fail with MISSING_PUBLIC_KEY until one is configured.
     */
    var amneziaGatewayTransport: AmneziaGatewayTransport? =
        object : AmneziaGatewayTransport {
            override suspend fun post(
                url: String,
                headers: Map<String, String>,
                body: String,
            ): AmneziaGatewayResponse {
                val reply = httpPostBytes(url, headers, body)
                return AmneziaGatewayResponse(reply.code, reply.body)
            }
        }

    /**
     * The configured gateway RSA public key (PKIX PEM), or "" when
     * none is configured. Upstream injects the production key at
     * build time and does not publish it in source, so it arrives
     * through configuration here; it is a public key, stored plain.
     */
    fun amneziaGatewayPublicKeyPem(): String =
        store.getString(KEY_AMNEZIA_GATEWAY_PEM) ?: AmneziaFree.GATEWAY_PUBLIC_KEY_PEM

    fun setAmneziaGatewayPublicKeyPem(pem: String?) {
        if (pem.isNullOrBlank()) store.remove(KEY_AMNEZIA_GATEWAY_PEM)
        else store.putString(KEY_AMNEZIA_GATEWAY_PEM, pem.trim())
    }

    private fun amneziaAuthKey(subId: String) = "amnezia_auth_$subId"

    /** Stored auth_data JSON for [subId] (or the Amnezia Free sub), sealed at rest. */
    fun storedAmneziaAuthData(subId: String?): String? {
        val id = subId ?: _subscriptions.value.firstOrNull { it.isAmneziaFree }?.id ?: return null
        val raw = store.getString(amneziaAuthKey(id)) ?: return null
        return Ikev2Profile.openSecret(raw).takeIf { it.isNotBlank() }
    }

    fun clearAmneziaAuthData(subId: String?) {
        val id = subId ?: _subscriptions.value.firstOrNull { it.isAmneziaFree }?.id ?: return
        store.remove(amneziaAuthKey(id))
    }

    /** Stable per-install UUID sent as installation_uuid, like upstream. */
    private fun amneziaInstallationUuid(): String {
        store.getString(KEY_AMNEZIA_INSTALLATION_UUID)?.takeIf { it.isNotBlank() }?.let { return it }
        val bytes = secureRandomBytes(16)
        bytes[6] = ((bytes[6].toInt() and 0x0f) or 0x40).toByte()
        bytes[8] = ((bytes[8].toInt() and 0x3f) or 0x80).toByte()
        val hex = "0123456789abcdef"
        val uuid = buildString {
            bytes.forEachIndexed { index, byte ->
                if (index == 4 || index == 6 || index == 8 || index == 10) append('-')
                val v = byte.toInt() and 0xff
                append(hex[v ushr 4])
                append(hex[v and 0x0f])
            }
        }
        store.putString(KEY_AMNEZIA_INSTALLATION_UUID, uuid)
        return uuid
    }

    /**
     * Install or refresh Amnezia Free: one gateway-issued AWG
     * profile under a KIND_AMNEZIA_FREE subscription, expiry in
     * [Subscription.expireAt], auth_data stored sealed for refresh.
     * When the gateway asks for a captcha the outcome is
     * [AmneziaInstallOutcome.Captcha]: show the image, then call
     * again with the same pending state and the user's solution
     * (the pending keypair must be reused). [userCountryCode] may
     * be blank on refresh, where the stored country is reused.
     * [overAether] null keeps the current Direct/Over-Aether mode.
     */
    suspend fun installAmneziaFreeSubscription(
        userCountryCode: String = "",
        serverCountryCode: String = "",
        overAether: Boolean? = null,
        captchaId: String = "",
        captchaSolution: String = "",
        pending: AmneziaFreePending? = null,
        existingSubId: String? = null,
        aetherProfileId: String = "",
        gatewayPublicKeyPem: String? = null,
        transport: AmneziaGatewayTransport? = null,
    ): AmneziaInstallOutcome = withContext(Dispatchers.IO) {
        val existing = existingSubId?.let { id -> _subscriptions.value.firstOrNull { it.id == id } }
            ?: _subscriptions.value.firstOrNull { it.isAmneziaFree }
        val api = AmneziaFreeApi(
            gatewayPublicKeyPem = gatewayPublicKeyPem ?: amneziaGatewayPublicKeyPem(),
            transport = transport ?: amneziaGatewayTransport,
            installationUuid = amneziaInstallationUuid(),
        )
        val outcome = api.requestConfig(
            userCountryCode = userCountryCode.ifBlank { existing?.amneziaUserCountryCode.orEmpty() },
            serverCountryCode = serverCountryCode.ifBlank { existing?.amneziaServerCountryCode.orEmpty() },
            authDataJson = storedAmneziaAuthData(existing?.id).orEmpty(),
            captchaId = captchaId,
            captchaSolution = captchaSolution,
            pending = pending,
        )
        when (outcome) {
            is AmneziaFreeOutcome.Captcha ->
                AmneziaInstallOutcome.Captcha(outcome.captcha, outcome.pending)
            is AmneziaFreeOutcome.Done -> {
                val result = outcome.result
                val subId = existing?.id ?: newId()
                val previous = _profiles.value.filter { it.subscriptionId == subId }
                val previousActive = previous.firstOrNull { it.id == _activeId.value }
                val old = previous.firstOrNull()
                val now = currentTimeMillis()
                val effectiveOverAether = overAether ?: existing?.windscribeOverAether ?: false
                val name = if (result.serverCountryCode.isNotBlank()) {
                    "Amnezia Free · ${result.serverCountryCode}"
                } else {
                    "Amnezia Free"
                }
                val built = VpnProfile.fromAnyLink(
                    link = ShareLink.build(result.serverConfig.copy(remark = name)),
                    id = old?.id ?: newId(),
                    addedAt = old?.addedAt ?: now,
                    name = name,
                    subscriptionId = subId,
                ).copy(
                    countryCode = result.serverCountryCode.takeIf { it.length == 2 },
                    note = AmneziaFreeMeta.encode(result.hostName, effectiveOverAether),
                    lastPingMs = old?.lastPingMs,
                    bytesDown = old?.bytesDown ?: 0,
                    bytesUp = old?.bytesUp ?: 0,
                )
                val anchor = _profiles.value.indexOfFirst { it.subscriptionId == subId }
                val rest = _profiles.value.filterNot { it.subscriptionId == subId }
                _profiles.value = if (anchor < 0) rest + built
                    else rest.subList(0, anchor.coerceAtMost(rest.size)) + built +
                        rest.subList(anchor.coerceAtMost(rest.size), rest.size)
                persistProfiles()
                val sub = (existing ?: Subscription(
                    id = subId,
                    name = name,
                    url = "amnezia-free://awg",
                )).copy(
                    name = name,
                    url = "amnezia-free://awg",
                    kind = Subscription.KIND_AMNEZIA_FREE,
                    windscribeOverAether = effectiveOverAether,
                    aetherProfileId = aetherProfileId.ifBlank { existing?.aetherProfileId.orEmpty() },
                    amneziaUserCountryCode = result.userCountryCode,
                    amneziaServerCountryCode = result.serverCountryCode,
                    expireAt = result.expiresAtMs,
                    lastUpdated = now,
                    serverCount = 1,
                )
                _subscriptions.value = if (existing == null) _subscriptions.value + sub
                    else _subscriptions.value.map { if (it.id == subId) sub else it }
                persistSubscriptions()
                if (result.authDataJson.isNotBlank()) {
                    store.putString(
                        amneziaAuthKey(subId),
                        Ikev2Profile.sealSecret(result.authDataJson),
                    )
                }
                if (previousActive != null && previousActive.id == built.id) {
                    setActive(built.id)
                } else if (_activeId.value == null || profile(_activeId.value!!) == null) {
                    setActive(built.id)
                }
                AmneziaInstallOutcome.Installed(sub, result)
            }
        }
    }

    /**
     * Force an Amnezia Free re-issue now (new keypair, same account),
     * regardless of the stored expiry. Captcha handling is the same
     * as [installAmneziaFreeSubscription].
     */
    suspend fun refreshAmneziaFreeSubscription(
        subId: String,
        captchaId: String = "",
        captchaSolution: String = "",
        pending: AmneziaFreePending? = null,
        gatewayPublicKeyPem: String? = null,
        transport: AmneziaGatewayTransport? = null,
    ): AmneziaInstallOutcome = installAmneziaFreeSubscription(
        captchaId = captchaId,
        captchaSolution = captchaSolution,
        pending = pending,
        existingSubId = subId,
        gatewayPublicKeyPem = gatewayPublicKeyPem,
        transport = transport,
    )


    // ── Geph / Firefox accounts ──────────────────────────────────────
    // Geph: one profile (exit pin only) under a KIND_GEPH
    // subscription; the account secret is sealed in the store keyed
    // by sub id, like the Proton session, and only the Android
    // planner unseals it into the engine config. Direct only: the
    // geph5 core has no upstream-proxy setting.
    // Firefox: one profile (exit choice) under KIND_FIREFOX; the
    // Mozilla session is sealed the same way and refresh re-mints
    // OAuth/ProxyPass and re-fetches the exit list, like Proton.

    private fun gephSecretKey(subId: String) = "geph_secret_$subId"
    private fun firefoxAuthKey(subId: String) = "firefox_auth_$subId"

    /** Saved Geph account secret for [subId] (or the Geph sub). */
    fun storedGephSecret(subId: String?): String? {
        val id = accountSubId(subId, Subscription.KIND_GEPH) ?: return null
        val raw = store.getString(gephSecretKey(id)) ?: return null
        return Ikev2Profile.openSecret(raw).takeIf { it.isNotBlank() }
    }

    /** Drop the saved Geph secret (account removed / replaced). */
    fun clearGephSecret(subId: String?) {
        val id = accountSubId(subId, Subscription.KIND_GEPH) ?: return
        store.remove(gephSecretKey(id))
    }

    /**
     * Install or refresh the Geph account: one profile carrying the
     * exit pin from [settings] (its secret field is ignored here and
     * stripped from the profile). [secret] null/blank keeps the
     * stored secret (pin change / refresh); a fresh secret replaces
     * it. Throws when neither exists — a Geph profile without an
     * account must never be installed.
     */
    fun installGephSubscription(
        settings: GephProfile,
        secret: String? = null,
        existingSubId: String? = null,
    ): Subscription {
        val existing = existingSubId?.let { id -> _subscriptions.value.firstOrNull { it.id == id } }
            ?: _subscriptions.value.firstOrNull { it.isGeph }
        val subId = existing?.id ?: newId()
        val effectiveSecret = secret?.trim()?.takeIf { it.isNotBlank() }
            ?: storedGephSecret(existing?.id)
            ?: throw IllegalStateException("geph subscription: no account secret")
        val previous = _profiles.value.filter { it.subscriptionId == subId }
        val previousActive = previous.firstOrNull { it.id == _activeId.value }
        val old = previous.firstOrNull()
        val now = currentTimeMillis()
        val built = VpnProfile.fromGeph(
            settings = settings,
            id = old?.id ?: newId(),
            addedAt = old?.addedAt ?: now,
            name = "Geph · ${settings.exitLabel}",
            subscriptionId = subId,
        ).copy(
            lastPingMs = old?.lastPingMs,
            bytesDown = old?.bytesDown ?: 0,
            bytesUp = old?.bytesUp ?: 0,
        )
        val anchor = _profiles.value.indexOfFirst { it.subscriptionId == subId }
        val rest = _profiles.value.filterNot { it.subscriptionId == subId }
        _profiles.value = if (anchor < 0) rest + built
            else rest.subList(0, anchor.coerceAtMost(rest.size)) + built +
                rest.subList(anchor.coerceAtMost(rest.size), rest.size)
        persistProfiles()
        val sub = (existing ?: Subscription(
            id = subId,
            name = "Geph",
            url = "geph://account",
        )).copy(
            name = "Geph",
            url = "geph://account",
            kind = Subscription.KIND_GEPH,
            lastUpdated = now,
            serverCount = 1,
        )
        _subscriptions.value = if (existing == null) _subscriptions.value + sub
            else _subscriptions.value.map { if (it.id == subId) sub else it }
        persistSubscriptions()
        store.putString(gephSecretKey(subId), Ikev2Profile.sealSecret(effectiveSecret))
        if (previousActive != null && previousActive.id == built.id) {
            setActive(built.id)
        } else if (_activeId.value == null || profile(_activeId.value!!) == null) {
            setActive(built.id)
        }
        return sub
    }

    /** Saved Firefox session for [subId] (or the Firefox sub). */
    fun storedFirefoxAuth(subId: String?): FirefoxStoredAuth? {
        val id = accountSubId(subId, Subscription.KIND_FIREFOX) ?: return null
        val raw = store.getString(firefoxAuthKey(id)) ?: return null
        return FirefoxStoredAuth.fromStoredJson(Ikev2Profile.openSecret(raw))
    }

    /** Persist a rotated Firefox session (ProxyPass/OAuth refresh). */
    fun updateFirefoxAuth(subId: String?, auth: FirefoxStoredAuth) {
        val id = accountSubId(subId, Subscription.KIND_FIREFOX) ?: return
        if (!auth.isUsable) return
        store.putString(firefoxAuthKey(id), Ikev2Profile.sealSecret(auth.toStoredJson()))
    }

    /** Drop the saved Firefox session (expired, or other account). */
    fun clearFirefoxAuth(subId: String?) {
        val id = accountSubId(subId, Subscription.KIND_FIREFOX) ?: return
        store.remove(firefoxAuthKey(id))
    }

    /**
     * Install or refresh the Firefox account: one profile carrying
     * the exit choice in [settings]; [servers] is the fetched exit
     * list (its size is the row's server count, the choice itself
     * lives in the profile). The session is sealed, never a
     * password; quota lands in the subscription usage fields.
     */
    fun installFirefoxSubscription(
        auth: FirefoxStoredAuth,
        servers: List<FirefoxServer>,
        settings: FirefoxProfileSettings,
        existingSubId: String? = null,
    ): Subscription {
        require(auth.isUsable) { "firefox subscription: no usable session" }
        val existing = existingSubId?.let { id -> _subscriptions.value.firstOrNull { it.id == id } }
            ?: _subscriptions.value.firstOrNull { it.isFirefox }
        val subId = existing?.id ?: newId()
        val previous = _profiles.value.filter { it.subscriptionId == subId }
        val previousActive = previous.firstOrNull { it.id == _activeId.value }
        val old = previous.firstOrNull()
        val now = currentTimeMillis()
        val label = listOf(settings.countryCode.uppercase(), settings.city)
            .filter { it.isNotBlank() }.joinToString(" · ")
        val built = VpnProfile.fromFirefox(
            settings = settings,
            id = old?.id ?: newId(),
            addedAt = old?.addedAt ?: now,
            name = if (label.isBlank()) "Firefox VPN · Auto" else "Firefox VPN · $label",
            subscriptionId = subId,
        ).copy(
            note = dev.cluvex.zedsecure.domain.config.FirefoxMeta.encode(settings),
            lastPingMs = old?.lastPingMs,
            bytesDown = old?.bytesDown ?: 0,
            bytesUp = old?.bytesUp ?: 0,
        )
        val anchor = _profiles.value.indexOfFirst { it.subscriptionId == subId }
        val rest = _profiles.value.filterNot { it.subscriptionId == subId }
        _profiles.value = if (anchor < 0) rest + built
            else rest.subList(0, anchor.coerceAtMost(rest.size)) + built +
                rest.subList(anchor.coerceAtMost(rest.size), rest.size)
        persistProfiles()
        val quotaMax = auth.quotaMaxBytes.takeIf { it > 0 }
        val quotaUsed = if (quotaMax != null && auth.quotaRemainingBytes >= 0) {
            (quotaMax - auth.quotaRemainingBytes).coerceAtLeast(0)
        } else {
            null
        }
        val sub = (existing ?: Subscription(
            id = subId,
            name = "Firefox VPN",
            url = "firefox://account",
        )).copy(
            name = "Firefox VPN",
            url = "firefox://account",
            kind = Subscription.KIND_FIREFOX,
            windscribeOverAether = settings.overAether,
            aetherProfileId = settings.aetherProfileId.ifBlank { existing?.aetherProfileId.orEmpty() },
            download = quotaUsed ?: existing?.download,
            total = quotaMax ?: existing?.total,
            lastUpdated = now,
            serverCount = servers.size.coerceAtLeast(1),
        )
        _subscriptions.value = if (existing == null) _subscriptions.value + sub
            else _subscriptions.value.map { if (it.id == subId) sub else it }
        persistSubscriptions()
        store.putString(firefoxAuthKey(subId), Ikev2Profile.sealSecret(auth.toStoredJson()))
        if (previousActive != null && previousActive.id == built.id) {
            setActive(built.id)
        } else if (_activeId.value == null || profile(_activeId.value!!) == null) {
            setActive(built.id)
        }
        return sub
    }

    /**
     * Refresh Firefox from the sealed session: re-mint OAuth and the
     * ProxyPass, re-fetch exits, reinstall keeping the exit choice.
     * An expired session is dropped and reported; the sheet then
     * asks for sign-in again. [socksPort] routes the control plane
     * through a local SOCKS (Over Aether) when a carrier is up.
     */
    suspend fun refreshFirefoxSubscription(
        subId: String,
        socksPort: Int? = null,
    ): Subscription {
        val stored = storedFirefoxAuth(subId)
            ?: throw IllegalStateException("firefox subscription: sign in to refresh")
        val settings = _profiles.value
            .firstOrNull { it.subscriptionId == subId }
            ?.firefoxSettings() ?: FirefoxProfileSettings()
        val result = try {
            FirefoxApi(socksPort).refresh(stored)
        } catch (e: FirefoxException) {
            if (e.error == FirefoxError.EXPIRED || e.error == FirefoxError.BAD_CREDENTIALS) {
                clearFirefoxAuth(subId)
            }
            throw e
        }
        return installFirefoxSubscription(
            auth = result.auth,
            servers = result.servers,
            settings = settings,
            existingSubId = subId,
        )
    }

    /** Direct <-> Over Aether for the Firefox account, applied now. */
    fun setFirefoxOverAether(
        subscriptionId: String,
        overAether: Boolean,
        aetherProfileId: String? = null,
    ) {
        _subscriptions.value = _subscriptions.value.map {
            if (it.id == subscriptionId) it.copy(
                windscribeOverAether = overAether,
                aetherProfileId = aetherProfileId ?: it.aetherProfileId,
            ) else it
        }
        persistSubscriptions()
        _profiles.value = _profiles.value.map { profile ->
            val settings = profile.firefoxSettings()
            if (profile.subscriptionId != subscriptionId || settings == null) {
                profile
            } else {
                val updated = settings.copy(
                    overAether = overAether,
                    aetherProfileId = aetherProfileId ?: settings.aetherProfileId,
                )
                profile.copy(
                    source = ProfileSource.Firefox(updated),
                    note = dev.cluvex.zedsecure.domain.config.FirefoxMeta.encode(updated),
                    transportLabel = if (overAether) "Firefox · Aether" else "Firefox",
                )
            }
        }
        persistProfiles()
    }

    // ── persisted account sessions (Windscribe / Proton) ─────────────
    // Sealed with the same mechanism as profile passwords and kept in
    // the app-private KeyValueStore, keyed by subscription id, so a
    // refresh reuses the session and only an expired one logs in again.

    private fun windscribeSessionKey(subId: String) = "windscribe_session_$subId"
    private fun protonAuthKey(subId: String) = "proton_auth_$subId"

    private fun accountSubId(subId: String?, kind: String): String? =
        subId ?: _subscriptions.value.firstOrNull { it.kind == kind }?.id

    /** Saved Windscribe session for [subId] (or the Windscribe sub). */
    fun storedWindscribeSession(subId: String?): WindscribeSession? {
        // Session lives on the WireGuard bucket; any bucket may ask.
        val candidates = listOfNotNull(subId) + _subscriptions.value
            .filter { it.isWindscribe }
            .sortedBy { if (it.windscribeProtocol == "WireGuard") 0 else 1 }
            .map { it.id }
        for (id in candidates.distinct()) {
            val raw = store.getString(windscribeSessionKey(id)) ?: continue
            return windscribeSessionFromStoredJson(Ikev2Profile.openSecret(raw))
        }
        return null
    }

    /** Drop the saved Windscribe session (expired, or other account). */
    fun clearWindscribeSession(subId: String?) {
        val ids = _subscriptions.value.filter { it.isWindscribe }.map { it.id } +
            listOfNotNull(subId)
        ids.distinct().forEach { store.remove(windscribeSessionKey(it)) }
    }

    /** Saved Proton guest/account auth for [subId] (or the Proton sub). */
    fun storedProtonAuth(subId: String?): ProtonStoredAuth? {
        val id = accountSubId(subId, Subscription.KIND_PROTON) ?: return null
        val raw = store.getString(protonAuthKey(id)) ?: return null
        return ProtonStoredAuth.fromStoredJson(Ikev2Profile.openSecret(raw))
    }

    /** Drop the saved Proton auth (expired session). */
    fun clearProtonAuth(subId: String?) {
        val id = accountSubId(subId, Subscription.KIND_PROTON) ?: return
        store.remove(protonAuthKey(id))
        store.remove(amneziaAuthKey(id))
    }

    /** Direct <-> over-Aether for a whole account subscription
     *  (Windscribe buckets, Proton, VPN Gate, Amnezia Free). */

    fun setWindscribeOverAether(
        subscriptionId: String,
        overAether: Boolean,
        aetherProfileId: String? = null,
    ) {
        val target = _subscriptions.value.firstOrNull { it.id == subscriptionId }
        val accountIds = if (target?.isWindscribe == true) {
            _subscriptions.value
                .filter { it.isWindscribe && it.windscribeUsername == target.windscribeUsername }
                .map { it.id }.toSet()
        } else {
            setOf(subscriptionId)
        }
        _subscriptions.value = _subscriptions.value.map {
            if (it.id in accountIds) it.copy(
                windscribeOverAether = overAether,
                aetherProfileId = aetherProfileId ?: it.aetherProfileId,
            ) else it
        }
        persistSubscriptions()
        _profiles.value = _profiles.value.map { profile ->
            if (profile.subscriptionId !in accountIds) profile
            else dev.cluvex.zedsecure.domain.config.WindscribeMeta.parse(profile.note)
                ?.let { profile.copy(note = it.copy(overAether = overAether).encode()) }
                ?: dev.cluvex.zedsecure.domain.config.ProtonMeta.parse(profile.note)
                    ?.let { (host, _) ->
                        profile.copy(
                            note = dev.cluvex.zedsecure.domain.config.ProtonMeta.encode(host, overAether),
                        )
                    }
                ?: VpnGateMeta.parse(profile.note)
                    ?.let { meta ->
                        profile.copy(
                            note = VpnGateMeta.encode(meta.hostName, meta.ip, overAether),
                        )
                    }
                ?: AmneziaFreeMeta.parse(profile.note)
                    ?.let { meta ->
                        profile.copy(note = AmneziaFreeMeta.encode(meta.hostName, overAether))
                    }
                ?: profile
        }
        persistProfiles()
    }

    /** Direct <-> over-Aether for the VPN Gate subscription. */
    fun setVpnGateOverAether(
        subscriptionId: String,
        overAether: Boolean,
        aetherProfileId: String? = null,
    ) = setWindscribeOverAether(subscriptionId, overAether, aetherProfileId)

    /** Direct <-> over-Aether for the Amnezia Free subscription. */
    fun setAmneziaFreeOverAether(
        subscriptionId: String,
        overAether: Boolean,
        aetherProfileId: String? = null,
    ) = setWindscribeOverAether(subscriptionId, overAether, aetherProfileId)

    fun update(profile: VpnProfile) {
        _profiles.update { list -> list.map { if (it.id == profile.id) profile else it } }
        persistProfiles()
    }

    fun reorder(shownIdsInNewOrder: List<String>) {
        val current = _profiles.value
        val shownSet = shownIdsInNewOrder.toSet()
        val byId = current.associateBy { it.id }
        val newShown = shownIdsInNewOrder.mapNotNull { byId[it] }.iterator()
        _profiles.value = current.map { if (it.id in shownSet && newShown.hasNext()) newShown.next() else it }
        persistProfiles()
    }

    fun rename(id: String, newName: String) {
        profile(id)?.let { update(it.copy(name = newName)) }
    }

    fun remove(id: String) {
        _profiles.value = _profiles.value.filterNot { it.id == id }

        scrubChainMember(id)
        if (_activeId.value == id) setActive(_profiles.value.firstOrNull()?.id)
        persistProfiles()
    }

    private fun scrubChainMember(memberId: String) {
        val affected = _profiles.value.filter {
            it.proxyChainSettings()?.contains(memberId) == true
        }
        if (affected.isEmpty()) return
        val doomed = mutableSetOf<String>()
        _profiles.update { list ->
            list.mapNotNull { p ->
                val ids = p.proxyChainSettings() ?: return@mapNotNull p
                if (memberId !in ids) return@mapNotNull p
                val kept = ids.filterNot { it == memberId }
                if (kept.size < 2) {
                    doomed += p.id
                    null
                } else {
                    VpnProfile.fromProxyChain(
                        memberIds = kept,
                        id = p.id,
                        addedAt = p.addedAt,
                        name = p.name,
                    ).copy(
                        lastPingMs = p.lastPingMs,
                        countryCode = p.countryCode,
                        bytesDown = p.bytesDown,
                        bytesUp = p.bytesUp,
                        subscriptionId = p.subscriptionId,
                    )
                }
            }
        }
        if (_activeId.value in doomed) setActive(_profiles.value.firstOrNull()?.id)
    }

    fun removeAll(predicate: (VpnProfile) -> Boolean) {
        _profiles.value = _profiles.value.filterNot(predicate)
        if (!activeExists()) {
            setActive(_profiles.value.firstOrNull()?.id)
        }
        persistProfiles()
    }

    fun removeDuplicates(): Int {
        val list = _profiles.value
        val keys = list.map { ServerIdentity.of(it) ?: "id:${it.id}" }
        val active = _activeId.value
        val keeper = HashMap<String, Int>()
        list.forEachIndexed { index, profile ->
            if (profile.isLocked) return@forEachIndexed
            val held = keeper[keys[index]]
            if (held == null || (profile.id == active && list[held].id != active)) keeper[keys[index]] = index
        }
        val kept = list.filterIndexed { index, profile -> profile.isLocked || keeper[keys[index]] == index }
        val removed = list.size - kept.size
        if (removed > 0) {
            _profiles.value = kept
            if (!activeExists()) setActive(kept.firstOrNull()?.id)
            persistProfiles()
        }
        return removed
    }

    fun removeInvalid(): Int {
        val before = _profiles.value.size
        _profiles.value = _profiles.value.filter { keepAsValid(it) }
        val removed = before - _profiles.value.size
        if (removed > 0) {
            if (!activeExists()) {
                setActive(_profiles.value.firstOrNull()?.id)
            }
            persistProfiles()
        }
        return removed
    }

    fun invalidCount(): Int = _profiles.value.count { !keepAsValid(it) }

    private fun keepAsValid(profile: VpnProfile): Boolean {
        if (profile.isLocked || profile.isManagedTunnel || profile.isProxyChain) return true

        if (!profile.isCustom && !profile.isSingBoxConfig &&
            (profile.address.isBlank() || profile.address == "-" || profile.port <= 0)
        ) {
            return false
        }

        profile.lastPingMs?.let { if (it < 0) return false }
        return runCatching { profile.toXrayConfigJson() }.isSuccess
    }

    fun sortByTestResults() {
        _profiles.value = _profiles.value.sortedWith(
            compareBy(
                { it.isLocked },

                { it.lastPingMs?.takeIf { ms -> ms > 0 } ?: Int.MAX_VALUE },
            ),
        )
        persistProfiles()
    }

    fun exportAllPayloads(): String =
        _profiles.value.mapNotNull { it.rawPayload() }.joinToString("\n")

    data class RestoreResult(val subscriptions: Int, val servers: Int)

    fun restoreBackup(subscriptions: List<Subscription>, profiles: List<VpnProfile>, activeId: String?): RestoreResult {
        val subIds = _subscriptions.value.mapTo(HashSet()) { it.id }
        val subUrls = _subscriptions.value.mapNotNullTo(HashSet()) { it.url.trim().takeIf(String::isNotEmpty) }
        val presentFeeds = HashSet<String>()
        val addedSubs = ArrayList<Subscription>()
        subscriptions.forEach { sub ->
            val url = sub.url.trim()
            when {
                sub.id in subIds -> if (url.isNotEmpty()) presentFeeds += sub.id
                url.isNotEmpty() && url in subUrls -> presentFeeds += sub.id
                else -> {
                    addedSubs += sub
                    subIds += sub.id
                    if (url.isNotEmpty()) subUrls += url
                }
            }
        }
        val ids = _profiles.value.mapTo(HashSet()) { it.id }
        val payloads = _profiles.value.mapNotNullTo(HashSet()) { it.rawPayload() }
        val addedProfiles = ArrayList<VpnProfile>()
        profiles.forEach { p ->
            if (p.subscriptionId in presentFeeds || p.id in ids) return@forEach
            val payload = p.rawPayload()
            if (payload != null && !p.isLocked && payload in payloads) return@forEach
            addedProfiles += if (p.subscriptionId.isEmpty() || p.subscriptionId in subIds) p else p.copy(subscriptionId = "")
            ids += p.id
            if (payload != null) payloads += payload
        }
        if (addedSubs.isNotEmpty()) {
            _subscriptions.update { it + addedSubs }
            persistSubscriptions()
        }
        if (addedProfiles.isNotEmpty()) {
            _profiles.update { it + addedProfiles }
            persistProfiles()
        }
        if (activeId != null && !activeExists() && profile(activeId) != null) setActive(activeId)
        return RestoreResult(addedSubs.size, addedProfiles.size)
    }

    fun getExtra(key: String): String? = store.getString("extra:$key")

    fun putExtra(key: String, value: String?) = store.putString("extra:$key", value)

    fun dnsProfiles(): List<VpnProfile> = _profiles.value.filter {
        it.source is ProfileSource.DnsTunnel || it.source is ProfileSource.MasterDns
    }

    fun setResolvers(id: String, resolvers: List<String>): VpnProfile? {
        val profile = _profiles.value.firstOrNull { it.id == id } ?: return null
        val joined = resolvers.joinToString(",")
        val updated = when (val src = profile.source) {
            is ProfileSource.DnsTunnel -> profile.copy(source = ProfileSource.DnsTunnel(src.settings.copy(resolvers = joined)))
            is ProfileSource.MasterDns -> profile.copy(source = ProfileSource.MasterDns(src.settings.copy(resolvers = resolvers.joinToString("\n"))))
            else -> return null
        }
        update(updated)
        return updated
    }

    fun tunnelDomainOf(profile: VpnProfile): String = when (val src = profile.source) {
        is ProfileSource.DnsTunnel -> src.settings.domain
        is ProfileSource.MasterDns -> src.settings.domains.split(',', '\n').map { it.trim() }.firstOrNull { it.isNotEmpty() }.orEmpty()
        else -> ""
    }

    fun tunnelRecordTypeOf(profile: VpnProfile): String = when (val src = profile.source) {
        is ProfileSource.DnsTunnel -> src.settings.recordType.uppercase()
        else -> "TXT"
    }

    data class ArchiveImport(val added: Int, val duplicates: Int, val skipped: Int)

    fun importArchive(entries: List<ConfigArchive.Entry>): ArchiveImport {
        var added = 0
        var duplicates = 0
        var skipped = 0
        val wireguard = ArrayList<String>()
        val others = ArrayList<ConfigArchive.Entry>()
        entries.forEach { entry ->
            if (!entry.isOvpn && ConfigParser.looksLikeWireguardConf(entry.text)) {
                val name = ConfigParser.wireguardConfName(entry.text).ifBlank { entry.baseName }
                runCatching { ShareLink.build(ConfigParser.parseWireguardConf(entry.text, remark = name)) }
                    .onSuccess { wireguard += it }
                    .onFailure { skipped++ }
            } else {
                others += entry
            }
        }
        others.asReversed().forEach { entry ->
            val text = entry.text
            lastImportDuplicates = 0
            val outcome = runCatching {
                if (entry.isOvpn || OvpnConfig.looksLikeOvpn(text)) {
                    val info = OvpnConfig.inspect(text)
                    require(!info.needsCredentials || info.hasInlineCredentials) { "needs a username and password" }
                    addOvpn(text, name = entry.baseName.ifBlank { info.name }).getOrThrow()
                    1
                } else {
                    importText(text).getOrThrow()
                }
            }
            val dupes = lastImportDuplicates
            duplicates += dupes
            outcome.onSuccess { added += it }.onFailure { if (dupes == 0) skipped++ }
        }
        if (wireguard.isNotEmpty()) {
            lastImportDuplicates = 0
            importText(wireguard.joinToString("\n"))
                .onSuccess { added += it }
                .onFailure { skipped += wireguard.size }
            duplicates += lastImportDuplicates
        }
        return ArchiveImport(added, duplicates, skipped)
    }

    fun setActive(id: String?) {
        _activeId.value = id
        store.putString(KEY_ACTIVE, id)
    }

    fun addUsage(id: String, downDelta: Long, upDelta: Long, persist: Boolean) {
        if (downDelta <= 0 && upDelta <= 0 && !persist) return
        _profiles.update { list ->
            list.map {
                if (it.id == id) it.copy(bytesDown = it.bytesDown + downDelta, bytesUp = it.bytesUp + upDelta)
                else it
            }
        }
        if (persist) persistProfiles()
    }

    fun resetUsage(id: String) {
        profile(id)?.let { update(it.copy(bytesDown = 0, bytesUp = 0)) }
    }

    fun setPing(id: String, pingMs: Int?, countryCode: String? = null, persist: Boolean = true) {
        _profiles.update { list ->
            list.map {
                if (it.id == id) it.copy(lastPingMs = pingMs, countryCode = countryCode ?: it.countryCode)
                else it
            }
        }
        if (persist) persistProfiles()
    }

    fun flushProfiles() = persistProfiles()

    fun clearPings(ids: Collection<String>, persist: Boolean = true) {
        if (ids.isEmpty()) return
        val target = ids.toSet()
        _profiles.update { list ->
            list.map { if (it.id in target && it.lastPingMs != null) it.copy(lastPingMs = null) else it }
        }
        if (persist) persistProfiles()
    }

    suspend fun importPasted(text: String): Result<PastedImport> {
        subscriptionUrlIn(text)?.let { return importSubscriptionUrl(it, name = null) }
        val parsed = runCatching {
            lastImportDuplicates = 0
            val added = importText(text).getOrThrow()
            PastedImport(count = added, subscription = false, duplicates = lastImportDuplicates)
        }
        if (parsed.getOrNull()?.let { it.count > 0 || it.duplicates > 0 } == true) return parsed
        val url = soleUrlIn(text) ?: return parsed
        return importSubscriptionUrl(url, name = null, keepIfUnreachable = false)
    }

    suspend fun importSubscriptionUrl(
        url: String,
        name: String?,
        keepIfUnreachable: Boolean = true,
    ): Result<PastedImport> = runCatching {
        val existing = _subscriptions.value.firstOrNull { it.url.equals(url, ignoreCase = true) }
        val sub = existing ?: addSubscription(name = name?.trim().orEmpty(), url = url)
        val added = updateSubscription(sub.id).getOrElse { e ->
            val savedForLater = existing == null && keepIfUnreachable && e is SubscriptionUnreachableException
            if (existing == null && !savedForLater) removeSubscription(sub.id)
            throw SubscriptionNotFetchedException(
                name = _subscriptions.value.firstOrNull { it.id == sub.id }?.name ?: sub.name,
                savedForLater = savedForLater,
                cause = e,
            )
        }

        val finalName = _subscriptions.value.firstOrNull { it.id == sub.id }?.name ?: sub.name
        PastedImport(count = added, subscription = true, subscriptionName = finalName)
    }

    class SubscriptionUnreachableException(cause: Throwable) : Exception(cause.message, cause)

    class SubscriptionNotFetchedException(
        val name: String,
        val savedForLater: Boolean,
        cause: Throwable,
    ) : Exception(cause.message, cause)

    data class PastedImport(
        val count: Int,
        val subscription: Boolean,
        val subscriptionName: String = "",

        val duplicates: Int = 0,
    )

    fun addSubscription(name: String, url: String, userAgent: String? = null): Subscription {
        val sub = Subscription(
            id = newId(),
            name = name.ifBlank { url.take(40) },
            url = url.trim(),
            userAgent = userAgent?.trim()?.takeIf { it.isNotBlank() },
        )
        _subscriptions.value = _subscriptions.value + sub
        persistSubscriptions()
        return sub
    }

    fun addGroup(name: String): Subscription {
        val group = Subscription(id = newId(), name = name.trim().ifBlank { "Group" }, url = "")
        _subscriptions.value = _subscriptions.value + group
        persistSubscriptions()
        return group
    }

    fun moveToGroup(profileId: String, groupId: String) = moveToGroup(listOf(profileId), groupId)

    fun moveToGroup(profileIds: Collection<String>, groupId: String) {
        val ids = profileIds.toSet()
        if (ids.isEmpty()) return
        _profiles.value = _profiles.value.map {
            if (it.id in ids) it.copy(subscriptionId = groupId) else it
        }
        persistProfiles()
    }

    fun removeAll(ids: Collection<String>) {
        val doomed = ids.toSet()
        if (doomed.isEmpty()) return
        _profiles.value = _profiles.value.filterNot { it.id in doomed }
        doomed.forEach { scrubChainMember(it) }
        if (_activeId.value in doomed) setActive(_profiles.value.firstOrNull()?.id)
        persistProfiles()
    }

    fun renameSubscription(id: String, newName: String) {
        val trimmed = newName.trim()
        if (trimmed.isEmpty()) return
        _subscriptions.value = _subscriptions.value.map {
            if (it.id == id) it.copy(name = trimmed) else it
        }
        persistSubscriptions()
    }

    fun editSubscription(
        id: String,
        newName: String,
        userAgent: String?,
        newUrl: String? = null,
        preset: dev.cluvex.zedsecure.domain.config.SubscriptionPreset? = null,
    ) {
        val trimmedName = newName.trim()
        val trimmedUa = userAgent?.trim()?.takeIf { it.isNotBlank() }
        val trimmedUrl = newUrl?.trim()?.takeIf { it.isNotBlank() }
        _subscriptions.value = _subscriptions.value.map {
            if (it.id != id) it
            else it.copy(
                name = trimmedName.ifEmpty { it.name },
                url = trimmedUrl ?: it.url,
                userAgent = trimmedUa,
                preset = preset ?: it.preset,
            )
        }
        persistSubscriptions()
    }

    fun looksLikeSubscriptionUrl(text: String): Boolean = subscriptionUrlIn(text) != null

    private fun subscriptionUrlIn(text: String): String? {
        val t = text.withoutFormatChars().trim()
        if (t.isEmpty() || t.any { it.isWhitespace() }) return null
        return t.takeIf { it.startsWith("http://", true) || it.startsWith("https://", true) }
    }

    private fun soleUrlIn(text: String): String? =
        URL_IN_TEXT.findAll(text.withoutFormatChars())
            .map { it.value.trimEnd(*URL_TRAILING_PUNCTUATION) }
            .filter { it.length > "https://".length }
            .distinct()
            .singleOrNull()

    private fun String.withoutFormatChars(): String = filterNot { it.category == CharCategory.FORMAT }

    private fun reusedIdentities(
        fresh: List<VpnProfile>,
        previous: List<VpnProfile>,
        taken: MutableSet<String>,
    ): List<VpnProfile> {
        if (previous.isEmpty()) return fresh
        fun keys(p: VpnProfile) = listOf(
            p.rawPayload()?.let { "link:$it" },
            "ep:${p.name}|${p.address}|${p.port}",
            "name:${p.name}",
        )

        val byKey = HashMap<String, VpnProfile>()
        for (tier in 0..2) {
            previous.forEach { old ->
                val k = keys(old).getOrNull(tier) ?: return@forEach
                if (k !in byKey) byKey[k] = old
            }
        }
        return fresh.map { p ->
            val old = keys(p).asSequence()
                .filterNotNull()
                .mapNotNull { byKey[it] }
                .firstOrNull { it.id !in taken }
                ?: return@map p
            taken += old.id
            p.copy(
                id = old.id,
                addedAt = old.addedAt,
                lastPingMs = p.lastPingMs ?: old.lastPingMs,
                countryCode = p.countryCode ?: old.countryCode,
                bytesDown = old.bytesDown,
                bytesUp = old.bytesUp,
            )
        }
    }

    private fun commitStaged(subscriptionId: String, staging: String, previous: List<VpnProfile>) {
        _profiles.update { list ->
            val fresh = list.filter { it.subscriptionId == staging }.map { it.copy(subscriptionId = subscriptionId) }
            val placed = reusedIdentities(fresh, previous, mutableSetOf())
            val anchor = list.indexOfFirst { it.subscriptionId == subscriptionId }
            val rest = list.filterNot { it.subscriptionId == subscriptionId || it.subscriptionId == staging }
            val at = if (anchor < 0) {
                rest.size
            } else {
                list.subList(0, anchor).count { it.subscriptionId != staging }
            }
            rest.subList(0, at) + placed + rest.subList(at, rest.size)
        }
        persistProfiles()
    }

    private fun reuseIdentities(subscriptionId: String, previous: List<VpnProfile>) {
        if (previous.isEmpty()) return
        val previousIds = previous.mapTo(HashSet()) { it.id }
        _profiles.update { list ->
            val fresh = list.filter { it.subscriptionId == subscriptionId && it.id !in previousIds }
            if (fresh.isEmpty()) return@update list
            val taken = list.mapNotNullTo(HashSet()) { p -> p.id.takeIf { it in previousIds } }
            val swapped = fresh.zip(reusedIdentities(fresh, previous, taken)).associate { (a, b) -> a.id to b }
            list.map { swapped[it.id] ?: it }
        }
        persistProfiles()
    }

    fun removeSubscription(id: String, alsoRemoveServers: Boolean = true) {
        val removed = _subscriptions.value.firstOrNull { it.id == id }
        _subscriptions.value = _subscriptions.value.filterNot { it.id == id }
        persistSubscriptions()
        // The saved account session belongs to the account: drop it
        // only when no Windscribe bucket of that user remains.
        val sessionStillNeeded = removed?.isWindscribe == true &&
            _subscriptions.value.any {
                it.isWindscribe && it.windscribeUsername == removed.windscribeUsername
            }
        if (!sessionStillNeeded) store.remove(windscribeSessionKey(id))
        store.remove(protonAuthKey(id))
        store.remove(gephSecretKey(id))
        store.remove(firefoxAuthKey(id))
        store.remove(amneziaAuthKey(id))
        if (alsoRemoveServers) removeAll { it.subscriptionId == id }
    }

    fun moveSubscription(fromId: String, toId: String) {
        val list = _subscriptions.value.toMutableList()
        val from = list.indexOfFirst { it.id == fromId }
        val to = list.indexOfFirst { it.id == toId }
        if (from < 0 || to < 0 || from == to) return
        list.add(to, list.removeAt(from))
        _subscriptions.value = list
        persistSubscriptions()
    }

    fun setSubscriptionEnabled(id: String, enabled: Boolean) {
        _subscriptions.value = _subscriptions.value.map {
            if (it.id == id) it.copy(enabled = enabled) else it
        }
        persistSubscriptions()
    }

    /**
     * Refresh a Windscribe/Proton account subscription in place: the
     * saved session re-fetches every server the account may use and
     * the configs are replaced under the same subscription, keeping
     * the Direct/Over-Aether mode and Aether carrier as they are at
     * install time. No login happens while the session is valid; an
     * expired Windscribe session or Proton sign-in is dropped and
     * reported as a failure (the account sheet then asks for login),
     * while an expired Proton guest is replaced by a fresh guest,
     * which needs no credentials. This is what the refresh button on
     * an account card runs — account subscriptions have no fetchable
     * URL (`windscribe://…` / `proton://account` are placeholders).
     */
    private suspend fun refreshAccountSubscription(sub: Subscription): Result<Int> =
        withContext(Dispatchers.IO) {
            try {
                val count = if (sub.isWhiteDns) {
                    // Panel link account: refresh is a re-fetch of the link.
                    installWhiteDnsSubscription(sub.url, existingSubId = sub.id)
                        .getOrThrow().serverCount
                } else if (sub.isRakhsh) {
                    reinstallRakhshSubscription(sub.id)
                } else if (sub.isLantern) {
                    installLanternSubscription().serverCount
                } else if (sub.isVpnGate) {
                    refreshVpnGateSubscription(sub)
                } else if (sub.isAmneziaFree) {
                    // Like upstream, a still-valid issued config is
                    // not re-issued on every refresh: only an expired
                    // (or unknown-expiry) one goes back to the
                    // gateway, which may ask for a captcha the sheet
                    // then has to solve.
                    val expiresAt = sub.expireAt
                    val hasProfile = _profiles.value.any { it.subscriptionId == sub.id }
                    if (hasProfile && expiresAt != null &&
                        expiresAt - currentTimeMillis() > 3_600_000L
                    ) {
                        sub.serverCount.coerceAtLeast(1)
                    } else {
                        when (val outcome = installAmneziaFreeSubscription(existingSubId = sub.id)) {
                            is AmneziaInstallOutcome.Installed -> 1
                            is AmneziaInstallOutcome.Captcha -> throw AmneziaCaptchaRequiredException(
                                outcome.captcha, outcome.pending,
                            )
                        }
                    }
                } else if (sub.isGeph) {
                    // No server list to re-fetch: the core fetches
                    // exits itself. Refresh just proves the sealed
                    // secret is still there and reinstalls the pin.
                    val profile = _profiles.value.firstOrNull { it.subscriptionId == sub.id }
                    val settings = profile?.gephSettings() ?: GephProfile()
                    installGephSubscription(settings, existingSubId = sub.id).serverCount
                } else if (sub.isFirefox) {
                    refreshFirefoxSubscription(sub.id).serverCount
                } else if (sub.isWindscribe) {
                    val stored = storedWindscribeSession(sub.id)
                        ?: throw IllegalStateException("windscribe subscription: sign in to refresh")
                    val api = WindscribeApi()
                    try {
                        val session = api.refreshSession(stored)
                        val catalog = api.fetchCatalog(session)
                        val entries = api.provisionAll(session, catalog)
                        // Re-read: the mode may have changed while fetching.
                        val current = _subscriptions.value.firstOrNull { it.id == sub.id } ?: sub
                        installWindscribeSubscription(
                            username = session.username,
                            premium = session.premium,
                            overAether = current.windscribeOverAether,
                            entries = entries,
                            trafficUsedBytes = session.trafficUsedBytes,
                            trafficMaxBytes = session.trafficMaxBytes,
                            existingSubId = sub.id,
                            session = session,
                            aetherProfileId = current.aetherProfileId,
                        )
                        _subscriptions.value
                            .filter { it.isWindscribe && it.windscribeUsername == session.username }
                            .sumOf { it.serverCount }
                    } catch (e: WindscribeException) {
                        // Only a dead session is dropped; a network
                        // failure keeps it for the next refresh.
                        if (e.error == WindscribeError.AUTH) clearWindscribeSession(sub.id)
                        throw e
                    }
                } else {
                    val stored = storedProtonAuth(sub.id)
                        ?: throw IllegalStateException("proton subscription: sign in to refresh")
                    val api = ProtonApi()
                    var auth: ProtonStoredAuth? = stored
                    val result = try {
                        if (stored.guest) {
                            api.fetchGuest(stored.uid, stored.token)
                        } else {
                            api.fetchServers(stored.cookies, stored.userAgent)
                        }
                    } catch (e: ProtonException) {
                        if (e.error == ProtonError.EXPIRED || e.error == ProtonError.NOT_SIGNED_IN) {
                            clearProtonAuth(sub.id)
                        }
                        if (stored.guest && e.error == ProtonError.EXPIRED) {
                            // Fresh guest on a clean instance: the old
                            // one still holds the dead uid/token.
                            val freshApi = ProtonApi()
                            val fresh = freshApi.createGuest()
                            auth = freshApi.currentGuestAuth
                            fresh
                        } else {
                            throw e
                        }
                    }
                    val current = _subscriptions.value.firstOrNull { it.id == sub.id } ?: sub
                    installProtonSubscription(
                        entries = result.entries,
                        premium = result.premium,
                        overAether = current.windscribeOverAether,
                        existingSubId = sub.id,
                        auth = auth,
                        aetherProfileId = current.aetherProfileId,
                    ).serverCount
                }
                Result.success(count)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                Result.failure(e)
            }
        }

    suspend fun updateSubscription(id: String): Result<Int> {
        val known = _subscriptions.value.firstOrNull { it.id == id }
        if (known != null && known.isAccount) {
            return refreshAccountSubscription(known)
        }
        return withContext(Dispatchers.IO) {
        runCatching {
            val sub = _subscriptions.value.firstOrNull { it.id == id }
                ?: throw IllegalArgumentException("unknown subscription")

            if (sub.url.isBlank()) return@runCatching 0
            val primaryUa = resolveUa(sub.userAgent)
            val response = runCatching { fetch(sub.url, primaryUa) }
                .getOrElse { throw SubscriptionUnreachableException(it) }
            val body = response.body
            var meta = SubscriptionHeaders.parse(response.headers)

            val previous = _profiles.value.filter { it.subscriptionId == id }

            val previousActive = _activeId.value

            val staging = STAGING + id
            val first = importText(body, subscriptionId = staging)
            var added = first.getOrElse { 0 }
            var answeredUa = primaryUa
            if (added == 0) {
                val fallbackUas = (
                    listOf(if (primaryUa.startsWith(V2RAYNG_UA_PREFIX)) ALT_UA else DEFAULT_UA) + SING_BOX_UAS
                ).filter { it != primaryUa }
                val seenBodies = mutableSetOf(body)
                for (fallbackUa in fallbackUas) {
                    val retry = runCatching { fetch(sub.url, fallbackUa) }.getOrNull() ?: continue
                    if (!seenBodies.add(retry.body)) continue
                    added = importText(retry.body, subscriptionId = staging).getOrElse { 0 }
                    if (added > 0) {
                        answeredUa = fallbackUa
                        if (!SubscriptionHeaders.parse(retry.headers).isEmpty) {
                            meta = SubscriptionHeaders.parse(retry.headers)
                        }
                        break
                    }
                }
            }

            if (added == 0) {
                _profiles.update { list -> list.filterNot { it.subscriptionId == staging } }
                persistProfiles()
                throw first.exceptionOrNull() ?: IllegalArgumentException("no supported configs found")
            }

            if (answeredUa.startsWith(V2RAYNG_UA_PREFIX)) {
                added += runCatching { addMissingProtocols(id, staging, sub.url) }.getOrDefault(0)
            }

            commitStaged(id, staging, previous)

            previous.firstOrNull { it.id == previousActive && SingBoxOnlyServers.isPlaceholder(it) }?.let { old ->
                _profiles.value
                    .firstOrNull { it.subscriptionId == id && it.name == old.name && SingBoxOnlyServers.isPlaceholder(it) }
                    ?.let { setActive(it.id) }
            }

            added += replaceSingBoxPlaceholders(id, sub.url)
            reuseIdentities(id, previous)
            val activeNow = _activeId.value
            when {
                previousActive == null -> Unit
                profile(previousActive) != null -> if (activeNow != previousActive) setActive(previousActive)
                activeNow != null && activeNow != previousActive && profile(activeNow) != null -> Unit
                else -> {
                    val name = previous.firstOrNull { it.id == previousActive }?.name
                    val fresh = _profiles.value.filter { it.subscriptionId == id }
                    setActive((fresh.firstOrNull { it.name == name } ?: fresh.firstOrNull() ?: _profiles.value.firstOrNull())?.id)
                }
            }
            _subscriptions.value = _subscriptions.value.map {
                if (it.id == id) {
                    it.withMeta(meta).copy(lastUpdated = currentTimeMillis(), serverCount = added)
                } else {
                    it
                }
            }
            persistSubscriptions()
            added
        }
        }
    }

    private fun addMissingProtocols(subscriptionId: String, staging: String, url: String): Int {
        val staged = _profiles.value.filter { it.subscriptionId == staging }
        if (staged.isEmpty() || staged.any { SingBoxOnlyServers.isPlaceholder(it) }) return 0
        val families = staged.mapNotNullTo(HashSet()) { SingBoxOnlyServers.familyOf(it) }
        if (families.isEmpty()) return 0
        val body = fetchSingBox(url, quick = true) ?: return 0
        val extra = STAGING + EXTRA + subscriptionId
        val savedDuplicates = lastImportDuplicates
        return try {
            if (importText(body, subscriptionId = extra).getOrElse { 0 } <= 0) return 0
            val endpoints = staged.mapTo(HashSet()) { "${it.address.lowercase()}:${it.port}" }
            val keep = _profiles.value.filter { candidate ->
                candidate.subscriptionId == extra &&
                    !SingBoxOnlyServers.isPlaceholder(candidate) &&
                    SingBoxOnlyServers.familyOf(candidate)?.let { it !in families } == true &&
                    "${candidate.address.lowercase()}:${candidate.port}" !in endpoints
            }.mapTo(HashSet()) { it.id }
            if (keep.isEmpty()) return 0
            _profiles.update { list ->
                list.mapNotNull { profile ->
                    when {
                        profile.subscriptionId != extra -> profile
                        profile.id in keep -> profile.copy(subscriptionId = staging)
                        else -> null
                    }
                }
            }
            keep.size
        } finally {
            lastImportDuplicates = savedDuplicates
            _profiles.update { list -> list.filterNot { it.subscriptionId == extra } }
            persistProfiles()
        }
    }

    private fun replaceSingBoxPlaceholders(subscriptionId: String, url: String): Int {
        val imported = _profiles.value.filter { it.subscriptionId == subscriptionId }
        val placeholders = imported.filter { SingBoxOnlyServers.isPlaceholder(it) }
        if (placeholders.isEmpty()) return 0
        val body = fetchSingBox(url) ?: return 0
        if (SingBoxJson.shapeOf(body) == SingBoxJson.Shape.None) return 0
        val missing = SingBoxOnlyServers.missing(imported, SingBoxJson.servers(body))
        if (missing.isEmpty()) return 0
        val now = currentTimeMillis()
        val fresh = missing.map {
            VpnProfile.fromSingBox(server = it, id = newId(), addedAt = now, subscriptionId = subscriptionId)
        }
        val activeIndex = placeholders.indexOfFirst { it.id == _activeId.value }
        _profiles.value = SingBoxOnlyServers.splice(_profiles.value, placeholders, fresh)
        persistProfiles()
        if (activeIndex >= 0) {
            setActive(fresh.getOrNull(activeIndex)?.takeIf { fresh.size == placeholders.size }?.id ?: fresh.first().id)
        }
        return fresh.size - placeholders.size
    }

    private fun Subscription.withMeta(meta: SubscriptionMeta): Subscription {
        val unnamed = name.isBlank() || name == url.take(40)
        return copy(
            name = if (unnamed && meta.title != null) meta.title else name,
            upload = meta.upload,
            download = meta.download,
            total = meta.total,
            expireAt = meta.expireAt,
            title = meta.title,
            updateIntervalHours = meta.updateIntervalHours,
            supportUrl = meta.supportUrl,
            webPageUrl = meta.webPageUrl,
        )
    }

    fun dueSubscriptions(globalIntervalHours: Int, nowMs: Long = currentTimeMillis()): List<Subscription> =
        // Account subscriptions refresh on demand (card button /
        // update-all), not in the background: re-fetching registers
        // fresh WireGuard keys / a Proton certificate each time.
        _subscriptions.value.filter {
            !it.isAccount &&
                SubscriptionSchedule.isDue(it, globalIntervalHours, nowMs)
        }

    suspend fun updateDueSubscriptions(globalIntervalHours: Int): Int {
        var ok = 0
        dueSubscriptions(globalIntervalHours).forEach { sub ->
            if (updateSubscription(sub.id).isSuccess) ok++
        }
        return ok
    }

    suspend fun updateAllSubscriptions(): Int {
        var total = 0
        // Windscribe buckets refresh as one account: one fetch
        // reinstalls every protocol sub, so dedupe by username.
        val seenWindscribe = mutableSetOf<String>()
        _subscriptions.value.filter { it.enabled }.forEach { sub ->
            if (sub.isWindscribe && !seenWindscribe.add(sub.windscribeUsername)) {
                return@forEach
            }
            updateSubscription(sub.id).onSuccess { total += it }
        }
        return total
    }

    private fun fetch(url: String, userAgent: String? = null, quick: Boolean = false): HttpTextResponse {
        val ua = resolveUa(userAgent)
        val connectMs = if (quick) 8_000 else 15_000
        val readMs = if (quick) 12_000 else 20_000
        val tunnelPort = dev.cluvex.zedsecure.core.VpnManager.activeSocksPort?.takeIf {
            it > 0 && dev.cluvex.zedsecure.core.VpnManager.status.value.state ==
                dev.cluvex.zedsecure.domain.model.ConnectionState.Connected
        }
        if (tunnelPort != null) {
            runCatching {
                return httpGetResponse(url, userAgent = ua, socksPort = tunnelPort, connectTimeoutMs = connectMs, readTimeoutMs = readMs)
            }
        }
        return httpGetResponse(url, userAgent = ua, connectTimeoutMs = connectMs, readTimeoutMs = readMs)
    }

    private fun fetchSingBox(url: String, quick: Boolean = false): String? {
        var firstAnswer: String? = null
        for (ua in SING_BOX_UAS) {
            val body = runCatching { fetch(url, ua, quick).body }.getOrNull() ?: break
            if (SingBoxJson.shapeOf(body) != SingBoxJson.Shape.None) return body
            if (firstAnswer == null) firstAnswer = body
        }
        return firstAnswer
    }

    private fun resolveUa(userAgent: String?): String =
        userAgent?.trim()?.takeIf { it.isNotBlank() }
            ?.let { if (it == LEGACY_SING_BOX_UA) SING_BOX_UA else it }
            ?: DEFAULT_UA

    fun createLockedZsx(request: ZsxSealRequest): ByteArray = ZsxCrypto.seal(request)

    fun lockedRequests(chosen: List<VpnProfile>, form: ZsxSealRequest, combine: Boolean): List<Pair<ZsxSealRequest, String>> {
        val members = if (combine) autoMembersOf(chosen) else emptyList()
        val group = if (members.size > 1) {
            runCatching { XrayJsonBuilder.buildAutoSelect(members, AutoSelectTuning()).json }.getOrNull()
        } else {
            null
        }
        if (group != null) {
            val name = form.nameEn.ifBlank { chosen.first().name }
            return listOf(form.copy(configPayload = group, nameEn = name, nameFa = name) to name)
        }
        return chosen.mapIndexedNotNull { index, profile ->
            val payload = profile.rawPayload() ?: return@mapIndexedNotNull null
            val base = form.nameEn.ifBlank { profile.name }
            val name = if (chosen.size > 1) "$base ${index + 1}" else base
            val fileName = if (chosen.size > 1) "${index + 1}_$base" else base
            form.copy(configPayload = payload, nameEn = name, nameFa = name) to fileName
        }
    }

    fun peekLocked(bytes: ByteArray): ZsxMetadata = ZsxCrypto.peek(bytes)

    fun importLocked(bytes: ByteArray, password: String?): Result<VpnProfile> = runCatching {
        val meta = ZsxCrypto.peek(bytes)
        if (meta.isExpired) throw ZsxExpiredException()
        val payload = ZsxCrypto.open(bytes, password)
        val resealed = ZsxCrypto.seal(
            ZsxSealRequest(
                configPayload = payload,
                nameEn = meta.nameEn,
                nameFa = meta.nameFa,
                note = meta.note,
                expiresAt = meta.expiresAt,
                password = null,
            ),
        )
        val name = meta.nameEn.ifBlank { meta.nameFa }.ifBlank { "Locked config" }
        val profile = VpnProfile(
            id = newId(),
            name = name,
            protocol = "LOCKED",
            address = "•••",
            port = 0,
            transportLabel = "Locked · .zsx",
            source = ProfileSource.Sealed(Base64.encode(resealed)),
            addedAt = currentTimeMillis(),
            isLocked = true,
            note = meta.note.takeIf { it.isNotBlank() },
        )
        when (VpnProfile.sourceOfPayload(payload) ?: throw ConfigParseException("This locked config holds a format ZedSecure cannot run")) {
            is ProfileSource.Link, is ProfileSource.RawJson, is ProfileSource.SingBox -> profile.toXrayConfigJson()
            else -> Unit
        }
        _profiles.value = _profiles.value + profile
        persistProfiles()
        if (_activeId.value == null) setActive(profile.id)
        profile
    }

    private fun persistProfiles() {
        profileWrites.trySend(_profiles.value)
    }

    private fun persistSubscriptions() {
        subscriptionWrites.trySend(_subscriptions.value)
    }

    private fun loadProfiles(): List<VpnProfile> {
        val raw = store.getString(KEY_PROFILES) ?: return emptyList()
        val loaded = runCatching { json.decodeFromString<List<VpnProfile>>(raw) }.getOrElse { salvage(raw, it) }
            .filterNot { it.subscriptionId.startsWith(STAGING) }
        return relabelCrossChains(moveWarpToAether(repairOpenVpnType(loaded)))
    }

    private fun moveWarpToAether(profiles: List<VpnProfile>): List<VpnProfile> {
        var changed = false
        val moved = profiles.map { profile ->
            val link = (profile.source as? ProfileSource.Link)?.link ?: return@map profile
            val server = runCatching { ConfigParser.parse(link) }.getOrNull()?.takeIf { it.isWarp } ?: return@map profile
            changed = true
            VpnProfile.fromAether(
                dev.cluvex.zedsecure.domain.config.AetherWarp.fromServer(server),
                profile.id,
                profile.addedAt,
                profile.name,
                profile.subscriptionId,
            ).copy(isLocked = profile.isLocked, note = profile.note, bytesDown = profile.bytesDown, bytesUp = profile.bytesUp)
        }
        if (changed) {
            store.putString(KEY_PROFILES, json.encodeToString(moved))
            LogBus.append("I/Servers old WARP servers now run on the Aether core")
        }
        return moved
    }

    private fun relabelCrossChains(profiles: List<VpnProfile>): List<VpnProfile> {
        val names = profiles.associate { it.id to it.name }
        return profiles.map { profile ->
            val (innerId, outerId) = profile.crossChainSettings() ?: return@map profile
            profile.copy(transportLabel = VpnProfile.crossChainLabel(names[innerId].orEmpty(), names[outerId].orEmpty()))
        }
    }

    private fun salvage(raw: String, problem: Throwable): List<VpnProfile> {
        store.putString(KEY_PROFILES_UNREAD, raw)
        val entries = runCatching { json.parseToJsonElement(raw) as? JsonArray }.getOrNull().orEmpty()
        val kept = entries.mapNotNull { runCatching { json.decodeFromJsonElement(VpnProfile.serializer(), it) }.getOrNull() }
        LogBus.append("E/Servers ${entries.size - kept.size} of ${entries.size} saved servers could not be read: ${problem.message?.lineSequence()?.firstOrNull()}")
        return kept
    }

    private fun repairOpenVpnType(profiles: List<VpnProfile>): List<VpnProfile> {
        var changed = false
        val repaired = profiles.map { profile ->
            val json = when (val source = profile.source) {
                is ProfileSource.SingBox -> source.json
                is ProfileSource.SingBoxConfig -> source.json
                else -> return@map profile
            }
            if (!json.contains("\"openvpn\"")) return@map profile
            val fixed = SingBoxJson.retypeOpenVpn(json) ?: return@map profile
            changed = true
            when (profile.source) {
                is ProfileSource.SingBox -> profile.copy(source = ProfileSource.SingBox(fixed))
                else -> profile.copy(source = ProfileSource.SingBoxConfig(fixed))
            }
        }
        if (changed) {
            store.putString(KEY_PROFILES, json.encodeToString(repaired))
        }
        return repaired
    }

    private fun loadSubscriptions(): List<Subscription> {
        val raw = store.getString(KEY_SUBS) ?: return emptyList()
        return runCatching { json.decodeFromString<List<Subscription>>(raw) }.getOrDefault(emptyList())
    }

    companion object {
        private const val PREFS = "zed_configs"
        private const val KEY_PROFILES = "profiles"
        private const val KEY_PROFILES_UNREAD = "profiles_unread"
        private const val KEY_SUBS = "subscriptions"
        private const val KEY_ACTIVE = "active_id"
        private const val KEY_AUTO_PICK = "auto_pick:"
        private const val KEY_AMNEZIA_GATEWAY_PEM = "amnezia_gateway_pem"
        private const val KEY_AMNEZIA_INSTALLATION_UUID = "amnezia_installation_uuid"
        private const val STAGING = "staging:"

        private const val EXTRA = "extra:"

        val DEFAULT_UA = "v2rayNG/${AppInfo.versionName}"

        val ALT_UA = "ZedSecure/${AppInfo.versionName}"

        const val SING_BOX_UA = "SFA (sing-box 1.14.4; language en_US)"

        const val SING_BOX_UA_VERSIONED = "SFA/1.14.4 (612; sing-box 1.14.4; language en_US)"

        const val LEGACY_SING_BOX_UA = "SFA/1.14.4 (sing-box 1.14.4)"

        val SING_BOX_UAS = listOf(SING_BOX_UA, SING_BOX_UA_VERSIONED)

        const val V2RAYNG_UA_PREFIX = "v2rayNG/"

        private val URL_IN_TEXT = Regex("""https?://[^\s<>"'«»]+""", RegexOption.IGNORE_CASE)

        private val URL_TRAILING_PUNCTUATION = charArrayOf('.', ',', ';', ':', '!', '?', ')', ']', '}', '،', '؛')
    }
}

/**
 * Note meta for a Rakhsh route profile: the first line is
 * `rakhsh|v1|<carrier>|<address>`, everything after it is the full
 * mosi VPN entry TOML the profile was installed from. The TOML holds
 * the tunnel token/secret, so it lives only in the profile note (the
 * shareable payload stays the harmless `rakhsh://<carrier>` link).
 */
object RakhshMeta {
    data class Parsed(val route: RakhshToml.Route, val toml: String)

    fun encode(route: RakhshToml.Route, toml: String): String =
        "rakhsh|v1|${route.carrier}|${route.address}\n${toml.trim()}"

    fun parse(note: String?): Parsed? {
        val text = note?.trim() ?: return null
        val nl = text.indexOf('\n')
        if (nl <= 0) return null
        val parts = text.substring(0, nl).trim().split('|')
        if (parts.size != 4 || parts[0] != "rakhsh" || parts[1] != "v1") return null
        val carrier = parts[2].trim()
        val address = parts[3].trim()
        if (carrier.isEmpty() || address.isEmpty()) return null
        val toml = text.substring(nl + 1).trim()
        if (toml.isEmpty()) return null
        return Parsed(RakhshToml.Route(carrier, address), toml)
    }
}

/**
 * Defensive, line-oriented handling of the mosi VPN (Rakhsh) entry
 * TOML, modelled on that app's Routes/ConfigCheck: the generator's
 * TOML subset is parsed without a TOML library, rewrites touch only
 * the lines they must, and everything else (token, secrets, routing)
 * is carried through byte-for-byte.
 *
 * A route is a link: the top-level `carrier` + `tunnel_connect` is
 * the primary, `backup_connect` adds addresses on the same carrier,
 * and every `[[link]]` adds another carrier (wss / quicv2 / kcp /
 * tcp in the usual four-route config). [promote] pins one route as
 * primary for a run while keeping the rest as failover links.
 */
object RakhshToml {

    data class Route(val carrier: String, val address: String) {
        val key: String get() = "$carrier|$address"

        val host: String
            get() = address.substringBeforeLast(':').trim('[', ']').ifBlank { address }

        val port: Int
            get() = address.substringAfterLast(':').toIntOrNull()
                ?.takeIf { it in 1..65535 } ?: 0
    }

    const val REQUIRED_LISTEN = "127.0.0.1:1080"
    private const val MAX_CONFIG_BYTES = 256 * 1024
    private val ALLOWED_CARRIERS = setOf("tcp", "tls", "ws", "wss", "kcp", "udp")
    private val FORBIDDEN_SECTIONS = setOf("forward", "openvpn", "dns")
    private val FORBIDDEN_TOP_KEYS = setOf(
        "tunnel_listen", "control_socket", "listen", "socks_listen",
        "http_listen", "metrics_listen", "admin_listen",
    )
    private val OVERRIDE_KEYS = listOf(
        "sni", "ws_path", "ws_credential", "decoy", "edge_ip",
        "tls_fingerprint", "quic_mask", "quic_version", "reliability",
    )

    private fun carrierAllowed(carrier: String): Boolean =
        carrier.lowercase() in ALLOWED_CARRIERS || carrier.lowercase().startsWith("quic")

    /** All routes in config preference order; empty if none parse. */
    fun parseRoutes(text: String): List<Route> {
        val doc = Doc.parse(text)
        val routes = mutableListOf<Route>()
        val carrier = doc.top["carrier"]?.value
        val primary = doc.top["tunnel_connect"]?.value ?: doc.top["connect"]?.value
        if (!carrier.isNullOrBlank() && !primary.isNullOrBlank()) {
            routes += Route(carrier, primary)
            for (addr in doc.backupConnect) routes += Route(carrier, addr)
        }
        for (link in doc.links) {
            val c = link.values["carrier"]?.value
            val a = link.values["addr"]?.value
            if (!c.isNullOrBlank() && !a.isNullOrBlank()) routes += Route(c, a)
        }
        return routes.distinctBy { it.key }.take(16)
    }

    /**
     * First problem with a pasted entry config, or null when it is the
     * one shape the phone may run: entry role, secrets present, crypto
     * on, exactly one loopback mixed inbound, routing ending in the
     * tunnel, and nothing else that can listen or leak direct.
     */
    fun validate(text: String): String? {
        if (text.isBlank()) return "rakhsh config: the config is empty"
        if (text.encodeToByteArray().size > MAX_CONFIG_BYTES) {
            return "rakhsh config: larger than ${MAX_CONFIG_BYTES / 1024} KB"
        }
        if (text.contains('\u0000')) return "rakhsh config: contains NUL bytes"
        val doc = Doc.parse(text)
        val top = doc.top.mapValues { it.value.value }
        for (section in doc.sections) {
            if (section in FORBIDDEN_SECTIONS || section.startsWith("forward") ||
                section.startsWith("openvpn")
            ) {
                return "rakhsh config: section [$section] is not allowed in a phone entry config"
            }
        }
        if (top["role"] != "entry") {
            return "rakhsh config: role must be \"entry\" (paste the phone entry config)"
        }
        for (secret in listOf("token", "static_secret", "peer_public")) {
            if (top[secret].isNullOrBlank()) return "rakhsh config: $secret is missing"
        }
        if (top["tunnel_connect"].isNullOrBlank() && top["connect"].isNullOrBlank()) {
            return "rakhsh config: tunnel_connect is missing"
        }
        val carrier = top["carrier"]
        if (carrier.isNullOrBlank()) return "rakhsh config: carrier is missing"
        if (!carrierAllowed(carrier)) {
            return "rakhsh config: carrier \"$carrier\" is not supported on Android"
        }
        for (link in doc.links) {
            val linkCarrier = link.values["carrier"]?.value
            if (linkCarrier.isNullOrBlank() || link.values["addr"]?.value.isNullOrBlank()) {
                return "rakhsh config: every [[link]] needs a carrier and an addr"
            }
            if (!carrierAllowed(linkCarrier)) {
                return "rakhsh config: link carrier \"$linkCarrier\" is not supported on Android"
            }
            for (key in FORBIDDEN_TOP_KEYS) {
                if (link.values.containsKey(key)) {
                    return "rakhsh config: [[link]] $key is not allowed in a phone entry config"
                }
            }
        }
        val encryption = top["encryption"]
        if (encryption != null && encryption.lowercase() != "full") {
            return "rakhsh config: encryption must be \"full\""
        }
        if (top["link_encrypt"]?.lowercase() == "false") {
            return "rakhsh config: link_encrypt = false is not allowed"
        }
        for (key in FORBIDDEN_TOP_KEYS) {
            if (top.containsKey(key)) {
                return "rakhsh config: $key is not allowed in a phone entry config"
            }
        }
        if (top["accept_sync"]?.lowercase() == "true") {
            return "rakhsh config: accept_sync lets the exit open ports on this phone"
        }
        if (top["access_log"]?.lowercase() == "true") {
            return "rakhsh config: access_log records destinations and is not allowed"
        }
        if (doc.inbounds.size != 1) {
            return "rakhsh config: exactly one [[inbound]] is required (found ${doc.inbounds.size})"
        }
        val inbound = doc.inbounds[0]
        val type = inbound["type"]?.lowercase()
        if (type != "mixed" && type != "socks" && type != "socks5") {
            return "rakhsh config: inbound type must be \"mixed\""
        }
        if (inbound["listen"] != REQUIRED_LISTEN) {
            return "rakhsh config: inbound listen must be $REQUIRED_LISTEN"
        }
        if (!inbound["username"].isNullOrBlank() || !inbound["password"].isNullOrBlank()) {
            return "rakhsh config: inbound username/password is not supported"
        }
        if (top["route.final"]?.lowercase() != "tunnel") {
            return "rakhsh config: route.final must be \"tunnel\" so traffic cannot leak direct"
        }
        val hasTunnelOutbound = doc.outbounds.any {
            it["type"]?.lowercase() == "tunnel" && it["tag"]?.lowercase() == "tunnel"
        }
        if (!hasTunnelOutbound) {
            return "rakhsh config: needs an [[outbound]] with tag \"tunnel\" and type \"tunnel\""
        }
        for (rule in doc.rules) {
            val outbound = rule["outbound"]?.lowercase()
            if (outbound != "tunnel" && outbound != "block") {
                return "rakhsh config: route rules may only use the \"tunnel\" or \"block\" outbound"
            }
        }
        return null
    }

    /**
     * [text] rewritten so [route] is the primary link; every other
     * route stays as a `[[link]]` failover in preference order.
     * Unchanged when the route is already primary or no longer exists.
     */
    fun promote(text: String, route: Route): String {
        val routes = parseRoutes(text)
        val selected = routes.firstOrNull { it.key == route.key } ?: return text
        val primaryRoute = routes.first()
        if (selected.key == primaryRoute.key) return text
        val doc = Doc.parse(text)
        if (selected.carrier == primaryRoute.carrier &&
            selected.address in doc.backupConnect
        ) {
            // Same carrier: swap the primary address with the chosen
            // backup address inside backup_connect, nothing else moves.
            val backups = doc.backupConnect.toMutableList()
            val idx = backups.indexOf(selected.address)
            if (idx < 0) return text
            backups[idx] = primaryRoute.address
            var out = doc.replaceTopValue("tunnel_connect", selected.address)
                ?: doc.replaceTopValue("connect", selected.address)
                ?: return text
            out = Doc.parse(out).replaceBackupConnect(backups) ?: return text
            return out
        }
        val selectedLink = doc.links.firstOrNull {
            it.values["carrier"]?.value == selected.carrier &&
                it.values["addr"]?.value == selected.address
        } ?: return text
        var out = doc.replaceTopValue("carrier", selected.carrier) ?: return text
        out = Doc.parse(out).replaceTopValue("tunnel_connect", selected.address)
            ?: Doc.parse(out).replaceTopValue("connect", selected.address)
            ?: return text
        out = Doc.parse(out).removeBackupConnect()
        // The selected link's overrides move to the top level; the old
        // primary keeps its own values for any overridden key.
        val displaced = mutableMapOf<String, String>()
        for (key in OVERRIDE_KEYS) {
            val linkEntry = selectedLink.values[key] ?: continue
            Doc.parse(out).top[key]?.let { displaced[key] = it.rawValue }
            out = Doc.parse(out).setTopRaw(key, linkEntry.rawValue)
        }
        out = Doc.parse(out).removeLinkBlocks()
        val sb = StringBuilder(out.trimEnd()).append('\n')
        sb.append("\n[[link]]\n")
        sb.append("carrier = ").append(quote(primaryRoute.carrier)).append('\n')
        sb.append("addr = ").append(quote(primaryRoute.address)).append('\n')
        for ((key, raw) in displaced) {
            sb.append(key).append(" = ").append(raw).append('\n')
        }
        for (addr in doc.backupConnect) {
            sb.append("\n[[link]]\n")
            sb.append("carrier = ").append(quote(primaryRoute.carrier)).append('\n')
            sb.append("addr = ").append(quote(addr)).append('\n')
        }
        var skippedSelected = false
        for (link in doc.links) {
            val isSelected = !skippedSelected &&
                link.values["carrier"]?.value == selected.carrier &&
                link.values["addr"]?.value == selected.address
            if (isSelected) {
                skippedSelected = true
                continue
            }
            sb.append('\n').append(link.rawText.trimEnd()).append('\n')
        }
        return sb.toString()
    }

    /** Point the loopback inbound at this run's local SOCKS port. */
    fun rewriteListenPort(text: String, port: Int): String {
        require(port in 1024..65535) { "port out of range" }
        return text.replace(REQUIRED_LISTEN, "127.0.0.1:$port")
    }

    private fun quote(value: String): String =
        "\"" + value.replace("\\", "\\\\").replace("\"", "\\\"") + "\""

    private class Entry(val value: String, val rawValue: String, val line: Int)

    private class LinkBlock(
        val startLine: Int,
        val endLine: Int,
        val values: Map<String, Entry>,
        val rawText: String,
    )

    private class Doc private constructor(
        val lines: List<String>,
        val top: Map<String, Entry>,
        val backupConnect: List<String>,
        private val backupLines: IntRange?,
        val links: List<LinkBlock>,
        val sections: List<String>,
        val inbounds: List<Map<String, String>>,
        val outbounds: List<Map<String, String>>,
        val rules: List<Map<String, String>>,
        private val firstSectionLine: Int,
    ) {
        fun replaceTopValue(key: String, value: String): String? {
            val entry = top[key] ?: return null
            val copy = lines.toMutableList()
            copy[entry.line] = "$key = ${quote(value)}"
            return copy.joinToString("\n")
        }

        fun setTopRaw(key: String, rawValue: String): String {
            val copy = lines.toMutableList()
            val entry = top[key]
            if (entry != null) {
                copy[entry.line] = "$key = $rawValue"
            } else {
                val anchor = top["tunnel_connect"]?.line ?: top["connect"]?.line
                    ?: top["carrier"]?.line ?: (firstSectionLine - 1)
                copy.add((anchor + 1).coerceIn(0, copy.size), "$key = $rawValue")
            }
            return copy.joinToString("\n")
        }

        fun replaceBackupConnect(addresses: List<String>): String? {
            val range = backupLines ?: return null
            val rendered = "backup_connect = [" +
                addresses.joinToString(", ") { quote(it) } + "]"
            val copy = lines.toMutableList()
            for (i in range.last downTo range.first) copy.removeAt(i)
            copy.add(range.first, rendered)
            return copy.joinToString("\n")
        }

        fun removeBackupConnect(): String {
            val range = backupLines ?: return lines.joinToString("\n")
            val copy = lines.toMutableList()
            for (i in range.last downTo range.first) copy.removeAt(i)
            return copy.joinToString("\n")
        }

        fun removeLinkBlocks(): String {
            if (links.isEmpty()) return lines.joinToString("\n")
            val drop = BooleanArray(lines.size)
            for (link in links) {
                for (i in link.startLine until link.endLine) drop[i] = true
            }
            return lines.filterIndexed { i, _ -> !drop[i] }.joinToString("\n")
        }

        companion object {
            fun parse(text: String): Doc {
                val lines = text.split("\n")
                val top = mutableMapOf<String, Entry>()
                val links = mutableListOf<LinkBlock>()
                val sections = mutableListOf<String>()
                val inbounds = mutableListOf<MutableMap<String, String>>()
                val outbounds = mutableListOf<MutableMap<String, String>>()
                val rules = mutableListOf<MutableMap<String, String>>()
                var backup = listOf<String>()
                var backupRange: IntRange? = null
                var firstSection = lines.size
                var section = ""
                var linkStart = -1
                var linkValues = mutableMapOf<String, Entry>()
                var current: MutableMap<String, String>? = null

                fun closeLink(endExclusive: Int) {
                    if (linkStart >= 0) {
                        links += LinkBlock(
                            linkStart, endExclusive, linkValues.toMap(),
                            lines.subList(linkStart, endExclusive).joinToString("\n"),
                        )
                        linkStart = -1
                        linkValues = mutableMapOf()
                    }
                }

                var i = 0
                while (i < lines.size) {
                    val line = stripComment(lines[i]).trim()
                    if (line.startsWith("[")) {
                        if (firstSection == lines.size) firstSection = i
                        closeLink(i)
                        section = line.trim('[', ']').trim().lowercase()
                        sections += section
                        if (section == "link") linkStart = i
                        current = when (section) {
                            "inbound" -> mutableMapOf<String, String>().also { inbounds += it }
                            "outbound" -> mutableMapOf<String, String>().also { outbounds += it }
                            "route.rule" -> mutableMapOf<String, String>().also { rules += it }
                            else -> null
                        }
                        i++
                        continue
                    }
                    val eq = line.indexOf('=')
                    if (eq > 0) {
                        val key = line.substring(0, eq).trim().lowercase()
                        var raw = line.substring(eq + 1).trim()
                        if (section.isEmpty() && key == "backup_connect") {
                            val start = i
                            while (!raw.contains(']') && i + 1 < lines.size) {
                                i++
                                raw += " " + stripComment(lines[i]).trim()
                            }
                            backup = Regex("""["']([^"']+)["']""")
                                .findAll(raw).map { it.groupValues[1] }.toList()
                            backupRange = start..i
                        } else {
                            val entry = Entry(unquote(raw), raw, i)
                            when {
                                section.isEmpty() -> if (key !in top) top[key] = entry
                                section == "link" -> if (key !in linkValues) linkValues[key] = entry
                                section == "route" && key == "final" ->
                                    if ("route.final" !in top) top["route.final"] = entry
                                else -> current?.let { if (key !in it) it[key] = entry.value }
                            }
                        }
                    }
                    i++
                }
                closeLink(lines.size)
                return Doc(
                    lines, top, backup, backupRange, links, sections,
                    inbounds, outbounds, rules, firstSection,
                )
            }
        }
    }

    private fun stripComment(line: String): String {
        var inSingle = false
        var inDouble = false
        for (i in line.indices) {
            when (line[i]) {
                '\'' -> if (!inDouble) inSingle = !inSingle
                '"' -> if (!inSingle) inDouble = !inDouble
                '#' -> if (!inSingle && !inDouble) return line.substring(0, i)
            }
        }
        return line
    }

    private fun unquote(value: String): String {
        val v = value.trim().trimEnd(',')
        return if (v.length >= 2 &&
            ((v.first() == '"' && v.last() == '"') || (v.first() == '\'' && v.last() == '\''))
        ) {
            v.substring(1, v.length - 1)
        } else {
            v
        }
    }
}
