@file:OptIn(kotlin.io.encoding.ExperimentalEncodingApi::class)

package dev.cluvex.zedsecure.domain.config

import dev.cluvex.zedsecure.crypto.ZsxCrypto
import dev.cluvex.zedsecure.platform.ConcurrentMap
import kotlin.io.encoding.Base64
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

@Serializable
sealed interface ProfileSource {
    @Serializable
    @SerialName("link")
    data class Link(val link: String) : ProfileSource

    @Serializable
    @SerialName("json")
    data class RawJson(val json: String) : ProfileSource

    @Serializable
    @SerialName("sealed")
    data class Sealed(val zsxBase64: String) : ProfileSource

    @Serializable
    @SerialName("psiphon")
    data class Psiphon(val settings: PsiphonProfile) : ProfileSource

    @Serializable
    @SerialName("dns_tunnel")
    data class DnsTunnel(val settings: DnsTunnelProfile) : ProfileSource

    // [overAether] runs Tor itself inside the Aether tunnel (the planners
    // chain it over Aether internally; no chain profile is shown). It
    // defaults to false so profiles saved when this was a bare object
    // (`{}`) still decode, as direct.
    @Serializable
    @SerialName("tor")
    data class Tor(
        val overAether: Boolean = false,
        // Chosen Aether carrier profile id when [overAether]; blank =
        // first Aether profile / auto-created MASQUE-HTTP3 default.
        val aetherProfileId: String = "",
    ) : ProfileSource

    // Lantern (radiance) fetches its own server list. A blank [serverTag]
    // means auto-select (the core picks); a tag pins the profile to that
    // one radiance server, [serverLabel] being its location label at pick
    // time for display. Both default blank so profiles saved when this
    // was a bare object (`{}`) still decode, as auto.
    @Serializable
    @SerialName("lantern")
    data class Lantern(
        val serverTag: String = "",
        val serverLabel: String = "",
    ) : ProfileSource

    @Serializable
    @SerialName("ssh")
    data class Ssh(val settings: SshProfile) : ProfileSource

    @Serializable
    @SerialName("sni_spoof")
    data class SniSpoof(val settings: SniSpoofProfile) : ProfileSource

    @Serializable
    @SerialName("master_dns")
    data class MasterDns(val settings: MasterDnsProfile) : ProfileSource

    @Serializable
    @SerialName("openconnect")
    data class OpenConnect(val settings: OpenConnectProfile) : ProfileSource

    @Serializable
    @SerialName("ikev2")
    data class Ikev2(val settings: Ikev2Profile) : ProfileSource

    @Serializable
    @SerialName("proxy_chain")
    data class ProxyChain(val memberIds: List<String>) : ProfileSource

    @Serializable
    @SerialName("cross_chain")
    data class CrossChain(val innerId: String, val outerId: String) : ProfileSource

    @Serializable
    @SerialName("auto_select")
    data class AutoSelect(val subscriptionId: String? = null) : ProfileSource

    @Serializable
    @SerialName("sing_box")
    data class SingBox(val json: String, val carrier: String? = null, val link: String? = null) : ProfileSource

    @Serializable
    @SerialName("sing_box_config")
    data class SingBoxConfig(val json: String) : ProfileSource

    @Serializable
    @SerialName("aether")
    data class Aether(val settings: AetherProfile) : ProfileSource

    @Serializable
    @SerialName("ws_tunnel")
    data class WsTunnel(val settings: WsTunnelProfile) : ProfileSource

    // Geph (geph5 core). [settings] carries only the exit pin: the
    // account secret is sealed in ConfigRepository keyed by the
    // subscription id, never in the profile, so it cannot leak into
    // share links, exports or the plain profile store. Geph has no
    // upstream-proxy setting: direct only, never a chain inner.
    @Serializable
    @SerialName("geph")
    data class Geph(val settings: GephProfile = GephProfile()) : ProfileSource

    // Firefox VPN (Mozilla account, Guardian ProxyPass + CONNECT
    // edge). [settings] is the exit choice; the session is sealed in
    // ConfigRepository like Proton's. TCP only: no UDP.
    @Serializable
    @SerialName("firefox")
    data class Firefox(val settings: FirefoxProfileSettings = FirefoxProfileSettings()) : ProfileSource
}

@Serializable
data class VpnProfile(
    val id: String,
    val name: String,
    val protocol: String,
    val address: String,
    val port: Int,
    val transportLabel: String,
    val source: ProfileSource,
    val addedAt: Long,
    val isLocked: Boolean = false,

    val subscriptionId: String = "",
    val lastPingMs: Int? = null,
    val countryCode: String? = null,

    val bytesDown: Long = 0,
    val bytesUp: Long = 0,

    val note: String? = null,
) {
    val isCustom: Boolean get() = source is ProfileSource.RawJson

    val isServerless: Boolean by lazy { (source as? ProfileSource.RawJson)?.json?.let(CustomConfig::isServerless) == true }

    val isPsiphon: Boolean get() = source is ProfileSource.Psiphon

    val isDnsTunnel: Boolean get() = source is ProfileSource.DnsTunnel

    val isMasterDns: Boolean get() = source is ProfileSource.MasterDns

    val isTor: Boolean get() = source is ProfileSource.Tor

    val isLantern: Boolean get() = source is ProfileSource.Lantern

    val isRakhsh: Boolean get() = protocol.equals("RAKHSH", ignoreCase = true)

    val isSsh: Boolean get() = source is ProfileSource.Ssh

    val isSniSpoof: Boolean get() = source is ProfileSource.SniSpoof

    val isOpenConnect: Boolean get() = source is ProfileSource.OpenConnect

    val isIkev2: Boolean get() = source is ProfileSource.Ikev2

    val ikev2OnSingBox: Boolean get() = (source as? ProfileSource.Ikev2)?.settings?.onSingBox == true

    val isSystemIkev2: Boolean get() = isIkev2 && !ikev2OnSingBox

    val isProxyChain: Boolean get() = source is ProfileSource.ProxyChain

    val isAutoSelect: Boolean get() = source is ProfileSource.AutoSelect

    val isSingBox: Boolean get() = source is ProfileSource.SingBox

    val isSingBoxConfig: Boolean get() = source is ProfileSource.SingBoxConfig

    val isAether: Boolean get() = source is ProfileSource.Aether

    val isWsTunnel: Boolean get() = source is ProfileSource.WsTunnel

    val isGeph: Boolean get() = source is ProfileSource.Geph

    val isFirefox: Boolean get() = source is ProfileSource.Firefox

    fun wsTunnelSettings(): WsTunnelProfile? = (source as? ProfileSource.WsTunnel)?.settings

    fun gephSettings(): GephProfile? = (source as? ProfileSource.Geph)?.settings

    fun firefoxSettings(): FirefoxProfileSettings? = (source as? ProfileSource.Firefox)?.settings

    fun aetherSettings(): AetherProfile? = (source as? ProfileSource.Aether)?.settings

    val engineLabel: String
        get() = engineLabelOf(source)

    fun autoSelectSettings(): ProfileSource.AutoSelect? = source as? ProfileSource.AutoSelect

    val standardLink: String?
        get() = when (val src = source) {
            is ProfileSource.Link -> src.link
            is ProfileSource.SingBox -> src.link
            else -> null
        }?.takeUnless { SingBoxLinks.handles(it) }

    val linkServer: ServerConfig?
        get() = standardLink?.let { runCatching { ConfigParser.parse(it) }.getOrNull() }

    private val chainProtocol: Protocol?
        get() = (source as? ProfileSource.Link)
            ?.let { runCatching { ConfigParser.parse(it.link) }.getOrNull()?.protocol }

    val needsUdpHop: Boolean
        get() = chainProtocol?.isUdpBased == true

    val carriesUdpHop: Boolean get() = chainProtocol?.carriesUdp != false

    fun sshSettings(): SshProfile? = (source as? ProfileSource.Ssh)?.settings

    fun sniSpoofSettings(): SniSpoofProfile? = (source as? ProfileSource.SniSpoof)?.settings

    val isManagedTunnel: Boolean
        get() = isPsiphon || isDnsTunnel || isMasterDns || isTor || isLantern || isSsh || isSniSpoof ||
            isOpenConnect || isSystemIkev2 || isCrossChain || isSingBoxConfig || isAether ||
            isGeph || isFirefox

    val isDnsBasedTunnel: Boolean get() = isDnsTunnel || isMasterDns

    /**
     * Non-null when this profile's run path never injects the global
     * routing rules (rulesets / routing mode / block ads): the profile
     * carries its own routing, or the engine has no routing layer to
     * inject into. The value names the path, for the Routing screen
     * banner. Paths that go through XrayJsonBuilder's assemble (links,
     * sing-box fragments, engine fronts, chains) return null.
     */
    val globalRoutingBypass: String?
        get() = when {
            // normalizeRawJson keeps the config's own routing verbatim.
            isCustom -> "raw JSON"
            sniSpoofSettings()?.let { CustomConfig.looksLikeCustomJson(it.link) } == true ->
                "raw JSON (SNI spoof)"
            // Native sing-box config: prepareForDevice only patches
            // inbounds/device options, no global rules are merged in.
            isSingBoxConfig -> "sing-box"
            isOpenConnect -> "OpenConnect"
            // IKEv2 on sing-box runs as a fragment through assemble(),
            // so only the system (strongSwan) path bypasses the rules.
            isSystemIkev2 -> "system IKEv2"
            // buildDohOnly explicitly clears rulesets/legacy routing.
            dnsTunnelSettings()?.isDohOnly == true -> "DoH"
            else -> null
        }

    fun lanternSettings(): ProfileSource.Lantern? = source as? ProfileSource.Lantern

    fun psiphonSettings(): PsiphonProfile? = (source as? ProfileSource.Psiphon)?.settings

    fun torSettings(): ProfileSource.Tor? = source as? ProfileSource.Tor

    fun dnsTunnelSettings(): DnsTunnelProfile? = (source as? ProfileSource.DnsTunnel)?.settings

    fun masterDnsSettings(): MasterDnsProfile? = (source as? ProfileSource.MasterDns)?.settings

    fun openConnectSettings(): OpenConnectProfile? = (source as? ProfileSource.OpenConnect)?.settings

    fun ikev2Settings(): Ikev2Profile? = (source as? ProfileSource.Ikev2)?.settings

    fun proxyChainSettings(): List<String>? = (source as? ProfileSource.ProxyChain)?.memberIds

    val isCrossChain: Boolean get() = source is ProfileSource.CrossChain

    val canCarryChain: Boolean
        get() = when (source) {
            is ProfileSource.Link, is ProfileSource.RawJson, is ProfileSource.Sealed,
            is ProfileSource.ProxyChain, is ProfileSource.SingBox,
            is ProfileSource.Psiphon, is ProfileSource.Tor, is ProfileSource.Aether,
            is ProfileSource.Lantern, is ProfileSource.Geph, is ProfileSource.Firefox -> true
            else -> ikev2OnSingBox
        }

    // Lantern and Geph are deliberately absent here: neither core
    // exposes an upstream-proxy setting, so they can carry a chain
    // but cannot dial through one (no Over Aether for either).
    // Firefox can: its control plane and CONNECT edge both dial
    // through an upstream SOCKS (see FirefoxController).
    val canDialThroughProxy: Boolean
        get() = when (source) {
            is ProfileSource.Tor, is ProfileSource.Psiphon, is ProfileSource.Firefox -> true
            is ProfileSource.Aether -> true
            is ProfileSource.Link, is ProfileSource.RawJson, is ProfileSource.Sealed,
            is ProfileSource.ProxyChain, is ProfileSource.SingBox -> true
            else -> ikev2OnSingBox
        }

    val carrierRelaysUdp: Boolean
        get() = when (source) {
            is ProfileSource.Link, is ProfileSource.RawJson, is ProfileSource.Sealed,
            is ProfileSource.ProxyChain, is ProfileSource.SingBox, is ProfileSource.Psiphon,
            is ProfileSource.Aether -> true
            else -> ikev2OnSingBox
        }

    fun crossChainSettings(): Pair<String, String>? =
        (source as? ProfileSource.CrossChain)?.let { it.innerId to it.outerId }

    val isEditable: Boolean get() = !isLocked

    /**
     * The form that actually runs. IKEv2 on sing-box becomes a sing-box
     * fragment; system IKEv2 stays as-is and can only run alone — the
     * system VPN dials direct and cannot be steered through a carrier.
     * [forceSingBoxIkev2] is for a chained inner (e.g. over Aether):
     * even a system-IKEv2 profile is forced onto sing-box there so its
     * endpoint can take a detour through the carrier instead of leaking
     * direct. Callers must check the forced form is usable (certificate
     * auth needs PEM material on sing-box, not a KeyChain alias).
     */
    fun runnable(forceSingBoxIkev2: Boolean = false): VpnProfile {
        val settings = (source as? ProfileSource.Ikev2)?.settings ?: return this
        return if (settings.onSingBox || forceSingBoxIkev2) {
            copy(source = Ikev2SingBox.source(settings))
        } else {
            this
        }
    }

    fun unsealed(): VpnProfile {
        val src = source as? ProfileSource.Sealed ?: return runnable()
        val payload = runCatching { ZsxCrypto.open(Base64.decode(src.zsxBase64), password = null) }.getOrNull() ?: return this
        val inner = sourceOfPayload(payload) ?: return this
        return copy(source = inner).runnable()
    }

    fun rawPayload(): String? = when (val src = source) {
        is ProfileSource.Link -> src.link
        is ProfileSource.RawJson -> src.json

        is ProfileSource.Sealed -> null

        is ProfileSource.Psiphon -> ZedLink.build(name, src)
        is ProfileSource.DnsTunnel -> ZedLink.build(name, src)
        is ProfileSource.Tor -> ZedLink.build(name, src)
        is ProfileSource.Lantern -> ZedLink.build(name, src)
        is ProfileSource.Ssh -> ZedLink.build(name, src)

        is ProfileSource.SniSpoof -> SniSpoofLink.build(src.settings, name)
        is ProfileSource.MasterDns -> ZedLink.build(name, src)
        is ProfileSource.OpenConnect -> ZedLink.build(name, src)
        is ProfileSource.Ikev2 -> ZedLink.build(name, src)

        is ProfileSource.ProxyChain -> null
        is ProfileSource.CrossChain -> null

        is ProfileSource.AutoSelect -> null

        is ProfileSource.SingBox -> src.link ?: src.json
        is ProfileSource.SingBoxConfig -> src.json

        is ProfileSource.Aether -> AetherLink.build(name, src.settings)
        is ProfileSource.WsTunnel -> null

        // Account engines: no share link. The Geph secret / Firefox
        // session are credentials and are not in the profile anyway.
        is ProfileSource.Geph -> null
        is ProfileSource.Firefox -> null
    }

    fun toXrayConfigJson(
        options: XrayJsonBuilder.BuildOptions = XrayJsonBuilder.BuildOptions(),
        forSpeedtest: Boolean = false,
    ): String = when (val src = source) {
        is ProfileSource.Link -> if (SingBoxLinks.handles(src.link)) {
            val parsed = SingBoxLinks.parse(src.link)
            XrayJsonBuilder.buildSingBox(parsed.fragment, parsed.name, options = options, forSpeedtest = forSpeedtest)
        } else {
            XrayJsonBuilder.build(
                ConfigParser.parse(src.link),
                options = options,
                forSpeedtest = forSpeedtest,
            )
        }
        is ProfileSource.RawJson -> XrayJsonBuilder.normalizeRawJson(
            src.json,
            forSpeedtest = forSpeedtest,
            geoAssetsAvailable = options.geoAssetsAvailable,
            options = options,
        )
        is ProfileSource.Sealed ->
            configJsonFromPayload(
                ZsxCrypto.open(Base64.decode(src.zsxBase64), password = null),
                options,
                forSpeedtest,
            )

        is ProfileSource.Psiphon -> throw IllegalStateException("Psiphon profiles do not build Xray config")
        is ProfileSource.DnsTunnel -> throw IllegalStateException("DNS-tunnel profiles do not build Xray config")
        is ProfileSource.MasterDns -> throw IllegalStateException("MasterDNS profiles do not build Xray config")
        is ProfileSource.OpenConnect -> throw IllegalStateException("OpenConnect profiles do not build Xray config")
        is ProfileSource.Ikev2 ->
            if (src.settings.onSingBox) runnable().toXrayConfigJson(options, forSpeedtest)
            else throw IllegalStateException("IKEv2 profiles do not build Xray config")
        is ProfileSource.Tor -> throw IllegalStateException("Tor profiles do not build Xray config")
        is ProfileSource.Lantern -> throw IllegalStateException("Lantern profiles run on the Lantern engine")
        is ProfileSource.Ssh -> throw IllegalStateException("SSH profiles do not build Xray config")

        is ProfileSource.ProxyChain ->
            throw IllegalStateException("Proxy-chain profiles are built via ConfigRepository.buildChainConfig")

        is ProfileSource.CrossChain ->
            throw IllegalStateException("Cross-chain profiles are built via ConfigRepository.buildCrossChainConfig")
        is ProfileSource.AutoSelect ->
            throw IllegalStateException("Auto-select profiles are built via ConfigRepository.buildAutoSelectConfig")
        is ProfileSource.SingBox -> XrayJsonBuilder.buildSingBox(
            fragment = src.json,
            carrier = src.carrier,
            options = options,
            forSpeedtest = forSpeedtest,
        )

        is ProfileSource.SingBoxConfig -> if (forSpeedtest) {
            val server = SingBoxJson.probeServer(src.json)
                ?: throw IllegalStateException("The sing-box config has no server to measure")
            XrayJsonBuilder.buildSingBox(server.fragment, server.tag, options, forSpeedtest = true)
        } else {
            throw IllegalStateException("sing-box configs run on the sing-box engine")
        }

        is ProfileSource.Aether -> throw IllegalStateException("Aether profiles run on the Aether engine")
        is ProfileSource.Geph -> throw IllegalStateException("Geph profiles run on the Geph engine")
        is ProfileSource.Firefox -> throw IllegalStateException("Firefox profiles run on the Firefox engine")
        is ProfileSource.WsTunnel -> XrayJsonBuilder.buildSingBox(
            fragment = src.settings.ovpnFragment,
            carrier = name,
            options = options,
            forSpeedtest = forSpeedtest,
        )

        is ProfileSource.SniSpoof -> if (CustomConfig.looksLikeCustomJson(src.settings.link)) {
            XrayJsonBuilder.normalizeRawJson(
                src.settings.link,
                forSpeedtest = forSpeedtest,
                geoAssetsAvailable = options.geoAssetsAvailable,
                options = options,
            )
        } else {
            XrayJsonBuilder.build(
                ConfigParser.parse(src.settings.link),
                options = options,
                forSpeedtest = forSpeedtest,
            )
        }
    }

    companion object {
        const val ENGINE_XRAY = "Xray"
        const val ENGINE_SINGBOX = "sing-box"
        const val ENGINE_CHAIN = "Chain"
        const val ENGINE_AUTO = "Auto"
        const val ENGINE_AETHER = "Aether"
        const val ENGINE_LANTERN = "Lantern"
        const val ENGINE_GEPH = "Geph"
        const val ENGINE_FIREFOX = "Firefox"

        fun fromAether(settings: AetherProfile, id: String, addedAt: Long, name: String, subscriptionId: String = ""): VpnProfile {
            val endpoint = settings.pinnedEndpoint()
            return VpnProfile(
                id = id,
                name = name.ifBlank { "Aether" },
                protocol = "AETHER",
                address = endpoint?.host ?: "warp",
                port = endpoint?.port ?: 0,
                transportLabel = settings.label,
                source = ProfileSource.Aether(settings),
                addedAt = addedAt,
                subscriptionId = subscriptionId,
            )
        }

        private const val IKE_PORT = 500

        fun fromPsiphon(
            settings: PsiphonProfile,
            id: String,
            addedAt: Long,
            name: String,
        ): VpnProfile = VpnProfile(
            id = id,
            name = name.ifBlank { "Psiphon" },
            protocol = "PSIPHON",
            address = "psiphon",
            port = 0,
            transportLabel = if (settings.overAether) "Psiphon · Aether" else "Psiphon",
            source = ProfileSource.Psiphon(settings),
            addedAt = addedAt,
            countryCode = settings.country.takeIf { it.isNotBlank() }?.uppercase(),
        )

        fun fromDnsTunnel(
            settings: DnsTunnelProfile,
            id: String,
            addedAt: Long,
            name: String,
        ): VpnProfile = VpnProfile(
            id = id,
            name = name.ifBlank { settings.engineLabel },
            protocol = if (settings.isDohOnly) "DOH" else settings.engine.uppercase(),
            address = if (settings.isDohOnly) {
                settings.dohUrl.substringAfter("://").substringBefore('/').substringBefore(':')
            } else {
                settings.domain
            },
            port = 0,
            transportLabel = settings.engineLabel,
            source = ProfileSource.DnsTunnel(settings),
            addedAt = addedAt,
        )

        fun fromMasterDns(
            settings: MasterDnsProfile,
            id: String,
            addedAt: Long,
            name: String,
        ): VpnProfile = VpnProfile(
            id = id,
            name = name.ifBlank { "MasterDNS" },
            protocol = "MASTERDNS",
            address = settings.domains.split(',', '\n').firstOrNull()?.trim().orEmpty(),
            port = 0,
            transportLabel = "MasterDNS",
            source = ProfileSource.MasterDns(settings),
            addedAt = addedAt,
        )

        fun fromOpenConnect(
            settings: OpenConnectProfile,
            id: String,
            addedAt: Long,
            name: String,
        ): VpnProfile = VpnProfile(
            id = id,
            name = name.ifBlank { "OpenConnect ${settings.server}" },
            protocol = "OPENCONNECT",
            address = settings.server,

            port = settings.serverPort(),
            transportLabel = settings.protocol.uppercase(),
            source = ProfileSource.OpenConnect(settings),
            addedAt = addedAt,
        )

        fun fromIkev2(
            settings: Ikev2Profile,
            id: String,
            addedAt: Long,
            name: String,
        ): VpnProfile = VpnProfile(
            id = id,
            name = name.ifBlank { "IKEv2 ${settings.server}" },
            protocol = "IKEV2",
            address = settings.server,
            port = if (settings.onSingBox) IKE_PORT else 0,
            transportLabel = if (settings.onSingBox) "IKEv2 · sing-box" else "IKEv2",
            source = ProfileSource.Ikev2(settings),
            addedAt = addedAt,
        )

        fun fromAutoSelect(subscriptionId: String?, groupName: String, members: Int): VpnProfile = VpnProfile(
            id = AutoSelectIds.of(subscriptionId),
            name = groupName,
            protocol = "AUTO",
            address = "auto",
            port = 0,
            transportLabel = "Auto-select · $members",
            source = ProfileSource.AutoSelect(subscriptionId),
            addedAt = 0,
            subscriptionId = subscriptionId.orEmpty(),
        )

        fun fromSingBox(
            server: SingBoxJson.Server,
            id: String,
            addedAt: Long,
            subscriptionId: String = "",
            name: String? = null,
            link: String? = null,
        ): VpnProfile = VpnProfile(
            id = id,
            name = name?.takeIf { it.isNotBlank() } ?: server.tag,

            protocol = server.type.removeSuffix("-client").uppercase(),
            address = server.address ?: "-",
            port = server.port ?: 0,
            transportLabel = "${server.label} · sing-box",
            source = ProfileSource.SingBox(json = server.fragment, carrier = server.tag, link = link),
            addedAt = addedAt,
            subscriptionId = subscriptionId,
        )

        fun fromSingBoxConfig(
            json: String,
            id: String,
            addedAt: Long,
            name: String? = null,
            subscriptionId: String = "",
        ): VpnProfile {
            val probe = SingBoxJson.probeServer(json)
            return VpnProfile(
                id = id,
                name = name?.takeIf { it.isNotBlank() } ?: probe?.tag ?: "sing-box config",
                protocol = "SING-BOX",
                address = probe?.address ?: "-",
                port = probe?.port ?: 0,
                transportLabel = "sing-box config",
                source = ProfileSource.SingBoxConfig(json),
                addedAt = addedAt,
                subscriptionId = subscriptionId,
            )
        }

        fun fromTor(
            id: String,
            addedAt: Long,
            name: String,
            overAether: Boolean = false,
            aetherProfileId: String = "",
        ): VpnProfile = VpnProfile(
            id = id,
            name = name.ifBlank { "Tor" },
            protocol = "TOR",
            address = "tor",
            port = 0,
            transportLabel = if (overAether) "Tor · Aether" else "Tor",
            source = ProfileSource.Tor(overAether = overAether, aetherProfileId = aetherProfileId),
            addedAt = addedAt,
        )

        fun fromLantern(
            id: String,
            addedAt: Long,
            name: String,
            serverTag: String = "",
            serverLabel: String = "",
            // The pinned server's dial endpoint from radiance's
            // servers.json, when known: it is what a TCP ping of this
            // profile connects to (Auto has no single endpoint and
            // keeps the placeholder).
            address: String = "lantern",
            port: Int = 0,
        ): VpnProfile = VpnProfile(
            id = id,
            name = name.ifBlank { "Lantern" },
            protocol = "LANTERN",
            address = address.ifBlank { "lantern" },
            port = port.takeIf { it in 1..65535 } ?: 0,
            transportLabel = if (serverTag.isBlank() || serverLabel.isBlank()) {
                "Lantern"
            } else {
                "Lantern · $serverLabel"
            },
            source = ProfileSource.Lantern(serverTag = serverTag, serverLabel = serverLabel),
            addedAt = addedAt,
        )

        fun fromProxyChain(
            memberIds: List<String>,
            id: String,
            addedAt: Long,
            name: String,
        ): VpnProfile = VpnProfile(
            id = id,
            name = name.ifBlank { "Proxy chain" },
            protocol = "CHAIN",
            address = "chain",
            port = 0,
            transportLabel = "Proxy chain · ${memberIds.size}",
            source = ProfileSource.ProxyChain(memberIds),
            addedAt = addedAt,
        )

        fun fromCrossChain(
            innerId: String,
            outerId: String,
            id: String,
            addedAt: Long,
            name: String,
            innerName: String = "",
            outerName: String = "",
        ): VpnProfile = VpnProfile(
            id = id,
            name = name.ifBlank {
                if (innerName.isNotBlank() && outerName.isNotBlank()) "$innerName via $outerName"
                else "Cross chain"
            },
            protocol = "CROSSCHAIN",
            address = "cross",
            port = 0,

            transportLabel = crossChainLabel(innerName, outerName),
            source = ProfileSource.CrossChain(innerId = innerId, outerId = outerId),
            addedAt = addedAt,
        )

        fun crossChainLabel(innerName: String, outerName: String): String =
            if (innerName.isNotBlank() && outerName.isNotBlank()) "$outerName \u2192 $innerName" else "Cross chain"

        fun fromSniSpoof(settings: SniSpoofProfile, id: String, addedAt: Long, name: String): VpnProfile {
            val custom = CustomConfig.looksLikeCustomJson(settings.link)
            val info = if (custom) CustomConfig.inspect(settings.link) else null
            val parsed =
                if (custom) null else runCatching { ConfigParser.parse(settings.link) }.getOrNull()
            return VpnProfile(
                id = id,
                name = name.ifBlank {
                    (info?.remarks ?: parsed?.remark)?.ifBlank { null } ?: "SNI spoof"
                },
                protocol = "SNI-SPOOF",

                address = info?.address ?: parsed?.address ?: "sni-spoof",
                port = info?.port ?: parsed?.port ?: 0,
                transportLabel = "SNI spoof",
                source = ProfileSource.SniSpoof(settings),
                addedAt = addedAt,
            )
        }

        fun fromSsh(settings: SshProfile, id: String, addedAt: Long, name: String): VpnProfile = VpnProfile(
            id = id,
            name = name.ifBlank { "SSH ${settings.host}" },
            protocol = "SSH",
            address = settings.host,
            port = settings.port,
            transportLabel = "SSH",
            source = ProfileSource.Ssh(settings),
            addedAt = addedAt,
        )


        fun fromWsTunnel(
            settings: WsTunnelProfile,
            id: String,
            addedAt: Long,
            name: String,
        ): VpnProfile = VpnProfile(
            id = id,
            name = name.ifBlank { if (settings.isStealth) "Stealth" else "WStunnel" },
            protocol = if (settings.isStealth) "STEALTH" else "WSTUNNEL",
            address = settings.serverHost,
            port = settings.serverPort,
            transportLabel = if (settings.isStealth) "OpenVPN · Stealth" else "OpenVPN · WStunnel",
            source = ProfileSource.WsTunnel(settings),
            addedAt = addedAt,
        )

        fun fromGeph(
            settings: GephProfile,
            id: String,
            addedAt: Long,
            name: String,
            subscriptionId: String = "",
        ): VpnProfile = VpnProfile(
            id = id,
            name = name.ifBlank { "Geph · ${settings.exitLabel}" },
            protocol = "GEPH",
            address = "geph",
            port = 0,
            transportLabel = "Geph · ${settings.exitLabel}",
            // The secret never lives in the profile (sealed in the
            // repository); strip it defensively at the factory door.
            source = ProfileSource.Geph(settings.copy(secret = "")),
            addedAt = addedAt,
            subscriptionId = subscriptionId,
            countryCode = settings.exitCountry.takeIf { it.length == 2 }?.uppercase(),
        )

        fun fromFirefox(
            settings: FirefoxProfileSettings,
            id: String,
            addedAt: Long,
            name: String,
            subscriptionId: String = "",
        ): VpnProfile = VpnProfile(
            id = id,
            name = name.ifBlank { "Firefox VPN" },
            protocol = "FIREFOX",
            address = settings.hostname.ifBlank { "firefox" },
            port = if (settings.hostname.isBlank()) 0 else settings.port,
            transportLabel = if (settings.overAether) "Firefox · Aether" else "Firefox",
            source = ProfileSource.Firefox(settings),
            addedAt = addedAt,
            subscriptionId = subscriptionId,
            countryCode = settings.countryCode.takeIf { it.length == 2 }?.uppercase(),
        )

        fun engineLabelOf(source: ProfileSource): String = when (val src = source) {
            is ProfileSource.SingBox, is ProfileSource.SingBoxConfig -> ENGINE_SINGBOX
            is ProfileSource.Link -> if (SingBoxLinks.handles(src.link)) ENGINE_SINGBOX else ENGINE_XRAY
            is ProfileSource.Tor -> "Tor"
            is ProfileSource.Lantern -> ENGINE_LANTERN
            is ProfileSource.Psiphon -> "Psiphon"
            is ProfileSource.DnsTunnel -> src.settings.engineLabel
            is ProfileSource.MasterDns -> "MasterDNS"
            is ProfileSource.Ssh -> "SSH"
            is ProfileSource.OpenConnect -> "OpenConnect"
            is ProfileSource.Ikev2 -> if (src.settings.onSingBox) ENGINE_SINGBOX else "IKEv2"
            is ProfileSource.SniSpoof -> "Xray · SNI"
            is ProfileSource.CrossChain -> ENGINE_CHAIN
            is ProfileSource.AutoSelect -> ENGINE_AUTO
            is ProfileSource.Sealed -> sealedEngineLabel(src.zsxBase64)
            is ProfileSource.RawJson, is ProfileSource.ProxyChain -> ENGINE_XRAY
            is ProfileSource.Aether -> ENGINE_AETHER
            is ProfileSource.WsTunnel -> if (src.settings.isStealth) "Stealth" else "WStunnel"
            is ProfileSource.Geph -> ENGINE_GEPH
            is ProfileSource.Firefox -> ENGINE_FIREFOX
        }

        private val sealedLabels = ConcurrentMap<String, String>()

        private fun sealedEngineLabel(zsx: String): String = sealedLabels.getOrPut(zsx) {
            val payload = runCatching { ZsxCrypto.open(Base64.decode(zsx), password = null) }.getOrNull()
            payload?.let { sourceOfPayload(it) }?.takeIf { it !is ProfileSource.Sealed }?.let { engineLabelOf(it) } ?: ENGINE_XRAY
        }

        fun sourceOfPayload(payload: String): ProfileSource? {
            val text = payload.trim()
            if (text.isEmpty()) return null
            if (ZedLink.isZedLink(text)) {
                return ZedLink.parse(text)?.source?.takeIf { ZedLink.handles(it) && it !is ProfileSource.ProxyChain && it !is ProfileSource.CrossChain }
            }
            if (SniSpoofLink.isSniSpoofLink(text)) {
                return SniSpoofLink.parse(text)?.second?.let { ProfileSource.SniSpoof(it) }
            }
            if (AetherLink.handles(text)) return AetherLink.parse(text)?.second?.let { ProfileSource.Aether(it) }
            if (DnsTunnelLink.handles(text)) {
                return when (val parsed = DnsTunnelLink.parse(text)) {
                    is DnsTunnelLink.Parsed.Tunnel -> ProfileSource.DnsTunnel(parsed.settings)
                    is DnsTunnelLink.Parsed.Master -> ProfileSource.MasterDns(parsed.settings)
                    null -> null
                }
            }
            when (SingBoxJson.shapeOf(text)) {
                SingBoxJson.Shape.FullConfig -> return ProfileSource.SingBoxConfig(text)
                SingBoxJson.Shape.None -> Unit
                else -> {
                    val server = SingBoxJson.servers(text).firstOrNull() ?: return null
                    return ProfileSource.SingBox(json = server.fragment, carrier = server.tag)
                }
            }
            if (CustomConfig.looksLikeCustomJson(text)) return ProfileSource.RawJson(text)
            return runCatching { fromAnyLink(text, id = "sealed", addedAt = 0).source }.getOrNull()
        }

        internal fun configJsonFromPayload(
            payload: String,
            options: XrayJsonBuilder.BuildOptions = XrayJsonBuilder.BuildOptions(),
            forSpeedtest: Boolean = false,
        ): String {
            val trimmed = payload.trim()
            val shape = SingBoxJson.shapeOf(trimmed)
            if (shape != SingBoxJson.Shape.None && shape != SingBoxJson.Shape.FullConfig) {
                val server = SingBoxJson.servers(trimmed).firstOrNull() ?: throw IllegalStateException("The locked sing-box config has no server")
                return XrayJsonBuilder.buildSingBox(server.fragment, server.tag, options = options, forSpeedtest = forSpeedtest)
            }
            return if (CustomConfig.looksLikeCustomJson(trimmed)) {
                XrayJsonBuilder.normalizeRawJson(
                    trimmed,
                    forSpeedtest = forSpeedtest,
                    geoAssetsAvailable = options.geoAssetsAvailable,
                    options = options,
                )
            } else if (SingBoxLinks.handles(trimmed)) {
                val parsed = SingBoxLinks.parse(trimmed)
                XrayJsonBuilder.buildSingBox(parsed.fragment, parsed.name, options = options, forSpeedtest = forSpeedtest)
            } else {
                val server = ConfigParser.parse(trimmed)
                if (server.runOnSingBox && SingBoxConvert.canRun(server)) {
                    val tag = SingBoxConvert.tagOf(server)
                    XrayJsonBuilder.buildSingBox(SingBoxConvert.fragment(server, tag), tag, options = options, forSpeedtest = forSpeedtest)
                } else {
                    XrayJsonBuilder.build(server, options = options, forSpeedtest = forSpeedtest)
                }
            }
        }

        fun fromAnyLink(
            link: String,
            id: String,
            addedAt: Long,
            locked: Boolean = false,
            subscriptionId: String = "",
            name: String? = null,
        ): VpnProfile {
            if (DnsTunnelLink.handles(link)) {
                val parsed = DnsTunnelLink.parse(link)
                    ?: throw ConfigParseException("Invalid DNS tunnel link")
                val profile = when (parsed) {
                    is DnsTunnelLink.Parsed.Tunnel -> fromDnsTunnel(
                        parsed.settings, id, addedAt,
                        name?.takeIf { it.isNotBlank() } ?: parsed.name,
                    )
                    is DnsTunnelLink.Parsed.Master -> fromMasterDns(
                        parsed.settings, id, addedAt,
                        name?.takeIf { it.isNotBlank() } ?: parsed.name,
                    )
                }
                return profile.copy(isLocked = locked, subscriptionId = subscriptionId)
            }
            if (AetherLink.handles(link)) {
                val (linkName, settings) = AetherLink.parse(link) ?: throw ConfigParseException("Invalid Aether link")
                return fromAether(settings, id, addedAt, name?.takeIf { it.isNotBlank() } ?: linkName, subscriptionId)
                    .copy(isLocked = locked)
            }
            if (SingBoxLinks.handles(link)) {
                val parsed = SingBoxLinks.parse(link)
                val server = SingBoxJson.servers(parsed.fragment).firstOrNull()
                    ?: throw ConfigParseException("Invalid sing-box link")
                return fromSingBox(server, id, addedAt, subscriptionId, name ?: parsed.name, link)
                    .copy(isLocked = locked)
            }
            val parsed = ConfigParser.parse(link)
            if (parsed.isWarp) {
                return fromAether(
                    AetherWarp.fromServer(parsed),
                    id,
                    addedAt,
                    name?.takeIf { it.isNotBlank() } ?: parsed.remark.ifBlank { AetherWarp.NAME },
                    subscriptionId,
                ).copy(isLocked = locked)
            }
            val profile = if (parsed.runOnSingBox && SingBoxConvert.canRun(parsed)) {
                val tag = SingBoxConvert.tagOf(parsed)
                VpnProfile(
                    id = id,
                    name = parsed.remark.ifBlank { "${parsed.address}:${parsed.port}" },
                    protocol = parsed.protocol.name,
                    address = parsed.address,
                    port = parsed.port,
                    transportLabel = parsed.transportLabel,
                    source = ProfileSource.SingBox(json = SingBoxConvert.fragment(parsed, tag), carrier = tag, link = link),
                    addedAt = addedAt,
                    isLocked = locked,
                    subscriptionId = subscriptionId,
                )
            } else {
                fromLink(link, id, addedAt, locked, subscriptionId)
            }
            return if (name.isNullOrBlank()) profile else profile.copy(name = name)
        }

        fun fromLink(
            link: String,
            id: String,
            addedAt: Long,
            locked: Boolean = false,
            subscriptionId: String = "",
        ): VpnProfile {
            val parsed = ConfigParser.parse(link)
            return VpnProfile(
                id = id,
                name = parsed.remark.ifBlank { "${parsed.address}:${parsed.port}" },
                protocol = parsed.protocol.name,
                address = parsed.address,
                port = parsed.port,
                transportLabel = parsed.copy(runOnSingBox = false).transportLabel,
                source = ProfileSource.Link(link),
                addedAt = addedAt,
                isLocked = locked,
                subscriptionId = subscriptionId,

                countryCode = null,
            )
        }

        fun fromRawJson(
            rawJson: String,
            id: String,
            addedAt: Long,
            fallbackName: String? = null,
            subscriptionId: String = "",
        ): VpnProfile {
            val info = CustomConfig.inspect(rawJson)
            val name = info.remarks
                ?: fallbackName?.takeIf { it.isNotBlank() }
                ?: info.address?.let { a -> info.port?.let { p -> "$a:$p" } ?: a }
                ?: "Custom config"

            return VpnProfile(
                id = id,
                name = name,
                protocol = "CUSTOM",
                address = info.address ?: "-",
                port = info.port ?: 0,
                transportLabel = "Custom config",
                source = ProfileSource.RawJson(rawJson),
                addedAt = addedAt,
                subscriptionId = subscriptionId,
                countryCode = null,
            )
        }
    }
}
