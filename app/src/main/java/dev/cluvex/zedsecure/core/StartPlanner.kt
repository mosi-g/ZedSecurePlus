package dev.cluvex.zedsecure.core

import android.content.Context
import dev.cluvex.zedsecure.R
import dev.cluvex.zedsecure.ZedSecureApp
import dev.cluvex.zedsecure.data.assets.GeoAssetsRepository
import dev.cluvex.zedsecure.data.config.ConfigRepository
import dev.cluvex.zedsecure.data.config.RakhshMeta
import dev.cluvex.zedsecure.data.config.RakhshToml
import dev.cluvex.zedsecure.data.assets.GeoCodeReader
import dev.cluvex.zedsecure.domain.config.Ikev2Engine
import dev.cluvex.zedsecure.domain.config.Ikev2Profile
import dev.cluvex.zedsecure.domain.config.LocalPorts
import dev.cluvex.zedsecure.domain.config.LocalProxy
import dev.cluvex.zedsecure.domain.config.ProfileSource
import dev.cluvex.zedsecure.domain.config.RoutingMigration
import dev.cluvex.zedsecure.domain.config.ServerConfig
import dev.cluvex.zedsecure.domain.config.UnsupportedTransportException
import dev.cluvex.zedsecure.domain.config.VpnProfile
import dev.cluvex.zedsecure.domain.config.XrayJsonBuilder
import dev.cluvex.zedsecure.domain.config.autoSelectTuning
import dev.cluvex.zedsecure.domain.config.effectiveLocalProxyPort
import dev.cluvex.zedsecure.domain.config.engineRemoteDns
import dev.cluvex.zedsecure.domain.config.lanShare
import dev.cluvex.zedsecure.domain.config.singBoxDeviceOptions
import dev.cluvex.zedsecure.domain.config.toBuildOptions
import dev.cluvex.zedsecure.domain.model.AppSettings
import dev.cluvex.zedsecure.domain.model.OutboundDomainResolve
import dev.cluvex.zedsecure.domain.model.RunMode
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.util.concurrent.Callable
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

class StartPlanner(context: Context) {
    private val appContext = context.applicationContext
    private val container get() = (appContext as ZedSecureApp).container
    private val configRepository get() = container.configRepository
    private val settingsRepository get() = container.settingsRepository

    sealed interface Plan {
        data class Start(
            val configJson: String,
            val remark: String,
            val kind: String,
            val socksPort: Int,
            val proxyOnly: Boolean,
            val engine: String,
        ) : Plan

        data class Ikev2(val remark: String, val profile: Ikev2Profile) : Plan

        data class Failure(val message: String) : Plan
    }

    fun planActive(allowProxyOnly: Boolean): Plan = plan(configRepository.activeProfile(), allowProxyOnly)

    fun plan(chosen: VpnProfile?, allowProxyOnly: Boolean = true): Plan {
        AutoSelect.clearPrepared()
        if (chosen == null) return Plan.Failure(appContext.getString(R.string.select_config_first))
        val opened = chosen.unsealed()
        // aetherShape FIRST: an over-Aether IKEv2 (Windscribe note meta)
        // must be seen as chained before any IKEv2 early-return, or the
        // system VPN would dial direct and never ride Aether. System
        // IKEv2 is only for a profile running alone; a chained inner is
        // forced onto sing-box in buildCrossChainWrapper so it can dial
        // through the carrier.
        val shape = try {
            configRepository.aetherShape(opened)
        } catch (e: Exception) {
            return Plan.Failure(messageFor(e))
        }
        val profile = (shape as? ConfigRepository.AetherShape.Replaced)?.profile ?: opened
        val aetherChain = shape as? ConfigRepository.AetherShape.Chained
        if (aetherChain == null) {
            profile.ikev2Settings()?.let { return Plan.Ikev2(profile.name, it) }
        }
        // Stealth/WStunnel cannot take an upstream proxy: the wstunnel
        // core has no such setting and the wrapper itself is the bypass,
        // so aetherShape deliberately leaves it alone/direct even when
        // its note meta says over-Aether. Keep that behaviour, but never
        // silently — the user asked for Aether and is not getting it.
        if (profile.isWsTunnel && overAetherMeta(profile)) {
            val mode = if (profile.wsTunnelSettings()?.isStealth == true) "Stealth" else "WStunnel"
            dev.cluvex.zedsecure.core.LogBus.append(
                "W/Aether: $mode profile '${profile.name}' is marked over-Aether, but " +
                    "$mode cannot dial through an upstream proxy; it will dial DIRECT, " +
                    "not over Aether",
            )
        }
        // The Aether engine may be the profile itself or only the carrier
        // of an over-Aether Psiphon/Tor/Windscribe chain.
        if ((profile.isAether || aetherChain?.outer?.isAether == true) &&
            !AetherController.isSupported(appContext)
        ) {
            return Plan.Failure(appContext.getString(R.string.aether_missing))
        }
        if (profile.isLantern && !LanternController.isSupported(appContext)) {
            return Plan.Failure(appContext.getString(R.string.lantern_missing))
        }
        if (profile.isGeph && !GephController.isSupported(appContext)) {
            return Plan.Failure(appContext.getString(R.string.geph_missing))
        }
        if (profile.isFirefox && configRepository.storedFirefoxAuth(profile.subscriptionId) == null) {
            return Plan.Failure(appContext.getString(R.string.firefox_no_session))
        }
        if (profile.isWsTunnel && !WsTunnelController.isSupported(appContext)) {
            return Plan.Failure(appContext.getString(R.string.wstunnel_missing))
        }
        // Rakhsh runs alone on its embedded core: a missing core or an
        // invalid stored entry config is an explicit failure, never a
        // silent fall-through to the Xray link path.
        RakhshMeta.parse(profile.note)?.let { meta ->
            RakhshToml.validate(meta.toml)?.let { problem ->
                return Plan.Failure(appContext.getString(R.string.rakhsh_invalid, problem))
            }
            if (!RakhshNativeBridge.isSupported(appContext)) {
                return Plan.Failure(appContext.getString(R.string.rakhsh_missing))
            }
        }
        val kind = if (aetherChain != null) VpnManager.KIND_CROSS_CHAIN else engineKindOf(profile)
        val configJson = try {
            when {
                aetherChain != null -> buildCrossChainWrapper(aetherChain.inner, aetherChain.outer)
                kind == VpnManager.KIND_CROSS_CHAIN -> buildCrossChainWrapper(profile)
                else -> engineConfigOf(profile, resolveServers = kind == VpnManager.KIND_XRAY)
            }
        } catch (e: Exception) {
            return Plan.Failure(messageFor(e))
        }
        dev.cluvex.zedsecure.domain.config.ImportedListeners.report(profile)
        val settings = settingsRepository.settings.value

        val proxyOnly = allowProxyOnly && settings.runMode == RunMode.ProxyOnly &&
            (kind == VpnManager.KIND_XRAY || kind in PROXY_ENGINES)
        return Plan.Start(
            configJson = configJson,
            remark = if (profile.isAutoSelect) autoSelectRemark(profile) else profile.name,
            kind = kind,
            socksPort = settings.effectiveLocalProxyPort,
            proxyOnly = proxyOnly,
            engine = if (kind == KIND_RAKHSH) "Rakhsh" else profile.engineLabel,
        )
    }

    private fun autoSelectRemark(profile: VpnProfile): String {
        val group = when (profile.autoSelectSettings()?.subscriptionId) {
            null -> appContext.getString(R.string.auto_group_all_short)
            "" -> appContext.getString(R.string.auto_group_manual_short)
            else -> profile.name
        }
        return appContext.getString(R.string.auto_notif_remark, group)
    }

    private fun messageFor(e: Exception): String = when (e) {
        is UnsupportedTransportException -> appContext.getString(R.string.transport_unsupported, e.transport)

        is dev.cluvex.zedsecure.crypto.ZsxLegacyException -> appContext.getString(R.string.zsx_legacy)
        is dev.cluvex.zedsecure.crypto.ZsxExpiredException -> appContext.getString(R.string.zsx_expired)

        is dev.cluvex.zedsecure.data.config.ProxyChainMemberMissingException ->
            appContext.getString(R.string.chain_member_missing, e.missing.joinToString(", "))

        is dev.cluvex.zedsecure.data.config.CrossChainUnsupportedException ->
            if (e.reason == dev.cluvex.zedsecure.data.config.CrossChainUnsupportedException.CARRIER) {
                appContext.getString(R.string.crosschain_bad_carrier, e.engine)
            } else {
                appContext.getString(R.string.crosschain_bad_dialer, e.engine)
            }

        is dev.cluvex.zedsecure.data.config.CrossChainUdpUnsupportedException ->
            appContext.getString(R.string.crosschain_udp_unsupported, e.protocol, e.carrier)
        is dev.cluvex.zedsecure.domain.config.UdpHopUnsupportedException ->
            appContext.getString(R.string.chain_udp_hop_unsupported, e.member, e.previous)
        is dev.cluvex.zedsecure.domain.config.ServerlessHopException -> appContext.getString(
            when (e.reason) {
                dev.cluvex.zedsecure.domain.config.ServerlessHopException.Reason.NotFirst -> R.string.chain_serverless_not_first
                dev.cluvex.zedsecure.domain.config.ServerlessHopException.Reason.NoServer -> R.string.chain_serverless_no_server
                dev.cluvex.zedsecure.domain.config.ServerlessHopException.Reason.NoDirectOutbound -> R.string.chain_serverless_no_direct
            },
        )
        is dev.cluvex.zedsecure.domain.config.AutoSelectNoMembersException ->
            appContext.getString(if (e.excluded > 0) R.string.auto_all_excluded else R.string.auto_no_members)
        else -> appContext.getString(R.string.config_invalid)
    }

    fun engineKindOf(profile: VpnProfile): String = when {
        RakhshMeta.parse(profile.note) != null -> KIND_RAKHSH
        profile.isCrossChain -> VpnManager.KIND_CROSS_CHAIN
        profile.psiphonSettings() != null -> VpnManager.KIND_PSIPHON
        profile.dnsTunnelSettings()?.isDohOnly == true -> VpnManager.KIND_XRAY
        profile.dnsTunnelSettings() != null -> VpnManager.KIND_DNS_TUNNEL
        profile.masterDnsSettings() != null -> VpnManager.KIND_MASTERDNS
        profile.openConnectSettings() != null -> VpnManager.KIND_OPENCONNECT
        profile.ikev2Settings() != null -> VpnManager.KIND_IKEV2
        profile.isTor -> VpnManager.KIND_TOR
        profile.sshSettings() != null -> VpnManager.KIND_SSH
        profile.sniSpoofSettings() != null -> VpnManager.KIND_SNISPOOF
        profile.isSingBoxConfig -> VpnManager.KIND_SINGBOX
        profile.isAether -> VpnManager.KIND_AETHER
        profile.isLantern -> VpnManager.KIND_LANTERN
        profile.isGeph -> VpnManager.KIND_GEPH
        profile.isFirefox -> VpnManager.KIND_FIREFOX
        profile.isWsTunnel -> VpnManager.KIND_WSTUNNEL
        else -> VpnManager.KIND_XRAY
    }

    private fun engineConfigOf(
        profile: VpnProfile,
        carrier: Boolean = false,
        resolveServers: Boolean = false,
    ): String {
        RakhshMeta.parse(profile.note)?.let { meta ->
            // Route + full entry TOML; the service promotes the route,
            // moves the loopback inbound to its SOCKS port and hands
            // the runtime copy to the embedded core.
            return org.json.JSONObject().apply {
                put("carrier", meta.route.carrier)
                put("address", meta.route.address)
                put("toml", meta.toml)
            }.toString()
        }
        profile.sniSpoofSettings()?.let { sniSpoof ->
            val geoReady = GeoAssetsRepository(appContext).allPresent()
            val xray = profile.toXrayConfigJson(
                settingsRepository.settings.value.buildOptions(geoReady, carrier),
            )
            return org.json.JSONObject().apply {
                put("xray", org.json.JSONObject(xray))
                put("sni", org.json.JSONObject().apply {
                    put("fakeSni", sniSpoof.fakeSni)
                    put("cleanIp", sniSpoof.cleanIp)
                })
            }.toString()
        }
        if (profile.isTor) return "tor"
        // The selection travels as the engine config: blank tag = auto,
        // a tag pins the core to that one radiance server (-server).
        profile.lanternSettings()?.let {
            return kotlinx.serialization.json.Json.encodeToString(
                ProfileSource.Lantern.serializer(), it,
            )
        }
        profile.gephSettings()?.let { settings ->
            // The secret is unsealed here, at plan time, and travels
            // only in the engine config to the service (same handoff
            // as every other credential-bearing config); the profile
            // itself never holds it.
            val secret = configRepository.storedGephSecret(profile.subscriptionId)
                ?: throw IllegalStateException("geph profile has no stored account secret")
            if (!GephController.isSupported(appContext)) {
                throw IllegalStateException("geph core is not available on this device")
            }
            return kotlinx.serialization.json.Json.encodeToString(
                dev.cluvex.zedsecure.domain.config.GephProfile.serializer(),
                settings.copy(secret = secret),
            )
        }
        profile.firefoxSettings()?.let { settings ->
            val auth = configRepository.storedFirefoxAuth(profile.subscriptionId)
                ?: throw IllegalStateException("firefox profile has no stored session")
            return org.json.JSONObject().apply {
                put("subId", profile.subscriptionId)
                put(
                    "settings",
                    org.json.JSONObject(
                        kotlinx.serialization.json.Json.encodeToString(
                            dev.cluvex.zedsecure.domain.config.FirefoxProfileSettings.serializer(),
                            settings,
                        ),
                    ),
                )
                put("auth", org.json.JSONObject(auth.toStoredJson()))
            }.toString()
        }
        profile.wsTunnelSettings()?.let { ws ->
            // Wrapper like SNI spoof: the xray/sing-box config (OpenVPN
            // dialing the local proxy port) plus the sidecar settings.
            val geoReady = GeoAssetsRepository(appContext).allPresent()
            val xray = profile.toXrayConfigJson(
                settingsRepository.settings.value.buildOptions(geoReady, carrier),
            )
            return org.json.JSONObject().apply {
                put("xray", org.json.JSONObject(xray))
                put("ws", org.json.JSONObject(
                    kotlinx.serialization.json.Json.encodeToString(
                        dev.cluvex.zedsecure.domain.config.WsTunnelProfile.serializer(), ws,
                    ),
                ))
            }.toString()
        }
        profile.aetherSettings()?.let {
            return kotlinx.serialization.json.Json.encodeToString(
                dev.cluvex.zedsecure.domain.config.AetherProfile.serializer(), it,
            )
        }
        (profile.source as? dev.cluvex.zedsecure.domain.config.ProfileSource.SingBoxConfig)?.let { src ->

            val s = settingsRepository.settings.value
            return dev.cluvex.zedsecure.domain.config.SingBoxConfigs.prepareForDevice(
                src.json,
                ipv6 = s.enableIpv6,
                device = s.singBoxDeviceOptions(),
                lan = s.lanShare(),
            ).json
        }
        profile.sshSettings()?.let {
            return kotlinx.serialization.json.Json.encodeToString(
                dev.cluvex.zedsecure.domain.config.SshProfile.serializer(), it,
            )
        }
        profile.psiphonSettings()?.let { psiphon ->
            val dataDir = java.io.File(appContext.filesDir, "psiphon").apply { mkdirs() }
            return dev.cluvex.zedsecure.domain.config.PsiphonConfigBuilder.build(
                profile = psiphon,
                dataDirPath = dataDir.absolutePath,
                socksPort = freePort(LocalPorts.PSIPHON_SOCKS),
                httpPort = freePort(LocalPorts.PSIPHON_HTTP),
            )
        }
        profile.masterDnsSettings()?.let {
            return kotlinx.serialization.json.Json.encodeToString(
                dev.cluvex.zedsecure.domain.config.MasterDnsProfile.serializer(), it,
            )
        }
        profile.openConnectSettings()?.let {
            return kotlinx.serialization.json.Json.encodeToString(
                dev.cluvex.zedsecure.domain.config.OpenConnectProfile.serializer(), it,
            )
        }
        profile.ikev2Settings()?.let {
            return kotlinx.serialization.json.Json.encodeToString(
                dev.cluvex.zedsecure.domain.config.Ikev2Profile.serializer(), it,
            )
        }
        profile.dnsTunnelSettings()?.let { dnsTunnel ->
            val s = settingsRepository.settings.value
            if (dnsTunnel.isDohOnly) {
                // Standalone DoH: DNS-only Xray config, direct egress.
                // No tunnel domain/key exists to dial.
                return XrayJsonBuilder.buildDohOnly(
                    dnsTunnel.dohUrl,
                    socksPort = s.effectiveLocalProxyPort,
                    options = s.buildOptions(GeoAssetsRepository(appContext).allPresent(), carrier),
                )
            }
            // Resolvers live inside each config (scanned per config,
            // no shared pool): keep the profile's own list so the
            // controller sees exactly what the sheet saved.
            var effective = dnsTunnel

            val workers = when (s.dnsWorkerMode) {
                "two" -> 2; "three" -> 3; "five" -> 5; else -> 0
            }
            if (workers > 0) {
                effective = effective.copy(
                    resolverMode = dev.cluvex.zedsecure.domain.config.DnsTunnelProfile.MODE_ROUND_ROBIN,
                    rrSpreadCount = workers,
                )
            }
            return kotlinx.serialization.json.Json.encodeToString(
                dev.cluvex.zedsecure.domain.config.DnsTunnelProfile.serializer(), effective,
            )
        }
        val geoReady = GeoAssetsRepository(appContext).allPresent()
        val settings = settingsRepository.settings.value
        if (profile.isAutoSelect) {
            val build = configRepository.buildAutoSelectConfig(
                profile,
                settings.buildOptions(geoReady, carrier),
                settings.autoSelectTuning(),
            )
            AutoSelect.prepare(profile.id, build.memberProfiles)
            return build.json
        }
        val options = settings.buildOptions(geoReady, carrier, if (resolveServers) profile else null)

        return if (profile.proxyChainSettings() != null) {
            configRepository.buildChainConfig(profile, options)
        } else {
            profile.toXrayConfigJson(options)
        }
    }

    private val reserved = mutableSetOf<Int>()

    private fun freePort(preferred: Int): Int = LocalPortPicker.pick(preferred, reserved).also { reserved += it }

    private fun buildCrossChainWrapper(profile: VpnProfile): String {
        val (inner, outer) = configRepository.crossChainMembers(profile)
        return buildCrossChainWrapper(inner, outer)
    }

    /** Over-Aether flag carried in the note meta (Windscribe/Proton). */
    private fun overAetherMeta(profile: VpnProfile): Boolean =
        dev.cluvex.zedsecure.domain.config.WindscribeMeta.parse(profile.note)?.overAether == true ||
            dev.cluvex.zedsecure.domain.config.ProtonMeta.parse(profile.note)?.second == true

    private fun buildCrossChainWrapper(rawInner: VpnProfile, outer: VpnProfile): String {
        // A chained inner must dial through the carrier. System IKEv2
        // cannot (it dials direct), so force it onto sing-box, whose
        // endpoint takes the carrier detour in withCarrierProxy. If the
        // forced form is unusable (certificate auth with only a
        // KeyChain alias, no PEM), fail closed instead of leaking direct.
        val unsealedInner = rawInner.unsealed()
        if (unsealedInner.isSystemIkev2) {
            val settings = unsealedInner.ikev2Settings()
            if (settings == null || !settings.copy(engine = Ikev2Engine.SING_BOX).isValid) {
                dev.cluvex.zedsecure.core.LogBus.append(
                    "E/Aether: chained IKEv2 profile '${unsealedInner.name}' cannot run on " +
                        "sing-box (certificate auth needs PEM material, not a system alias); " +
                        "refusing to dial direct outside the carrier",
                )
                throw IllegalStateException(
                    "chained IKEv2 profile cannot run on sing-box; refusing direct system IKEv2",
                )
            }
            dev.cluvex.zedsecure.core.LogBus.append(
                "I/Aether: chained IKEv2 profile '${unsealedInner.name}' forced to sing-box " +
                    "so it dials via the carrier, not the direct system VPN",
            )
        }
        val inner = unsealedInner.runnable(forceSingBoxIkev2 = true)
        // Stealth/WStunnel has no upstream-proxy setting; as a chain
        // inner it would dial direct around the carrier. Fail closed
        // (alone it stays direct, with the warning in plan()).
        if (inner.isWsTunnel) {
            throw dev.cluvex.zedsecure.data.config.CrossChainUnsupportedException(
                dev.cluvex.zedsecure.data.config.CrossChainUnsupportedException.DIALER, inner.name,
            )
        }
        if (inner.isTor &&
            !dev.cluvex.zedsecure.core.tor.TorConfigBuilder.supportsUpstreamProxy(
                settingsRepository.settings.value,
            )
        ) {
            throw dev.cluvex.zedsecure.data.config.CrossChainUnsupportedException(
                dev.cluvex.zedsecure.data.config.CrossChainUnsupportedException.DIALER, inner.name,
            )
        }
        // Lantern has no upstream-proxy setting, so it can only ever be
        // the carrier; canDialThroughProxy already keeps it out of the
        // picker, this guards hand-built/imported pairs.
        if (inner.isLantern) {
            throw dev.cluvex.zedsecure.data.config.CrossChainUnsupportedException(
                dev.cluvex.zedsecure.data.config.CrossChainUnsupportedException.DIALER, inner.name,
            )
        }
        // Geph likewise: no upstream-proxy setting, direct only. It
        // can be the carrier (outer), never the inner.
        if (inner.isGeph) {
            throw dev.cluvex.zedsecure.data.config.CrossChainUnsupportedException(
                dev.cluvex.zedsecure.data.config.CrossChainUnsupportedException.DIALER, inner.name,
            )
        }
        // The embedded Rakhsh core takes no upstream proxy and is not
        // wired as a chain carrier; it runs alone or not at all.
        if (RakhshMeta.parse(inner.note) != null) {
            throw dev.cluvex.zedsecure.data.config.CrossChainUnsupportedException(
                dev.cluvex.zedsecure.data.config.CrossChainUnsupportedException.DIALER, inner.name,
            )
        }
        if (RakhshMeta.parse(outer.note) != null) {
            throw dev.cluvex.zedsecure.data.config.CrossChainUnsupportedException(
                dev.cluvex.zedsecure.data.config.CrossChainUnsupportedException.CARRIER, outer.name,
            )
        }
        return org.json.JSONObject().apply {
            put("innerKind", engineKindOf(inner))
            put("inner", engineConfigOf(inner))
            put("outerKind", engineKindOf(outer))

            put("outer", engineConfigOf(outer, carrier = true))
        }.toString()
    }

    fun engineFront(
        enginePort: Int,
        onion: Boolean = false,
        udp: Boolean = false,
        egress: XrayJsonBuilder.EngineEgress? = null,
    ): String {
        val settings = settingsRepository.settings.value
        return XrayJsonBuilder.buildEngineFront(
            XrayJsonBuilder.EngineFront(enginePort, onion, udp, egress),
            LocalProxy.SOCKS_PORT,
            settings.buildOptions(GeoAssetsRepository(appContext).allPresent()),
            settings.engineRemoteDns(),
        )
    }

    private fun AppSettings.buildOptions(
        geoReady: Boolean,
        carrier: Boolean = false,
        resolveFor: VpnProfile? = null,
    ): XrayJsonBuilder.BuildOptions {
        val rulesets = RoutingMigration.effectiveRulesets(this)
        val ruleOutbounds = configRepository.resolveRuleOutbounds(rulesets)
        val ruleGroups = if (carrier) emptyMap() else configRepository.resolveRuleGroups(rulesets, autoSelectExcludedCountries.toSet())
        val hosts = if (resolveFor != null && outboundDomainResolve != OutboundDomainResolve.DoNotResolve) {
            resolveServerHosts(physicalServersOf(resolveFor) + ruleOutbounds.values, preferIpv6)
        } else emptyMap()
        return toBuildOptions(
            geoAssetsAvailable = geoReady,
            geoCodes = if (geoReady) GeoCodeReader.readFor(GeoAssetsRepository(appContext).assetDir, rulesets) else null,
            carrier = carrier,
            ruleOutbounds = ruleOutbounds,
            ruleGroups = ruleGroups,
            resolvedServerHosts = hosts,
            networkType = NetworkKind.current(appContext),
        ).let { if (carrier) it.copy(lan = null, appendHttpProxy = false) else it }
    }

    private fun physicalServersOf(profile: VpnProfile): List<ServerConfig> {
        val server = when (profile.source) {
            is ProfileSource.ProxyChain -> profile.proxyChainSettings()?.firstOrNull()
                ?.let { configRepository.profile(it) }
                ?.linkServer
            else -> profile.linkServer
        }
        return listOfNotNull(server)
    }

    private fun resolveServerHosts(servers: Collection<ServerConfig>, preferIpv6: Boolean): Map<String, List<String>> {
        val hosts = servers.map { it.address.trim() }
            .filter { it.isNotEmpty() && !XrayJsonBuilder.isIpLiteral(it) }
            .distinct()
        if (hosts.isEmpty()) return emptyMap()
        val pool = Executors.newFixedThreadPool(hosts.size.coerceAtMost(4))
        return try {
            val pending = hosts.associateWith { host ->
                pool.submit(Callable { guardedLookup(host) })
            }
            val deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(RESOLVE_BUDGET_MS)
            pending.mapNotNull { (host, future) ->
                val left = (deadline - System.nanoTime()).coerceAtLeast(0)
                val addresses = runCatching { future.get(left, TimeUnit.NANOSECONDS) }.getOrNull()
                    ?: return@mapNotNull null
                orderAddresses(addresses, preferIpv6).takeIf { it.isNotEmpty() }?.let { host to it }
            }.toMap()
        } finally {
            pool.shutdownNow()
        }
    }

    private fun guardedLookup(host: String): List<InetAddress> {
        val found = InetAddress.getAllByName(host).toList()
        val clean = found.filterNot { dev.cluvex.zedsecure.domain.config.DnsGuard.isPoisoned(it.hostAddress.orEmpty()) }
        if (clean.isNotEmpty() || found.isEmpty()) return clean
        dev.cluvex.zedsecure.core.LogBus.append(
            "W/DNS: $host resolved to ${found.joinToString { it.hostAddress.orEmpty() }}, a filtering block page; asking DNS over HTTPS instead",
        )
        val real = kotlinx.coroutines.runBlocking { dev.cluvex.zedsecure.domain.config.DnsGuard.lookup(host) }
        if (real == null) {
            dev.cluvex.zedsecure.core.LogBus.append("W/DNS: no clean address for $host; the core resolves it on its own")
            return emptyList()
        }
        dev.cluvex.zedsecure.core.LogBus.append("I/DNS: $host is $real by DNS over HTTPS")
        return listOf(InetAddress.getByName(real))
    }

    private fun orderAddresses(addresses: List<InetAddress>, preferIpv6: Boolean): List<String> {
        val v4 = addresses.filterIsInstance<Inet4Address>().mapNotNull { it.hostAddress }
        if (!preferIpv6) return v4.distinct()
        val v6 = addresses.filterIsInstance<Inet6Address>().mapNotNull { it.hostAddress?.substringBefore('%') }
        return (v6 + v4).distinct()
    }

    companion object {
        private const val RESOLVE_BUDGET_MS = 2_500L

        // Engine kind for Rakhsh profiles (VpnManager has no constant
        // for it yet; the string is the contract with ZedVpnService).
        const val KIND_RAKHSH = "rakhsh"

        val PROXY_ENGINES = setOf(
            VpnManager.KIND_PSIPHON,
            VpnManager.KIND_DNS_TUNNEL,
            VpnManager.KIND_MASTERDNS,
            VpnManager.KIND_TOR,
            VpnManager.KIND_SSH,
            VpnManager.KIND_AETHER,
            VpnManager.KIND_LANTERN,
            VpnManager.KIND_GEPH,
            VpnManager.KIND_FIREFOX,
            KIND_RAKHSH,
        )
    }
}
