package dev.cluvex.zedsecure.domain.config

import kotlinx.serialization.Serializable

@Serializable
data class DnsTunnelProfile(

    val engine: String,

    val domain: String,

    val publicKey: String,

    val dnsttCompat: Boolean = false,

    val dnsTransport: String = TRANSPORT_UDP,

    val resolvers: String = "",

    val dohUrl: String = "",

    val resolverMode: String = MODE_FANOUT,

    val rrSpreadCount: Int = 3,

    val authoritative: Boolean = false,

    val autoTune: Boolean = false,

    val dnsPayloadSize: Int = 100,

    val recordType: String = "txt",

    val maxQnameLen: Int = 101,

    val rps: Double = 0.0,
    val idleTimeout: Int = 0,
    val keepalive: Int = 0,
    val udpTimeout: Int = 0,
    val maxNumLabels: Int = 0,
    val clientIdSize: Int = 0,

    val socksUser: String = "",
    val socksPass: String = "",

    val sshEnabled: Boolean = false,

    val sshHost: String = "",
    val sshPort: Int = 22,
    val sshUsername: String = "",
    val sshPassword: String = "",

    val sshAuthType: String = AUTH_PASSWORD,
    val sshPrivateKey: String = "",
    val sshKeyPassphrase: String = "",
    val sshHostKey: String = "",

    val forwardDnsThroughSsh: Boolean = false,

    /** CottenDNS DATA_ENCRYPTION_METHOD (0..5), carried by the
     *  whitedns.profile encryption_method field; must match the
     *  server or the tunnel never handshakes. Default 1 is the
     *  core's own default for profiles that do not carry it. */
    val encryptionMethod: Int = 1,
) {
    val isSoar: Boolean get() = engine == ENGINE_SOAR
    val isCottenDns: Boolean get() = engine == ENGINE_COTTENDNS

    /** Standalone DoH profile: DNS-only, no tunnel
     *  domain/key. Legacy profiles saved as a tunnel engine with the
     *  DoH transport and no domain are the same thing. */
    val isDohOnly: Boolean
        get() = engine == ENGINE_DOH || (dnsTransport == TRANSPORT_DOH && domain.isBlank())

    /** Display label for [engine] (DNSTT, Soar, ...). */
    val engineLabel: String get() = labelOf(engine)

    /** False for a saved profile whose engine this app no longer ships;
     *  such a profile must not be run as some other engine. */
    val isSupported: Boolean
        get() = isDohOnly || ENGINES.any { it.first == engine.trim().lowercase() } ||
            engine.trim().lowercase() in setOf("", "cotten", "cotton", "cottondns")

    fun dnsAddress(): String {
        val list = resolvers.split(',', '\n').map { it.trim() }.filter { it.isNotEmpty() }
        return when (dnsTransport) {
            TRANSPORT_DOH -> dohUrl.trim().ifBlank { "https://dns.google/dns-query" }
            TRANSPORT_TCP -> list.ifEmpty { listOf("8.8.8.8") }
                .joinToString(",") { "tcp://" + withPort(it, 53) }
            TRANSPORT_DOT -> list.ifEmpty { listOf("8.8.8.8") }
                .joinToString(",") { "tls://" + withDotPort(it) }
            else -> list.ifEmpty { listOf("8.8.8.8") }.joinToString(",") { withPort(it, 53) }
        }
    }

    private fun withPort(hostPort: String, default: Int): String {
        val hasPort = if (hostPort.startsWith("[")) hostPort.contains("]:") else hostPort.contains(":")
        return if (hasPort) hostPort else "$hostPort:$default"
    }

    private fun withDotPort(hostPort: String): String {
        val idx = if (hostPort.startsWith("[")) hostPort.indexOf("]:").let { if (it < 0) -1 else it + 1 }
        else hostPort.lastIndexOf(':')
        if (idx < 0) return "$hostPort:853"
        val port = hostPort.substring(idx + 1).toIntOrNull()
        return if (port == null || port == 53) hostPort.substring(0, idx) + ":853" else hostPort
    }

    companion object {
        const val ENGINE_DNSTT = "dnstt"
        const val ENGINE_SOAR = "soar"
        const val ENGINE_COTTENDNS = "cottendns"
        const val ENGINE_DOH = "doh"

        /** Every engine the manual picker offers, value to display label.
         *  MasterDNS is not here: it has its own profile type and sheet.
         *  DoH is not here either: it is a standalone DNS-only profile
         *  with its own add entry, not a tunnel engine. */
        val ENGINES = listOf(
            ENGINE_DNSTT to "DNSTT",
            ENGINE_SOAR to "Soar",
            ENGINE_COTTENDNS to "CottenDNS",
        )

        fun labelOf(engine: String): String = when (engine.trim().lowercase()) {
            ENGINE_DNSTT, "" -> "DNSTT"
            ENGINE_SOAR -> "Soar"
            ENGINE_COTTENDNS, "cotten", "cottondns", "cotton" -> "CottenDNS"
            ENGINE_DOH -> "DoH"
            "masterdns", "master" -> "MasterDNS"
            else -> "Unsupported"
        }

        const val AUTH_PASSWORD = "password"
        const val AUTH_KEY = "key"

        const val TRANSPORT_UDP = "udp"
        const val TRANSPORT_TCP = "tcp"
        const val TRANSPORT_DOT = "dot"
        const val TRANSPORT_DOH = "doh"

        const val MODE_FANOUT = "fanout"
        const val MODE_ROUND_ROBIN = "roundrobin"

        /** Transports a tunnel engine can pick. DoH is deliberately
         *  absent: standalone DoH is its own profile (ENGINE_DOH), so
         *  no tunnel form shows the DoH block inside it. */
        val TRANSPORTS = listOf(
            TRANSPORT_UDP to "UDP", TRANSPORT_TCP to "TCP", TRANSPORT_DOT to "DoT",
        )
        val RESOLVER_MODES = listOf(MODE_FANOUT to "Reliable", MODE_ROUND_ROBIN to "Fast")
        val RECORD_TYPES = listOf("txt", "cname", "a", "aaaa", "mx", "ns", "srv", "null", "caa")

        val PAYLOAD_PRESETS = listOf(0, 100, 80, 60, 50)
    }
}
