package dev.cluvex.zedsecure.domain.config

import kotlinx.serialization.Serializable

/**
 * WS tunnel profile: OpenVPN TCP wrapped by Windscribe's open-source
 * wstunnel proxy (github.com/Windscribe/wstunnel, GPL-3.0), the same
 * core the official client ships. Two modes, exactly theirs:
 *  - [MODE_WSTUNNEL] (type 1): OpenVPN over WebSocket,
 *    remote `wss://host:port/tcp/127.0.0.1/1194`
 *  - [MODE_STEALTH] (type 2): OpenVPN over TLS (stunnel),
 *    remote `https://host:port`
 * The proxy listens on 127.0.0.1:[LOCAL_PORT] and the OpenVPN
 * sing-box fragment in [ovpnFragment] dials that local port, so the
 * filtered line only ever sees the WebSocket/TLS wrapper.
 */
@Serializable
data class WsTunnelProfile(
    val mode: String = MODE_WSTUNNEL,
    val serverHost: String = "",
    val serverPort: Int = 443,
    /** sing-box endpoints fragment (OpenVPN) with remote 127.0.0.1:LOCAL_PORT. */
    val ovpnFragment: String = "",
) {
    val isStealth: Boolean get() = mode == MODE_STEALTH

    val tunnelType: Int get() = if (isStealth) 2 else 1

    fun remoteUrl(): String =
        if (isStealth) "https://$serverHost:$serverPort"
        else "wss://$serverHost:$serverPort/tcp/127.0.0.1/$WS_TUNNEL_PORT"

    companion object {
        const val MODE_WSTUNNEL = "wstunnel"
        const val MODE_STEALTH = "stealth"
        /** Local proxy port, same as the official client's PROXY_TUNNEL_PORT. */
        const val LOCAL_PORT = 65480
        /** Server-side OpenVPN port the WebSocket path forwards to. */
        const val WS_TUNNEL_PORT = 1194
    }
}
