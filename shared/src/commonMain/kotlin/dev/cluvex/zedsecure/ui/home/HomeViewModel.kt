package dev.cluvex.zedsecure.ui.home

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import dev.cluvex.zedsecure.core.ConnectionFault
import dev.cluvex.zedsecure.core.CoreProbe
import dev.cluvex.zedsecure.data.net.GeoPreference
import dev.cluvex.zedsecure.data.net.NetworkInfo
import dev.cluvex.zedsecure.data.net.NetworkInfoRepository
import dev.cluvex.zedsecure.domain.config.ProfileCountry
import dev.cluvex.zedsecure.platform.countryDisplayName
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

enum class InfoFocus { Ping, Place }

internal class ServerFlag(val country: String?, val locating: Boolean) {
    val shown: Boolean get() = locating || country != null
}

internal fun serverFlagOf(info: NetworkInfo, serverCountry: String?, showExit: Boolean): ServerFlag =
    if (showExit) {
        // The exit lookup is the truth when it answers, but it is a
        // one-shot network probe: when it comes back empty the known
        // server country still beats a generic placeholder flag.
        val country = info.countryCode ?: serverCountry
        ServerFlag(country, locating = country == null && (info.loading || info.placeLoading))
    } else {
        ServerFlag(serverCountry, locating = false)
    }

private val protonProfileName = Regex("""(?i)^proton\s+([a-z]{2})(?:[-#\s]|$)""")
private val windscribeProfileName = Regex("""(?i)^windscribe\s+([a-z]{2})(?:\s|·|$)""")

/**
 * Country carried by the profile name itself: a flag emoji, Proton's
 * "Proton MX-FREE#16" / "Proton CH#12", or Windscribe's
 * "Windscribe MX · Mexico City · … · WireGuard". Managed profiles do
 * store a countryCode, but the home screen only receives it when the
 * detect-server-location setting is on, so the name is the fallback
 * that is always there.
 */
internal fun profileCountryFromName(name: String?): String? {
    val text = name?.trim().orEmpty()
    if (text.isEmpty()) return null
    ProfileCountry.fromFlag(text)?.let { return it }
    val match = protonProfileName.find(text) ?: windscribeProfileName.find(text) ?: return null
    return match.groupValues[1].uppercase()
}

/**
 * Fill in the exit country from the connected profile when the exit-IP
 * lookup has not produced one, so the flag/board/sheet show the server
 * country instead of a generic placeholder. A lookup result, whenever
 * it arrives, replaces this (it is re-derived from the raw info).
 */
internal fun NetworkInfo.withExitCountryFallback(serverCountry: String?, serverName: String?): NetworkInfo {
    if (!countryCode.isNullOrBlank()) return this
    val fallback = serverCountry?.trim()?.uppercase()?.takeIf { it.length == 2 }
        ?: profileCountryFromName(serverName)
        ?: return this
    return copy(countryCode = fallback, country = country ?: countryDisplayName(fallback))
}

class HomeViewModel(
    private val repository: NetworkInfoRepository = NetworkInfoRepository(),
) : ViewModel() {
    private val _info = MutableStateFlow(NetworkInfo())
    val info = _info.asStateFlow()

    var preferredIpApiUrl: String? = null

    var preferredDelayUrl: String? = null

    private val _expanded = MutableStateFlow(false)
    val expanded = _expanded.asStateFlow()

    private var job: Job? = null
    private var pingJob: Job? = null
    private var placeJob: Job? = null
    private var pingLoopJob: Job? = null

    fun toggleExpanded() {
        _expanded.value = !_expanded.value
        if (_expanded.value) refresh()
    }

    fun openDetails(focus: InfoFocus) {
        _expanded.value = true
        when (focus) {
            InfoFocus.Ping -> refreshPing()
            InfoFocus.Place -> refreshPlace()
        }
    }

    fun closeDetails() {
        _expanded.value = false
    }

    fun refreshPing() {
        if (job?.isActive == true) return
        pingJob?.cancel()
        _info.update { it.copy(pingLoading = true) }
        pingJob = viewModelScope.launch {
            val outcome = withContext(Dispatchers.IO) { repository.health(preferredDelayUrl) }
            _info.update { withHealth(it, outcome).copy(pingLoading = false) }
        }
    }

    /** Keep the ping shown above the flag fresh: probe every
     * four seconds while connected (a probe still in flight is not
     * stacked; the next tick retries). */
    fun startPingLoop() {
        if (pingLoopJob?.isActive == true) return
        pingLoopJob = viewModelScope.launch {
            while (true) {
                if (job?.isActive != true && pingJob?.isActive != true) {
                    pingJob = launch {
                        val outcome = withContext(Dispatchers.IO) {
                            repository.health(preferredDelayUrl)
                        }
                        _info.update { withHealth(it, outcome).copy(pingLoading = false) }
                    }
                }
                delay(4_000)
            }
        }
    }

    fun stopPingLoop() {
        pingLoopJob?.cancel()
        pingLoopJob = null
    }

    fun refreshPlace() {
        if (job?.isActive == true) return
        placeJob?.cancel()
        _info.update { it.copy(placeLoading = true) }
        placeJob = viewModelScope.launch {
            val fresh = withContext(Dispatchers.IO) { repository.fetchInfo(preferredIpApiUrl, force = true) }
            _info.update { withPlace(it, fresh).copy(placeLoading = false) }
        }
    }

    fun refresh(settleDelayMs: Long = 0L, force: Boolean = false, exitKey: String? = _info.value.exitKey) {
        job?.cancel()
        pingJob?.cancel()
        placeJob?.cancel()
        val held = _info.value.takeIf { it.exitKey == exitKey } ?: NetworkInfo(exitKey = exitKey)
        _info.value = held.copy(
            loading = true,
            pingLoading = true,
            placeLoading = true,
            error = null,
            fault = null,
        )
        job = viewModelScope.launch {
            if (settleDelayMs > 0) delay(settleDelayMs)

            // "Connected" is announced as soon as the tunnel interface
            // is up, before a WireGuard handshake (Proton/Windscribe)
            // has necessarily completed, so a single probe round right
            // after connecting can time out on a tunnel that then works
            // fine — and that stale fault / missing exit info used to
            // stick for the whole session. Keep probing for a while and
            // only publish a fault once every attempt has failed. An
            // exit-IP answer is proof the tunnel carries traffic, so it
            // clears the fault even if the delay probe itself timed out
            // (its endpoint may be blocked from the exit country).
            var attempt = 0
            var best: NetworkInfo? = null
            while (true) {
                attempt++
                val health = async(Dispatchers.IO) { repository.health(preferredDelayUrl) }
                val info = async(Dispatchers.IO) {
                    repository.fetchInfo(preferredIpApiUrl, force || attempt > 1)
                }
                val resolved = info.await()
                val h = health.await()
                ensureActive()
                // Keep whatever an earlier attempt in this round did
                // learn, but not the pre-refresh info: a manual refresh
                // of a tunnel that has since died must still fault.
                val merged = resolved.copy(
                    ipv4 = resolved.ipv4 ?: best?.ipv4,
                    ipv6 = resolved.ipv6 ?: best?.ipv6,
                    city = resolved.city ?: best?.city,
                    country = resolved.country ?: best?.country,
                    countryCode = resolved.countryCode ?: best?.countryCode,
                )
                best = merged
                val online = h.ok || merged.ipv4 != null || merged.ipv6 != null ||
                    GeoPreference.hasLocation(merged)
                val done = online || attempt >= MAX_PROBE_ATTEMPTS
                _info.value = merged.copy(
                    loading = !done,
                    pingLoading = !done,
                    placeLoading = !done,
                    pingMs = h.ms.takeIf { it > 0 }?.toInt() ?: merged.pingMs,
                    fault = if (done && !online) faultOf(h.error) else null,
                    exitKey = exitKey,
                )
                if (done) break
                delay(RETRY_DELAY_MS * attempt)
                ensureActive()
            }
        }
    }

    fun clear() {
        stopPingLoop()
        job?.cancel()
        pingJob?.cancel()
        placeJob?.cancel()
        _info.value = NetworkInfo()
        _expanded.value = false
    }

    private fun withHealth(current: NetworkInfo, outcome: CoreProbe.DelayOutcome): NetworkInfo =
        if (outcome.ok) {
            current.copy(pingMs = outcome.ms.toInt(), fault = null)
        } else if (current.ipv4 != null || current.ipv6 != null || GeoPreference.hasLocation(current)) {
            // The exit lookup already proved the tunnel carries
            // traffic; a timed-out delay probe alone is not a fault.
            current.copy(fault = null)
        } else {
            current.copy(fault = faultOf(outcome.error))
        }

    private fun withPlace(current: NetworkInfo, fresh: NetworkInfo): NetworkInfo {
        if (fresh.ipv4 == null && !GeoPreference.hasLocation(fresh)) {
            return current.copy(error = fresh.error ?: current.error)
        }
        return current.copy(
            ipv4 = fresh.ipv4,
            ipv6 = fresh.ipv6,
            isp = fresh.isp,
            city = fresh.city,
            country = fresh.country,
            countryCode = fresh.countryCode,
            error = null,
            fault = null,
            viaTunnel = fresh.viaTunnel,
            underVpn = fresh.underVpn,
        )
    }

    private fun faultOf(error: String?): ConnectionFault? =
        error?.takeIf { it.isNotBlank() }?.let { ConnectionFault.classify(it) }

    private companion object {
        const val RETRY_DELAY_MS = 2_500L
        const val MAX_PROBE_ATTEMPTS = 4
    }
}
