package dev.cluvex.zedsecure.ui.servers

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.material3.Button
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import dev.cluvex.zedsecure.data.config.ConfigRepository
import dev.cluvex.zedsecure.domain.config.VpnGate
import dev.cluvex.zedsecure.shared.resources.Res
import dev.cluvex.zedsecure.shared.resources.*
import dev.cluvex.zedsecure.ui.components.PickerField
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import org.jetbrains.compose.resources.stringResource

/**
 * VPN Gate sheet: the volunteer warning first, then the live relay
 * list with sort (score / ping / speed) and a country filter. The
 * user ticks relays or takes the top N; installs replace the one
 * VPN Gate account in place. Direct / Over Aether is the account
 * mode, applied immediately for an installed account.
 */
@Composable
fun VpnGateSheet(
    repository: ConfigRepository,
    existingSubId: String? = null,
    initialOverAether: Boolean = false,
    initialAetherProfileId: String = "",
    onDismiss: () -> Unit,
    onAdded: () -> Unit,
) {
    val scope = rememberCoroutineScope()
    val subscriptions by repository.subscriptions.collectAsStateWithLifecycle()
    val account = existingSubId?.let { id -> subscriptions.firstOrNull { it.id == id } }
    val aetherProfiles = remember { repository.aetherProfiles() }

    var servers by remember { mutableStateOf<List<VpnGate.Server>>(emptyList()) }
    var selected by remember { mutableStateOf<Set<String>>(emptySet()) }
    var sort by remember { mutableStateOf(VpnGate.Sort.SCORE) }
    var country by remember { mutableStateOf("") }
    var overAether by remember {
        mutableStateOf(account?.windscribeOverAether ?: initialOverAether)
    }
    var aetherProfileId by remember {
        mutableStateOf(
            (account?.aetherProfileId ?: initialAetherProfileId)
                .ifBlank { aetherProfiles.firstOrNull()?.id.orEmpty() },
        )
    }
    var busy by remember { mutableStateOf(false) }
    var fetchJob by remember { mutableStateOf<Job?>(null) }
    var error by remember { mutableStateOf<String?>(null) }
    var notice by remember { mutableStateOf<String?>(null) }

    val errNetwork = stringResource(Res.string.vpngate_err_network)
    val errNoServers = stringResource(Res.string.vpngate_err_no_servers)
    val errBadConfig = stringResource(Res.string.vpngate_err_bad_config)
    val savedText = stringResource(Res.string.saved)
    val allCountriesText = stringResource(Res.string.vpngate_all_countries)

    fun errorText(e: Exception): String = when (e) {
        is VpnGate.VpnGateException -> when (e.error) {
            VpnGate.Error.NETWORK -> errNetwork
            VpnGate.Error.NO_SERVERS -> errNoServers
            VpnGate.Error.BAD_LIST, VpnGate.Error.BAD_CONFIG -> errBadConfig
        }
        else -> errNetwork
    }

    fun fetch() {
        if (busy) return
        busy = true
        error = null
        fetchJob = scope.launch {
            try {
                servers = repository.fetchVpnGateServers(sort)
            } catch (e: kotlinx.coroutines.CancellationException) {
                error = errNetwork
            } catch (e: Exception) {
                error = errorText(e)
            } finally {
                busy = false
                fetchJob = null
            }
        }
    }

    fun cancelFetch() {
        fetchJob?.cancel()
        fetchJob = null
        busy = false
    }

    LaunchedEffect(Unit) { fetch() }

    fun install(picked: List<VpnGate.Server>) {
        if (busy || picked.isEmpty()) return
        busy = true
        error = null
        notice = null
        scope.launch {
            try {
                repository.installVpnGateSubscription(
                    servers = picked,
                    overAether = overAether,
                    existingSubId = existingSubId,
                    aetherProfileId = aetherProfileId,
                )
                if (existingSubId == null) onAdded() else notice = savedText
            } catch (e: Exception) {
                error = errorText(e)
            } finally {
                busy = false
            }
        }
    }

    fun applyMode(newOverAether: Boolean, newAetherProfileId: String) {
        overAether = newOverAether
        aetherProfileId = newAetherProfileId
        if (existingSubId != null) {
            repository.setVpnGateOverAether(existingSubId, newOverAether, newAetherProfileId)
        }
    }

    val countries = remember(servers) {
        servers.map { it.countryShort to it.countryLong }
            .distinctBy { it.first }
            .sortedBy { it.second }
    }
    val shown = remember(servers, sort, country) {
        VpnGate.sorted(
            servers.filter {
                country.isBlank() || it.countryShort.equals(country, ignoreCase = true)
            },
            sort,
        )
    }

    AccountSheet(title = Res.string.vpngate_add_title, onDismiss = onDismiss) {
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(
                stringResource(Res.string.vpngate_volunteer_badge),
                style = MaterialTheme.typography.labelLarge,
                color = MaterialTheme.colorScheme.primary,
                fontWeight = FontWeight.Bold,
            )
            if (account != null) {
                Text(
                    stringResource(Res.string.servers_count, account.serverCount),
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
        // The volunteer warning, before any install button.
        Text(
            stringResource(Res.string.vpngate_warning),
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.error,
        )

        Text(
            stringResource(Res.string.windscribe_mode),
            style = MaterialTheme.typography.labelLarge,
        )
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            FilterChip(
                selected = !overAether,
                onClick = { applyMode(false, aetherProfileId) },
                label = { Text(stringResource(Res.string.windscribe_mode_direct)) },
            )
            FilterChip(
                selected = overAether,
                onClick = { applyMode(true, aetherProfileId) },
                label = { Text(stringResource(Res.string.windscribe_mode_aether)) },
            )
        }
        if (overAether) {
            AetherProfilePicker(aetherProfiles, aetherProfileId) { applyMode(true, it) }
        }

        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            FilterChip(
                selected = sort == VpnGate.Sort.SCORE,
                onClick = { sort = VpnGate.Sort.SCORE },
                label = { Text(stringResource(Res.string.vpngate_sort_score)) },
            )
            FilterChip(
                selected = sort == VpnGate.Sort.PING,
                onClick = { sort = VpnGate.Sort.PING },
                label = { Text(stringResource(Res.string.vpngate_sort_ping)) },
            )
            FilterChip(
                selected = sort == VpnGate.Sort.SPEED,
                onClick = { sort = VpnGate.Sort.SPEED },
                label = { Text(stringResource(Res.string.vpngate_sort_speed)) },
            )
        }
        if (countries.isNotEmpty()) {
            PickerField(
                label = stringResource(Res.string.vpngate_country_label),
                options = listOf("" to allCountriesText) +
                    countries.map { (code, name) -> code to "$name ($code)" },
                selected = country,
                onSelect = { country = it },
            )
        }

        if (busy) {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                CircularProgressIndicator()
                Text(stringResource(Res.string.vpngate_working))
            }
        }
        error?.let { Text(it, color = MaterialTheme.colorScheme.error) }
        notice?.let { Text(it, color = MaterialTheme.colorScheme.primary) }

        // While fetching this is Cancel, and Mode/sort above stay
        // usable: a slow list must never lock the whole sheet.
        OutlinedButton(
            onClick = { if (busy) cancelFetch() else fetch() },
            modifier = Modifier.fillMaxWidth(),
        ) {
            Text(
                stringResource(
                    if (busy) Res.string.action_cancel else Res.string.vpngate_fetch,
                ),
            )
        }
        Button(
            onClick = { install(shown.take(VpnGate.DEFAULT_TOP_N)) },
            enabled = !busy && shown.isNotEmpty(),
            modifier = Modifier.fillMaxWidth(),
        ) {
            Text(stringResource(Res.string.vpngate_add_top, VpnGate.DEFAULT_TOP_N))
        }
        Button(
            onClick = { install(shown.filter { it.hostName in selected }) },
            enabled = !busy && selected.isNotEmpty(),
            modifier = Modifier.fillMaxWidth(),
        ) {
            Text(stringResource(Res.string.vpngate_add_selected, selected.size))
        }

        if (shown.isNotEmpty()) {
            Text(
                stringResource(Res.string.vpngate_list_count, shown.size),
                style = MaterialTheme.typography.labelLarge,
            )
            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                shown.take(100).forEach { server ->
                    val checked = server.hostName in selected
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable {
                                selected = if (checked) {
                                    selected - server.hostName
                                } else {
                                    selected + server.hostName
                                }
                            },
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Checkbox(
                            checked = checked,
                            onCheckedChange = { on ->
                                selected = if (on) {
                                    selected + server.hostName
                                } else {
                                    selected - server.hostName
                                }
                            },
                        )
                        Column(Modifier.weight(1f)) {
                            Text(
                                "${server.countryLong} · ${server.hostName}",
                                style = MaterialTheme.typography.bodyMedium,
                                maxLines = 1,
                            )
                            Text(
                                stringResource(
                                    Res.string.vpngate_server_meta,
                                    server.pingMs?.toString() ?: "—",
                                    server.speedMbps.toInt(),
                                    server.logType.ifBlank { "—" },
                                ),
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                maxLines = 1,
                            )
                        }
                    }
                }
            }
            if (shown.size > 100) {
                Text(
                    stringResource(Res.string.vpngate_list_truncated, 100),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
        if (existingSubId != null) {
            OutlinedButton(
                onClick = onDismiss,
                modifier = Modifier.fillMaxWidth(),
            ) { Text(stringResource(Res.string.close)) }
        }
    }
}
