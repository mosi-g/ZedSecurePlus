package dev.cluvex.zedsecure.ui.servers

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.material3.Button
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Slider
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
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
import dev.cluvex.zedsecure.data.net.AmneziaScanProgress
import dev.cluvex.zedsecure.data.net.AmneziaWarpScanner
import dev.cluvex.zedsecure.domain.config.AmneziaIpVersion
import dev.cluvex.zedsecure.domain.config.AmneziaPortMode
import dev.cluvex.zedsecure.domain.config.AmneziaScanSettings
import dev.cluvex.zedsecure.domain.config.AmneziaWarpApi
import dev.cluvex.zedsecure.domain.config.AmneziaWarpException
import dev.cluvex.zedsecure.domain.config.AmneziaWarpPool
import dev.cluvex.zedsecure.domain.config.AmneziaWarpStored
import dev.cluvex.zedsecure.shared.resources.Res
import dev.cluvex.zedsecure.shared.resources.*
import dev.cluvex.zedsecure.ui.components.PickerField
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.jetbrains.compose.resources.stringResource

/**
 * Amnezia account sheet: create a free WARP identity on this device
 * (both Cloudflare registration hosts are tried), then scan
 * endpoints BPB-style — a real WireGuard tunnel through the Xray
 * core with an HTTP delay test inside it — and install the top
 * endpoints as AmneziaWG servers. The identity and scan settings
 * are sealed by the repository, so rescanning (here or via the
 * account refresh button) never re-registers.
 *
 * Rendered through [AccountSheet], so Noir gets its own sheet
 * chrome and Bento / Pixel / Old / Glass the themed modal sheet;
 * the content and controls are the same in every design.
 */
@Composable
fun AmneziaSheet(
    repository: ConfigRepository,
    existingSubId: String? = null,
    onDismiss: () -> Unit,
    onAdded: () -> Unit,
) {
    val scope = rememberCoroutineScope()
    val subscriptions by repository.subscriptions.collectAsStateWithLifecycle()
    val account = existingSubId?.let { id -> subscriptions.firstOrNull { it.id == id } }
        ?: subscriptions.firstOrNull { it.isAmnezia }

    var stored by remember(existingSubId) {
        mutableStateOf(repository.storedAmneziaWarp(existingSubId))
    }
    var settings by remember(existingSubId) {
        mutableStateOf(stored?.settings ?: AmneziaScanSettings())
    }
    var seedText by remember(existingSubId) {
        mutableStateOf(settings.randomSeed?.toString().orEmpty())
    }
    var busy by remember { mutableStateOf(false) }
    var registeringHost by remember { mutableStateOf<String?>(null) }
    var progress by remember { mutableStateOf<AmneziaScanProgress?>(null) }
    var scanJob by remember { mutableStateOf<Job?>(null) }
    var error by remember { mutableStateOf<String?>(null) }
    var scanFoundNone by remember { mutableStateOf(false) }

    val errRateLimited = stringResource(Res.string.amnezia_err_rate_limited)
    val errNetwork = stringResource(Res.string.amnezia_err_network)
    val errRejected = stringResource(Res.string.amnezia_err_rejected)

    fun currentSettings(): AmneziaScanSettings = settings.copy(
        randomSeed = seedText.trim().toLongOrNull(),
    ).sanitized()

    fun install(
        identity: dev.cluvex.zedsecure.domain.config.AmneziaWarpIdentity,
        scored: List<Pair<dev.cluvex.zedsecure.domain.config.AmneziaEndpoint, Double?>>,
    ) {
        repository.installAmneziaSubscription(
            identity = identity,
            scored = scored,
            settings = currentSettings(),
            existingSubId = account?.id,
        )
        stored = repository.storedAmneziaWarp(account?.id)
        onAdded()
    }

    fun scanWith(identity: dev.cluvex.zedsecure.domain.config.AmneziaWarpIdentity) {
        if (busy) return
        busy = true
        error = null
        scanFoundNone = false
        progress = null
        val opts = currentSettings()
        settings = opts
        // Persist settings with the identity even if the scan fails,
        // so a refresh or a reopened sheet scans the same way.
        repository.savePendingAmneziaWarp(AmneziaWarpStored(identity, opts))
        scanJob = scope.launch {
            try {
                val scored = AmneziaWarpScanner.scan(identity, opts) { p ->
                    progress = p
                }
                busy = false
                progress = null
                if (scored.isEmpty()) {
                    scanFoundNone = true
                } else {
                    install(identity, scored.map { it.endpoint to it.medianMs })
                }
            } catch (e: CancellationException) {
                busy = false
                progress = null
                throw e
            } catch (e: Exception) {
                busy = false
                progress = null
                error = errNetwork
            }
        }
    }

    fun createIdentity(thenScan: Boolean) {
        if (busy) return
        busy = true
        error = null
        scanFoundNone = false
        scope.launch {
            try {
                val identity = withContext(Dispatchers.IO) {
                    AmneziaWarpApi.register { host -> registeringHost = host }
                }
                registeringHost = null
                val record = AmneziaWarpStored(identity, currentSettings())
                repository.savePendingAmneziaWarp(record)
                stored = record
                busy = false
                if (thenScan) scanWith(identity)
            } catch (e: CancellationException) {
                registeringHost = null
                busy = false
                throw e
            } catch (e: AmneziaWarpException) {
                registeringHost = null
                busy = false
                error = when (e.error) {
                    AmneziaWarpException.Error.RATE_LIMITED -> errRateLimited
                    AmneziaWarpException.Error.NETWORK -> errNetwork
                    else -> errRejected
                }
            } catch (e: Exception) {
                registeringHost = null
                busy = false
                error = errNetwork
            }
        }
    }

    fun scanAndInstall() {
        val identity = stored?.identity
        if (identity == null) createIdentity(thenScan = true) else scanWith(identity)
    }

    fun installDefaults() {
        val identity = stored?.identity ?: return
        if (busy) return
        runCatching {
            install(
                identity,
                AmneziaWarpPool.SEEDS.take(currentSettings().topCount)
                    .map { it to null },
            )
        }.onFailure { error = errRejected }
    }

    AccountSheet(title = Res.string.amnezia_add_title, onDismiss = onDismiss) {
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(
                stringResource(Res.string.add_free_badge),
                style = MaterialTheme.typography.labelLarge,
                color = MaterialTheme.colorScheme.primary,
                fontWeight = FontWeight.Bold,
            )
            Text(
                stringResource(Res.string.amnezia_free_access),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        Text(
            stringResource(Res.string.amnezia_hint),
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Text(
            stringResource(Res.string.amnezia_note_vpn_off),
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        if (account != null) {
            Text(
                stringResource(Res.string.amnezia_current_servers, account.serverCount),
                style = MaterialTheme.typography.bodyMedium,
            )
        }
        val identity = stored?.identity
        Text(
            if (identity != null) {
                stringResource(
                    Res.string.amnezia_identity_ready,
                    identity.addressV4,
                    identity.registeredViaHost,
                )
            } else {
                stringResource(Res.string.amnezia_no_identity)
            },
            style = MaterialTheme.typography.bodyMedium,
            color = if (identity != null) {
                MaterialTheme.colorScheme.primary
            } else {
                MaterialTheme.colorScheme.onSurfaceVariant
            },
        )

        // ---- Scan settings (same in every design) ----
        Text(
            stringResource(Res.string.amnezia_settings_title),
            style = MaterialTheme.typography.titleMedium,
            fontWeight = FontWeight.Bold,
        )
        Text(
            stringResource(Res.string.amnezia_scan_count, settings.candidateCount),
            style = MaterialTheme.typography.bodyMedium,
        )
        Slider(
            value = settings.candidateCount.toFloat(),
            onValueChange = {
                settings = settings.copy(candidateCount = it.toInt())
            },
            valueRange = 50f..1000f,
            steps = 18,
            enabled = !busy,
        )
        Text(
            stringResource(Res.string.amnezia_top_count, settings.topCount),
            style = MaterialTheme.typography.bodyMedium,
        )
        Slider(
            value = settings.topCount.toFloat(),
            onValueChange = { settings = settings.copy(topCount = it.toInt()) },
            valueRange = 1f..10f,
            steps = 8,
            enabled = !busy,
        )
        PickerField(
            label = stringResource(Res.string.amnezia_ip_version),
            options = listOf(
                AmneziaIpVersion.IPV4 to stringResource(Res.string.info_ipv4),
                AmneziaIpVersion.IPV6 to stringResource(Res.string.info_ipv6),
                AmneziaIpVersion.BOTH to stringResource(Res.string.amnezia_ip_both),
            ),
            selected = settings.ipVersionMode,
            onSelect = { settings = settings.copy(ipVersion = it.name) },
        )
        SwitchRow(
            title = stringResource(Res.string.amnezia_random_pool),
            checked = settings.randomFromPool,
            enabled = !busy,
        ) { settings = settings.copy(randomFromPool = it) }
        if (settings.randomFromPool) {
            OutlinedTextField(
                value = seedText,
                onValueChange = { seedText = it.filter { c -> c.isDigit() || c == '-' } },
                singleLine = true,
                label = { Text(stringResource(Res.string.amnezia_seed_label)) },
                enabled = !busy,
                modifier = Modifier.fillMaxWidth(),
            )
        }
        Text(
            stringResource(Res.string.amnezia_pool_label),
            style = MaterialTheme.typography.bodyMedium,
            fontWeight = FontWeight.Bold,
        )
        CheckRow("162.159.x", settings.pool162, !busy) {
            settings = settings.copy(pool162 = it)
        }
        CheckRow("188.114.x", settings.pool188, !busy) {
            settings = settings.copy(pool188 = it)
        }
        CheckRow("8.x", settings.pool8, !busy) {
            settings = settings.copy(pool8 = it)
        }
        PickerField(
            label = stringResource(Res.string.amnezia_ports_label),
            options = listOf(
                AmneziaPortMode.ALL_BPB to stringResource(Res.string.amnezia_ports_all),
                AmneziaPortMode.WELL_KNOWN to stringResource(Res.string.amnezia_ports_wellknown),
                AmneziaPortMode.FIXED_2408 to stringResource(Res.string.amnezia_ports_fixed),
            ),
            selected = settings.portModeValue,
            onSelect = { settings = settings.copy(portMode = it.name) },
        )
        SwitchRow(
            title = stringResource(Res.string.amnezia_junk),
            checked = settings.junkPackets,
            enabled = !busy,
        ) { settings = settings.copy(junkPackets = it) }
        if (settings.junkPackets) {
            Text(
                stringResource(Res.string.amnezia_junk_count, settings.junkPacketCount),
                style = MaterialTheme.typography.bodyMedium,
            )
            Slider(
                value = settings.junkPacketCount.toFloat(),
                onValueChange = {
                    settings = settings.copy(junkPacketCount = it.toInt())
                },
                valueRange = 1f..10f,
                steps = 8,
                enabled = !busy,
            )
        }
        Text(
            stringResource(Res.string.amnezia_concurrency, settings.concurrency),
            style = MaterialTheme.typography.bodyMedium,
        )
        Slider(
            value = settings.concurrency.toFloat(),
            onValueChange = { settings = settings.copy(concurrency = it.toInt()) },
            valueRange = 4f..24f,
            steps = 4,
            enabled = !busy,
        )
        Text(
            stringResource(Res.string.amnezia_timeout, settings.timeoutMs / 1000),
            style = MaterialTheme.typography.bodyMedium,
        )
        Slider(
            value = (settings.timeoutMs / 1000).toFloat(),
            onValueChange = {
                settings = settings.copy(timeoutMs = it.toInt() * 1000)
            },
            valueRange = 2f..8f,
            steps = 5,
            enabled = !busy,
        )

        // ---- Progress / errors ----
        registeringHost?.let { host ->
            Row(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                CircularProgressIndicator()
                Text(stringResource(Res.string.amnezia_registering, host))
            }
        }
        progress?.let { p ->
            Text(
                stringResource(
                    if (p.stage == 1) {
                        Res.string.amnezia_scanning_stage1
                    } else {
                        Res.string.amnezia_scanning_stage2
                    },
                    p.done, p.total, p.found,
                ),
                style = MaterialTheme.typography.bodyMedium,
            )
            LinearProgressIndicator(
                progress = {
                    if (p.total == 0) 0f else p.done.toFloat() / p.total.toFloat()
                },
                modifier = Modifier.fillMaxWidth(),
            )
        }
        if (scanFoundNone) {
            Text(
                stringResource(Res.string.amnezia_scan_none),
                color = MaterialTheme.colorScheme.error,
                style = MaterialTheme.typography.bodyMedium,
            )
            OutlinedButton(
                onClick = { installDefaults() },
                enabled = !busy && stored != null,
                modifier = Modifier.fillMaxWidth(),
            ) { Text(stringResource(Res.string.amnezia_install_defaults)) }
        }
        error?.let { Text(it, color = MaterialTheme.colorScheme.error) }

        // ---- Actions ----
        if (busy && progress != null) {
            OutlinedButton(
                onClick = { scanJob?.cancel() },
                modifier = Modifier.fillMaxWidth(),
            ) { Text(stringResource(Res.string.action_cancel)) }
        } else {
            Button(
                onClick = { scanAndInstall() },
                enabled = !busy,
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text(
                    stringResource(
                        if (account == null) {
                            Res.string.amnezia_scan_install
                        } else {
                            Res.string.amnezia_rescan
                        },
                        settings.topCount,
                    ),
                )
            }
            OutlinedButton(
                onClick = { createIdentity(thenScan = false) },
                enabled = !busy,
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text(
                    stringResource(
                        if (stored == null) {
                            Res.string.amnezia_create_identity
                        } else {
                            Res.string.amnezia_recreate_identity
                        },
                    ),
                )
            }
            if (account != null) {
                OutlinedButton(
                    onClick = onDismiss,
                    enabled = !busy,
                    modifier = Modifier.fillMaxWidth(),
                ) { Text(stringResource(Res.string.close)) }
            }
        }
    }
}

@Composable
private fun SwitchRow(
    title: String,
    checked: Boolean,
    enabled: Boolean,
    onCheckedChange: (Boolean) -> Unit,
) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween,
    ) {
        Text(title, style = MaterialTheme.typography.bodyMedium)
        Switch(checked = checked, onCheckedChange = onCheckedChange, enabled = enabled)
    }
}

@Composable
private fun CheckRow(
    title: String,
    checked: Boolean,
    enabled: Boolean,
    onCheckedChange: (Boolean) -> Unit,
) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Checkbox(checked = checked, onCheckedChange = onCheckedChange, enabled = enabled)
        Text(title, style = MaterialTheme.typography.bodyMedium)
    }
}
