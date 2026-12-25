package dev.cluvex.zedsecure.ui.servers

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import dev.cluvex.zedsecure.data.config.ConfigRepository
import dev.cluvex.zedsecure.domain.config.AmneziaFreeError
import dev.cluvex.zedsecure.domain.config.AmneziaFreeException
import dev.cluvex.zedsecure.shared.resources.Res
import dev.cluvex.zedsecure.shared.resources.*
import kotlinx.coroutines.launch
import org.jetbrains.compose.resources.stringResource

/**
 * Amnezia Free sheet: registers a free Cloudflare WARP account and
 * installs it as AmneziaWG profiles (junk packets, so it connects
 * where plain WARP is fingerprint-blocked), one per endpoint port.
 * Refresh registers a fresh account. Direct / Over Aether like the
 * other accounts.
 */
@Composable
fun AmneziaFreeSheet(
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
    var error by remember { mutableStateOf<String?>(null) }
    var notice by remember { mutableStateOf<String?>(null) }

    val errNetwork = stringResource(Res.string.amnezia_free_err_network)
    val errRate = stringResource(Res.string.amnezia_free_err_rate)
    val errConfig = stringResource(Res.string.amnezia_free_err_config)
    val savedText = stringResource(Res.string.saved)

    fun errorText(e: Exception): String = when (e) {
        is AmneziaFreeException -> when (e.error) {
            AmneziaFreeError.NETWORK, AmneziaFreeError.HTTP -> errNetwork
            AmneziaFreeError.RATE_LIMITED -> errRate
            AmneziaFreeError.CONFIG ->
                errConfig + if (e.detail.isBlank()) "" else " (${e.detail})"
        }
        else -> errNetwork
    }

    fun request() {
        if (busy) return
        busy = true
        error = null
        notice = null
        scope.launch {
            try {
                repository.installAmneziaFreeSubscription(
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
            repository.setAmneziaFreeOverAether(existingSubId, newOverAether, newAetherProfileId)
        }
    }

    AccountSheet(title = Res.string.amnezia_free_add_title, onDismiss = onDismiss) {
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(
                stringResource(Res.string.add_free_badge),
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
        Text(
            stringResource(Res.string.amnezia_free_hint),
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Text(
            stringResource(Res.string.amnezia_free_warning),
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

        if (busy) {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                CircularProgressIndicator()
                Text(stringResource(Res.string.amnezia_free_working))
            }
        }
        error?.let { Text(it, color = MaterialTheme.colorScheme.error) }
        notice?.let { Text(it, color = MaterialTheme.colorScheme.primary) }

        Button(
            onClick = { request() },
            enabled = !busy,
            modifier = Modifier.fillMaxWidth(),
        ) {
            Text(
                stringResource(
                    if (existingSubId == null) {
                        Res.string.amnezia_free_get
                    } else {
                        Res.string.amnezia_free_refresh
                    },
                ),
            )
        }
        if (existingSubId != null) {
            OutlinedButton(
                onClick = onDismiss,
                enabled = !busy,
                modifier = Modifier.fillMaxWidth(),
            ) { Text(stringResource(Res.string.close)) }
        }
    }
}
