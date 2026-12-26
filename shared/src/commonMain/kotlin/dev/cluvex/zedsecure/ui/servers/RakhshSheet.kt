@file:OptIn(androidx.compose.material3.ExperimentalMaterial3Api::class)

package dev.cluvex.zedsecure.ui.servers

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.SheetValue
import androidx.compose.material3.Text
import androidx.compose.material3.rememberBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.unit.dp
import dev.cluvex.zedsecure.data.config.ConfigRepository
import dev.cluvex.zedsecure.shared.resources.Res
import dev.cluvex.zedsecure.shared.resources.*
import dev.cluvex.zedsecure.ui.platform.LocalPlatform
import dev.cluvex.zedsecure.ui.platform.appVerticalScroll
import org.jetbrains.compose.resources.stringResource

/**
 * Rakhsh account sheet: paste the mosi VPN entry config (TOML). One
 * profile is installed per route (wss / quicv2 / kcp / tcp), each
 * carrying the full TOML plus its route in the note meta; connecting
 * a profile runs the embedded Rakhsh core with that route promoted
 * to primary and the rest as failover. With [existingSubId] pasting
 * a new config replaces the account's routes in place.
 */
@Composable
fun RakhshSheet(
    repository: ConfigRepository,
    existingSubId: String? = null,
    onDismiss: () -> Unit,
    onAdded: () -> Unit,
) {
    if (dev.cluvex.zedsecure.ui.noir.Noir.active) {
        dev.cluvex.zedsecure.ui.noir.NoirSheet(
            onDismiss = onDismiss,
            title = stringResource(Res.string.rakhsh_add_title),
        ) {
            RakhshPanel(
                repository = repository,
                existingSubId = existingSubId,
                onAdded = onAdded,
                showTitle = false,
                modifier = Modifier.fillMaxWidth().imePadding().padding(horizontal = 20.dp),
            )
        }
        return
    }
    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = rememberBottomSheetState(SheetValue.Hidden, setOf(SheetValue.Hidden, SheetValue.Expanded)),
    ) {
        RakhshPanel(
            repository = repository,
            existingSubId = existingSubId,
            onAdded = onAdded,
            showTitle = true,
            modifier = Modifier
                .fillMaxWidth()
                .appVerticalScroll(rememberScrollState())
                .imePadding()
                .padding(start = 20.dp, end = 20.dp, bottom = 28.dp),
        )
    }
}

@Composable
private fun RakhshPanel(
    repository: ConfigRepository,
    existingSubId: String?,
    onAdded: () -> Unit,
    showTitle: Boolean,
    modifier: Modifier = Modifier,
) {
    val platform = LocalPlatform.current
    var toml by remember { mutableStateOf("") }
    var error by remember { mutableStateOf<String?>(null) }

    fun submit() {
        if (toml.isBlank()) return
        error = null
        repository.installRakhshSubscription(toml, existingSubId = existingSubId)
            .onSuccess { onAdded() }
            .onFailure { error = it.message }
    }

    Column(modifier, verticalArrangement = Arrangement.spacedBy(12.dp)) {
        if (showTitle) {
            Text(
                stringResource(Res.string.rakhsh_add_title),
                style = MaterialTheme.typography.titleLarge,
                fontWeight = FontWeight.Bold,
            )
        }
        Text(
            stringResource(Res.string.rakhsh_hint),
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        // Server-side build guide (docs/rakhsh-server.md in the repo):
        // how to stand up the four-route exit this sheet connects to.
        val guideLabel = stringResource(Res.string.rakhsh_server_guide)
        if (dev.cluvex.zedsecure.ui.noir.Noir.active) {
            dev.cluvex.zedsecure.ui.noir.NoirButton(
                text = guideLabel,
                onClick = { platform.openUri(RAKHSH_SERVER_GUIDE_URL) },
                kind = dev.cluvex.zedsecure.ui.noir.NoirButtonKind.Secondary,
                height = 52.dp,
                modifier = Modifier.fillMaxWidth(),
            )
        } else {
            OutlinedButton(
                onClick = { platform.openUri(RAKHSH_SERVER_GUIDE_URL) },
                shape = RoundedCornerShape(18.dp),
                modifier = Modifier.fillMaxWidth().height(54.dp),
            ) {
                Text(guideLabel, fontWeight = FontWeight.SemiBold)
            }
        }
        OutlinedTextField(
            value = toml,
            onValueChange = { toml = it },
            label = { Text(stringResource(Res.string.rakhsh_config_label)) },
            placeholder = { Text("role = \"entry\"\ncarrier = \"wss\"\n…") },
            minLines = 8,
            maxLines = 14,
            textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
            keyboardOptions = KeyboardOptions(
                capitalization = KeyboardCapitalization.None,
                autoCorrectEnabled = false,
            ),
            modifier = Modifier.fillMaxWidth().heightIn(min = 180.dp),
        )
        error?.let { detail ->
            Text(
                stringResource(Res.string.rakhsh_failed),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.error,
            )
            // Validation messages are our own wording and never echo
            // config values, so the detail is safe to show.
            Text(
                detail,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.error,
            )
        }
        val label = stringResource(Res.string.rakhsh_add_routes)
        if (dev.cluvex.zedsecure.ui.noir.Noir.active) {
            dev.cluvex.zedsecure.ui.noir.NoirButton(
                text = label,
                onClick = { submit() },
                kind = dev.cluvex.zedsecure.ui.noir.NoirButtonKind.Accent,
                enabled = toml.isNotBlank(),
                height = 52.dp,
                modifier = Modifier.fillMaxWidth(),
            )
        } else {
            Button(
                onClick = { submit() },
                enabled = toml.isNotBlank(),
                shape = RoundedCornerShape(18.dp),
                modifier = Modifier.fillMaxWidth().height(54.dp),
            ) {
                Text(label, fontWeight = FontWeight.SemiBold)
            }
        }
    }
}

private const val RAKHSH_SERVER_GUIDE_URL =
    "https://github.com/mosi-g/ZedSecurePlus/blob/main/docs/rakhsh-server.md"
