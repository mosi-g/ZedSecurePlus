@file:OptIn(androidx.compose.material3.ExperimentalMaterial3Api::class)

package dev.cluvex.zedsecure.ui.servers

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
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
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import dev.cluvex.zedsecure.shared.resources.Res
import dev.cluvex.zedsecure.shared.resources.*
import dev.cluvex.zedsecure.domain.config.VpnProfile
import dev.cluvex.zedsecure.ui.components.PickerField
import dev.cluvex.zedsecure.ui.platform.appVerticalScroll
import org.jetbrains.compose.resources.stringResource

/**
 * Direct vs over-Aether route picker shared by the tunnel sheets that
 * carry their own over-Aether switch (Psiphon, Tor). The chain itself is
 * built internally by the planners; no chain config is ever shown.
 */
/**
 * List of the user's existing Aether configs to carry an over-Aether
 * tunnel. With none, a default MASQUE/HTTP3 Aether is auto-created at
 * connect time (see ConfigRepository.aetherCarrierFor).
 */
@Composable
internal fun AetherProfilePicker(
    aetherProfiles: List<VpnProfile>,
    selectedId: String,
    onSelect: (String) -> Unit,
) {
    if (aetherProfiles.isEmpty()) {
        Text(
            stringResource(Res.string.aether_picker_auto_hint),
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        return
    }
    PickerField(
        label = stringResource(Res.string.aether_picker_label),
        options = aetherProfiles.map { it.id to it.name },
        selected = selectedId.ifBlank { aetherProfiles.first().id },
        onSelect = onSelect,
    )
}

@Composable
internal fun OverAetherPicker(
    overAether: Boolean,
    onSelect: (Boolean) -> Unit,
    aetherProfiles: List<VpnProfile> = emptyList(),
    selectedAetherId: String = "",
    onSelectAether: (String) -> Unit = {},
) {
    PickerField(
        label = stringResource(Res.string.tunnel_route),
        options = listOf(
            false to stringResource(Res.string.tunnel_route_direct),
            true to stringResource(Res.string.tunnel_route_aether),
        ),
        selected = overAether,
        onSelect = onSelect,
    )
    if (overAether) {
        AetherProfilePicker(aetherProfiles, selectedAetherId, onSelectAether)
        Text(
            stringResource(Res.string.tunnel_route_aether_hint),
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}

@Composable
fun TorSheet(
    initialName: String = "",
    initialOverAether: Boolean = false,
    aetherProfiles: List<VpnProfile> = emptyList(),
    initialAetherProfileId: String = "",
    onDismiss: () -> Unit,
    onSave: (name: String, overAether: Boolean, aetherProfileId: String) -> Unit,
) {
    var name by remember { mutableStateOf(initialName) }
    var overAether by remember { mutableStateOf(initialOverAether) }
    var aetherProfileId by remember {
        mutableStateOf(initialAetherProfileId.ifBlank { aetherProfiles.firstOrNull()?.id.orEmpty() })
    }

    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = rememberBottomSheetState(SheetValue.Hidden, setOf(SheetValue.Hidden, SheetValue.Expanded)),
    ) {
        Column(
            Modifier
                .fillMaxWidth()
                .appVerticalScroll(rememberScrollState())
                .imePadding()
                .padding(start = 20.dp, end = 20.dp, bottom = 28.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Text(
                stringResource(Res.string.tor_add_title),
                style = MaterialTheme.typography.titleLarge,
                fontWeight = FontWeight.Bold,
            )

            OutlinedTextField(
                value = name,
                onValueChange = { name = it },
                label = { Text(stringResource(Res.string.manual_remark)) },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
            OverAetherPicker(
                overAether = overAether,
                onSelect = { overAether = it },
                aetherProfiles = aetherProfiles,
                selectedAetherId = aetherProfileId,
                onSelectAether = { aetherProfileId = it },
            )

            Button(
                onClick = { onSave(name.trim(), overAether, aetherProfileId) },
                shape = RoundedCornerShape(18.dp),
                modifier = Modifier.fillMaxWidth().height(54.dp),
            ) {
                Text(stringResource(Res.string.action_save), fontWeight = FontWeight.SemiBold)
            }
        }
    }
}
