@file:OptIn(androidx.compose.material3.ExperimentalMaterial3Api::class)

package dev.cluvex.zedsecure.ui.servers

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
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
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import dev.cluvex.zedsecure.data.config.ConfigRepository
import dev.cluvex.zedsecure.shared.resources.Res
import dev.cluvex.zedsecure.shared.resources.*
import dev.cluvex.zedsecure.ui.platform.appVerticalScroll
import kotlinx.coroutines.launch
import org.jetbrains.compose.resources.stringResource

/**
 * WhiteDNS/Soar account sheet: paste the panel subscription link
 * (`https://panel/sub/<token>`), the configs are fetched (base64 or
 * plain soar:// / cottendns:// / masterdns:// lines) and installed
 * as a kind=whitedns account subscription. With [existingSubId] the
 * same sheet re-fetches/replaces that account's link.
 */
@Composable
fun WhiteDnsSheet(
    repository: ConfigRepository,
    existingSubId: String? = null,
    initialUrl: String = "",
    onDismiss: () -> Unit,
    onAdded: () -> Unit,
) {
    if (dev.cluvex.zedsecure.ui.noir.Noir.active) {
        dev.cluvex.zedsecure.ui.noir.NoirSheet(
            onDismiss = onDismiss,
            title = stringResource(Res.string.whitedns_add_title),
        ) {
            WhiteDnsPanel(
                repository = repository,
                existingSubId = existingSubId,
                initialUrl = initialUrl,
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
        WhiteDnsPanel(
            repository = repository,
            existingSubId = existingSubId,
            initialUrl = initialUrl,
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
private fun WhiteDnsPanel(
    repository: ConfigRepository,
    existingSubId: String?,
    initialUrl: String,
    onAdded: () -> Unit,
    showTitle: Boolean,
    modifier: Modifier = Modifier,
) {
    val scope = rememberCoroutineScope()
    var url by remember { mutableStateOf(initialUrl) }
    var busy by remember { mutableStateOf(false) }
    var failed by remember { mutableStateOf(false) }

    fun submit() {
        val link = url.trim()
        if (busy || link.isEmpty()) return
        busy = true
        failed = false
        scope.launch {
            // The link carries the account token: failures are shown
            // generically, never with an exception message that could
            // echo the URL back into the UI or a screenshot.
            repository.installWhiteDnsSubscription(link, existingSubId = existingSubId)
                .onSuccess { onAdded() }
                .onFailure { failed = true }
            busy = false
        }
    }

    Column(modifier, verticalArrangement = Arrangement.spacedBy(12.dp)) {
        if (showTitle) {
            Text(
                stringResource(Res.string.whitedns_add_title),
                style = MaterialTheme.typography.titleLarge,
                fontWeight = FontWeight.Bold,
            )
        }
        Text(
            stringResource(Res.string.whitedns_hint),
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        OutlinedTextField(
            value = url,
            onValueChange = { url = it },
            label = { Text(stringResource(Res.string.whitedns_link_label)) },
            placeholder = { Text("https://panel/sub/…") },
            singleLine = true,
            enabled = !busy,
            keyboardOptions = KeyboardOptions(
                keyboardType = KeyboardType.Uri,
                capitalization = KeyboardCapitalization.None,
                autoCorrectEnabled = false,
            ),
            modifier = Modifier.fillMaxWidth(),
        )
        if (failed) {
            Text(
                stringResource(Res.string.whitedns_failed),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.error,
            )
        }
        val label = stringResource(
            if (busy) Res.string.whitedns_fetching else Res.string.whitedns_fetch_add,
        )
        if (dev.cluvex.zedsecure.ui.noir.Noir.active) {
            dev.cluvex.zedsecure.ui.noir.NoirButton(
                text = label,
                onClick = { submit() },
                kind = dev.cluvex.zedsecure.ui.noir.NoirButtonKind.Accent,
                enabled = !busy && url.isNotBlank(),
                busy = busy,
                height = 52.dp,
                modifier = Modifier.fillMaxWidth(),
            )
        } else {
            Button(
                onClick = { submit() },
                enabled = !busy && url.isNotBlank(),
                shape = RoundedCornerShape(18.dp),
                modifier = Modifier.fillMaxWidth().height(54.dp),
            ) {
                if (busy) {
                    CircularProgressIndicator(modifier = Modifier.size(18.dp), strokeWidth = 2.dp)
                    Spacer(Modifier.size(8.dp))
                }
                Text(label, fontWeight = FontWeight.SemiBold)
            }
        }
    }
}
