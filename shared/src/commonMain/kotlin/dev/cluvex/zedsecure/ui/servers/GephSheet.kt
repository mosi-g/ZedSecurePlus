package dev.cluvex.zedsecure.ui.servers

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.material3.Button
import androidx.compose.material3.FilterChip
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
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
import dev.cluvex.zedsecure.domain.config.GephExit
import dev.cluvex.zedsecure.domain.config.GephProfile
import dev.cluvex.zedsecure.platform.GephBridge
import dev.cluvex.zedsecure.platform.GephSecretCheck
import dev.cluvex.zedsecure.shared.resources.Res
import dev.cluvex.zedsecure.shared.resources.*
import dev.cluvex.zedsecure.ui.components.PickerField
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.jetbrains.compose.resources.stringResource

/**
 * Geph account sheet: create a free account in one tap (the core
 * solves the broker proof-of-work; progress is shown, it can take a
 * while) or paste an existing account secret, which is validated
 * against the broker before anything is installed. The secret is
 * sealed by the repository and never shown again. Exit pin is
 * Auto or one country from the broker list (free exits only are
 * offered as pins for a free account). Geph dials direct only —
 * the core has no upstream-proxy setting, so there is deliberately
 * no Direct/Over-Aether picker here, just the note saying so.
 *
 * With [existingSubId] this is the check-account sheet: it stays
 * open, shows the pin, and pin changes / re-validation apply in
 * place; only a brand-new account calls [onAdded] and closes.
 */
@Composable
fun GephSheet(
    repository: ConfigRepository,
    existingSubId: String? = null,
    onDismiss: () -> Unit,
    onAdded: () -> Unit,
) {
    val scope = rememberCoroutineScope()
    val subscriptions by repository.subscriptions.collectAsStateWithLifecycle()
    val profiles by repository.profiles.collectAsStateWithLifecycle()
    val account = existingSubId?.let { id -> subscriptions.firstOrNull { it.id == id } }
    val currentSettings = remember(existingSubId, profiles) {
        profiles.firstOrNull { it.subscriptionId == existingSubId }?.gephSettings()
    }
    var exitCountry by remember(existingSubId) {
        mutableStateOf(currentSettings?.exitCountry.orEmpty())
    }
    var exits by remember { mutableStateOf<List<GephExit>>(emptyList()) }
    var secretInput by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    var registering by remember { mutableStateOf(false) }
    var progress by remember { mutableStateOf(0.0) }
    var error by remember { mutableStateOf<String?>(null) }
    var notice by remember { mutableStateOf<String?>(null) }

    val supported = remember { GephBridge.isSupported?.invoke() ?: false }
    val errUnavailable = stringResource(Res.string.geph_unavailable)
    val errRegister = stringResource(Res.string.geph_err_register)
    val errWrongSecret = stringResource(Res.string.geph_err_wrong_secret)
    val errUnreachable = stringResource(Res.string.geph_err_unreachable)
    val errNoExits = stringResource(Res.string.geph_err_no_exits)
    val savedText = stringResource(Res.string.saved)
    val autoText = stringResource(Res.string.geph_exit_auto)

    fun settings() = GephProfile(
        exitCountry = exitCountry,
        exitCity = if (exitCountry == currentSettings?.exitCountry) {
            currentSettings.exitCity
        } else {
            ""
        },
        exitHostname = if (exitCountry == currentSettings?.exitCountry) {
            currentSettings.exitHostname
        } else {
            ""
        },
        allowDirect = currentSettings?.allowDirect ?: false,
    )

    fun install(secret: String?) {
        repository.installGephSubscription(
            settings = settings(),
            secret = secret,
            existingSubId = existingSubId,
        )
        secretInput = ""
        if (existingSubId == null) onAdded() else notice = savedText
    }

    fun register() {
        val registerFn = GephBridge.register
        if (busy || registerFn == null) return
        busy = true
        registering = true
        progress = 0.0
        error = null
        notice = null
        scope.launch {
            val secret = withContext(Dispatchers.IO) {
                runCatching { registerFn { p -> progress = p } }.getOrNull()
            }
            registering = false
            busy = false
            if (secret.isNullOrBlank()) {
                error = errRegister
            } else {
                runCatching { install(secret) }
                    .onFailure { error = errRegister }
            }
        }
    }

    fun validateAndInstall() {
        val validate = GephBridge.validateSecret
        val secret = secretInput.trim()
        if (busy || secret.isEmpty() || validate == null) return
        busy = true
        error = null
        notice = null
        scope.launch {
            val check = withContext(Dispatchers.IO) {
                runCatching { validate(secret) }.getOrNull()
            }
            busy = false
            when (check) {
                is GephSecretCheck.Valid ->
                    runCatching { install(secret) }
                        .onFailure { error = errUnreachable }
                is GephSecretCheck.WrongSecret -> error = errWrongSecret
                is GephSecretCheck.Unreachable -> error = errUnreachable
                null -> error = errUnreachable
            }
        }
    }

    fun loadExits() {
        val fetch = GephBridge.fetchExits
        if (busy || fetch == null) return
        busy = true
        error = null
        scope.launch {
            val loaded = withContext(Dispatchers.IO) {
                runCatching { fetch() }.getOrDefault(emptyList())
            }
            busy = false
            if (loaded.isEmpty()) error = errNoExits else exits = loaded
        }
    }

    AccountSheet(title = Res.string.geph_add_title, onDismiss = onDismiss) {
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(
                stringResource(Res.string.add_free_badge),
                style = MaterialTheme.typography.labelLarge,
                color = MaterialTheme.colorScheme.primary,
                fontWeight = FontWeight.Bold,
            )
            Text(
                stringResource(Res.string.geph_free_access),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        Text(
            stringResource(Res.string.geph_hint),
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        // Direct only, shown as a disabled Over Aether chip so the
        // missing mode is explicit, never a silent direct fallback.
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            FilterChip(
                selected = true,
                onClick = {},
                label = { Text(stringResource(Res.string.windscribe_mode_direct)) },
            )
            FilterChip(
                selected = false,
                onClick = {},
                enabled = false,
                label = { Text(stringResource(Res.string.windscribe_mode_aether)) },
            )
        }
        Text(
            stringResource(Res.string.geph_direct_only),
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        if (!supported) {
            Text(errUnavailable, color = MaterialTheme.colorScheme.error)
        }
        if (account != null) {
            Text(
                stringResource(
                    Res.string.geph_current_exit,
                    currentSettings?.exitLabel ?: autoText,
                ),
                style = MaterialTheme.typography.bodyMedium,
            )
        }

        // Exit pin: Auto, or a country from the broker list.
        val countries = remember(exits) {
            exits.filter { it.isFree }.map { it.country }.distinct().sorted()
        }
        if (countries.isNotEmpty() || exitCountry.isNotBlank()) {
            PickerField(
                label = stringResource(Res.string.geph_exit_label),
                options = listOf("" to autoText) +
                    countries.map { it to it.uppercase() },
                selected = exitCountry,
                onSelect = { exitCountry = it },
            )
        }
        OutlinedButton(
            onClick = { loadExits() },
            enabled = supported && !busy,
            modifier = Modifier.fillMaxWidth(),
        ) { Text(stringResource(Res.string.geph_load_exits)) }
        if (existingSubId != null) {
            OutlinedButton(
                onClick = {
                    runCatching { install(null) }
                        .onFailure { error = errUnreachable }
                },
                enabled = supported && !busy,
                modifier = Modifier.fillMaxWidth(),
            ) { Text(stringResource(Res.string.geph_apply_exit)) }
        }

        if (registering) {
            Text(
                stringResource(Res.string.geph_registering),
                style = MaterialTheme.typography.bodyMedium,
            )
            LinearProgressIndicator(
                progress = { progress.toFloat().coerceIn(0f, 1f) },
                modifier = Modifier.fillMaxWidth(),
            )
            Text(
                "${(progress * 100).toInt()}%",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        } else if (busy) {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                CircularProgressIndicator()
                Text(stringResource(Res.string.geph_working))
            }
        }
        error?.let { Text(it, color = MaterialTheme.colorScheme.error) }
        notice?.let {
            Text(it, color = MaterialTheme.colorScheme.primary)
        }

        Button(
            onClick = { register() },
            enabled = supported && !busy,
            modifier = Modifier.fillMaxWidth(),
        ) {
            Text(
                stringResource(
                    if (existingSubId == null) {
                        Res.string.geph_create_free
                    } else {
                        Res.string.geph_create_new
                    },
                ),
            )
        }
        OutlinedTextField(
            value = secretInput,
            onValueChange = { secretInput = it },
            singleLine = true,
            label = { Text(stringResource(Res.string.geph_secret_label)) },
            modifier = Modifier.fillMaxWidth(),
        )
        OutlinedButton(
            onClick = { validateAndInstall() },
            enabled = supported && !busy && secretInput.isNotBlank(),
            modifier = Modifier.fillMaxWidth(),
        ) { Text(stringResource(Res.string.geph_use_secret)) }
        if (existingSubId != null) {
            OutlinedButton(
                onClick = onDismiss,
                enabled = !busy,
                modifier = Modifier.fillMaxWidth(),
            ) { Text(stringResource(Res.string.close)) }
        }
    }
}
