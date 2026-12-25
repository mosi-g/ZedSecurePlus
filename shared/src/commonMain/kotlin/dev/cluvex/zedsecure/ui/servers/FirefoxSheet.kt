package dev.cluvex.zedsecure.ui.servers

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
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
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import dev.cluvex.zedsecure.data.config.ConfigRepository
import dev.cluvex.zedsecure.domain.config.FirefoxApi
import dev.cluvex.zedsecure.domain.config.FirefoxError
import dev.cluvex.zedsecure.domain.config.FirefoxException
import dev.cluvex.zedsecure.domain.config.FirefoxMeta
import dev.cluvex.zedsecure.domain.config.FirefoxProfileSettings
import dev.cluvex.zedsecure.domain.config.FirefoxResult
import dev.cluvex.zedsecure.domain.config.FirefoxStoredAuth
import dev.cluvex.zedsecure.domain.config.FirefoxVerificationException
import dev.cluvex.zedsecure.shared.resources.Res
import dev.cluvex.zedsecure.shared.resources.*
import dev.cluvex.zedsecure.ui.components.PickerField
import dev.cluvex.zedsecure.ui.platform.LocalPlatform
import kotlinx.coroutines.launch
import org.jetbrains.compose.resources.stringResource

/**
 * Firefox VPN account sheet: sign in with a Mozilla account
 * (email + password; the password is stretched on-device and never
 * stored — only the session is sealed, like Proton). Account
 * creation is never automated: the sign-up button opens Mozilla's
 * official page and the user comes back to sign in. A second
 * factor / email code is asked for when FxA demands it. The exit
 * country and Direct / Over Aether mode live in the profile;
 * TCP only, so the routing front blocks UDP for this engine.
 *
 * With [existingSubId] this is the check-account sheet: it stays
 * open showing the account and quota, mode changes apply at once,
 * and fetching servers again is an explicit button.
 */
@Composable
fun FirefoxSheet(
    repository: ConfigRepository,
    existingSubId: String? = null,
    initialOverAether: Boolean = false,
    initialAetherProfileId: String = "",
    onDismiss: () -> Unit,
    onAdded: () -> Unit,
) {
    val scope = rememberCoroutineScope()
    val platform = LocalPlatform.current
    val subscriptions by repository.subscriptions.collectAsStateWithLifecycle()
    val profiles by repository.profiles.collectAsStateWithLifecycle()
    val account = existingSubId?.let { id -> subscriptions.firstOrNull { it.id == id } }
    val currentSettings = remember(existingSubId, profiles) {
        profiles.firstOrNull { it.subscriptionId == existingSubId }?.firefoxSettings()
    }
    val storedAuth = remember(existingSubId, account?.lastUpdated) {
        repository.storedFirefoxAuth(existingSubId)
    }
    val aetherProfiles = remember { repository.aetherProfiles() }

    var email by remember { mutableStateOf(storedAuth?.email.orEmpty()) }
    var password by remember { mutableStateOf("") }
    var overAether by remember {
        mutableStateOf(currentSettings?.overAether ?: initialOverAether)
    }
    var aetherProfileId by remember {
        mutableStateOf(
            (currentSettings?.aetherProfileId ?: initialAetherProfileId)
                .ifBlank { aetherProfiles.firstOrNull()?.id.orEmpty() },
        )
    }
    var countryCode by remember(existingSubId) {
        mutableStateOf(currentSettings?.countryCode.orEmpty())
    }
    var busy by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    var notice by remember { mutableStateOf<String?>(null) }
    var result by remember { mutableStateOf<FirefoxResult?>(null) }
    var verifyKind by remember { mutableStateOf<String?>(null) }
    var verifyAuth by remember { mutableStateOf<FirefoxStoredAuth?>(null) }
    var verifyCode by remember { mutableStateOf("") }

    val errBadCredentials = stringResource(Res.string.firefox_err_bad_credentials)
    val errVerification = stringResource(Res.string.firefox_err_verification)
    val errExpired = stringResource(Res.string.firefox_err_expired)
    val errNotEntitled = stringResource(Res.string.firefox_err_not_entitled)
    val errQuota = stringResource(Res.string.firefox_err_quota)
    val errRegion = stringResource(Res.string.firefox_err_region)
    val errNoServers = stringResource(Res.string.firefox_no_servers)
    val errNetwork = stringResource(Res.string.firefox_err_network)
    val errConfig = stringResource(Res.string.firefox_err_config)
    val savedText = stringResource(Res.string.saved)
    val autoText = stringResource(Res.string.geph_exit_auto)

    fun errorText(e: FirefoxException): String = when (e.error) {
        FirefoxError.BAD_CREDENTIALS -> errBadCredentials
        FirefoxError.EMAIL_UNVERIFIED, FirefoxError.VERIFICATION_REQUIRED -> errVerification
        FirefoxError.EXPIRED -> errExpired
        FirefoxError.NOT_ENTITLED -> errNotEntitled
        FirefoxError.QUOTA_EXHAUSTED -> errQuota
        FirefoxError.REGION_BLOCKED -> errRegion
        FirefoxError.NO_SERVERS -> errNoServers
        FirefoxError.NETWORK -> errNetwork
        FirefoxError.CONFIG -> errConfig +
            if (e.detail.isBlank()) "" else " (${e.detail})"
    }

    fun settings() = FirefoxProfileSettings(
        countryCode = countryCode,
        city = if (countryCode == currentSettings?.countryCode) {
            currentSettings.city
        } else {
            ""
        },
        hostname = if (countryCode == currentSettings?.countryCode) {
            currentSettings.hostname
        } else {
            ""
        },
        port = currentSettings?.port ?: 443,
        overAether = overAether,
        aetherProfileId = aetherProfileId,
    )

    fun install(fetched: FirefoxResult) {
        repository.installFirefoxSubscription(
            auth = fetched.auth,
            servers = fetched.servers,
            settings = settings(),
            existingSubId = existingSubId,
        )
        password = ""
        if (existingSubId == null) onAdded() else notice = savedText
    }

    /** After sign-in/verify: fetch entitlement + exits, then install. */
    fun finish(auth: FirefoxStoredAuth) {
        scope.launch {
            try {
                val fetched = FirefoxApi().refresh(auth)
                result = fetched
                verifyKind = null
                verifyAuth = null
                verifyCode = ""
                install(fetched)
            } catch (e: FirefoxException) {
                error = errorText(e)
            } catch (e: Exception) {
                error = errNetwork
            } finally {
                busy = false
            }
        }
    }

    fun login() {
        if (busy || email.isBlank() || password.isEmpty()) return
        busy = true
        error = null
        notice = null
        scope.launch {
            try {
                val auth = FirefoxApi().login(email.trim(), password)
                finish(auth)
            } catch (e: FirefoxVerificationException) {
                busy = false
                verifyKind = e.kind
                verifyAuth = e.auth
                error = errVerification
            } catch (e: FirefoxException) {
                busy = false
                error = errorText(e)
            } catch (e: Exception) {
                busy = false
                error = errNetwork
            }
        }
    }

    fun verify() {
        val auth = verifyAuth ?: return
        val kind = verifyKind ?: return
        if (busy) return
        busy = true
        error = null
        scope.launch {
            try {
                val api = FirefoxApi()
                val verified = when (kind) {
                    "totp" -> api.verifyTotp(auth, verifyCode.trim())
                    "email-code" -> api.verifyEmailCode(auth, verifyCode.trim())
                    else -> {
                        // Email confirmation link: only continue once
                        // FxA says the address is verified.
                        if (!api.emailVerified(auth)) {
                            busy = false
                            error = errVerification
                            return@launch
                        }
                        auth
                    }
                }
                finish(verified)
            } catch (e: FirefoxException) {
                busy = false
                error = errorText(e)
            } catch (e: Exception) {
                busy = false
                error = errNetwork
            }
        }
    }

    fun fetchAgain() {
        if (busy || existingSubId == null) return
        busy = true
        error = null
        notice = null
        scope.launch {
            try {
                val sub = repository.refreshFirefoxSubscription(existingSubId)
                notice = savedText
                // Re-read the sealed session for the quota line.
                result = null
                if (sub.serverCount <= 0) error = errNoServers
            } catch (e: FirefoxException) {
                error = errorText(e)
            } catch (e: Exception) {
                error = errNetwork
            } finally {
                busy = false
            }
        }
    }

    fun applyMode(newOverAether: Boolean, newAetherProfileId: String) {
        overAether = newOverAether
        aetherProfileId = newAetherProfileId
        if (existingSubId != null) {
            repository.setFirefoxOverAether(existingSubId, newOverAether, newAetherProfileId)
        }
    }

    AccountSheet(title = Res.string.firefox_add_title, onDismiss = onDismiss) {
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(
                stringResource(Res.string.add_free_badge),
                style = MaterialTheme.typography.labelLarge,
                color = MaterialTheme.colorScheme.primary,
                fontWeight = FontWeight.Bold,
            )
            Text(
                stringResource(Res.string.firefox_free_quota),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        Text(
            stringResource(Res.string.firefox_hint),
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        if (account != null) {
            val quotaMax = storedAuth?.quotaMaxBytes?.takeIf { it > 0 }
                ?: account.total?.takeIf { it > 0 }
            val quotaRemaining = storedAuth?.quotaRemainingBytes?.takeIf { it >= 0 }
            Text(
                stringResource(Res.string.windscribe_account) + ": " +
                    (storedAuth?.email?.takeIf { it.isNotBlank() } ?: account.name),
                style = MaterialTheme.typography.bodyMedium,
            )
            Text(
                when {
                    quotaMax != null && quotaRemaining != null -> stringResource(
                        Res.string.firefox_quota_left,
                        formatGb(quotaRemaining),
                        formatGb(quotaMax),
                    )
                    quotaMax != null -> stringResource(
                        Res.string.firefox_quota_total,
                        formatGb(quotaMax),
                    )
                    else -> stringResource(Res.string.firefox_free_quota)
                },
                style = MaterialTheme.typography.bodyMedium,
            )
            Text(
                stringResource(Res.string.servers_count, account.serverCount),
                style = MaterialTheme.typography.bodyMedium,
            )
        }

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

        val countries = remember(result) {
            result?.servers.orEmpty()
                .filter { !it.quarantined && !it.locked }
                .map { it.countryCode to it.countryName.ifBlank { it.countryCode } }
                .distinctBy { it.first }
                .sortedBy { it.second }
        }
        if (countries.isNotEmpty() || countryCode.isNotBlank()) {
            PickerField(
                label = stringResource(Res.string.firefox_country_label),
                options = listOf("" to autoText) +
                    countries.map { (code, name) -> code to "$name ($code)" },
                selected = countryCode,
                onSelect = { picked ->
                    countryCode = picked
                    val fetched = result
                    if (existingSubId != null && fetched != null) {
                        // Country change on an installed account
                        // applies immediately with the fetched list.
                        scope.launch {
                            runCatching { install(fetched) }
                                .onFailure { error = errConfig }
                        }
                    }
                },
            )
        }

        if (busy) {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                CircularProgressIndicator()
                Text(stringResource(Res.string.firefox_working))
            }
        }
        error?.let { Text(it, color = MaterialTheme.colorScheme.error) }
        notice?.let { Text(it, color = MaterialTheme.colorScheme.primary) }

        if (verifyKind != null) {
            Text(
                stringResource(Res.string.firefox_verify_hint),
                style = MaterialTheme.typography.bodyMedium,
            )
            if (verifyKind != "email-confirm") {
                OutlinedTextField(
                    value = verifyCode,
                    onValueChange = { verifyCode = it },
                    singleLine = true,
                    label = { Text(stringResource(Res.string.firefox_verify_code)) },
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                    modifier = Modifier.fillMaxWidth(),
                )
            }
            Button(
                onClick = { verify() },
                enabled = !busy && (verifyKind == "email-confirm" || verifyCode.isNotBlank()),
                modifier = Modifier.fillMaxWidth(),
            ) { Text(stringResource(Res.string.firefox_verify)) }
        }

        if (existingSubId != null && storedAuth != null) {
            Button(
                onClick = { fetchAgain() },
                enabled = !busy,
                modifier = Modifier.fillMaxWidth(),
            ) { Text(stringResource(Res.string.account_fetch_servers)) }
        }

        OutlinedTextField(
            value = email,
            onValueChange = { email = it },
            singleLine = true,
            label = { Text(stringResource(Res.string.firefox_email)) },
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Email),
            modifier = Modifier.fillMaxWidth(),
        )
        OutlinedTextField(
            value = password,
            onValueChange = { password = it },
            singleLine = true,
            label = { Text(stringResource(Res.string.firefox_password)) },
            visualTransformation = PasswordVisualTransformation(),
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
            modifier = Modifier.fillMaxWidth(),
        )
        Button(
            onClick = { login() },
            enabled = !busy && email.isNotBlank() && password.isNotEmpty(),
            modifier = Modifier.fillMaxWidth(),
        ) {
            Text(
                stringResource(
                    if (existingSubId == null) {
                        Res.string.firefox_sign_in
                    } else {
                        Res.string.firefox_sign_in_again
                    },
                ),
            )
        }
        OutlinedButton(
            onClick = { platform.openUri(FirefoxMeta.SIGNUP_URL) },
            enabled = !busy,
            modifier = Modifier.fillMaxWidth(),
        ) { Text(stringResource(Res.string.firefox_sign_up)) }
        if (existingSubId != null) {
            OutlinedButton(
                onClick = onDismiss,
                enabled = !busy,
                modifier = Modifier.fillMaxWidth(),
            ) { Text(stringResource(Res.string.close)) }
        }
    }
}

private fun formatGb(bytes: Long): String {
    val gb = bytes / 1_000_000_000.0
    return if (gb >= 10) "${gb.toInt()} GB" else "${(gb * 10).toInt() / 10.0} GB"
}
