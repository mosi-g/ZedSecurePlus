package dev.cluvex.zedsecure.ui.servers

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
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
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import coil3.compose.AsyncImage
import dev.cluvex.zedsecure.data.config.AmneziaInstallOutcome
import dev.cluvex.zedsecure.data.config.ConfigRepository
import dev.cluvex.zedsecure.domain.config.AmneziaCaptcha
import dev.cluvex.zedsecure.domain.config.AmneziaFreeError
import dev.cluvex.zedsecure.domain.config.AmneziaFreeException
import dev.cluvex.zedsecure.domain.config.AmneziaFreePending
import dev.cluvex.zedsecure.platform.currentTimeMillis
import dev.cluvex.zedsecure.platform.systemRegion
import dev.cluvex.zedsecure.shared.resources.Res
import dev.cluvex.zedsecure.shared.resources.*
import kotlinx.coroutines.launch
import org.jetbrains.compose.resources.stringResource
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi

/**
 * Amnezia Free sheet: one gateway-issued AmneziaWG profile. The
 * gateway may demand a captcha; the image is shown and the same
 * pending request (same keypair) is resumed with the solution.
 * Honest limits, said plainly in the sheet: this is an unofficial
 * client of Amnezia's free gateway, the issued config is
 * split-tunnel (its AllowedIPs are kept verbatim, so not all
 * traffic necessarily enters the tunnel), and the gateway's RSA
 * public key is not published upstream — until one is configured
 * the gateway cannot be used at all and the sheet says so instead
 * of pretending.
 */
@OptIn(ExperimentalEncodingApi::class)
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
    val keyConfigured = remember {
        repository.amneziaGatewayPublicKeyPem().isNotBlank()
    }

    var userCountry by remember {
        mutableStateOf(
            account?.amneziaUserCountryCode?.takeIf { it.isNotBlank() }
                ?: runCatching { systemRegion() }.getOrDefault(""),
        )
    }
    var serverCountry by remember {
        mutableStateOf(account?.amneziaServerCountryCode.orEmpty())
    }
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
    var captcha by remember { mutableStateOf<AmneziaCaptcha?>(null) }
    var pending by remember { mutableStateOf<AmneziaFreePending?>(null) }
    var captchaSolution by remember { mutableStateOf("") }

    val errMissingKey = stringResource(Res.string.amnezia_free_err_missing_key)
    val errTransport = stringResource(Res.string.amnezia_free_err_transport)
    val errNetwork = stringResource(Res.string.amnezia_free_err_network)
    val errCaptcha = stringResource(Res.string.amnezia_free_err_captcha)
    val errEmail = stringResource(Res.string.amnezia_free_err_email)
    val errRate = stringResource(Res.string.amnezia_free_err_rate)
    val errExpired = stringResource(Res.string.amnezia_free_err_expired)
    val errConfig = stringResource(Res.string.amnezia_free_err_config)
    val errCountry = stringResource(Res.string.amnezia_free_err_country)
    val savedText = stringResource(Res.string.saved)

    fun errorText(e: Exception): String = when (e) {
        is AmneziaFreeException -> when (e.error) {
            AmneziaFreeError.MISSING_PUBLIC_KEY -> errMissingKey
            AmneziaFreeError.TRANSPORT_UNAVAILABLE -> errTransport
            AmneziaFreeError.NETWORK, AmneziaFreeError.HTTP -> errNetwork
            AmneziaFreeError.CAPTCHA_REQUIRED,
            AmneziaFreeError.CAPTCHA_INVALID,
            AmneziaFreeError.CAPTCHA_REFRESH,
            -> errCaptcha
            AmneziaFreeError.EMAIL_REQUIRED -> errEmail
            AmneziaFreeError.RATE_LIMITED -> errRate
            AmneziaFreeError.EXPIRED, AmneziaFreeError.SUBSCRIPTION_NOT_ACTIVE -> errExpired
            AmneziaFreeError.CONFIG -> errCountry
            AmneziaFreeError.DECRYPT,
            AmneziaFreeError.CONFIG_LIMIT,
            AmneziaFreeError.NOT_FOUND,
            -> errConfig + if (e.detail.isBlank()) "" else " (${e.detail})"
        }
        else -> errNetwork
    }

    fun request(withCaptcha: Boolean) {
        if (busy) return
        if (userCountry.trim().length != 2) {
            error = errCountry
            return
        }
        busy = true
        error = null
        notice = null
        scope.launch {
            try {
                val outcome = repository.installAmneziaFreeSubscription(
                    userCountryCode = userCountry.trim().uppercase(),
                    serverCountryCode = serverCountry.trim().uppercase(),
                    overAether = overAether,
                    captchaId = if (withCaptcha) captcha?.id.orEmpty() else "",
                    captchaSolution = if (withCaptcha) captchaSolution.trim() else "",
                    pending = if (withCaptcha) pending else null,
                    existingSubId = existingSubId,
                    aetherProfileId = aetherProfileId,
                )
                when (outcome) {
                    is AmneziaInstallOutcome.Captcha -> {
                        captcha = outcome.captcha
                        pending = outcome.pending
                        captchaSolution = ""
                        error = errCaptcha
                    }
                    is AmneziaInstallOutcome.Installed -> {
                        captcha = null
                        pending = null
                        captchaSolution = ""
                        serverCountry = outcome.result.serverCountryCode
                        if (existingSubId == null) onAdded() else notice = savedText
                    }
                }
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
        if (!keyConfigured) {
            // The gateway key is not public and none is configured:
            // say so plainly; the request below will fail the same
            // way, honestly, with MISSING_PUBLIC_KEY.
            Text(
                errMissingKey,
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.error,
                fontWeight = FontWeight.Bold,
            )
        }
        account?.expireAt?.let { expireAt ->
            val days = ((expireAt - currentTimeMillis()) / 86_400_000L).toInt()
            Text(
                if (days >= 0) {
                    stringResource(Res.string.amnezia_free_expires_in, days)
                } else {
                    stringResource(Res.string.amnezia_free_expired)
                },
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

        OutlinedTextField(
            value = userCountry,
            onValueChange = { userCountry = it.take(2).uppercase() },
            singleLine = true,
            label = { Text(stringResource(Res.string.amnezia_free_user_country)) },
            modifier = Modifier.fillMaxWidth(),
        )
        OutlinedTextField(
            value = serverCountry,
            onValueChange = { serverCountry = it.take(2).uppercase() },
            singleLine = true,
            label = { Text(stringResource(Res.string.amnezia_free_server_country)) },
            modifier = Modifier.fillMaxWidth(),
        )

        captcha?.let { challenge ->
            Text(
                stringResource(Res.string.amnezia_free_captcha_hint),
                style = MaterialTheme.typography.bodyMedium,
            )
            val imageBytes = remember(challenge.id, challenge.imageBase64) {
                runCatching {
                    Base64.decode(challenge.imageBase64.substringAfter("base64,", challenge.imageBase64))
                }.getOrNull()
            }
            if (imageBytes != null) {
                AsyncImage(
                    model = imageBytes,
                    contentDescription = stringResource(Res.string.amnezia_free_captcha_hint),
                    contentScale = ContentScale.Fit,
                    modifier = Modifier.fillMaxWidth().height(96.dp),
                )
            }
            if (challenge.hint.isNotBlank()) {
                Text(
                    challenge.hint,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            OutlinedTextField(
                value = captchaSolution,
                onValueChange = { captchaSolution = it },
                singleLine = true,
                label = { Text(stringResource(Res.string.amnezia_free_captcha_label)) },
                modifier = Modifier.fillMaxWidth(),
            )
            Button(
                onClick = { request(withCaptcha = true) },
                enabled = !busy && captchaSolution.isNotBlank(),
                modifier = Modifier.fillMaxWidth(),
            ) { Text(stringResource(Res.string.amnezia_free_captcha_submit)) }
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
            onClick = { request(withCaptcha = false) },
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
