@file:OptIn(androidx.compose.material3.ExperimentalMaterial3Api::class)

package dev.cluvex.zedsecure.ui.servers

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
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
import androidx.compose.ui.unit.dp
import dev.cluvex.zedsecure.data.config.ConfigRepository
import dev.cluvex.zedsecure.domain.config.ProtonApi
import dev.cluvex.zedsecure.domain.config.ProtonError
import dev.cluvex.zedsecure.domain.config.ProtonException
import dev.cluvex.zedsecure.shared.resources.Res
import dev.cluvex.zedsecure.shared.resources.*
import dev.cluvex.zedsecure.domain.config.ProtonVerificationException
import dev.cluvex.zedsecure.ui.platform.ProtonSignInDialog
import dev.cluvex.zedsecure.ui.platform.ProtonVerifyDialog
import dev.cluvex.zedsecure.ui.platform.appVerticalScroll
import kotlinx.coroutines.launch
import org.jetbrains.compose.resources.stringResource

/**
 * Proton VPN, free: sign in once on Proton's official page (the
 * password never reaches the app), then every server the account
 * may use is installed as WireGuard configs inside one subscription,
 * like Windscribe. Changing server never asks for sign-in again;
 * refresh from the subscription signs in again and replaces them.
 */
@Composable
fun ProtonSheet(
    repository: ConfigRepository,
    existingSubId: String? = null,
    initialOverAether: Boolean = false,
    onDismiss: () -> Unit,
    onAdded: () -> Unit,
) {
    val scope = rememberCoroutineScope()
    var overAether by remember { mutableStateOf(initialOverAether) }
    var busy by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    var signInUrl by remember { mutableStateOf<String?>(null) }
    val guestApi = remember { ProtonApi() }
    var verify by remember { mutableStateOf<ProtonVerificationException?>(null) }

    val errNotSignedIn = stringResource(Res.string.proton_err_not_signed_in)
    val errExpired = stringResource(Res.string.proton_err_expired)
    val errNoServers = stringResource(Res.string.proton_err_no_servers)
    val errNetwork = stringResource(Res.string.proton_err_network)
    val errConfig = stringResource(Res.string.proton_err_config)
    val errGuest = stringResource(Res.string.proton_err_guest)

    fun fetch(cookies: String, userAgent: String) {
        if (busy) return
        busy = true
        error = null
        scope.launch {
            try {
                val result = ProtonApi().fetchServers(cookies, userAgent)
                repository.installProtonSubscription(
                    entries = result.entries,
                    premium = result.premium,
                    overAether = overAether,
                    existingSubId = existingSubId,
                )
                onAdded()
            } catch (e: ProtonException) {
                error = when (e.error) {
                    ProtonError.NOT_SIGNED_IN -> errNotSignedIn
                    ProtonError.EXPIRED -> errExpired
                    ProtonError.NO_SERVERS -> errNoServers
                    ProtonError.NETWORK -> errNetwork
                    ProtonError.GUEST_DISABLED -> errGuest
                    ProtonError.CONFIG -> errConfig +
                        if (e.detail.isBlank()) "" else " (${e.detail})"
                }
            } catch (e: Exception) {
                error = errNetwork
            } finally {
                busy = false
            }
        }
    }

    fun guest(verification: Pair<String, String>? = null) {
        if (busy) return
        busy = true
        error = null
        scope.launch {
            try {
                val result = guestApi.createGuest(verification)
                repository.installProtonSubscription(
                    entries = result.entries,
                    premium = result.premium,
                    overAether = overAether,
                    existingSubId = existingSubId,
                )
                onAdded()
            } catch (e: ProtonVerificationException) {
                verify = e
            } catch (e: ProtonException) {
                error = when (e.error) {
                    ProtonError.GUEST_DISABLED -> errGuest
                    ProtonError.NO_SERVERS -> errNoServers
                    ProtonError.NETWORK -> errNetwork
                    else -> errConfig + if (e.detail.isBlank()) "" else " (${e.detail})"
                }
            } catch (e: Exception) {
                error = errNetwork
            } finally {
                busy = false
            }
        }
    }

    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = rememberBottomSheetState(SheetValue.Hidden, setOf(SheetValue.Hidden, SheetValue.Expanded)),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .appVerticalScroll(rememberScrollState())
                .imePadding()
                .padding(start = 20.dp, end = 20.dp, bottom = 28.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Text(
                stringResource(Res.string.proton_add_title),
                style = MaterialTheme.typography.titleLarge,
                fontWeight = FontWeight.Bold,
            )
            Text(
                stringResource(Res.string.proton_hint),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Text(
                stringResource(Res.string.windscribe_mode),
                style = MaterialTheme.typography.labelLarge,
            )
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                FilterChip(
                    selected = !overAether,
                    onClick = { overAether = false },
                    label = { Text(stringResource(Res.string.windscribe_mode_direct)) },
                )
                FilterChip(
                    selected = overAether,
                    onClick = { overAether = true },
                    label = { Text(stringResource(Res.string.windscribe_mode_aether)) },
                )
            }
            if (error != null) {
                Text(error!!, color = MaterialTheme.colorScheme.error)
            }
            if (busy) {
                Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                    CircularProgressIndicator()
                    Text(stringResource(Res.string.proton_fetching))
                }
            }
            Button(
                onClick = { guest() },
                enabled = !busy,
                modifier = Modifier.fillMaxWidth(),
            ) { Text(stringResource(Res.string.proton_guest)) }
            OutlinedButton(
                onClick = { signInUrl = ProtonApi.SIGN_IN_URL },
                enabled = !busy,
                modifier = Modifier.fillMaxWidth(),
            ) { Text(stringResource(Res.string.proton_sign_in)) }
        }
    }

    signInUrl?.let { url ->
        ProtonSignInDialog(
            url = url,
            title = stringResource(Res.string.proton_add_title),
            body = stringResource(Res.string.proton_android_only),
            doneLabel = stringResource(Res.string.proton_done),
            closeLabel = stringResource(Res.string.close),
            onSession = { cookies, userAgent ->
                signInUrl = null
                fetch(cookies, userAgent)
            },
            onDismiss = { signInUrl = null },
        )
    }

    verify?.let { challenge ->
        ProtonVerifyDialog(
            challenge = challenge.challenge,
            methods = challenge.methods,
            title = stringResource(Res.string.proton_add_title),
            body = stringResource(Res.string.proton_android_only),
            closeLabel = stringResource(Res.string.close),
            onSolved = { token, type ->
                verify = null
                guest(token to type)
            },
            onDismiss = { verify = null },
        )
    }
}
