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
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import dev.cluvex.zedsecure.data.config.ConfigRepository
import dev.cluvex.zedsecure.domain.config.WindscribeApi
import dev.cluvex.zedsecure.domain.config.WindscribeError
import dev.cluvex.zedsecure.domain.config.WindscribeException
import dev.cluvex.zedsecure.domain.config.WindscribeLogin
import dev.cluvex.zedsecure.shared.resources.Res
import dev.cluvex.zedsecure.shared.resources.*
import dev.cluvex.zedsecure.ui.components.PickerField
import dev.cluvex.zedsecure.ui.platform.appVerticalScroll
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.launch
import org.jetbrains.compose.resources.getString
import org.jetbrains.compose.resources.stringResource

private enum class WindscribeMode { DIRECT, OVER_AETHER }

/**
 * Windscribe account sheet: username/password (+ optional 2FA), direct or
 * over-Aether, optional country. On save it logs in to Windscribe,
 * solves the ASCII captcha in-sheet when one is demanded, registers a
 * WireGuard key and stores the result through
 * [ConfigRepository.addWindscribe]. The password lives only in this
 * sheet's state for the duration of the login.
 */
@Composable
fun WindscribeSheet(
    repository: ConfigRepository,
    onDismiss: () -> Unit,
    onAdded: () -> Unit,
) {
    if (dev.cluvex.zedsecure.ui.noir.Noir.active) {
        dev.cluvex.zedsecure.ui.noir.NoirSheet(
            onDismiss = onDismiss,
            title = stringResource(Res.string.windscribe_add_title),
        ) {
            WindscribePanel(
                repository = repository,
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
        WindscribePanel(
            repository = repository,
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
private fun WindscribePanel(
    repository: ConfigRepository,
    onAdded: () -> Unit,
    showTitle: Boolean,
    modifier: Modifier = Modifier,
) {
    val scope = rememberCoroutineScope()
    val api = remember { WindscribeApi() }
    var username by remember { mutableStateOf("") }
    var password by remember { mutableStateOf("") }
    var twoFa by remember { mutableStateOf("") }
    var country by remember { mutableStateOf("") }
    var mode by remember { mutableStateOf(WindscribeMode.DIRECT) }
    var busy by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    var captchaToken by remember { mutableStateOf<String?>(null) }
    var captchaArt by remember { mutableStateOf<String?>(null) }
    var captchaAnswer by remember { mutableStateOf("") }

    val countryValid = country.isBlank() ||
        (country.trim().length == 2 && country.trim().all { it.isLetter() })
    val canSubmit = !busy && username.isNotBlank() && password.isNotEmpty() && countryValid &&
        (captchaToken == null || captchaAnswer.isNotBlank())

    fun fail(e: Throwable) {
        error = null
        scope.launch {
            error = getString(
                when ((e as? WindscribeException)?.error) {
                    WindscribeError.NETWORK -> Res.string.windscribe_err_network
                    WindscribeError.AUTH -> Res.string.windscribe_err_auth
                    WindscribeError.TWO_FA -> Res.string.windscribe_err_2fa
                    WindscribeError.CAPTCHA -> Res.string.windscribe_err_captcha
                    WindscribeError.CAPTCHA_PICTURE -> Res.string.windscribe_err_captcha_picture
                    WindscribeError.ACCOUNT_UNAVAILABLE -> Res.string.windscribe_err_account
                    WindscribeError.RATE_LIMITED -> Res.string.windscribe_err_rate
                    WindscribeError.KEY_LIMIT -> Res.string.windscribe_err_key_limit
                    WindscribeError.NO_SERVERS -> Res.string.windscribe_err_no_servers
                    WindscribeError.COUNTRY_UNAVAILABLE -> Res.string.windscribe_err_country
                    else -> Res.string.windscribe_err_config
                },
            )
        }
    }

    fun submit() {
        if (!canSubmit) return
        busy = true
        error = null
        scope.launch {
            try {
                val session = when (val token = captchaToken) {
                    null -> when (val login = api.beginLogin(username, password, twoFa)) {
                        is WindscribeLogin.Captcha -> {
                            captchaToken = login.token
                            captchaArt = login.asciiArt
                            captchaAnswer = ""
                            busy = false
                            return@launch
                        }
                        is WindscribeLogin.Done -> login.session
                    }
                    else -> try {
                        api.finishLogin(username, password, twoFa, token, captchaAnswer)
                    } catch (e: WindscribeException) {
                        if (e.error != WindscribeError.CAPTCHA) throw e
                        // Wrong/expired answer: fetch a fresh challenge in
                        // place, like the official app, instead of making
                        // the user start over from the password.
                        when (val login = api.beginLogin(username, password, twoFa)) {
                            is WindscribeLogin.Captcha -> {
                                captchaToken = login.token
                                captchaArt = login.asciiArt
                                captchaAnswer = ""
                                busy = false
                                fail(e)
                                return@launch
                            }
                            is WindscribeLogin.Done -> login.session
                        }
                    }
                }
                val provisioned = api.provision(
                    session = session,
                    countryCode = country,
                    profileName = "Windscribe",
                )
                repository.addWindscribe(
                    server = provisioned.serverConfig,
                    countryCode = provisioned.countryCode,
                    overAether = mode == WindscribeMode.OVER_AETHER,
                )
                password = ""
                busy = false
                onAdded()
            } catch (e: CancellationException) {
                busy = false
                throw e
            } catch (e: Exception) {
                busy = false
                fail(e)
            }
        }
    }

    Column(modifier, verticalArrangement = Arrangement.spacedBy(12.dp)) {
        if (showTitle) {
            Text(
                stringResource(Res.string.windscribe_add_title),
                style = MaterialTheme.typography.titleLarge,
                fontWeight = FontWeight.Bold,
            )
        }
        Text(
            stringResource(Res.string.windscribe_hint),
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        OutlinedTextField(
            value = username,
            onValueChange = { username = it },
            label = { Text(stringResource(Res.string.windscribe_username)) },
            singleLine = true,
            enabled = !busy,
            keyboardOptions = KeyboardOptions(
                capitalization = KeyboardCapitalization.None,
                autoCorrectEnabled = false,
            ),
            modifier = Modifier.fillMaxWidth(),
        )
        OutlinedTextField(
            value = password,
            onValueChange = { password = it },
            label = { Text(stringResource(Res.string.windscribe_password)) },
            singleLine = true,
            enabled = !busy,
            visualTransformation = PasswordVisualTransformation(),
            keyboardOptions = KeyboardOptions(
                keyboardType = KeyboardType.Password,
                autoCorrectEnabled = false,
            ),
            modifier = Modifier.fillMaxWidth(),
        )
        OutlinedTextField(
            value = twoFa,
            onValueChange = { twoFa = it },
            label = { Text(stringResource(Res.string.windscribe_2fa)) },
            singleLine = true,
            enabled = !busy,
            keyboardOptions = KeyboardOptions(
                keyboardType = KeyboardType.Number,
                autoCorrectEnabled = false,
            ),
            modifier = Modifier.fillMaxWidth(),
        )
        PickerField(
            label = stringResource(Res.string.windscribe_mode),
            options = listOf(
                WindscribeMode.DIRECT to stringResource(Res.string.windscribe_mode_direct),
                WindscribeMode.OVER_AETHER to stringResource(Res.string.windscribe_mode_aether),
            ),
            selected = mode,
            onSelect = { mode = it },
        )
        if (mode == WindscribeMode.OVER_AETHER) {
            Text(
                stringResource(Res.string.windscribe_mode_aether_hint),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        OutlinedTextField(
            value = country,
            onValueChange = { country = it.uppercase().take(2) },
            label = { Text(stringResource(Res.string.windscribe_country)) },
            singleLine = true,
            enabled = !busy,
            isError = !countryValid,
            keyboardOptions = KeyboardOptions(
                capitalization = KeyboardCapitalization.Characters,
                autoCorrectEnabled = false,
            ),
            modifier = Modifier.fillMaxWidth(),
        )

        val art = captchaArt
        if (art != null) {
            Text(
                stringResource(Res.string.windscribe_captcha_hint),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Text(
                art,
                fontFamily = FontFamily.Monospace,
                fontSize = 10.sp,
                lineHeight = 11.sp,
                modifier = Modifier.fillMaxWidth(),
            )
            OutlinedTextField(
                value = captchaAnswer,
                onValueChange = { captchaAnswer = it },
                label = { Text(stringResource(Res.string.windscribe_captcha_answer)) },
                singleLine = true,
                enabled = !busy,
                keyboardOptions = KeyboardOptions(autoCorrectEnabled = false),
                modifier = Modifier.fillMaxWidth(),
            )
        }

        error?.let {
            Text(
                it,
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.error,
            )
        }

        if (busy) {
            Text(
                stringResource(Res.string.windscribe_working),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        val noir = dev.cluvex.zedsecure.ui.noir.Noir.active
        if (noir) {
            dev.cluvex.zedsecure.ui.noir.NoirButton(
                text = stringResource(Res.string.windscribe_login),
                onClick = { submit() },
                kind = dev.cluvex.zedsecure.ui.noir.NoirButtonKind.Accent,
                enabled = canSubmit,
                height = 52.dp,
                modifier = Modifier.fillMaxWidth(),
            )
        } else {
            Button(
                enabled = canSubmit,
                onClick = { submit() },
                shape = RoundedCornerShape(18.dp),
                modifier = Modifier.fillMaxWidth().height(54.dp),
            ) {
                if (busy) {
                    CircularProgressIndicator(
                        modifier = Modifier.height(20.dp),
                        strokeWidth = 2.dp,
                    )
                } else {
                    Text(stringResource(Res.string.windscribe_login), fontWeight = FontWeight.SemiBold)
                }
            }
        }
    }
}
