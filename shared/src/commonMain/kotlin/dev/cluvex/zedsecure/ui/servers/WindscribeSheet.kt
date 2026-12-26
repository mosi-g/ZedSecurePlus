@file:OptIn(androidx.compose.material3.ExperimentalMaterial3Api::class)

package dev.cluvex.zedsecure.ui.servers

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.SheetValue
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import dev.cluvex.zedsecure.data.config.ConfigRepository
import dev.cluvex.zedsecure.data.net.PingService
import dev.cluvex.zedsecure.domain.config.WindscribeApi
import dev.cluvex.zedsecure.domain.config.WindscribeCatalog
import dev.cluvex.zedsecure.domain.config.WindscribeError
import dev.cluvex.zedsecure.domain.config.WindscribeException
import dev.cluvex.zedsecure.domain.config.WindscribeLogin
import dev.cluvex.zedsecure.domain.config.WindscribeMeta
import dev.cluvex.zedsecure.domain.config.WindscribeServer
import dev.cluvex.zedsecure.domain.config.WindscribeSession
import dev.cluvex.zedsecure.shared.resources.Res
import dev.cluvex.zedsecure.shared.resources.*
import dev.cluvex.zedsecure.ui.components.PickerField
import dev.cluvex.zedsecure.ui.platform.appVerticalScroll
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import org.jetbrains.compose.resources.getString
import org.jetbrains.compose.resources.stringResource

private enum class WindscribeMode { DIRECT, OVER_AETHER }

private enum class WindscribeBusy { NONE, LOGIN, SERVERS, SAVE }

private fun WindscribeServer.key(): String = "$hostname|$ip3"

private fun modeOf(initialMode: String?, initialMeta: WindscribeMeta?): WindscribeMode = when {
    initialMode != null -> if (initialMode.lowercase() in
        setOf(WindscribeMeta.MODE_AETHER, "over_aether", "over-aether", "overaether")
    ) WindscribeMode.OVER_AETHER else WindscribeMode.DIRECT
    initialMeta?.overAether == true -> WindscribeMode.OVER_AETHER
    else -> WindscribeMode.DIRECT
}

/**
 * Windscribe account sheet, Mlm-style: sign in once (ASCII captcha
 * and 2FA handled in-sheet; later refreshes reuse the persisted
 * session and only an expired one asks again), see the account
 * details, browse/search every server the account may use, TCP-test
 * them, and save every protocol per server as one subscription.
 * Over-Aether is only a flag in the saved profiles' meta — no chain
 * profiles are shown. The password lives only in this sheet's state
 * until the session is established and is never stored.
 *
 * Servers install automatically as soon as a login or fetch
 * completes (like Proton) — there is no Save step to wait for. The
 * session is sealed as pending the moment login succeeds and the
 * login/fetch/install flow runs outside the composition scope, so
 * closing the sheet mid-flow loses neither the login nor the
 * install. The
 * sheet stays open showing the account, the installed summary and
 * the server list, and Direct / Over-Aether changes apply to the
 * installed subscription immediately.
 *
 * With [existingSubId] this is the "Check account" sheet: it opens
 * and stays open on the account details (from the saved session,
 * revalidated in place) and the Direct / Over-Aether settings,
 * which apply immediately. It does not fetch the server catalog on
 * open — that is the explicit "Fetch servers again" button (which
 * then installs automatically), and the refresh icon on the
 * subscription card re-fetches and updates the configs without
 * opening this sheet at all.
 *
 * Edit wiring: pass [initialMeta] (WindscribeMeta.parse(profile.note)),
 * [replaceId] = the existing profile id, and optionally
 * [initialUsername] / [initialMode] ("direct" | "aether") /
 * [initialSummary] to override the prefill/summary derived from the
 * meta. [onAdded] fires after the profile is saved either way.
 */
@Composable
fun WindscribeSheet(
    repository: ConfigRepository,
    initialUsername: String = "",
    initialMode: String? = null,
    initialSummary: String? = null,
    initialMeta: WindscribeMeta? = null,
    replaceId: String? = null,
    existingSubId: String? = null,
    initialAetherProfileId: String = "",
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
                initialUsername = initialUsername,
                initialMode = initialMode,
                initialSummary = initialSummary,
                initialMeta = initialMeta,
                replaceId = replaceId,
                existingSubId = existingSubId,
                initialAetherProfileId = initialAetherProfileId,
                onAdded = onAdded,
                onDismiss = onDismiss,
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
            initialUsername = initialUsername,
            initialMode = initialMode,
            initialSummary = initialSummary,
            initialMeta = initialMeta,
            replaceId = replaceId,
            existingSubId = existingSubId,
            initialAetherProfileId = initialAetherProfileId,
            onAdded = onAdded,
            onDismiss = onDismiss,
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
    initialUsername: String,
    initialMode: String?,
    initialSummary: String?,
    initialMeta: WindscribeMeta?,
    replaceId: String?,
    existingSubId: String?,
    initialAetherProfileId: String,
    onAdded: () -> Unit,
    onDismiss: () -> Unit,
    showTitle: Boolean,
    modifier: Modifier = Modifier,
) {
    val scope = rememberCoroutineScope()
    // Login -> fetch -> install runs here, NOT in the composition
    // scope: closing the sheet mid-flow must not cancel it and lose
    // the account (the session is also sealed as pending the moment
    // login succeeds, so even process death keeps it).
    val workScope = remember { CoroutineScope(SupervisorJob() + Dispatchers.Main) }
    val api = remember { WindscribeApi() }
    var username by remember { mutableStateOf(initialUsername.ifBlank { initialMeta?.username.orEmpty() }) }
    var password by remember { mutableStateOf("") }
    var twoFa by remember { mutableStateOf("") }
    var mode by remember { mutableStateOf(modeOf(initialMode, initialMeta)) }
    val aetherProfiles = remember { repository.aetherProfiles() }
    var aetherProfileId by remember {
        mutableStateOf(initialAetherProfileId.ifBlank { aetherProfiles.firstOrNull()?.id.orEmpty() })
    }
    var busy by remember { mutableStateOf(WindscribeBusy.NONE) }
    var error by remember { mutableStateOf<String?>(null) }
    var captchaToken by remember { mutableStateOf<String?>(null) }
    var captchaArt by remember { mutableStateOf<String?>(null) }
    var captchaAnswer by remember { mutableStateOf("") }
    var session by remember { mutableStateOf<WindscribeSession?>(null) }
    var catalog by remember { mutableStateOf<WindscribeCatalog?>(null) }
    var selectedKey by remember { mutableStateOf<String?>(null) }
    var search by remember { mutableStateOf("") }
    var sortFastest by remember { mutableStateOf(false) }
    val pings = remember { mutableStateMapOf<String, Long>() }
    var testing by remember { mutableStateOf(false) }
    var testDone by remember { mutableStateOf(0) }
    var testTotal by remember { mutableStateOf(0) }
    var testJob by remember { mutableStateOf<Job?>(null) }
    var installedSummary by remember { mutableStateOf<String?>(null) }
    var installedSubId by remember { mutableStateOf<String?>(null) }

    // Installed account opened via "Check account" / Accounts.
    val checkAccount = existingSubId != null
    val subscriptions by repository.subscriptions.collectAsStateWithLifecycle()
    val accountServerCount = existingSubId?.let { id ->
        subscriptions.firstOrNull { it.id == id }?.serverCount
    }

    val working = busy != WindscribeBusy.NONE
    val canLogin = !working && session == null && username.isNotBlank() && password.isNotEmpty() &&
        (captchaToken == null || captchaAnswer.isNotBlank())
    val selected = catalog?.servers?.firstOrNull { it.key() == selectedKey }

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
                    WindscribeError.GOOGLE_SSO -> Res.string.windscribe_err_google
                    else -> Res.string.windscribe_err_config
                },
            )
        }
    }

    /** Provision + install every protocol per server, right now. */
    suspend fun install(active: WindscribeSession, loaded: WindscribeCatalog) {
        busy = WindscribeBusy.SAVE
        error = null
        try {
            val entries = api.provisionAll(active, loaded)
            val sub = repository.installWindscribeSubscription(
                username = active.username,
                premium = active.premium,
                overAether = mode == WindscribeMode.OVER_AETHER,
                entries = entries,
                trafficUsedBytes = active.trafficUsedBytes,
                trafficMaxBytes = active.trafficMaxBytes,
                existingSubId = installedSubId ?: existingSubId,
                // Persisted sealed so the next refresh needs no login.
                session = active,
                aetherProfileId = aetherProfileId,
            )
            installedSubId = sub.id
            val byProtocol = entries.groupingBy { it.protocol }.eachCount()
                .entries.joinToString(", ") { "${it.key} ×${it.value}" }
            installedSummary = getString(Res.string.windscribe_installed, entries.size, byProtocol)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            if ((e as? WindscribeException)?.error == WindscribeError.AUTH) {
                repository.clearWindscribeSession(existingSubId)
                session = null
                catalog = null
            }
            fail(e)
        } finally {
            busy = WindscribeBusy.NONE
        }
    }

    suspend fun loadCatalog(active: WindscribeSession) {
        busy = WindscribeBusy.SERVERS
        try {
            val loaded = api.fetchCatalog(active)
            catalog = loaded
            // Preselect the previously saved server on Edit, else the
            // nearest/least-loaded entry the catalog is sorted by.
            selectedKey = loaded.servers.firstOrNull { it.hostname == initialMeta?.hostname }?.key()
                ?: loaded.servers.firstOrNull()?.key()
            error = null
            // Auto-add, like Proton: a completed login/fetch installs
            // every protocol per server at once instead of waiting
            // for a Save tap. The sheet stays open on the summary.
            install(active, loaded)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            // Dead session (expired/revoked): drop the saved one and
            // fall back to the login form instead of a retry loop.
            if ((e as? WindscribeException)?.error == WindscribeError.AUTH) {
                repository.clearWindscribeSession(existingSubId)
                session = null
                catalog = null
            }
            fail(e)
        } finally {
            busy = WindscribeBusy.NONE
        }
    }

    /** Mode/carrier change: for an installed account it applies to
     *  the subscription's configs immediately, no fetch/save needed. */
    fun applyMode(newMode: WindscribeMode, newAetherProfileId: String) {
        mode = newMode
        aetherProfileId = newAetherProfileId
        val targetSubId = installedSubId ?: existingSubId
        if (targetSubId != null) {
            repository.setWindscribeOverAether(
                targetSubId,
                newMode == WindscribeMode.OVER_AETHER,
                newAetherProfileId,
            )
        }
    }

    // Refresh without login: reuse the persisted session, revalidate
    // it, and only show the login form when it has actually expired.
    // A network failure keeps the saved session for the next attempt.
    // Check-account mode shows the saved account details right away
    // and does NOT go off fetching the server catalog — fetching is
    // the explicit button below (or the card's refresh icon). The
    // add/edit flows keep loading the catalog for the picker.
    suspend fun restoreSession() {
        val stored = repository.storedWindscribeSession(existingSubId) ?: return
        if (username.isBlank()) username = stored.username
        if (checkAccount) session = stored
        busy = WindscribeBusy.LOGIN
        try {
            val refreshed = api.refreshSession(stored)
            session = refreshed
            if (!checkAccount) loadCatalog(refreshed)
        } catch (e: CancellationException) {
            busy = WindscribeBusy.NONE
            throw e
        } catch (e: Exception) {
            busy = WindscribeBusy.NONE
            if ((e as? WindscribeException)?.error == WindscribeError.AUTH) {
                repository.clearWindscribeSession(existingSubId)
                if (checkAccount) session = null
            }
            fail(e)
        } finally {
            if (checkAccount && busy == WindscribeBusy.LOGIN) busy = WindscribeBusy.NONE
        }
    }

    LaunchedEffect(Unit) {
        workScope.launch { restoreSession() }
    }

    fun login() {
        if (!canLogin) return
        busy = WindscribeBusy.LOGIN
        error = null
        workScope.launch {
            try {
                val established = when (val token = captchaToken) {
                    null -> when (val result = api.beginLogin(username, password, twoFa)) {
                        is WindscribeLogin.Captcha -> {
                            captchaToken = result.token
                            captchaArt = result.asciiArt
                            captchaAnswer = ""
                            busy = WindscribeBusy.NONE
                            return@launch
                        }
                        is WindscribeLogin.Done -> result.session
                    }
                    else -> try {
                        api.finishLogin(username, password, twoFa, token, captchaAnswer)
                    } catch (e: WindscribeException) {
                        if (e.error != WindscribeError.CAPTCHA) throw e
                        // Wrong/expired answer: fetch a fresh challenge in
                        // place, like the official app, instead of making
                        // the user start over from the password.
                        when (val result = api.beginLogin(username, password, twoFa)) {
                            is WindscribeLogin.Captcha -> {
                                captchaToken = result.token
                                captchaArt = result.asciiArt
                                captchaAnswer = ""
                                busy = WindscribeBusy.NONE
                                fail(e)
                                return@launch
                            }
                            is WindscribeLogin.Done -> result.session
                        }
                    }
                }
                session = established
                // Seal the session right now, before the fetch and
                // install below: closing the sheet from here on
                // cannot lose the login.
                repository.savePendingWindscribeSession(established)
                password = ""
                twoFa = ""
                captchaToken = null
                captchaArt = null
                captchaAnswer = ""
                loadCatalog(established)
            } catch (e: CancellationException) {
                busy = WindscribeBusy.NONE
                throw e
            } catch (e: Exception) {
                busy = WindscribeBusy.NONE
                fail(e)
            }
        }
    }

    fun refreshCaptcha() {
        if (working || username.isBlank() || password.isEmpty()) return
        busy = WindscribeBusy.LOGIN
        error = null
        workScope.launch {
            try {
                when (val result = api.beginLogin(username, password, twoFa)) {
                    is WindscribeLogin.Captcha -> {
                        captchaToken = result.token
                        captchaArt = result.asciiArt
                        captchaAnswer = ""
                    }
                    is WindscribeLogin.Done -> {
                        session = result.session
                        repository.savePendingWindscribeSession(result.session)
                        password = ""; twoFa = ""
                        captchaToken = null; captchaArt = null; captchaAnswer = ""
                        loadCatalog(result.session)
                        return@launch
                    }
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                fail(e)
            } finally {
                if (busy == WindscribeBusy.LOGIN) busy = WindscribeBusy.NONE
            }
        }
    }

    fun resetAccount() {
        testJob?.cancel()
        // "Other account": the saved session must not silently
        // restore the account the user is switching away from.
        repository.clearWindscribeSession(existingSubId)
        session = null
        catalog = null
        selectedKey = null
        installedSummary = null
        installedSubId = null
        pings.clear()
        sortFastest = false
        search = ""
        password = ""
        twoFa = ""
        error = null
    }

    fun testAll(targets: List<WindscribeServer>) {
        if (targets.isEmpty() || testing) return
        testJob?.cancel()
        testing = true
        testDone = 0
        testTotal = targets.size
        testJob = scope.launch {
            try {
                val permits = Semaphore(16)
                targets.map { server ->
                    async {
                        // Honest label in the UI: a TCP connect to the
                        // host on 443. WireGuard is UDP, so this proves
                        // reachability/latency only, not the tunnel.
                        val ms = permits.withPermit { PingService.tcpPing(server.hostname, 443) }
                        pings[server.key()] = ms
                        testDone++
                    }
                }.awaitAll()
            } catch (e: CancellationException) {
                throw e
            } finally {
                testing = false
            }
        }
    }

    /** Manual retry, only reachable when the automatic install failed. */
    fun save() {
        val active = session ?: return
        val loaded = catalog ?: return
        if (working) return
        workScope.launch { install(active, loaded) }
    }

    val summary = initialSummary ?: initialMeta?.let { meta ->
        listOf(meta.username, meta.city, meta.hostname)
            .filter { it.isNotBlank() }.joinToString(" · ")
            .takeIf { it.isNotBlank() }
    }

    Column(modifier, verticalArrangement = Arrangement.spacedBy(12.dp)) {
        if (showTitle) {
            Text(
                stringResource(Res.string.windscribe_add_title),
                style = MaterialTheme.typography.titleLarge,
                fontWeight = FontWeight.Bold,
            )
        }
        if (!checkAccount) {
            Text(
                stringResource(Res.string.windscribe_hint),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        if (existingSubId != null && session == null) {
            Text(
                stringResource(Res.string.windscribe_refresh_hint),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        if (session == null && summary != null) {
            Text(
                stringResource(Res.string.windscribe_last, summary),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }

        val activeSession = session
        val activeCatalog = catalog
        if (activeSession == null) {
            OutlinedTextField(
                value = username,
                onValueChange = { username = it },
                label = { Text(stringResource(Res.string.windscribe_username)) },
                singleLine = true,
                enabled = !working,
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
                enabled = !working,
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
                enabled = !working,
                keyboardOptions = KeyboardOptions(
                    keyboardType = KeyboardType.Number,
                    autoCorrectEnabled = false,
                ),
                modifier = Modifier.fillMaxWidth(),
            )
            ModePicker(mode, { applyMode(it, aetherProfileId) }, aetherProfiles, aetherProfileId) { applyMode(mode, it) }

            val art = captchaArt
            if (art != null) {
                Text(
                    stringResource(Res.string.windscribe_captcha_hint),
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                CaptchaDotMatrix(art)
                OutlinedTextField(
                    value = captchaAnswer,
                    onValueChange = { captchaAnswer = it },
                    label = { Text(stringResource(Res.string.windscribe_captcha_answer)) },
                    singleLine = true,
                    enabled = !working,
                    keyboardOptions = KeyboardOptions(autoCorrectEnabled = false),
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedButton(onClick = { refreshCaptcha() }, enabled = !working) {
                    Text(stringResource(Res.string.windscribe_captcha_refresh))
                }
            }
        } else {
            AccountPanel(activeSession, accountServerCount)
            ModePicker(mode, { applyMode(it, aetherProfileId) }, aetherProfiles, aetherProfileId) { applyMode(mode, it) }
            if (activeCatalog == null) {
                // Check-account mode lands here on open: fetching the
                // server list is this explicit button (the fetch then
                // installs automatically). After a failed load the
                // same button retries with the live session instead of
                // a fresh login.
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(
                        onClick = { workScope.launch { loadCatalog(activeSession) } },
                        enabled = !working,
                    ) {
                        Text(
                            stringResource(
                                if (checkAccount && error == null) {
                                    Res.string.account_fetch_servers
                                } else {
                                    Res.string.windscribe_retry_servers
                                },
                            ),
                        )
                    }
                    TextButton(onClick = { resetAccount() }, enabled = !working) {
                        Text(stringResource(Res.string.windscribe_other_account))
                    }
                }
            } else {
                val query = search.trim()
                val filtered = if (query.isEmpty()) activeCatalog.servers else activeCatalog.servers.filter {
                    it.countryCode.contains(query, ignoreCase = true) || it.city.contains(query, ignoreCase = true) ||
                        it.nick.contains(query, ignoreCase = true) ||
                        it.hostname.contains(query, ignoreCase = true)
                }
                Text(
                    stringResource(Res.string.windscribe_servers, filtered.size),
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold,
                )
                OutlinedTextField(
                    value = search,
                    onValueChange = { search = it },
                    label = { Text(stringResource(Res.string.windscribe_search)) },
                    singleLine = true,
                    keyboardOptions = KeyboardOptions(autoCorrectEnabled = false),
                    modifier = Modifier.fillMaxWidth(),
                )
                Row(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    OutlinedButton(onClick = { testAll(filtered) }, enabled = !testing && filtered.isNotEmpty()) {
                        Text(stringResource(Res.string.windscribe_test_all))
                    }
                    FilterChip(
                        selected = !sortFastest,
                        onClick = { sortFastest = false },
                        label = { Text(stringResource(Res.string.windscribe_sort_default)) },
                    )
                    FilterChip(
                        selected = sortFastest,
                        onClick = { sortFastest = true },
                        enabled = pings.isNotEmpty(),
                        label = { Text(stringResource(Res.string.windscribe_sort_fastest)) },
                    )
                }
                if (testing) {
                    Text(
                        stringResource(Res.string.windscribe_testing, testDone, testTotal),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    LinearProgressIndicator(
                        progress = { if (testTotal == 0) 0f else testDone.toFloat() / testTotal },
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
                Text(
                    stringResource(Res.string.windscribe_test_hint),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                if (filtered.isEmpty()) {
                    Text(
                        stringResource(Res.string.windscribe_no_match),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                } else {
                    ServerList(
                        servers = filtered,
                        wgPort = activeCatalog.wgPort,
                        selectedKey = selectedKey,
                        pings = pings,
                        sortFastest = sortFastest,
                        onSelect = { selectedKey = it.key() },
                    )
                }
                // Every protocol per server (WireGuard, OpenVPN
                // UDP/TCP, IKEv2, Stealth, WStunnel) installed
                // automatically on login/fetch; the summary below
                // lists the counts.
                TextButton(onClick = { resetAccount() }, enabled = !working) {
                    Text(stringResource(Res.string.windscribe_other_account))
                }
            }
        }

        installedSummary?.let {
            Text(it, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.primary)
        }
        error?.let {
            Text(
                it,
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.error,
            )
        }

        if (working) {
            Text(
                stringResource(
                    when (busy) {
                        WindscribeBusy.SERVERS -> Res.string.windscribe_loading_servers
                        WindscribeBusy.SAVE -> Res.string.windscribe_saving
                        // Revalidating the saved session in check mode
                        // is not a sign-in.
                        else -> if (checkAccount && activeSession != null) {
                            Res.string.account_check
                        } else {
                            Res.string.windscribe_working
                        }
                    },
                ),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        if (activeSession == null) {
            PrimaryButton(
                text = stringResource(Res.string.windscribe_sign_in),
                enabled = canLogin,
                busy = working,
                onClick = { login() },
            )
        } else if (activeCatalog != null) {
            PrimaryButton(
                text = stringResource(
                    if (installedSummary != null) Res.string.action_close else Res.string.windscribe_save,
                ),
                enabled = !working,
                busy = working,
                onClick = {
                    when {
                        installedSummary == null -> save()
                        // Check-account sheet just closes; onAdded's
                        // "added" toast is for a brand-new account.
                        checkAccount -> onDismiss()
                        else -> onAdded()
                    }
                },
            )
        }
        if (checkAccount && installedSummary == null) {
            // The sheet stays open until the user closes it; mode
            // changes above already applied, nothing to save.
            OutlinedButton(
                onClick = onDismiss,
                enabled = !working,
                modifier = Modifier.fillMaxWidth(),
            ) { Text(stringResource(Res.string.close)) }
        }
    }

}

@Composable
private fun ModePicker(
    mode: WindscribeMode,
    onSelect: (WindscribeMode) -> Unit,
    aetherProfiles: List<dev.cluvex.zedsecure.domain.config.VpnProfile>,
    selectedAetherId: String,
    onSelectAether: (String) -> Unit,
) {
    PickerField(
        label = stringResource(Res.string.windscribe_mode),
        options = listOf(
            WindscribeMode.DIRECT to stringResource(Res.string.windscribe_mode_direct),
            WindscribeMode.OVER_AETHER to stringResource(Res.string.windscribe_mode_aether),
        ),
        selected = mode,
        onSelect = onSelect,
    )
    if (mode == WindscribeMode.OVER_AETHER) {
        AetherProfilePicker(aetherProfiles, selectedAetherId, onSelectAether)
        Text(
            stringResource(Res.string.windscribe_mode_aether_hint),
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}

@Composable
private fun AccountPanel(session: WindscribeSession, serverCount: Int? = null) {
    Column(
        Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(16.dp))
            .background(MaterialTheme.colorScheme.surfaceVariant)
            .padding(14.dp),
        verticalArrangement = Arrangement.spacedBy(4.dp),
    ) {
        Text(
            stringResource(Res.string.windscribe_account),
            style = MaterialTheme.typography.labelLarge,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Row(
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                session.username,
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.Bold,
            )
            Text(
                stringResource(
                    if (session.premium) Res.string.windscribe_premium else Res.string.windscribe_free,
                ),
                style = MaterialTheme.typography.labelLarge,
                color = MaterialTheme.colorScheme.primary,
                fontWeight = FontWeight.SemiBold,
            )
        }
        if (session.isNewUser) {
            Text(
                stringResource(Res.string.windscribe_google_new),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.primary,
            )
        }
        session.email?.let {
            Text(stringResource(Res.string.windscribe_email, it), style = MaterialTheme.typography.bodyMedium)
        }
        val used = session.trafficUsedBytes
        val max = session.trafficMaxBytes
        when {
            used != null && max != null -> Text(
                stringResource(Res.string.windscribe_traffic, formatBytes(used), formatBytes(max)),
                style = MaterialTheme.typography.bodyMedium,
            )
            used != null -> Text(
                stringResource(Res.string.windscribe_traffic_used, formatBytes(used)),
                style = MaterialTheme.typography.bodyMedium,
            )
            max != null -> Text(
                stringResource(Res.string.windscribe_traffic_max, formatBytes(max)),
                style = MaterialTheme.typography.bodyMedium,
            )
        }
        session.plan?.let {
            Text(stringResource(Res.string.windscribe_plan, it), style = MaterialTheme.typography.bodyMedium)
        }
        session.expiry?.let {
            Text(stringResource(Res.string.windscribe_expiry, it), style = MaterialTheme.typography.bodyMedium)
        }
        serverCount?.let {
            Text(stringResource(Res.string.servers_count, it), style = MaterialTheme.typography.bodyMedium)
        }
    }
}

@Composable
private fun ServerList(
    servers: List<WindscribeServer>,
    wgPort: Int,
    selectedKey: String?,
    pings: Map<String, Long>,
    sortFastest: Boolean,
    onSelect: (WindscribeServer) -> Unit,
) {
    LazyColumn(
        modifier = Modifier.fillMaxWidth().heightIn(max = 340.dp),
        verticalArrangement = Arrangement.spacedBy(6.dp),
    ) {
        if (sortFastest) {
            val ordered = servers.sortedBy { server ->
                when (val ms = pings[server.key()]) {
                    null -> 1_000_000L
                    -1L -> 2_000_000L
                    else -> ms
                }
            }
            items(ordered, key = { it.key() }) { server ->
                ServerRow(server, wgPort, server.key() == selectedKey, pings[server.key()]) { onSelect(server) }
            }
        } else {
            val grouped = servers
                .sortedWith(compareBy({ it.countryCode }, { it.city }, { it.load ?: 100 }, { it.hostname }))
                .groupBy { it.countryCode }
            grouped.forEach { (country, group) ->
                item(key = "header-$country") {
                    Text(
                        country,
                        style = MaterialTheme.typography.labelLarge,
                        fontWeight = FontWeight.Bold,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.padding(top = 6.dp),
                    )
                }
                items(group, key = { it.key() }) { server ->
                    ServerRow(server, wgPort, server.key() == selectedKey, pings[server.key()]) { onSelect(server) }
                }
            }
        }
    }
}

@Composable
private fun ServerRow(
    server: WindscribeServer,
    wgPort: Int,
    selected: Boolean,
    pingMs: Long?,
    onClick: () -> Unit,
) {
    val shape = RoundedCornerShape(14.dp)
    Row(
        Modifier
            .fillMaxWidth()
            .clip(shape)
            .background(
                if (selected) MaterialTheme.colorScheme.primaryContainer
                else MaterialTheme.colorScheme.surfaceVariant,
            )
            .border(
                width = if (selected) 2.dp else 1.dp,
                color = if (selected) MaterialTheme.colorScheme.primary
                    else MaterialTheme.colorScheme.outlineVariant,
                shape = shape,
            )
            .clickable { onClick() }
            .padding(horizontal = 12.dp, vertical = 10.dp),
        horizontalArrangement = Arrangement.spacedBy(10.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            val title = listOf(server.countryCode, server.city, server.nick)
                .filter { it.isNotBlank() }.distinct().joinToString(" · ")
            Text(title, style = MaterialTheme.typography.bodyLarge, fontWeight = FontWeight.SemiBold)
            val load = server.load?.let { " · " + stringResource(Res.string.windscribe_load, it) }.orEmpty()
            Text(
                "${server.hostname} · WireGuard :$wgPort$load",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        Column(horizontalAlignment = Alignment.End) {
            when {
                pingMs == null -> Unit
                pingMs < 0 -> Text(
                    stringResource(Res.string.windscribe_ping_fail),
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.error,
                    fontWeight = FontWeight.SemiBold,
                )
                else -> Text(
                    stringResource(Res.string.windscribe_ping_ms, pingMs.toInt()),
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.primary,
                    fontWeight = FontWeight.SemiBold,
                )
            }
            if (selected) {
                Text(
                    stringResource(Res.string.windscribe_selected),
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.primary,
                )
            }
        }
    }
}

@Composable
private fun PrimaryButton(text: String, enabled: Boolean, busy: Boolean, onClick: () -> Unit) {
    if (dev.cluvex.zedsecure.ui.noir.Noir.active) {
        dev.cluvex.zedsecure.ui.noir.NoirButton(
            text = text,
            onClick = onClick,
            kind = dev.cluvex.zedsecure.ui.noir.NoirButtonKind.Accent,
            enabled = enabled,
            height = 52.dp,
            modifier = Modifier.fillMaxWidth(),
        )
    } else {
        Button(
            enabled = enabled,
            onClick = onClick,
            shape = RoundedCornerShape(18.dp),
            modifier = Modifier.fillMaxWidth().height(54.dp),
        ) {
            if (busy) {
                CircularProgressIndicator(
                    modifier = Modifier.height(20.dp),
                    strokeWidth = 2.dp,
                )
            } else {
                Text(text, fontWeight = FontWeight.SemiBold)
            }
        }
    }
}

/** Human traffic size without locale formatting: 1.5 GB, 300 MB, … */
private fun formatBytes(bytes: Long): String {
    val units = listOf("B", "KB", "MB", "GB", "TB")
    var value = bytes.toDouble()
    var unit = 0
    while (value >= 1024 && unit < units.lastIndex) {
        value /= 1024
        unit++
    }
    val tenths = (value * 10 + 0.5).toLong()
    val whole = tenths / 10
    val fraction = tenths % 10
    return if (fraction == 0L || unit == 0) "$whole ${units[unit]}"
        else "$whole.$fraction ${units[unit]}"
}


/**
 * The ASCII captcha as a dot matrix instead of monospace text: every
 * art cell is subdivided into a denser grid of smaller dots, bilinearly
 * interpolated from the cell occupancy so digit edges come out smooth
 * and readable rather than blocky. The most common character is the
 * background (usually space, sometimes a dot), everything else is ink.
 */
@Composable
private fun CaptchaDotMatrix(art: String) {
    val lines = remember(art) { art.trim('\n', '\r').lines() }
    val rows = lines.size
    val cols = lines.maxOfOrNull { it.length } ?: 0
    if (rows == 0 || cols == 0) return
    val occupancy = remember(art) {
        val background = lines.joinToString("").groupingBy { it }.eachCount()
            .maxByOrNull { it.value }?.key ?: ' '
        FloatArray(rows * cols) { index ->
            val line = lines[index / cols]
            val col = index % cols
            if (col < line.length && line[col] != background) 1f else 0f
        }
    }
    val dotColor = MaterialTheme.colorScheme.onSurface
    val shape = RoundedCornerShape(14.dp)
    Canvas(
        Modifier
            .fillMaxWidth()
            // Monospace cells are taller than wide; keep that proportion
            // so the digits are not stretched.
            .aspectRatio((cols * 0.62f) / rows)
            .clip(shape)
            .background(MaterialTheme.colorScheme.surfaceVariant)
            .padding(10.dp),
    ) {
        val subdivide = 3
        val subCols = cols * subdivide
        val subRows = rows * subdivide
        val stepX = size.width / subCols
        val stepY = size.height / subRows
        // Smaller dots on the denser grid: radius well under half the
        // spacing, so neighbouring dots stay separate points.
        val radius = minOf(stepX, stepY) * 0.34f
        fun sample(col: Float, row: Float): Float {
            val x0 = col.toInt().coerceIn(0, cols - 1)
            val y0 = row.toInt().coerceIn(0, rows - 1)
            val x1 = (x0 + 1).coerceAtMost(cols - 1)
            val y1 = (y0 + 1).coerceAtMost(rows - 1)
            val fx = (col - x0).coerceIn(0f, 1f)
            val fy = (row - y0).coerceIn(0f, 1f)
            val top = occupancy[y0 * cols + x0] * (1 - fx) + occupancy[y0 * cols + x1] * fx
            val bottom = occupancy[y1 * cols + x0] * (1 - fx) + occupancy[y1 * cols + x1] * fx
            return top * (1 - fy) + bottom * fy
        }
        for (subRow in 0 until subRows) {
            val gridRow = (subRow + 0.5f) / subdivide - 0.5f
            for (subCol in 0 until subCols) {
                val gridCol = (subCol + 0.5f) / subdivide - 0.5f
                if (sample(gridCol, gridRow) > 0.38f) {
                    drawCircle(
                        color = dotColor,
                        radius = radius,
                        center = Offset((subCol + 0.5f) * stepX, (subRow + 0.5f) * stepY),
                    )
                }
            }
        }
    }
}
