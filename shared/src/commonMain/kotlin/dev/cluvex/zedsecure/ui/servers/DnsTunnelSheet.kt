@file:OptIn(androidx.compose.material3.ExperimentalMaterial3Api::class)

package dev.cluvex.zedsecure.ui.servers

import org.jetbrains.compose.resources.StringResource

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.TextButton
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.SheetValue
import androidx.compose.material3.rememberBottomSheetState
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Slider
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import org.jetbrains.compose.resources.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import dev.cluvex.zedsecure.shared.resources.Res
import dev.cluvex.zedsecure.shared.resources.*
import dev.cluvex.zedsecure.data.config.ConfigRepository
import dev.cluvex.zedsecure.domain.config.DnsTunnelProfile
import dev.cluvex.zedsecure.domain.config.VpnProfile
import dev.cluvex.zedsecure.domain.config.DohPresets
import dev.cluvex.zedsecure.ui.components.PickerField
import dev.cluvex.zedsecure.ui.platform.draggableHorizontalScroll
import dev.cluvex.zedsecure.ui.platform.LocalPlatform
import dev.cluvex.zedsecure.ui.platform.appVerticalScroll
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

@Composable
fun DnsTunnelSheet(
    initial: DnsTunnelProfile? = null,
    initialName: String = "",
    initialEngine: String? = null,
    initialTransport: String? = null,
    repository: ConfigRepository? = null,
    onDismiss: () -> Unit,
    onSave: (name: String, DnsTunnelProfile) -> Unit,
) {
    var name by remember { mutableStateOf(initialName) }
    var engine by remember { mutableStateOf(initial?.engine ?: initialEngine ?: DnsTunnelProfile.ENGINE_DNSTT) }
    var domain by remember { mutableStateOf(initial?.domain ?: "") }
    var publicKey by remember { mutableStateOf(initial?.publicKey ?: "") }
    var transport by remember { mutableStateOf(initial?.dnsTransport ?: initialTransport ?: DnsTunnelProfile.TRANSPORT_UDP) }
    var dohUrl by remember { mutableStateOf(initial?.dohUrl ?: "") }
    var resolvers by remember { mutableStateOf(initial?.resolvers?.split(',', '\n')?.map { it.trim() }?.filter { it.isNotEmpty() }?.joinToString("\n") ?: "") }
    var resolverMode by remember { mutableStateOf(initial?.resolverMode ?: DnsTunnelProfile.MODE_FANOUT) }
    var spread by remember { mutableStateOf(initial?.rrSpreadCount ?: 3) }
    var authoritative by remember { mutableStateOf(initial?.authoritative ?: false) }
    var autoTune by remember { mutableStateOf(initial?.autoTune ?: false) }
    var payloadSize by remember { mutableStateOf(initial?.dnsPayloadSize ?: 0) }
    var recordType by remember { mutableStateOf(initial?.recordType ?: "txt") }
    var qnameLen by remember { mutableStateOf((initial?.maxQnameLen ?: 180).coerceAtLeast(180)) }
    var rps by remember { mutableStateOf(initial?.rps?.takeIf { it > 0 }?.toString() ?: "") }
    var idleTimeout by remember { mutableStateOf(initial?.idleTimeout?.takeIf { it > 0 }?.toString() ?: "") }
    var keepalive by remember { mutableStateOf(initial?.keepalive?.takeIf { it > 0 }?.toString() ?: "") }
    var udpTimeout by remember { mutableStateOf(initial?.udpTimeout?.takeIf { it > 0 }?.toString() ?: "") }
    var maxLabels by remember { mutableStateOf(initial?.maxNumLabels?.takeIf { it > 0 }?.toString() ?: "") }
    var clientIdSize by remember { mutableStateOf(initial?.clientIdSize?.takeIf { it > 0 }?.toString() ?: "") }
    var socksUser by remember { mutableStateOf(initial?.socksUser ?: "") }
    var socksPass by remember { mutableStateOf(initial?.socksPass ?: "") }
    var advancedOpen by remember { mutableStateOf(false) }
    // SlipNet-style DoH block state.
    var dohCustomTestUrls by remember { mutableStateOf("") }
    var dohListOpen by remember { mutableStateOf(false) }
    var dohGuideOpen by remember { mutableStateOf(false) }
    var dohTestOpen by remember { mutableStateOf(false) }
    var dohTesting by remember { mutableStateOf(false) }
    var dohTested by remember { mutableStateOf(0) }
    var dohTestTotal by remember { mutableStateOf(0) }
    var dohResults by remember { mutableStateOf<List<DohTestResult>>(emptyList()) }
    val dohScope = rememberCoroutineScope()
    val dohPlatform = LocalPlatform.current

    fun runDohTest(customOnly: Boolean) {
        val custom = dohCustomTestUrls.lines().map { it.trim() }
            .filter { it.startsWith("http", ignoreCase = true) }
            .map { DohPresets.Server(it.removePrefix("https://").substringBefore('/'), it) }
        val targets = if (customOnly) {
            (listOfNotNull(dohUrl.trim().takeIf { it.startsWith("http", ignoreCase = true) }
                ?.let { DohPresets.Server(it.removePrefix("https://").substringBefore('/'), it) }) + custom)
                .distinctBy { it.url }
        } else {
            (DohPresets.SERVERS + custom).distinctBy { it.url }
        }
        if (targets.isEmpty()) return
        dohTestOpen = true
        dohTesting = true
        dohTested = 0
        dohTestTotal = targets.size
        dohResults = emptyList()
        dohScope.launch {
            val done = mutableListOf<DohTestResult>()
            val lock = Mutex()
            withContext(Dispatchers.IO) {
                targets.map { server ->
                    async {
                        val result = probeDoh(server)
                        lock.withLock {
                            done += result
                            dohResults = done.sortedWith(
                                compareBy<DohTestResult> { it.ms ?: Long.MAX_VALUE }.thenBy { it.server.name },
                            )
                            dohTested = done.size
                        }
                    }
                }.awaitAll()
            }
            dohTesting = false
        }
    }

    var sshEnabled by remember { mutableStateOf(initial?.sshEnabled ?: false) }
    var sshHost by remember { mutableStateOf(initial?.sshHost ?: "") }
    var sshPort by remember { mutableStateOf((initial?.sshPort ?: 22).toString()) }
    var sshUser by remember { mutableStateOf(initial?.sshUsername ?: "") }
    var sshAuth by remember { mutableStateOf(initial?.sshAuthType ?: DnsTunnelProfile.AUTH_PASSWORD) }
    var sshPass by remember { mutableStateOf(initial?.sshPassword ?: "") }
    var sshKey by remember { mutableStateOf(initial?.sshPrivateKey ?: "") }
    var sshKeyPass by remember { mutableStateOf(initial?.sshKeyPassphrase ?: "") }
    var sshServerKey by remember { mutableStateOf(initial?.sshHostKey ?: "") }
    var forwardDns by remember { mutableStateOf(initial?.forwardDnsThroughSsh ?: false) }
    var encryptionMethod by remember { mutableStateOf(initial?.encryptionMethod ?: 1) }

    // Standalone DoH (its own add entry, or a legacy profile saved
    // with the DoH transport): only the SlipNet block below exists.
    // Nothing above or below it may interfere with saving/working.
    val isDoh = engine == DnsTunnelProfile.ENGINE_DOH ||
        transport == DnsTunnelProfile.TRANSPORT_DOH

    fun current(): DnsTunnelProfile = if (isDoh) {
        DnsTunnelProfile(
            engine = DnsTunnelProfile.ENGINE_DOH,
            domain = "",
            publicKey = "",
            dnsTransport = DnsTunnelProfile.TRANSPORT_DOH,
            resolvers = "",
            dohUrl = dohUrl.trim(),
        )
    } else DnsTunnelProfile(
        engine = engine,
        domain = domain.trim(),
        publicKey = publicKey.trim(),
        dnsTransport = transport,
        // Per-config resolvers: this profile's own list only.
        resolvers = resolvers.split(',', '\n').map { it.trim() }.filter { it.isNotEmpty() }.distinct().joinToString(","),
        dohUrl = "",
        resolverMode = resolverMode,
        rrSpreadCount = spread,
        authoritative = authoritative,
        autoTune = autoTune,
        dnsPayloadSize = payloadSize,
        recordType = recordType,
        maxQnameLen = qnameLen,
        rps = rps.toDoubleOrNull() ?: 0.0,
        idleTimeout = idleTimeout.toIntOrNull() ?: 0,
        keepalive = keepalive.toIntOrNull() ?: 0,
        udpTimeout = udpTimeout.toIntOrNull() ?: 0,
        maxNumLabels = maxLabels.toIntOrNull() ?: 0,
        clientIdSize = clientIdSize.toIntOrNull() ?: 0,
        socksUser = socksUser.trim(),
        socksPass = socksPass,
        sshEnabled = sshEnabled,
        sshHost = sshHost.trim(),
        sshPort = sshPort.toIntOrNull() ?: 22,
        sshUsername = sshUser.trim(),
        sshAuthType = sshAuth,
        sshPassword = sshPass,
        sshPrivateKey = sshKey.trim(),
        sshKeyPassphrase = sshKeyPass,
        sshHostKey = dev.cluvex.zedsecure.core.SshHostKeys.pinsOf(sshServerKey).joinToString(","),
        forwardDnsThroughSsh = forwardDns,
        encryptionMethod = encryptionMethod,
    )

    val isVaydns = engine == DnsTunnelProfile.ENGINE_VAYDNS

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
                stringResource(if (isDoh) Res.string.doh_add_profile else Res.string.dns_tunnel_add_title),
                style = MaterialTheme.typography.titleLarge,
                fontWeight = FontWeight.Bold,
            )

            if (!isDoh) {
                PickerField(
                    label = stringResource(Res.string.dns_tunnel_engine),
                    options = DnsTunnelProfile.ENGINES,
                    selected = engine,
                    onSelect = { engine = it },
                )
            }
            Field(
                name,
                if (isDoh) Res.string.doh_profile_name else Res.string.manual_remark,
                placeholder = if (isDoh) "My VPN Server" else null,
            ) { name = it }
            if (!isDoh) {
                Field(domain, Res.string.dns_tunnel_domain, placeholder = "t.example.com") { domain = it }
                Field(publicKey, Res.string.dns_tunnel_pubkey) { publicKey = it }
                if (engine == DnsTunnelProfile.ENGINE_COTTENDNS) {
                    // Must match the server (panel profiles carry 5).
                    // Editable so a profile imported before the method
                    // was stored can be fixed without re-importing.
                    PickerField(
                        label = "Encryption method (0-5, panel = 5)",
                        options = (0..5).map { it.toString() to it.toString() },
                        selected = encryptionMethod.toString(),
                        onSelect = { encryptionMethod = it.toIntOrNull() ?: 1 },
                    )
                }

                Label(Res.string.dns_tunnel_transport)
                SingleChoiceSegmentedButtonRow(Modifier.fillMaxWidth()) {
                    DnsTunnelProfile.TRANSPORTS.forEachIndexed { i, (value, display) ->
                        SegmentedButton(
                            selected = transport == value,
                            onClick = { transport = value },
                            shape = SegmentedButtonDefaults.itemShape(i, DnsTunnelProfile.TRANSPORTS.size),
                        ) { Text(display) }
                    }
                }

                Text(
                    stringResource(Res.string.dns_tunnel_transport_hint),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }

            if (isDoh) {
                // Exactly the SlipNet DoH profile block: preset server
                // picker (name + URL), custom URL, custom URLs to test,
                // import list, Presets/Custom test buttons, the
                // DNS-only warning and the server setup guide.
                val selectedPreset = DohPresets.SERVERS.firstOrNull { it.url == dohUrl }
                OutlinedTextField(
                    value = selectedPreset?.name ?: "",
                    onValueChange = {},
                    readOnly = true,
                    label = { Text(stringResource(Res.string.dns_tunnel_doh_server)) },
                    placeholder = { Text(stringResource(Res.string.doh_select_server)) },
                    trailingIcon = {
                        Icon(
                            painter = org.jetbrains.compose.resources.painterResource(Res.drawable.ic_keyboard_arrow_down),
                            contentDescription = null,
                        )
                    },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth().clickable { dohListOpen = !dohListOpen },
                )
                Text(
                    stringResource(Res.string.doh_select_hint),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                AnimatedVisibility(dohListOpen) {
                    Surface(
                        color = MaterialTheme.colorScheme.surfaceContainerLow,
                        shape = RoundedCornerShape(14.dp),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Column(
                            Modifier.heightIn(max = 420.dp).verticalScroll(rememberScrollState())
                                .padding(vertical = 6.dp),
                        ) {
                            DohPresets.SERVERS.forEach { server ->
                                Column(
                                    Modifier.fillMaxWidth()
                                        .clickable { dohUrl = server.url; dohListOpen = false }
                                        .padding(horizontal = 16.dp, vertical = 9.dp),
                                ) {
                                    Text(server.name, style = MaterialTheme.typography.bodyLarge)
                                    Text(
                                        server.url,
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    )
                                }
                            }
                            Text(
                                stringResource(Res.string.doh_custom_url_entry),
                                style = MaterialTheme.typography.bodyLarge,
                                modifier = Modifier.fillMaxWidth()
                                    .clickable { dohListOpen = false }
                                    .padding(horizontal = 16.dp, vertical = 12.dp),
                            )
                        }
                    }
                }
                Field(dohUrl, Res.string.doh_custom_url, placeholder = "https://dns.google/dns-query") { dohUrl = it }
                Field(
                    dohCustomTestUrls, Res.string.doh_custom_test_urls, minLines = 2,
                ) { dohCustomTestUrls = it }
                Text(
                    stringResource(Res.string.doh_custom_test_hint),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                OutlinedButton(
                    onClick = {
                        dohScope.launch {
                            val picked = dohPlatform.pickFileBytes() ?: return@launch
                            val urls = Regex("https?://[^\\s,;\"']+")
                                .findAll(picked.bytes.decodeToString())
                                .map { it.value.trimEnd('.', ')', ']') }
                                .toList()
                            if (urls.isNotEmpty()) {
                                val have = dohCustomTestUrls.lines().map { it.trim() }.filter { it.isNotEmpty() }
                                dohCustomTestUrls = (have + urls).distinct().joinToString("\n")
                            }
                        }
                    },
                    shape = RoundedCornerShape(50),
                    modifier = Modifier.fillMaxWidth().height(50.dp),
                ) {
                    Text("⇪  " + stringResource(Res.string.doh_import_list), fontWeight = FontWeight.Medium)
                }
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    OutlinedButton(
                        onClick = { runDohTest(customOnly = false) },
                        shape = RoundedCornerShape(50),
                        modifier = Modifier.weight(1f).height(50.dp),
                    ) {
                        Text("◉  " + stringResource(Res.string.doh_presets), fontWeight = FontWeight.Medium)
                    }
                    OutlinedButton(
                        onClick = { runDohTest(customOnly = true) },
                        enabled = dohUrl.isNotBlank() || dohCustomTestUrls.isNotBlank(),
                        shape = RoundedCornerShape(50),
                        modifier = Modifier.weight(1f).height(50.dp),
                    ) {
                        Text("◉  " + stringResource(Res.string.doh_custom), fontWeight = FontWeight.Medium)
                    }
                }
                Surface(
                    color = MaterialTheme.colorScheme.errorContainer.copy(alpha = 0.55f),
                    shape = RoundedCornerShape(14.dp),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(Modifier.padding(horizontal = 16.dp, vertical = 12.dp)) {
                        Text(
                            "⚠  " + stringResource(Res.string.doh_warn_title),
                            style = MaterialTheme.typography.titleSmall,
                            fontWeight = FontWeight.Bold,
                            color = MaterialTheme.colorScheme.onErrorContainer,
                        )
                        Text(
                            stringResource(Res.string.doh_warn_body),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onErrorContainer,
                        )
                    }
                }
                Surface(
                    onClick = { dohGuideOpen = !dohGuideOpen },
                    color = MaterialTheme.colorScheme.surfaceContainerHigh,
                    shape = RoundedCornerShape(14.dp),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Row(
                        Modifier.padding(horizontal = 16.dp, vertical = 14.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text("⧉  ", style = MaterialTheme.typography.bodyLarge)
                        Text(
                            stringResource(Res.string.doh_setup_guide),
                            fontWeight = FontWeight.Medium,
                            color = MaterialTheme.colorScheme.primary,
                        )
                    }
                }
                AnimatedVisibility(dohGuideOpen) {
                    Text(
                        stringResource(Res.string.doh_setup_guide_body),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            } else {
                // This config's own resolver list. Scan opens the
                // scanner with this config's domain as the test domain;
                // its add-first-100 button lands here, nowhere else.
                Field(resolvers, Res.string.dns_tunnel_resolver, placeholder = "8.8.8.8", minLines = 3) { resolvers = it }
                ResolverScanTools(
                    repository = repository,
                    domain = domain,
                    recordType = if (isVaydns) recordType.uppercase() else "TXT",
                    profile = {
                        current().takeIf { it.domain.isNotBlank() }
                            ?.let { VpnProfile.fromDnsTunnel(it, id = "scan-preview", addedAt = 0L, name = name.trim()) }
                    },
                    onAddResolvers = { list ->
                        val have = resolvers.split(',', '\n').map { it.trim() }.filter { it.isNotEmpty() }
                        resolvers = (list + have).distinct().joinToString("\n")
                    },
                )

                Label(Res.string.dns_tunnel_resolver_mode)
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    DnsTunnelProfile.RESOLVER_MODES.forEach { (value, display) ->
                        FilterChip(
                            selected = resolverMode == value,
                            onClick = { resolverMode = value },
                            label = { Text(display) },
                        )
                    }
                }
                if (resolverMode == DnsTunnelProfile.MODE_ROUND_ROBIN) {
                    Stepper(
                        labelRes = Res.string.dns_tunnel_spread,
                        value = spread, min = 1, max = 5,
                        onChange = { spread = it },
                    )
                }
            }

            // Below the SlipNet DoH block there is nothing: no
            // authoritative/query-size/SOCKS/SSH fields for DoH.
            if (!isDoh) {
            if (engine == DnsTunnelProfile.ENGINE_DNSTT) {
                SwitchRow(Res.string.dns_tunnel_authoritative, authoritative) { authoritative = it }
                if (authoritative) Warn(Res.string.dns_tunnel_authoritative_warn)
            }

            if (isVaydns) {
                Label(Res.string.dns_tunnel_record_type)
                Row(
                    Modifier.draggableHorizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    DnsTunnelProfile.RECORD_TYPES.forEach { rt ->
                        FilterChip(
                            selected = recordType == rt,
                            onClick = { recordType = rt },
                            label = { Text(rt.uppercase()) },
                        )
                    }
                }
                run {
                    Label(Res.string.dns_tunnel_query_len, suffix = "$qnameLen")
                    @Suppress("DEPRECATION")
                    Slider(
                        value = qnameLen.toFloat(),
                        onValueChange = { qnameLen = it.toInt() },
                        valueRange = 60f..253f,
                    )
                    Field(rps, Res.string.dns_tunnel_rps, placeholder = "0", numeric = true) { rps = it }
                }

                Surface(
                    onClick = { advancedOpen = !advancedOpen },
                    color = MaterialTheme.colorScheme.surfaceContainerHigh,
                    shape = RoundedCornerShape(14.dp),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Row(
                        Modifier.padding(horizontal = 16.dp, vertical = 12.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(
                            stringResource(Res.string.dns_tunnel_advanced),
                            modifier = Modifier.weight(1f),
                            fontWeight = FontWeight.Medium,
                        )
                        Icon(
                            painter = org.jetbrains.compose.resources.painterResource(
                                if (advancedOpen) Res.drawable.ic_keyboard_arrow_down else Res.drawable.ic_chevron_right,
                            ),
                            contentDescription = null,
                        )
                    }
                }
                AnimatedVisibility(advancedOpen) {
                    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                        Field(idleTimeout, Res.string.dns_tunnel_idle, placeholder = "10", numeric = true) { idleTimeout = it }
                        Field(keepalive, Res.string.dns_tunnel_keepalive, placeholder = "2", numeric = true) { keepalive = it }
                        Field(udpTimeout, Res.string.dns_tunnel_udp_timeout, placeholder = "500", numeric = true) { udpTimeout = it }
                        Field(maxLabels, Res.string.dns_tunnel_max_labels, placeholder = "0", numeric = true) { maxLabels = it }
                        Field(clientIdSize, Res.string.dns_tunnel_client_id, placeholder = "2", numeric = true) { clientIdSize = it }
                    }
                }
            } else {
                Label(Res.string.dns_tunnel_query_size, suffix = if (payloadSize == 0) "full" else "$payloadSize")
                Row(
                    Modifier.draggableHorizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    DnsTunnelProfile.PAYLOAD_PRESETS.forEach { p ->
                        FilterChip(
                            selected = payloadSize == p,
                            onClick = { payloadSize = p },
                            label = { Text(if (p == 0) "Full" else "$p") },
                        )
                    }
                }
            }

            Field(socksUser, Res.string.dns_tunnel_socks_user) { socksUser = it }
            Field(socksPass, Res.string.dns_tunnel_socks_pass) { socksPass = it }

            SwitchRow(Res.string.dns_ssh_enable, sshEnabled) { sshEnabled = it }
            AnimatedVisibility(sshEnabled) {
                Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    Field(sshHost, Res.string.ssh_host, placeholder = "example.com") { sshHost = it }
                    Field(sshPort, Res.string.ssh_port, numeric = true) { sshPort = it }
                    Field(sshUser, Res.string.ssh_username) { sshUser = it }
                    PickerField(
                        label = stringResource(Res.string.ssh_auth),
                        options = listOf(
                            DnsTunnelProfile.AUTH_PASSWORD to stringResource(Res.string.ssh_auth_password),
                            DnsTunnelProfile.AUTH_KEY to stringResource(Res.string.ssh_auth_key),
                        ),
                        selected = sshAuth,
                        onSelect = { sshAuth = it },
                    )
                    if (sshAuth == DnsTunnelProfile.AUTH_KEY) {
                        Field(sshKey, Res.string.ssh_private_key, minLines = 4) { sshKey = it }
                        Field(sshKeyPass, Res.string.ssh_passphrase) { sshKeyPass = it }
                    } else {
                        Field(sshPass, Res.string.manual_password) { sshPass = it }
                    }
                    SshServerKey(
                        dev.cluvex.zedsecure.core.SshHostKeys.placeOf(sshHost, sshPort.toIntOrNull() ?: 22, through = domain),
                        sshServerKey,
                    ) { sshServerKey = it }
                    SwitchRow(Res.string.dns_ssh_forward, forwardDns) { forwardDns = it }
                }
            }
            }

            Button(
                enabled = if (isDoh) {
                    dohUrl.trim().startsWith("http", ignoreCase = true)
                } else {
                    dev.cluvex.zedsecure.core.SshHostKeys.isFingerprint(sshServerKey)
                },
                onClick = {
                    onSave(
                        name.trim(),
                        current(),
                    )
                },
                shape = RoundedCornerShape(18.dp),
                modifier = Modifier.fillMaxWidth().height(54.dp),
            ) {
                Text(stringResource(Res.string.action_save), fontWeight = FontWeight.SemiBold)
            }
        }
    }

    if (dohTestOpen) {
        AlertDialog(
            onDismissRequest = { dohTestOpen = false },
            title = {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(stringResource(Res.string.doh_test_title), fontWeight = FontWeight.Bold)
                    if (dohTesting) {
                        Spacer(Modifier.width(10.dp))
                        CircularProgressIndicator(Modifier.size(16.dp), strokeWidth = 2.dp)
                    }
                }
            },
            text = {
                Column {
                    Text(
                        if (dohTesting) {
                            stringResource(Res.string.doh_testing, dohTested, dohTestTotal)
                        } else {
                            stringResource(Res.string.doh_test_done, dohTestTotal)
                        },
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Spacer(Modifier.height(10.dp))
                    Column(
                        Modifier.heightIn(max = 460.dp).verticalScroll(rememberScrollState()),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        dohResults.forEach { result ->
                            Surface(
                                onClick = {
                                    if (result.ms != null) {
                                        dohUrl = result.server.url
                                        dohTestOpen = false
                                    }
                                },
                                color = MaterialTheme.colorScheme.surfaceContainerLow,
                                shape = RoundedCornerShape(12.dp),
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Row(
                                    Modifier.padding(horizontal = 14.dp, vertical = 10.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                ) {
                                    Column(Modifier.weight(1f)) {
                                        Text(result.server.name, style = MaterialTheme.typography.bodyLarge)
                                        Text(
                                            result.server.url,
                                            style = MaterialTheme.typography.bodySmall,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                                            maxLines = 1,
                                        )
                                    }
                                    Text(
                                        result.ms?.let { "$it ms" }
                                            ?: stringResource(Res.string.doh_test_failed),
                                        style = MaterialTheme.typography.bodyMedium,
                                        fontWeight = FontWeight.SemiBold,
                                        color = if (result.ms != null) {
                                            MaterialTheme.colorScheme.primary
                                        } else {
                                            MaterialTheme.colorScheme.error
                                        },
                                    )
                                }
                            }
                        }
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = { dohTestOpen = false }) {
                    Text(stringResource(Res.string.action_close))
                }
            },
        )
    }
}

private data class DohTestResult(val server: DohPresets.Server, val ms: Long?)

/** One real DoH query (example.com A, RFC 8484 GET) timed end to end. */
private fun probeDoh(server: DohPresets.Server): DohTestResult {
    val query = byteArrayOf(
        0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0,
        7, 'e'.code.toByte(), 'x'.code.toByte(), 'a'.code.toByte(), 'm'.code.toByte(),
        'p'.code.toByte(), 'l'.code.toByte(), 'e'.code.toByte(),
        3, 'c'.code.toByte(), 'o'.code.toByte(), 'm'.code.toByte(),
        0, 0, 1, 0, 1,
    )
    val alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    val encoded = buildString {
        var i = 0
        while (i < query.size) {
            val b0 = query[i].toInt() and 0xff
            val b1 = if (i + 1 < query.size) query[i + 1].toInt() and 0xff else 0
            val b2 = if (i + 2 < query.size) query[i + 2].toInt() and 0xff else 0
            append(alphabet[b0 shr 2])
            append(alphabet[((b0 and 3) shl 4) or (b1 shr 4)])
            if (i + 1 < query.size) append(alphabet[((b1 and 15) shl 2) or (b2 shr 6)])
            if (i + 2 < query.size) append(alphabet[b2 and 63])
            i += 3
        }
    }
    val separator = if ('?' in server.url) '&' else '?'
    // Two attempts, minimum — the same method as Xray's real-delay
    // ping, so one cold TLS handshake does not decide the figure.
    fun attempt(): Long? {
        val started = dev.cluvex.zedsecure.platform.currentTimeMillis()
        val ok = runCatching {
            dev.cluvex.zedsecure.platform.httpGetResponse(
                server.url + separator + "dns=" + encoded,
                userAgent = "ZedSecurePlus",
                connectTimeoutMs = 6_000,
                readTimeoutMs = 8_000,
            ).code == 200
        }.getOrDefault(false)
        return if (ok) {
            (dev.cluvex.zedsecure.platform.currentTimeMillis() - started).coerceAtLeast(1)
        } else {
            null
        }
    }
    val first = attempt()
    val second = attempt()
    return DohTestResult(server, listOfNotNull(first, second).minOrNull())
}

@Composable
private fun Field(
    value: String,
    labelRes: StringResource,
    placeholder: String? = null,
    minLines: Int = 1,
    numeric: Boolean = false,
    onChange: (String) -> Unit,
) {
    OutlinedTextField(
        value = value,
        onValueChange = { onChange(if (numeric) it.filter { c -> c.isDigit() || c == '.' } else it) },
        label = { Text(stringResource(labelRes)) },
        placeholder = placeholder?.let { { Text(it) } },
        singleLine = minLines == 1,
        minLines = minLines,
        modifier = Modifier.fillMaxWidth(),
    )
}

@Composable
private fun Label(res: StringResource, suffix: String? = null) {
    Text(
        text = stringResource(res) + (suffix?.let { "  ·  $it" } ?: ""),
        style = MaterialTheme.typography.labelLarge,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
    )
}

@Composable
private fun SwitchRow(labelRes: StringResource, checked: Boolean, onChange: (Boolean) -> Unit) {
    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
        Text(stringResource(labelRes), Modifier.weight(1f), style = MaterialTheme.typography.bodyLarge)
        Switch(checked = checked, onCheckedChange = onChange)
    }
}

@Composable
private fun Warn(res: StringResource) {
    Text(
        stringResource(res),
        style = MaterialTheme.typography.bodySmall,
        color = MaterialTheme.colorScheme.error,
    )
}

@Composable
private fun Stepper(labelRes: StringResource, value: Int, min: Int, max: Int, onChange: (Int) -> Unit) {
    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
        Text(stringResource(labelRes), Modifier.weight(1f), style = MaterialTheme.typography.bodyLarge)
        androidx.compose.material3.IconButton(
            onClick = { if (value > min) onChange(value - 1) },
            enabled = value > min,
        ) { Text("−", style = MaterialTheme.typography.titleLarge) }
        Text("$value", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
        androidx.compose.material3.IconButton(
            onClick = { if (value < max) onChange(value + 1) },
            enabled = value < max,
        ) { Text("+", style = MaterialTheme.typography.titleLarge) }
    }
}
