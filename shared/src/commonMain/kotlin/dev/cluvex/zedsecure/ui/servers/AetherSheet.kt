@file:OptIn(androidx.compose.material3.ExperimentalMaterial3Api::class)

package dev.cluvex.zedsecure.ui.servers

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExposedDropdownMenuAnchorType
import androidx.compose.material3.ExposedDropdownMenuBox
import androidx.compose.material3.ExposedDropdownMenuDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.SheetValue
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberBottomSheetState
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import dev.cluvex.zedsecure.core.AetherApi
import dev.cluvex.zedsecure.core.AetherKeys
import dev.cluvex.zedsecure.domain.config.Aether
import dev.cluvex.zedsecure.domain.config.AetherCommand
import dev.cluvex.zedsecure.domain.config.AetherFingerprint
import dev.cluvex.zedsecure.domain.config.AetherProblem
import dev.cluvex.zedsecure.domain.config.AetherProfile
import dev.cluvex.zedsecure.shared.resources.*
import dev.cluvex.zedsecure.shared.resources.Res
import dev.cluvex.zedsecure.ui.components.PickerField
import dev.cluvex.zedsecure.ui.platform.LocalPlatform
import dev.cluvex.zedsecure.ui.platform.appVerticalScroll
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import org.jetbrains.compose.resources.StringResource
import org.jetbrains.compose.resources.stringResource

@Composable
fun AetherSheet(
    initial: AetherProfile? = null,
    initialName: String = "",
    sessionUsesAether: Boolean = false,
    onDismiss: () -> Unit,
    onSave: (name: String, AetherProfile) -> Unit,
) {
    val platform = LocalPlatform.current
    val tools = platform.aetherTools
    val scope = rememberCoroutineScope()
    var name by remember { mutableStateOf(initialName) }
    var p by remember { mutableStateOf(initial ?: AetherProfile()) }
    var otherOpen by remember { mutableStateOf(initial?.let { it.dns.isNotBlank() || it.exitLoc.isNotBlank() || it.command.isNotBlank() } ?: false) }
    var problem by remember { mutableStateOf<AetherProblem?>(null) }
    val log = remember { mutableStateListOf<String>() }
    var scanJob by remember { mutableStateOf<Job?>(null) }
    var keysJob by remember { mutableStateOf<Job?>(null) }
    var scanBusy by remember { mutableStateOf(false) }
    var keysBusy by remember { mutableStateOf(false) }
    var keysRevision by remember { mutableStateOf(0) }
    var apiAddress by remember { mutableStateOf("") }
    var apiSni by remember { mutableStateOf("") }
    var apiHost by remember { mutableStateOf("") }
    var apiFragment by remember { mutableStateOf(false) }
    var apiFragmentSize by remember { mutableStateOf("") }
    var apiFragmentDelay by remember { mutableStateOf("") }
    var apiEch by remember { mutableStateOf(false) }
    var apiEchDns by remember { mutableStateOf("") }
    var apiEchDomain by remember { mutableStateOf("") }
    var apiFingerprint by remember { mutableStateOf(AetherFingerprint.CHROME.id) }
    val copiedText = stringResource(Res.string.copied)
    var keyKind by remember { mutableStateOf(AetherKeys.kindOf(p.protocol)) }
    var endpointAddress by remember {
        mutableStateOf(dev.cluvex.zedsecure.domain.config.AetherEndpoint.parse(p.endpoint)?.host.orEmpty())
    }
    var endpointPort by remember {
        mutableStateOf(dev.cluvex.zedsecure.domain.config.AetherEndpoint.parse(p.endpoint)?.port?.toString().orEmpty())
    }
    fun note(line: String) {
        log.add(line)
        while (log.size > 300) log.removeAt(0)
    }

    val scanFound = stringResource(Res.string.aether_scan_found, "%s")
    val scanHops = stringResource(Res.string.aether_scan_found_hops, "%1", "%2")
    val scanNone = stringResource(Res.string.aether_scan_none)
    val keysDone = stringResource(Res.string.aether_keys_done)
    val keysFailed = stringResource(Res.string.aether_keys_failed, "%s")
    val disconnectFirst = stringResource(Res.string.aether_disconnect_first)
    val unavailable = stringResource(Res.string.aether_unavailable)

    ModalBottomSheet(
        onDismissRequest = { scanJob?.cancel(); keysJob?.cancel(); onDismiss() },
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
            Text(stringResource(Res.string.aether_title), style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
            OutlinedTextField(
                value = name,
                onValueChange = { name = it },
                label = { Text(stringResource(Res.string.manual_remark)) },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )

            if (p.warpUsed) {
                Label(Res.string.aether_section_tunnel)
                PickerField(
                    label = stringResource(Res.string.aether_protocol),
                    options = Aether.PROTOCOLS.map { it to Aether.protocolLabel(it) },
                    selected = p.protocol,
                    onSelect = { p = p.copy(protocol = it); keyKind = AetherKeys.kindOf(it) },
                )
                if (p.overMasque) {
                    PickerField(
                        label = stringResource(Res.string.aether_transport),
                        options = listOf(Aether.TRANSPORT_H3 to "HTTP/3", Aether.TRANSPORT_H2 to "HTTP/2"),
                        selected = p.transport,
                        onSelect = { p = p.copy(transport = it) },
                    )
                }
                PickerField(
                    label = stringResource(Res.string.aether_scan_mode),
                    options = Aether.SCAN_MODES.map { it to scanLabel(it) },
                    selected = p.scanMode,
                    onSelect = { p = p.copy(scanMode = it) },
                )
                PickerField(
                    label = stringResource(Res.string.aether_ip),
                    options = listOf(
                        Aether.IP_V4 to "IPv4",
                        Aether.IP_V6 to "IPv6",
                        Aether.IP_BOTH to stringResource(Res.string.aether_ip_both),
                    ),
                    selected = p.ipVersion,
                    onSelect = { p = p.copy(ipVersion = it) },
                )

                Label(Res.string.aether_section_censorship)
                if (p.overMasque) {
                    Field(p.masqueSni, Res.string.aether_masque_sni, Res.string.aether_masque_sni_hint) { p = p.copy(masqueSni = it) }
                    if (p.onHttp2) {
                        SwitchRow(Res.string.aether_fragment, p.fragment) { p = p.copy(fragment = it) }
                        if (p.fragment) {
                            Field(p.fragmentSize, Res.string.aether_fragment_size) { p = p.copy(fragmentSize = it) }
                            Field(p.fragmentDelay, Res.string.aether_fragment_delay) { p = p.copy(fragmentDelay = it) }
                        }
                    }
                    SwitchRow(Res.string.aether_ech, p.ech) { p = p.copy(ech = it) }
                    if (p.ech) {
                        PresetField(p.echDns, Res.string.aether_ech_dns, Aether.ECH_DNS_PRESETS.map { it to it }, Aether.DEFAULT_ECH_DNS) {
                            p = p.copy(echDns = it)
                        }
                        PresetField(p.echDomain, Res.string.aether_ech_domain, Aether.ECH_DOMAIN_PRESETS.map { it to it }, Aether.DEFAULT_ECH_DOMAIN) {
                            p = p.copy(echDomain = it)
                        }
                    }
                    PickerField(
                        label = stringResource(Res.string.aether_fingerprint),
                        options = AetherFingerprint.entries.map { it.id to fingerprintLabel(it) },
                        selected = p.fingerprint,
                        onSelect = { p = p.copy(fingerprint = it) },
                    )
                    if (!p.onHttp2) {
                        // Foreign exit (Aether v2.5.0): handshake through
                        // Psiphon in the chosen country, then traffic
                        // moves to the direct line; exit stays abroad.
                        PresetField(
                            p.handshakeVia,
                            Res.string.aether_handshake,
                            Aether.HANDSHAKE_PRESETS.map { it to it.ifEmpty { stringResource(Res.string.aether_off) } },
                            stringResource(Res.string.aether_off),
                        ) { p = p.copy(handshakeVia = it) }
                        Hint(Res.string.aether_handshake_hint)
                        PickerField(
                            label = stringResource(Res.string.aether_opener),
                            options = Aether.OPENERS.map { it to openerLabel(it) },
                            selected = p.opener,
                            onSelect = { p = p.copy(opener = it) },
                        )
                        Hint(Res.string.aether_opener_hint)
                    }
                }
                if (!p.onHttp2) {
                    PickerField(
                        label = stringResource(Res.string.aether_obfuscation),
                        options = Aether.OBFUSCATIONS.map { it to obfuscationLabel(it) },
                        selected = p.obfuscation,
                        onSelect = { p = p.copy(obfuscation = it) },
                    )
                }
                Label(Res.string.aether_section_endpoint)
                if (p.twoHops) {
                    Field(p.outer, Res.string.aether_outer, Res.string.aether_hop_hint) { p = p.copy(outer = it) }
                    Field(p.inner, Res.string.aether_inner, Res.string.aether_hop_hint) { p = p.copy(inner = it) }
                    if (p.protocol == Aether.PROTOCOL_WG_OVER_MASQUE || p.protocol == Aether.PROTOCOL_GOOL) {
                        PresetField(
                            p.nat64,
                            Res.string.aether_nat64,
                            Aether.NAT64_PRESETS.map { it to it.ifEmpty { "auto" } },
                            "auto",
                        ) { p = p.copy(nat64 = it) }
                        Hint(Res.string.aether_nat64_hint)
                    }
                } else {
                    Field(endpointAddress, Res.string.aether_address, Res.string.aether_endpoint_hint) { address ->
                        endpointAddress = address
                        p = p.copy(endpoint = endpointOf(address, endpointPort))
                    }
                    Field(endpointPort, Res.string.aether_port, number = true) { port ->
                        endpointPort = port.filter(Char::isDigit).take(5)
                        p = p.copy(endpoint = endpointOf(endpointAddress, endpointPort))
                    }
                }
                OutlinedButton(
                    enabled = !scanBusy && !keysBusy && tools?.supported == true,
                    onClick = {
                        if (scanBusy || keysBusy) return@OutlinedButton
                        if (sessionUsesAether) { platform.toast(disconnectFirst); return@OutlinedButton }
                        val target = tools ?: return@OutlinedButton
                        log.clear()
                        scanBusy = true
                        scanJob = scope.launch {
                            try {
                                target.scan(p) { note(it) }
                                    .onSuccess { found ->
                                        if (found.outer.isEmpty()) {
                                            dev.cluvex.zedsecure.domain.config.AetherEndpoint.parse(found.endpoint)?.let { foundEndpoint ->
                                                endpointAddress = foundEndpoint.host
                                                endpointPort = foundEndpoint.port.toString()
                                            }
                                        }
                                        p = when {
                                            found.outer.isNotEmpty() -> p.copy(outer = found.outer, inner = found.inner)
                                            else -> p.copy(endpoint = found.endpoint)
                                        }.let { if (found.sni.isNotEmpty()) it.copy(masqueSni = Aether.withSniFirst(it.masqueSni, found.sni)) else it }
                                        val text = if (found.outer.isNotEmpty()) scanHops.replace("%1", found.outer).replace("%2", found.inner)
                                        else scanFound.replace("%s", found.endpoint)
                                        note(text)
                                        platform.toast(text)
                                    }
                                    .onFailure { note(scanNone); platform.toast(scanNone) }
                            } finally {
                                scanBusy = false
                            }
                        }
                    },
                    modifier = Modifier.fillMaxWidth(),
                ) { Text(stringResource(if (scanBusy) Res.string.aether_scanning else Res.string.aether_scan)) }
            }

            if (p.warpUsed) {
                Label(Res.string.aether_keys)
                val identities = remember(keysRevision, tools) { tools?.identities().orEmpty() }
                val wanted = AetherKeys.filesOf(p.protocol)
                val shown = identities.filter { it.file in wanted }
                if (shown.isEmpty()) {
                    Hint(Res.string.aether_keys_none)
                } else {
                    shown.forEach { id ->
                        Text(
                            stringResource(Res.string.aether_keys_device, id.deviceId.take(8) + "…") +
                                listOf(id.ipv4, id.ipv6).filter { it.isNotBlank() }.joinToString(prefix = " · ", separator = " · "),
                            style = MaterialTheme.typography.bodySmall,
                        )
                    }
                }
                PickerField(
                    label = stringResource(Res.string.aether_keys_kind),
                    options = AetherKeys.KINDS.map { it to keyKindLabel(it) },
                    selected = keyKind,
                    onSelect = { keyKind = it },
                )
                PresetField(
                    apiAddress,
                    Res.string.aether_api_address,
                    AetherKeys.API_ADDRESSES.map { it to it.ifEmpty { stringResource(Res.string.aether_default) } },
                    "",
                ) { apiAddress = it }
                Field(apiSni, Res.string.aether_api_sni) { apiSni = it }
                Field(apiHost, Res.string.aether_api_host) { apiHost = it }
                SwitchRow(Res.string.aether_fragment, apiFragment) { apiFragment = it }
                if (apiFragment) {
                    Field(apiFragmentSize, Res.string.aether_fragment_size) { apiFragmentSize = it }
                    Field(apiFragmentDelay, Res.string.aether_fragment_delay) { apiFragmentDelay = it }
                }
                SwitchRow(Res.string.aether_ech, apiEch) { apiEch = it }
                if (apiEch) {
                    PresetField(apiEchDns, Res.string.aether_ech_dns, Aether.ECH_DNS_PRESETS.map { it to it }, Aether.DEFAULT_ECH_DNS) {
                        apiEchDns = it
                    }
                    PresetField(apiEchDomain, Res.string.aether_ech_domain, Aether.ECH_DOMAIN_PRESETS.map { it to it }, Aether.DEFAULT_ECH_DOMAIN) {
                        apiEchDomain = it
                    }
                }
                PickerField(
                    label = stringResource(Res.string.aether_fingerprint),
                    options = AetherFingerprint.entries.map { it.id to fingerprintLabel(it) },
                    selected = apiFingerprint,
                    onSelect = { apiFingerprint = it },
                )
                OutlinedButton(
                    enabled = !scanBusy && !keysBusy && tools?.supported == true,
                    onClick = {
                        if (scanBusy || keysBusy) return@OutlinedButton
                        if (sessionUsesAether) { platform.toast(disconnectFirst); return@OutlinedButton }
                        val target = tools ?: return@OutlinedButton
                        log.clear()
                        keysBusy = true
                        keysJob = scope.launch {
                            try {
                                target.register(
                                    keyKind,
                                    AetherApi(
                                        apiAddress, apiSni, apiHost,
                                        fragment = apiFragment,
                                        fragmentSize = apiFragmentSize,
                                        fragmentDelay = apiFragmentDelay,
                                        ech = apiEch,
                                        echDns = apiEchDns,
                                        echDomain = apiEchDomain,
                                        fingerprint = apiFingerprint,
                                    ),
                                ) { note(it) }
                                    .onSuccess { note(keysDone); platform.toast(keysDone) }
                                    .onFailure { e ->
                                        val text = keysFailed.replace("%s", e.message.orEmpty())
                                        note(text)
                                        platform.toast(text)
                                    }
                                keysRevision++
                            } finally {
                                keysBusy = false
                            }
                        }
                    },
                    modifier = Modifier.fillMaxWidth(),
                ) { Text(stringResource(if (keysBusy) Res.string.aether_keys_busy else Res.string.aether_keys_get)) }
            }
            if (tools?.supported != true) Hint(Res.string.aether_unavailable)

            if (log.isNotEmpty()) {
                Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                    Box(Modifier.weight(1f)) { Label(Res.string.aether_log) }
                    TextButton(onClick = {
                        platform.copyToClipboard(log.joinToString("\n"))
                        platform.toast(copiedText)
                    }) { Text(stringResource(Res.string.action_copy)) }
                }
                Column(
                    Modifier
                        .fillMaxWidth()
                        .heightIn(max = 260.dp)
                        .background(MaterialTheme.colorScheme.surfaceContainerHighest, RoundedCornerShape(12.dp))
                        .verticalScroll(rememberScrollState(), reverseScrolling = true)
                        .padding(10.dp),
                ) {
                    log.takeLast(120).forEach {
                        Text(it, style = MaterialTheme.typography.bodySmall, fontFamily = FontFamily.Monospace, fontSize = 11.sp)
                    }
                }
            }

            TextButton(onClick = { otherOpen = !otherOpen }) { Text(stringResource(Res.string.aether_other)) }
            if (otherOpen) {
                if (p.warpUsed) {
                    Field(p.dns, Res.string.aether_dns, Res.string.aether_dns_hint) { p = p.copy(dns = it) }
                    Field(p.exitLoc, Res.string.aether_exit_loc, Res.string.aether_exit_loc_hint) { p = p.copy(exitLoc = it) }
                }
                OutlinedTextField(
                    value = AetherCommand.preview(p),
                    onValueChange = {},
                    readOnly = true,
                    label = { Text(stringResource(Res.string.aether_command)) },
                    textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                    minLines = 2,
                    maxLines = 6,
                    modifier = Modifier.fillMaxWidth(),
                )
                TextButton(onClick = {
                    platform.copyToClipboard(AetherCommand.preview(p))
                    platform.toast(copiedText)
                }) { Text(stringResource(Res.string.action_copy)) }
                OutlinedTextField(
                    value = p.command,
                    onValueChange = { p = p.copy(command = it) },
                    label = { Text(stringResource(Res.string.aether_command)) },
                    supportingText = { Text(stringResource(Res.string.aether_command_hint)) },
                    textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                    minLines = 3,
                    maxLines = 8,
                    modifier = Modifier.fillMaxWidth(),
                )
                TextButton(onClick = { p = p.copy(command = AetherCommand.preview(p)) }) {
                    Text(stringResource(Res.string.aether_command_fill))
                }
            }

            problem?.let { Text(stringResource(problemText(it)), color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodyMedium) }
            Button(
                onClick = {
                    val found = p.problem()
                    problem = found
                    if (found == null) {
                        scanJob?.cancel()
                        keysJob?.cancel()
                        onSave(name.trim(), p.normalized())
                    }
                },
                shape = RoundedCornerShape(18.dp),
                modifier = Modifier.fillMaxWidth().height(54.dp),
            ) {
                Text(stringResource(Res.string.action_save), fontWeight = FontWeight.SemiBold)
            }
        }
    }
}

@Composable
private fun Label(res: StringResource) {
    Text(
        stringResource(res),
        style = MaterialTheme.typography.labelLarge,
        color = MaterialTheme.colorScheme.primary,
        fontWeight = FontWeight.SemiBold,
        modifier = Modifier.padding(top = 6.dp),
    )
}

@Composable
private fun Hint(res: StringResource) {
    Text(stringResource(res), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
}

@Composable
private fun SwitchRow(res: StringResource, checked: Boolean, onChange: (Boolean) -> Unit) {
    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
        Text(stringResource(res), Modifier.weight(1f), style = MaterialTheme.typography.bodyLarge)
        Switch(checked = checked, onCheckedChange = onChange)
    }
}

@Composable
private fun Field(
    value: String,
    label: StringResource,
    hint: StringResource? = null,
    number: Boolean = false,
    onChange: (String) -> Unit,
) {
    OutlinedTextField(
        value = value,
        onValueChange = onChange,
        label = { Text(stringResource(label)) },
        supportingText = hint?.let { { Text(stringResource(it)) } },
        singleLine = true,
        keyboardOptions = if (number) KeyboardOptions(keyboardType = KeyboardType.Number) else KeyboardOptions.Default,
        modifier = Modifier.fillMaxWidth(),
    )
}

@Composable
private fun PresetField(
    value: String,
    label: StringResource,
    presets: List<Pair<String, String>>,
    placeholder: String,
    onChange: (String) -> Unit,
) {
    var expanded by remember { mutableStateOf(false) }
    ExposedDropdownMenuBox(expanded = expanded, onExpandedChange = { expanded = it }, modifier = Modifier.fillMaxWidth()) {
        OutlinedTextField(
            value = value,
            onValueChange = onChange,
            label = { Text(stringResource(label)) },
            placeholder = placeholder.takeIf { it.isNotEmpty() }?.let { { Text(it) } },
            singleLine = true,
            trailingIcon = { ExposedDropdownMenuDefaults.TrailingIcon(expanded = expanded) },
            modifier = Modifier.fillMaxWidth().menuAnchor(ExposedDropdownMenuAnchorType.PrimaryEditable),
        )
        ExposedDropdownMenu(expanded = expanded, onDismissRequest = { expanded = false }) {
            presets.forEach { (preset, text) ->
                DropdownMenuItem(
                    text = { Text(text, maxLines = 2) },
                    onClick = {
                        onChange(preset)
                        expanded = false
                    },
                )
            }
        }
    }
}

@Composable
private fun scanLabel(mode: String): String = stringResource(
    when (mode) {
        Aether.SCAN_TURBO -> Res.string.aether_scan_turbo
        Aether.SCAN_THOROUGH -> Res.string.aether_scan_thorough
        Aether.SCAN_VERIFIED -> Res.string.aether_scan_verified
        Aether.SCAN_IRONCLAD -> Res.string.aether_scan_ironclad
        else -> Res.string.aether_scan_balanced
    },
)

@Composable
private fun obfuscationLabel(value: String): String = when (value) {
    Aether.AUTO -> stringResource(Res.string.aether_automatic)
    Aether.OFF -> stringResource(Res.string.aether_off)
    "gfw" -> "GFW"
    else -> value.replaceFirstChar { it.uppercase() }
}

@Composable
private fun openerLabel(value: String): String = when (value) {
    Aether.AUTO -> stringResource(Res.string.aether_automatic)
    Aether.OFF -> stringResource(Res.string.aether_off)
    "stun" -> "STUN"
    else -> "QUIC v2"
}

private fun fingerprintLabel(fingerprint: AetherFingerprint): String = when (fingerprint) {
    AetherFingerprint.CHROME -> "Chrome"
    AetherFingerprint.CHROME_120 -> "Chrome 120"
    AetherFingerprint.FIREFOX -> "Firefox"
    AetherFingerprint.SEMI_PYTHON -> "Python"
    AetherFingerprint.GO -> "Go"
}

@Composable
private fun keyKindLabel(kind: String): String = when (kind) {
    AetherKeys.ALL -> stringResource(Res.string.aether_keys_all)
    "masque" -> "MASQUE"
    "gool-classic" -> "WARP-in-WARP"
    "mim" -> "MASQUE-in-MASQUE"
    "gool" -> "WireGuard over MASQUE"
    else -> "WireGuard"
}

private fun problemText(problem: AetherProblem): StringResource = when (problem) {
    AetherProblem.TorAndPsiphon, AetherProblem.ExitWithCarrier,
    AetherProblem.PsiphonNeedsMasque, AetherProblem.TorNeedsMasque -> Res.string.aether_problem_endpoint
    AetherProblem.MasqueSni -> Res.string.aether_problem_sni
    AetherProblem.Fragment -> Res.string.aether_problem_fragment
    AetherProblem.Endpoint, AetherProblem.Hop -> Res.string.aether_problem_endpoint
    AetherProblem.SharedHop -> Res.string.aether_problem_shared_hop
    AetherProblem.Dns -> Res.string.aether_problem_dns
    AetherProblem.ExitLoc -> Res.string.aether_problem_exit_loc
    AetherProblem.Nat64 -> Res.string.aether_problem_nat64
    AetherProblem.HandshakeVia -> Res.string.aether_problem_handshake
    AetherProblem.EchDns -> Res.string.aether_problem_ech_dns
    AetherProblem.EchDomain -> Res.string.aether_problem_ech_domain
    AetherProblem.FinalMask -> Res.string.aether_problem_endpoint
    AetherProblem.Command -> Res.string.aether_problem_command
}

private fun endpointOf(address: String, port: String): String {
    val host = address.trim().removeSurrounding("[", "]")
    val number = port.trim()
    if (host.isEmpty() && number.isEmpty()) return ""
    val shown = if (':' in host) "[$host]" else host
    return if (number.isEmpty()) shown else "$shown:$number"
}
