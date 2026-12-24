@file:OptIn(androidx.compose.material3.ExperimentalMaterial3Api::class)

package dev.cluvex.zedsecure.ui.servers

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.SheetValue
import androidx.compose.material3.Text
import androidx.compose.material3.rememberBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import dev.cluvex.zedsecure.data.net.PingService
import dev.cluvex.zedsecure.domain.config.ProfileSource
import dev.cluvex.zedsecure.platform.lanternServersJson
import dev.cluvex.zedsecure.shared.resources.Res
import dev.cluvex.zedsecure.shared.resources.*
import dev.cluvex.zedsecure.ui.platform.appVerticalScroll
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.doubleOrNull
import org.jetbrains.compose.resources.stringResource

/**
 * One server radiance has fetched for Lantern, as it appears in the
 * core's own `servers.json`. [realMs] is not a probe of ours: radiance's
 * auto-select group URL-tests every member on its background probe cycle
 * and flushes the last successful RTT to that file while connected, so
 * it is a real exchange through that server, measured by Lantern.
 */
private data class LanternServerEntry(
    val tag: String,
    val type: String,
    val host: String?,
    val port: Int?,
    val city: String?,
    val country: String?,
    val countryCode: String?,
    val realMs: Int?,
    val realFailed: Boolean,
) {
    /** «Frankfurt · Germany», or the tag when the config carries no location. */
    val label: String
        get() = listOfNotNull(city, country).distinct().joinToString(" · ").ifBlank { tag }

    /** The dial address, bracketed when the host is IPv6. */
    val endpoint: String
        get() {
            val h = host ?: return ""
            val p = port ?: return h
            return when {
                h.startsWith("[") -> "$h:$p"
                h.contains(':') -> "[$h]:$p"
                else -> "$h:$p"
            }
        }

    /** WireGuard, Hysteria2 and TUIC speak UDP/QUIC, so a TCP probe would fail on a healthy server. */
    val udpOnly: Boolean
        get() {
            val t = type.lowercase()
            return t == "wireguard" || t.startsWith("hysteria") || t == "tuic" || t == "quic"
        }
}

/** This sheet's own TCP result for one row; the real-delay figure lives on the entry. */
private data class LanternRowProbe(
    val running: Boolean = false,
    val tested: Boolean = false,
    val skipped: Boolean = false,
    val tcpMs: Long? = null,
) {
    val hasError: Boolean get() = tested && !skipped && tcpMs == null
}

/**
 * Lantern edit sheet: profile name, Auto vs one pinned radiance server,
 * and a Test-all TCP probe over the list the core fetched into
 * `servers.json` (empty until the first connect — Auto still saves).
 * Save returns (name, serverTag, serverLabel); a blank tag is Auto.
 */
@Composable
fun LanternSheet(
    initial: ProfileSource.Lantern? = null,
    initialName: String = "",
    onDismiss: () -> Unit,
    onSave: (name: String, serverTag: String, serverLabel: String) -> Unit,
) {
    if (dev.cluvex.zedsecure.ui.noir.Noir.active) {
        dev.cluvex.zedsecure.ui.noir.NoirSheet(
            onDismiss = onDismiss,
            title = stringResource(Res.string.lantern_sheet_title),
        ) {
            LanternPanel(
                initial = initial,
                initialName = initialName,
                onSave = onSave,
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
        LanternPanel(
            initial = initial,
            initialName = initialName,
            onSave = onSave,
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
private fun LanternPanel(
    initial: ProfileSource.Lantern?,
    initialName: String,
    onSave: (name: String, serverTag: String, serverLabel: String) -> Unit,
    showTitle: Boolean,
    modifier: Modifier = Modifier,
) {
    val scope = rememberCoroutineScope()
    var name by remember { mutableStateOf(initialName) }
    var selectedTag by remember { mutableStateOf(initial?.serverTag.orEmpty()) }
    var selectedLabel by remember { mutableStateOf(initial?.serverLabel.orEmpty()) }
    var servers by remember { mutableStateOf<List<LanternServerEntry>>(emptyList()) }
    var loaded by remember { mutableStateOf(false) }
    var probes by remember { mutableStateOf<Map<String, LanternRowProbe>>(emptyMap()) }
    var testing by remember { mutableStateOf(false) }

    suspend fun refresh() {
        servers = withContext(Dispatchers.IO) { parseLanternServers(lanternServersJson()) }
        loaded = true
    }

    // Radiance rewrites servers.json as its auto-select group tests
    // members, so re-read it while the sheet is open instead of freezing
    // the list on entry. Assigning an equal list is a no-op for Compose
    // state, so this does not force a recomposition every tick.
    LaunchedEffect(Unit) {
        while (true) {
            refresh()
            delay(4_000)
        }
    }

    fun testAll() {
        if (testing || servers.isEmpty()) return
        testing = true
        val list = servers
        probes = probes + list.associate { it.tag to LanternRowProbe(running = true) }
        scope.launch {
            try {
                val gate = Semaphore(16)
                val jobs = list.map { server ->
                    launch {
                        val probe = gate.withPermit { probeLanternServer(server) }
                        probes = probes + (server.tag to probe)
                    }
                }
                jobs.forEach { it.join() }
                // Pick up a selection-history flush that landed while
                // the TCP probes were running.
                refresh()
            } finally {
                testing = false
            }
        }
    }

    val timed = servers.filter { it.realMs != null && !it.realFailed }
    val fastestTag = if (timed.size > 1) timed.minByOrNull { it.realMs ?: Int.MAX_VALUE }?.tag else null
    val selectedGone = loaded && selectedTag.isNotBlank() && servers.none { it.tag == selectedTag }

    Column(modifier, verticalArrangement = Arrangement.spacedBy(12.dp)) {
        if (showTitle) {
            Text(
                stringResource(Res.string.lantern_sheet_title),
                style = MaterialTheme.typography.titleLarge,
                fontWeight = FontWeight.Bold,
            )
        }
        Text(
            stringResource(Res.string.lantern_hint),
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        OutlinedTextField(
            value = name,
            onValueChange = { name = it },
            label = { Text(stringResource(Res.string.manual_remark)) },
            singleLine = true,
            modifier = Modifier.fillMaxWidth(),
        )

        LanternOptionRow(
            title = stringResource(Res.string.lantern_auto),
            subtitle = stringResource(Res.string.lantern_auto_hint),
            detail = null,
            selected = selectedTag.isBlank(),
            fastest = false,
            error = false,
            onClick = {
                selectedTag = ""
                selectedLabel = ""
            },
        )

        if (selectedGone) {
            // The pinned server is not in the list radiance currently
            // holds. Keep it visible and selected — saving keeps the
            // pin, tapping Auto or another row replaces it — rather
            // than silently dropping the user's selection.
            LanternOptionRow(
                title = selectedLabel.ifBlank { selectedTag },
                subtitle = selectedTag,
                detail = stringResource(Res.string.lantern_selected_gone),
                selected = true,
                fastest = false,
                error = true,
                onClick = { },
            )
        }

        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
            Text(
                stringResource(Res.string.nav_servers),
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.SemiBold,
                modifier = Modifier.weight(1f),
            )
            if (servers.isNotEmpty()) {
                Text(
                    stringResource(Res.string.lantern_servers_count, servers.size),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }

        val noir = dev.cluvex.zedsecure.ui.noir.Noir.active
        if (noir) {
            dev.cluvex.zedsecure.ui.noir.NoirButton(
                text = stringResource(if (testing) Res.string.lantern_testing else Res.string.lantern_test_all),
                onClick = { testAll() },
                kind = dev.cluvex.zedsecure.ui.noir.NoirButtonKind.Secondary,
                enabled = !testing && servers.isNotEmpty(),
                busy = testing,
                height = 48.dp,
                modifier = Modifier.fillMaxWidth(),
            )
        } else {
            OutlinedButton(
                onClick = { testAll() },
                enabled = !testing && servers.isNotEmpty(),
                shape = RoundedCornerShape(16.dp),
                modifier = Modifier.fillMaxWidth().height(48.dp),
            ) {
                if (testing) {
                    CircularProgressIndicator(modifier = Modifier.size(18.dp), strokeWidth = 2.dp)
                    Spacer(Modifier.size(8.dp))
                }
                Text(
                    stringResource(if (testing) Res.string.lantern_testing else Res.string.lantern_test_all),
                    fontWeight = FontWeight.SemiBold,
                )
            }
        }

        if (loaded && servers.isEmpty()) {
            Column(
                Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(16.dp))
                    .background(MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.5f))
                    .padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                Text(
                    stringResource(Res.string.lantern_empty_title),
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold,
                )
                Text(
                    stringResource(Res.string.lantern_empty_hint),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        } else if (servers.isNotEmpty()) {
            Text(
                stringResource(Res.string.lantern_probe_hint),
                fontSize = 11.sp,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            servers.forEach { server ->
                val probe = probes[server.tag]
                LanternOptionRow(
                    title = server.label,
                    subtitle = listOfNotNull(
                        server.type.takeIf { it.isNotBlank() }?.uppercase(),
                        server.endpoint.takeIf { it.isNotBlank() },
                    ).joinToString(" · ").ifBlank { "—" },
                    detail = lanternProbeText(server, probe),
                    selected = selectedTag == server.tag,
                    fastest = server.tag == fastestTag,
                    error = probe?.hasError == true || server.realFailed,
                    onClick = {
                        selectedTag = server.tag
                        selectedLabel = server.label
                    },
                )
            }
        }

        if (noir) {
            dev.cluvex.zedsecure.ui.noir.NoirButton(
                text = stringResource(Res.string.action_save),
                onClick = { onSave(name.trim(), selectedTag, selectedLabel) },
                kind = dev.cluvex.zedsecure.ui.noir.NoirButtonKind.Accent,
                height = 52.dp,
                modifier = Modifier.fillMaxWidth(),
            )
        } else {
            Button(
                onClick = { onSave(name.trim(), selectedTag, selectedLabel) },
                shape = RoundedCornerShape(18.dp),
                modifier = Modifier.fillMaxWidth().height(54.dp),
            ) {
                Text(stringResource(Res.string.action_save), fontWeight = FontWeight.SemiBold)
            }
        }
    }
}

/** One selectable row: radio, label, type · endpoint, then TCP / real-delay figures. */
@Composable
private fun LanternOptionRow(
    title: String,
    subtitle: String,
    detail: String?,
    selected: Boolean,
    fastest: Boolean,
    error: Boolean,
    onClick: () -> Unit,
) {
    val colours = MaterialTheme.colorScheme
    Row(
        Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(16.dp))
            .background(
                if (selected) colours.primaryContainer else colours.surfaceVariant.copy(alpha = 0.5f),
            )
            .border(
                width = if (selected || fastest) 1.dp else 0.dp,
                color = if (selected) colours.primary else colours.outline.copy(alpha = 0.4f),
                shape = RoundedCornerShape(16.dp),
            )
            .clickable(onClick = onClick)
            .padding(horizontal = 10.dp, vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        RadioButton(selected = selected, onClick = onClick)
        Column(Modifier.weight(1f)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    title,
                    modifier = Modifier.weight(1f),
                    style = MaterialTheme.typography.titleMedium,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                if (fastest) {
                    Spacer(Modifier.size(6.dp))
                    Box(
                        Modifier
                            .clip(CircleShape)
                            .background(colours.primary)
                            .padding(horizontal = 8.dp, vertical = 2.dp),
                    ) {
                        Text(
                            stringResource(Res.string.lantern_fastest),
                            fontSize = 10.sp,
                            fontWeight = FontWeight.Bold,
                            color = colours.onPrimary,
                            maxLines = 1,
                        )
                    }
                }
            }
            Text(
                subtitle,
                style = MaterialTheme.typography.bodySmall,
                color = colours.onSurfaceVariant,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            if (detail != null) {
                Text(
                    detail,
                    fontSize = 11.sp,
                    color = if (error) colours.error else colours.onSurfaceVariant,
                    modifier = Modifier.padding(top = 3.dp),
                )
            }
        }
    }
}

/** «TCP 120ms · Real delay 480ms», or the failures in the sheet's error colour. */
@Composable
private fun lanternProbeText(server: LanternServerEntry, probe: LanternRowProbe?): String {
    if (probe?.running == true) return stringResource(Res.string.lantern_testing)
    val tcp = when {
        probe == null || !probe.tested || probe.skipped -> stringResource(Res.string.lantern_tcp_na)
        probe.tcpMs != null -> stringResource(Res.string.lantern_tcp_ms, probe.tcpMs.toInt())
        else -> stringResource(Res.string.lantern_tcp_error)
    }
    val real = when {
        server.realFailed -> stringResource(Res.string.lantern_real_error)
        server.realMs != null -> stringResource(Res.string.lantern_real_ms, server.realMs)
        else -> stringResource(Res.string.lantern_real_na)
    }
    return "$tcp · $real"
}

/**
 * A plain TCP connect to one Lantern server, from this device. It
 * answers "is this endpoint reachable right now", not "does Lantern's
 * protocol work" — the real per-server round trip is radiance's own.
 */
private suspend fun probeLanternServer(server: LanternServerEntry): LanternRowProbe {
    val host = server.host?.trim()?.takeIf { it.isNotEmpty() }
        ?: return LanternRowProbe(tested = true, skipped = true)
    val port = server.port?.takeIf { it in 1..65535 }
        ?: return LanternRowProbe(tested = true, skipped = true)
    if (server.udpOnly) return LanternRowProbe(tested = true, skipped = true)
    val ms = PingService.tcpPing(host, port, timeoutMs = 3_000)
    return LanternRowProbe(tested = true, tcpMs = ms.takeIf { it >= 0 })
}

/**
 * Parses radiance's `servers.json`: a bare array of `Server` objects,
 * each carrying a sing-box outbound (or endpoint) plus its `location`
 * and `selection_history`. A wrapper object with a `servers` array is
 * accepted too, in case that shape changes.
 */
private fun parseLanternServers(raw: String?): List<LanternServerEntry> {
    val text = raw?.takeIf { it.isNotBlank() } ?: return emptyList()
    val root = runCatching { Json.parseToJsonElement(text) }.getOrNull() ?: return emptyList()
    val array = when (root) {
        is JsonArray -> root
        is JsonObject -> root["servers"] as? JsonArray ?: return emptyList()
        else -> return emptyList()
    }
    val out = ArrayList<LanternServerEntry>(array.size)
    for (element in array) {
        val obj = element as? JsonObject ?: continue
        val tag = obj.text("tag") ?: continue
        val location = obj["location"] as? JsonObject
        val options = (obj["outbound"] as? JsonObject) ?: (obj["endpoint"] as? JsonObject)
        val (host, port) = lanternEndpointOf(options)
        val history = obj["selection_history"] as? JsonObject
        val storedMs = history?.number("last_success_delay_ms") ?: 0
        val failures = history?.number("consecutive_failures") ?: 0
        val demoted = (history?.get("hard_demoted") as? JsonPrimitive)?.booleanOrNull == true
        val tested = history != null && (storedMs > 0 || failures > 0 || demoted)
        out += LanternServerEntry(
            tag = tag,
            type = obj.text("type").orEmpty(),
            host = host,
            port = port,
            city = location?.text("city"),
            country = location?.text("country"),
            countryCode = location?.text("country_code"),
            realMs = storedMs.takeIf { it > 0 },
            realFailed = tested && (failures > 0 || demoted),
        )
    }
    // One stable order: by location, then tag. Latency is shown per row
    // but never reorders it, so a history flush cannot make the list
    // jump while it is being read.
    return out.sortedWith(
        compareBy<LanternServerEntry>(
            { it.country.orEmpty().lowercase() },
            { it.city.orEmpty().lowercase() },
            { it.tag.lowercase() },
        ),
    )
}

/** `server`/`server_port` covers every outbound; `peers` covers sing-box endpoints. */
private fun lanternEndpointOf(options: JsonObject?): Pair<String?, Int?> {
    if (options == null) return null to null
    options.text("server")?.let { return it to options.port("server_port") }
    options.text("address")?.let { return it to options.port("port") }
    val peers = options["peers"] as? JsonArray ?: return null to null
    for (element in peers) {
        val peer = element as? JsonObject ?: continue
        val address = peer.text("address") ?: (peer["address"] as? JsonArray)?.let { list ->
            list.firstNotNullOfOrNull { item ->
                (item as? JsonPrimitive)?.contentOrNull?.trim()?.takeIf { it.isNotEmpty() }
            }
        } ?: continue
        return address to peer.port("port")
    }
    return null to null
}

private fun JsonObject.text(name: String): String? =
    (this[name] as? JsonPrimitive)?.takeIf { it.isString }?.contentOrNull?.trim()?.takeIf { it.isNotEmpty() }

private fun JsonObject.number(name: String): Int =
    ((this[name] as? JsonPrimitive)?.doubleOrNull ?: 0.0).toInt().coerceAtLeast(0)

private fun JsonObject.port(name: String): Int? = number(name).takeIf { it in 1..65535 }
