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
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import dev.cluvex.zedsecure.domain.config.OvpnConfig
import dev.cluvex.zedsecure.domain.config.WsTunnelProfile
import dev.cluvex.zedsecure.shared.resources.Res
import dev.cluvex.zedsecure.shared.resources.*
import dev.cluvex.zedsecure.ui.components.PickerField
import dev.cluvex.zedsecure.ui.platform.appVerticalScroll
import org.jetbrains.compose.resources.stringResource

/**
 * Manual WS tunnel: OpenVPN TCP wrapped in WebSocket (WStunnel) or
 * TLS (Stealth) by Windscribe's wstunnel core. The user gives the
 * wrapper server and pastes the OpenVPN config; its remote is
 * rewritten to the local proxy port the core listens on.
 */
@Composable
fun WsTunnelSheet(
    onDismiss: () -> Unit,
    onSave: (name: String, settings: WsTunnelProfile) -> Unit,
) {
    var name by remember { mutableStateOf("") }
    var mode by remember { mutableStateOf(WsTunnelProfile.MODE_WSTUNNEL) }
    var host by remember { mutableStateOf("") }
    var port by remember { mutableStateOf("443") }
    var ovpn by remember { mutableStateOf("") }
    var username by remember { mutableStateOf("") }
    var password by remember { mutableStateOf("") }
    var error by remember { mutableStateOf(false) }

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
                stringResource(Res.string.wstunnel_add_title),
                style = MaterialTheme.typography.titleLarge,
                fontWeight = FontWeight.Bold,
            )
            Text(
                stringResource(Res.string.wstunnel_hint),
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
            PickerField(
                label = stringResource(Res.string.wstunnel_mode),
                options = listOf(
                    WsTunnelProfile.MODE_WSTUNNEL to "WStunnel",
                    WsTunnelProfile.MODE_STEALTH to "Stealth",
                ),
                selected = mode,
                onSelect = { mode = it },
            )
            OutlinedTextField(
                value = host,
                onValueChange = { host = it },
                label = { Text(stringResource(Res.string.wstunnel_server)) },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
            OutlinedTextField(
                value = port,
                onValueChange = { port = it.filter { c -> c.isDigit() } },
                label = { Text(stringResource(Res.string.wstunnel_port)) },
                singleLine = true,
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                modifier = Modifier.fillMaxWidth(),
            )
            OutlinedTextField(
                value = ovpn,
                onValueChange = { ovpn = it },
                label = { Text(stringResource(Res.string.wstunnel_ovpn)) },
                minLines = 4,
                modifier = Modifier.fillMaxWidth(),
            )
            OutlinedTextField(
                value = username,
                onValueChange = { username = it },
                label = { Text(stringResource(Res.string.openconnect_username)) },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
            OutlinedTextField(
                value = password,
                onValueChange = { password = it },
                label = { Text(stringResource(Res.string.openconnect_password)) },
                singleLine = true,
                visualTransformation = PasswordVisualTransformation(),
                modifier = Modifier.fillMaxWidth(),
            )
            if (error) {
                Text(
                    stringResource(Res.string.wstunnel_invalid),
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.error,
                )
            }
            Button(
                onClick = {
                    val portInt = port.toIntOrNull()
                    val fragment = if (host.isBlank() || portInt == null || portInt !in 1..65535) {
                        null
                    } else {
                        runCatching {
                            // Point OpenVPN at the local wstunnel proxy.
                            val rewritten = ovpn.lineSequence().joinToString("\n") { line ->
                                val trimmed = line.trim()
                                when {
                                    trimmed.startsWith("remote ") ->
                                        "remote 127.0.0.1 ${WsTunnelProfile.LOCAL_PORT}"
                                    trimmed.startsWith("proto ") -> "proto tcp"
                                    else -> line
                                }
                            }
                            OvpnConfig.toSingBoxFragment(
                                rewritten,
                                name = name.ifBlank { host.trim() },
                                username = username.ifBlank { null },
                                password = password.ifBlank { null },
                            )
                        }.getOrNull()
                    }
                    if (fragment == null) {
                        error = true
                    } else {
                        onSave(
                            name.trim(),
                            WsTunnelProfile(
                                mode = mode,
                                serverHost = host.trim(),
                                serverPort = portInt!!,
                                ovpnFragment = fragment,
                            ),
                        )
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
