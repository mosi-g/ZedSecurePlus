package dev.cluvex.zedsecure.ui.platform

import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable

/** No embedded WebView wired on iOS yet: explain and offer the system browser. */
@Composable
actual fun OfficialWebDialog(
    url: String,
    title: String,
    body: String,
    openInBrowserLabel: String,
    closeLabel: String,
    onOpenInBrowser: () -> Unit,
    onAccountPageReached: () -> Unit,
    onDismiss: () -> Unit,
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(title) },
        text = { Text(body) },
        confirmButton = {
            TextButton(onClick = onOpenInBrowser) { Text(openInBrowserLabel) }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text(closeLabel) }
        },
    )
}
