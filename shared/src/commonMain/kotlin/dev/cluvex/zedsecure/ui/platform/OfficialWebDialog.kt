package dev.cluvex.zedsecure.ui.platform

import androidx.compose.runtime.Composable

/**
 * In-app view of a provider's official web page (used for Windscribe's
 * Google sign-up, which only Windscribe's own app can do natively).
 * Android shows a real WebView; desktop/iOS explain and offer the
 * system browser instead. [onAccountPageReached] fires when navigation
 * lands on the provider's account page — nothing else (no cookies, no
 * tokens) is captured from the page.
 */
@Composable
expect fun OfficialWebDialog(
    url: String,
    title: String,
    body: String,
    openInBrowserLabel: String,
    closeLabel: String,
    onOpenInBrowser: () -> Unit,
    onAccountPageReached: () -> Unit,
    onDismiss: () -> Unit,
)
