package dev.cluvex.zedsecure.ui.platform

import android.annotation.SuppressLint
import android.webkit.CookieManager
import android.webkit.WebResourceRequest
import android.webkit.WebView
import android.webkit.WebViewClient
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView

/**
 * Official provider page in a WebView. Google may refuse its OAuth
 * inside an embedded WebView (disallowed_useragent), so the dialog also
 * offers the system browser, where the same page works. Only the
 * navigation URL is observed, to notice the account page; cookies and
 * page content are never read.
 */
@SuppressLint("SetJavaScriptEnabled")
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
    var reported by remember { mutableStateOf(false) }
    fun report(visited: String?) {
        if (reported || visited == null) return
        val lower = visited.lowercase()
        if ("windscribe.com" in lower &&
            ("/myaccount" in lower || "/account" in lower)
        ) {
            reported = true
            onAccountPageReached()
        }
    }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(title) },
        text = {
            Box(Modifier.fillMaxWidth().height(480.dp)) {
                AndroidView(
                    modifier = Modifier.fillMaxSize(),
                    factory = { ctx ->
                        WebView(ctx).apply {
                            settings.javaScriptEnabled = true
                            settings.domStorageEnabled = true
                            CookieManager.getInstance().setAcceptThirdPartyCookies(this, true)
                            webViewClient = object : WebViewClient() {
                                override fun doUpdateVisitedHistory(
                                    view: WebView?,
                                    visitedUrl: String?,
                                    isReload: Boolean,
                                ) = report(visitedUrl)

                                override fun onPageFinished(view: WebView?, visitedUrl: String?) =
                                    report(visitedUrl)

                                override fun shouldOverrideUrlLoading(
                                    view: WebView?,
                                    request: WebResourceRequest?,
                                ): Boolean {
                                    report(request?.url?.toString())
                                    return false
                                }
                            }
                            loadUrl(url)
                        }
                    },
                )
            }
        },
        confirmButton = {
            TextButton(onClick = onOpenInBrowser) { Text(openInBrowserLabel) }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text(closeLabel) }
        },
        modifier = Modifier.padding(8.dp),
        titleContentColor = MaterialTheme.colorScheme.onSurface,
    )
}
