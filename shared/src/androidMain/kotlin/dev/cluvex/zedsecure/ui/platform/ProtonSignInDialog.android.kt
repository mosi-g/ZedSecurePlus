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

private const val COOKIE_URL = "https://account.protonvpn.com/api/"

private fun sessionCookies(): String? =
    CookieManager.getInstance().getCookie(COOKIE_URL)
        ?.takeIf { it.contains("AUTH-") }

/**
 * Proton's own sign-in page in a WebView, kept on Proton hosts. The
 * password is typed there and never read; only the session cookie
 * (`AUTH-<uid>`, scoped to /api/) is handed to the account API, the
 * same way the dashboard itself calls it.
 */
@SuppressLint("SetJavaScriptEnabled")
@Composable
actual fun ProtonSignInDialog(
    url: String,
    title: String,
    body: String,
    doneLabel: String,
    closeLabel: String,
    onSession: (cookies: String, userAgent: String) -> Unit,
    onDismiss: () -> Unit,
) {
    var userAgent by remember { mutableStateOf("") }
    var reported by remember { mutableStateOf(false) }
    fun maybeReport() {
        if (reported) return
        val cookies = sessionCookies() ?: return
        reported = true
        onSession(cookies, userAgent)
    }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(title) },
        text = {
            Box(Modifier.fillMaxWidth().height(520.dp)) {
                AndroidView(
                    modifier = Modifier.fillMaxSize(),
                    factory = { ctx ->
                        WebView(ctx).apply {
                            settings.javaScriptEnabled = true
                            settings.domStorageEnabled = true
                            userAgent = settings.userAgentString.orEmpty()
                            CookieManager.getInstance().setAcceptThirdPartyCookies(this, true)
                            webViewClient = object : WebViewClient() {
                                override fun shouldOverrideUrlLoading(
                                    view: WebView?,
                                    request: WebResourceRequest?,
                                ): Boolean {
                                    val host = request?.url?.host?.lowercase().orEmpty()
                                    val proton = host == "proton.me" || host.endsWith(".proton.me") ||
                                        host == "protonvpn.com" || host.endsWith(".protonvpn.com")
                                    return !proton
                                }

                                override fun onPageFinished(view: WebView?, visitedUrl: String?) {
                                    val path = visitedUrl?.lowercase().orEmpty()
                                    // Signed-in account area (not a login step).
                                    if ("account.protonvpn.com" in path &&
                                        "/login" !in path && "/signup" !in path &&
                                        "/reset" !in path && "/authorize" !in path &&
                                        "/verify" !in path && "/recovery" !in path
                                    ) {
                                        maybeReport()
                                    }
                                }
                            }
                            loadUrl(url)
                        }
                    },
                )
            }
        },
        confirmButton = {
            TextButton(onClick = { maybeReport(); if (!reported) onDismiss() }) {
                Text(doneLabel)
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text(closeLabel) }
        },
        modifier = Modifier.padding(8.dp),
        titleContentColor = MaterialTheme.colorScheme.onSurface,
    )
}
