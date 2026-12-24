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

/**
 * Official verify.proton.me check in a WebView, locked to Proton
 * hosts. A small listener forwards the page's own success message
 * (and the embedded captcha frame's) to the app; nothing is solved
 * automatically, the user does the check.
 */
@SuppressLint("SetJavaScriptEnabled", "AddJavascriptInterface")
@Composable
actual fun ProtonVerifyDialog(
    challenge: String,
    methods: List<String>,
    title: String,
    body: String,
    closeLabel: String,
    onSolved: (token: String, type: String) -> Unit,
    onDismiss: () -> Unit,
) {
    var reported by remember { mutableStateOf(false) }
    val url = remember(challenge, methods) {
        "https://verify.proton.me?embed=true&token=" +
            java.net.URLEncoder.encode(challenge, "UTF-8") +
            "&methods=" + methods.joinToString(",") + "&theme=2&vpn=true"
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
                            CookieManager.getInstance().setAcceptThirdPartyCookies(this, true)
                            addJavascriptInterface(
                                object {
                                    @android.webkit.JavascriptInterface
                                    fun solved(token: String, type: String) {
                                        post {
                                            if (!reported && token.isNotBlank()) {
                                                reported = true
                                                onSolved(token, type.ifBlank { "captcha" })
                                            }
                                        }
                                    }
                                },
                                "ZedVerify",
                            )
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
                                    view?.evaluateJavascript(
                                        """
                                        (function(){
                                          if (window.__zedVerify) return; window.__zedVerify = true;
                                          window.addEventListener('message', function(e){
                                            try {
                                              var d = typeof e.data === 'string' ? JSON.parse(e.data) : e.data;
                                              if (!d) return;
                                              if (d.type === 'HUMAN_VERIFICATION_SUCCESS' && d.payload && d.payload.token) {
                                                ZedVerify.solved(d.payload.token, d.payload.type || 'captcha');
                                              } else if (d.type === 'pm_captcha' && d.token) {
                                                ZedVerify.solved(d.token, 'captcha');
                                              }
                                            } catch (err) {}
                                          });
                                        })();
                                        """.trimIndent(),
                                        null,
                                    )
                                }
                            }
                            loadUrl(url)
                        }
                    },
                )
            }
        },
        confirmButton = {},
        dismissButton = {
            TextButton(onClick = onDismiss) { Text(closeLabel) }
        },
        modifier = Modifier.padding(8.dp),
        titleContentColor = MaterialTheme.colorScheme.onSurface,
    )
}
