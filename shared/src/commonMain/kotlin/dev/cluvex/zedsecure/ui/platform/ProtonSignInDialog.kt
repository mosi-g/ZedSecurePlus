package dev.cluvex.zedsecure.ui.platform

import androidx.compose.runtime.Composable

/**
 * Proton's official sign-in page. Sign-in happens there, so the
 * password never reaches the app; when the account page is reached
 * (or the user taps Done), [onSession] receives the session cookies
 * and the WebView user agent for the account API. On platforms
 * without a WebView this explains that Proton needs Android.
 */
@Composable
expect fun ProtonSignInDialog(
    url: String,
    title: String,
    body: String,
    doneLabel: String,
    closeLabel: String,
    onSession: (cookies: String, userAgent: String) -> Unit,
    onDismiss: () -> Unit,
)

/**
 * Proton's official human-verification page (verify.proton.me) for
 * one-tap guest creation. [onSolved] receives the verification
 * token and its type ("captcha") once the user finishes the check.
 */
@Composable
expect fun ProtonVerifyDialog(
    challenge: String,
    methods: List<String>,
    title: String,
    body: String,
    closeLabel: String,
    onSolved: (token: String, type: String) -> Unit,
    onDismiss: () -> Unit,
)
