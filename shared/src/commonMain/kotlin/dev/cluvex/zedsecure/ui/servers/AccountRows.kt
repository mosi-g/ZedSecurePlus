package dev.cluvex.zedsecure.ui.servers

import androidx.compose.runtime.Composable
import dev.cluvex.zedsecure.domain.config.Subscription
import dev.cluvex.zedsecure.shared.resources.Res
import dev.cluvex.zedsecure.shared.resources.*
import org.jetbrains.compose.resources.stringResource

/** Display title for an account provider row in the add-server sheet. */
@Composable
internal fun accountProviderTitle(proton: Boolean): String =
    stringResource(if (proton) Res.string.proton_add_title else Res.string.account_windscribe)

/** Display title for a WhiteDNS/Rakhsh account row (by subscription kind). */
@Composable
internal fun accountKindTitle(kind: String): String = stringResource(
    if (kind == Subscription.KIND_RAKHSH) Res.string.rakhsh_add_title
    else Res.string.whitedns_add_title,
)

/**
 * One-line account summary: username (when stored) · plan · server count.
 * Proton does not store a username, so its row shows plan and servers only.
 * WhiteDNS/Rakhsh rows show just the server/route count. A null account
 * is the not-added placeholder that opens add/login.
 */
@Composable
internal fun accountSubtitle(account: Subscription?): String {
    if (account == null) return stringResource(Res.string.account_not_added)
    if (account.isLantern) {
        return listOf(
            stringResource(Res.string.lantern_free_access),
            stringResource(Res.string.servers_count, account.serverCount),
        ).joinToString(" · ")
    }
    if (account.isWhiteDns || account.isRakhsh) {
        return stringResource(Res.string.servers_count, account.serverCount)
    }
    return listOf(
        account.windscribeUsername,
        stringResource(if (account.windscribePremium) Res.string.windscribe_premium else Res.string.windscribe_free),
        stringResource(Res.string.servers_count, account.serverCount),
    ).filter { it.isNotBlank() }.joinToString(" · ")
}

/** Not-added placeholder for accounts added by pasting, not signing in. */
@Composable
internal fun accountNotAddedSubtitle(): String =
    stringResource(Res.string.account_not_added_tap)
