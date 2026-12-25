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

/** Display title for an account row (by subscription kind). */
@Composable
internal fun accountKindTitle(kind: String): String = stringResource(
    when (kind) {
        Subscription.KIND_RAKHSH -> Res.string.rakhsh_add_title
        Subscription.KIND_GEPH -> Res.string.geph_add_title
        Subscription.KIND_FIREFOX -> Res.string.firefox_add_title
        Subscription.KIND_VPNGATE -> Res.string.vpngate_add_title
        Subscription.KIND_AMNEZIA_FREE -> Res.string.amnezia_free_add_title
        else -> Res.string.whitedns_add_title
    },
)

/**
 * Tag shown on the account row: Proton is FREE, Windscribe free is
 * 10 GB per Gmail. A premium Windscribe account gets no free tag.
 */
@Composable
internal fun accountBadge(proton: Boolean, account: Subscription?): String? = when {
    proton -> stringResource(Res.string.add_free_badge)
    account == null || !account.windscribePremium ->
        stringResource(Res.string.windscribe_free_badge)
    else -> null
}

/**
 * One-line account summary: username (when stored) · plan · server count.
 * Proton does not store a username, so its row shows plan and servers only.
 * Windscribe free rows say the 10 GB-per-Gmail allowance out loud.
 * WhiteDNS/Rakhsh rows show just the server/route count. A null account
 * is the not-added placeholder that opens add/login.
 */
@Composable
internal fun accountSubtitle(account: Subscription?, proton: Boolean = false): String {
    if (account == null) {
        return if (proton) {
            stringResource(Res.string.account_not_added)
        } else {
            listOf(
                stringResource(Res.string.account_not_added),
                stringResource(Res.string.windscribe_free_per_gmail),
            ).joinToString(" · ")
        }
    }
    if (account.isLantern) {
        return listOf(
            stringResource(Res.string.lantern_free_access),
            stringResource(Res.string.servers_count, account.serverCount),
        ).joinToString(" · ")
    }
    if (account.isGeph) {
        return listOf(
            stringResource(Res.string.geph_free_access),
            stringResource(Res.string.servers_count, account.serverCount),
        ).joinToString(" · ")
    }
    if (account.isFirefox) {
        return listOf(
            stringResource(Res.string.firefox_free_quota),
            stringResource(Res.string.servers_count, account.serverCount),
        ).joinToString(" · ")
    }
    if (account.isWhiteDns || account.isRakhsh || account.isVpnGate || account.isAmneziaFree) {
        return stringResource(Res.string.servers_count, account.serverCount)
    }
    if (proton || account.isProton) {
        return listOf(
            stringResource(Res.string.windscribe_free),
            stringResource(Res.string.servers_count, account.serverCount),
        ).joinToString(" · ")
    }
    return listOf(
        account.windscribeUsername,
        stringResource(if (account.windscribePremium) Res.string.windscribe_premium else Res.string.windscribe_free),
        if (account.windscribePremium) "" else stringResource(Res.string.windscribe_free_per_gmail),
        stringResource(Res.string.servers_count, account.serverCount),
    ).filter { it.isNotBlank() }.joinToString(" · ")
}

/** Not-added placeholder for accounts added by pasting, not signing in. */
@Composable
internal fun accountNotAddedSubtitle(): String =
    stringResource(Res.string.account_not_added_tap)

/**
 * Badge for a kind account row, localized: Geph / Firefox / Amnezia
 * Free are FREE (Firefox with its 50 GB quota named in the sheet),
 * VPN Gate is volunteer-run.
 */
@Composable
internal fun accountKindBadge(kind: String): String? = when (kind) {
    Subscription.KIND_AMNEZIA_FREE, Subscription.KIND_GEPH, Subscription.KIND_FIREFOX ->
        stringResource(Res.string.add_free_badge)
    Subscription.KIND_VPNGATE -> stringResource(Res.string.vpngate_volunteer_badge)
    else -> null
}

internal fun isFreeAccountKind(kind: String): Boolean =
    kind == Subscription.KIND_AMNEZIA_FREE || kind == Subscription.KIND_VPNGATE ||
        kind == Subscription.KIND_PROTON || kind == Subscription.KIND_LANTERN ||
        kind == Subscription.KIND_GEPH || kind == Subscription.KIND_FIREFOX
