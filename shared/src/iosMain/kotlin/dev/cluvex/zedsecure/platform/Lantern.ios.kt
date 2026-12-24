package dev.cluvex.zedsecure.platform

// The Lantern core is an Android (arm64) child process; there is no
// servers.json on iOS, so the sheet shows its empty state.
internal actual fun lanternServersJson(): String? = null
