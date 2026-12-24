package dev.cluvex.zedsecure.platform

import java.io.File

internal actual fun lanternServersJson(): String? {
    val path = LanternServersFile.path ?: return null
    val file = File(path)
    if (!file.isFile) return null
    return runCatching { file.readText() }.getOrNull()?.takeIf { it.isNotBlank() }
}
