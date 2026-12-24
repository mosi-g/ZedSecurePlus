package dev.cluvex.zedsecure.platform

import java.security.MessageDigest
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters

internal actual fun sha512(data: ByteArray): ByteArray =
    MessageDigest.getInstance("SHA-512").digest(data)

internal actual fun ed25519PublicKey(seed: ByteArray): ByteArray =
    runCatching {
        Ed25519PrivateKeyParameters(seed, 0).generatePublicKey().encoded
    }.getOrDefault(ByteArray(0))

