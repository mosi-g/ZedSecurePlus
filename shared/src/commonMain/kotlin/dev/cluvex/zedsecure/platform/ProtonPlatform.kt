package dev.cluvex.zedsecure.platform

/** SHA-512 digest (Proton key derivation). */
internal expect fun sha512(data: ByteArray): ByteArray

/** Ed25519 public key for a 32-byte seed; empty where unsupported. */
internal expect fun ed25519PublicKey(seed: ByteArray): ByteArray
