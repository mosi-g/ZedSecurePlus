package dev.cluvex.zedsecure.crypto

import dev.cluvex.zedsecure.platform.secureRandomBytes
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi

/**
 * WireGuard key generation (X25519, RFC 7748) in pure common Kotlin: the
 * shared module has no Curve25519 on every target (Bouncy Castle is
 * JVM-only here), and Windscribe registration needs a fresh keypair whose
 * public half is sent to the API while the private half stays in the
 * profile, exactly like an imported WireGuard link.
 *
 * Field arithmetic is 16 limbs of 16 bits modulo 2^255-19. Products fit in
 * a Long with room to spare (16 terms of <2^32), and limbs at or above
 * 2^256 fold back with 2^256 == 38 (mod p). Verified against the RFC 7748
 * test vectors and big-integer arithmetic before landing.
 */
@OptIn(ExperimentalEncodingApi::class)
object WireGuardKeys {

    class KeyPair(val privateKey: String, val publicKey: String) {
        override fun toString(): String = "WireGuardKeys.KeyPair(redacted)"
    }

    fun generate(): KeyPair {
        val priv = secureRandomBytes(32)
        priv[0] = (priv[0].toInt() and 248).toByte()
        priv[31] = ((priv[31].toInt() and 127) or 64).toByte()
        val pub = x25519(priv, BASE_POINT)
        return KeyPair(Base64.encode(priv), Base64.encode(pub))
    }

    fun publicKeyOf(privateKeyBase64: String): String {
        val priv = Base64.decode(privateKeyBase64.trim())
        require(priv.size == 32) { "WireGuard private key must be 32 bytes" }
        return Base64.encode(x25519(priv, BASE_POINT))
    }

    private val BASE_POINT = ByteArray(32).also { it[0] = 9 }

    // p = 2^255 - 19, little-endian 16-bit limbs.
    private val P = longArrayOf(0xFFED, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF,
        0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x7FFF)

    private fun norm(input: LongArray): LongArray {
        val a = LongArray(34)
        input.copyInto(a, 0, 0, minOf(input.size, 34))
        repeat(6) {
            var carry = 0L
            for (i in a.indices) {
                val v = a[i] + carry
                a[i] = v and 0xFFFF
                carry = v shr 16
            }
            var folded = false
            for (i in 16 until 34) {
                if (a[i] != 0L) {
                    a[i - 16] += a[i] * 38
                    a[i] = 0
                    folded = true
                }
            }
            if (!folded && carry == 0L) return a.copyOf(16)
        }
        return a.copyOf(16)
    }

    private fun add(a: LongArray, b: LongArray): LongArray =
        norm(LongArray(16) { a[it] + b[it] })

    private fun sub(a: LongArray, b: LongArray): LongArray {
        // a - b + 2p + 2^256 - 38: non-negative limbwise, and the extra
        // terms are 0 mod p (2^256 == 38), so the value is a - b (mod p).
        val r = LongArray(17) { if (it < 16) a[it] + 2 * P[it] - b[it] else 1 }
        r[0] -= 38
        return norm(r)
    }

    private fun mul(a: LongArray, b: LongArray): LongArray {
        val c = LongArray(32)
        for (i in 0 until 16) {
            for (j in 0 until 16) {
                c[i + j] += a[i] * b[j]
            }
        }
        return norm(c)
    }

    private fun sqr(a: LongArray): LongArray = mul(a, a)

    private fun inv(a: LongArray): LongArray {
        // a^(p-2); p-2 = 2^255 - 21.
        val exp = longArrayOf(0xFFEB, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF,
            0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x7FFF)
        var r = longArrayOf(1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
        for (bit in 254 downTo 0) {
            r = sqr(r)
            if (((exp[bit / 16] shr (bit % 16)) and 1L) == 1L) r = mul(r, a)
        }
        return r
    }

    private fun decode(bytes: ByteArray): LongArray {
        val b = bytes.copyOf()
        b[31] = (b[31].toInt() and 0x7F).toByte()
        return LongArray(16) {
            (b[2 * it].toInt() and 0xFF).toLong() or ((b[2 * it + 1].toInt() and 0xFF).toLong() shl 8)
        }
    }

    private fun encode(aIn: LongArray): ByteArray {
        var a = norm(aIn)
        // Conditional subtract p (twice: a < 2^256 < 2p + 38).
        repeat(2) {
            val d = LongArray(16)
            var borrow = 0L
            for (i in 0 until 16) {
                d[i] = a[i] - P[i] - borrow
                if (d[i] < 0) {
                    d[i] += 65536
                    borrow = 1
                } else {
                    borrow = 0
                }
            }
            if (borrow == 0L) a = d
        }
        val out = ByteArray(32)
        for (i in 0 until 16) {
            out[2 * i] = (a[i] and 0xFF).toByte()
            out[2 * i + 1] = ((a[i] shr 8) and 0xFF).toByte()
        }
        return out
    }

    internal fun x25519(scalar: ByteArray, u: ByteArray): ByteArray {
        val k = scalar.copyOf()
        k[0] = (k[0].toInt() and 248).toByte()
        k[31] = ((k[31].toInt() and 127) or 64).toByte()
        val x1 = decode(u)
        var x2 = longArrayOf(1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
        var z2 = LongArray(16)
        var x3 = x1.copyOf()
        var z3 = longArrayOf(1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
        val a24 = LongArray(16).also { it[0] = 121665 }
        var swap = 0
        for (t in 254 downTo 0) {
            val kt = (k[t / 8].toInt() shr (t % 8)) and 1
            swap = swap xor kt
            if (swap == 1) {
                val tx = x2; x2 = x3; x3 = tx
                val tz = z2; z2 = z3; z3 = tz
            }
            swap = kt
            val a = add(x2, z2)
            val aa = sqr(a)
            val b = sub(x2, z2)
            val bb = sqr(b)
            val e = sub(aa, bb)
            val c = add(x3, z3)
            val d = sub(x3, z3)
            val da = mul(d, a)
            val cb = mul(c, b)
            x3 = sqr(add(da, cb))
            z3 = mul(x1, sqr(sub(da, cb)))
            x2 = mul(aa, bb)
            z2 = mul(e, add(aa, mul(a24, e)))
        }
        if (swap == 1) {
            val tx = x2; x2 = x3; x3 = tx
            val tz = z2; z2 = z3; z3 = tz
        }
        return encode(mul(x2, inv(z2)))
    }
}
