package dev.cluvex.zedsecure.crypto

import dev.cluvex.zedsecure.platform.secureRandomBytes
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi

/**
 * Pure common-Kotlin primitives for the Amnezia gateway envelope
 * (AES-256-CBC with PKCS#7 padding + RSA PKCS#1 v1.5 encryption),
 * written from the algorithm specifications. The shared module has
 * no JCA/CommonCrypto on every target, and the existing software
 * AES ([dev.cluvex.zedsecure.crypto.soft.SoftAes]) only encrypts
 * blocks for GCM, so CBC decryption needs the inverse cipher here.
 *
 * RSA public-key operation is double-and-add modular multiplication
 * over byte arrays: with a public exponent this is a few dozen
 * multiplications of modulus-sized numbers, which is fast enough
 * for one envelope per gateway request and avoids a bignum library.
 */
@OptIn(ExperimentalEncodingApi::class)
object GatewayCrypto {

    class CryptoException(message: String) : Exception(message)

    // ── AES-CBC ──────────────────────────────────────────────────────

    fun aesCbcEncrypt(key: ByteArray, iv: ByteArray, plain: ByteArray): ByteArray {
        val aes = Aes(key)
        require(iv.size >= 16) { "AES-CBC IV must be at least 16 bytes" }
        val pad = 16 - plain.size % 16
        val padded = ByteArray(plain.size + pad)
        plain.copyInto(padded)
        for (i in plain.size until padded.size) padded[i] = pad.toByte()
        val out = ByteArray(padded.size)
        var previous = iv.copyOf(16)
        var offset = 0
        while (offset < padded.size) {
            val block = ByteArray(16) { (padded[offset + it].toInt() xor previous[it].toInt()).toByte() }
            aes.encryptBlock(block, out, offset)
            previous = out.copyOfRange(offset, offset + 16)
            offset += 16
        }
        return out
    }

    fun aesCbcDecrypt(key: ByteArray, iv: ByteArray, cipher: ByteArray): ByteArray {
        val aes = Aes(key)
        if (iv.size < 16 || cipher.isEmpty() || cipher.size % 16 != 0) {
            throw CryptoException("bad AES-CBC ciphertext/IV length")
        }
        val out = ByteArray(cipher.size)
        var previous = iv.copyOf(16)
        var offset = 0
        while (offset < cipher.size) {
            val block = cipher.copyOfRange(offset, offset + 16)
            val plain = ByteArray(16)
            aes.decryptBlock(block, plain, 0)
            for (i in 0 until 16) {
                out[offset + i] = (plain[i].toInt() xor previous[i].toInt()).toByte()
            }
            previous = block
            offset += 16
        }
        val pad = out[out.size - 1].toInt() and 0xff
        if (pad < 1 || pad > 16 || pad > out.size) throw CryptoException("bad PKCS#7 padding")
        for (i in out.size - pad until out.size) {
            if ((out[i].toInt() and 0xff) != pad) throw CryptoException("bad PKCS#7 padding")
        }
        return out.copyOf(out.size - pad)
    }

    private class Aes(key: ByteArray) {
        private val rounds: Int
        private val words: IntArray

        init {
            require(key.size == 16 || key.size == 24 || key.size == 32) {
                "AES key must be 16, 24 or 32 bytes"
            }
            val nk = key.size / 4
            rounds = nk + 6
            val total = 4 * (rounds + 1)
            val w = IntArray(total)
            for (i in 0 until nk) {
                w[i] = ((key[4 * i].toInt() and 0xff) shl 24) or
                    ((key[4 * i + 1].toInt() and 0xff) shl 16) or
                    ((key[4 * i + 2].toInt() and 0xff) shl 8) or
                    (key[4 * i + 3].toInt() and 0xff)
            }
            var rcon = 1
            for (i in nk until total) {
                var t = w[i - 1]
                if (i % nk == 0) {
                    t = subWord((t shl 8) or (t ushr 24)) xor (rcon shl 24)
                    rcon = xtime(rcon)
                } else if (nk > 6 && i % nk == 4) {
                    t = subWord(t)
                }
                w[i] = w[i - nk] xor t
            }
            words = w
        }

        fun encryptBlock(input: ByteArray, out: ByteArray, outOff: Int) {
            val s = IntArray(16) { input[it].toInt() and 0xff }
            val t = IntArray(16)
            addRoundKey(s, 0)
            for (round in 1 until rounds) {
                subShift(s, t)
                mixColumns(t)
                t.copyInto(s)
                addRoundKey(s, round)
            }
            subShift(s, t)
            t.copyInto(s)
            addRoundKey(s, rounds)
            for (i in 0 until 16) out[outOff + i] = s[i].toByte()
        }

        fun decryptBlock(input: ByteArray, out: ByteArray, outOff: Int) {
            val s = IntArray(16) { input[it].toInt() and 0xff }
            val t = IntArray(16)
            addRoundKey(s, rounds)
            for (round in rounds - 1 downTo 1) {
                invShiftSub(s, t)
                t.copyInto(s)
                addRoundKey(s, round)
                invMixColumns(s)
            }
            invShiftSub(s, t)
            t.copyInto(s)
            addRoundKey(s, 0)
            for (i in 0 until 16) out[outOff + i] = s[i].toByte()
        }

        private fun addRoundKey(s: IntArray, round: Int) {
            for (c in 0 until 4) {
                val word = words[4 * round + c]
                s[4 * c] = s[4 * c] xor ((word ushr 24) and 0xff)
                s[4 * c + 1] = s[4 * c + 1] xor ((word ushr 16) and 0xff)
                s[4 * c + 2] = s[4 * c + 2] xor ((word ushr 8) and 0xff)
                s[4 * c + 3] = s[4 * c + 3] xor (word and 0xff)
            }
        }

        private fun subShift(s: IntArray, out: IntArray) {
            for (c in 0 until 4) {
                for (r in 0 until 4) {
                    out[r + 4 * c] = SBOX[s[r + 4 * ((c + r) % 4)]]
                }
            }
        }

        private fun invShiftSub(s: IntArray, out: IntArray) {
            for (c in 0 until 4) {
                for (r in 0 until 4) {
                    out[r + 4 * c] = INV_SBOX[s[r + 4 * ((c - r + 4) % 4)]]
                }
            }
        }

        private fun mixColumns(s: IntArray) {
            for (c in 0 until 4) {
                val a0 = s[4 * c]
                val a1 = s[4 * c + 1]
                val a2 = s[4 * c + 2]
                val a3 = s[4 * c + 3]
                s[4 * c] = xtime(a0) xor xtime(a1) xor a1 xor a2 xor a3
                s[4 * c + 1] = a0 xor xtime(a1) xor xtime(a2) xor a2 xor a3
                s[4 * c + 2] = a0 xor a1 xor xtime(a2) xor xtime(a3) xor a3
                s[4 * c + 3] = xtime(a0) xor a0 xor a1 xor a2 xor xtime(a3)
            }
        }

        private fun invMixColumns(s: IntArray) {
            for (c in 0 until 4) {
                val a0 = s[4 * c]
                val a1 = s[4 * c + 1]
                val a2 = s[4 * c + 2]
                val a3 = s[4 * c + 3]
                s[4 * c] = mul(a0, 14) xor mul(a1, 11) xor mul(a2, 13) xor mul(a3, 9)
                s[4 * c + 1] = mul(a0, 9) xor mul(a1, 14) xor mul(a2, 11) xor mul(a3, 13)
                s[4 * c + 2] = mul(a0, 13) xor mul(a1, 9) xor mul(a2, 14) xor mul(a3, 11)
                s[4 * c + 3] = mul(a0, 11) xor mul(a1, 13) xor mul(a2, 9) xor mul(a3, 14)
            }
        }

        private fun subWord(w: Int): Int =
            (SBOX[(w ushr 24) and 0xff] shl 24) or (SBOX[(w ushr 16) and 0xff] shl 16) or
                (SBOX[(w ushr 8) and 0xff] shl 8) or SBOX[w and 0xff]

        private companion object {
            fun xtime(x: Int): Int = ((x shl 1) xor (if (x and 0x80 != 0) 0x1b else 0)) and 0xff

            fun mul(a: Int, b: Int): Int {
                var x = a
                var y = b
                var r = 0
                while (y != 0) {
                    if (y and 1 != 0) r = r xor x
                    x = xtime(x)
                    y = y ushr 1
                }
                return r
            }

            fun rotl8(x: Int, shift: Int): Int = ((x shl shift) or (x ushr (8 - shift))) and 0xff

            val SBOX = IntArray(256).also { box ->
                var p = 1
                var q = 1
                do {
                    p = (p xor (p shl 1) xor (if (p and 0x80 != 0) 0x1b else 0)) and 0xff
                    q = (q xor (q shl 1)) and 0xff
                    q = (q xor (q shl 2)) and 0xff
                    q = (q xor (q shl 4)) and 0xff
                    if (q and 0x80 != 0) q = q xor 0x09
                    val x = q xor rotl8(q, 1) xor rotl8(q, 2) xor rotl8(q, 3) xor rotl8(q, 4)
                    box[p] = (x xor 0x63) and 0xff
                } while (p != 1)
                box[0] = 0x63
            }

            val INV_SBOX = IntArray(256).also { inv ->
                for (i in 0 until 256) inv[SBOX[i]] = i
            }
        }
    }

    // ── RSA PKCS#1 v1.5 ──────────────────────────────────────────────

    /** An RSA public key: modulus and exponent, big-endian, trimmed. */
    class RsaPublicKey(val modulus: ByteArray, val exponent: ByteArray) {
        override fun toString(): String = "RsaPublicKey(${modulus.size * 8} bit)"
    }

    /**
     * Parse a PEM RSA public key: SubjectPublicKeyInfo
     * ("BEGIN PUBLIC KEY", what the gateway key is) or a bare
     * PKCS#1 RSAPublicKey ("BEGIN RSA PUBLIC KEY").
     */
    fun parseRsaPublicKeyPem(pem: String): RsaPublicKey {
        val body = pem.lineSequence()
            .map { it.trim() }
            .filter { it.isNotEmpty() && !it.startsWith("-----") && ':' !in it }
            .joinToString("")
        if (body.isEmpty()) throw CryptoException("empty RSA public key PEM")
        val der = try {
            Base64.decode(body)
        } catch (e: Exception) {
            throw CryptoException("RSA public key PEM is not base64")
        }
        return parseRsaPublicKeyDer(der)
    }

    fun parseRsaPublicKeyDer(der: ByteArray): RsaPublicKey {
        val top = DerReader(der).readSequence()
        val first = top.peekTag()
        return if (first == 0x02) {
            // PKCS#1: SEQUENCE { INTEGER n, INTEGER e }
            rsaKey(top.readInteger(), top.readInteger())
        } else {
            // SPKI: SEQUENCE { SEQUENCE { OID rsaEncryption, NULL },
            //                  BIT STRING { SEQUENCE { n, e } } }
            val algorithm = top.readSequence()
            val oid = algorithm.readOid()
            if (oid != RSA_ENCRYPTION_OID) {
                throw CryptoException("public key is not RSA (oid $oid)")
            }
            val bits = top.readBitString()
            val inner = DerReader(bits).readSequence()
            rsaKey(inner.readInteger(), inner.readInteger())
        }
    }

    private fun rsaKey(modulus: ByteArray, exponent: ByteArray): RsaPublicKey {
        val n = modulus.trimLeadingZeros()
        val e = exponent.trimLeadingZeros()
        if (n.size < 128 || n.size > 1024) {
            throw CryptoException("RSA modulus size ${n.size} bytes is out of range")
        }
        if (e.isEmpty() || e.size > 8 || (e[e.size - 1].toInt() and 1) == 0) {
            throw CryptoException("RSA exponent is not a plausible odd number")
        }
        return RsaPublicKey(n, e)
    }

    private val RSA_ENCRYPTION_OID = listOf(1, 2, 840, 113549, 1, 1, 1)

    /** Minimal DER reader: SEQUENCE / INTEGER / OID / BIT STRING only. */
    private class DerReader(private val bytes: ByteArray) {
        private var pos = 0

        fun peekTag(): Int {
            if (pos >= bytes.size) throw CryptoException("truncated DER")
            return bytes[pos].toInt() and 0xff
        }

        private fun readLength(): Int {
            if (pos >= bytes.size) throw CryptoException("truncated DER length")
            val first = bytes[pos++].toInt() and 0xff
            if (first < 0x80) return first
            val count = first and 0x7f
            if (count == 0 || count > 4 || pos + count > bytes.size) {
                throw CryptoException("bad DER length")
            }
            var length = 0
            repeat(count) { length = (length shl 8) or (bytes[pos++].toInt() and 0xff) }
            return length
        }

        private fun readValue(tag: Int): ByteArray {
            if (peekTag() != tag) throw CryptoException("unexpected DER tag")
            pos++
            val length = readLength()
            if (length < 0 || pos + length > bytes.size) throw CryptoException("truncated DER value")
            val value = bytes.copyOfRange(pos, pos + length)
            pos += length
            return value
        }

        fun readSequence(): DerReader = DerReader(readValue(0x30))

        fun readInteger(): ByteArray = readValue(0x02)

        fun readBitString(): ByteArray {
            val value = readValue(0x03)
            if (value.isEmpty() || value[0] != 0.toByte()) {
                throw CryptoException("bad DER bit string")
            }
            return value.copyOfRange(1, value.size)
        }

        fun readOid(): List<Int> {
            val value = readValue(0x06)
            if (value.isEmpty()) throw CryptoException("empty DER oid")
            val out = mutableListOf<Int>()
            val first = value[0].toInt() and 0xff
            out += first / 40
            out += first % 40
            var current = 0
            for (i in 1 until value.size) {
                val b = value[i].toInt() and 0xff
                current = (current shl 7) or (b and 0x7f)
                if (b and 0x80 == 0) {
                    out += current
                    current = 0
                }
            }
            return out
        }
    }

    /**
     * RSAES-PKCS1-v1_5 encryption: EM = 0x00 || 0x02 || PS || 0x00 || M
     * with random non-zero PS, then EM^e mod n. Output is exactly the
     * modulus length.
     */
    fun rsaPkcs1v15Encrypt(key: RsaPublicKey, message: ByteArray): ByteArray {
        val k = key.modulus.size
        if (message.size > k - 11) {
            throw CryptoException("message too long for RSA key (${message.size} > ${k - 11})")
        }
        val em = ByteArray(k)
        em[1] = 2
        val psLength = k - message.size - 3
        var filled = 0
        while (filled < psLength) {
            val chunk = secureRandomBytes(psLength - filled + 16)
            for (b in chunk) {
                if (filled >= psLength) break
                if (b != 0.toByte()) em[2 + filled++] = b
            }
        }
        em[2 + psLength] = 0
        message.copyInto(em, 3 + psLength)
        if (compare(em, key.modulus) >= 0) {
            throw CryptoException("RSA padded block is not below the modulus")
        }
        return modPow(em, key.exponent, key.modulus)
    }

    /** base^exponent mod modulus, all big-endian; result is modulus-sized. */
    internal fun modPow(base: ByteArray, exponent: ByteArray, modulus: ByteArray): ByteArray {
        val k = modulus.size
        val b = padLeft(base, k)
        var result = ByteArray(k)
        result[k - 1] = 1
        // Square-and-multiply from the most significant exponent bit.
        var started = false
        for (byte in exponent) {
            val v = byte.toInt() and 0xff
            for (bit in 7 downTo 0) {
                val set = (v ushr bit) and 1 == 1
                if (!started && !set) continue
                if (started) result = mulMod(result, result, modulus)
                started = true
                if (set) result = mulMod(result, b, modulus)
            }
        }
        return result
    }

    /**
     * (a * b) mod n by double-and-add: every intermediate stays below
     * 2n, so reduction is one conditional subtraction. a and b must
     * already be below n and modulus-sized.
     */
    private fun mulMod(a: ByteArray, b: ByteArray, n: ByteArray): ByteArray {
        var result = ByteArray(n.size)
        for (byte in b) {
            val v = byte.toInt() and 0xff
            for (bit in 7 downTo 0) {
                result = doubleMod(result, n)
                if ((v ushr bit) and 1 == 1) result = addMod(result, a, n)
            }
        }
        return result
    }

    private fun doubleMod(a: ByteArray, n: ByteArray): ByteArray {
        val doubled = ByteArray(a.size)
        var carry = 0
        for (i in a.size - 1 downTo 0) {
            val v = ((a[i].toInt() and 0xff) shl 1) or carry
            doubled[i] = (v and 0xff).toByte()
            carry = v ushr 8
        }
        return if (carry != 0 || compare(doubled, n) >= 0) subtract(doubled, n, carry) else doubled
    }

    private fun addMod(a: ByteArray, b: ByteArray, n: ByteArray): ByteArray {
        val sum = ByteArray(a.size)
        var carry = 0
        for (i in a.size - 1 downTo 0) {
            val v = (a[i].toInt() and 0xff) + (b[i].toInt() and 0xff) + carry
            sum[i] = (v and 0xff).toByte()
            carry = v ushr 8
        }
        return if (carry != 0 || compare(sum, n) >= 0) subtract(sum, n, carry) else sum
    }

    /** (carry * 256^size + a) - n, assuming the result is in [0, n). */
    private fun subtract(a: ByteArray, n: ByteArray, carry: Int): ByteArray {
        val out = ByteArray(a.size)
        var borrow = 0
        for (i in a.size - 1 downTo 0) {
            var v = (a[i].toInt() and 0xff) - (n[i].toInt() and 0xff) - borrow
            if (v < 0) {
                v += 256
                borrow = 1
            } else {
                borrow = 0
            }
            out[i] = v.toByte()
        }
        // borrow must be exactly the carry-in; anything else means the
        // caller handed us a value that was not below 2n.
        check(borrow == carry) { "modular subtraction out of range" }
        return out
    }

    private fun compare(a: ByteArray, b: ByteArray): Int {
        val size = maxOf(a.size, b.size)
        for (i in 0 until size) {
            val av = if (i < size - a.size) 0 else a[i - (size - a.size)].toInt() and 0xff
            val bv = if (i < size - b.size) 0 else b[i - (size - b.size)].toInt() and 0xff
            if (av != bv) return if (av < bv) -1 else 1
        }
        return 0
    }

    private fun padLeft(bytes: ByteArray, size: Int): ByteArray {
        if (bytes.size == size) return bytes.copyOf()
        require(bytes.size < size) { "value larger than modulus" }
        val out = ByteArray(size)
        bytes.copyInto(out, size - bytes.size)
        return out
    }
}

private fun ByteArray.trimLeadingZeros(): ByteArray {
    var start = 0
    while (start < size && this[start] == 0.toByte()) start++
    return copyOfRange(start, size)
}
