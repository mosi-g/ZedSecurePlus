package dev.cluvex.zedsecure.domain.config

import dev.cluvex.zedsecure.platform.Pkcs12Read
import dev.cluvex.zedsecure.platform.readPkcs12
import dev.cluvex.zedsecure.platform.x509Der
import dev.cluvex.zedsecure.platform.x509Label
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi

object CertFiles {
    data class Identity(val chainPem: String, val keyPem: String, val label: String)

    sealed interface Opened {
        data class Ready(val identity: Identity) : Opened

        data object PasswordNeeded : Opened

        data object NoKey : Opened
    }

    private val PRIVATE_KEY = Regex("-----BEGIN ([A-Z0-9 ]*PRIVATE KEY)-----[\\s\\S]*?-----END \\1-----")

    private fun certificates(bytes: ByteArray): List<ByteArray> {
        val blocks = certificateBlocks(bytes)
        val sources = blocks.ifEmpty { listOf(bytes) }
        return sources.mapNotNull { x509Der(it) }
    }

    fun certificatesPem(bytes: ByteArray): String? =
        certificates(bytes).takeIf { it.isNotEmpty() }?.joinToString("") { pem("CERTIFICATE", it) }

    fun labelOfPem(pem: String): String? = certificates(pem.encodeToByteArray()).firstOrNull()?.let(::x509Label)

    fun open(bytes: ByteArray, password: String): Opened {
        val text = bytes.decodeToString()
        if ("-----BEGIN" in text) {
            val chain = certificates(bytes)
            val key = PRIVATE_KEY.find(text)?.value
            if (chain.isEmpty() || key == null || "ENCRYPTED" in key) return Opened.NoKey
            return Opened.Ready(
                Identity(chain.joinToString("") { pem("CERTIFICATE", it) }, key + "\n", x509Label(chain.first()).orEmpty()),
            )
        }
        if (bytes.isEmpty() || bytes[0] != 0x30.toByte() || certificates(bytes).isNotEmpty()) return Opened.NoKey
        return when (val read = readPkcs12(bytes, password)) {
            Pkcs12Read.WrongPassword -> Opened.PasswordNeeded
            Pkcs12Read.NoKey -> Opened.NoKey
            is Pkcs12Read.Found -> Opened.Ready(
                Identity(
                    read.chain.joinToString("") { pem("CERTIFICATE", it) },
                    pem("PRIVATE KEY", read.key),
                    x509Label(read.chain.first()).orEmpty(),
                ),
            )
        }
    }

    /**
     * Undo the escaping a CA bundle picks up on its way through JSON or a
     * config file: literal `\n` / `\r\n` / `\t` sequences (possibly
     * double-escaped), `\/` in base64, and one pair of wrapping quotes.
     * Real PEM text passes through unchanged.
     */
    fun unescapeLiteralNewlines(raw: String): String {
        var text = raw.trim().removeSurrounding("\"").trim()
        repeat(3) {
            if ("\\n" !in text && "\\r" !in text && "\\t" !in text) return@repeat
            text = text.replace("\\r\\n", "\n").replace("\\n", "\n")
                .replace("\\r", "\n").replace("\\t", "\t")
        }
        return text.replace("\\/", "/")
    }

    private val CERTIFICATE_BLOCK = Regex(
        "-----BEGIN (?:TRUSTED )?CERTIFICATE-----([\\s\\S]*?)-----END (?:TRUSTED )?CERTIFICATE-----",
        RegexOption.IGNORE_CASE,
    )

    private val STATIC_KEY_BLOCK = Regex(
        "-----BEGIN OpenVPN Static key V1-----([\\s\\S]*?)-----END OpenVPN Static key V1-----",
        RegexOption.IGNORE_CASE,
    )

    /**
     * A CA bundle as sing-box will accept it, or null when nothing in
     * [raw] is a real X.509 certificate. Providers (Windscribe's
     * ovpn_x509 among them) ship the bundle in shapes Go's PEM parser
     * rejects outright ("invalid certificate authority bundle"):
     * literal `\n` escapes instead of newlines, extra text or an
     * OpenVPN static key around the certificate, unwrapped base64, or
     * base64 wrapped at the wrong width. This extracts only the
     * CERTIFICATE blocks (or a bare base64/DER certificate), rewraps
     * the base64 at 64 chars, and validates every certificate through
     * the platform X.509 parser ([x509Der]), re-emitting the canonical
     * DER — so a non-null result is known-good, and callers can skip
     * installing a protocol whose CA came back null instead of
     * installing a profile that can only fail at connect time.
     */
    @OptIn(ExperimentalEncodingApi::class)
    fun normalizeCaPem(raw: String?): String? {
        if (raw.isNullOrBlank()) return null
        val text = unescapeLiteralNewlines(raw)
        val blocks = CERTIFICATE_BLOCK.findAll(text).map { it.groupValues[1] }.toList()
        if (blocks.isNotEmpty()) {
            val valid = blocks.mapNotNull { body -> decodeBase64(base64Lines(body)) }
                .mapNotNull { der -> x509Der(der) }
            return valid.takeIf { it.isNotEmpty() }
                ?.joinToString("") { pem("CERTIFICATE", it) }
        }
        // No PEM armor: bare base64 (whole text, the pure-base64 lines
        // among extra text, or the longest base64 run), wrapped as PEM
        // once it decodes to a certificate the platform accepts.
        val candidates = listOf(
            text.filterNot { it.isWhitespace() },
            base64Lines(text),
            Regex("[A-Za-z0-9+/=_-]{100,}").findAll(text)
                .maxByOrNull { it.value.length }?.value.orEmpty(),
        )
        for (candidate in candidates) {
            val der = decodeBase64(candidate)?.let { x509Der(it) } ?: continue
            return pem("CERTIFICATE", der)
        }
        return null
    }

    /** [normalizeCaPem] for a bundle that arrived as bytes (PEM or raw DER). */
    fun normalizeCaPem(bytes: ByteArray): String? =
        certificatesPem(bytes) ?: normalizeCaPem(bytes.decodeToString())

    /**
     * The OpenVPN static key bundled alongside a CA (Windscribe's
     * ovpn_x509 carries one), as a canonical
     * `-----BEGIN OpenVPN Static key V1-----` block for a `<tls-auth>`
     * section, or null when there is none. Only a full 2048-bit key
     * (512 hex chars) counts; anything shorter is not a static key and
     * would only break the profile it was pasted into.
     */
    fun extractOpenVpnStaticKey(raw: String?): String? {
        if (raw.isNullOrBlank()) return null
        val body = STATIC_KEY_BLOCK.find(unescapeLiteralNewlines(raw))
            ?.groupValues?.get(1) ?: return null
        val hex = body.filter { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }
            .lowercase()
        if (hex.length != 512) return null
        return "-----BEGIN OpenVPN Static key V1-----\n" +
            hex.chunked(32).joinToString("\n") +
            "\n-----END OpenVPN Static key V1-----\n"
    }

    /**
     * Only the lines that are pure base64, joined: drops PEM headers,
     * comments and any other text sharing the bundle, while keeping
     * the certificate body however it was wrapped.
     */
    private fun base64Lines(text: String): String = text.lineSequence()
        .map { it.trim() }
        .filter { line ->
            line.length >= 2 && line.all {
                it in 'A'..'Z' || it in 'a'..'z' || it in '0'..'9' ||
                    it == '+' || it == '/' || it == '=' || it == '-' || it == '_'
            }
        }
        .joinToString("")

    /** Tolerant base64: URL-safe alphabet and missing padding are fixed. */
    @OptIn(ExperimentalEncodingApi::class)
    private fun decodeBase64(raw: String): ByteArray? {
        val compact = raw.filterNot { it.isWhitespace() }
            .replace('-', '+').replace('_', '/').trimEnd('=')
        if (compact.length < 16 || compact.length % 4 == 1) return null
        if (!compact.all {
                it in 'A'..'Z' || it in 'a'..'z' || it in '0'..'9' || it == '+' || it == '/'
            }
        ) return null
        val padded = compact + "=".repeat((4 - compact.length % 4) % 4)
        return runCatching { Base64.Default.decode(padded) }.getOrNull()
    }

    private fun certificateBlocks(bytes: ByteArray): List<ByteArray> =
        Regex("-----BEGIN CERTIFICATE-----[\\s\\S]*?-----END CERTIFICATE-----")
            .findAll(bytes.decodeToString()).map { (it.value + "\n").encodeToByteArray() }.toList()

    @OptIn(ExperimentalEncodingApi::class)
    private fun pem(type: String, der: ByteArray): String =
        "-----BEGIN $type-----\n" +
            Base64.Default.encode(der).chunked(64).joinToString("\n") +
            "\n-----END $type-----\n"
}
