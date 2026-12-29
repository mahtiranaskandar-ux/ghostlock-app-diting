package com.sesame.app.data

import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Paths

/**
 * Manager payload access for the Garnet/Diting KSU handoff.
 *
 * The manager scanner records whatever payload location it discovered: an
 * extracted native file or an `<apk>!/<member>` spec (including renamed
 * `lib/arm64-v8a` entries). Nothing here assumes fixed APK members.
 *
 * The handoff does not extract the embedded module itself: the discovered
 * `ksud` payload is staged verbatim into the private run directory and run as
 * `ksud late-load --kmi ... --allow-shell`, letting the manager extract and
 * load its own embedded `<kmi>_kernelsu.ko`. This object is kept as the single
 * validation/read boundary for that discovered payload (safe spec, regular
 * backing file or zip stream, bounded size, arm64 ELF checked by callers).
 */
object Cve99491ModuleExtractor {
    private const val SEP = "!/"
    private const val MAX_SPEC_CHARS = 1024

    /**
     * True for a well-formed absolute payload location: a regular file path or
     * `<absolute apk>!/<member>` whose member is a safe relative zip path.
     */
    fun isValidPayloadSpec(spec: String?): Boolean {
        if (spec == null || spec.isEmpty() || spec.length > MAX_SPEC_CHARS) return false
        if (!spec.startsWith("/") || spec.contains('\u0000')) return false
        if (spec.any { it.code < 0x20 || it.code == 0x7f }) return false
        val at = spec.indexOf(SEP)
        val base: String
        val member: String?
        if (at >= 0) {
            base = spec.substring(0, at)
            member = spec.substring(at + SEP.length)
            if (member.isEmpty() || member.contains(SEP)) return false
            if (member.startsWith("/") || member.endsWith("/") || member.contains("..")) {
                return false
            }
            if (member != member.trim()) return false
        } else {
            base = spec
            member = null
        }
        if (!base.startsWith("/") || base.contains("..")) return false
        return member == null || isValidApkMember(member)
    }

    private fun isValidApkMember(member: String): Boolean =
        member.isNotEmpty() && !member.startsWith("/") && !member.endsWith("/") &&
            !member.contains("..") && !member.contains('\u0000') &&
            member == member.trim()

    /**
     * Reads the discovered payload at [spec] through [KsudPayload] into memory,
     * bounded to [maxBytes]. The backing path must be a regular file (symlinks
     * rejected); APK members are read through their zip stream.
     */
    fun readPayload(
        spec: String,
        maxBytes: Long = Cve99491.MAX_LIBKSUD_BYTES,
    ): ByteArray? {
        if (maxBytes <= 0 || maxBytes > Int.MAX_VALUE || !isValidPayloadSpec(spec)) return null
        val at = spec.indexOf(SEP)
        val base = if (at >= 0) spec.substring(0, at) else spec
        val basePath = runCatching { Paths.get(base) }.getOrNull() ?: return null
        val regular = runCatching {
            Files.isRegularFile(basePath, LinkOption.NOFOLLOW_LINKS)
        }.getOrDefault(false)
        if (!regular) return null
        if (at < 0) {
            val length = runCatching { Files.size(basePath) }.getOrDefault(-1L)
            if (length <= 0L || length > maxBytes) return null
        }
        val bytes = runCatching {
            KsudPayload.open(spec)?.use { input -> readBounded(input, maxBytes) }
        }.getOrNull() ?: return null
        if (bytes.isEmpty() || bytes.size.toLong() > maxBytes) return null
        return bytes
    }

    private fun readBounded(input: InputStream, maxBytes: Long): ByteArray? {
        val out = ByteArrayOutputStream()
        val buffer = ByteArray(64 * 1024)
        var total = 0L
        while (true) {
            val read = input.read(buffer)
            if (read < 0) break
            if (read == 0) continue
            total += read
            if (total > maxBytes) return null
            out.write(buffer, 0, read)
        }
        return out.toByteArray()
    }
}
