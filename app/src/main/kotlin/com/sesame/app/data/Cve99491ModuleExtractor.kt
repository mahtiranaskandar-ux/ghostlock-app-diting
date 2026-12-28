package com.sesame.app.data

import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Paths
import java.util.zip.DataFormatException
import java.util.zip.Inflater

/**
 * Manager payload access and embedded KernelSU module extraction for the
 * Garnet/Diting KSU handoff.
 *
 * The manager scanner records whatever payload location it discovered: an
 * extracted native file or an `<apk>!/<member>` spec (including renamed
 * `lib/arm64-v8a` entries). Nothing here assumes fixed APK members.
 *
 * KernelSU managers built with RustEmbed + include-flate carry the modules as
 * raw-DEFLATE streams exposed by a LazyLock getter. Extraction follows the
 * verified layout without executing the payload:
 *
 *  1. parse the ELF64 LSB AArch64 image, sections, PT_LOAD segments and
 *     `.rela.dyn` R_AARCH64_RELATIVE relocations;
 *  2. find the exact `<kmi>_kernelsu.ko` 24-byte `(namePtr, nameLen, fnPtr)`
 *     entry in `.data.rel.ro` whose getter lies in `.text`;
 *  3. decode the getter's ADRP/ADD pair to a relocated static, whose
 *     RELATIVE addend is the LazyLock initializer stub in `.text`;
 *  4. decode the stub's ADRP/ADD pair to the compressed stream in `.rodata`
 *     and raw-inflate it with bounded output.
 *
 * Every read is bounds-checked and bounded; malformed shapes fail closed with
 * null. No payload or module hashes are checked here.
 */
object Cve99491ModuleExtractor {
    private const val SEP = "!/"
    private const val MAX_SPEC_CHARS = 1024
    private const val MAX_RELOCATIONS = 100_000L
    private const val MAX_TABLE_BYTES = 4L * 1024 * 1024
    private const val MAX_INSTRUCTIONS = 48

    private const val SHT_RELA = 4L
    private const val SHT_NOBITS = 8L
    private const val PT_LOAD = 1L
    private const val R_AARCH64_RELATIVE = 1027L
    private const val ELF_ET_EXEC = 2
    private const val ELF_ET_DYN = 3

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

    /**
     * Extracts the exact `<kmi>_kernelsu.ko` module embedded in [payload].
     * Returns null when the payload or the requested asset cannot be resolved
     * boundedly and inflated to a valid 64-bit arm64 ELF.
     */
    fun extractModule(
        payload: ByteArray,
        kmi: String,
        maxModuleBytes: Long = Cve99491.MAX_KO_BYTES,
    ): ByteArray? {
        if (maxModuleBytes <= 0 || maxModuleBytes > Int.MAX_VALUE) return null
        if (!Cve99491.isValidKmi(kmi)) return null
        if (!Cve99491.isElfAarch64(payload)) return null
        val image = parseElf(payload) ?: return null
        val targetName = "${kmi}_kernelsu.ko".toByteArray(Charsets.US_ASCII)
        if (targetName.isEmpty()) return null
        val table = image.dataRelRo
        if (table.size < 24L || table.size > MAX_TABLE_BYTES) return null
        var offset = 0L
        while (offset <= table.size - 24L) {
            val entryVa = table.addr + offset
            val namePtr = image.readU64Relocated(entryVa)
            val nameLen = image.readU64Relocated(entryVa + 8L)
            if (nameLen == targetName.size.toLong() && namePtr != null) {
                val fnPtr = image.readU64Relocated(entryVa + 16L)
                if (fnPtr != null && image.inText(fnPtr, 4L) && image.nameMatches(namePtr, targetName)) {
                    val module = extractFromGetter(image, fnPtr, maxModuleBytes)
                    if (module != null) return module
                }
            }
            offset += 8L
        }
        return null
    }

    private fun extractFromGetter(
        image: ElfImage,
        getterVa: Long,
        maxModuleBytes: Long,
    ): ByteArray? {
        for (step in 0 until MAX_INSTRUCTIONS) {
            val pc = getterVa + step.toLong() * 4L
            val pair = decodeAdrpAddPair(image, pc) ?: continue
            /* The getter's ADRP/ADD points at the LazyLock static, which the
             * loader relocates to the initializer stub in .text. */
            val stub = image.relocs[pair] ?: continue
            if (!image.inText(stub, 4L)) continue
            val module = extractFromStub(image, stub, maxModuleBytes)
            if (module != null) return module
        }
        return null
    }

    private fun extractFromStub(
        image: ElfImage,
        stubVa: Long,
        maxModuleBytes: Long,
    ): ByteArray? {
        for (step in 0 until MAX_INSTRUCTIONS) {
            val pc = stubVa + step.toLong() * 4L
            val w = image.readU32Text(pc) ?: break
            val pair = decodeAdrpAddPair(image, pc)
            if (pair != null && image.inRodata(pair)) {
                val offset = image.vaToOffset(pair)
                if (offset != null && offset >= 0L && offset < image.bytes.size.toLong()) {
                    val inflated = inflateRaw(image.bytes, offset.toInt(), maxModuleBytes)
                    if (inflated != null) return inflated
                }
            }
            if (isTerminalBranch(w)) break
        }
        return null
    }

    private fun isTerminalBranch(word: Long): Boolean {
        if ((word and 0xfc000000L) == 0x14000000L) return true // B
        if ((word and 0xfffffc1fL) == 0xd61f0000L) return true // BR
        if ((word and 0xfffffc1fL) == 0xd65f0000L) return true // RET
        return false
    }

    private fun decodeAdrpAddPair(image: ElfImage, pc: Long): Long? {
        if (!image.inText(pc, 8L)) return null
        val w = image.readU32Text(pc) ?: return null
        if ((w and 0x9f000000L) != 0x90000000L) return null // ADRP
        val rd = (w and 31L).toInt()
        val immlo = (w ushr 29) and 3L
        val immhi = (w ushr 5) and 0x7ffffL
        val imm21 = (immhi shl 2) or immlo
        val signed = if ((imm21 and 0x100000L) != 0L) imm21 - 0x200000L else imm21
        val page = (pc and -4096L) + (signed shl 12)
        if (page < 0L) return null
        val w2 = image.readU32Text(pc + 4L) ?: return null
        if ((w2 and 0xff800000L) != 0x91000000L) return null // ADD immediate, X register
        val addRd = (w2 and 31L).toInt()
        val addRn = ((w2 ushr 5) and 31L).toInt()
        if (addRd != rd || addRn != rd) return null
        val shift = ((w2 ushr 22) and 3L).toInt()
        if (shift != 0 && shift != 1) return null
        val imm12 = (w2 ushr 10) and 0xfffL
        val offset = if (shift == 1) imm12 shl 12 else imm12
        if (page > Long.MAX_VALUE - offset) return null
        return page + offset
    }

    private fun inflateRaw(source: ByteArray, offset: Int, maxBytes: Long): ByteArray? {
        if (offset < 0 || offset >= source.size) return null
        val inflater = Inflater(true)
        val out = ByteArrayOutputStream()
        try {
            inflater.setInput(source, offset, source.size - offset)
            val buffer = ByteArray(64 * 1024)
            var stalled = 0
            while (!inflater.finished()) {
                if (inflater.needsDictionary()) return null
                if (inflater.needsInput()) return null
                val n = try {
                    inflater.inflate(buffer)
                } catch (_: DataFormatException) {
                    return null
                }
                if (n > 0) {
                    stalled = 0
                    if (out.size().toLong() + n > maxBytes) return null
                    out.write(buffer, 0, n)
                } else {
                    if (inflater.finished()) break
                    if (inflater.needsDictionary() || inflater.needsInput()) return null
                    stalled++
                    if (stalled > 4) return null
                }
            }
            if (!inflater.finished()) return null
            val bytes = out.toByteArray()
            if (bytes.isEmpty() || bytes.size.toLong() > maxBytes) return null
            if (!Cve99491.isElfAarch64(bytes)) return null
            return bytes
        } finally {
            runCatching { inflater.end() }
            runCatching { out.close() }
        }
    }

    private fun parseElf(bytes: ByteArray): ElfImage? {
        if (!Cve99491.isElfAarch64(bytes)) return null
        if (bytes.size < 64) return null
        val size = bytes.size.toLong()
        val type = u16(bytes, 16)
        if (type != ELF_ET_EXEC && type != ELF_ET_DYN) return null

        val phoff = u64(bytes, 32)
        val shoff = u64(bytes, 40)
        val phentsize = u16(bytes, 54)
        val phnum = u16(bytes, 56)
        val shentsize = u16(bytes, 58)
        val shnum = u16(bytes, 60)
        val shstrndx = u16(bytes, 62)

        if (phentsize < 56 || phnum <= 0 || phnum > 1024) return null
        if (!rangeFits(size, phoff, phnum.toLong() * phentsize)) return null
        val segments = ArrayList<LoadSegment>()
        for (index in 0 until phnum) {
            val base = phoff + index.toLong() * phentsize
            if (u32(bytes, base.toInt()) != PT_LOAD) continue
            val fileOffset = u64(bytes, base.toInt() + 8)
            val vaddr = u64(bytes, base.toInt() + 16)
            val fileSize = u64(bytes, base.toInt() + 32)
            val memSize = u64(bytes, base.toInt() + 40)
            if (fileOffset < 0 || vaddr < 0 || fileSize < 0 || memSize < fileSize) return null
            if (!rangeFits(size, fileOffset, fileSize)) return null
            if (vaddr > Long.MAX_VALUE - memSize) return null
            segments += LoadSegment(fileOffset, vaddr, fileSize, memSize)
        }
        if (segments.isEmpty()) return null

        if (shentsize < 64 || shnum <= 0 || shnum > 4096) return null
        if (!rangeFits(size, shoff, shnum.toLong() * shentsize)) return null
        if (shstrndx >= shnum) return null

        class RawSection(
            val nameOffset: Long,
            val type: Long,
            val addr: Long,
            val offset: Long,
            val size: Long,
            val entsize: Long,
        )

        val raw = ArrayList<RawSection>(shnum)
        for (index in 0 until shnum) {
            val base = shoff + index.toLong() * shentsize
            val s = base.toInt()
            val nameOffset = u32(bytes, s)
            val sectionType = u32(bytes, s + 4)
            val addr = u64(bytes, s + 16)
            val offset = u64(bytes, s + 24)
            val sectionSize = u64(bytes, s + 32)
            val entsize = u64(bytes, s + 56)
            if (nameOffset < 0 || addr < 0 || offset < 0 || sectionSize < 0 || entsize < 0) return null
            if (sectionType != SHT_NOBITS) {
                if (!rangeFits(size, offset, sectionSize)) return null
            }
            raw += RawSection(nameOffset, sectionType, addr, offset, sectionSize, entsize)
        }

        val shstr = raw[shstrndx]
        if (shstr.type == SHT_NOBITS || shstr.size <= 0L || !rangeFits(size, shstr.offset, shstr.size)) {
            return null
        }
        val sections = ArrayList<Section>(shnum)
        for (section in raw) {
            val name = readSectionName(bytes, shstr.offset, shstr.size, section.nameOffset)
                ?: return null
            sections += Section(
                name = name,
                type = section.type,
                addr = section.addr,
                offset = section.offset,
                size = section.size,
                entsize = section.entsize,
            )
        }

        fun section(name: String): Section? = sections.firstOrNull { it.name == name }

        val text = section(".text") ?: return null
        val rodata = section(".rodata") ?: return null
        val dataRelRo = section(".data.rel.ro") ?: return null
        val relaDyn = section(".rela.dyn") ?: return null

        fun validUsed(section: Section, nonEmpty: Boolean): Boolean {
            if (section.type == SHT_NOBITS) return false
            if (nonEmpty && section.size <= 0L) return false
            if (section.addr < 0L || section.size < 0L) return false
            if (section.addr > Long.MAX_VALUE - section.size) return false
            return rangeFits(size, section.offset, section.size)
        }

        if (!validUsed(text, true) || !validUsed(rodata, true) ||
            !validUsed(dataRelRo, true) || !validUsed(relaDyn, true)
        ) {
            return null
        }
        if (relaDyn.type != SHT_RELA || relaDyn.entsize != 24L || relaDyn.size % 24L != 0L) {
            return null
        }
        if (dataRelRo.size < 24L || dataRelRo.size > MAX_TABLE_BYTES) return null
        val relocCount = relaDyn.size / 24L
        if (relocCount <= 0L || relocCount > MAX_RELOCATIONS) return null

        val relocs = HashMap<Long, Long>()
        for (index in 0 until relocCount.toInt()) {
            val off = (relaDyn.offset + index.toLong() * 24L).toInt()
            val target = u64(bytes, off)
            val info = u64(bytes, off + 8)
            val addend = u64(bytes, off + 16)
            if (target < 0L || info < 0L || addend < 0L) return null
            if ((info and 0xffffffffL) != R_AARCH64_RELATIVE) continue
            var inLoad = false
            for (segment in segments) {
                if (target >= segment.vaddr && target - segment.vaddr < segment.memSize) {
                    inLoad = true
                    break
                }
            }
            if (!inLoad) return null
            relocs[target] = addend
        }

        return ElfImage(bytes, segments, text, rodata, dataRelRo, relocs)
    }

    private fun readSectionName(
        bytes: ByteArray,
        strtabOffset: Long,
        strtabSize: Long,
        nameOffset: Long,
    ): String? {
        if (nameOffset < 0L || nameOffset >= strtabSize) return null
        val start = strtabOffset + nameOffset
        val end = strtabOffset + strtabSize
        if (start < 0L || end > bytes.size.toLong()) return null
        var index = start
        val out = ByteArrayOutputStream()
        while (index < end) {
            val value = bytes[index.toInt()].toInt() and 0xff
            if (value == 0) return out.toString("UTF-8")
            out.write(value)
            if (out.size() > 256) return null
            index++
        }
        return null
    }

    private class LoadSegment(
        val offset: Long,
        val vaddr: Long,
        val fileSize: Long,
        val memSize: Long,
    )

    private class Section(
        val name: String,
        val type: Long,
        val addr: Long,
        val offset: Long,
        val size: Long,
        val entsize: Long,
    )

    private class ElfImage(
        val bytes: ByteArray,
        val segments: List<LoadSegment>,
        val text: Section,
        val rodata: Section,
        val dataRelRo: Section,
        val relocs: Map<Long, Long>,
    ) {
        val textEnd: Long = text.addr + text.size
        val rodataEnd: Long = rodata.addr + rodata.size

        fun inText(va: Long, length: Long): Boolean {
            if (va < text.addr || length <= 0L) return false
            if (va > textEnd - length) return false
            return true
        }

        fun inRodata(va: Long): Boolean =
            va >= rodata.addr && va < rodataEnd

        fun vaToOffset(va: Long): Long? {
            if (va < 0L) return null
            for (segment in segments) {
                if (va < segment.vaddr) continue
                val delta = va - segment.vaddr
                if (delta >= segment.fileSize) continue
                val offset = segment.offset + delta
                if (offset < 0L || offset >= bytes.size.toLong()) continue
                return offset
            }
            return null
        }

        fun readU64Relocated(va: Long): Long? {
            if (va < 0L) return null
            relocs[va]?.let { return it }
            val offset = vaToOffset(va) ?: return null
            if (!rangeFits(bytes.size.toLong(), offset, 8L)) return null
            val value = u64(bytes, offset.toInt())
            return if (value < 0L) null else value
        }

        fun readU32Text(va: Long): Long? {
            if (!inText(va, 4L)) return null
            val offset = vaToOffset(va) ?: return null
            if (!rangeFits(bytes.size.toLong(), offset, 4L)) return null
            return u32(bytes, offset.toInt())
        }

        fun nameMatches(namePtr: Long, expected: ByteArray): Boolean {
            if (namePtr < 0L) return false
            val offset = vaToOffset(namePtr) ?: return false
            if (!rangeFits(bytes.size.toLong(), offset, expected.size.toLong())) return false
            val start = offset.toInt()
            for (index in expected.indices) {
                if (bytes[start + index] != expected[index]) return false
            }
            return true
        }
    }

    private fun rangeFits(size: Long, offset: Long, length: Long): Boolean {
        if (size < 0L || offset < 0L || length < 0L) return false
        if (offset > size) return false
        return length <= size - offset
    }

    private fun u16(bytes: ByteArray, offset: Int): Int {
        if (offset < 0 || offset + 2 > bytes.size) return -1
        return (bytes[offset].toInt() and 0xff) or
            ((bytes[offset + 1].toInt() and 0xff) shl 8)
    }

    private fun u32(bytes: ByteArray, offset: Int): Long {
        if (offset < 0 || offset + 4 > bytes.size) return -1L
        var value = 0L
        for (index in 0 until 4) {
            value = value or ((bytes[offset + index].toLong() and 0xffL) shl (8 * index))
        }
        return value
    }

    private fun u64(bytes: ByteArray, offset: Int): Long {
        if (offset < 0 || offset + 8 > bytes.size) return -1L
        var value = 0L
        for (index in 0 until 8) {
            value = value or ((bytes[offset + index].toLong() and 0xffL) shl (8 * index))
        }
        return value
    }
}
