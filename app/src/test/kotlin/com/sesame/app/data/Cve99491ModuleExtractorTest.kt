package com.sesame.app.data

import com.sesame.app.domain.model.Cve99491PreflightFailure
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.File
import java.util.zip.Deflater
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

/**
 * Host coverage for the Sesame-aligned manager payload path: discovered
 * file/APK-member specs, strict KMI selection and the bounded RustEmbed /
 * include-flate module extractor. The synthetic ELF uses the same section,
 * RELATIVE-relocation, ADRP/ADD and raw-DEFLATE layout as real managers; no
 * manager payload is bundled in the repository.
 */
class Cve99491ModuleExtractorTest {
    private val kmi = "android12-5.10"

    @Test
    fun `extracts matching embedded module through getter and LazyLock stub`() {
        val fixture = buildPayloadFixture(kmi)

        val extracted = Cve99491ModuleExtractor.extractModule(fixture.payload, kmi)

        assertNotNull(extracted)
        val bytes = extracted!!
        assertArrayEquals(fixture.module, bytes)
        assertTrue(Cve99491.isElfAarch64(bytes))
    }

    @Test
    fun `wrong KMI and corrupted stream fail closed`() {
        val fixture = buildPayloadFixture(kmi)
        assertNull(Cve99491ModuleExtractor.extractModule(fixture.payload, "android13-6.6"))

        val corrupted = fixture.payload.copyOf()
        for (index in 0 until fixture.compressedSize) {
            corrupted[COMPRESSED_OFFSET + index] = 0
        }
        assertNull(Cve99491ModuleExtractor.extractModule(corrupted, kmi))
    }

    @Test
    fun `payload specs accept discovered files and renamed APK libs but reject unsafe paths`() {
        assertTrue(Cve99491ModuleExtractor.isValidPayloadSpec("/data/app/manager/lib/arm64/libksud.so"))
        assertTrue(
            Cve99491ModuleExtractor.isValidPayloadSpec(
                "/data/app/~~x/base.apk!/lib/arm64-v8a/libksud-renamed.so",
            ),
        )
        assertFalse(Cve99491ModuleExtractor.isValidPayloadSpec("relative/libksud.so"))
        assertFalse(Cve99491ModuleExtractor.isValidPayloadSpec("/data/app/base.apk!/../libksud.so"))
        assertFalse(Cve99491ModuleExtractor.isValidPayloadSpec("/data/app/base.apk!/lib/ksud.so/"))
        assertFalse(Cve99491ModuleExtractor.isValidPayloadSpec("/data/app/../base.apk!/lib/ksud.so"))
    }

    @Test
    fun `handoff resolver uses discovered payload spec and strict KMI`() {
        val fixture = buildPayloadFixture(kmi)
        val file = File.createTempFile("cve99491-payload-", ".so")
        try {
            file.writeBytes(fixture.payload)
            val candidate = ManagerScanner.Candidate(
                packageName = "com.example.manager",
                label = "Manager",
                path = file.absolutePath,
                builtin = true,
                lateLoadToken = true,
                allowShellToken = true,
                kmis = listOf(kmi),
            )
            val scan = ManagerScanner.ScanResult(
                candidates = listOf(candidate),
                visibility = ManagerScanner.VisibilityAudit(
                    permissionDefined = false,
                    permissionPackage = null,
                    permissionGranted = false,
                    enumerationCount = 1,
                    userAppCount = 1,
                    canaryCount = 0,
                    canary = emptyList(),
                    declaredSeen = listOf("com.example.manager"),
                    probedInstalled = listOf("com.example.manager"),
                ),
            )
            val result = Cve99491Handoff.resolve(
                scan,
                ManagerScanner.CurrentKmi(kmi, "uname", null),
                Cve99491.RELEASE,
                null,
            )
            assertTrue(result is Cve99491Handoff.Result.Ready)
            val ready = result as Cve99491Handoff.Result.Ready
            assertEquals(file.absolutePath, ready.plan.ksudSpec)
            assertEquals(kmi, ready.plan.kmi)

            val wrong = Cve99491Handoff.resolve(
                scan,
                ManagerScanner.CurrentKmi("android13-6.5", "uname", null),
                Cve99491.RELEASE,
                null,
            )
            assertTrue(wrong is Cve99491Handoff.Result.Blocked)
            assertEquals(
                Cve99491PreflightFailure.KSU_MANAGER_UNAVAILABLE,
                (wrong as Cve99491Handoff.Result.Blocked).failure,
            )
        } finally {
            file.delete()
        }
    }

    @Test
    fun `handoff resolver reads a discovered renamed APK member payload`() {
        val fixture = buildPayloadFixture(kmi)
        val member = "lib/arm64-v8a/libksud-renamed.so"
        val apk = File.createTempFile("cve99491-manager-", ".apk")
        try {
            ZipOutputStream(apk.outputStream()).use { zip ->
                zip.putNextEntry(ZipEntry(member))
                zip.write(fixture.payload)
                zip.closeEntry()
            }
            val spec = KsudPayload.memberSpec(apk.absolutePath, member)
            val payload = Cve99491ModuleExtractor.readPayload(spec, Cve99491.MAX_LIBKSUD_BYTES)
            assertArrayEquals(fixture.payload, payload)
            assertArrayEquals(
                fixture.module,
                Cve99491ModuleExtractor.extractModule(payload!!, kmi, Cve99491.MAX_KO_BYTES),
            )
            val candidate = ManagerScanner.Candidate(
                packageName = "com.example.manager",
                label = "Manager",
                path = spec,
                builtin = true,
                lateLoadToken = true,
                allowShellToken = true,
                kmis = listOf(kmi),
            )
            val result = Cve99491Handoff.resolve(
                ManagerScanner.ScanResult(
                    candidates = listOf(candidate),
                    visibility = ManagerScanner.VisibilityAudit(
                        permissionDefined = false,
                        permissionPackage = null,
                        permissionGranted = false,
                        enumerationCount = 1,
                        userAppCount = 1,
                        canaryCount = 0,
                        canary = emptyList(),
                        declaredSeen = listOf("com.example.manager"),
                        probedInstalled = listOf("com.example.manager"),
                    ),
                ),
                ManagerScanner.CurrentKmi(kmi, "uname", null),
                Cve99491.RELEASE,
                null,
            )
            assertTrue(result is Cve99491Handoff.Result.Ready)
            assertEquals(spec, (result as Cve99491Handoff.Result.Ready).plan.ksudSpec)
        } finally {
            apk.delete()
        }
    }

    private data class Fixture(
        val payload: ByteArray,
        val module: ByteArray,
        val compressedSize: Int,
    )

    private fun buildPayloadFixture(kmi: String): Fixture {
        val module = ByteArray(64).also { bytes ->
            bytes[0] = 0x7f
            bytes[1] = 'E'.code.toByte()
            bytes[2] = 'L'.code.toByte()
            bytes[3] = 'F'.code.toByte()
            bytes[4] = 2
            bytes[5] = 1
            bytes[6] = 1
            put16(bytes, 16, 1) // ET_REL
            put16(bytes, 18, 183) // EM_AARCH64
            put32(bytes, 20, 1)
            put16(bytes, 52, 64)
        }
        val compressed = rawDeflate(module)

        val file = ByteArray(0x1000)
        // ELF header.
        file[0] = 0x7f
        file[1] = 'E'.code.toByte()
        file[2] = 'L'.code.toByte()
        file[3] = 'F'.code.toByte()
        file[4] = 2
        file[5] = 1
        file[6] = 1
        put16(file, 16, 3) // ET_DYN
        put16(file, 18, 183) // EM_AARCH64
        put32(file, 20, 1)
        put64(file, 32, PHDR_OFFSET.toLong())
        put64(file, 40, SECTION_HEADER_OFFSET.toLong())
        put16(file, 52, 64)
        put16(file, 54, 56)
        put16(file, 56, 1)
        put16(file, 58, 64)
        put16(file, 60, 6)
        put16(file, 62, 5)

        // One PT_LOAD covering the identity-mapped image.
        put32(file, PHDR_OFFSET, 1)
        put32(file, PHDR_OFFSET + 4, 5)
        put64(file, PHDR_OFFSET + 8, 0)
        put64(file, PHDR_OFFSET + 16, 0)
        put64(file, PHDR_OFFSET + 24, 0)
        put64(file, PHDR_OFFSET + 32, file.size.toLong())
        put64(file, PHDR_OFFSET + 40, file.size.toLong())
        put64(file, PHDR_OFFSET + 48, 0x1000)

        // .rodata: exact asset name and the raw-DEFLATE stream.
        val name = "${kmi}_kernelsu.ko".toByteArray(Charsets.US_ASCII)
        name.copyInto(file, NAME_OFFSET)
        compressed.copyInto(file, COMPRESSED_OFFSET)

        // .text: getter at 0x100 -> LazyLock static 0x620; stub at 0x120 ->
        // compressed stream in .rodata.
        put32(file, TEXT_OFFSET, encodeAdrp(0, TEXT_OFFSET.toLong(), 0x620))
        put32(file, TEXT_OFFSET + 4, encodeAddImm(0, 0, 0x620))
        put32(file, TEXT_OFFSET + 8, 0xd65f03c0.toInt()) // ret
        put32(file, TEXT_OFFSET + 0x20, encodeAdrp(9, (TEXT_OFFSET + 0x20).toLong(), COMPRESSED_OFFSET.toLong()))
        put32(file, TEXT_OFFSET + 0x24, encodeAddImm(9, 9, COMPRESSED_OFFSET))
        put32(file, TEXT_OFFSET + 0x28, 0xd65f03c0.toInt()) // ret

        // .rela.dyn: table entry fields and the LazyLock static pointer.
        val rela = mutableListOf<Triple<Long, Long, Long>>()
        rela += Triple(DATA_REL_RO_OFFSET.toLong(), 1027L, NAME_OFFSET.toLong())
        rela += Triple(DATA_REL_RO_OFFSET + 8L, 1027L, name.size.toLong())
        rela += Triple(DATA_REL_RO_OFFSET + 16L, 1027L, TEXT_OFFSET.toLong())
        rela += Triple(LAZY_STATIC_OFFSET.toLong(), 1027L, (TEXT_OFFSET + 0x20).toLong())
        for ((index, entry) in rela.withIndex()) {
            val offset = RELA_OFFSET + index * 24
            put64(file, offset, entry.first)
            put64(file, offset + 8, entry.second)
            put64(file, offset + 16, entry.third)
        }

        // Section name table.
        val shstr = ByteArrayOutputStream()
        shstr.write(0)
        fun addName(value: String): Int {
            val at = shstr.size()
            shstr.write(value.toByteArray(Charsets.US_ASCII))
            shstr.write(0)
            return at
        }
        val textName = addName(".text")
        val rodataName = addName(".rodata")
        val dataName = addName(".data.rel.ro")
        val relaName = addName(".rela.dyn")
        val shstrName = addName(".shstrtab")
        val shstrBytes = shstr.toByteArray()
        shstrBytes.copyInto(file, SHSTR_OFFSET)

        fun shdr(
            index: Int,
            nameOffset: Int,
            type: Int,
            flags: Long,
            addr: Long,
            offset: Long,
            size: Long,
            align: Long,
            entsize: Long,
        ) {
            val base = SECTION_HEADER_OFFSET + index * 64
            put32(file, base, nameOffset)
            put32(file, base + 4, type)
            put64(file, base + 8, flags)
            put64(file, base + 16, addr)
            put64(file, base + 24, offset)
            put64(file, base + 32, size)
            put64(file, base + 48, align)
            put64(file, base + 56, entsize)
        }
        shdr(1, textName, 1, 6, TEXT_OFFSET.toLong(), TEXT_OFFSET.toLong(), TEXT_SIZE.toLong(), 4, 0)
        shdr(2, rodataName, 1, 2, RODATA_OFFSET.toLong(), RODATA_OFFSET.toLong(), RODATA_SIZE.toLong(), 16, 0)
        shdr(3, dataName, 1, 3, DATA_REL_RO_OFFSET.toLong(), DATA_REL_RO_OFFSET.toLong(), DATA_SIZE.toLong(), 8, 0)
        shdr(4, relaName, 4, 2, RELA_OFFSET.toLong(), RELA_OFFSET.toLong(), (rela.size * 24).toLong(), 8, 24)
        shdr(5, shstrName, 3, 0, 0, SHSTR_OFFSET.toLong(), shstrBytes.size.toLong(), 1, 0)

        return Fixture(file, module, compressed.size)
    }

    private fun rawDeflate(input: ByteArray): ByteArray {
        val deflater = Deflater(Deflater.DEFAULT_COMPRESSION, true)
        return try {
            deflater.setInput(input)
            deflater.finish()
            val out = ByteArrayOutputStream()
            val buffer = ByteArray(1024)
            while (!deflater.finished()) {
                val count = deflater.deflate(buffer)
                if (count > 0) out.write(buffer, 0, count)
            }
            out.toByteArray()
        } finally {
            deflater.end()
        }
    }

    private fun encodeAdrp(rd: Int, pc: Long, target: Long): Int {
        val deltaPages = ((target and -4096L) - (pc and -4096L)) shr 12
        val immlo = (deltaPages and 3L).toInt()
        val immhi = ((deltaPages shr 2) and 0x7ffffL).toInt()
        return 0x90000000L.toInt() or (immlo shl 29) or (immhi shl 5) or rd
    }

    private fun encodeAddImm(rd: Int, rn: Int, imm12: Int): Int =
        0x91000000L.toInt() or (imm12 shl 10) or (rn shl 5) or rd

    private fun put16(target: ByteArray, offset: Int, value: Int) {
        target[offset] = (value and 0xff).toByte()
        target[offset + 1] = ((value ushr 8) and 0xff).toByte()
    }

    private fun put32(target: ByteArray, offset: Int, value: Int) {
        for (index in 0 until 4) {
            target[offset + index] = ((value ushr (8 * index)) and 0xff).toByte()
        }
    }

    private fun put64(target: ByteArray, offset: Int, value: Long) {
        for (index in 0 until 8) {
            target[offset + index] = ((value ushr (8 * index)) and 0xff).toByte()
        }
    }

    companion object {
        private const val PHDR_OFFSET = 0x40
        private const val TEXT_OFFSET = 0x100
        private const val TEXT_SIZE = 0x100
        private const val RODATA_OFFSET = 0x200
        private const val RODATA_SIZE = 0x400
        private const val NAME_OFFSET = 0x200
        private const val COMPRESSED_OFFSET = 0x240
        private const val DATA_REL_RO_OFFSET = 0x600
        private const val LAZY_STATIC_OFFSET = 0x620
        private const val DATA_SIZE = 0x40
        private const val RELA_OFFSET = 0x700
        private const val SHSTR_OFFSET = 0x800
        private const val SECTION_HEADER_OFFSET = 0x900
    }
}
