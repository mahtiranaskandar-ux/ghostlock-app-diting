package com.sesame.app.data

import com.sesame.app.domain.model.Cve99491PreflightFailure
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

/**
 * Host coverage for the Sesame-aligned manager payload path: discovered
 * file/APK-member specs, bounded reads, strict KMI selection and the arm64
 * ELF payload contract. No manager payload is bundled in the repository; the
 * fixture is only a minimal arm64 ELF header because the app stages the
 * discovered `ksud` verbatim and lets `late-load` extract its own module.
 */
class Cve99491ModuleExtractorTest {
    private val kmi = "android12-5.10"

    @Test
    fun `payload reads discovered native file bounded and validated`() {
        val bytes = minimalArm64Elf()
        val file = File.createTempFile("cve99491-payload-", ".so")
        try {
            file.writeBytes(bytes)
            assertArrayEquals(
                bytes,
                Cve99491ModuleExtractor.readPayload(file.absolutePath, Cve99491.MAX_LIBKSUD_BYTES),
            )
            assertNull(Cve99491ModuleExtractor.readPayload(file.absolutePath, (bytes.size - 1).toLong()))
            assertNull(
                Cve99491ModuleExtractor.readPayload(
                    File(file.parentFile, "missing-${file.name}").absolutePath,
                    Cve99491.MAX_LIBKSUD_BYTES,
                ),
            )
        } finally {
            file.delete()
        }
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
        val file = File.createTempFile("cve99491-payload-", ".so")
        try {
            file.writeBytes(minimalArm64Elf())
            val scan = scanFor(file.absolutePath)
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
            assertEquals("com.example.manager", ready.plan.packageName)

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
    fun `handoff resolver rejects unreadable or non-ELF discovered payloads`() {
        val file = File.createTempFile("cve99491-payload-", ".so")
        try {
            file.writeBytes(ByteArray(128) { 0x41 })
            val rejected = Cve99491Handoff.resolve(
                scanFor(file.absolutePath),
                ManagerScanner.CurrentKmi(kmi, "uname", null),
                Cve99491.RELEASE,
                null,
            )
            assertTrue(rejected is Cve99491Handoff.Result.Blocked)
            val rejectedBlocked = rejected as Cve99491Handoff.Result.Blocked
            assertEquals(
                Cve99491PreflightFailure.KSU_PAYLOAD_MISSING,
                rejectedBlocked.failure,
            )
            assertTrue(
                rejectedBlocked.reasons.any { it.contains("not a 64-bit arm64 ELF") },
            )

            val unreadable = Cve99491Handoff.resolve(
                scanFor(File(file.parentFile, "absent-${file.name}").absolutePath),
                ManagerScanner.CurrentKmi(kmi, "uname", null),
                Cve99491.RELEASE,
                null,
            )
            assertTrue(unreadable is Cve99491Handoff.Result.Blocked)
            val unreadableBlocked = unreadable as Cve99491Handoff.Result.Blocked
            assertEquals(
                Cve99491PreflightFailure.KSU_PAYLOAD_MISSING,
                unreadableBlocked.failure,
            )
            assertTrue(
                unreadableBlocked.reasons.any { it.contains("unreadable or oversized") },
            )
        } finally {
            file.delete()
        }
    }

    @Test
    fun `handoff resolver reads a discovered renamed APK member payload`() {
        val bytes = minimalArm64Elf()
        val member = "lib/arm64-v8a/libksud-renamed.so"
        val apk = File.createTempFile("cve99491-manager-", ".apk")
        try {
            ZipOutputStream(apk.outputStream()).use { zip ->
                zip.putNextEntry(ZipEntry(member))
                zip.write(bytes)
                zip.closeEntry()
            }
            val spec = KsudPayload.memberSpec(apk.absolutePath, member)
            val payload = Cve99491ModuleExtractor.readPayload(spec, Cve99491.MAX_LIBKSUD_BYTES)
            assertArrayEquals(bytes, payload)
            val result = Cve99491Handoff.resolve(
                scanFor(spec),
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

    @Test
    fun `payload read rejects symlinked backing file`() {
        val target = File.createTempFile("cve99491-target-", ".so")
        val dir = Files.createTempDirectory("cve99491-link-").toFile()
        val link = File(dir, "libksud.so")
        try {
            target.writeBytes(minimalArm64Elf())
            assertNotNull(Files.createSymbolicLink(link.toPath(), target.toPath()))
            assertNull(Cve99491ModuleExtractor.readPayload(link.absolutePath, Cve99491.MAX_LIBKSUD_BYTES))
        } finally {
            link.delete()
            dir.delete()
            target.delete()
        }
    }

    private fun scanFor(payloadPath: String): ManagerScanner.ScanResult {
        val candidate = ManagerScanner.Candidate(
            packageName = "com.example.manager",
            label = "Manager",
            path = payloadPath,
            builtin = true,
            lateLoadToken = true,
            allowShellToken = true,
            kmis = listOf(kmi),
        )
        return ManagerScanner.ScanResult(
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
    }

    private fun minimalArm64Elf(): ByteArray = ByteArray(64).also { bytes ->
        bytes[0] = 0x7f
        bytes[1] = 'E'.code.toByte()
        bytes[2] = 'L'.code.toByte()
        bytes[3] = 'F'.code.toByte()
        bytes[4] = 2 // ELFCLASS64
        bytes[5] = 1 // ELFDATA2LSB
        bytes[6] = 1
        put16(bytes, 16, 3) // ET_DYN
        put16(bytes, 18, 183) // EM_AARCH64
        put32(bytes, 20, 1)
        put16(bytes, 52, 64)
    }

    private fun put16(target: ByteArray, offset: Int, value: Int) {
        target[offset] = (value and 0xff).toByte()
        target[offset + 1] = ((value ushr 8) and 0xff).toByte()
    }

    private fun put32(target: ByteArray, offset: Int, value: Int) {
        for (index in 0 until 4) {
            target[offset + index] = ((value ushr (8 * index)) and 0xff).toByte()
        }
    }
}
