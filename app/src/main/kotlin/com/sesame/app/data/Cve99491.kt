package com.sesame.app.data

import com.sesame.app.domain.model.Cve99491Variant
import com.sesame.app.domain.model.ProfileConfig
import java.util.zip.ZipEntry
import java.util.zip.ZipFile

/**
 * Fixed facts and gates for the Garnet/Diting CVE-2026-99491 engine.
 *
 * The engine addresses are compiled into the Garnet/Diting binaries; this object only
 * holds the exact release gate, the two route names, the fixed argv contract
 * and the one bundled release asset (the kernel symbol table). No device name
 * (including `diting` or `garnet`) participates in any decision.
 */
object Cve99491 {
    const val RELEASE = "5.10.246-android12-9-00021-gc9ff65e4f0d7-ab15866348"

    const val ROUTE_ROOTSERVER = "cve99491"
    const val ROUTE_KSU_HANDOFF = "cve99491_ksu"

    const val ASSET_DIR = "cve99491"
    const val SYMS_ASSET = "cve99491/ko-syms-5.10.246-garnet-diting.txt"
    const val SYMS_FILE_NAME = "ko-syms-5.10.246-garnet-diting.txt"

    const val RUN_PREFIX = "/data/local/tmp/ghostlock-cve99491-"
    const val MAX_RUN_DIR_NAME = 96
    const val MAX_COMMAND_BYTES = 511
    const val MAX_OUTPUT_BYTES = 64 * 1024
    const val MAX_PROOF_BYTES = 2048
    const val MAX_SYMS_BYTES = 256 * 1024
    const val MAX_LIBKSUD_BYTES = 32L * 1024 * 1024
    const val MAX_KO_BYTES = 8L * 1024 * 1024

    const val RUN_MARKER = ".cve99491-run"
    const val BIN_ROOTSERVER = "libcve99491.so"
    const val BIN_KSU = "libcve99491_ksu.so"

    /** Every mutable runtime file lives directly in the private 0711 run dir. */
    const val FILE_CMD = "cmd"
    const val FILE_CMD_OUT = "cmd.out"
    const val FILE_CMD_STATUS = "cmd.status"
    const val FILE_SRV_LOG = "srv.log"
    const val FILE_CHILD_OUT = "child.out"
    const val FILE_EXEC_OUT = "exec.out"
    const val FILE_SH_OUT = "sh.out"
    const val FILE_KSU_OUT = "ksu.out"
    const val FILE_KSU_CFG = "ksu.cfg"
    const val FILE_GO_FLAG = "go.flag"
    const val FILE_PARENT_LOG = "parent.log"
    const val FILE_LIBKSUD = "libksud.so"
    const val FILE_KO = "kernelsu.ko"
    const val FILE_PATCHED_KO = "ksu-patched.ko"
    const val FILE_SYMS = SYMS_FILE_NAME

    /** Mode values (octal spelling kept next to the decimal Android API uses). */
    const val MODE_DIR = 0x1c9       // 0711
    const val MODE_CHANNEL = 0x1b6   // 0666
    const val MODE_INPUT = 0x1a4     // 0644
    const val MODE_BINARY = 0x1ed    // 0755
    const val MODE_LOG = 0x180       // 0600

    /** The rootserver TTL compiled into exp.c; the service folds this in its stop bound. */
    const val ROOTSERVER_TTL_SECONDS = 300

    val channelFiles = listOf(FILE_CMD, FILE_CMD_OUT, FILE_CMD_STATUS)
    val proofFiles = listOf(FILE_CHILD_OUT, FILE_EXEC_OUT, FILE_SH_OUT, FILE_KSU_OUT)
    val ksuInputFiles = listOf(FILE_SYMS, FILE_LIBKSUD, FILE_KO)

    private val SUFFIX = Regex("[A-Za-z0-9_-]+")
    private val SAFE_NAME = Regex("[A-Za-z0-9._-]+")
    private val ELF_MAGIC = byteArrayOf(0x7f, 'E'.code.toByte(), 'L'.code.toByte(), 'F'.code.toByte())

    fun releaseMatches(release: String?): Boolean = release == RELEASE

    fun routeFor(variant: Cve99491Variant): String = when (variant) {
        Cve99491Variant.ROOTSERVER -> ROUTE_ROOTSERVER
        Cve99491Variant.KSU_HANDOFF -> ROUTE_KSU_HANDOFF
    }

    fun variantForRoute(route: String?): Cve99491Variant? = Cve99491Variant.ofRoute(route)

    fun assetDeclared(config: ProfileConfig?, variant: Cve99491Variant): Boolean {
        if (config == null || !config.hasProfile) return false
        if (!releaseMatches(config.release)) return false
        return when (variant) {
            Cve99491Variant.ROOTSERVER -> config.cve99491RootserverAvailable
            Cve99491Variant.KSU_HANDOFF -> config.cve99491KsuHandoffAvailable
        }
    }

    fun gated(config: ProfileConfig?, deviceRelease: String, variant: Cve99491Variant): Boolean =
        releaseMatches(deviceRelease) && assetDeclared(config, variant)

    fun isValidRunDirName(name: String): Boolean =
        name.startsWith("ghostlock-cve99491-") &&
            name.length <= MAX_RUN_DIR_NAME &&
            SUFFIX.matches(name.removePrefix("ghostlock-cve99491-"))

    fun isValidRunDirPath(path: String?): Boolean {
        if (path == null || !path.startsWith(RUN_PREFIX)) return false
        val suffix = path.removePrefix(RUN_PREFIX)
        return suffix.isNotEmpty() && path.length - RUN_PREFIX.length <= MAX_RUN_DIR_NAME &&
            SUFFIX.matches(suffix) && !path.contains("/../")
    }

    fun isValidFileName(name: String): Boolean =
        name.isNotEmpty() && name.length <= 128 && name != "." && name != ".." &&
            !name.contains("..") && SAFE_NAME.matches(name)

    fun isValidCommand(command: String): Boolean {
        if (command.isEmpty() || command.length > MAX_COMMAND_BYTES) return false
        val encoded = command.toByteArray(Charsets.UTF_8)
        if (encoded.size + 1 > MAX_COMMAND_BYTES) return false
        return command.none { ch ->
            val c = ch.code
            c < 0x20 && ch != '\t' || c == 0x7f
        }
    }

    /** The argv the service executes directly. No shell is ever involved. */
    fun fixedArgv(variant: Cve99491Variant, runDir: String): List<String> {
        val base = mutableListOf(
            "--spread", "16384", "1200",
            "--cpu", "0-7",
            "--patch-delay", "30",
            "--avc-mode", "newest",
            "--avc-rounds", "4",
            "--avc-tries", "0",
            "--ksud-mode", "finit_module",
        )
        if (variant == Cve99491Variant.KSU_HANDOFF) {
            base += listOf("--syms", "$runDir/$FILE_SYMS")
        }
        return base
    }

    /** Re-checks the fixed argv before it reaches ProcessBuilder. */
    fun validatesFixedArgv(variant: Cve99491Variant, runDir: String, argv: List<String>): Boolean {
        if (!isValidRunDirPath(runDir)) return false
        return argv == fixedArgv(variant, runDir)
    }

    /** The exact staged KSU inputs the service will create under the run dir. */
    fun ksuEnv(runDir: String, packageName: String): Map<String, String> = mapOf(
        "CVE99491_RUN_DIR" to runDir,
        "CVE99491_PACKAGE" to packageName,
        "CVE99491_SYMS" to "$runDir/$FILE_SYMS",
        "CVE99491_LIBKSUD" to "$runDir/$FILE_LIBKSUD",
        "CVE99491_KO" to "$runDir/$FILE_KO",
    )

    fun rootEnv(runDir: String): Map<String, String> = mapOf("CVE99491_RUN_DIR" to runDir)

    /**
     * The complete environment handed to a Garnet/Diting process. The service clears
     * the inherited environment before applying this map, so only the fixed
     * Android basics and the variant's exact Garnet/Diting paths reach the binary.
     */
    fun fixedEnvironment(variant: Cve99491Variant, runDir: String, packageName: String): Map<String, String> {
        val base = linkedMapOf(
            "PATH" to "/system/bin:/system/xbin:/vendor/bin",
            "ANDROID_ROOT" to "/system",
            "ANDROID_DATA" to "/data",
        )
        if (variant == Cve99491Variant.KSU_HANDOFF) {
            base.putAll(ksuEnv(runDir, packageName))
        } else {
            base.putAll(rootEnv(runDir))
        }
        return base
    }

    /** Mirrors ksu_boot.c's valid_pkg_name. */
    fun isValidPackageName(name: String): Boolean {
        if (name.isEmpty() || name.length >= 128) return false
        var dot = false
        var label = 0
        for (c in name) {
            if (c == '.') {
                if (label == 0) return false
                label = 0
                dot = true
                continue
            }
            if (label == 0) {
                if (!(c in 'a'..'z' || c in 'A'..'Z')) return false
            } else if (!(c in 'a'..'z' || c in 'A'..'Z' || c in '0'..'9' || c == '_')) {
                return false
            }
            label++
        }
        return dot && label > 0
    }

    /** A staged module member is exactly `assets/<safe-kmi>_kernelsu.ko`. */
    fun isValidKsuModuleMember(member: String): Boolean {
        val prefix = "assets/"
        val suffix = "_kernelsu.ko"
        if (!member.startsWith(prefix) || !member.endsWith(suffix)) return false
        val kmi = member.removePrefix(prefix).removeSuffix(suffix)
        return Cve99491Handoff.isSafeKmi(kmi)
    }

    fun isElfAarch64(bytes: ByteArray): Boolean {
        if (bytes.size < 64) return false
        for (index in ELF_MAGIC.indices) if (bytes[index] != ELF_MAGIC[index]) return false
        if (bytes[5].toInt() != 1) return false // ELFDATA2LSB
        val machine = (bytes[18].toInt() and 0xff) or
            ((bytes[19].toInt() and 0xff) shl 8)
        return machine == 183 // EM_AARCH64
    }

    /**
     * A manager APK member spec (`<apk>!/<member>`) whose member is fixed and
     * safe. The APK path must be an absolute installed path.
     */
    fun parseApkMemberSpec(spec: String?): Pair<String, String>? {
        if (spec == null) return null
        val at = spec.indexOf("!/")
        if (at <= 0 || at + 2 >= spec.length) return null
        val apk = spec.substring(0, at)
        val member = spec.substring(at + 2)
        if (!apk.startsWith("/") || apk.contains("..")) return null
        if (!isValidApkMember(member)) return null
        return apk to member
    }

    fun toApkMemberSpec(apk: String, member: String): String = "$apk!/$member"

    fun isValidApkMember(member: String): Boolean =
        member.isNotEmpty() && !member.startsWith("/") && !member.endsWith("/") &&
            !member.contains("..") && !member.contains('\u0000') &&
            member == member.trim()

    /** Reads one exact APK entry with bounded size and zip-slip rejection. */
    fun readApkMember(
        spec: String,
        maxBytes: Long,
        requireElf: Boolean,
    ): ByteArray? {
        val parsed = parseApkMemberSpec(spec) ?: return null
        val (apkPath, member) = parsed
        if (!isValidApkMember(member)) return null
        return runCatching {
            ZipFile(apkPath).use { zip ->
                val entry: ZipEntry = zip.getEntry(member)
                if (entry == null || entry.isDirectory) return@use null
                val name = entry.name
                if (!isValidApkMember(name) || name != member) return@use null
                if (entry.size <= 0 || entry.size > maxBytes) return@use null
                val bytes = zip.getInputStream(entry).use { input -> readBounded(input, maxBytes) }
                if (bytes == null || bytes.isEmpty() || bytes.size.toLong() > maxBytes) return@use null
                if (requireElf && !isElfAarch64(bytes)) return@use null
                bytes
            }
        }.getOrNull()
    }

    private fun readBounded(input: java.io.InputStream, maxBytes: Long): ByteArray? {
        val out = java.io.ByteArrayOutputStream()
        val buffer = ByteArray(64 * 1024)
        var total = 0L
        while (true) {
            val read = input.read(buffer)
            if (read < 0) break
            total += read
            if (total > maxBytes) return null
            out.write(buffer, 0, read)
        }
        return out.toByteArray()
    }
}
