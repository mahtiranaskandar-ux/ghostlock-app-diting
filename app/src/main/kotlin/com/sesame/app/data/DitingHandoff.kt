package com.sesame.app.data

import com.sesame.app.domain.model.DitingKsuPlan
import com.sesame.app.domain.model.DitingPreflightFailure
import java.io.File
import java.util.zip.ZipFile

/**
 * Strict installed-manager payload selection for the Diting KSU handoff.
 *
 * The existing scanner finds managers and records the KMI names their payload
 * claims; the existing resolver applies the route-free KSU rule. Diting adds
 * two non-negotiable checks on top:
 *
 *  - a candidate must carry the current KMI in its own discovered list — the
 *    release mirror is never accepted as proof of a module asset;
 *  - the matching `<kmi>_kernelsu.ko` and `lib/arm64-v8a/libksud.so` must be
 *    present as exact regular entries in the installed base/split APKs and
 *    pass size, ELF and SHA-256 checks.
 *
 * Nothing is bundled in the app and nothing is staged until the service call.
 */
object DitingHandoff {
    sealed interface Result {
        data class Ready(val plan: DitingKsuPlan) : Result
        data class Blocked(
            val failure: DitingPreflightFailure,
            val reasons: List<String>,
        ) : Result
    }

    fun moduleMember(kmi: String): String = "assets/${kmi}_kernelsu.ko"
    const val LIBKSUD_MEMBER = "lib/arm64-v8a/libksud.so"

    fun isSafeKmi(kmi: String): Boolean =
        Regex("android[0-9]+-[0-9]+\\.[0-9]+").matches(kmi)

    /**
     * Only candidates that themselves declare the current KMI are eligible.
     * Managers with no KMI list are deliberately excluded even though the
     * route-free resolver would offer its release mirror.
     */
    fun strictCandidates(
        scan: ManagerScanner.ScanResult,
        currentKmi: ManagerScanner.CurrentKmi?,
    ): List<ManagerScanner.Candidate> {
        val kmi = currentKmi?.value ?: return emptyList()
        return scan.candidates.filter { candidate ->
            candidate.suitable && candidate.kmis.isNotEmpty() && kmi in candidate.kmis
        }
    }

    fun resolve(
        scan: ManagerScanner.ScanResult,
        currentKmi: ManagerScanner.CurrentKmi?,
        release: String,
        storedChoice: String?,
    ): Result {
        val kmi = currentKmi?.value
        val strict = strictCandidates(scan, currentKmi)
        val resolution = HandoffResolver.resolve(release, strict, currentKmi, emptyList(), storedChoice)
        if (resolution.feasible.isEmpty()) {
            val reasons = ArrayList<String>()
            reasons += "KMI=${kmi ?: "unavailable"}"
            if (scan.candidates.isEmpty()) {
                reasons += "no KernelSU-family manager found"
            } else {
                scan.candidates.filter { it.packageName in ManagerScanner.PROBE_PACKAGES || it.suitable }
                    .take(6)
                    .forEach { c ->
                        reasons += "${c.packageName}: ${c.verdict}" +
                            if (c.kmis.isNotEmpty()) " kmis=${c.kmis.joinToString(",")}" else ""
                    }
            }
            return Result.Blocked(DitingPreflightFailure.KSU_MANAGER_UNAVAILABLE, reasons)
        }
        val missing = ArrayList<String>()
        for (verdict in resolution.feasible) {
            val manager = verdict.manager as? com.sesame.app.domain.model.RootManager.Ksu ?: continue
            val candidate = strict.firstOrNull { it.packageName == manager.packageName }
                ?: strict.firstOrNull { it.label == manager.label }
                ?: strict.firstOrNull { manager.ksudPath == it.path }
                ?: continue
            val exactKmi = kmi ?: continue
            if (!isSafeKmi(exactKmi)) {
                missing += "KMI ${exactKmi.take(48)} is not an asset-safe token"
                continue
            }
            val koMember = moduleMember(exactKmi)
            val ko = findAndValidate(candidate.apkPaths, koMember, Diting99491.MAX_KO_BYTES)
            val lib = findAndValidate(candidate.apkPaths, LIBKSUD_MEMBER, Diting99491.MAX_LIBKSUD_BYTES)
            if (ko == null) {
                missing += "${candidate.packageName}: APK has no ${koMember} ELF entry"
                continue
            }
            if (lib == null) {
                missing += "${candidate.packageName}: APK has no ${LIBKSUD_MEMBER} ELF entry"
                continue
            }
            val plan = DitingKsuPlan(
                packageName = candidate.packageName,
                label = candidate.label,
                kmi = exactKmi,
                libksudSpec = Diting99491.toApkMemberSpec(lib.first, LIBKSUD_MEMBER),
                libksudSha256 = Diting99491.sha256(lib.second),
                koSpec = Diting99491.toApkMemberSpec(ko.first, koMember),
                koSha256 = Diting99491.sha256(ko.second),
            )
            return Result.Ready(plan)
        }
        return Result.Blocked(
            DitingPreflightFailure.KSU_PAYLOAD_MISSING,
            missing.ifEmpty { listOf("no feasible manager carries the ${moduleMember(kmi.orEmpty())} asset") },
        )
    }

    /**
     * Find an exact member in the candidate's base/split APK paths, bounded,
     * ELF-checked. Returns (apkPath, bytes) or null.
     */
    fun findAndValidate(
        apkPaths: List<String>,
        member: String,
        maxBytes: Long,
    ): Pair<String, ByteArray>? {
        if (!Diting99491.isValidApkMember(member)) return null
        for (apk in apkPaths.distinct()) {
            if (!apk.startsWith("/") || apk.contains("..")) continue
            val file = File(apk)
            if (!file.isFile) continue
            val entryExists = runCatching {
                ZipFile(file).use { zip ->
                    val e = zip.getEntry(member) ?: return@use false
                    !e.isDirectory && e.name == member && e.size > 0 && e.size <= maxBytes
                }
            }.getOrDefault(false)
            if (!entryExists) continue
            val spec = Diting99491.toApkMemberSpec(apk, member)
            val bytes = Diting99491.readApkMember(spec, maxBytes, requireElf = true) ?: continue
            if (bytes.isNotEmpty()) return apk to bytes
        }
        return null
    }
}
