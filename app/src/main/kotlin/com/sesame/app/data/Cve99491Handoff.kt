package com.sesame.app.data

import com.sesame.app.domain.model.Cve99491KsuPlan
import com.sesame.app.domain.model.Cve99491PreflightFailure

/**
 * Strict installed-manager payload selection for the Garnet/Diting KSU handoff.
 *
 * The existing scanner finds managers and records the executable-shaped
 * payload location it discovered (a native file or an `<apk>!/<member>` spec,
 * including renamed ksud libraries) plus the KMI names the payload claims; the
 * existing resolver applies the ordered feasibility rule. Garnet/Diting adds
 * two non-negotiable checks on top:
 *
 *  - a candidate must carry the current KMI in its own discovered list — the
 *    release mirror is never accepted as proof of a module asset;
 *  - the discovered payload must be readable and a 64-bit arm64 ELF, and its
 *    embedded RustEmbed/include-flate table must yield a valid
 *    `<kmi>_kernelsu.ko` module (bounds/ELF checks only, no hashes).
 *
 * Nothing is bundled in the app and nothing is staged until the service call.
 */
object Cve99491Handoff {
    sealed interface Result {
        data class Ready(val plan: Cve99491KsuPlan) : Result
        data class Blocked(
            val failure: Cve99491PreflightFailure,
            val reasons: List<String>,
        ) : Result
    }

    fun isSafeKmi(kmi: String): Boolean = Cve99491.isValidKmi(kmi)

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
            return Result.Blocked(Cve99491PreflightFailure.KSU_MANAGER_UNAVAILABLE, reasons)
        }
        val missing = ArrayList<String>()
        for (verdict in resolution.feasible) {
            val manager = verdict.manager as? com.sesame.app.domain.model.RootManager.Ksu ?: continue
            /* A package can expose more than one discovered payload; bind the
             * verdict to the exact discovered location it was built from. */
            val candidate = strict.firstOrNull {
                it.packageName == manager.packageName && (it.path ?: "") == manager.ksudPath
            } ?: strict.firstOrNull {
                it.packageName == manager.packageName
            } ?: strict.firstOrNull {
                it.label == manager.label
            } ?: strict.firstOrNull {
                manager.ksudPath == (it.path ?: "")
            } ?: continue
            val exactKmi = kmi ?: continue
            if (!isSafeKmi(exactKmi)) {
                missing += "KMI ${exactKmi.take(48)} is not an asset-safe token"
                continue
            }
            val spec = candidate.path
            if (spec.isNullOrBlank() || !Cve99491ModuleExtractor.isValidPayloadSpec(spec)) {
                missing += "${candidate.packageName}: discovered payload location is invalid"
                continue
            }
            val payload = Cve99491ModuleExtractor.readPayload(spec, Cve99491.MAX_LIBKSUD_BYTES)
            if (payload == null) {
                missing += "${candidate.packageName}: discovered payload is unreadable or oversized"
                continue
            }
            if (!Cve99491.isElfAarch64(payload)) {
                missing += "${candidate.packageName}: discovered payload is not a 64-bit arm64 ELF"
                continue
            }
            val module = Cve99491ModuleExtractor.extractModule(
                payload,
                exactKmi,
                Cve99491.MAX_KO_BYTES,
            )
            if (module == null) {
                missing += "${candidate.packageName}: payload has no valid embedded " +
                    "${exactKmi}_kernelsu.ko module"
                continue
            }
            val plan = Cve99491KsuPlan(
                packageName = candidate.packageName,
                label = candidate.label,
                kmi = exactKmi,
                ksudSpec = spec,
            )
            return Result.Ready(plan)
        }
        return Result.Blocked(
            Cve99491PreflightFailure.KSU_PAYLOAD_MISSING,
            missing.ifEmpty {
                listOf("no feasible manager payload carries the ${kmi.orEmpty()} embedded module")
            },
        )
    }
}
