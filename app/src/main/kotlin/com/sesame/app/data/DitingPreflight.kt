package com.sesame.app.data

import com.sesame.app.domain.model.DitingKsuPlan
import com.sesame.app.domain.model.DitingPreflightFailure
import com.sesame.app.domain.model.DitingPreflightResult
import com.sesame.app.domain.model.DitingVariant
import com.sesame.app.domain.model.ProfileConfig

/** The shell-side facts the Diting preflight reads through the UserService. */
data class DitingShellFacts(
    val uid: Int = -1,
    val context: String = "",
    val enforcing: Boolean? = null,
    val uptimeSeconds: Long? = null,
    val bootId: String = "",
    val tracefsOk: Boolean = false,
    val tracefsDetail: String = "",
    val uhidPresent: Boolean = false,
    val ksuLoaded: Boolean? = null,
    val ksuDetail: String = "",
) {
    companion object {
        const val KEY_UID = "uid"
        const val KEY_CONTEXT = "context"
        const val KEY_ENFORCING = "enforcing"
        const val KEY_UPTIME = "uptime"
        const val KEY_BOOT_ID = "boot_id"
        const val KEY_TRACEFS = "tracefs"
        const val KEY_UHID = "uhid"
        const val KEY_KSU_LOADED = "ksu_loaded"
        const val KEY_KSU_DETAIL = "ksu_detail"

        fun encode(facts: DitingShellFacts): Array<String> = arrayOf(
            "$KEY_UID=${facts.uid}",
            "$KEY_CONTEXT=${facts.context.sanitizeLine()}",
            "$KEY_ENFORCING=${facts.enforcing?.let { if (it) "1" else "0" } ?: "unknown"}",
            "$KEY_UPTIME=${facts.uptimeSeconds ?: -1}",
            "$KEY_BOOT_ID=${facts.bootId.sanitizeLine()}",
            "$KEY_TRACEFS=${if (facts.tracefsOk) "ok" else facts.tracefsDetail.sanitizeLine()}",
            "$KEY_UHID=${if (facts.uhidPresent) "present" else "missing"}",
            "$KEY_KSU_LOADED=${facts.ksuLoaded?.let { if (it) "1" else "0" } ?: "unknown"}",
            "$KEY_KSU_DETAIL=${facts.ksuDetail.sanitizeLine()}",
        )

        fun decode(lines: Array<String>): DitingShellFacts? {
            val map = HashMap<String, String>()
            for (raw in lines) {
                val at = raw.indexOf('=')
                if (at <= 0) continue
                map[raw.substring(0, at)] = raw.substring(at + 1)
            }
            if (map.isEmpty()) return null
            return DitingShellFacts(
                uid = map[KEY_UID]?.toIntOrNull() ?: -1,
                context = map[KEY_CONTEXT].orEmpty(),
                enforcing = when (map[KEY_ENFORCING]) {
                    "1", "true" -> true
                    "0", "false" -> false
                    else -> null
                },
                uptimeSeconds = map[KEY_UPTIME]?.toLongOrNull()?.takeIf { it >= 0 },
                bootId = map[KEY_BOOT_ID].orEmpty(),
                tracefsOk = map[KEY_TRACEFS] == "ok",
                tracefsDetail = map[KEY_TRACEFS].orEmpty(),
                uhidPresent = map[KEY_UHID] == "present",
                ksuLoaded = when (map[KEY_KSU_LOADED]) {
                    "1", "true" -> true
                    "0", "false" -> false
                    else -> null
                },
                ksuDetail = map[KEY_KSU_DETAIL].orEmpty(),
            )
        }

        private fun String.sanitizeLine(): String = replace('\n', ' ').replace('\r', ' ').take(240)
    }
}

/**
 * Pure Diting preflight. Release and profile gating come first; the shell
 * facts only matter for the exact release. KSU adds the not-loaded check,
 * symbol asset validation and an actually extracted manager payload plan.
 * Native/timer preflight is untouched.
 */
object DitingPreflight {
    const val MIN_UPTIME_SECONDS = 60L
    const val SHELL_UID = 2000
    const val SHELL_DOMAIN = "u:r:shell:s0"

    fun evaluate(
        deviceRelease: String,
        config: ProfileConfig?,
        variant: DitingVariant,
        facts: DitingShellFacts?,
        symsSha256: String?,
        ksuPlan: DitingKsuPlan? = null,
        ksuFailure: DitingPreflightFailure? = null,
        ksuReasons: List<String> = emptyList(),
        appList: String? = null,
    ): DitingPreflightResult {
        if (!Diting99491.releaseMatches(deviceRelease)) {
            return DitingPreflightResult.Blocked(
                DitingPreflightFailure.RELEASE_MISMATCH,
                listOf(
                    "device release $deviceRelease is not ${Diting99491.RELEASE}",
                ),
            )
        }
        if (config == null || !config.hasProfile || config.release != Diting99491.RELEASE) {
            return DitingPreflightResult.Blocked(
                DitingPreflightFailure.ROUTE_NOT_DECLARED,
                listOf("no profile for the exact Diting release ${Diting99491.RELEASE}"),
            )
        }
        if (!Diting99491.assetDeclared(config, variant)) {
            return DitingPreflightResult.Blocked(
                DitingPreflightFailure.ROUTE_NOT_DECLARED,
                listOf(
                    "profile does not declare diting.${variant.blockFlag} for ${variant.route}",
                ),
            )
        }
        if (facts == null) {
            return DitingPreflightResult.Blocked(
                DitingPreflightFailure.SHIZUKU_NOT_READY,
                listOf("Shizuku shell facts are unavailable"),
            )
        }
        if (facts.uid != SHELL_UID || facts.context != SHELL_DOMAIN) {
            return DitingPreflightResult.Blocked(
                DitingPreflightFailure.SHELL_ENVIRONMENT_INVALID,
                listOf(
                    "shell uid=${facts.uid} context=${facts.context.ifEmpty { "?" }}; " +
                        "expected uid=$SHELL_UID context=$SHELL_DOMAIN",
                ),
            )
        }
        if (facts.enforcing != true) {
            return DitingPreflightResult.Blocked(
                DitingPreflightFailure.SELINUX_NOT_ENFORCING,
                listOf("SELinux enforcing=${facts.enforcing ?: "unreadable"}"),
            )
        }
        val uptime = facts.uptimeSeconds
        if (uptime == null || uptime < MIN_UPTIME_SECONDS) {
            return DitingPreflightResult.Blocked(
                DitingPreflightFailure.UPTIME_TOO_LOW,
                listOf("uptime=${uptime ?: "unreadable"}s; need >= ${MIN_UPTIME_SECONDS}s"),
            )
        }
        if (facts.bootId.isBlank()) {
            return DitingPreflightResult.Blocked(
                DitingPreflightFailure.BOOT_ID_UNREADABLE,
                listOf("boot_id is empty"),
            )
        }
        if (!facts.tracefsOk) {
            return DitingPreflightResult.Blocked(
                DitingPreflightFailure.TRACEFS_DENIED,
                listOf("tracefs: ${facts.tracefsDetail.ifEmpty { "denied" }}"),
            )
        }
        if (!facts.uhidPresent) {
            return DitingPreflightResult.Blocked(
                DitingPreflightFailure.UHID_MISSING,
                listOf("/dev/uhid is unavailable"),
            )
        }
        if (variant == DitingVariant.KSU_HANDOFF) {
            if (symsSha256 != Diting99491.SYMS_SHA256) {
                return DitingPreflightResult.Blocked(
                    DitingPreflightFailure.SYMS_ASSET_INVALID,
                    listOf("bundled symbol asset SHA-256 mismatch or missing"),
                )
            }
            if (facts.ksuLoaded != false) {
                val detail = when (facts.ksuLoaded) {
                    true -> "kernelsu module is already loaded"
                    else -> "cannot verify kernelsu is not loaded: ${facts.ksuDetail}"
                }
                return DitingPreflightResult.Blocked(
                    DitingPreflightFailure.KSU_ALREADY_LOADED,
                    listOf(detail),
                )
            }
            if (ksuFailure != null) {
                return DitingPreflightResult.Blocked(
                    ksuFailure,
                    ksuReasons.ifEmpty { listOf("KSU manager/payload is unavailable") },
                )
            }
            if (ksuPlan == null) {
                return DitingPreflightResult.Blocked(
                    DitingPreflightFailure.KSU_MANAGER_UNAVAILABLE,
                    listOf("no feasible installed KernelSU manager with payload"),
                )
            }
        }
        return DitingPreflightResult.Passed(
            variant = variant,
            bootId = facts.bootId,
            shellId = "uid=${facts.uid}",
            shellDomain = facts.context,
            appList = appList,
            ksuPlan = ksuPlan,
        )
    }

    fun failureMessage(failure: DitingPreflightFailure): String = when (failure) {
        DitingPreflightFailure.RELEASE_MISMATCH ->
            "device release is not the exact Diting release"
        DitingPreflightFailure.ROUTE_NOT_DECLARED ->
            "the profile does not declare this Diting variant"
        DitingPreflightFailure.SHIZUKU_NOT_READY ->
            "Shizuku shell is not ready"
        DitingPreflightFailure.SHELL_ENVIRONMENT_INVALID ->
            "Shizuku service is not uid 2000 in u:r:shell:s0"
        DitingPreflightFailure.SELINUX_NOT_ENFORCING ->
            "SELinux is not Enforcing"
        DitingPreflightFailure.UPTIME_TOO_LOW ->
            "uptime is below 60 seconds"
        DitingPreflightFailure.BOOT_ID_UNREADABLE ->
            "boot_id is unreadable"
        DitingPreflightFailure.TRACEFS_DENIED ->
            "tracefs trigger/tracing/raw access denied"
        DitingPreflightFailure.UHID_MISSING ->
            "/dev/uhid is missing"
        DitingPreflightFailure.KSU_ALREADY_LOADED ->
            "KernelSU is already loaded or its state cannot be verified"
        DitingPreflightFailure.KSU_MANAGER_UNAVAILABLE ->
            "no viable installed KernelSU manager for the current KMI"
        DitingPreflightFailure.KSU_PAYLOAD_MISSING ->
            "installed manager APK lacks the matching kernelsu.ko/libksud.so"
        DitingPreflightFailure.SYMS_ASSET_INVALID ->
            "bundled Diting symbol asset failed SHA-256 validation"
    }
}
