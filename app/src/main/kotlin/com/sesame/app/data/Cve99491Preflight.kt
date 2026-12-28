package com.sesame.app.data

import com.sesame.app.domain.model.Cve99491KsuPlan
import com.sesame.app.domain.model.Cve99491PreflightFailure
import com.sesame.app.domain.model.Cve99491PreflightResult
import com.sesame.app.domain.model.Cve99491Variant
import com.sesame.app.domain.model.ProfileConfig

/** The shell-side facts the Garnet/Diting preflight reads through the UserService. */
data class Cve99491ShellFacts(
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

        fun encode(facts: Cve99491ShellFacts): Array<String> = arrayOf(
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

        fun decode(lines: Array<String>): Cve99491ShellFacts? {
            val map = HashMap<String, String>()
            for (raw in lines) {
                val at = raw.indexOf('=')
                if (at <= 0) continue
                map[raw.substring(0, at)] = raw.substring(at + 1)
            }
            if (map.isEmpty()) return null
            return Cve99491ShellFacts(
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

        private fun String.sanitizeLine(): String =
            replace("\u0000", "")
                .replace('\n', ' ')
                .replace('\r', ' ')
                .take(240)
    }
}

/**
 * Pure Garnet/Diting preflight. Release and profile gating come first; the shell
 * facts only matter for the exact release. KSU adds the not-loaded check,
 * symbol asset validation and an actually extracted manager payload plan.
 * Native/timer preflight is untouched.
 */
object Cve99491Preflight {
    const val MIN_UPTIME_SECONDS = 60L
    const val SHELL_UID = 2000
    const val SHELL_DOMAIN = "u:r:shell:s0"

    fun evaluate(
        deviceRelease: String,
        config: ProfileConfig?,
        variant: Cve99491Variant,
        facts: Cve99491ShellFacts?,
        symsAssetAvailable: Boolean = false,
        ksuPlan: Cve99491KsuPlan? = null,
        ksuFailure: Cve99491PreflightFailure? = null,
        ksuReasons: List<String> = emptyList(),
        appList: String? = null,
    ): Cve99491PreflightResult {
        if (!Cve99491.releaseMatches(deviceRelease)) {
            return Cve99491PreflightResult.Blocked(
                Cve99491PreflightFailure.RELEASE_MISMATCH,
                listOf(
                    "device release $deviceRelease is not ${Cve99491.RELEASE}",
                ),
            )
        }
        if (config == null || !config.hasProfile || config.release != Cve99491.RELEASE) {
            return Cve99491PreflightResult.Blocked(
                Cve99491PreflightFailure.ROUTE_NOT_DECLARED,
                listOf("no profile for the exact Garnet/Diting release ${Cve99491.RELEASE}"),
            )
        }
        if (!Cve99491.assetDeclared(config, variant)) {
            return Cve99491PreflightResult.Blocked(
                Cve99491PreflightFailure.ROUTE_NOT_DECLARED,
                listOf(
                    "profile does not declare cve99491.${variant.blockFlag} for ${variant.route}",
                ),
            )
        }
        if (facts == null) {
            return Cve99491PreflightResult.Blocked(
                Cve99491PreflightFailure.SHIZUKU_NOT_READY,
                listOf("Shizuku shell facts are unavailable"),
            )
        }
        if (facts.uid != SHELL_UID || facts.context != SHELL_DOMAIN) {
            return Cve99491PreflightResult.Blocked(
                Cve99491PreflightFailure.SHELL_ENVIRONMENT_INVALID,
                listOf(
                    "shell uid=${facts.uid} context=${facts.context.ifEmpty { "?" }}; " +
                        "expected uid=$SHELL_UID context=$SHELL_DOMAIN",
                ),
            )
        }
        if (facts.enforcing != true) {
            return Cve99491PreflightResult.Blocked(
                Cve99491PreflightFailure.SELINUX_NOT_ENFORCING,
                listOf("SELinux enforcing=${facts.enforcing ?: "unreadable"}"),
            )
        }
        val uptime = facts.uptimeSeconds
        if (uptime == null || uptime < MIN_UPTIME_SECONDS) {
            return Cve99491PreflightResult.Blocked(
                Cve99491PreflightFailure.UPTIME_TOO_LOW,
                listOf("uptime=${uptime ?: "unreadable"}s; need >= ${MIN_UPTIME_SECONDS}s"),
            )
        }
        if (facts.bootId.isBlank()) {
            return Cve99491PreflightResult.Blocked(
                Cve99491PreflightFailure.BOOT_ID_UNREADABLE,
                listOf("boot_id is empty"),
            )
        }
        if (!facts.tracefsOk) {
            return Cve99491PreflightResult.Blocked(
                Cve99491PreflightFailure.TRACEFS_DENIED,
                listOf("tracefs: ${facts.tracefsDetail.ifEmpty { "denied" }}"),
            )
        }
        if (!facts.uhidPresent) {
            return Cve99491PreflightResult.Blocked(
                Cve99491PreflightFailure.UHID_MISSING,
                listOf("/dev/uhid is unavailable"),
            )
        }
        if (variant == Cve99491Variant.KSU_HANDOFF) {
            if (!symsAssetAvailable) {
                return Cve99491PreflightResult.Blocked(
                    Cve99491PreflightFailure.SYMS_ASSET_INVALID,
                    listOf("bundled symbol asset is missing or unreadable"),
                )
            }
            if (facts.ksuLoaded != false) {
                val detail = when (facts.ksuLoaded) {
                    true -> "kernelsu module is already loaded"
                    else -> "cannot verify kernelsu is not loaded: ${facts.ksuDetail}"
                }
                return Cve99491PreflightResult.Blocked(
                    Cve99491PreflightFailure.KSU_ALREADY_LOADED,
                    listOf(detail),
                )
            }
            if (ksuFailure != null) {
                return Cve99491PreflightResult.Blocked(
                    ksuFailure,
                    ksuReasons.ifEmpty { listOf("KSU manager/payload is unavailable") },
                )
            }
            if (ksuPlan == null) {
                return Cve99491PreflightResult.Blocked(
                    Cve99491PreflightFailure.KSU_MANAGER_UNAVAILABLE,
                    listOf("no feasible installed KernelSU manager with payload"),
                )
            }
        }
        return Cve99491PreflightResult.Passed(
            variant = variant,
            bootId = facts.bootId,
            shellId = "uid=${facts.uid}",
            shellDomain = facts.context,
            appList = appList,
            ksuPlan = ksuPlan,
        )
    }

    fun failureMessage(failure: Cve99491PreflightFailure): String = when (failure) {
        Cve99491PreflightFailure.RELEASE_MISMATCH ->
            "device release is not the exact Garnet/Diting release"
        Cve99491PreflightFailure.ROUTE_NOT_DECLARED ->
            "the profile does not declare this Garnet/Diting variant"
        Cve99491PreflightFailure.SHIZUKU_NOT_READY ->
            "Shizuku shell is not ready"
        Cve99491PreflightFailure.SHELL_ENVIRONMENT_INVALID ->
            "Shizuku service is not uid 2000 in u:r:shell:s0"
        Cve99491PreflightFailure.SELINUX_NOT_ENFORCING ->
            "SELinux is not Enforcing"
        Cve99491PreflightFailure.UPTIME_TOO_LOW ->
            "uptime is below 60 seconds"
        Cve99491PreflightFailure.BOOT_ID_UNREADABLE ->
            "boot_id is unreadable"
        Cve99491PreflightFailure.TRACEFS_DENIED ->
            "tracefs trigger/tracing/raw access denied"
        Cve99491PreflightFailure.UHID_MISSING ->
            "/dev/uhid is missing"
        Cve99491PreflightFailure.KSU_ALREADY_LOADED ->
            "KernelSU is already loaded or its state cannot be verified"
        Cve99491PreflightFailure.KSU_MANAGER_UNAVAILABLE ->
            "no viable installed KernelSU manager for the current KMI"
        Cve99491PreflightFailure.KSU_PAYLOAD_MISSING ->
            "installed manager payload lacks a readable ksud with the matching embedded kernelsu.ko module"
        Cve99491PreflightFailure.SYMS_ASSET_INVALID ->
            "bundled CVE-2026-99491 symbol asset is missing or unreadable"
    }
}
