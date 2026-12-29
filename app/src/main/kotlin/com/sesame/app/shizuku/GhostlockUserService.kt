package com.sesame.app.shizuku

import android.content.Context
import android.os.ParcelFileDescriptor
import android.os.Process
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import androidx.annotation.Keep
import com.sesame.app.BuildConfig
import com.sesame.app.data.BugreportzOutput
import com.sesame.app.data.CarrierSelectionProtocol
import com.sesame.app.data.CrashEvidenceStore
import com.sesame.app.data.Cve99491
import com.sesame.app.data.Cve99491ModuleExtractor
import com.sesame.app.data.Cve99491RunContract
import com.sesame.app.data.Cve99491ShellFacts
import com.sesame.app.data.Cve99491StatusLine
import com.sesame.app.data.DropboxKmsg
import com.sesame.app.data.HandoffWire
import com.sesame.app.data.KsudPayload
import com.sesame.app.data.MagiskStage
import com.sesame.app.data.GuardHelperAssets
import com.sesame.app.data.SgpatchAssets
import com.sesame.app.domain.model.Cve99491CommandResult
import com.sesame.app.domain.model.Cve99491RunResult
import com.sesame.app.domain.model.Cve99491StopResult
import com.sesame.app.domain.model.Cve99491Variant
import com.sesame.app.domain.model.HandoffTarget
import com.sesame.app.domain.model.RootManager
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.InputStream
import java.io.OutputStream
import java.io.RandomAccessFile
import java.nio.charset.StandardCharsets
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

@Keep
class GhostlockUserService(private val context: Context) : IGhostlockUserService.Stub() {
    private val running = AtomicBoolean(false)
    private val stdinLock = Any()
    @Volatile
    private var activeStdin: OutputStream? = null

    private val cve99491Lock = Any()
    @Volatile
    private var cve99491Session: Cve99491Session? = null
    @Volatile
    private var activeCve99491Dir: File? = null

    private class Cve99491Session(
        val variant: Cve99491Variant,
        val runDir: File,
        val bootId: String,
        val rootserverPid: Int?,
        val startedAtMs: Long,
    )

    private companion object {
        const val StatusMarker = "\u001eGLK_STATUS"
        const val StatusAck = "\u001eGLK_STATUS_ACK\n"
        const val StatusDisabled = "\u001eGLK_STATUS_DISABLED"

        /* A console-ramoops entry is a few hundred KiB; 4 MiB is far above
         * anything BootReceiver stores and still bounded. The listing read is
         * capped separately: DropBox itself keeps at most 1000 entries. */
        const val MAX_DROPBOX_BYTES = 4L * 1024 * 1024
        const val MAX_DROPBOX_LISTING_BYTES = 2L * 1024 * 1024
        /* A full bugreport takes ~2 minutes on the rigs; 10 is the ceiling
         * before the subprocess is killed and the app gets an empty stream. */
        const val REPORT_TIMEOUT_MINUTES = 10L
        /* A timer attempt is tens of seconds; a hit parks. The watchdog only
         * bounds a wedged run, it never bounds a legitimate park (the park
         * has already produced its marker by then). */
        const val TIMER_TIMEOUT_MS = 10L * 60 * 1000
        const val MAX_CVE99491_BINARY_BYTES = 64L * 1024 * 1024
        const val MAX_CVE99491_LOG_READ_BYTES = 128 * 1024
        const val CVE99491_COMMAND_TIMEOUT_MS = 10L * 1000
        const val CVE99491_SU_TIMEOUT_MS = 15L * 1000
    }

    /**
     * The KDP runtime-slide leak reads tracefs from this shell-uid service;
     * the pre-flight calls this before starting a profile that carries
     * `ghostlock.umh.slide_leak`. It exercises exactly the three accesses the
     * native leak stage needs and leaves the event/tracing state as it found
     * it: `trace_pipe_raw` read, `events/kmem/rss_stat/trigger` enable (EEXIST
     * is an already-armed trigger, not a denial) and `tracing_on` write.
     * Removal is `!enable_event:kmem:...` — `disable_event:` is parsed as a
     * second enable trigger and rejected EEXIST. Returns "ok" or a one-line
     * diagnostic.
     */
    override fun probeTracefs(): String {
        if (Process.myUid() != Process.SHELL_UID) {
            return "Shizuku UserService uid=${Process.myUid()}, expected ${Process.SHELL_UID}"
        }
        val root = "/sys/kernel/tracing"
        val trigger = "$root/events/kmem/rss_stat/trigger"
        val raw = "$root/per_cpu/cpu0/trace_pipe_raw"
        val tracingOn = "$root/tracing_on"
        fun err(what: String, error: ErrnoException): String =
            "$what: errno=${error.errno} ${Os.strerror(error.errno)}"
        fun writeFile(path: String, text: String): ErrnoException? {
            return try {
                val fd = Os.open(
                    path,
                    OsConstants.O_WRONLY or OsConstants.O_CLOEXEC,
                    0,
                )
                try {
                    val bytes = text.toByteArray(StandardCharsets.UTF_8)
                    Os.write(fd, bytes, 0, bytes.size)
                } finally {
                    runCatching { Os.close(fd) }
                }
                null
            } catch (error: ErrnoException) {
                error
            }
        }
        fun readTracingOn(): String? {
            return try {
                val fd = Os.open(
                    tracingOn,
                    OsConstants.O_RDONLY or OsConstants.O_CLOEXEC,
                    0,
                )
                try {
                    val buf = ByteArray(8)
                    val n = Os.read(fd, buf, 0, buf.size)
                    if (n <= 0) {
                        null
                    } else {
                        String(buf, 0, n, StandardCharsets.UTF_8).trim()
                            .takeIf { it == "0" || it == "1" }
                    }
                } finally {
                    runCatching { Os.close(fd) }
                }
            } catch (_: ErrnoException) {
                null
            }
        }
        val priorTracingOn = readTracingOn()
        var touchedTracing = false
        try {
            try {
                val fd = Os.open(
                    raw,
                    OsConstants.O_RDONLY or OsConstants.O_NONBLOCK or
                        OsConstants.O_CLOEXEC,
                    0,
                )
                runCatching { Os.close(fd) }
            } catch (error: ErrnoException) {
                return err("tracefs raw read denied", error)
            }
            writeFile(trigger, "enable_event:kmem:kmem_cache_alloc\n")?.let {
                if (it.errno != OsConstants.EEXIST) {
                    return err("tracefs trigger write denied", it)
                }
            }
            writeFile(tracingOn, "0")?.let {
                return err("tracefs tracing_on write denied", it)
            }
            touchedTracing = true
            return "ok"
        } finally {
            runCatching {
                writeFile(trigger, "!enable_event:kmem:kmem_cache_alloc\n")
                if (touchedTracing && priorTracingOn != null) {
                    writeFile(tracingOn, "$priorTracingOn\n")
                }
            }
        }
    }

    override fun runExploit(
        safeMode: Boolean,
        anchorTrusted: Boolean,
        profileBlob: ByteArray,
        debugDir: String?,
        targets: Array<String>,
        callback: IGhostlockCallback,
        statusCallback: IGhostlockStatusCallback,
    ) {
        if (!running.compareAndSet(false, true)) {
            callback.onLog("<s> error: another GhostLock process is already running")
            callback.onComplete(1)
            return
        }
        if (cve99491Session != null) {
            running.set(false)
            callback.onLog("<s> error: a Garnet/Diting rootserver session is active; stop it first")
            callback.onComplete(1)
            return
        }
        Thread({
            val exitCode = runCatching {
                require(Process.myUid() == Process.SHELL_UID) {
                    "Shizuku UserService uid=${Process.myUid()}, expected ${Process.SHELL_UID}"
                }
                val status = File("/proc/self/status").readText()
                require(Regex("(?m)^Seccomp:\\s*0$").containsMatchIn(status)) {
                    "Shizuku UserService is still seccomp-filtered"
                }
                val release = System.getProperty("os.version", "").orEmpty()
                require(profileBlob.size >= 16) { "profile blob is too short" }

                val binary = File(context.applicationInfo.nativeLibraryDir, "libghostlock.so")
                require(binary.isFile) { "missing GhostLock binary: ${binary.absolutePath}" }

                val workDir = File("/data/local/tmp/ghostlock-app").apply {
                    require(isDirectory || mkdirs()) { "cannot create $absolutePath" }
                }
                /* The app resolved the handoff before dispatch; this process
                 * only stages the list it was given, from each manager's own
                 * origin path (it cannot read the app's sandbox). */
                val plan = HandoffWire.decodeAll(targets.toList())
                val staged = stageHandoffTargets(plan, workDir, callback)
                require(staged.isNotEmpty()) { "no handoff target could be staged" }
                callback.onLog("<s> Shizuku ready: uid=${Process.myUid()} Seccomp=0")
                callback.onLog("<s> kernel: $release")
                val nativeLog = File(workDir, ".ghostlock_native.log")
                // U01-S14: per-run KernelSU log so a previous run's markers can
                // never satisfy the handoff probe; the native process receives
                // the resolved path via GHOSTLOCK_KSU_LOG.
                val ksuLog = File(workDir, "ghostlock-ksu-${System.currentTimeMillis()}.log")
                /* The document already states the run's safe_mode; the
                 * service forwards the bytes unchanged. */
                val effectiveBlob = profileBlob
                val argv = mutableListOf(
                    binary.absolutePath,
                    "--ghostlock-app-call",
                    "--enable-status-record",
                )
                if (!debugDir.isNullOrEmpty()) {
                    argv += listOf("--dump-kernel-log", debugDir)
                }
                callback.onLog("<b> starting native: ${binary.absolutePath}")
                ProcessBuilder(argv)
                    .directory(workDir)
                    .redirectErrorStream(true)
                    .redirectOutput(nativeLog)
                    .apply {
                        environment()["GHOSTLOCK_HOME"] = workDir.absolutePath
                        environment()["TMPDIR"] = workDir.absolutePath
                        environment()["HOME"] = workDir.absolutePath
                        environment()["GHOSTLOCK_KSU_LOG"] = ksuLog.absolutePath
                        /* The per-KMI SecureGuard patch modules, staged where
                         * this shell-uid process can read them (the root
                         * script's gate picks by KMI; plan §17). */
                        SgpatchAssets.stage(context, File(workDir, "sgpatch"))?.let {
                            environment()[SgpatchAssets.ENV_DIR] = it.absolutePath
                            if (SgpatchAssets.forceMarkerExists(context)) {
                                environment()[SgpatchAssets.ENV_FORCE] = "1"
                            }
                        }
                        GuardHelperAssets.stage(context, File(workDir, "guard-helper"))?.let {
                            environment()[GuardHelperAssets.ENV_DIR] = it.absolutePath
                        }
                        environment()[HandoffWire.EnvTargets] = HandoffWire.encodeTargets(staged)
                        /* Computed by the app (this service cannot read the
                         * package's install time); see InstallClock. */
                        if (anchorTrusted) {
                            environment()["GHOSTLOCK_ANCHOR_TRUSTED"] = "1"
                        }
                    }
                    .start()
                    .let { process ->
                        val stdinOut = process.outputStream
                        activeStdin = stdinOut
                        /* Length-prefixed document; stdin stays open for the ACK. */
                        runCatching {
                            val length = effectiveBlob.size
                            stdinOut.write(
                                byteArrayOf(
                                    (length ushr 24).toByte(),
                                    (length ushr 16).toByte(),
                                    (length ushr 8).toByte(),
                                    length.toByte(),
                                ),
                            )
                            stdinOut.write(effectiveBlob)
                            stdinOut.flush()
                        }
                        // The native process writes its log to a file and this
                        // tailer forwards lines asynchronously. Reading a pipe
                        // here applied backpressure inside the PI race window
                        // (every line also costs a binder round trip), which
                        // stalled the route and ended in a kernel panic.
                        val tailer = Thread({
                            relayLog(nativeLog, callback, statusCallback, stdinOut)
                        }, "ghostlock-shizuku-tailer").apply {
                            isDaemon = true
                            start()
                        }
                        val exitCode = process.waitFor()
                        activeStdin = null
                        callback.onLog("<b> native exited code=$exitCode")
                        Thread.sleep(200)
                        tailer.interrupt()
                        tailer.join(1000)
                        val layoutLost = runCatching {
                            nativeLog.useLines { lines ->
                                lines.any(RunVerdict::isCarrierLayoutError)
                            }
                        }.getOrDefault(false)
                        RunVerdict.effective(exitCode, layoutLost)
                    }
            }.getOrElse { error ->
                runCatching { callback.onLog("<s> error: ${error.message}") }
                1
            }
            running.set(false)
            runCatching { callback.onComplete(exitCode) }
        }, "ghostlock-shizuku-runner").start()
    }

    override fun sendCarrierSelection(auto: Boolean, first: String, second: String) {
        val out = activeStdin ?: return
        val line = if (auto) {
            CarrierSelectionProtocol.AutoLine
        } else {
            CarrierSelectionProtocol.pickLine(listOf(first, second))
                ?: CarrierSelectionProtocol.AutoLine
        }
        synchronized(stdinLock) {
            runCatching {
                out.write(line.toByteArray(Charsets.UTF_8))
                out.flush()
            }
        }
    }

    /**
     * Stages every target, in the app's attempt order, into this process's
     * work dir: a ksud copy per KSU entry and the Magisk libs for a Magisk
     * entry. A target that cannot be staged is dropped (and logged); the
     * returned list — each entry's source rewritten to this uid's copy — is
     * what the native's script attempts.
     */
    private fun stageHandoffTargets(
        plan: List<HandoffTarget>,
        workDir: File,
        callback: IGhostlockCallback,
    ): List<HandoffTarget> {
        if (plan.isEmpty()) {
            callback.onLog("<s> error: the handoff plan is empty")
            return emptyList()
        }
        val staged = ArrayList<HandoffTarget>(plan.size)
        for ((index, target) in plan.withIndex()) {
            when (val manager = target.manager) {
                is RootManager.Ksu -> {
                    val spec = manager.ksudPath
                    val dest = File(workDir, "ksu-$index")
                    if (!KsudPayload.readable(spec)) {
                        callback.onLog(
                            "<s> handoff: dropped ${manager.packageName} " +
                                "(payload missing: $spec)",
                        )
                        continue
                    }
                    val ok = runCatching {
                        check(KsudPayload.copyTo(spec, dest)) { "copy failed" }
                        Os.chmod(dest.absolutePath, 448)
                    }.isSuccess
                    if (!ok) {
                        callback.onLog(
                            "<s> handoff: dropped ${manager.packageName} (staging failed)",
                        )
                        continue
                    }
                    callback.onLog(
                        "<s> ksud selected: ${manager.packageName} $spec " +
                            "kmi=${target.kmi ?: "none"}",
                    )
                    staged += HandoffTarget(manager, dest.absolutePath, target.kmi)
                }

                is RootManager.Magisk -> {
                    val dest = File(workDir, "magiskbin")
                    val result = MagiskStage.stage(context, dest, manager.packageName)
                    if (result == null) {
                        callback.onLog(
                            "<s> handoff: dropped ${manager.packageName} " +
                                "(cannot stage the manager binaries)",
                        )
                        continue
                    }
                    callback.onLog("<s> magisk selected: ${result.packageName}")
                    staged += HandoffTarget(manager, result.dir.absolutePath, null)
                }
            }
        }
        if (staged.size > 1) {
            callback.onLog(
                "<s> handoff: ${staged.size} target(s); using " +
                    "${staged.first().manager.kind.wire}:${staged.first().manager.packageName}",
            )
        }
        return staged
    }

    /**
     * Pre-flight probe for the timer route's vivo hooks_defend neutraliser.
     * Runs as shell uid (the same domain the timer parent uses): checks
     * `/proc/modules` / `/sys/module/hooks_defend` and reads
     * `/proc/sys/kernel/kptr_restrict`. Returns a one-line answer; never
     * throws.
     */
    override fun probeGuardRuntime(): String {
        if (Process.myUid() != Process.SHELL_UID) {
            return "guard=unknown kptr_restrict=unreadable"
        }
        val modules = runCatching { File("/proc/modules").readText() }.getOrNull()
        val sysfs = File("/sys/module/hooks_defend").exists()
        val present: Boolean? = when {
            modules != null -> modules.lineSequence().any {
                it.substringBefore(' ').trim() == "hooks_defend"
            } || sysfs
            sysfs -> true
            else -> null
        }
        val kptr = runCatching {
            File("/proc/sys/kernel/kptr_restrict").readText().trim().toIntOrNull()
        }.getOrNull()
        val guard = when (present) {
            true -> "present"
            false -> "absent"
            null -> "unknown"
        }
        return "guard=$guard kptr_restrict=${kptr?.toString() ?: "unreadable"}"
    }

    /**
     * The timer route (CVE-2026-98260). The tool is a standalone static
     * executable shipped as `libtimer.so`; it is copied out, given the
     * canonical profile document, and run as the shell. The endgame is
     * reported from log markers because a hit and several misses park
     * forever: the parked parent holds the fake cred page (or the failed
     * plants' zombies), and the process must outlive this service call.
     */
    override fun runTimer(
        profileJson: String,
        mode: String,
        targets: Array<String>,
        vrTagClear: String,
        callback: IGhostlockCallback,
    ) {
        if (!running.compareAndSet(false, true)) {
            callback.onLog("<s> error: another GhostLock process is already running")
            callback.onComplete(1)
            return
        }
        if (cve99491Session != null) {
            running.set(false)
            callback.onLog("<s> error: a Garnet/Diting rootserver session is active; stop it first")
            callback.onComplete(1)
            return
        }
        Thread({
            val outcome = runCatching { runTimerBlocking(profileJson, mode, targets, vrTagClear, callback) }
                .getOrElse { error ->
                    runCatching { callback.onLog("<s> error: ${error.message}") }
                    1
                }
            running.set(false)
            runCatching { callback.onComplete(outcome) }
        }, "ghostlock-shizuku-timer").start()
    }

    /**
     * The timer tool's parent is this service (shell uid), so this is the same
     * environment an `adb shell` probe would read: the CPU online/frequency/
     * core_ctl shape, this process's cpuset and cgroup, and the pressure
     * signals.  Logged before the tool starts so the run log (and its export)
     * carries the scheduler state even when the tool dies or parks.  A path
     * that does not exist or cannot be read says so; it is never omitted.
     */
    private fun logRunEnvironment(callback: IGhostlockCallback) {
        fun read(path: String): String? = runCatching {
            val f = File(path)
            if (f.isFile) f.readText().trim() else null
        }.getOrNull()

        fun line(label: String, value: String?) =
            callback.onLog("<e> $label=${value ?: "unreadable"}")

        line("cpu.online", read("/sys/devices/system/cpu/online"))
        line("cpu.possible", read("/sys/devices/system/cpu/possible"))
        line("cpu.present", read("/sys/devices/system/cpu/present"))
        for (cpu in 0 until 8) {
            val base = "/sys/devices/system/cpu/cpu$cpu"
            if (!File(base).isDirectory) continue
            line(
                "cpu$cpu",
                "online=${read("$base/online") ?: "-"} " +
                    "cur_freq=${read("$base/cpufreq/scaling_cur_freq") ?: "-"} " +
                    "max_freq=${read("$base/cpufreq/cpuinfo_max_freq") ?: "-"}",
            )
            val ctl = File("$base/core_ctl")
            if (ctl.isDirectory) {
                val values = ctl.listFiles().orEmpty()
                    .filter { it.isFile }
                    .sortedBy { it.name }
                    .joinToString(" ") { f ->
                        "${f.name}=${runCatching { f.readText().trim() }.getOrDefault("?")}"
                    }
                line("cpu$cpu.core_ctl", values.ifEmpty { "empty" })
            }
        }
        val status = read("/proc/self/status")
        if (status != null) {
            line(
                "self.cpus_allowed",
                Regex("(?m)^Cpus_allowed_list:\\s*(.*)$")
                    .find(status)?.groupValues?.get(1),
            )
        }
        line("self.cgroup", read("/proc/self/cgroup")?.replace("\n", ";"))
        line("loadavg", read("/proc/loadavg"))
        line("psi.cpu", read("/proc/pressure/cpu")?.replace("\n", ";"))
        line("mtk.ppm", read("/proc/ppm/policy_status")?.replace("\n", ";"))
    }

    private fun runTimerBlocking(
        profileJson: String,
        mode: String,
        targets: Array<String>,
        vrTagClear: String,
        callback: IGhostlockCallback,
    ): Int {
        require(Process.myUid() == Process.SHELL_UID) {
            "Shizuku UserService uid=${Process.myUid()}, expected ${Process.SHELL_UID}"
        }
        val status = File("/proc/self/status").readText()
        require(Regex("(?m)^Seccomp:\\s*0$").containsMatchIn(status)) {
            "Shizuku UserService is still seccomp-filtered"
        }
        /* The tool's parent is this service (shell uid), so this is the same
         * environment an `adb shell` probe would read.  It goes into the run
         * log at start, so a failed run still carries the CPU/cgroup state. */
        logRunEnvironment(callback)
        require(profileJson.isNotBlank()) { "timer profile document is empty" }
        require(mode == "probe" || mode == "fake" || mode == "zero" || mode == "kdp") {
            "unknown timer mode: $mode"
        }
        val binary = File(context.applicationInfo.nativeLibraryDir, "libtimer.so")
        require(binary.isFile) { "missing timer binary: ${binary.absolutePath}" }
        val workDir = File("/data/local/tmp/ghostlock-app").apply {
            require(isDirectory || mkdirs()) { "cannot create $absolutePath" }
        }
        val timer = File(workDir, "timer")
        timer.delete()
        binary.inputStream().use { input -> timer.outputStream().use { input.copyTo(it) } }
        runCatching { Os.chmod(timer.absolutePath, 448) }
        val profileFile = File(workDir, "timer-profile.json")
        profileFile.writeBytes(profileJson.toByteArray(StandardCharsets.UTF_8))
        runCatching { Os.chmod(profileFile.absolutePath, 384) }
        callback.onLog("<s> Shizuku ready: uid=${Process.myUid()} Seccomp=0")
        callback.onLog(
            "<s> timer: ${timer.absolutePath} mode=$mode document=${profileJson.length}B",
        )
        /* probe reads and validates the document; it never reaches the root
         * handoff, so a missing manager must not block the delivery gate. */
        var handoffTargetsFile: File? = null
        if (mode != "probe") {
            /* The app resolved the handoff; this process stages the ordered
             * targets and hands the tool the staged list. The tool writes it
             * into the sidecar its shared core reads (its child has a fixed
             * envp, so the list cannot ride the environment). */
            val plan = HandoffWire.decodeAll(targets.toList())
            val staged = stageHandoffTargets(plan, workDir, callback)
            require(staged.isNotEmpty()) { "no handoff target could be staged" }
            val targetsFile = File(workDir, "timer-targets.txt")
            targetsFile.writeText(HandoffWire.encodeTargets(staged))
            runCatching { Os.chmod(targetsFile.absolutePath, 420) } // 0644
            handoffTargetsFile = targetsFile
        }
        val logFile = File(workDir, "timer-${System.currentTimeMillis()}.log")
        try {
            val argv = mutableListOf(timer.absolutePath, "--profile", profileFile.absolutePath)
            handoffTargetsFile?.let {
                argv += "--handoff-targets"
                argv += it.absolutePath
            }
            /* The same user choice the native backend gets: the timer applies the
             * shared vr.ko tag-clear policy before its credential write. */
            argv += "--vr-tag-clear"
            argv += vrTagClear.ifBlank { "auto" }
            /* vivo OriginOS 7 hooks_defend neutralisation: the timer's auto
             * mode checks /proc/modules for hooks_defend and its bsp_security
             * gate words, enabling the offset-free neutraliser only on a
             * device that actually carries an armed guard.  Other devices
             * keep the unchanged path. */
            argv += "--guard-neutralise=auto"
            argv += "--verdict-stderr"
            argv += mode
            callback.onLog("<b> starting timer: ${argv.joinToString(" ")}")
            val process = ProcessBuilder(argv)
                .directory(workDir)
                .redirectOutput(logFile)
                .apply {
                    environment()["HOME"] = workDir.absolutePath
                    environment()["TMPDIR"] = workDir.absolutePath
                    /* Debug builds instrument the arm observer so a series needs
                     * no marker file or environment step; release builds leave it
                     * off.  The native prints one [obs] line per plant; see
                     * docs/analysis/timer-arm-observer-histogram-rationale.md. */
                    if (BuildConfig.DEBUG) {
                        environment()["TIMER_OBS_HIST"] = "1"
                    }
                    /* The timer's own handoff core calls sgpatch_load; stage the
                     * per-KMI patches where this shell-uid process can read them
                     * (plan §17). Absent assets leave the variable unset. */
                    SgpatchAssets.stage(context, File(workDir, "sgpatch"))?.let {
                        environment()[SgpatchAssets.ENV_DIR] = it.absolutePath
                        if (SgpatchAssets.forceMarkerExists(context)) {
                            environment()[SgpatchAssets.ENV_FORCE] = "1"
                        }
                    }
                    GuardHelperAssets.stage(context, File(workDir, "guard-helper"))?.let {
                        environment()[GuardHelperAssets.ENV_DIR] = it.absolutePath
                    }
                }
                .start()
            val verdict = AtomicInteger(Int.MIN_VALUE)
            val protocolError = AtomicBoolean(false)
            val logOffset = java.util.concurrent.atomic.AtomicLong(0)
            val tailer = Thread({
                tailTimerLog(logFile, callback, logOffset)
            }, "ghostlock-shizuku-timer-tailer").apply {
                isDaemon = true
                start()
            }
            val stderrReader = Thread({
                readTimerStderr(process.errorStream, callback, verdict, protocolError)
            }, "ghostlock-shizuku-timer-stderr").apply {
                isDaemon = true
                start()
            }
            val deadline = System.currentTimeMillis() + TIMER_TIMEOUT_MS
            while (System.currentTimeMillis() < deadline &&
                verdict.get() == Int.MIN_VALUE && !protocolError.get()
            ) {
                if (!process.isAlive) {
                    stderrReader.join(500)
                    verdict.compareAndSet(Int.MIN_VALUE, process.exitValue())
                    break
                }
                Thread.sleep(100)
            }
            tailer.interrupt()
            tailer.join(1000)
            runCatching { process.errorStream.close() }
            stderrReader.join(200)
            /* The tool's last log lines can land after the tailer's final poll
             * (a probe exits in ~100 ms); drain them before returning. */
            if (!tailer.isAlive) drainTimerLog(logFile, callback, logOffset)
            val outcome = verdict.get()
            if (protocolError.get() && outcome == Int.MIN_VALUE) {
                callback.onLog(
                    "<s> error: timer verdict pipe was not understood; reboot before retrying",
                )
                return TimerVerdict.NoVerdict
            }
            if (outcome == Int.MIN_VALUE) {
                callback.onLog("<s> error: timer produced no verdict in ${TIMER_TIMEOUT_MS / 1000}s")
                return TimerVerdict.NoVerdict
            }
            /* A parked process is left running on purpose: it is what keeps the
             * fake cred page (or the failed-plant zombies) alive until reboot.
             * A hit's note must read as the expected end state, not a fault. */
            val note = when (outcome) {
                TimerVerdict.Success ->
                    "success; the parked helper holds the fake cred page until reboot (expected)"
                TimerVerdict.ParkedFailure ->
                    "failed; the parked helper holds the failed plants until reboot"
                TimerVerdict.TimingMiss ->
                    "timing rendezvous missed; automatic tuning ran out"
                TimerVerdict.LayoutLost -> "a CPU was paused; nothing was planted"
                TimerVerdict.NoVerdict -> "no verdict; reboot before retrying"
                TimerVerdict.NotStarted -> "not started; the boot is unchanged"
                else -> "the tool exited; reboot before retrying"
            }
            callback.onLog("<b> timer verdict=$outcome ($note)")
            return outcome
        } finally {
            runCatching { File(workDir, "timer-verdict.fifo").delete() }
        }
    }

    /** Reads the tool's stderr: one verdict record, other lines passed through. */
    private fun readTimerStderr(
        stream: java.io.InputStream,
        callback: IGhostlockCallback,
        verdict: AtomicInteger,
        protocolError: AtomicBoolean,
    ) {
        runCatching {
            stream.use { input ->
                val buf = ByteArray(512)
                val pending = StringBuilder()
                while (true) {
                    val n = input.read(buf)
                    if (n < 0) break
                    if (n == 0) continue
                    pending.append(String(buf, 0, n, StandardCharsets.UTF_8))
                    while (true) {
                        val nl = pending.indexOf("\n")
                        if (nl < 0) break
                        val line = pending.substring(0, nl)
                        pending.delete(0, nl + 1)
                        if (consumeTimerStderr(line, callback, verdict, protocolError)) return
                    }
                }
                if (pending.isNotEmpty()) {
                    consumeTimerStderr(pending.toString(), callback, verdict, protocolError)
                }
            }
        }
    }

    private fun consumeTimerStderr(
        line: String,
        callback: IGhostlockCallback,
        verdict: AtomicInteger,
        protocolError: AtomicBoolean,
    ): Boolean {
        val code = TimerVerdict.parseRecord(line)
        if (code != null) {
            verdict.compareAndSet(Int.MIN_VALUE, code)
            return true
        }
        if (line.startsWith(TimerVerdict.RecordMagic)) {
            synchronized(callback) {
                runCatching {
                    callback.onLog("<s> error: unrecognized timer verdict record: $line")
                }
            }
            protocolError.set(true)
            return true
        }
        if (line.isNotEmpty()) {
            synchronized(callback) { runCatching { callback.onLog(line) } }
        }
        return false
    }

    /** Forwards the growing timer log file; the tool is never backpressured. */
    private fun tailTimerLog(
        logFile: File,
        callback: IGhostlockCallback,
        offset: java.util.concurrent.atomic.AtomicLong,
    ) {
        while (!Thread.currentThread().isInterrupted) {
            TimerLogTail.read(logFile, offset, includeTrailingPartial = false) { line ->
                synchronized(callback) { runCatching { callback.onLog(line) } }
            }
            try {
                Thread.sleep(100)
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
                return
            }
        }
    }

    /** One final read after the tailer stopped; includes a trailing partial line. */
    private fun drainTimerLog(
        logFile: File,
        callback: IGhostlockCallback,
        offset: java.util.concurrent.atomic.AtomicLong,
    ) {
        TimerLogTail.read(logFile, offset, includeTrailingPartial = true) { line ->
            synchronized(callback) { runCatching { callback.onLog(line) } }
        }
    }

    /** Forward complete native log lines without ever blocking the native
     * process; the file is the transport, binder is only the display path. */
    /** Forwards status events to the app (persist) and ACKs the native process;
     *  returns true when the line was a status event. */
    private fun handleStatusLine(
        line: String,
        statusCallback: IGhostlockStatusCallback,
        stdinOut: java.io.OutputStream,
    ): Boolean {
        if (CarrierSelectionProtocol.isRequest(line)) {
            val auto = CarrierSelectionProtocol.autoPaths(
                CarrierSelectionProtocol.parseRequest(line),
            )
            runCatching {
                statusCallback.onCarrierRequest(
                    auto.getOrNull(0) ?: "",
                    auto.getOrNull(1) ?: "",
                )
            }
            return true
        }
        if (!line.startsWith(StatusMarker)) return false
        if (line.contains(StatusDisabled)) {
            runCatching { statusCallback.onStatus("", "disabled") }
            return true
        }
        val parts = line.removePrefix(StatusMarker).trim().split(' ')
        if (parts.size >= 2) {
            runCatching { statusCallback.onStatus(parts[0], parts[1]) }
            runCatching {
                synchronized(stdinLock) {
                    stdinOut.write(StatusAck.toByteArray(Charsets.UTF_8))
                    stdinOut.flush()
                }
            }
        }
        return true
    }

    private fun relayLog(
        logFile: File,
        callback: IGhostlockCallback,
        statusCallback: IGhostlockStatusCallback,
        stdinOut: java.io.OutputStream,
    ) {
        var offset = 0L
        val pending = StringBuilder()
        while (!Thread.currentThread().isInterrupted) {
            try {
                if (logFile.isFile) {
                    RandomAccessFile(logFile, "r").use { handle ->
                        if (offset > handle.length()) {
                            offset = 0
                            pending.clear()
                        }
                        handle.seek(offset)
                        while (true) {
                            val byte = handle.read()
                            if (byte == -1) break
                            if (byte == '\n'.code) {
                                val line = pending.toString()
                                pending.clear()
                                offset = handle.filePointer
                                if (line.isNotEmpty()) {
                                    if (!handleStatusLine(line, statusCallback, stdinOut)) {
                                        runCatching { callback.onLog(line) }
                                    }
                                }
                            } else {
                                pending.append(byte.toChar())
                            }
                        }
                    }
                }
                Thread.sleep(100)
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
                return
            } catch (_: Exception) {
                try {
                    Thread.sleep(200)
                } catch (_: InterruptedException) {
                    Thread.currentThread().interrupt()
                    return
                }
            }
        }
    }

    /**
     * The boot facts a report needs, read as shell: the app itself is denied
     * every one of these properties and the pstore directory. The history
     * value contains newlines by design; the caller stores it verbatim.
     */
    override fun readBootFacts(): Array<String> {
        require(Process.myUid() == Process.SHELL_UID || Process.myUid() == 0) {
            "crash evidence must be read as shell or root, uid=${Process.myUid()}"
        }
        fun prop(key: String): String = runCatching {
            Class.forName("android.os.SystemProperties")
                .getMethod("get", String::class.java)
                .invoke(null, key) as? String ?: ""
        }.getOrDefault("")
        val facts = mutableListOf<String>()
        facts += "capture_boot_id=" + runCatching {
            File("/proc/sys/kernel/random/boot_id").readText().trim()
        }.getOrDefault("")
        facts += "uptime_s=" + runCatching {
            File("/proc/uptime").readText().trim().substringBefore(' ')
        }.getOrDefault("")
        facts += "ro.boot.bootreason=" + prop("ro.boot.bootreason")
        facts += "sys.boot.reason=" + prop("sys.boot.reason")
        facts += "sys.boot.reason.last=" + prop("sys.boot.reason.last")
        facts += "history=" + prop("persist.sys.boot.reason.history")
        /* The directory is 0700 root on Android, so the app can neither list it
         * nor tell an empty pstore from a denied one. stat() as shell/root can:
         * "denied" means the node may exist but this reader may not look, and
         * "exists:<size>" is what the analyst needs to decide whether a real
         * pstore capture is even possible on this ROM. */
        for (name in CrashEvidenceStore.PstoreNames) {
            facts += "pstore.$name=" + pstoreFact(name)
        }
        return facts.toTypedArray()
    }

    private fun pstoreFact(name: String): String = try {
        "exists:" + Os.stat("/sys/fs/pstore/$name").st_size
    } catch (e: ErrnoException) {
        when (e.errno) {
            OsConstants.EACCES, OsConstants.EPERM -> "denied"
            OsConstants.ENOENT, OsConstants.ENOTDIR -> "missing"
            else -> "error:" + e.errno
        }
    } catch (_: Throwable) {
        "error"
    }

    /** Opens one of the allowlisted pstore nodes for the app to stream. */
    override fun openPstore(name: String): ParcelFileDescriptor? {
        if (name !in CrashEvidenceStore.PstoreNames) return null
        return runCatching {
            ParcelFileDescriptor.open(
                File("/sys/fs/pstore/$name"),
                ParcelFileDescriptor.MODE_READ_ONLY,
            )
        }.getOrNull()
    }

    /**
     * The previous boot's kernel console via DropBox (see [DropboxKmsg]). Shell
     * may read DropBox; it may not read pstore. Returns -1 when the tag is
     * absent, otherwise the bytes written into `out` (0 for an empty entry).
     */
    override fun writeDropboxLastKmsg(out: ParcelFileDescriptor): Long {
        require(Process.myUid() == Process.SHELL_UID || Process.myUid() == 0) {
            "crash evidence must be read as shell or root, uid=${Process.myUid()}"
        }
        return runCatching {
            if (!dropboxHasLastKmsg()) return@runCatching -1L
            val process = ProcessBuilder("/system/bin/dumpsys", "dropbox", "--print", DropboxKmsg.Tag)
                .redirectErrorStream(true)
                .start()
            var total = 0L
            ParcelFileDescriptor.AutoCloseOutputStream(out).use { sink ->
                process.inputStream.use { input ->
                    val buffer = ByteArray(64 * 1024)
                    while (total < MAX_DROPBOX_BYTES) {
                        val want = minOf(buffer.size.toLong(), MAX_DROPBOX_BYTES - total).toInt()
                        val read = input.read(buffer, 0, want)
                        if (read <= 0) break
                        sink.write(buffer, 0, read)
                        total += read
                    }
                }
                sink.flush()
            }
            process.waitFor(10, TimeUnit.SECONDS)
            process.destroy()
            total
        }.getOrDefault(0L)
    }

    private fun dropboxHasLastKmsg(): Boolean = runCatching {
        val process = ProcessBuilder("/system/bin/dumpsys", "dropbox")
            .redirectErrorStream(true)
            .start()
        val text = StringBuilder()
        process.inputStream.use { input ->
            val buffer = ByteArray(64 * 1024)
            var total = 0L
            while (total < MAX_DROPBOX_LISTING_BYTES) {
                val read = input.read(buffer)
                if (read <= 0) break
                text.append(String(buffer, 0, read, Charsets.UTF_8))
                total += read
            }
        }
        process.waitFor(10, TimeUnit.SECONDS)
        process.destroy()
        DropboxKmsg.isPresent(text.toString())
    }.getOrDefault(false)

    /**
     * Generates a fresh bug report with `bugreportz` and streams the zip into
     * `sink`. Returns immediately; the generation runs on a thread and the sink
     * is closed at the end (EOF for the app), so a report that cannot be made
     * is an empty stream, never a hang.
     */
    override fun startBugreport(sink: ParcelFileDescriptor) {
        require(Process.myUid() == Process.SHELL_UID || Process.myUid() == 0) {
            "the bug report must be generated as shell or root, uid=${Process.myUid()}"
        }
        Thread({
            var report: File? = null
            var streamed = false
            try {
                val process = ProcessBuilder("/system/bin/bugreportz", "-p")
                    .redirectErrorStream(true)
                    .start()
                val output = StringBuilder()
                var ok = false
                process.inputStream.bufferedReader().useLines { lines ->
                    for (line in lines) {
                        output.append(line).append('\n')
                        if (line.startsWith("FAIL:")) break
                        if (line.startsWith("OK:")) {
                            ok = true
                            break
                        }
                    }
                }
                if (!process.waitFor(REPORT_TIMEOUT_MINUTES, TimeUnit.MINUTES)) {
                    process.destroyForcibly()
                }
                if (!ok) return@Thread
                val path = BugreportzOutput.parsePath(output.toString()) ?: return@Thread
                val file = File(path)
                /* Only the file bugreportz itself just printed is ever deleted,
                 * and only from its own output directory. */
                if (!file.isFile || !file.path.contains("/bugreports/")) return@Thread
                report = file
                file.inputStream().use { input ->
                    ParcelFileDescriptor.AutoCloseOutputStream(sink).use { out ->
                        input.copyTo(out, 64 * 1024)
                        out.flush()
                    }
                }
                streamed = true
            } catch (_: Throwable) {
                /* The sink close in finally is the app's end-of-stream signal. */
            } finally {
                if (!streamed) runCatching { sink.close() }
                report?.let { runCatching { it.delete() } }
            }
        }, "gl-bugreport").start()
    }

    /* ---- Garnet/Diting CVE-2026-99491 boundary ------------------------- */

    override fun readCve99491Facts(): Array<String> {
        val context = runCatching {
            /* SELinux exposes the domain as a NUL-terminated proc string;
             * trim() leaves a trailing \u0000 that would look invisible in
             * the preflight error text. */
            readSmall("/proc/self/attr/current", 256)
                .substringBefore('\u0000')
                .trim()
        }.getOrDefault("")
        val enforcing = runCatching {
            when (readSmall("/sys/fs/selinux/enforce", 16).trim()) {
                "1" -> true
                "0" -> false
                else -> null
            }
        }.getOrNull()
        val uptime = runCatching {
            readSmall("/proc/uptime", 128).trim().substringBefore(' ').toDoubleOrNull()?.toLong()
        }.getOrNull()?.takeIf { it >= 0 }
        val bootId = runCatching {
            readSmall("/proc/sys/kernel/random/boot_id", 256).trim()
        }.getOrDefault("").take(Cve99491RunContract.BOOT_ID_MAX_BYTES)
        val trace = (runCatching { probeTracefs() }.getOrNull() ?: "probe failed")
        val uhid = runCatching {
            val st = Os.stat("/dev/uhid")
            (st.st_mode and OsConstants.S_IFMT) == OsConstants.S_IFCHR
        }.getOrDefault(false)
        var ksuLoaded: Boolean? = null
        var ksuDetail = ""
        val modules = runCatching { readSmall("/proc/modules", 256 * 1024) }.getOrNull()
        if (modules != null) {
            val live = modules.lineSequence().any { it.startsWith("kernelsu ") }
            ksuLoaded = live
            ksuDetail = if (live) "kernelsu module present" else "kernelsu module absent"
        } else if (File("/sys/module/kernelsu").exists()) {
            ksuLoaded = true
            ksuDetail = "/sys/module/kernelsu present"
        } else {
            ksuDetail = "cannot read /proc/modules"
        }
        val facts = Cve99491ShellFacts(
            uid = Process.myUid(),
            context = context,
            enforcing = enforcing,
            uptimeSeconds = uptime,
            bootId = bootId,
            tracefsOk = trace == "ok",
            tracefsDetail = trace,
            uhidPresent = uhid,
            ksuLoaded = ksuLoaded,
            ksuDetail = ksuDetail,
        )
        return Cve99491ShellFacts.encode(facts)
    }

    override fun startCve99491(
        variant: String,
        bootId: String,
        ksuPlan: Array<String>,
        callback: IGhostlockCallback,
    ) {
        val selected = Cve99491Variant.ofRoute(variant)
        if (selected == null) {
            callback.onLog("<s> error: unknown Garnet/Diting variant: $variant")
            callback.onComplete(1)
            return
        }
        if (!running.compareAndSet(false, true)) {
            callback.onLog("<s> error: another GhostLock process is already running")
            callback.onComplete(1)
            return
        }
        if (cve99491Session != null) {
            running.set(false)
            callback.onLog("<s> error: a Garnet/Diting rootserver session is active; stop it first")
            callback.onComplete(1)
            return
        }
        val plan = ksuPlan.toList()
        Thread({
            val result = runCatching {
                runCve99491Blocking(selected, bootId, plan, callback)
            }.getOrElse { error ->
                runCatching { callback.onLog("<s> error: ${error.message}") }
                Cve99491RunResult(code = 1, message = error.message ?: "Garnet/Diting run failed")
            }
            runCatching { callback.onLog(Cve99491RunContract.encodeRunResult(result)) }
            running.set(false)
            runCatching { callback.onComplete(result.code) }
        }, "ghostlock-shizuku-cve99491").start()
    }

    override fun cve99491Command(command: String): String {
        val result = try {
            execCve99491Command(command)
        } catch (error: Throwable) {
            Cve99491CommandResult(false, null, "", "", error.message ?: "command failed")
        }
        return Cve99491RunContract.encodeCommandResult(result)
    }

    override fun stopCve99491(): String {
        val result = try {
            stopCve99491Internal(quiet = false)
        } catch (error: Throwable) {
            Cve99491StopResult(false, error.message ?: "stop failed")
        }
        return Cve99491RunContract.encodeStopResult(result)
    }

    private fun emitLog(callback: IGhostlockCallback, line: String) {
        if (line.isEmpty()) return
        synchronized(callback) { runCatching { callback.onLog(line) } }
    }

    private fun readSmall(path: String, maxBytes: Int): String {
        val fd = Os.open(path, OsConstants.O_RDONLY or OsConstants.O_CLOEXEC, 0)
        try {
            val out = ByteArrayOutputStream()
            val buf = ByteArray(minOf(4096, maxBytes.coerceAtLeast(1)))
            var total = 0
            while (total < maxBytes) {
                val n = Os.read(fd, buf, 0, minOf(buf.size, maxBytes - total))
                if (n <= 0) break
                out.write(buf, 0, n)
                total += n
            }
            return out.toString("UTF-8")
        } finally {
            runCatching { Os.close(fd) }
        }
    }

    private fun readBoundedStream(input: InputStream, maxBytes: Long): ByteArray? {
        val out = ByteArrayOutputStream()
        val buf = ByteArray(64 * 1024)
        var total = 0L
        while (true) {
            val n = input.read(buf)
            if (n < 0) break
            total += n
            if (total > maxBytes) return null
            out.write(buf, 0, n)
        }
        return out.toByteArray()
    }

    private fun currentBootId(): String? = runCatching {
        readSmall("/proc/sys/kernel/random/boot_id", 256).trim()
    }.getOrNull()?.takeIf { it.isNotEmpty() && it.length <= Cve99491RunContract.BOOT_ID_MAX_BYTES }

    private fun cleanupStaleCve99491Dirs(callback: IGhostlockCallback? = null): Int {
        val active = activeCve99491Dir?.path
        val parent = File("/data/local/tmp")
        val entries = parent.listFiles() ?: return 0
        var removed = 0
        val candidates = entries
            .filter { it.isDirectory && Cve99491RunContract.isOwnedRunDirName(it.name) }
            .sortedBy { it.name }
            .take(Cve99491RunContract.MAX_STALE_DIRS)
        for (dir in candidates) {
            if (active != null && dir.path == active) continue
            if (!Cve99491ServiceFs.hasOwnedMarker(dir, Cve99491RunContract.MARKER_HEADER)) continue
            if (Cve99491ServiceFs.removeOwnedRunDir(dir, Cve99491RunContract.MARKER_HEADER)) {
                removed++
                if (callback != null) emitLog(callback, "<s> cve99491: cleaned stale ${dir.name}")
            }
        }
        return removed
    }

    private fun rollbackRunDir(dir: File) {
        if (Cve99491ServiceFs.hasOwnedMarker(dir, Cve99491RunContract.MARKER_HEADER)) {
            Cve99491ServiceFs.removeOwnedRunDir(dir, Cve99491RunContract.MARKER_HEADER)
            return
        }
        val st = Cve99491ServiceFs.lstatOrNull(dir.path) ?: return
        if (Cve99491ServiceFs.isDir(st) && st.st_uid == Process.myUid()) {
            val entries = dir.listFiles()
            if (entries != null && entries.isEmpty()) runCatching { dir.delete() }
        }
    }

    private fun createCve99491RunDir(
        variant: Cve99491Variant,
        bootId: String,
        callback: IGhostlockCallback,
    ): Pair<File, String>? {
        val base = File("/data/local/tmp")
        for (attempt in 0 until 16) {
            val nonce = Cve99491RunContract.newNonce()
            if (!Cve99491RunContract.isOwnedRunDirName(Cve99491RunContract.runDirName(nonce))) continue
            val dir = Cve99491RunContract.runDir(nonce, base)
            if (!Cve99491ServiceFs.createDirExact(dir, Cve99491.MODE_DIR)) continue
            activeCve99491Dir = dir
            var ok = true
            for (name in Cve99491RunContract.precreateFiles()) {
                val path = File(dir, name).path
                val bytes = if (name == Cve99491.RUN_MARKER) {
                    Cve99491RunContract.markerText(variant, bootId, nonce).toByteArray(Charsets.UTF_8)
                } else {
                    ByteArray(0)
                }
                if (!Cve99491ServiceFs.createExclusive(path, Cve99491RunContract.expectedMode(name), bytes)) {
                    ok = false
                    break
                }
            }
            if (ok) return dir to nonce
            rollbackRunDir(dir)
            activeCve99491Dir = null
        }
        callback.onLog("<s> error: could not create a private Garnet/Diting run directory")
        return null
    }

    private fun stageCve99491Binary(
        variant: Cve99491Variant,
        runDir: File,
        callback: IGhostlockCallback,
    ): File? {
        val name = if (variant == Cve99491Variant.KSU_HANDOFF) {
            Cve99491.BIN_KSU
        } else {
            Cve99491.BIN_ROOTSERVER
        }
        val source = File(context.applicationInfo.nativeLibraryDir, name)
        if (!source.isFile) {
            callback.onLog("<s> error: missing Garnet/Diting binary ${source.absolutePath}")
            return null
        }
        val length = source.length()
        if (length <= 0L || length > MAX_CVE99491_BINARY_BYTES) {
            callback.onLog("<s> error: invalid Garnet/Diting binary size for $name")
            return null
        }
        val bytes = runCatching {
            source.inputStream().use { readBoundedStream(it, MAX_CVE99491_BINARY_BYTES) }
        }.getOrNull()
        if (bytes == null || bytes.isEmpty() || !Cve99491.isElfAarch64(bytes)) {
            callback.onLog("<s> error: Garnet/Diting binary $name is not a valid arm64 ELF")
            return null
        }
        val dest = File(runDir, name)
        if (!Cve99491ServiceFs.createExclusive(dest.path, Cve99491.MODE_BINARY, bytes)) {
            callback.onLog("<s> error: cannot stage Garnet/Diting binary in run directory")
            return null
        }
        return dest
    }

    private fun readAssetBounded(asset: String, maxBytes: Int): ByteArray? = runCatching {
        context.assets.open(asset).use { readBoundedStream(it, maxBytes.toLong()) }
    }.getOrNull()

    private fun stageCve99491KsuInputs(
        runDir: File,
        plan: List<String>,
        callback: IGhostlockCallback,
    ): Boolean {
        if (plan.size != 3) {
            callback.onLog("<s> error: KSU handoff plan is malformed")
            return false
        }
        val (payloadSpec, kmi, managerPackage) = plan
        if (!Cve99491ModuleExtractor.isValidPayloadSpec(payloadSpec)) {
            callback.onLog("<s> error: KSU payload location is invalid")
            return false
        }
        if (!Cve99491.isValidKmi(kmi)) {
            callback.onLog("<s> error: KSU payload KMI is invalid")
            return false
        }
        val payloadBytes = Cve99491ModuleExtractor.readPayload(
            payloadSpec, Cve99491.MAX_LIBKSUD_BYTES,
        )
        if (payloadBytes == null || payloadBytes.isEmpty() ||
            !Cve99491.isElfAarch64(payloadBytes)
        ) {
            callback.onLog("<s> error: KSU payload is unreadable or not a 64-bit arm64 ELF")
            return false
        }
        val koBytes = Cve99491ModuleExtractor.extractModule(
            payloadBytes, kmi, Cve99491.MAX_KO_BYTES,
        )
        if (koBytes == null || koBytes.isEmpty() || !Cve99491.isElfAarch64(koBytes)) {
            callback.onLog("<s> error: KSU payload has no valid embedded ${kmi}_kernelsu.ko module")
            return false
        }
        val symsBytes = readAssetBounded(Cve99491.SYMS_ASSET, Cve99491.MAX_SYMS_BYTES)
        if (symsBytes == null || symsBytes.isEmpty()) {
            callback.onLog("<s> error: bundled CVE-2026-99491 symbol asset is missing or unreadable")
            return false
        }
        if (!Cve99491.isValidPackageName(managerPackage)) {
            callback.onLog("<s> error: manager package name is not valid for the KSU handoff")
            return false
        }
        if (!Cve99491ServiceFs.createExclusive(
                File(runDir, Cve99491.FILE_LIBKSUD).path,
                Cve99491.MODE_INPUT,
                payloadBytes,
            ) ||
            !Cve99491ServiceFs.createExclusive(
                File(runDir, Cve99491.FILE_KO).path,
                Cve99491.MODE_INPUT,
                koBytes,
            ) ||
            !Cve99491ServiceFs.createExclusive(
                File(runDir, Cve99491.FILE_SYMS).path,
                Cve99491.MODE_INPUT,
                symsBytes,
            )
        ) {
            callback.onLog("<s> error: cannot stage KSU inputs in the run directory")
            return false
        }
        return true
    }

    private fun readCve99491File(runDir: File, name: String): String? =
        Cve99491ServiceFs.readText(
            File(runDir, name).path,
            MAX_CVE99491_LOG_READ_BYTES,
            expectedMode = Cve99491RunContract.expectedMode(name),
            allowTruncated = true,
        )

    private fun deleteOwnedFile(file: File): Boolean {
        val st = Cve99491ServiceFs.lstatOrNull(file.path) ?: return true
        if (!Cve99491ServiceFs.isRegular(st) || st.st_uid != Process.myUid()) return false
        runCatching { file.delete() }
        return Cve99491ServiceFs.lstatOrNull(file.path) == null
    }

    private fun sendCve99491Quit(runDir: File): Boolean {
        val line = Cve99491RunContract.commandLine("quit") ?: return false
        return Cve99491ServiceFs.rewriteExact(
            File(runDir, Cve99491.FILE_CMD).path,
            Cve99491.MODE_CHANNEL,
            line.toByteArray(Charsets.UTF_8),
        )
    }

    private fun rootserverExited(session: Cve99491Session): Boolean {
        val sh = readCve99491File(session.runDir, Cve99491.FILE_SH_OUT)
        if (sh != null && Cve99491RunContract.parseRootserverExit(sh)) return true
        val pid = session.rootserverPid ?: return false
        return !File("/proc/$pid").exists()
    }

    private fun stopSessionInternal(session: Cve99491Session): Cve99491StopResult {
        val alreadyExited = rootserverExited(session)
        val quitSent = if (alreadyExited) false else sendCve99491Quit(session.runDir)
        var exited = alreadyExited
        if (!alreadyExited) {
            val deadline = System.currentTimeMillis() + Cve99491RunContract.STOP_WAIT_MS
            while (System.currentTimeMillis() < deadline) {
                if (rootserverExited(session)) {
                    exited = true
                    break
                }
                Thread.sleep(Cve99491RunContract.CLOCK_POLL_MS)
            }
        }
        val removed = Cve99491ServiceFs.removeOwnedRunDir(
            session.runDir,
            Cve99491RunContract.MARKER_HEADER,
        )
        if (activeCve99491Dir?.path == session.runDir.path) activeCve99491Dir = null
        val note = buildString {
            append(if (removed) "run directory removed" else "run directory cleanup failed")
            if (!alreadyExited) append(if (exited) "; rootserver exited" else "; rootserver exit not observed")
            if (!alreadyExited && !quitSent) append("; quit write failed")
        }
        /* Success requires both: the temp directory is gone and no
         * uid-0 rootserver remains serving the command channel. An
         * unobserved exit is reported as a failure (the C-side TTL still
         * bounds a stuck rootserver after its channel files are removed). */
        return Cve99491StopResult(ok = removed && exited, message = note)
    }

    private fun stopCve99491Internal(quiet: Boolean): Cve99491StopResult {
        if (cve99491Session == null && running.get() && activeCve99491Dir != null) {
            return Cve99491StopResult(false, "Garnet/Diting run is in progress")
        }
        val session = synchronized(cve99491Lock) {
            val current = cve99491Session
            cve99491Session = null
            current
        }
        if (session == null) {
            val cleaned = cleanupStaleCve99491Dirs()
            return Cve99491StopResult(
                ok = true,
                message = if (cleaned > 0) "cleaned $cleaned stale Garnet/Diting run directory(s)" else "no active Garnet/Diting session",
            )
        }
        val result = stopSessionInternal(session)
        if (!quiet) return result
        return result
    }

    private fun execCve99491Command(command: String): Cve99491CommandResult {
        val session = synchronized(cve99491Lock) { cve99491Session }
            ?: return Cve99491CommandResult(false, null, "", "", "no active Garnet/Diting rootserver session")
        if (session.variant != Cve99491Variant.ROOTSERVER) {
            return Cve99491CommandResult(false, null, "", "", "command channel is only available for the Garnet/Diting rootserver")
        }
        val line = Cve99491RunContract.commandLine(command)
            ?: return Cve99491CommandResult(false, null, "", "", "invalid command")
        if (line.trim() == "quit") {
            return Cve99491CommandResult(false, null, "", "", "use stop to end the Garnet/Diting rootserver")
        }
        val boot = currentBootId()
        if (boot != session.bootId) {
            synchronized(cve99491Lock) {
                if (cve99491Session === session) cve99491Session = null
            }
            stopSessionInternal(session)
            return Cve99491CommandResult(false, null, "", "", "boot_id changed; rootserver session ended")
        }
        val elapsed = System.currentTimeMillis() - session.startedAtMs
        if (elapsed > (Cve99491.ROOTSERVER_TTL_SECONDS + 5L) * 1000L) {
            synchronized(cve99491Lock) {
                if (cve99491Session === session) cve99491Session = null
            }
            stopSessionInternal(session)
            return Cve99491CommandResult(false, null, "", "", "rootserver TTL elapsed; session ended")
        }
        val statusPath = File(session.runDir, Cve99491.FILE_CMD_STATUS)
        val cmdPath = File(session.runDir, Cve99491.FILE_CMD)
        if (!Cve99491ServiceFs.rewriteExact(statusPath.path, Cve99491.MODE_CHANNEL, ByteArray(0))) {
            return Cve99491CommandResult(false, null, "", "", "cannot clear cmd.status")
        }
        if (!Cve99491ServiceFs.rewriteExact(
                cmdPath.path,
                Cve99491.MODE_CHANNEL,
                line.toByteArray(Charsets.UTF_8),
            )
        ) {
            return Cve99491CommandResult(false, null, "", "", "cannot write cmd")
        }
        val deadline = System.currentTimeMillis() + CVE99491_COMMAND_TIMEOUT_MS
        var status: Cve99491StatusLine? = null
        var rawStatus = ""
        while (System.currentTimeMillis() < deadline) {
            val text = Cve99491ServiceFs.readText(
                statusPath.path,
                256,
                expectedMode = Cve99491.MODE_CHANNEL,
            )
            if (!text.isNullOrBlank()) {
                rawStatus = text.trim()
                status = Cve99491RunContract.parseStatus(rawStatus)
                if (status != null) break
            }
            Thread.sleep(Cve99491RunContract.CLOCK_POLL_MS)
        }
        if (status == null) {
            val alive = rootserverExited(session)
            return Cve99491CommandResult(
                false,
                null,
                rawStatus,
                "",
                if (alive) "rootserver exited before replying" else "command timed out",
            )
        }
        val outputBytes = Cve99491ServiceFs.readBounded(
            File(session.runDir, Cve99491.FILE_CMD_OUT).path,
            Cve99491.MAX_OUTPUT_BYTES,
            expectedMode = Cve99491.MODE_CHANNEL,
            allowTruncated = true,
        )
        val output = Cve99491RunContract.truncateOutput(
            outputBytes?.toString(Charsets.UTF_8).orEmpty(),
        )
        val message = when {
            !status.completed -> "rootserver waitpid failed (errno=${status.errno ?: "?"})"
            status.ok -> ""
            else -> "command exited ${status.exitCode}"
        }
        return Cve99491CommandResult(
            ok = status.ok,
            exitCode = status.exitCode,
            status = rawStatus,
            output = output,
            message = message,
        )
    }

    private fun runCaptureDirect(
        argv: List<String>,
        timeoutMs: Long,
        environment: Map<String, String>,
    ): Pair<Int, String> {
        val pb = ProcessBuilder(argv)
        pb.redirectErrorStream(true)
        pb.environment().apply {
            clear()
            putAll(environment)
        }
        val process = pb.start()
        val out = ByteArrayOutputStream()
        val reader = Thread({
            runCatching {
                process.inputStream.use { input ->
                    val buf = ByteArray(4096)
                    var total = 0
                    while (total < Cve99491.MAX_OUTPUT_BYTES) {
                        val n = input.read(buf, 0, minOf(buf.size, Cve99491.MAX_OUTPUT_BYTES - total))
                        if (n <= 0) break
                        out.write(buf, 0, n)
                        total += n
                    }
                }
            }
        }, "ghostlock-cve99491-capture").apply {
            isDaemon = true
            start()
        }
        val exited = runCatching { process.waitFor(timeoutMs, TimeUnit.MILLISECONDS) }.getOrDefault(false)
        if (!exited) runCatching { process.destroyForcibly() }
        runCatching { reader.join(1000) }
        val text = synchronized(out) { out.toString("UTF-8") }
        val code = if (exited) runCatching { process.exitValue() }.getOrDefault(-1) else -1
        return code to Cve99491RunContract.truncateOutput(text)
    }

    private fun cleanupUncommittedRunDir(variant: Cve99491Variant, runDir: File) {
        val sh = readCve99491File(runDir, Cve99491.FILE_SH_OUT).orEmpty()
        if (Cve99491RunContract.parseRootserverProof(sh) &&
            !Cve99491RunContract.parseRootserverExit(sh)
        ) {
            val pid = Cve99491RunContract.parseRootserverPid(sh)
            stopSessionInternal(
                Cve99491Session(variant, runDir, "", pid, System.currentTimeMillis()),
            )
        } else {
            Cve99491ServiceFs.removeOwnedRunDir(runDir, Cve99491RunContract.MARKER_HEADER)
        }
        if (activeCve99491Dir?.path == runDir.path) activeCve99491Dir = null
    }

    private fun runCve99491Blocking(
        variant: Cve99491Variant,
        bootId: String,
        ksuPlan: List<String>,
        callback: IGhostlockCallback,
    ): Cve99491RunResult {
        var launched = false
        fun fail(message: String, bootMismatch: Boolean = false, proofOk: Boolean = false): Cve99491RunResult {
            emitLog(callback, "<s> error: $message")
            return Cve99491RunResult(
                code = if (launched) 1 else Cve99491RunContract.NOT_STARTED,
                runDir = activeCve99491Dir?.path,
                proofOk = proofOk,
                bootMismatch = bootMismatch,
                message = message,
            )
        }
        if (Process.myUid() != Process.SHELL_UID) {
            return fail("Shizuku UserService uid=${Process.myUid()}, expected ${Process.SHELL_UID}")
        }
        val statusText = runCatching { File("/proc/self/status").readText() }.getOrDefault("")
        if (!Regex("(?m)^Seccomp:\\s*0$").containsMatchIn(statusText)) {
            return fail("Shizuku UserService is still seccomp-filtered")
        }
        if (!Regex("[A-Za-z0-9-]{1,128}").matches(bootId)) {
            return fail("invalid boot_id")
        }
        if (variant == Cve99491Variant.KSU_HANDOFF && ksuPlan.size != 3) {
            return fail("KSU handoff plan is malformed")
        }
        val handoffPackage = if (variant == Cve99491Variant.KSU_HANDOFF) {
            ksuPlan[2]
        } else {
            context.packageName
        }
        val bootBefore = currentBootId()
        if (bootBefore != bootId) {
            return fail("boot_id mismatch before launch", bootMismatch = true)
        }
        cleanupStaleCve99491Dirs(callback)
        val (runDir, nonce) = createCve99491RunDir(variant, bootId, callback)
            ?: return fail("could not create private run directory")
        var binary: File? = null
        var staged = false
        try {
            binary = stageCve99491Binary(variant, runDir, callback) ?: return fail("cannot stage Garnet/Diting binary")
            if (variant == Cve99491Variant.KSU_HANDOFF) {
                if (!stageCve99491KsuInputs(runDir, ksuPlan, callback)) {
                    return fail("cannot stage KSU handoff inputs")
                }
            }
            val fixedArgs = Cve99491.fixedArgv(variant, runDir.path)
            if (fixedArgs.contains("\n") || fixedArgs.contains("\r")) {
                return fail("fixed argv contains a newline")
            }
            val argv = listOf(binary.absolutePath) + fixedArgs
            if (!Cve99491.validatesFixedArgv(variant, runDir.path, fixedArgs)) {
                return fail("fixed argv validation failed")
            }
            emitLog(callback, "<s> Shizuku ready: uid=${Process.myUid()} Seccomp=0")
            emitLog(
                callback,
                "<s> cve99491 ${variant.route}: ${binary.absolutePath} dir=${runDir.path} nonce=$nonce",
            )
            val parentLog = File(runDir, Cve99491.FILE_PARENT_LOG)
            val pb = ProcessBuilder(argv)
            pb.directory(runDir)
            pb.redirectErrorStream(true)
            pb.redirectOutput(parentLog)
            pb.environment().apply {
                clear()
                putAll(Cve99491.fixedEnvironment(variant, runDir.path, handoffPackage))
            }
            emitLog(callback, "<b> starting ${variant.route}: ${argv.joinToString(" ")}")
            val process = try {
                pb.start()
            } catch (error: Throwable) {
                return fail("cannot start Garnet/Diting binary: ${error.message}")
            }
            launched = true
            val timeout = if (variant == Cve99491Variant.KSU_HANDOFF) {
                Cve99491RunContract.KSU_PARENT_TIMEOUT_MS
            } else {
                Cve99491RunContract.NO_KSU_PARENT_TIMEOUT_MS
            }
            val exited = runCatching { process.waitFor(timeout, TimeUnit.MILLISECONDS) }
                .getOrDefault(false)
            if (!exited) {
                runCatching { process.destroyForcibly() }
                runCatching { process.waitFor(2000, TimeUnit.MILLISECONDS) }
            }
            val parentLogText = Cve99491ServiceFs.readText(
                parentLog.path,
                MAX_CVE99491_LOG_READ_BYTES,
                expectedMode = Cve99491.MODE_LOG,
                allowTruncated = true,
            ).orEmpty()
            for (line in parentLogText.lineSequence()) {
                if (line.isNotBlank()) emitLog(callback, line)
            }
            if (!exited) {
                cleanupUncommittedRunDir(variant, runDir)
                return fail("Garnet/Diting parent timed out after ${timeout / 1000}s")
            }
            val exitCode = runCatching { process.exitValue() }.getOrDefault(-1)
            if (exitCode != 0) {
                cleanupUncommittedRunDir(variant, runDir)
                return fail("Garnet/Diting parent exited code=$exitCode")
            }
            val bootAfter = currentBootId()
            if (bootAfter != bootId) {
                cleanupUncommittedRunDir(variant, runDir)
                return fail("boot_id changed during Garnet/Diting run", bootMismatch = true)
            }
            val childOut = readCve99491File(runDir, Cve99491.FILE_CHILD_OUT).orEmpty()
            val shOut = readCve99491File(runDir, Cve99491.FILE_SH_OUT).orEmpty()
            val ksuOut = readCve99491File(runDir, Cve99491.FILE_KSU_OUT).orEmpty()
            emitLog(callback, "<b> Garnet/Diting child proof uid: ${Cve99491RunContract.parseChildProof(childOut)}")
            emitLog(callback, "<b> Garnet/Diting rootserver proof: ${Cve99491RunContract.parseRootserverProof(shOut)}")
            val childOk = Cve99491RunContract.parseChildProof(childOut)
            val rootProof = Cve99491RunContract.parseRootserverProof(shOut)
            if (!childOk || !rootProof) {
                cleanupUncommittedRunDir(variant, runDir)
                return fail("Garnet/Diting final-stage proof is missing or invalid")
            }
            val pid = Cve99491RunContract.parseRootserverPid(shOut)
            val startedAt = System.currentTimeMillis()
            val session = Cve99491Session(variant, runDir, bootId, pid, startedAt)
            if (variant == Cve99491Variant.KSU_HANDOFF) {
                if (!Cve99491RunContract.parseKsuDone(ksuOut)) {
                    stopSessionInternal(session)
                    activeCve99491Dir = null
                    return fail("KSU handoff did not report KSU_DONE rc=0")
                }
                val proof = runCaptureDirect(
                    listOf("/data/adb/ksu/bin/su", "-c", "id"),
                    CVE99491_SU_TIMEOUT_MS,
                    Cve99491.fixedEnvironment(variant, runDir.path, handoffPackage),
                )
                emitLog(callback, "<b> su -c id -> code=${proof.first}")
                for (line in proof.second.lineSequence()) {
                    if (line.isNotBlank()) emitLog(callback, line)
                }
                if (proof.first != 0 || !Cve99491RunContract.parseUidZero(proof.second)) {
                    stopSessionInternal(session)
                    activeCve99491Dir = null
                    return fail("KSU su -c id did not establish uid 0")
                }
                val stopped = stopSessionInternal(session)
                activeCve99491Dir = null
                if (!stopped.ok) {
                    return Cve99491RunResult(
                        code = 1,
                        runDir = runDir.path,
                        proofOk = true,
                        message = "KSU handoff succeeded but ${stopped.message}",
                    )
                }
                emitLog(callback, "<b> KSU handoff complete; /data/adb retained")
                return Cve99491RunResult(
                    code = 0,
                    runDir = runDir.path,
                    proofOk = true,
                    message = "KernelSU handoff verified: su -c id uid=0; temp files cleaned",
                )
            }
            val idResult = execCve99491CommandForDir(runDir, "id")
            emitLog(callback, "<b> rootserver id -> ok=${idResult.ok} exit=${idResult.exitCode}")
            for (line in idResult.output.lineSequence()) {
                if (line.isNotBlank()) emitLog(callback, line)
            }
            if (!idResult.ok || !Cve99491RunContract.parseUidZero(idResult.output)) {
                stopSessionInternal(session)
                activeCve99491Dir = null
                return fail("rootserver id did not prove uid 0")
            }
            /* The running rootserver no longer needs its staged executable. */
            if (!deleteOwnedFile(binary)) {
                emitLog(callback, "<s> warning: could not remove staged Garnet/Diting binary")
            }
            staged = true
            synchronized(cve99491Lock) { cve99491Session = session }
            emitLog(callback, "<b> rootserver active; uid=0 verified via command channel")
            return Cve99491RunResult(
                code = 0,
                runDir = runDir.path,
                proofOk = true,
                message = "rootserver active; uid=0 verified via id",
            )
        } finally {
            if (!staged && synchronized(cve99491Lock) { cve99491Session == null } &&
                activeCve99491Dir?.path == runDir.path
            ) {
                /* Any failure path that has not handed the directory to an
                 * active session cleans it deterministically. */
                cleanupUncommittedRunDir(variant, runDir)
            }
        }
    }

    private fun execCve99491CommandForDir(runDir: File, command: String): Cve99491CommandResult {
        val line = Cve99491RunContract.commandLine(command)
            ?: return Cve99491CommandResult(false, null, "", "", "invalid command")
        val statusPath = File(runDir, Cve99491.FILE_CMD_STATUS)
        val cmdPath = File(runDir, Cve99491.FILE_CMD)
        if (!Cve99491ServiceFs.rewriteExact(statusPath.path, Cve99491.MODE_CHANNEL, ByteArray(0))) {
            return Cve99491CommandResult(false, null, "", "", "cannot clear cmd.status")
        }
        if (!Cve99491ServiceFs.rewriteExact(
                cmdPath.path,
                Cve99491.MODE_CHANNEL,
                line.toByteArray(Charsets.UTF_8),
            )
        ) {
            return Cve99491CommandResult(false, null, "", "", "cannot write cmd")
        }
        val deadline = System.currentTimeMillis() + CVE99491_COMMAND_TIMEOUT_MS
        var status: Cve99491StatusLine? = null
        var rawStatus = ""
        while (System.currentTimeMillis() < deadline) {
            val text = Cve99491ServiceFs.readText(
                statusPath.path,
                256,
                expectedMode = Cve99491.MODE_CHANNEL,
            )
            if (!text.isNullOrBlank()) {
                rawStatus = text.trim()
                status = Cve99491RunContract.parseStatus(rawStatus)
                if (status != null) break
            }
            Thread.sleep(Cve99491RunContract.CLOCK_POLL_MS)
        }
        if (status == null) {
            return Cve99491CommandResult(false, null, rawStatus, "", "command timed out")
        }
        val outputBytes = Cve99491ServiceFs.readBounded(
            File(runDir, Cve99491.FILE_CMD_OUT).path,
            Cve99491.MAX_OUTPUT_BYTES,
            expectedMode = Cve99491.MODE_CHANNEL,
            allowTruncated = true,
        )
        val output = Cve99491RunContract.truncateOutput(outputBytes?.toString(Charsets.UTF_8).orEmpty())
        return Cve99491CommandResult(
            ok = status.ok,
            exitCode = status.exitCode,
            status = rawStatus,
            output = output,
            message = if (status.ok) "" else "command exited ${status.exitCode}",
        )
    }

    override fun destroy() {
        if (cve99491Session != null) {
            runCatching { stopCve99491Internal(quiet = true) }
        }
        if (!running.get()) kotlin.system.exitProcess(0)
    }
}
