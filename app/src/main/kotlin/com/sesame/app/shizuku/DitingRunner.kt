package com.sesame.app.shizuku

import android.content.ComponentName
import android.content.Context
import android.content.ServiceConnection
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import com.sesame.app.BuildConfig
import com.sesame.app.data.DitingRunContract
import com.sesame.app.domain.model.DitingCommandResult
import com.sesame.app.domain.model.DitingKsuPlan
import com.sesame.app.domain.model.DitingRunResult
import com.sesame.app.domain.model.DitingStopResult
import com.sesame.app.domain.model.DitingVariant
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext
import rikka.shizuku.Shizuku
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.coroutines.resume

/**
 * The Diting/Garnet UserService boundary.
 *
 * The temporary-root variant keeps its UserService binding alive after
 * `startDiting` reports success, because the rootserver command channel is
 * served by that same shell-uid process. The KSU handoff variant ends its
 * binding as soon as the service reports the final verdict. A dropped binder
 * after launch is never retried: one attempt per boot is the contract.
 */
class DitingRunner(private val context: Context) {
    private var active: Session? = null

    fun hasActiveSession(): Boolean = active?.alive == true

    /** Reads the shell-side Diting preflight facts through a short bind. */
    suspend fun readFacts(): Array<String>? = withContext(Dispatchers.IO) {
        val current = active
        if (current != null && current.alive) {
            return@withContext runCatching { current.service.readDitingFacts() }.getOrNull()
        }
        val bound = bindOnce() ?: return@withContext null
        try {
            runCatching { bound.service.readDitingFacts() }.getOrNull()
        } finally {
            bound.release()
        }
    }

    /**
     * Launches one Diting variant with the service-owned fixed argv. The
     * returned [Started] carries the decoded result, whether the service
     * actually launched the binary, and the retained session for a successful
     * temporary-root run.
     */
    suspend fun start(
        variant: DitingVariant,
        bootId: String,
        plan: DitingKsuPlan?,
        onLog: (String) -> Unit,
    ): Started {
        if (hasActiveSession()) {
            return Started(
                result = DitingRunResult(
                    code = 1,
                    message = "a Diting rootserver session is already active; stop it first",
                ),
                launched = false,
                session = null,
            )
        }
        val ksuPlan = if (variant == DitingVariant.KSU_HANDOFF) {
            if (plan == null) {
                return Started(
                    result = DitingRunResult(
                        code = DitingRunContract.NOT_STARTED,
                        message = "missing KSU payload plan",
                    ),
                    launched = false,
                    session = null,
                )
            }
            arrayOf(plan.libksudSpec, plan.libksudSha256, plan.koSpec, plan.koSha256)
        } else {
            emptyArray()
        }
        val internal = startInternal(variant, bootId, ksuPlan, onLog)
        val raw = internal.logs
        val decoded = DitingRunner.decodeStartResult(
            variant = variant,
            exitCode = internal.exitCode,
            resultLine = raw.lastOrNull { DitingRunContract.isRunResultLine(it) },
            rawLogs = raw,
        )
        val launched = decoded.code != DitingRunContract.NOT_STARTED
        val success = decoded.code == 0 && decoded.proofOk
        if (!success) {
            runCatching { internal.binding.release() }
            return Started(decoded, launched, null)
        }
        if (variant == DitingVariant.ROOTSERVER) {
            val session = Session(variant, internal.binding)
            active = session
            return Started(decoded, launched = true, session = session)
        }
        runCatching { internal.binding.release() }
        return Started(decoded, launched = true, session = null)
    }

    suspend fun command(command: String): DitingCommandResult = withContext(Dispatchers.IO) {
        val session = active
        if (session == null || !session.alive) {
            return@withContext DitingCommandResult(
                ok = false,
                message = "no active Diting rootserver session",
            )
        }
        try {
            DitingRunContract.decodeCommandResult(session.service.ditingCommand(command))
        } catch (error: Throwable) {
            DitingCommandResult(
                ok = false,
                message = error.message ?: "Diting command failed",
            )
        }
    }

    /** Stops the active rootserver; without one, asks the service to sweep
     * stale owned run directories. Always releases the binding it used. */
    suspend fun stop(): DitingStopResult = withContext(Dispatchers.IO) {
        val session = active
        active = null
        if (session != null) {
            val result = try {
                DitingRunContract.decodeStopResult(session.service.stopDiting())
            } catch (error: Throwable) {
                DitingStopResult(false, error.message ?: "Diting stop failed")
            } finally {
                session.close()
            }
            return@withContext result
        }
        val bound = bindOnce()
            ?: return@withContext DitingStopResult(false, "Shizuku UserService did not connect")
        try {
            val text = runCatching { bound.service.stopDiting() }.getOrNull()
                ?: return@withContext DitingStopResult(false, "Diting stop call failed")
            DitingRunContract.decodeStopResult(text)
        } finally {
            bound.release()
        }
    }

    fun close() {
        val session = active
        active = null
        session?.close()
    }

    private data class StartedInternal(
        val exitCode: Int,
        val logs: List<String>,
        val binding: Binding,
    )

    private suspend fun startInternal(
        variant: DitingVariant,
        bootId: String,
        ksuPlan: Array<String>,
        onLog: (String) -> Unit,
    ): StartedInternal = suspendCancellableCoroutine { continuation ->
        val args = userServiceArgs()
        val handler = Handler(Looper.getMainLooper())
        val settled = AtomicBoolean(false)
        lateinit var connection: ServiceConnection
        val limiter = LogLimiter(onLog)
        val timeout = Runnable {
            if (settled.compareAndSet(false, true) && continuation.isActive) {
                onLog("<s> error: Diting service callback timed out")
                runCatching { Shizuku.unbindUserService(args, connection, true) }
                handler.removeCallbacksAndMessages(null)
                continuation.resume(
                    StartedInternal(
                        exitCode = 1,
                        logs = limiter.snapshot(),
                        binding = Binding(IGhostlockUserService.Stub.asInterface(null), args, connection) {
                            runCatching { Shizuku.unbindUserService(args, connection, false) }
                        },
                    ),
                )
            }
        }
        connection = object : ServiceConnection {
            override fun onServiceConnected(name: ComponentName, binder: IBinder) {
                handler.removeCallbacks(timeout)
                val service = IGhostlockUserService.Stub.asInterface(binder)
                val binding = Binding(service, args, this)
                val callback = object : IGhostlockCallback.Stub() {
                    override fun onLog(line: String) {
                        limiter.record(line)
                        limiter.forward(line)
                    }

                    override fun onComplete(exitCode: Int) {
                        if (!settled.compareAndSet(false, true)) return
                        val logs = limiter.snapshot()
                        handler.removeCallbacks(timeout)
                        if (continuation.isActive) {
                            continuation.resume(
                                StartedInternal(exitCode, logs, binding),
                            )
                        } else {
                            binding.release()
                        }
                    }
                }
                runCatching {
                    service.startDiting(variant.route, bootId, ksuPlan, callback)
                }.onFailure { error ->
                    if (settled.compareAndSet(false, true)) {
                        limiter.record("<s> error: ${error.message}")
                        val logs = limiter.snapshot()
                        binding.release()
                        if (continuation.isActive) {
                            continuation.resume(
                                StartedInternal(
                                    exitCode = DitingRunContract.NOT_STARTED,
                                    logs = logs,
                                    binding = binding,
                                ),
                            )
                        }
                    }
                }
            }

            override fun onServiceDisconnected(name: ComponentName) {
                if (settled.compareAndSet(false, true)) {
                    limiter.record("<s> error: Shizuku UserService disconnected during Diting start")
                    val logs = limiter.snapshot()
                    handler.removeCallbacks(timeout)
                    runCatching { Shizuku.unbindUserService(args, this, true) }
                    if (continuation.isActive) {
                        continuation.resume(
                            StartedInternal(
                                exitCode = 1,
                                logs = logs,
                                binding = Binding(
                                    IGhostlockUserService.Stub.asInterface(null),
                                    args,
                                    this,
                                ) {
                                    runCatching { Shizuku.unbindUserService(args, this, false) }
                                },
                            ),
                        )
                    }
                }
            }
        }
        continuation.invokeOnCancellation {
            handler.removeCallbacks(timeout)
            if (settled.compareAndSet(false, true)) {
                runCatching { Shizuku.unbindUserService(args, connection, false) }
            }
        }
        runCatching { Shizuku.bindUserService(args, connection) }
            .onFailure { error ->
                handler.removeCallbacks(timeout)
                if (settled.compareAndSet(false, true)) {
                    limiter.record("<s> error: cannot bind Shizuku UserService: ${error.message}")
                    if (continuation.isActive) {
                        continuation.resume(
                            StartedInternal(
                                exitCode = DitingRunContract.NOT_STARTED,
                                logs = limiter.snapshot(),
                                binding = Binding(
                                    IGhostlockUserService.Stub.asInterface(null),
                                    args,
                                    connection,
                                ) {
                                    runCatching { Shizuku.unbindUserService(args, connection, false) }
                                },
                            ),
                        )
                    }
                }
            }
        handler.postDelayed(timeout, START_TIMEOUT_MS)
    }

    private suspend fun bindOnce(): Binding? = suspendCancellableCoroutine { continuation ->
        val args = userServiceArgs()
        val handler = Handler(Looper.getMainLooper())
        val connected = AtomicBoolean(false)
        lateinit var connection: ServiceConnection
        val timeout = Runnable {
            if (!connected.get() && continuation.isActive) {
                runCatching { Shizuku.unbindUserService(args, connection, true) }
                continuation.resume(null)
            }
        }
        connection = object : ServiceConnection {
            override fun onServiceConnected(name: ComponentName, binder: IBinder) {
                connected.set(true)
                handler.removeCallbacks(timeout)
                val service = IGhostlockUserService.Stub.asInterface(binder)
                if (continuation.isActive) {
                    continuation.resume(Binding(service, args, this))
                } else {
                    runCatching { Shizuku.unbindUserService(args, this, true) }
                }
            }

            override fun onServiceDisconnected(name: ComponentName) {
                handler.removeCallbacks(timeout)
                if (continuation.isActive) continuation.resume(null)
            }
        }
        continuation.invokeOnCancellation {
            handler.removeCallbacks(timeout)
            runCatching { Shizuku.unbindUserService(args, connection, false) }
        }
        runCatching { Shizuku.bindUserService(args, connection) }.onFailure {
            handler.removeCallbacks(timeout)
            if (continuation.isActive) continuation.resume(null)
        }
        handler.postDelayed(timeout, CONNECT_TIMEOUT_MS)
    }

    private fun userServiceArgs(): Shizuku.UserServiceArgs =
        Shizuku.UserServiceArgs(
            ComponentName(context.packageName, GhostlockUserService::class.java.name),
        )
            .daemon(false)
            .processNameSuffix("ghostlock")
            .debuggable(false)
            .version(BuildConfig.VERSION_CODE)

    private class Binding(
        val service: IGhostlockUserService,
        val args: Shizuku.UserServiceArgs,
        val connection: ServiceConnection,
        private val unbinder: () -> Unit = {},
    ) {
        private val released = AtomicBoolean(false)

        fun release() {
            if (!released.compareAndSet(false, true)) return
            runCatching { Shizuku.unbindUserService(args, connection, true) }
            unbinder()
        }
    }

    private class LogLimiter(private val onLog: (String) -> Unit) {
        private val lines = ArrayList<String>()
        private var forwardedBytes = 0
        private var overflowNoted = false

        @Synchronized
        fun record(line: String) {
            if (lines.size < MAX_RECORDED_LINES) {
                lines += line.take(MAX_LINE_CHARS)
            }
        }

        @Synchronized
        fun snapshot(): List<String> = lines.toList()

        @Synchronized
        fun forward(line: String) {
            /* The structured result marker is decoded from the raw record; it
             * must never be shown in the user-facing log sheet. */
            if (DitingRunContract.isRunResultLine(line)) return
            val trimmed = DitingRunner.truncateLogLine(line)
            val size = trimmed.toByteArray(Charsets.UTF_8).size
            if (forwardedBytes + size > MAX_FORWARD_BYTES) {
                if (!overflowNoted) {
                    overflowNoted = true
                    onLog("<s> Diting log truncated at ${MAX_FORWARD_BYTES} bytes")
                }
                return
            }
            forwardedBytes += size
            onLog(trimmed)
        }
    }

    class Started internal constructor(
        val result: DitingRunResult,
        val launched: Boolean,
        val session: Session?,
    )

    class Session internal constructor(
        val variant: DitingVariant,
        private val binding: Binding,
    ) {
        internal val service: IGhostlockUserService get() = binding.service
        @Volatile
        internal var alive: Boolean = true
        private val closed = AtomicBoolean(false)

        internal fun markDead() {
            alive = false
        }

        fun close() {
            alive = false
            if (closed.compareAndSet(false, true)) binding.release()
        }
    }

    companion object {
        private const val CONNECT_TIMEOUT_MS = 3_000L
        private const val START_TIMEOUT_MS = 245_000L
        private const val MAX_LINE_CHARS = 4_096
        private const val MAX_FORWARD_BYTES = 512 * 1024
        private const val MAX_RECORDED_LINES = 512

        internal fun truncateLogLine(line: String, max: Int = MAX_LINE_CHARS): String =
            if (line.length <= max) line else line.take(max) + " …[truncated]"

        /**
         * Pure result/proof gate shared by the runner and host tests. A
         * success requires both the service's success flag and an observed
         * `uid=0` proof line (`id` or `su -c id` output).
         */
        internal fun decodeStartResult(
            variant: DitingVariant,
            exitCode: Int,
            resultLine: String?,
            rawLogs: List<String>,
        ): DitingRunResult {
            val decoded = resultLine?.let { DitingRunContract.decodeRunResult(it) }
                ?: DitingRunResult(
                    code = exitCode,
                    message = if (exitCode == 0) "Diting started but reported no result line"
                    else "Diting failed (exit code=$exitCode)",
                )
            if (decoded.code != 0) return decoded
            val uidZero = rawLogs.any {
                !DitingRunContract.isRunResultLine(it) &&
                    DitingRunContract.parseUidZero(it)
            }
            if (!decoded.proofOk || !uidZero) {
                return decoded.copy(
                    code = 1,
                    proofOk = false,
                    message = "uid 0 proof missing for ${variant.route}",
                )
            }
            return decoded
        }
    }
}
