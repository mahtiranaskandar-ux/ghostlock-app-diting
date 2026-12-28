package com.sesame.app.data

import java.io.File
import java.nio.charset.StandardCharsets
import java.security.SecureRandom
import java.util.Base64

/**
 * The lifecycle contract for one Diting run directory and one attempt per boot.
 *
 * Independent from the timer's [TimerBootContract] preference: a timer attempt
 * must not refuse Diting and a Diting attempt must not refuse the timer. The
 * run directory is shell-owned, has a random nonce, is created 0711, and only
 * a directory carrying our marker is ever cleaned by the service.
 */
object DitingRunContract {
    /** Dedicated preference key; never shared with timer's `timer_attempt_boot_id`. */
    const val PrefDitingAttemptBoot = "diting_attempt_boot_id"

    const val MARKER_HEADER = "ghostlock-diting-run-v1"
    const val MAX_STALE_DIRS = 8
    const val COMMAND_TIMEOUT_MS = 10_000L
    const val CLOCK_POLL_MS = 50L
    const val ROOTSERVER_START_TIMEOUT_MS = 45_000L
    const val NO_KSU_PARENT_TIMEOUT_MS = 45_000L
    const val KSU_PARENT_TIMEOUT_MS = 210_000L
    const val STOP_WAIT_MS = 5_000L
    const val BOOT_ID_MAX_BYTES = 128

    /** Returned when the service refused before launching the Diting binary;
     * the boot preference is cleared only for this outcome (a launched run is
     * armed even if it fails). */
    const val NOT_STARTED = -2

    /** Returned when the same-boot guard refuses a second Diting attempt; the
     * armed preference is kept, because the previous attempt may have run. */
    const val REFUSED = 4

    private val random = SecureRandom()

    fun allowsRun(lastAttemptBootId: String?, currentBootId: String): Boolean =
        lastAttemptBootId.isNullOrBlank() || lastAttemptBootId != currentBootId

    /** Stale cleanup may only remove a directory under the exact Diting prefix. */
    fun isOwnedRunDirName(name: String): Boolean =
        name.startsWith("ghostlock-diting-") && Diting99491.isValidRunDirName(name)

    fun markerText(variant: com.sesame.app.domain.model.DitingVariant, bootId: String, nonce: String): String =
        buildString {
            appendLine(MARKER_HEADER)
            appendLine("variant=${variant.route}")
            appendLine("boot_id=${bootId.take(Diting99491.MAX_PROOF_BYTES)}")
            appendLine("nonce=$nonce")
        }

    fun markerMatches(text: String, nonce: String): Boolean =
        text.lineSequence().any { it == MARKER_HEADER } &&
            text.lineSequence().any { it == "nonce=$nonce" }

    fun newNonce(): String {
        val bytes = ByteArray(18)
        random.nextBytes(bytes)
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)
    }

    fun runDirName(nonce: String): String = "ghostlock-diting-$nonce"

    fun runDir(nonce: String, base: File = File("/data/local/tmp")): File =
        File(base, runDirName(nonce))

    /** Expected modes by file name; checks use exact bit masks on the low 0777 bits. */
    fun expectedMode(name: String): Int = when (name) {
        Diting99491.RUN_MARKER,
        Diting99491.FILE_SRV_LOG,
        Diting99491.FILE_CHILD_OUT,
        Diting99491.FILE_EXEC_OUT,
        Diting99491.FILE_SH_OUT,
        Diting99491.FILE_KSU_OUT,
        Diting99491.FILE_PARENT_LOG -> Diting99491.MODE_LOG

        Diting99491.FILE_CMD,
        Diting99491.FILE_CMD_OUT,
        Diting99491.FILE_CMD_STATUS,
        Diting99491.FILE_KSU_CFG,
        Diting99491.FILE_GO_FLAG -> Diting99491.MODE_CHANNEL

        Diting99491.FILE_SYMS,
        Diting99491.FILE_LIBKSUD,
        Diting99491.FILE_KO,
        Diting99491.FILE_PATCHED_KO -> Diting99491.MODE_INPUT

        Diting99491.BIN_ROOTSERVER,
        Diting99491.BIN_KSU -> Diting99491.MODE_BINARY

        else -> Diting99491.MODE_LOG
    }

    /** The pre-created files the parent/child protocol requires before launch. */
    fun precreateFiles(): List<String> =
        Diting99491.channelFiles +
            Diting99491.proofFiles +
            listOf(
                Diting99491.FILE_SRV_LOG,
                Diting99491.FILE_KSU_CFG,
                Diting99491.FILE_GO_FLAG,
                Diting99491.FILE_PARENT_LOG,
                Diting99491.RUN_MARKER,
            )

    fun commandLine(command: String): String? {
        val cleaned = command.trimEnd('\r', '\n')
        if (!Diting99491.isValidCommand(cleaned)) return null
        return cleaned + "\n"
    }

    /** Parse `rc=<decimal waitpid status>` or `rc=-1 errno=<n>` from cmd.status. */
    fun parseStatus(text: String): DitingStatusLine? {
        val line = text.lineSequence().map { it.trim() }.firstOrNull { it.isNotEmpty() } ?: return null
        val ok = Regex("^rc=(-?\\d+)(?: errno=(\\d+))?$").matchEntire(line) ?: return null
        val rc = ok.groupValues[1].toIntOrNull() ?: return null
        val errno = ok.groupValues.getOrNull(2)?.toIntOrNull()
        return DitingStatusLine(rc, errno)
    }

    fun truncateOutput(text: String, maxBytes: Int = Diting99491.MAX_OUTPUT_BYTES): String {
        val bytes = text.toByteArray(StandardCharsets.UTF_8)
        if (bytes.size <= maxBytes) return text
        return String(bytes, 0, maxBytes, StandardCharsets.UTF_8) + "\n[output truncated]"
    }

    /** Normalized waitpid status helpers, matching C's `WIFEXITED`/`WEXITSTATUS`. */
    fun exitedZero(status: Int): Boolean = (status and 0x7f) == 0 && ((status ushr 8) and 0xff) == 0
    fun exitCode(status: Int): Int = (status ushr 8) and 0xff
    fun signaled(status: Int): Boolean = (status and 0x7f) != 0

    fun encodeCommandResult(result: com.sesame.app.domain.model.DitingCommandResult): String {
        val out = Base64.getEncoder().encodeToString(result.output.toByteArray(StandardCharsets.UTF_8))
        return buildString {
            appendLine("ok=${if (result.ok) "1" else "0"}")
            appendLine("exit=${result.exitCode ?: ""}")
            appendLine("status=${result.status.replace('\n', ' ').replace('\r', ' ').take(240)}")
            appendLine("message=${result.message.replace('\n', ' ').replace('\r', ' ').take(480)}")
            append("output=$out")
        }
    }

    fun decodeCommandResult(text: String): com.sesame.app.domain.model.DitingCommandResult {
        val map = HashMap<String, String>()
        for (line in text.lineSequence()) {
            val at = line.indexOf('=')
            if (at > 0) map[line.substring(0, at)] = line.substring(at + 1)
        }
        val output = map["output"]?.let { encoded ->
            runCatching {
                String(Base64.getDecoder().decode(encoded), StandardCharsets.UTF_8)
            }.getOrDefault("")
        }.orEmpty()
        return com.sesame.app.domain.model.DitingCommandResult(
            ok = map["ok"] == "1",
            exitCode = map["exit"]?.toIntOrNull(),
            status = map["status"].orEmpty(),
            output = output,
            message = map["message"].orEmpty(),
        )
    }

    fun encodeStopResult(result: com.sesame.app.domain.model.DitingStopResult): String =
        "ok=${if (result.ok) "1" else "0"}\n" +
            "message=${result.message.replace('\n', ' ').replace('\r', ' ').take(480)}"

    fun decodeStopResult(text: String): com.sesame.app.domain.model.DitingStopResult {
        val ok = text.lineSequence().any { it == "ok=1" }
        val message = text.lineSequence()
            .firstOrNull { it.startsWith("message=") }
            ?.removePrefix("message=")
            .orEmpty()
        return com.sesame.app.domain.model.DitingStopResult(ok, message)
    }

    /** Structured final outcome line carried through the callback log. */
    const val RUN_RESULT_MARKER = "\u001eDITING_RESULT"

    fun encodeRunResult(result: com.sesame.app.domain.model.DitingRunResult): String =
        RUN_RESULT_MARKER +
            " code=${result.code}" +
            " proof=${if (result.proofOk) 1 else 0}" +
            " boot_mismatch=${if (result.bootMismatch) 1 else 0}" +
            " run_dir=${result.runDir.orEmpty()}" +
            " message=${result.message.replace('\n', ' ').replace('\r', ' ').take(480)}"

    fun isRunResultLine(line: String): Boolean = line.startsWith(RUN_RESULT_MARKER)

    fun decodeRunResult(text: String): com.sesame.app.domain.model.DitingRunResult? {
        if (!isRunResultLine(text)) return null
        val rest = text.removePrefix(RUN_RESULT_MARKER).trimStart()
        val matched = Regex(
            "^code=(-?\\d+) proof=([01]) boot_mismatch=([01]) run_dir=(\\S*) message=(.*)$",
        ).matchEntire(rest) ?: return null
        return com.sesame.app.domain.model.DitingRunResult(
            code = matched.groupValues[1].toIntOrNull() ?: return null,
            runDir = matched.groupValues[3].takeIf { it.isNotEmpty() },
            proofOk = matched.groupValues[2] == "1",
            bootMismatch = matched.groupValues[4] == "1",
            message = matched.groupValues[5],
        )
    }

    /** The proof password: an `id`/`su -c id` output carrying uid 0. */
    fun parseUidZero(text: String): Boolean =
        Regex("(?:^|\\s)uid=0(?:\\(|\\s|$)").containsMatchIn(text)

    private fun fields(line: String): Map<String, String> {
        val map = HashMap<String, String>()
        for (token in line.split(' ', '\t')) {
            val at = token.indexOf('=')
            if (at > 0) map[token.substring(0, at)] = token.substring(at + 1)
        }
        return map
    }

    /** `CHILD uid=0 euid=0 gid=0 pid=...` written by the final stage. */
    fun parseChildProof(text: String): Boolean {
        val line = text.lineSequence().firstOrNull { it.startsWith("CHILD ") } ?: return false
        val f = fields(line)
        return f["uid"] == "0" && f["euid"] == "0" && f["gid"] == "0"
    }

    /** `ROOTSERVER uid=0 euid=0 gid=0 pid=... enforce=1` from rs_proof. */
    fun parseRootserverProof(text: String): Boolean {
        val line = text.lineSequence().firstOrNull { it.startsWith("ROOTSERVER ") } ?: return false
        val f = fields(line)
        return f["uid"] == "0" && f["euid"] == "0" && f["gid"] == "0" &&
            f["enforce"] == "1"
    }

    fun parseKsuDone(text: String): Boolean =
        text.lineSequence().any { it.trim() == "KSU_DONE rc=0" }

    fun parseRootserverExit(text: String): Boolean =
        text.lineSequence().any {
            it.startsWith("ROOTSERVER_EXIT") || it.startsWith("SRV exit ")
        }

    /** Extract the rootserver pid from the ROOTSERVER proof line, when present. */
    fun parseRootserverPid(text: String): Int? {
        val line = text.lineSequence().firstOrNull { it.startsWith("ROOTSERVER ") } ?: return null
        return fields(line)["pid"]?.toIntOrNull()?.takeIf { it > 1 }
    }
}

data class DitingStatusLine(val rc: Int, val errno: Int? = null) {
    val completed: Boolean get() = rc >= 0
    val ok: Boolean get() = rc >= 0 && DitingRunContract.exitedZero(rc)
    val exitCode: Int get() = if (rc >= 0) DitingRunContract.exitCode(rc) else -1
}
