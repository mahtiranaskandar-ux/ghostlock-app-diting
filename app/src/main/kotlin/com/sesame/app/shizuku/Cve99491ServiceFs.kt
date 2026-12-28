package com.sesame.app.shizuku

import android.os.Process
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import android.system.StructStat
import java.io.ByteArrayOutputStream
import java.io.File

/**
 * Small, strict file primitives for the Garnet/Diting run directory. Every open is
 * O_NOFOLLOW + O_CLOEXEC and every opened descriptor is fstat-checked to be a
 * regular file owned by this shell process. Sizes and modes are fixed.
 */
internal object Cve99491ServiceFs {
    fun isRegular(st: StructStat): Boolean =
        (st.st_mode and OsConstants.S_IFMT) == OsConstants.S_IFREG

    fun isDir(st: StructStat): Boolean =
        (st.st_mode and OsConstants.S_IFMT) == OsConstants.S_IFDIR

    fun isSymlink(st: StructStat): Boolean =
        (st.st_mode and OsConstants.S_IFMT) == OsConstants.S_IFLNK

    fun modeBits(st: StructStat): Int = st.st_mode and 0x1ff

    fun lstatOrNull(path: String): StructStat? = try {
        Os.lstat(path)
    } catch (_: ErrnoException) {
        null
    } catch (_: Throwable) {
        null
    }

    fun isOwnedDir(path: String, uid: Int = Process.myUid()): Boolean {
        val st = lstatOrNull(path) ?: return false
        return isDir(st) && st.st_uid == uid
    }

    fun isOwnedRegular(path: String, uid: Int = Process.myUid()): Boolean {
        val st = lstatOrNull(path) ?: return false
        return isRegular(st) && st.st_uid == uid
    }

    fun createDirExact(path: File, mode: Int): Boolean = try {
        if (Cve99491ServiceFs.lstatOrNull(path.path) != null) return false
        Os.mkdir(path.path, mode)
        Os.chmod(path.path, mode)
        val st = Os.lstat(path.path)
        isDir(st) && st.st_uid == Process.myUid() && modeBits(st) == mode
    } catch (_: Throwable) {
        false
    }

    fun writeAll(fd: java.io.FileDescriptor, bytes: ByteArray) {
        var offset = 0
        while (offset < bytes.size) {
            val n = Os.write(fd, bytes, offset, bytes.size - offset)
            if (n <= 0) throw ErrnoException("write", OsConstants.EIO)
            offset += n
        }
    }

    /** Create a new regular file exclusively with the exact mode and bytes. */
    fun createExclusive(
        path: String,
        mode: Int,
        bytes: ByteArray = ByteArray(0),
        uid: Int = Process.myUid(),
    ): Boolean {
        var fd: java.io.FileDescriptor? = null
        return try {
            val flags = OsConstants.O_WRONLY or OsConstants.O_CREAT or
                OsConstants.O_EXCL or OsConstants.O_NOFOLLOW or
                OsConstants.O_CLOEXEC
            fd = Os.open(path, flags, mode)
            val st = Os.fstat(fd)
            if (!isRegular(st) || st.st_uid != uid) {
                Os.close(fd)
                fd = null
                runCatching { File(path).delete() }
                return false
            }
            /* umask applies to open(2) creation modes; fchmod sets the exact
             * mode before the verification below. */
            Os.fchmod(fd, mode)
            val fixed = Os.fstat(fd)
            if (!isRegular(fixed) || fixed.st_uid != uid || modeBits(fixed) != mode) {
                Os.close(fd)
                fd = null
                runCatching { File(path).delete() }
                return false
            }
            if (bytes.isNotEmpty()) writeAll(fd, bytes)
            Os.fsync(fd)
            Os.close(fd)
            fd = null
            true
        } catch (_: Throwable) {
            false
        } finally {
            fd?.let { runCatching { Os.close(it) } }
        }
    }

    /** Rewrite an existing regular file in place (same inode, exact mode). */
    fun rewriteExact(
        path: String,
        mode: Int,
        bytes: ByteArray,
        uid: Int = Process.myUid(),
    ): Boolean {
        var fd: java.io.FileDescriptor? = null
        return try {
            fd = Os.open(
                path,
                OsConstants.O_WRONLY or OsConstants.O_TRUNC or
                    OsConstants.O_NOFOLLOW or OsConstants.O_CLOEXEC,
                0,
            )
            val st = Os.fstat(fd)
            if (!isRegular(st) || st.st_uid != uid) return false
            Os.fchmod(fd, mode)
            if (bytes.isNotEmpty()) writeAll(fd, bytes)
            Os.fsync(fd)
            Os.close(fd)
            fd = null
            true
        } catch (_: Throwable) {
            false
        } finally {
            fd?.let { runCatching { Os.close(it) } }
        }
    }

    /** Truncate an existing regular owned file to zero without changing mode. */
    fun truncateExisting(path: String, uid: Int = Process.myUid()): Boolean {
        var fd: java.io.FileDescriptor? = null
        return try {
            fd = Os.open(
                path,
                OsConstants.O_WRONLY or OsConstants.O_TRUNC or
                    OsConstants.O_NOFOLLOW or OsConstants.O_CLOEXEC,
                0,
            )
            val st = Os.fstat(fd)
            if (!isRegular(st) || st.st_uid != uid) return false
            Os.close(fd)
            fd = null
            true
        } catch (_: Throwable) {
            false
        } finally {
            fd?.let { runCatching { Os.close(it) } }
        }
    }

    fun readBounded(
        path: String,
        maxBytes: Int,
        expectedMode: Int? = null,
        uid: Int = Process.myUid(),
        allowTruncated: Boolean = false,
    ): ByteArray? {
        var fd: java.io.FileDescriptor? = null
        return try {
            fd = Os.open(
                path,
                OsConstants.O_RDONLY or OsConstants.O_NOFOLLOW or OsConstants.O_CLOEXEC,
                0,
            )
            val st = Os.fstat(fd)
            if (!isRegular(st) || st.st_uid != uid) return null
            if (expectedMode != null && modeBits(st) != expectedMode) return null
            if (st.st_size < 0) return null
            if (!allowTruncated && st.st_size > maxBytes.toLong()) return null
            val out = ByteArrayOutputStream()
            val buf = ByteArray(minOf(8192, maxBytes.coerceAtLeast(1)))
            var total = 0
            while (true) {
                val n = Os.read(fd, buf, 0, buf.size)
                if (n < 0) break
                if (n == 0) break
                val remaining = maxBytes - total
                val take = minOf(n, remaining)
                if (take > 0) {
                    out.write(buf, 0, take)
                    total += take
                }
                if (total >= maxBytes) break
                if (n < buf.size) break
            }
            Os.close(fd)
            fd = null
            out.toByteArray()
        } catch (_: Throwable) {
            null
        } finally {
            fd?.let { runCatching { Os.close(it) } }
        }
    }

    fun readText(
        path: String,
        maxBytes: Int,
        expectedMode: Int? = null,
        uid: Int = Process.myUid(),
        allowTruncated: Boolean = false,
    ): String? = readBounded(path, maxBytes, expectedMode, uid, allowTruncated)
        ?.toString(Charsets.UTF_8)

    fun readBoundedFile(file: File, maxBytes: Int): ByteArray? =
        readBounded(file.path, maxBytes)

    /** True when a path is an owned directory containing our marker file. */
    fun hasOwnedMarker(dir: File, markerHeader: String, uid: Int = Process.myUid()): Boolean {
        val st = lstatOrNull(dir.path) ?: return false
        if (!isDir(st) || st.st_uid != uid) return false
        val markerPath = File(dir, ".cve99491-run").path
        val mst = lstatOrNull(markerPath) ?: return false
        if (!isRegular(mst) || mst.st_uid != uid) return false
        val text = readText(markerPath, 1024, uid = uid) ?: return false
        return text.lineSequence().any { it == markerHeader }
    }

    /**
     * Remove only a private marked directory: never a symlink, never a path
     * outside the exact prefix/marker, never descending into subdirectories.
     * All files are unlinked individually; a symlink is unlinked, not followed.
     */
    fun removeOwnedRunDir(
        dir: File,
        markerHeader: String,
        uid: Int = Process.myUid(),
    ): Boolean {
        if (!hasOwnedMarker(dir, markerHeader, uid)) return false
        val entries = dir.listFiles()
        if (entries != null) {
            for (entry in entries) {
                val st = lstatOrNull(entry.path) ?: continue
                if (isDir(st)) return false
                runCatching { File(entry.path).delete() }
                if (lstatOrNull(entry.path) != null) return false
            }
        }
        val cur = lstatOrNull(dir.path) ?: return true
        if (!isDir(cur) || cur.st_uid != uid) return false
        runCatching { dir.delete() }
        return lstatOrNull(dir.path) == null
    }
}
