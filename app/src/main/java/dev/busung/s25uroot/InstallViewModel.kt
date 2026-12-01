package dev.busung.s25uroot

import android.app.Application
import android.os.SystemClock
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.io.File
import java.io.InputStream
import java.security.MessageDigest
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

enum class InstallPhase {
    Checking,
    Ready,
    Downloading,
    Exploiting,
    LoadingKernelSu,
    Installed,
    Failed,
}

data class InstallUiState(
    val phase: InstallPhase = InstallPhase.Checking,
    val message: String = "",
    val probeOutput: String = "",
    val log: String = "",
) {
    val busy: Boolean
        get() = phase in setOf(
            InstallPhase.Checking,
            InstallPhase.Downloading,
            InstallPhase.Exploiting,
            InstallPhase.LoadingKernelSu,
        )

}

data class TargetCatalogUiState(
    val loading: Boolean = false,
    val profiles: List<TargetProfile> = emptyList(),
    val error: String? = null,
)

private data class CommandResult(val code: Int, val output: String)

/**
 * Payloads are truncated to a fixed release size, so a rebuild of a target --
 * or a different target padded to the same size -- has exactly the length of
 * whatever is already staged, and would keep running in its place.  Compare
 * content instead.
 */
internal fun stagedFileIsCurrent(staged: File, source: File): Boolean {
    if (!staged.exists()) return false
    val stagedDigest = sha256OrNull(staged) ?: return false
    return stagedDigest == sha256OrNull(source)
}

private fun sha256OrNull(file: File): String? = runCatching {
    file.inputStream().use { input ->
        val digest = MessageDigest.getInstance("SHA-256")
        val buffer = ByteArray(8192)
        while (true) {
            val count = input.read(buffer)
            if (count < 0) break
            digest.update(buffer, 0, count)
        }
        digest.digest().joinToString("") { "%02x".format(it) }
    }
}.getOrNull()

private data class ExploitTimeout(
    val attempts: String,
    val p0TimeoutSec: String,
    val attemptTimeoutSec: String,
    val stallMillis: Long,
    val totalMillis: Long,
)

class InstallViewModel(application: Application) : AndroidViewModel(application) {
    private val app = application
    private val repository = PayloadRepository(application)
    private val historyStore = InstallHistoryStore(application)
    private val mutableState = MutableStateFlow(InstallUiState())
    private val mutableHistory = MutableStateFlow(historyStore.closeInterruptedRuns())
    private val mutableTargetCatalog = MutableStateFlow(TargetCatalogUiState())
    private var discoveryJob: Job? = null
    private var installJob: Job? = null
    private var activeHistoryEntry: InstallHistoryEntry? = null
    val state: StateFlow<InstallUiState> = mutableState.asStateFlow()
    val history: StateFlow<List<InstallHistoryEntry>> = mutableHistory.asStateFlow()
    val targetCatalog: StateFlow<TargetCatalogUiState> = mutableTargetCatalog.asStateFlow()

    init {
        refresh()
    }

    fun refresh() {
        if (installJob?.isActive == true) return
        mutableHistory.value = historyStore.load()
        discoveryJob?.cancel()
        discoveryJob = viewModelScope.launch(Dispatchers.IO) {
            val label = AppPreferences.kernelSuLabel(app)
            val probe = NativeProbe.run()
            // install() cancels discovery, but the blocking JNI probe is not
            // cancellable, so this coroutine can resume after install() has set
            // its own phase. Bail before overwriting install's state.
            if (!isActive) return@launch
            if (detectInstalled()) {
                mutableState.value = InstallUiState(
                    phase = InstallPhase.Installed,
                    message = app.getString(R.string.status_ksu_active, label),
                    probeOutput = probe,
                    log = probe,
                )
                return@launch
            }
            try {
                val profile = repository.resolveTarget(DeviceSnapshot.current())
                mutableState.value = InstallUiState(
                    phase = InstallPhase.Ready,
                    message = app.getString(R.string.status_not_installed),
                    probeOutput = probe,
                    log = "$probe\n${app.getString(R.string.log_profile, profile.profileId)}",
                )
            } catch (error: Throwable) {
                mutableState.value = InstallUiState(
                    phase = InstallPhase.Failed,
                    message = app.getString(R.string.status_support_failed),
                    probeOutput = probe,
                    log = "$probe\n[-] ${error.message ?: error.javaClass.simpleName}",
                )
            }
        }
    }

    fun deleteHistoryEntries(ids: Collection<String>) {
        val runningId = activeHistoryEntry?.id
        val toDelete = ids.filterNot { it == runningId }
        if (toDelete.isEmpty()) return
        toDelete.forEach(historyStore::delete)
        mutableHistory.value = mutableHistory.value.filterNot { it.id in toDelete }
    }

    fun loadTargetCatalog() {
        if (mutableTargetCatalog.value.loading) return
        viewModelScope.launch(Dispatchers.IO) {
            mutableTargetCatalog.value = TargetCatalogUiState(loading = true)
            mutableTargetCatalog.value = try {
                TargetCatalogUiState(
                    profiles = repository.loadTargets().sortedWith(
                        compareBy(
                            TargetProfile::displayName,
                            TargetProfile::profileId,
                        ),
                    ),
                )
            } catch (error: Throwable) {
                TargetCatalogUiState(error = error.message ?: error.javaClass.simpleName)
            }
        }
    }

    fun install(profileId: String? = null) {
        if (installJob?.isActive == true) return
        discoveryJob?.cancel()
        installJob = viewModelScope.launch(Dispatchers.IO) {
            mutableState.value = InstallUiState(
                phase = InstallPhase.Checking,
                probeOutput = mutableState.value.probeOutput,
            )
            startHistory()
            val label = AppPreferences.kernelSuLabel(app)
            try {
                if (shizukuEnabled()) {
                    appendLog(app.getString(R.string.log_shizuku_prepare))
                    if (!ShizukuController.isRunning() && !ShizukuController.pingUntilRunning()) {
                        error(app.getString(R.string.error_shizuku_unavailable))
                    }
                    if (!ShizukuController.isGranted() && !ShizukuController.requestPermission()) {
                        error(app.getString(R.string.error_shizuku_permission))
                    }
                    appendLog(app.getString(R.string.log_shizuku_permission))
                }
                setPhase(InstallPhase.Checking, app.getString(R.string.status_checking_github))
                val profile = if (profileId == null) {
                    repository.resolveTarget(DeviceSnapshot.current())
                } else {
                    repository.resolveTarget(profileId)
                }
                appendLog(app.getString(R.string.log_profile, profile.profileId))
                updateHistoryProfile(profile.profileId)

                setPhase(InstallPhase.Downloading, app.getString(R.string.status_downloading_payload))
                val payloads = repository.download(profile) { appendLog("[*] $it") }
                appendLog(app.getString(R.string.log_download_verified))

                setPhase(InstallPhase.Exploiting, app.getString(R.string.status_exploit_running))
                executeExploit(payloads.exploit)

                setPhase(InstallPhase.LoadingKernelSu, app.getString(R.string.status_ksu_loading, label))
                installKernelSu(payloads)

                setPhase(InstallPhase.Installed, app.getString(R.string.status_ksu_active, label))
                appendLog(app.getString(R.string.log_install_complete))
                finishHistory(InstallRunResult.Succeeded)
            } catch (error: Throwable) {
                appendLog("[-] ${error.message ?: error.javaClass.simpleName}")
                setPhase(InstallPhase.Failed, app.getString(R.string.status_install_failed))
                cleanupTempArtifacts()
                finishHistory(InstallRunResult.Failed)
            }
        }
    }

    private suspend fun executeExploit(payload: File) {
        val shizuku = shizukuEnabled()
        val logFile = if (shizuku) File(SHIZUKU_LOG_PATH) else File(app.filesDir, "exploit.log")
        if (shizuku) {
            ShizukuController.exec(arrayOf("rm", "-f", SHIZUKU_LOG_PATH)).waitFor()
        } else {
            logFile.delete()
        }
        val helper = helperFile()
        if (!shizuku) {
            require(helper.canExecute()) { app.getString(R.string.error_helper_unavailable) }
        }
        val logPrefix = mutableState.value.log
        val bootToken = currentBootToken()
        val timeout = exploitTimeout()
        val process = if (shizuku) {
            val stagedPayload = shizukuStage(payload, SHIZUKU_PAYLOAD_PATH, "755")
            ShizukuController.exec(
                arrayOf("/system/bin/sh", "-c", "true"),
                shizukuEnvironment(timeout, bootToken, stagedPayload.absolutePath, helper.absolutePath),
            )
        } else {
            val umhHelper = stageUmhHelper(helper)
            val processBuilder = ProcessBuilder(
                helper.absolutePath,
                "--run-payload",
                payload.absolutePath,
                umhHelper.absolutePath,
                logFile.absolutePath,
            ).redirectErrorStream(true)
            processBuilder.environment().apply {
                put("EXPLOIT_ATTEMPTS", timeout.attempts)
                put("P0_ATTEMPT_TIMEOUT_SEC", timeout.p0TimeoutSec)
                put("EXPLOIT_ATTEMPT_TIMEOUT_SEC", timeout.attemptTimeoutSec)
                cachedP0Offset(bootToken)?.let { put(P0_OFFSET_ENV, it) }
            }
            processBuilder.start()
        }
        val captured = StringBuilder()
        val readLog: () -> String = if (shizuku) {
            { drainProcessOutput(process, captured) }
        } else {
            {
                // Drain the child's stdout/stderr pipes even though the helper
                // writes its own log to logFile: an undrained pipe blocks the
                // helper once the 64 KiB kernel pipe buffer fills.
                drainProcessOutput(process, captured)
                logFile.readTextIfPresent()
            }
        }

        try {
            val startedAt = SystemClock.elapsedRealtime()
            var lastProgressAt = startedAt
            var lastRawLog = ""
            while (process.isAlive) {
                val rawLog = readLog()
                if (rawLog != lastRawLog) {
                    cacheP0Offset(bootToken, rawLog)
                    publishExploitLog(logPrefix, rawLog)
                    lastRawLog = rawLog
                    lastProgressAt = SystemClock.elapsedRealtime()
                }
                val now = SystemClock.elapsedRealtime()
                require(now - lastProgressAt < timeout.stallMillis) {
                    app.getString(R.string.error_exploit_stalled)
                }
                require(now - startedAt < timeout.totalMillis) {
                    app.getString(R.string.error_exploit_timeout)
                }
                delay(if (shizuku) SHIZUKU_LOG_POLL_INTERVAL else LOG_POLL_INTERVAL)
            }

            val exitCode = process.waitFor()
            val rawLog = readLog()
            cacheP0Offset(bootToken, rawLog)
            publishExploitLog(logPrefix, rawLog)
            val earlyOutput = readProcessOutput(process, shizuku).trim()
            require(exitCode == 0) {
                app.getString(
                    R.string.error_payload_exit,
                    exitCode,
                    earlyOutput.takeIf(String::isNotBlank)?.let { " ($it)" } ?: "",
                )
            }
            require(rawLog.contains("exploit completed") && rawLog.contains("done=1 root=1")) {
                app.getString(R.string.error_success_marker)
            }
        } finally {
            if (process.isAlive) {
                process.destroy()
                delay(500.milliseconds)
                if (process.isAlive) process.destroyForcibly()
            }
        }
        appendLog(app.getString(R.string.log_bootstrap_root))
    }

    private fun drainProcessOutput(process: Process, buffer: StringBuilder): String {
        return try {
            drainStream(process.inputStream, buffer)
            drainStream(process.errorStream, buffer)
            buffer.toString()
        } catch (_: Throwable) {
            buffer.toString()
        }
    }

    private fun drainStream(stream: InputStream, buffer: StringBuilder) {
        val data = ByteArray(4096)
        while (stream.available() > 0) {
            val count = stream.read(data)
            if (count <= 0) break
            buffer.append(String(data, 0, count, Charsets.UTF_8))
        }
    }

    private fun publishExploitLog(prefix: String, rawLog: String) {
        mutableState.value = mutableState.value.copy(
            log = listOf(prefix, stripAnsi(rawLog))
                .filter(String::isNotBlank)
                .joinToString("\n"),
        )
        updateHistoryLog()
    }

    private fun installKernelSu(payloads: VerifiedPayloads) {
        val label = AppPreferences.kernelSuLabel(app)
        if (shizukuEnabled()) {
            shizukuStage(payloads.kernelSu, SHIZUKU_KSUD_PATH, "755")
            shizukuStage(payloads.kernelSu, SHIZUKU_KSUD_STAGE_PATH, "755")
            appendLog(app.getString(R.string.log_ksu_staged, label))
        } else {
            val source = shellQuote(payloads.kernelSu.absolutePath)
            val stageCommand =
                "/system/bin/cp $source /data/local/tmp/ksud-s25u-kdp && " +
                    "/system/bin/cp $source /data/local/tmp/.ksud-stage && " +
                    "/system/bin/chmod 755 /data/local/tmp/ksud-s25u-kdp /data/local/tmp/.ksud-stage"
            val stage = runHelper("-c", stageCommand)
            require(stage.code == 0) { app.getString(R.string.error_ksu_stage, label, stage.output) }
            appendLog(app.getString(R.string.log_ksu_staged, label))
        }

        // KernelSU skips a module that carries a `disable` file, so flipping the
        // module state only has to land before late-load starts.  A failure here
        // is logged, not thrown: the payload already ran, and giving up now would
        // throw away a good run over a module directory that refused a write.
        val disableModules = AppPreferences.disableModulesOnInstall(app)
        val moduleState = runHelper(
            "-c",
            if (disableModules) MODULES_DISABLE_COMMAND else MODULES_ENABLE_COMMAND,
        )
        if (moduleState.code == 0) {
            appendLog(
                app.getString(
                    if (disableModules) R.string.log_modules_disabled
                    else R.string.log_modules_reenabled,
                    moduleState.output.trim(),
                ),
            )
        } else {
            appendLog("[!] module state rc=${moduleState.code}")
        }

        val lateLoad = runHelper("--late-load")
        require(lateLoad.code == 0) {
            app.getString(R.string.error_ksu_verify, label, lateLoad.code, lateLoad.output)
        }
        if (lateLoad.output.isNotBlank()) appendLog(lateLoad.output)
        storeInstallReceipt()
        appendLog(app.getString(R.string.log_ksu_control_verified, label))
        cleanupTempArtifacts()
    }

    /**
     * Remove the exploit staging residue from /data/local/tmp.
     *
     * Everything staged there has already been consumed by this point: the
     * payload ran, the UMH helper is gone, and KernelSU owns /data/adb/ksud.
     * The leftovers are the strongest non-root indicator an integrity or
     * banking app can read, because the directory is world-searchable and the
     * file names (ksud-*, ksu-*, temp_su.sock) are catalogued.  Removing them
     * also stops the directory's inode/mtime drifting away from stock.
     *
     * Runs as root through the bootstrap daemon, so it works on the failure
     * path too; a dead daemon just makes this a no-op.
     */
    private fun cleanupTempArtifacts() {
        /*
         * Use the absolute rm path.  The helper is spawned with a minimal
         * environment whose PATH does not include /system/bin, so the previous
         * bare "rm -f ..." failed with rc=127 (command not found) and every
         * staging artefact survived in /data/local/tmp.  /system/bin/rm is the
         * toybox binary and is always present.  Report the real exit code so a
         * regression is visible in the install log instead of silent.
         */
        val command = "/system/bin/rm -f " + TEMP_ARTIFACTS.joinToString(" ") +
            " 2>/dev/null"
        runCatching {
            val result = runHelper("-c", command)
            if (result.code != 0) {
                appendLog("[!] tmp cleanup rc=${result.code}")
            } else {
                appendLog("[*] tmp cleanup ok")
            }
        }
    }

    private fun detectInstalled(): Boolean {
        if (NativeProbe.isKernelSuActive()) return true
        val bootToken = currentBootToken() ?: return false
        val receipt = app.getSharedPreferences(INSTALL_RECEIPT, Application.MODE_PRIVATE)
        return receipt.getString(RECEIPT_BOOT_TOKEN, null) == bootToken &&
            receipt.getBoolean(RECEIPT_VERIFIED, false)
    }

    private fun storeInstallReceipt() {
        val bootToken = currentBootToken() ?: error(app.getString(R.string.error_boot_id))
        val stored = app.getSharedPreferences(INSTALL_RECEIPT, Application.MODE_PRIVATE)
            .edit()
            .putString(RECEIPT_BOOT_TOKEN, bootToken)
            .putBoolean(RECEIPT_VERIFIED, true)
            .commit()
        require(stored) { app.getString(R.string.error_receipt) }
    }

    private fun currentBootToken(): String? = runCatching {
        File("/proc/sys/kernel/random/boot_id")
            .readText(Charsets.US_ASCII)
            .trim()
            .takeIf(String::isNotBlank)
    }.getOrNull()

    private fun cachedP0Offset(bootToken: String?): String? {
        if (bootToken == null) return null
        val stored = app.getSharedPreferences(P0_CACHE, Application.MODE_PRIVATE)
        if (stored.getString(P0_CACHE_BOOT_TOKEN, null) != bootToken) return null
        return stored.getString(P0_CACHE_OFFSET, null)
    }

    private fun cacheP0Offset(bootToken: String?, log: String) {
        if (bootToken == null) return
        val match = P0_OFFSET_PATTERN.findAll(log).lastOrNull() ?: return
        val offset = match.groupValues[1].toLongOrNull(16) ?: return
        if (offset !in 0..P0_OFFSET_MAX || offset and P0_OFFSET_MASK != 0L) return
        val value = "0x${offset.toString(16)}"
        val stored = app.getSharedPreferences(P0_CACHE, Application.MODE_PRIVATE)
        if (stored.getString(P0_CACHE_BOOT_TOKEN, null) == bootToken &&
            stored.getString(P0_CACHE_OFFSET, null) == value
        ) return
        stored.edit()
            .putString(P0_CACHE_BOOT_TOKEN, bootToken)
            .putString(P0_CACHE_OFFSET, value)
            .apply()
    }

    private fun stageUmhHelper(source: File): File {
        val staged = File(app.filesDir, "cve-2026-43499-root")
        if (!stagedFileIsCurrent(staged, source)) {
            source.inputStream().use { input ->
                staged.outputStream().use { output ->
                    input.copyTo(output)
                }
            }
        }
        staged.setReadable(true, false)
        staged.setExecutable(true, false)
        return staged
    }

    private fun helperFile(): File =
        if (shizukuEnabled()) {
            shizukuStage(nativeHelperFile(), SHIZUKU_HELPER_PATH, "755")
        } else {
            nativeHelperFile()
        }

    private fun nativeHelperFile() = File(app.applicationInfo.nativeLibraryDir, "libcve43499root.so")

    private fun shizukuEnabled(): Boolean = AppPreferences.shizukuMode(app)

    private fun shizukuStage(source: File, target: String, mode: String): File {
        val staged = File(target)
        if (staged.exists() && staged.length() == source.length()) return staged
        try {
            ShizukuController.writeFile(target, mode, source.inputStream())
        } catch (error: Throwable) {
            throw IllegalStateException(
                app.getString(R.string.error_shizuku_stage, target, error.message.orEmpty()),
                error,
            )
        }
        return staged
    }

    private fun shizukuEnvironment(
        timeout: ExploitTimeout,
        bootToken: String?,
        payloadPath: String,
        helperPath: String,
    ): Array<String> = buildList {
        add("EXPLOIT_ATTEMPTS=${timeout.attempts}")
        add("P0_ATTEMPT_TIMEOUT_SEC=${timeout.p0TimeoutSec}")
        add("EXPLOIT_ATTEMPT_TIMEOUT_SEC=${timeout.attemptTimeoutSec}")
        add("CVE43499_ROOT_HELPER=$helperPath")
        add("LD_PRELOAD=$payloadPath")
        cachedP0Offset(bootToken)?.let { add("$P0_OFFSET_ENV=$it") }
    }.toTypedArray()

    private fun exploitTimeout(): ExploitTimeout {
        val kernel = DeviceSnapshot.current().kernelVersion
        return if (kernel.startsWith("5.15")) {
            ExploitTimeout(
                attempts = EXPLOIT_ATTEMPTS_515,
                p0TimeoutSec = P0_ATTEMPT_TIMEOUT_SEC_515,
                attemptTimeoutSec = EXPLOIT_ATTEMPT_TIMEOUT_SEC_515,
                stallMillis = EXPLOIT_STALL_MILLIS_515,
                totalMillis = EXPLOIT_TOTAL_MILLIS_515,
            )
        } else {
            ExploitTimeout(
                attempts = EXPLOIT_ATTEMPTS,
                p0TimeoutSec = P0_ATTEMPT_TIMEOUT_SEC,
                attemptTimeoutSec = EXPLOIT_ATTEMPT_TIMEOUT_SEC,
                stallMillis = EXPLOIT_STALL_MILLIS,
                totalMillis = EXPLOIT_TOTAL_MILLIS,
            )
        }
    }

    private fun readProcessOutput(process: Process, shizuku: Boolean): String {
        val stdout = process.inputStream.bufferedReader().use { it.readText() }
        val stderr = if (shizuku) process.errorStream.bufferedReader().use { it.readText() } else ""
        return stdout + stderr
    }

    private fun runHelper(vararg arguments: String): CommandResult {
        val helper = helperFile()
        val process = if (shizukuEnabled()) {
            ShizukuController.exec(arrayOf(helper.absolutePath) + arguments)
        } else {
            ProcessBuilder(listOf(helper.absolutePath) + arguments)
                .redirectErrorStream(true)
                .start()
        }
        val output = readProcessOutput(process, shizukuEnabled())
        return CommandResult(process.waitFor(), stripAnsi(output.trim()))
    }

    private fun shellQuote(value: String) = "'${value.replace("'", "'\\''")}'"

    private fun setPhase(phase: InstallPhase, message: String) {
        mutableState.value = mutableState.value.copy(phase = phase, message = message)
        appendLog("[*] $message")
    }

    private fun appendLog(line: String) {
        val cleanLine = stripAnsi(line).trim()
        if (cleanLine.isBlank()) return
        mutableState.value = mutableState.value.copy(
            log = (mutableState.value.log + "\n" + cleanLine).trim(),
        )
        updateHistoryLog()
    }

    private fun startHistory() {
        val entry = historyStore.create()
        activeHistoryEntry = entry
        publishHistory(entry)
    }

    private fun updateHistory(transform: (InstallHistoryEntry) -> InstallHistoryEntry) {
        val entry = activeHistoryEntry ?: return
        val updated = transform(entry)
        activeHistoryEntry = updated
        historyStore.save(updated)
        publishHistory(updated)
    }

    private fun updateHistoryLog() =
        updateHistory { it.copy(log = mutableState.value.log) }

    private fun updateHistoryProfile(profileId: String) =
        updateHistory { it.copy(profileId = profileId) }

    private fun finishHistory(result: InstallRunResult) {
        updateHistory { entry ->
            entry.copy(
                completedAtMillis = System.currentTimeMillis(),
                result = result,
                log = mutableState.value.log,
            )
        }
        activeHistoryEntry = null
    }

    private fun publishHistory(entry: InstallHistoryEntry) {
        mutableHistory.value = (mutableHistory.value.filterNot { it.id == entry.id } + entry)
            .sortedByDescending(InstallHistoryEntry::startedAtMillis)
    }

    private fun File.readTextIfPresent(): String = if (exists()) readText() else ""

    companion object {
        private const val EXPLOIT_ATTEMPTS = "24"
        private const val P0_ATTEMPT_TIMEOUT_SEC = "45"
        private const val EXPLOIT_ATTEMPT_TIMEOUT_SEC = "120"
        private const val EXPLOIT_STALL_MILLIS = 90_000L
        private const val EXPLOIT_TOTAL_MILLIS = 900_000L
        private const val EXPLOIT_ATTEMPTS_515 = "8"
        private const val P0_ATTEMPT_TIMEOUT_SEC_515 = "1200"
        private const val EXPLOIT_ATTEMPT_TIMEOUT_SEC_515 = "2200"
        private const val EXPLOIT_STALL_MILLIS_515 = 180_000L
        private const val EXPLOIT_TOTAL_MILLIS_515 = 3_600_000L
        private const val INSTALL_RECEIPT = "install_receipt"
        private const val RECEIPT_BOOT_TOKEN = "kernel_boot_id"
        private const val RECEIPT_VERIFIED = "verified"
        private const val P0_CACHE = "p0_cache"
        private const val P0_CACHE_BOOT_TOKEN = "kernel_boot_id"
        private const val P0_CACHE_OFFSET = "offset"
        private const val P0_OFFSET_ENV = "SLIDE_P0_OFFSET"
        private const val P0_OFFSET_MAX = 0x1f0000L
        private const val P0_OFFSET_MASK = 0xffffL
        private const val SHIZUKU_LOG_PATH = "/data/local/tmp/ksu-exploit.log"
        private const val SHIZUKU_HELPER_PATH = "/data/local/tmp/ksu-helper"
        private const val SHIZUKU_PAYLOAD_PATH = "/data/local/tmp/ksu-payload"
        private const val SHIZUKU_KSUD_PATH = "/data/local/tmp/ksud-s25u-kdp"
        private const val SHIZUKU_KSUD_STAGE_PATH = "/data/local/tmp/.ksud-stage"
        private const val MODULES_DIR = "/data/adb/modules"
        private const val MODULE_MARKER = ".disabled-by-rmg"

        /**
         * KernelSU refuses to load a module that carries a `disable` file
         * (ksud module.rs: foreach_module skips those), so flipping the state
         * before KernelSU starts is enough.  The marker records what this toggle
         * touched, so switching it off only re-enables modules this app
         * disabled and leaves a module the user disabled on purpose alone.
         *
         * `/system/bin/rm` is spelled out because the helper's shell has no PATH
         * (a bare `rm` used to come back as exit 127), `: >` creates a file with
         * no external binary at all, and the trailing echo keeps the command's
         * exit status 0 so a module that refuses the change cannot look like the
         * whole step failed -- the count is the signal.
         */
        private const val MODULES_DISABLE_COMMAND =
            "c=0; for m in " + MODULES_DIR + "/*; do [ -d \"\$m\" ] || continue; " +
                "[ \"\${m##*/}\" = lost+found ] && continue; " +
                "[ -f \"\$m/disable\" ] && continue; " +
                ": > \"\$m/disable\" && : > \"\$m/" + MODULE_MARKER + "\" && c=\$((c+1)); " +
                "done; echo n=\$c"

        private const val MODULES_ENABLE_COMMAND =
            "c=0; for m in " + MODULES_DIR + "/*; do [ -d \"\$m\" ] || continue; " +
                "[ -f \"\$m/" + MODULE_MARKER + "\" ] || continue; " +
                "/system/bin/rm -f \"\$m/disable\" \"\$m/" + MODULE_MARKER + "\" && c=\$((c+1)); " +
                "done; echo n=\$c"

        /**
         * Everything this installer (or the payload/daemon) can leave behind in
         * /data/local/tmp.  Kept in one place so the cleanup and the shizuku
         * staging constants cannot drift apart.
         */
        private val TEMP_ARTIFACTS = listOf(
            SHIZUKU_KSUD_PATH,
            SHIZUKU_KSUD_STAGE_PATH,
            SHIZUKU_LOG_PATH,
            SHIZUKU_HELPER_PATH,
            SHIZUKU_PAYLOAD_PATH,
            "/data/local/tmp/cve-2026-43499-root",
            "/data/local/tmp/temp_su.sock",
        )
        private val LOG_POLL_INTERVAL = 250.milliseconds
        private val SHIZUKU_LOG_POLL_INTERVAL = 1.seconds
        private val ANSI_ESCAPE = Regex("\u001B\\[[0-?]*[ -/]*[@-~]")
        private val P0_OFFSET_PATTERN = Regex(
            "slide-kaslr-ok[^\\n]*slide=([0-9a-fA-F]{16})",
        )

        private fun stripAnsi(value: String): String = ANSI_ESCAPE.replace(value, "").replace("\r", "")
    }
}
