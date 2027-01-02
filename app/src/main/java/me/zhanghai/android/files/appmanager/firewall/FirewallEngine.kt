/*
 * Copyright (c) 2026 OpenManager
 * All Rights Reserved.
 */

package me.zhanghai.android.files.appmanager.firewall

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.Build
import android.os.Process
import android.os.SystemClock
import android.util.Log
import com.topjohnwu.superuser.Shell
import me.zhanghai.android.files.BuildConfig
import me.zhanghai.android.files.appmanager.watch.AppWatch
import me.zhanghai.android.files.provider.root.LibSuFileServiceLauncher
import me.zhanghai.android.files.util.escapeShellArg
import me.zhanghai.android.files.util.inSubshell
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.ScheduledThreadPoolExecutor
import java.util.concurrent.TimeUnit

/**
 * Puts the rules in place: with root in the kernel, through the engine (libomfw.so) or, without it,
 * the iptables of the phone; without root, with [OmBlackholeVpnService]. Off, nothing of it is left
 * running. Everything here is blocking: off the main thread.
 */
object FirewallEngine {
    private const val TAG = "OMFirewall"
    private const val LIBRARY_NAME = "libomfw.so"
    private const val NO_ROOT_MS = 5 * 60_000L
    private const val APPLY_DELAY_MS = 250L
    private const val SAVE_EVENTS_MS = 5000L

    enum class Backend { NONE, ROOT, VPN }

    /** [tellsBlocked]: without it, the phone blocks but does not say what. */
    class Status(val backend: Backend, val isActive: Boolean, val hasKernelModule: Boolean, val tellsBlocked: Boolean = true)

    sealed class Result {
        class Done(val backend: Backend) : Result()

        /** The person has to accept Android's question about the VPN first. */
        class NeedsVpnPermission(val question: Intent) : Result()
        class Failed(val message: String) : Result()
    }

    class KillResult(val isDone: Boolean, val killed: Int)

    // Not one for all: a rule changes at once also while the ones before are being put in place.
    private val stateLock = Any()
    private val applyLock = Any()
    private val trafficLock = Any()

    @Volatile
    private var cached: FirewallState? = null

    private fun store(context: Context) = FirewallRuleStore(context.applicationContext.noBackupFilesDir)

    private val selfUid: Int
        get() = Process.myUid()

    // region The rules

    fun state(context: Context): FirewallState = cached ?: synchronized(stateLock) {
        cached ?: store(context).load().also { cached = it }
    }

    /** Changes the rules and keeps them. They have no effect until [apply]. */
    fun update(context: Context, change: (FirewallState) -> FirewallState): FirewallState = synchronized(stateLock) {
        val old = state(context)
        val new = change(old)
        if (new != old) {
            store(context).save(new)
            cached = new
        }
        new
    }

    // endregion

    // region Root

    private fun library(context: Context): File? =
        context.applicationInfo.nativeLibraryDir?.let { File(it, LIBRARY_NAME) }?.takeIf { it.isFile }

    @Volatile
    private var noRootAt = 0L

    /** Looks for root again now, and not in a while: the person asked for something. */
    fun retryRoot() {
        noRootAt = 0
    }

    /** Only asks for root in a phone that has it. Looking for it runs programs, so a "no" lasts. */
    fun hasRoot(): Boolean {
        if (Shell.isAppGrantedRoot() == true) return true
        val now = SystemClock.elapsedRealtime()
        if (noRootAt != 0L && now - noRootAt < NO_ROOT_MS) return false
        val isRoot = runCatching { LibSuFileServiceLauncher.isSuAvailable() && AppWatch.hasRoot() }.getOrDefault(false)
        noRootAt = if (isRoot) 0 else now
        return isRoot
    }

    /** Null: there is no engine, or it did not answer. */
    private fun engine(context: Context, arguments: String, input: JSONObject? = null): JSONObject? {
        val library = library(context) ?: return null
        val command = "${library.path.escapeShellArg()} $arguments"
        // echo is of the shell itself, so the length has no limit.
        val result = Shell.cmd(if (input == null) command else "echo ${input.toString().escapeShellArg()} | $command").exec()
        val answer = NetworkStatsAggregator.parseAnswer(result.out.joinToString("\n"))
        if (BuildConfig.DEBUG) Log.d(TAG, "engine $arguments ok=${answer?.optBoolean("ok")}")
        return answer
    }

    private fun isDone(answer: JSONObject?) = answer?.optBoolean("ok") == true

    /** Null when it went well. */
    private fun applyRoot(context: Context, state: FirewallState): String? {
        val policy = FirewallPolicy.of(state, selfUid, BlocklistManager.activeCidrsFile(context)?.absolutePath.orEmpty())
        readBlockedCounter(context)
        if (isDone(engine(context, "apply", policy.toJson()))) {
            // One of the two is enough: those of before the engine came would stay.
            Shell.cmd(FirewallScripts.clear().inSubshell()).exec()
            return null
        }
        engine(context, "clear")
        val result = Shell.cmd(FirewallScripts.apply(policy).inSubshell()).exec()
        return if (result.isSuccess) null else (result.out + result.err).joinToString("\n").trim().ifEmpty { "iptables" }
    }

    private fun clearRoot(context: Context) {
        readBlockedCounter(context)
        engine(context, "clear")
        Shell.cmd(FirewallScripts.clear().inSubshell()).exec()
    }

    // endregion

    /** Makes the phone do what the rules say, also when they say that the firewall is off. */
    fun apply(context: Context): Result = synchronized(applyLock) {
        val app = context.applicationContext
        val apps = FirewallApps.load(app)
        val state = update(app) { it.reconciled(apps.uidOfPackage) }
        val isRoot = hasRoot()
        val result = when {
            !state.enabled -> {
                if (isRoot) clearRoot(app)
                OmBlackholeVpnService.stop()
                Result.Done(Backend.NONE)
            }
            isRoot -> {
                val problem = applyRoot(app, state)
                OmBlackholeVpnService.stop()
                if (problem == null) Result.Done(Backend.ROOT) else Result.Failed(problem)
            }
            else -> {
                val question = VpnService.prepare(app)
                when {
                    question != null -> Result.NeedsVpnPermission(question)
                    OmBlackholeVpnService.start(app) -> Result.Done(Backend.VPN)
                    else -> Result.Failed("VpnService")
                }
            }
        }
        if (BuildConfig.DEBUG) Log.d(TAG, "apply enabled=${state.enabled} root=$isRoot result=${result.javaClass.simpleName}")
        if (result is Result.Done) {
            // The counters start again from zero here, and not where the next reading finds them.
            if (result.backend == Backend.ROOT) readBlockedCounter(app)
            endNewlyBlocked(app, state, apps, result.backend)
        }
        result
    }

    // Its thread goes away when there is nothing to do.
    private val executor by lazy {
        ScheduledThreadPoolExecutor(1) { Thread(it, "OMFirewall") }.apply {
            setKeepAliveTime(5, TimeUnit.SECONDS)
            allowCoreThreadTimeOut(true)
        }
    }
    private var pending: ScheduledFuture<*>? = null

    /**
     * [apply] in the background, once for several changes in a row. It goes on without the screen
     * that asked. Only the last one that asked is answered, not in the main thread.
     */
    @Synchronized
    fun applySoon(context: Context, onResult: (Result) -> Unit) {
        val app = context.applicationContext
        pending?.cancel(false)
        pending = executor.schedule({
            val result = runCatching { apply(app) }.getOrElse {
                Log.w(TAG, "Not applied", it)
                Result.Failed(it.message ?: it.javaClass.simpleName)
            }
            onResult(result)
        }, APPLY_DELAY_MS, TimeUnit.MILLISECONDS)
    }

    private var blockedBefore = emptySet<Int>()

    /** An open connection goes on by itself for a while in some phones: those of the new ones are ended. */
    private fun endNewlyBlocked(context: Context, state: FirewallState, apps: FirewallApps, backend: Backend) {
        val kind = networkKind(context)
        val blocked = if (!state.enabled || kind == null) emptySet() else {
            apps.byUid.keys.filterTo(HashSet()) { !state.isAllowed(it, kind, selfUid) }
        }
        val new = blocked - blockedBefore
        blockedBefore = blocked
        if (backend == Backend.ROOT && state.killOnBlock && new.isNotEmpty()) kill(context, new)
    }

    fun status(context: Context): Status {
        if (OmBlackholeVpnService.isRunning) return Status(Backend.VPN, true, false)
        if (!hasRoot()) return Status(Backend.VPN, false, false)
        val answer = engine(context, "status")
        val isActive = answer?.optBoolean("active") == true || Shell.cmd(FirewallScripts.check()).exec().isSuccess
        return Status(Backend.ROOT, isActive, answer?.optBoolean("kmod_present") == true, answer?.optBoolean("log") == true)
    }

    /** Whether there are addresses of the lists to block, and the kernel of this phone cannot do it. */
    fun isMissingLists(context: Context): Boolean =
        state(context).enabled && BlocklistManager.activeCidrsFile(context) != null && hasRoot() &&
            engine(context, "status")?.optBoolean("blocklist") != true

    // region Events

    private val eventsLock = Any()
    private var eventLog: FirewallEventLog? = null
    private var isSavingEvents = false

    private fun events(context: Context): FirewallEventLog = synchronized(eventsLock) {
        eventLog ?: store(context).loadEvents().also { eventLog = it }
    }

    /** From the VPN, for each packet that it looked at. */
    internal fun recordBlocked(context: Context, event: FirewallEvent) {
        if (!events(context).add(event)) return
        if (BuildConfig.DEBUG) Log.d(TAG, "event blocked uid=${event.uid} ${event.proto} ${event.remote} ${event.host}")
        saveEventsSoon(context)
    }

    /** The last events, with those of the kernel and the connections of [sockets] that are new. */
    fun recentEvents(context: Context, sockets: List<LiveSocket>?): FirewallEventLog {
        val log = events(context)
        var count = 0
        if (state(context).enabled && hasRoot()) {
            engine(context, "events --limit ${FirewallEventLog.CAPACITY}")?.let { count += log.addKernel(it) }
        }
        if (sockets != null) count += log.addOpen(sockets, System.currentTimeMillis())
        if (count > 0) saveEventsSoon(context)
        return log
    }

    /** Once for all the ones of a few seconds: they may come many at a time. */
    private fun saveEventsSoon(context: Context) {
        synchronized(eventsLock) {
            if (isSavingEvents) return
            isSavingEvents = true
        }
        val app = context.applicationContext
        executor.schedule({
            synchronized(eventsLock) { isSavingEvents = false }
            runCatching { store(app).saveEvents(events(app)) }.onFailure { Log.w(TAG, "The events were not saved", it) }
        }, SAVE_EVENTS_MS, TimeUnit.MILLISECONDS)
    }

    // endregion

    /** Null: this phone does not let the app see them (Android 10 and later without root). */
    fun sockets(context: Context): List<LiveSocket>? {
        if (hasRoot()) {
            engine(context, "sockets")?.let { answer ->
                NetworkStatsAggregator.parseSockets(answer.toString())?.let { return it }
            }
            return FirewallScripts.parseSockets(Shell.cmd(FirewallScripts.sockets()).exec().out)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) return null
        return listOf("tcp", "tcp6", "udp", "udp6").flatMap { proto ->
            val text = runCatching { File("/proc/net/$proto").readText() }.getOrDefault("")
            NetworkStatsAggregator.parseProc(proto, text)
        }
    }

    /**
     * What to call the process of a connection when it is not the one of an app: "cloudflared (ELF)".
     * Null: it is called as the app of its [uid].
     */
    @Suppress("UNUSED_PARAMETER")
    fun resolveElfLabel(uid: Int, proc: String, exe: String): String? = NetworkStatsAggregator.elfLabel(proc, exe)

    /** Ends the open connections of [uids]. The apps may open others. */
    fun kill(context: Context, uids: Collection<Int>): KillResult {
        val others = uids.filter { it != selfUid }.distinct()
        if (others.isEmpty()) return KillResult(true, 0)
        if (!hasRoot()) return KillResult(false, 0)
        val answer = engine(context, "kill", JSONObject().put("uids", JSONArray(others)))
        if (isDone(answer)) return KillResult(true, answer!!.optInt("killed"))
        val chosen = others.toSet()
        fun open() = FirewallScripts.parseSockets(Shell.cmd(FirewallScripts.sockets()).exec().out)
            .filter { it.uid in chosen && it.isActive }
        val before = open()
        if (before.isEmpty()) return KillResult(true, 0)
        FirewallScripts.kill(before)?.let { Shell.cmd(it).exec() }
        // ss says that it went well also when the kernel cannot do it: only what is gone counts.
        val after = open().mapTo(HashSet()) { it.inode }
        val killed = before.count { it.inode !in after }
        return KillResult(killed > 0, killed)
    }

    /** The network in use now. Null: none. */
    fun networkKind(context: Context): NetworkKind? {
        val manager = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        return kindOf(manager.getNetworkCapabilities(manager.activeNetwork ?: return null))
    }

    fun kindOf(capabilities: NetworkCapabilities?): NetworkKind? = when {
        capabilities == null -> null
        capabilities.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> NetworkKind.MOBILE
        else -> NetworkKind.WIFI
    }

    // region Traffic

    /** Whether something counts what is blocked, and how much it is since the rules were applied. */
    private fun blockedCounter(): Long? = when {
        OmBlackholeVpnService.isRunning -> OmBlackholeVpnService.droppedBytes
        Shell.isAppGrantedRoot() == true -> {
            val result = Shell.cmd("iptables-save -c -t filter 2>/dev/null; ip6tables-save -c -t filter 2>/dev/null").exec()
            NetworkStatsAggregator.parseBlockedBytes(result.out.joinToString("\n"))
        }
        else -> null
    }

    /** Applying the rules sets the counter to zero: what it had is kept first. */
    private fun readBlockedCounter(context: Context) {
        val counter = blockedCounter() ?: return
        synchronized(trafficLock) {
            runCatching {
                store(context).apply { saveTraffic(loadTraffic().apply { addBlocked(counter) }) }
            }
        }
    }

    /** Adds a reading to the history and returns it, with whether the blocked bytes can be known. */
    fun recordTraffic(context: Context, counters: Map<Int, Traffic>): Pair<TrafficHistory, Boolean> = synchronized(trafficLock) {
        val store = store(context)
        val history = store.loadTraffic()
        val counter = blockedCounter()
        if (counter != null) history.addBlocked(counter)
        history.add(System.currentTimeMillis(), counters)
        runCatching { store.saveTraffic(history) }
        history to (counter != null || history.blockedTotal > 0)
    }

    // endregion

    /** The person chose another VPN, or took the permission away: it is off, and is shown so. */
    internal fun onVpnRevoked(context: Context) {
        runCatching { update(context.applicationContext) { it.copy(enabled = false) } }
    }

    /** Android forgets the rules of the kernel and ends the VPN when it restarts. */
    class BootReceiver : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            if (intent.action != Intent.ACTION_BOOT_COMPLETED && intent.action != Intent.ACTION_MY_PACKAGE_REPLACED) return
            val app = context.applicationContext
            val pending = goAsync()
            Thread({
                try {
                    if (state(app).enabled) apply(app)
                } catch (t: Throwable) {
                    Log.w(TAG, "Not applied after the restart", t)
                } finally {
                    pending.finish()
                }
            }, "OMFirewallBoot").start()
        }
    }
}
