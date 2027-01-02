/*
 * Copyright (c) 2026 OpenManager
 * All Rights Reserved.
 */

package me.zhanghai.android.files.appmanager.firewall

import android.content.Context
import android.util.Log
import com.topjohnwu.superuser.Shell
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import me.zhanghai.android.files.util.escapeShellArg
import me.zhanghai.android.files.util.inSubshell
import java.io.File
import java.io.IOException

/**
 * The lists of what others found that is better not to talk to. They are downloaded only when the
 * person asks for it. The changes in lists of addresses reach the kernel with [FirewallEngine.apply].
 */
object BlocklistManager {
    private const val TAG = "OMFirewall"
    private const val TIMEOUT_MS = 20_000
    private const val TOTAL_MS = 5 * 60_000L
    private const val MAX_BYTES = 64L * 1024 * 1024

    val CATALOG: List<Blocklist> = listOf(
        Blocklist(
            "hagezi_multi", "HaGeZi Multi", "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/multi.txt",
            BlocklistCategory.ADS_TRACKERS, BlocklistKind.DOMAIN
        ),
        Blocklist(
            "hagezi_pro", "HaGeZi Pro", "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/pro.txt",
            BlocklistCategory.ADS_TRACKERS, BlocklistKind.DOMAIN
        ),
        Blocklist(
            "stevenblack", "StevenBlack Hosts", "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
            BlocklistCategory.ADS_TRACKERS, BlocklistKind.DOMAIN
        ),
        Blocklist("oisd_big", "OISD Big", "https://big.oisd.nl", BlocklistCategory.ADS_TRACKERS, BlocklistKind.DOMAIN),
        Blocklist(
            "hagezi_tif", "HaGeZi TIF Malware/Phishing",
            "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/tif.txt",
            BlocklistCategory.MALWARE_C2, BlocklistKind.DOMAIN
        ),
        Blocklist(
            "hagezi_tif_mini", "HaGeZi TIF Mini",
            "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/tif.mini.txt",
            BlocklistCategory.MALWARE_C2, BlocklistKind.DOMAIN
        ),
        Blocklist(
            "bitwire_outbound", "Bitwire Outbound IP Blocklist",
            "https://raw.githubusercontent.com/bitwire-it/ipblocklist/main/outbound.txt",
            BlocklistCategory.MALWARE_C2, BlocklistKind.IP
        ),
        Blocklist(
            "firehol_l1", "FireHOL Level 1 IP Sets",
            "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset",
            BlocklistCategory.MALWARE_C2, BlocklistKind.IP
        )
    )

    /** The ones to begin with when a whole category is turned on: they stop a lot and take little. */
    private val FIRST = setOf("hagezi_multi", "hagezi_tif_mini", "firehol_l1")

    @Volatile
    private var instance: BlocklistStore? = null

    /** Blocking, as all that is not said to be something else. */
    fun store(context: Context): BlocklistStore = instance ?: synchronized(this) {
        instance ?: BlocklistStore(folder(context)).also { instance = it }
    }

    private fun folder(context: Context) = File(context.applicationContext.noBackupFilesDir, "firewall/blocklists")

    fun statuses(context: Context): List<BlocklistStatus> = store(context).statuses()

    @Throws(IOException::class)
    fun setEnabled(context: Context, id: String, isEnabled: Boolean) = store(context).setEnabled(id, isEnabled)

    @Throws(IOException::class)
    fun delete(context: Context, id: String) = store(context).delete(id)

    /** Returns the lists of it that are chosen now. */
    @Throws(IOException::class)
    fun setCategoryEnabled(context: Context, category: BlocklistCategory, isEnabled: Boolean): List<Blocklist> =
        store(context).setCategoryEnabled(category, isEnabled, FIRST)

    /** Null: it is there already. */
    @Throws(IOException::class)
    fun addCustom(context: Context, name: String, url: String, kind: BlocklistKind): Blocklist? =
        store(context).addCustom(name, url, kind)

    @Throws(IOException::class)
    fun removeCustom(context: Context, id: String) = store(context).removeCustom(id)

    /** [text] as the address of a list, or null: only encrypted ones, so that nobody changes them on their way. */
    fun listUrl(text: String): String? {
        val typed = text.trim()
        val url = runCatching { java.net.URI(if ("://" in typed) typed else "https://$typed") }.getOrNull() ?: return null
        if (!url.scheme.equals("https", ignoreCase = true) || url.host.isNullOrEmpty() || '.' !in url.host) return null
        return url.toASCIIString()
    }

    fun matchDomain(context: Context, host: String): List<String> = store(context).matchDomain(host)

    fun matchIp(context: Context, ip: String): List<String> = store(context).matchIp(ip)

    /** What the engine reads. Null: no list of addresses is active. */
    fun activeCidrsFile(context: Context): File? = store(context).activeCidrsFile()

    /**
     * Downloads a list, or its new version. [onProgress] gets the bytes that came, in a thread of its
     * own. Throws [OfflineModeException] if the person does not want the network to be used.
     */
    @Throws(IOException::class)
    suspend fun download(context: Context, id: String, onProgress: (Long) -> Unit = {}): BlocklistMeta =
        withContext(Dispatchers.IO) {
            val list = requireNotNull(statuses(context).firstOrNull { it.list.id == id }?.list) { "There is no list $id" }
            if (NetworkIntelClient.isOfflineMode(context)) throw OfflineModeException()
            val job = currentCoroutineContext()
            NetworkHttp.get(
                list.url, timeoutMs = TIMEOUT_MS, totalMs = TOTAL_MS, maxBytes = MAX_BYTES,
                onRead = {
                    job.ensureActive()
                    onProgress(it)
                }
            ) { store(context).save(id, it, System.currentTimeMillis()) }
        }

    /** One after another. One that fails does not stop the others. */
    suspend fun downloadEnabled(context: Context): Map<String, Result<BlocklistMeta>> {
        val ids = withContext(Dispatchers.IO) { statuses(context) }.filter { it.isEnabled }.map { it.list.id }
        return ids.associateWith { id ->
            try {
                Result.success(download(context, id))
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                Log.w(TAG, "$id was not downloaded", e)
                Result.failure(e)
            }
        }
    }

    // region /etc/hosts

    class HostsResult(val isDone: Boolean, val entries: Int = 0, val isTruncated: Boolean = false)

    private const val HOSTS = "/system/etc/hosts"

    /** Out of the folder of the app: what is there cannot be read by the part of Android that looks for names. */
    private const val HOSTS_COPY = "/data/adb/om_hosts"

    // Seen from the first process, so that it is the same for all the apps. Others also put theirs
    // over that file (the modules of Magisk), and only ours is ever taken away.
    // Without the "--", the nsenter of Android 11 and older takes the -o of mount for itself.
    private val HOSTS_START = """
        |N=
        |nsenter -t 1 -m -- true 2>/dev/null && N="nsenter -t 1 -m --"
        |ours() { ${'$'}N grep " $HOSTS " /proc/self/mountinfo | tail -n 1 | grep -q "${HOSTS_COPY.removePrefix("/data")} "; }
    """.trimMargin()

    private val HOSTS_REMOVE = "while ours; do ${'$'}N umount $HOSTS || exit 1; done\nrm -f $HOSTS_COPY"

    internal fun mountHostsScript(source: String): String = """
        |$HOSTS_START
        |$HOSTS_REMOVE
        |mkdir -p ${HOSTS_COPY.substringBeforeLast('/')}
        |{ cat $HOSTS; echo; cat ${source.escapeShellArg()}; } > $HOSTS_COPY || { rm -f $HOSTS_COPY; exit 1; }
        |chown 0:0 $HOSTS_COPY
        |chmod 644 $HOSTS_COPY
        |chcon u:object_r:system_file:s0 $HOSTS_COPY 2>/dev/null
        |${'$'}N mount -o bind $HOSTS_COPY $HOSTS || { rm -f $HOSTS_COPY; exit 1; }
        |ours
    """.trimMargin()

    internal fun unmountHostsScript(): String = "$HOSTS_START\n$HOSTS_REMOVE\nexit 0"

    internal fun checkHostsScript(): String = "$HOSTS_START\nours"

    private fun run(script: String): Boolean = Shell.cmd(script.inSubshell()).exec().isSuccess

    /**
     * Sends the names of the active lists to nowhere in the whole phone, by putting a file over
     * [HOSTS]: nothing of the system is written. It needs root, and lasts until the phone restarts.
     */
    @Synchronized
    fun applyHosts(context: Context): HostsResult {
        if (!FirewallEngine.hasRoot()) return HostsResult(false)
        val store = store(context)
        val folder = folder(context).apply { mkdirs() }
        val source = File.createTempFile("hosts", ".tmp", folder)
        try {
            val summary = store.writeHosts(source)
            if (summary.entries == 0) return HostsResult(removeHosts())
            return HostsResult(run(mountHostsScript(source.path)), summary.entries, summary.isTruncated)
        } catch (e: IOException) {
            Log.w(TAG, "The hosts were not written", e)
            return HostsResult(false)
        } finally {
            source.delete()
        }
    }

    /** Leaves /etc/hosts as it was. */
    @Synchronized
    fun removeHosts(): Boolean = FirewallEngine.hasRoot() && run(unmountHostsScript())

    fun isHostsActive(): Boolean = FirewallEngine.hasRoot() && run(checkHostsScript())

    // endregion
}
