/*
 * Copyright (c) 2026 OpenManager
 * All Rights Reserved.
 */

package me.zhanghai.android.files.appmanager.firewall

import org.json.JSONArray
import org.json.JSONObject
import java.io.BufferedWriter
import java.io.DataOutputStream
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.io.InputStream
import java.io.RandomAccessFile
import java.nio.LongBuffer
import java.nio.channels.FileChannel

enum class BlocklistCategory { ADS_TRACKERS, MALWARE_C2, CUSTOM }

/** What is in a list: names of computers, or addresses and networks. */
enum class BlocklistKind { DOMAIN, IP }

data class Blocklist(
    val id: String,
    val name: String,
    val url: String,
    val category: BlocklistCategory,
    val kind: BlocklistKind
)

/** Of a list that was downloaded. [fileSize] is what it takes in the phone, without comments. */
data class BlocklistMeta(
    val entryCount: Int,
    val updatedAt: Long,
    val fileSize: Long,
    /** Each name of it is also all the ones under it. */
    val hasSubdomains: Boolean = false
)

data class BlocklistStatus(val list: Blocklist, val isEnabled: Boolean, val meta: BlocklistMeta?) {
    val isDownloaded: Boolean
        get() = meta != null

    /** Chosen, and with something to look in. */
    val isActive: Boolean
        get() = isEnabled && isDownloaded
}

/** [isTruncated]: not all the names fit. */
data class HostsSummary(val entries: Int, val isTruncated: Boolean)

/**
 * The lists that were downloaded, in [folder]: for each one its text, and for those of names also an
 * index that is read from the disk and not kept in memory. Blocking. No Android here.
 */
class BlocklistStore(private val folder: File, private val ours: List<Blocklist> = BlocklistManager.CATALOG) {
    /** The numbers of the names, in order: with 64 bits, no two of them are the same in practice. */
    private class DomainIndex(file: File) {
        private val hashes: LongBuffer = RandomAccessFile(file, "r").use {
            it.channel.map(FileChannel.MapMode.READ_ONLY, 0, it.length()).asLongBuffer()
        }

        fun contains(hash: Long): Boolean {
            var low = 0
            var high = hashes.limit() - 1
            while (low <= high) {
                val middle = (low + high) ushr 1
                val value = hashes.get(middle)
                when {
                    value < hash -> low = middle + 1
                    value > hash -> high = middle - 1
                    else -> return true
                }
            }
            return false
        }
    }

    private class Written(val entryCount: Int, val hasSubdomains: Boolean)

    private val stateFile = File(folder, STATE_FILE)
    private val cidrsFile = File(folder, CIDRS_FILE)

    private var enabled: Set<String> = emptySet()

    /** The ones that the person added. */
    private var custom: List<Blocklist> = emptyList()

    /** What was chosen in a category when it was turned off as a whole. */
    private val paused = HashMap<BlocklistCategory, Set<String>>()

    private val catalog: List<Blocklist>
        get() = ours + custom

    private val metas = HashMap<String, BlocklistMeta>()

    // Only of those that were asked for.
    private val indexes = HashMap<String, DomainIndex>()
    private val networks = HashMap<String, CidrSet>()

    init {
        // Of a download that was cut when the app was closed.
        folder.listFiles()?.filter { it.name.endsWith(TEMPORARY) }?.forEach { it.delete() }
        runCatching { if (stateFile.isFile) load(JSONObject(stateFile.readText())) }
    }

    private fun load(json: JSONObject) {
        val ids = json.optJSONArray("enabled") ?: JSONArray()
        enabled = (0 until ids.length()).mapTo(LinkedHashSet()) { ids.optString(it) }
        val added = json.optJSONArray("custom") ?: JSONArray()
        custom = (0 until added.length()).mapNotNull { added.optJSONObject(it) }.mapNotNull { item ->
            val id = item.optString("id").takeIf { it.startsWith(CUSTOM) && it.drop(CUSTOM.length).all(Char::isLetterOrDigit) }
            val kind = BlocklistKind.entries.firstOrNull { it.name == item.optString("kind") }
            if (id == null || kind == null) null
            else Blocklist(id, item.optString("name"), item.optString("url"), BlocklistCategory.CUSTOM, kind)
        }
        val off = json.optJSONObject("paused")
        for (category in BlocklistCategory.entries) {
            val all = off?.optJSONArray(category.name) ?: continue
            paused[category] = (0 until all.length()).mapTo(LinkedHashSet()) { all.optString(it) }
        }
        val lists = json.optJSONObject("lists") ?: return
        for (list in catalog) {
            val item = lists.optJSONObject(list.id) ?: continue
            if (!textFile(list.id).isFile || list.kind == BlocklistKind.DOMAIN && !indexFile(list.id).isFile) continue
            metas[list.id] = BlocklistMeta(
                item.optInt("entries"), item.optLong("updated_at"), item.optLong("file_size"), item.optBoolean("subdomains")
            )
        }
    }

    private fun saveState() {
        val lists = JSONObject()
        for ((id, meta) in metas) {
            lists.put(
                id,
                JSONObject().put("entries", meta.entryCount).put("updated_at", meta.updatedAt).put("file_size", meta.fileSize)
                    .put("subdomains", meta.hasSubdomains)
            )
        }
        val added = JSONArray()
        for (list in custom) {
            added.put(JSONObject().put("id", list.id).put("name", list.name).put("url", list.url).put("kind", list.kind.name))
        }
        val off = JSONObject()
        for ((category, all) in paused) off.put(category.name, JSONArray(all.toList()))
        val json = JSONObject().put("version", 1).put("custom", added).put("paused", off).put("enabled", JSONArray(enabled.toList())).put("lists", lists)
        write(stateFile) { it.write(json.toString()) }
    }

    private fun textFile(id: String) = File(folder, "$id.txt")

    private fun indexFile(id: String) = File(folder, "$id.idx")

    private fun find(id: String): Blocklist = requireNotNull(catalog.firstOrNull { it.id == id }) { "There is no list $id" }

    /** Either the old file or the new one is there. */
    private fun write(file: File, block: (BufferedWriter) -> Unit) {
        folder.mkdirs()
        val temporary = File.createTempFile("new", TEMPORARY, folder)
        try {
            temporary.bufferedWriter().use(block)
            replace(temporary, file)
        } finally {
            temporary.delete()
        }
    }

    private fun replace(temporary: File, file: File) {
        if (!temporary.renameTo(file)) throw IOException("Cannot replace ${file.name}")
    }

    // region The lists

    @Synchronized
    fun statuses(): List<BlocklistStatus> = catalog.map { BlocklistStatus(it, it.id in enabled, metas[it.id]) }

    /** One that was not downloaded can be chosen too, and has no effect until it is. */
    @Synchronized
    @Throws(IOException::class)
    fun setEnabled(id: String, isEnabled: Boolean) {
        val list = find(id)
        if (isEnabled == id in enabled) return
        enabled = if (isEnabled) enabled + id else enabled - id
        if (!isEnabled) forget(id)
        saveState()
        if (list.kind == BlocklistKind.IP) compileCidrs()
    }

    /**
     * Turns a whole category off, and on again with the lists that it had. If it never had any, with
     * [first]. Returns the lists that are chosen now.
     */
    @Synchronized
    @Throws(IOException::class)
    fun setCategoryEnabled(category: BlocklistCategory, isEnabled: Boolean, first: Set<String>): List<Blocklist> {
        val all = catalog.filter { it.category == category }
        val chosen = all.filter { it.id in enabled }.mapTo(LinkedHashSet()) { it.id }
        if (isEnabled == chosen.isNotEmpty()) return all.filter { it.id in chosen }
        val now = if (isEnabled) {
            val before = paused.remove(category).orEmpty()
            all.filter { it.id in before }.ifEmpty { all.filter { it.id in first } }.ifEmpty { all }
        } else {
            paused[category] = chosen
            emptyList()
        }
        enabled = enabled - chosen + now.map { it.id }
        chosen.forEach { forget(it) }
        saveState()
        if (all.any { it.kind == BlocklistKind.IP }) compileCidrs()
        return now
    }

    /** Null: it is there already. */
    @Synchronized
    @Throws(IOException::class)
    fun addCustom(name: String, url: String, kind: BlocklistKind): Blocklist? {
        if (catalog.any { it.url == url }) return null
        val list = Blocklist(CUSTOM + java.lang.Long.toHexString(hash(url)), name, url, BlocklistCategory.CUSTOM, kind)
        custom = custom + list
        saveState()
        return list
    }

    @Synchronized
    @Throws(IOException::class)
    fun removeCustom(id: String) {
        val list = custom.firstOrNull { it.id == id } ?: return
        metas.remove(id)
        forget(id)
        enabled = enabled - id
        custom = custom - list
        saveState()
        textFile(id).delete()
        indexFile(id).delete()
        if (list.kind == BlocklistKind.IP) compileCidrs()
    }

    /** The old one stays if [input] fails in the middle, or if it brings nothing that is an entry. */
    @Throws(IOException::class)
    fun save(id: String, input: InputStream, now: Long): BlocklistMeta {
        val list = find(id)
        folder.mkdirs()
        val text = File.createTempFile(id, TEMPORARY, folder)
        val index = File.createTempFile(id, TEMPORARY, folder)
        try {
            // It takes a while, and nobody waits meanwhile.
            val written = if (list.kind == BlocklistKind.DOMAIN) writeDomains(input, text, index) else writeNetworks(input, text)
            if (written.entryCount == 0) throw IOException("${list.name} has no entries")
            val meta = BlocklistMeta(written.entryCount, now, text.length(), written.hasSubdomains)
            synchronized(this) {
                replace(text, textFile(id))
                if (list.kind == BlocklistKind.DOMAIN) replace(index, indexFile(id))
                forget(id)
                metas[id] = meta
                saveState()
                if (list.kind == BlocklistKind.IP && id in enabled) compileCidrs()
            }
            return meta
        } finally {
            text.delete()
            index.delete()
        }
    }

    /** Takes away what was downloaded. If it was chosen, it still is. */
    @Synchronized
    @Throws(IOException::class)
    fun delete(id: String) {
        val list = find(id)
        metas.remove(id)
        forget(id)
        saveState()
        textFile(id).delete()
        indexFile(id).delete()
        if (list.kind == BlocklistKind.IP) compileCidrs()
    }

    private fun forget(id: String) {
        indexes.remove(id)
        networks.remove(id)
    }

    private fun writeDomains(input: InputStream, text: File, index: File): Written {
        val hashes = File.createTempFile("raw", TEMPORARY, folder)
        try {
            var count = 0
            var hasSubdomains = false
            DataOutputStream(FileOutputStream(hashes).buffered()).use { output ->
                text.bufferedWriter().use { writer ->
                    input.bufferedReader().forEachLine { line ->
                        forEachDomain(line) { domain, isWithSubdomains ->
                            if (++count > MAX_ENTRIES) throw IOException("More than $MAX_ENTRIES entries")
                            output.writeLong(hash(domain))
                            writer.write(domain)
                            writer.write("\n")
                            if (isWithSubdomains) hasSubdomains = true
                        }
                    }
                }
            }
            return Written(if (count == 0) 0 else writeIndex(hashes, count, index), hasSubdomains)
        } finally {
            hashes.delete()
        }
    }

    /** Returns how many are different. */
    private fun writeIndex(source: File, count: Int, index: File): Int {
        val hashes = LongArray(count)
        RandomAccessFile(source, "r").use {
            it.channel.map(FileChannel.MapMode.READ_ONLY, 0, it.length()).asLongBuffer().get(hashes)
        }
        hashes.sort()
        var unique = 0
        DataOutputStream(FileOutputStream(index).buffered()).use { output ->
            for (i in hashes.indices) {
                if (i > 0 && hashes[i] == hashes[i - 1]) continue
                output.writeLong(hashes[i])
                unique++
            }
        }
        return unique
    }

    private fun writeNetworks(input: InputStream, text: File): Written {
        val builder = CidrSet.Builder()
        var count = 0
        input.bufferedReader().forEachLine {
            if (builder.add(it) && ++count > MAX_ENTRIES) throw IOException("More than $MAX_ENTRIES entries")
        }
        val set = builder.build()
        text.bufferedWriter().use { writer -> set.lines().forEach { writer.write(it + "\n") } }
        return Written(set.size, false)
    }

    // endregion

    // region What is active

    private fun active(kind: BlocklistKind): List<Blocklist> =
        catalog.filter { it.kind == kind && it.id in enabled && it.id in metas }

    private fun index(id: String): DomainIndex = indexes.getOrPut(id) { DomainIndex(indexFile(id)) }

    private fun networks(id: String): CidrSet = networks.getOrPut(id) {
        CidrSet.Builder().apply { textFile(id).forEachLine { add(it) } }.build()
    }

    /** The names of the lists that have [host]. It may bring its port and its path. */
    @Synchronized
    fun matchDomain(host: String): List<String> {
        val name = domain(host.substringBefore('/').substringBefore('?').substringBefore(':')) ?: return emptyList()
        return active(BlocklistKind.DOMAIN).filter { list ->
            val names = runCatching { index(list.id) }.getOrNull() ?: return@filter false
            names.contains(hash(name)) || metas[list.id]?.hasSubdomains == true && isUnderOne(name, names)
        }.map { it.name }
    }

    private fun isUnderOne(name: String, index: DomainIndex): Boolean {
        var dot = name.indexOf('.')
        while (dot >= 0) {
            if (index.contains(hash(name, dot + 1))) return true
            dot = name.indexOf('.', dot + 1)
        }
        return false
    }

    /** The names of the lists that have [ip]. Never for one of the same network. */
    @Synchronized
    fun matchIp(ip: String): List<String> {
        val address = IpCountryLookup.parse(ip) ?: return emptyList()
        if (IpCountryLookup.isLocal(IpCountryLookup.ipv4Inside(address) ?: address)) return emptyList()
        return active(BlocklistKind.IP).filter { list -> runCatching { networks(list.id) }.getOrNull()?.contains(address) == true }
            .map { it.name }
    }

    /** All the networks of the active lists, one in each line. Null: there is none. */
    fun activeCidrsFile(): File? = cidrsFile.takeIf { it.isFile && it.length() > 0 }

    private fun compileCidrs() {
        val lists = active(BlocklistKind.IP)
        if (lists.isEmpty()) {
            cidrsFile.delete()
            return
        }
        val builder = CidrSet.Builder()
        lists.forEach { builder.add(networks(it.id)) }
        val all = builder.build()
        write(cidrsFile) { writer -> all.lines().forEach { writer.write(it + "\n") } }
    }

    /** The names of the active lists as /etc/hosts has them, once each. */
    @Throws(IOException::class)
    fun writeHosts(output: File): HostsSummary {
        val lists = synchronized(this) { active(BlocklistKind.DOMAIN).map { textFile(it.id) to index(it.id) } }
        var entries = 0
        var isTruncated = false
        output.bufferedWriter().use { writer ->
            writer.write("# OpenManager")
            for ((i, list) in lists.withIndex()) {
                list.first.useLines { lines ->
                    for (domain in lines) {
                        val hash = hash(domain)
                        if ((0 until i).any { lists[it].second.contains(hash) }) continue
                        if (entries >= MAX_HOSTS) {
                            isTruncated = true
                            break
                        }
                        writer.write(if (entries % HOSTS_IN_LINE == 0) "\n0.0.0.0 " else " ")
                        writer.write(domain)
                        entries++
                    }
                }
            }
            writer.write("\n")
        }
        return HostsSummary(entries, isTruncated)
    }

    // endregion

    companion object {
        const val STATE_FILE = "lists.json"
        const val CUSTOM = "custom"
        const val CIDRS_FILE = "active_cidrs.txt"
        const val MAX_ENTRIES = 2_000_000

        /** Android reads the whole file each time that an app looks for a name. */
        const val MAX_HOSTS = 350_000

        /**
         * Android reads the whole file each time that a name is looked for, and with many names in
         * each line it takes a third of the time. 36 is what the oldest of its functions look at.
         */
        const val HOSTS_IN_LINE = 32
        private const val TEMPORARY = ".tmp"

        /** Where the files of hosts send what they block. */
        private val NOWHERE = setOf("0.0.0.0", "127.0.0.1", "0", "::", "::1")
        private val SPACES = Regex("\\s+")

        /**
         * The names of a line of hosts ("0.0.0.0 name"), of an ad blocker ("||name^") or with only the name.
         * Rules about a part of a page, exceptions and comments have none.
         */
        internal fun forEachDomain(line: String, action: (domain: String, isWithSubdomains: Boolean) -> Unit) {
            val text = line.trim()
            if (text.isEmpty() || text[0] in "#![@") return
            if (text.startsWith("||")) {
                val end = text.indexOf('^')
                // With other options it is only for some pages, and here there are no pages.
                if (end < 0 || text.substring(end + 1) !in ADBLOCK_ENDS) return
                domain(text.substring(2, end).removePrefix("*."))?.let { action(it, true) }
                return
            }
            val comment = text.indexOf('#')
            // "name##.ad" hides something in the pages of a name that is not blocked.
            if (comment > 0 && !text[comment - 1].isWhitespace()) return
            val fields = (if (comment > 0) text.substring(0, comment).trim() else text).split(SPACES)
            if (fields[0] in NOWHERE) {
                for (i in 1 until fields.size) domain(fields[i])?.let { action(it, false) }
            } else if (fields.size == 1) {
                val isWithSubdomains = fields[0].startsWith("*.")
                domain(fields[0].removePrefix("*."))?.let { action(it, isWithSubdomains) }
            }
        }

        private val ADBLOCK_ENDS = setOf("", "|", "\$important")

        /** [text] as the name of a computer in Internet, or null: an address or "localhost" are not one. */
        internal fun domain(text: String): String? {
            val name = text.removeSuffix(".").lowercase()
            if (name.length !in 4..253 || name == "localhost.localdomain") return null
            var start = 0
            var labels = 0
            var hasLetters = false
            for (i in 0..name.length) {
                if (i == name.length || name[i] == '.') {
                    if (i - start !in 1..63 || name[start] == '-' || name[i - 1] == '-') return null
                    labels++
                    if (i < name.length) {
                        start = i + 1
                        hasLetters = false
                    }
                } else if (name[i] in 'a'..'z') {
                    hasLetters = true
                } else if (name[i] !in '0'..'9' && name[i] != '-' && name[i] != '_') {
                    return null
                }
            }
            // The last part of a name always has letters, and the one of an address never.
            return name.takeIf { labels >= 2 && hasLetters }
        }

        /** FNV-1a of what comes after [from]. */
        internal fun hash(text: String, from: Int = 0): Long {
            var hash = -0x340d631b7bdddcdbL
            for (i in from until text.length) hash = (hash xor text[i].code.toLong()) * 0x100000001b3L
            return hash
        }
    }
}
