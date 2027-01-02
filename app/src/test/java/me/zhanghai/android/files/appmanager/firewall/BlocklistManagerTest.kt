/*
 * Copyright (c) 2026 OpenManager
 * All Rights Reserved.
 */

package me.zhanghai.android.files.appmanager.firewall

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.io.IOException

class BlocklistManagerTest {
    @get:Rule
    val folder = TemporaryFolder()

    private val now = 1_700_000_000_000

    private fun store() = BlocklistStore(folder.root)

    private fun BlocklistStore.add(id: String, text: String) = save(id, text.byteInputStream(), now).also { setEnabled(id, true) }

    private fun domains(line: String): List<Pair<String, Boolean>> =
        ArrayList<Pair<String, Boolean>>().also { all -> BlocklistStore.forEachDomain(line) { domain, isWithAll -> all += domain to isWithAll } }

    // region The files

    @Test
    fun readsTheLinesOfHosts() {
        assertEquals(listOf("ads.example.com" to false), domains("0.0.0.0 Ads.Example.com"))
        assertEquals(listOf("a.example.com" to false, "b.example.com" to false), domains("127.0.0.1\ta.example.com  b.example.com # both"))
        assertEquals(listOf("example.com" to false), domains(":: example.com."))
        for (line in listOf("", "# 0.0.0.0 example.com", "127.0.0.1 localhost", "127.0.0.1 localhost.localdomain", "0.0.0.0 0.0.0.0", "1.2.3.4 router.example.com")) {
            assertEquals(line, emptyList<Any>(), domains(line))
        }
    }

    @Test
    fun readsTheRulesOfAnAdBlocker() {
        assertEquals(listOf("example.com" to true), domains("||example.com^"))
        assertEquals(listOf("example.com" to true), domains("||*.example.com^\$important"))
        for (line in listOf(
            "[Adblock Plus]", "! Title: x.com", "@@||example.com^", "||example.com^\$third-party", "||example.com/ads", "||ads*.example.com^",
            "example.com##.ad", "||zip^"
        )) {
            assertEquals(line, emptyList<Any>(), domains(line))
        }
    }

    @Test
    fun readsNamesAlone() {
        assertEquals(listOf("example.com" to false), domains("example.com"))
        assertEquals(listOf("example.com" to true), domains("*.example.com"))
        for (line in listOf("example", "1.2.3.4", "exa mple.com", "-a.com", "a-.com", "a..com", "exámple.com", "<html>", "a.com;rm", "x".repeat(64) + ".com")) {
            assertEquals(line, emptyList<Any>(), domains(line))
        }
        assertEquals("xn--e1afmkfd.xn--p1ai", BlocklistStore.domain("xn--e1afmkfd.xn--p1ai"))
        assertNull(BlocklistStore.domain("a.".repeat(130) + "com"))
    }

    private fun set(vararg lines: String) = CidrSet.Builder().apply { lines.forEach { add(it) } }.build()

    private fun CidrSet.has(ip: String) = contains(IpCountryLookup.parse(ip)!!)

    @Test
    fun readsAddressesAndNetworks() {
        val set = set("# comment", "5.6.7.8", "1.2.3.77/24 # it starts at 0", "2606:4700::/32", "2a00:1:2:3:4:5:6:7")
        assertEquals(listOf("1.2.3.0/24", "5.6.7.8/32", "2606:4700::/32", "2a00:1:2:3:4:5:6:7/128"), set.lines().toList())
        assertTrue(set.has("1.2.3.0") && set.has("1.2.3.255") && set.has("5.6.7.8"))
        assertFalse(set.has("1.2.2.255") || set.has("1.2.4.0") || set.has("5.6.7.9") || set.has("0.0.0.1") || set.has("255.0.0.1"))
        assertTrue(set.has("2606:4700:ffff::1") && set.has("2a00:1:2:3:4:5:6:7") && set.has("::ffff:1.2.3.4"))
        assertFalse(set.has("2606:4701::1") || set.has("2a00:1:2:3:4:5:6:8") || set.has("2001::1"))
        for (bad in listOf("", "1.2.3", "1.2.3.4/33", "1.2.3.4/", "1.2.3.4/-1", "1.2.3.4/a", "1.2.3.4 5.6.7.8", "256.1.1.1", "example.com", "1.2.3.4/24/24", "2606::/129", "1.2.3.4 && rm")) {
            assertFalse(bad, CidrSet.Builder().add(bad))
        }
    }

    @Test
    fun theNetworkAtHomeIsNeverBlocked() {
        for (local in listOf(
            "0.0.0.0/8", "10.0.0.0/8", "192.168.0.0/16", "192.168.1.1", "172.16.0.0/12", "100.64.0.0/10", "127.0.0.1", "169.254.0.0/16",
            "224.0.0.0/3", "0.0.0.0/0", "192.0.0.0/8", "1.0.0.0/7", "::1", "fe80::1", "fc00::/7", "::/0", "::ffff:1.2.3.4"
        )) {
            assertFalse(local, CidrSet.Builder().add(local))
        }
        assertTrue(CidrSet.Builder().add("192.169.0.0/16"))
    }

    @Test
    fun noNetworkIsInsideAnother() {
        val set = set("1.2.3.4", "1.2.3.0/24", "1.2.0.0/16", "1.2.0.0/24", "1.3.0.0/16", "1.2.3.4", "223.255.255.0/24", "2606:4700::1", "2606:4700::/32")
        assertEquals(listOf("1.2.0.0/16", "1.3.0.0/16", "223.255.255.0/24", "2606:4700::/32"), set.lines().toList())
        // The same as looking one by one.
        val random = java.util.Random(7)
        val lines = List(3000) { "${20 + random.nextInt(4)}.${random.nextInt(256)}.${random.nextInt(256)}.0/${14 + random.nextInt(19)}" }
        val all = set(*lines.toTypedArray())
        val networks = lines.map { CidrSet.parse(it)!! }
        repeat(2000) {
            val address = ByteArray(4).also { random.nextBytes(it) }.also { it[0] = (20 + random.nextInt(4)).toByte() }
            val expected = networks.any { network ->
                (0 until network.prefix).all { (address[it / 8].toInt() xor network.address[it / 8].toInt()) shr (7 - it % 8) and 1 == 0 }
            }
            assertEquals(expected, all.contains(address))
        }
    }

    // endregion

    // region The lists

    @Test
    fun theCatalogIsWhole() {
        val lists = BlocklistManager.CATALOG
        assertEquals(lists.size, lists.map { it.id }.toSet().size)
        assertTrue(lists.all { it.url.startsWith("https://") })
        assertEquals(listOf("bitwire_outbound", "firehol_l1"), lists.filter { it.kind == BlocklistKind.IP }.map { it.id })
        assertEquals(
            listOf("hagezi_tif", "hagezi_tif_medium", "bitwire_outbound", "firehol_l1"),
            lists.filter { it.category == BlocklistCategory.MALWARE_C2 }.map { it.id }
        )
    }

    @Test
    fun saysWhichListsHaveAName() {
        val store = store()
        val meta = store.add("stevenblack", "# hosts\n0.0.0.0 ads.example.com\n0.0.0.0 ads.example.com\n0.0.0.0 example.org\n")
        store.add("hagezi_tif", "||evil.net^\n||example.org^\n")
        assertEquals(2, meta.entryCount)
        assertEquals(now, meta.updatedAt)
        assertFalse(meta.hasSubdomains)
        assertEquals(listOf("StevenBlack Hosts"), store.matchDomain("ADS.example.com:443/path?a=1"))
        assertEquals(listOf("StevenBlack Hosts", "HaGeZi TIF Malware/Phishing"), store.matchDomain("example.org"))
        // A file of hosts is about that name only, and the rules of an ad blocker also about those under it.
        assertEquals(emptyList<String>(), store.matchDomain("www.ads.example.com"))
        assertEquals(listOf("HaGeZi TIF Malware/Phishing"), store.matchDomain("a.b.evil.net"))
        assertEquals(emptyList<String>(), store.matchDomain("notevil.net"))
        assertEquals(emptyList<String>(), store.matchDomain("example.com"))
        assertEquals(emptyList<String>(), store.matchDomain(""))
    }

    @Test
    fun onlyTheChosenOnesCount() {
        val store = store()
        store.save("firehol_l1", "45.1.2.0/24\n192.168.0.0/16\n".byteInputStream(), now)
        assertEquals(emptyList<String>(), store.matchIp("45.1.2.3"))
        assertNull(store.activeCidrsFile())
        store.setEnabled("firehol_l1", true)
        store.setEnabled("bitwire_outbound", true)
        assertEquals(listOf("FireHOL Level 1 IP Sets"), store.matchIp("45.1.2.3"))
        assertEquals(emptyList<String>(), store.matchIp("192.168.1.1"))
        assertEquals(emptyList<String>(), store.matchIp("evil.net"))
        assertEquals("45.1.2.0/24\n", store.activeCidrsFile()!!.readText())
        assertEquals("active_cidrs.txt", store.activeCidrsFile()!!.name)

        // The two together, without repeating.
        store.save("bitwire_outbound", "45.1.2.3\n46.1.1.1\n".byteInputStream(), now)
        assertEquals("45.1.2.0/24\n46.1.1.1/32\n", store.activeCidrsFile()!!.readText())
        assertEquals(listOf("Bitwire Outbound IP Blocklist", "FireHOL Level 1 IP Sets"), store.matchIp("[::ffff:45.1.2.3]"))
        store.setEnabled("firehol_l1", false)
        assertEquals("45.1.2.3/32\n46.1.1.1/32\n", store.activeCidrsFile()!!.readText())
        store.delete("bitwire_outbound")
        assertNull(store.activeCidrsFile())
        val status = store.statuses().first { it.list.id == "bitwire_outbound" }
        assertTrue(status.isEnabled && !status.isDownloaded && !status.isActive)
    }

    @Test
    fun theyAreThereAfterClosingTheApp() {
        store().apply {
            add("hagezi_tif", "||evil.net^\n")
            add("firehol_l1", "45.1.2.0/24\n")
        }
        File(folder.root, "cut.tmp").writeText("0.0.0.0 exam")
        val back = store()
        assertEquals(listOf("HaGeZi TIF Malware/Phishing"), back.matchDomain("www.evil.net"))
        assertEquals(listOf("FireHOL Level 1 IP Sets"), back.matchIp("45.1.2.3"))
        assertEquals(BlocklistMeta(1, now, 9, true), back.statuses().first { it.list.id == "hagezi_tif" }.meta)
        assertTrue(folder.root.list()!!.none { it.endsWith(".tmp") })

        File(folder.root, BlocklistStore.STATE_FILE).writeText("{\"enabled\":[")
        assertTrue(store().statuses().none { it.isEnabled || it.isDownloaded })
    }

    @Test
    fun aDownloadThatGoesWrongLeavesTheOldOne() {
        val store = store()
        store.add("stevenblack", "0.0.0.0 ads.example.com\n")
        try {
            store.save("stevenblack", "<html><body>Not found</body></html>".byteInputStream(), now + 1)
            fail("A page was taken as a list")
        } catch (_: IOException) {
        }
        assertEquals(listOf("StevenBlack Hosts"), store.matchDomain("ads.example.com"))
        assertEquals(now, store.statuses().first { it.list.id == "stevenblack" }.meta!!.updatedAt)
        assertTrue(folder.root.list()!!.none { it.endsWith(".tmp") })
    }

    // endregion

    // region /etc/hosts

    @Test
    fun writesTheHostsOfAllTheListsOnce() {
        val store = store()
        store.add("stevenblack", "0.0.0.0 a.example.com\n0.0.0.0 b.example.com\n")
        store.add("hagezi_tif", "||b.example.com^\n||evil.net^\n")
        val file = folder.newFile("hosts")
        assertEquals(HostsSummary(3, false), store.writeHosts(file))
        assertEquals("# OpenManager\n0.0.0.0 a.example.com\n0.0.0.0 b.example.com\n0.0.0.0 evil.net\n", file.readText())
    }

    @Test
    fun onlyOurHostsAreTakenAway() {
        val mount = BlocklistManager.mountHostsScript("/data/user/0/com.y.om/it's")
        // What is there is copied after taking ours away, or it would grow each time.
        assertTrue(mount.indexOf("umount /system/etc/hosts") < mount.indexOf("cat /system/etc/hosts"))
        assertTrue(mount.indexOf("chcon") < mount.indexOf("mount -o bind /data/adb/om_hosts /system/etc/hosts"))
        assertTrue(mount.lines().none { it.startsWith("|") })
        for (script in listOf(mount, BlocklistManager.unmountHostsScript())) {
            assertTrue("grep -q \"/adb/om_hosts \"" in script)
            assertTrue("while ours; do \$N umount /system/etc/hosts || exit 1; done" in script)
        }
        assertFalse("umount" in BlocklistManager.checkHostsScript())
    }

    // endregion

    @Test
    fun aCategoryComesBackWithWhatItHad() {
        val store = store()
        val first = setOf("hagezi_multi", "hagezi_tif_medium", "firehol_l1")
        assertEquals(listOf("hagezi_multi"), store.setCategoryEnabled(BlocklistCategory.ADS_TRACKERS, true, first).map { it.id })
        store.add("oisd_big", "||ads.example.com^")
        store.setEnabled("hagezi_multi", false)
        store.add("firehol_l1", "203.0.113.0/24")
        assertEquals(emptyList<Blocklist>(), store.setCategoryEnabled(BlocklistCategory.ADS_TRACKERS, false, first))
        assertEquals(emptyList<String>(), store.matchDomain("ads.example.com"))
        // The other category goes on, and this one is remembered after closing the app.
        assertEquals(1, store.matchIp("203.0.113.9").size)
        val again = store()
        assertEquals(listOf("oisd_big"), again.setCategoryEnabled(BlocklistCategory.ADS_TRACKERS, true, first).map { it.id })
        assertEquals(listOf("OISD Big"), again.matchDomain("ads.example.com"))
        again.setCategoryEnabled(BlocklistCategory.MALWARE_C2, false, first)
        assertNull(again.activeCidrsFile())
    }

    @Test
    fun theListsOfThePersonWorkAsTheOthers() {
        val store = store()
        val names = store.addCustom("Mine", "https://example.com/a.txt", BlocklistKind.DOMAIN)!!
        val networks = store.addCustom("Networks", "https://example.com/b.txt", BlocklistKind.IP)!!
        assertNull(store.addCustom("Again", "https://example.com/a.txt", BlocklistKind.DOMAIN))
        store.add(names.id, "0.0.0.0 ads.example.com")
        store.add(networks.id, "203.0.113.0/24")
        val again = store()
        assertEquals(listOf("Mine"), again.matchDomain("ads.example.com"))
        assertEquals(listOf("Networks"), again.matchIp("203.0.113.9"))
        again.removeCustom(names.id)
        again.removeCustom(networks.id)
        assertNull(again.activeCidrsFile())
        assertEquals(BlocklistManager.CATALOG, store().statuses().map { it.list })
        assertEquals(listOf(BlocklistStore.STATE_FILE), folder.root.list()!!.toList())
    }

    @Test
    fun onlyEncryptedAddressesAreLists() {
        assertEquals("https://example.com/a.txt", BlocklistManager.listUrl(" example.com/a.txt "))
        assertEquals("https://example.com/a.txt", BlocklistManager.listUrl("https://example.com/a.txt"))
        for (text in listOf("", "http://example.com/a", "file:///etc/hosts", "https://", "localhost/a", "https://a b.com")) {
            assertNull(text, BlocklistManager.listUrl(text))
        }
    }
}
