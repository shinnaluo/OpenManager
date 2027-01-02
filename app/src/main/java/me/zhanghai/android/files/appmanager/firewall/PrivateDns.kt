/*
 * Copyright (c) 2026 OpenManager
 * All Rights Reserved.
 */

package me.zhanghai.android.files.appmanager.firewall

import android.content.Context
import android.os.Build
import android.provider.Settings
import me.zhanghai.android.files.appmanager.settingsdb.SettingsDatabase
import java.io.DataInputStream
import java.io.IOException
import java.net.IDN
import java.net.InetSocketAddress
import java.net.Socket
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/**
 * The encrypted DNS of Android 9 and later (DNS over TLS), for the whole phone: the router no longer
 * sees which names are asked for. Android itself does it, so nothing of OpenManager keeps running.
 * It goes along with the firewall, that never stops the DNS of the system, and with /etc/hosts, that
 * Android looks at first. Everything here blocks.
 */
object PrivateDns {
    class Provider(val name: String, val host: String)

    val PROVIDERS = listOf(
        Provider("Cloudflare", "one.one.one.one"),
        Provider("Quad9", "dns.quad9.net"),
        Provider("AdGuard", "dns.adguard-dns.com"),
        Provider("Mullvad", "base.dns.mullvad.net")
    )

    enum class Mode(val value: String) { OFF("off"), AUTOMATIC("opportunistic"), HOST("hostname") }

    /** [mode] is null if Android does not tell. */
    class State(val mode: Mode?, val host: String?)

    private const val MODE = "private_dns_mode"
    private const val HOST = "private_dns_specifier"
    private const val PORT = 853
    private const val TIMEOUT_MS = 5000

    val isSupported: Boolean
        get() = Build.VERSION.SDK_INT >= Build.VERSION_CODES.P

    fun canChange(context: Context): Boolean = isSupported && "global" in SettingsDatabase(context).writableNamespaces()

    fun state(context: Context): State {
        fun read(name: String) = runCatching { Settings.Global.getString(context.contentResolver, name) }
        val mode = read(MODE)
        if (mode.isFailure) return State(null, null)
        // Nothing is written there until the person changes it, and then it is automatic.
        val value = mode.getOrNull() ?: return State(Mode.AUTOMATIC, null)
        return State(Mode.entries.firstOrNull { it.value == value }, read(HOST).getOrNull())
    }

    /** Returns the error, or null if it is done. The name goes first: without it, the phone has no DNS. */
    fun set(context: Context, mode: Mode, host: String? = null): String? {
        val settings = SettingsDatabase(context)
        if (mode == Mode.HOST) settings.write("global", HOST, requireNotNull(host))?.let { return it }
        return settings.write("global", MODE, mode.value)
    }

    /** [text] as the name of a server, or null. */
    fun host(text: String): String? {
        val name = text.trim().removePrefix("tls://").trimEnd('/', '.')
        val ascii = runCatching { IDN.toASCII(name) }.getOrNull() ?: return null
        return BlocklistStore.domain(ascii)
    }

    /**
     * Asks [host] for a name as Android will. With a server that does not answer the phone would be
     * left without Internet, so this goes first. Throws if it does not answer well.
     */
    @Throws(IOException::class)
    fun check(host: String) {
        Socket().use { plain ->
            plain.connect(InetSocketAddress(host, PORT), TIMEOUT_MS)
            plain.soTimeout = TIMEOUT_MS
            (SSLSocketFactory.getDefault() as SSLSocketFactory).createSocket(plain, host, PORT, true).use {
                val socket = it as SSLSocket
                socket.startHandshake()
                if (!HttpsURLConnection.getDefaultHostnameVerifier().verify(host, socket.session)) {
                    throw IOException("It is not $host")
                }
                val question = question("example.com")
                socket.outputStream.write(byteArrayOf((question.size shr 8).toByte(), question.size.toByte()) + question)
                socket.outputStream.flush()
                val input = DataInputStream(socket.inputStream)
                val answer = ByteArray(input.readUnsignedShort())
                input.readFully(answer)
                if (!isAnswer(question, answer)) throw IOException("$host does not answer")
            }
        }
    }

    internal fun question(name: String): ByteArray {
        // A number, one question that may be asked to others, and nothing else.
        var message = byteArrayOf(0x4f, 0x4d, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0)
        for (label in name.split('.')) message = message + label.length.toByte() + label.toByteArray()
        return message + byteArrayOf(0, 0, 1, 0, 1)
    }

    /** With the same number, without an error, and with an address at least. */
    internal fun isAnswer(question: ByteArray, answer: ByteArray): Boolean =
        answer.size > question.size && answer[0] == question[0] && answer[1] == question[1] &&
            answer[2].toInt() and 0x80 != 0 && answer[3].toInt() and 0x0f == 0 &&
            (answer[6].toInt() and 0xff shl 8 or (answer[7].toInt() and 0xff)) > 0
}
