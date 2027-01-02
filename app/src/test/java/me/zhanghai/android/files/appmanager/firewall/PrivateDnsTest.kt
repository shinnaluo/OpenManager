/*
 * Copyright (c) 2026 OpenManager
 * All Rights Reserved.
 */

package me.zhanghai.android.files.appmanager.firewall

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class PrivateDnsTest {
    private val question = PrivateDns.question("example.com")

    @Test
    fun asksForTheAddressOfAName() {
        val name = byteArrayOf(7) + "example".toByteArray() + byteArrayOf(3) + "com".toByteArray() + byteArrayOf(0, 0, 1, 0, 1)
        assertArrayEquals(name, question.copyOfRange(12, question.size))
    }

    @Test
    fun onlyAnAddressIsAnAnswer() {
        val answer = question.copyOf(question.size + 16).also {
            it[2] = 0x81.toByte()
            it[3] = 0x80.toByte()
            it[7] = 1
        }
        assertTrue(PrivateDns.isAnswer(question, answer))
        assertFalse(PrivateDns.isAnswer(question, question))
        assertFalse(PrivateDns.isAnswer(question, answer.copyOf().also { it[7] = 0 }))
        assertFalse(PrivateDns.isAnswer(question, answer.copyOf().also { it[3] = 0x83.toByte() }))
        assertFalse(PrivateDns.isAnswer(question, answer.copyOf().also { it[0] = 1 }))
    }

    @Test
    fun readsTheNameOfAServer() {
        assertEquals("dns.quad9.net", PrivateDns.host(" tls://DNS.Quad9.net/ "))
        for (text in listOf("", "1.1.1.1", "dns", "https://dns.google/dns-query", "a b.com")) assertNull(text, PrivateDns.host(text))
        assertTrue(PrivateDns.PROVIDERS.all { PrivateDns.host(it.host) == it.host })
    }
}
