package com.dnstunnel.vpn.protocol

import org.junit.Assert.*
import org.junit.Test

class TunnelProtoTest {

    @Test
    fun base32AndQnameEncoding() {
        val frame = TunnelProto.TunnelFrame(
            frameType = TunnelProto.TYPE_DATA,
            sessionId = 0x11223344,
            seq = 5,
            payload = "hello".toByteArray()
        )
        val qname = TunnelProto.encodeQname(frame.encode(), "n1", "t.example.com")
        assertTrue(qname.endsWith(".n1.t.example.com"))
        val dns = DnsCodec.buildTxtQuery(123, qname)
        assertTrue(dns.size > 20)
    }

    @Test
    fun fragmentAndReassemble() {
        val data = ByteArray(1000) { (it % 251).toByte() }
        val frags = TunnelProto.fragmentPacket(1, data, 60)
        assertEquals(17, frags.size)
        val reassembler = TunnelProto.Reassembler()
        var result: ByteArray? = null
        for (f in frags.reversed()) {
            result = reassembler.push(f)
        }
        assertArrayEquals(data, result)
    }

    @Test
    fun rxAckTrackerSelectiveAck() {
        val rx = TunnelProto.RxAckTracker()
        assertTrue(rx.markReceived(1))
        assertEquals(1, rx.cumAck)
        assertEquals(0, rx.sackBits)
        assertTrue(rx.markReceived(3))
        assertEquals(1, rx.cumAck)
        assertEquals(0b10, rx.sackBits)
        assertFalse(rx.markReceived(3))
        assertTrue(rx.markReceived(2))
        assertEquals(3, rx.cumAck)
        assertEquals(0, rx.sackBits)
        assertTrue(rx.markReceived(50))
        assertEquals(18, rx.cumAck)
    }

    @Test
    fun x25519AndChaChaRoundtrip() {
        val a = TunnelCrypto.generateEphemeral()
        val b = TunnelCrypto.generateEphemeral()
        val keysA = TunnelCrypto.deriveSessionKeys(a.priv, b.pubBytes, a.pubBytes, b.pubBytes)
        val keysB = TunnelCrypto.deriveSessionKeys(b.priv, a.pubBytes, a.pubBytes, b.pubBytes)
        assertArrayEquals(keysA.c2sKey, keysB.c2sKey)
        assertArrayEquals(keysA.s2cKey, keysB.s2cKey)

        val aad = byteArrayOf(1, 2, 3, 4)
        val ct = TunnelCrypto.aeadEncrypt(keysA.c2sKey, TunnelCrypto.DIR_C2S, 1, aad, "secret-ip".toByteArray())
        val pt = TunnelCrypto.aeadDecrypt(keysB.c2sKey, TunnelCrypto.DIR_C2S, 1, aad, ct)
        assertArrayEquals("secret-ip".toByteArray(), pt)
    }

    @Test
    fun compressAndDecompressRoundtrip() {
        val text = "GET /index.html HTTP/1.1\r\nHost: example.com\r\n".repeat(10).toByteArray()
        val packed = TunnelProto.compressPacket(text)
        assertEquals(0x01.toByte(), packed[0])
        assertTrue(packed.size < text.size)
        assertArrayEquals(text, TunnelProto.decompressPacket(packed))
    }
}
