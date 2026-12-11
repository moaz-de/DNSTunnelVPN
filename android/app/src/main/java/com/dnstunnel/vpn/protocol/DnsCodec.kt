package com.dnstunnel.vpn.protocol

import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer

object DnsCodec {
    const val QTYPE_TXT: Int = 16
    const val QTYPE_OPT: Int = 41
    const val QCLASS_IN: Int = 1

    fun buildTxtQuery(txId: Int, qname: String, optRdata: ByteArray = ByteArray(0)): ByteArray {
        val out = ByteArrayOutputStream(256 + optRdata.size)
        // Header (12 bytes)
        out.write((txId shr 8) and 0xFF)
        out.write(txId and 0xFF)
        out.write(0x01); out.write(0x00) // Flags: RD=1
        out.write(0x00); out.write(0x01) // QDCOUNT=1
        out.write(0x00); out.write(0x00) // ANCOUNT=0
        out.write(0x00); out.write(0x00) // NSCOUNT=0
        out.write(0x00); out.write(0x01) // ARCOUNT=1 (EDNS0 OPT)

        // QNAME
        for (label in qname.trimEnd('.').split('.')) {
            if (label.isEmpty()) continue
            val bytes = label.toByteArray(Charsets.US_ASCII)
            out.write(bytes.size)
            out.write(bytes)
        }
        out.write(0) // root

        // QTYPE=TXT, QCLASS=IN
        out.write(0x00); out.write(QTYPE_TXT)
        out.write(0x00); out.write(QCLASS_IN)

        // Additional: EDNS0 OPT (root, type 41, UDP size 4096)
        out.write(0x00)
        out.write(0x00); out.write(QTYPE_OPT)
        out.write((4096 shr 8) and 0xFF); out.write(4096 and 0xFF)
        out.write(0); out.write(0); out.write(0); out.write(0)
        out.write((optRdata.size shr 8) and 0xFF); out.write(optRdata.size and 0xFF)
        if (optRdata.isNotEmpty()) {
            out.write(optRdata)
        }

        return out.toByteArray()
    }

    fun parseTxtResponse(packet: ByteArray): ByteArray? {
        if (packet.size < 12) return null
        val buf = ByteBuffer.wrap(packet)
        buf.getShort() // id
        val flags = buf.getShort().toInt() and 0xFFFF
        if ((flags and 0x000F) != 0) return null // non-zero RCODE
        val qdCount = buf.getShort().toInt() and 0xFFFF
        val anCount = buf.getShort().toInt() and 0xFFFF
        buf.getShort() // ns
        buf.getShort() // ar

        var pos = 12
        repeat(qdCount) {
            pos = skipName(packet, pos) ?: return null
            pos += 4
            if (pos > packet.size) return null
        }

        val txtOut = ByteArrayOutputStream()
        repeat(anCount) {
            pos = skipName(packet, pos) ?: return null
            if (pos + 10 > packet.size) return null
            val rtype = ((packet[pos].toInt() and 0xFF) shl 8) or (packet[pos + 1].toInt() and 0xFF)
            val rdlen = ((packet[pos + 8].toInt() and 0xFF) shl 8) or (packet[pos + 9].toInt() and 0xFF)
            pos += 10
            if (pos + rdlen > packet.size) return null
            if (rtype == QTYPE_TXT) {
                val end = pos + rdlen
                while (pos < end) {
                    val slen = packet[pos].toInt() and 0xFF
                    pos++
                    if (pos + slen > end) return null
                    txtOut.write(packet, pos, slen)
                    pos += slen
                }
            } else {
                pos += rdlen
            }
        }
        val result = txtOut.toByteArray()
        return if (result.isEmpty()) null else result
    }

    private fun skipName(packet: ByteArray, start: Int): Int? {
        var pos = start
        while (pos < packet.size) {
            val len = packet[pos].toInt() and 0xFF
            if (len == 0) return pos + 1
            if ((len and 0xC0) == 0xC0) {
                return if (pos + 1 < packet.size) pos + 2 else null
            }
            pos += 1 + len
        }
        return null
    }
}
