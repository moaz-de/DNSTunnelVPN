package com.dnstunnel.vpn.protocol

import java.nio.ByteBuffer
import java.util.Base64

object TunnelProto {
    const val VERSION: Byte = 0x01
    const val HEADER_LEN: Int = 10
    const val INNER_HDR_LEN: Int = 8

    const val TYPE_HANDSHAKE_INIT: Byte = 0x01
    const val TYPE_HANDSHAKE_RESP: Byte = 0x02
    const val TYPE_DATA: Byte = 0x03
    const val TYPE_POLL: Byte = 0x04
    const val TYPE_CLOSE: Byte = 0x05
    const val TYPE_DATA_MORE: Byte = 0x06

    private const val B32_ALPHABET = "abcdefghijklmnopqrstuvwxyz234567"

    data class TunnelFrame(
        val version: Byte = VERSION,
        val frameType: Byte,
        val sessionId: Int,
        val seq: Int,
        val payload: ByteArray
    ) {
        fun headerBytes(): ByteArray {
            val buf = ByteBuffer.allocate(HEADER_LEN)
            buf.put(version)
            buf.put(frameType)
            buf.putInt(sessionId)
            buf.putInt(seq)
            return buf.array()
        }

        fun encode(): ByteArray {
            val hdr = headerBytes()
            val out = ByteArray(hdr.size + payload.size)
            System.arraycopy(hdr, 0, out, 0, hdr.size)
            System.arraycopy(payload, 0, out, hdr.size, payload.size)
            return out
        }

        companion object {
            fun decode(data: ByteArray): TunnelFrame? {
                if (data.size < HEADER_LEN) return null
                val buf = ByteBuffer.wrap(data)
                val ver = buf.get()
                if (ver != VERSION) return null
                val ftype = buf.get()
                val sid = buf.getInt()
                val seq = buf.getInt()
                val payload = data.copyOfRange(HEADER_LEN, data.size)
                return TunnelFrame(ver, ftype, sid, seq, payload)
            }
        }
    }

    data class InnerSegment(
        val ackSeq: Int,
        val pktId: Short,
        val fragIdx: Byte,
        val fragTotal: Byte,
        val data: ByteArray
    ) {
        fun encode(): ByteArray {
            val buf = ByteBuffer.allocate(INNER_HDR_LEN + data.size)
            buf.putInt(ackSeq)
            buf.putShort(pktId)
            buf.put(fragIdx)
            buf.put(fragTotal)
            buf.put(data)
            return buf.array()
        }

        companion object {
            fun decode(buf: ByteArray): InnerSegment? {
                if (buf.size < INNER_HDR_LEN) return null
                val bb = ByteBuffer.wrap(buf)
                val ackSeq = bb.getInt()
                val pktId = bb.getShort()
                val fragIdx = bb.get()
                val fragTotal = bb.get()
                val totalInt = fragTotal.toInt() and 0xFF
                val idxInt = fragIdx.toInt() and 0xFF
                if (totalInt == 0 || idxInt >= totalInt) return null
                val data = buf.copyOfRange(INNER_HDR_LEN, buf.size)
                return InnerSegment(ackSeq, pktId, fragIdx, fragTotal, data)
            }
        }
    }

    fun fragmentPacket(pktId: Short, ackSeq: Int, packet: ByteArray, maxFragData: Int): List<InnerSegment> {
        if (packet.isEmpty()) return emptyList()
        val total = ((packet.size + maxFragData - 1) / maxFragData)
        val out = ArrayList<InnerSegment>(total)
        var offset = 0
        var idx = 0
        while (offset < packet.size) {
            val end = minOf(offset + maxFragData, packet.size)
            out.add(
                InnerSegment(
                    ackSeq = ackSeq,
                    pktId = pktId,
                    fragIdx = idx.toByte(),
                    fragTotal = total.toByte(),
                    data = packet.copyOfRange(offset, end)
                )
            )
            offset = end
            idx++
        }
        return out
    }

    class Reassembler {
        private data class Pending(
            val total: Int,
            var received: Int = 0,
            val parts: Array<ByteArray?> = arrayOfNulls(total),
            val createdAtMs: Long = System.currentTimeMillis()
        )

        private val pending = HashMap<Short, Pending>()

        fun push(seg: InnerSegment): ByteArray? {
            val now = System.currentTimeMillis()
            pending.entries.removeIf { now - it.value.createdAtMs > 5000L }

            val total = seg.fragTotal.toInt() and 0xFF
            val idx = seg.fragIdx.toInt() and 0xFF
            if (total == 1) return seg.data

            val entry = pending.getOrPut(seg.pktId) { Pending(total) }
            if (entry.total != total) return null
            if (idx < entry.parts.size && entry.parts[idx] == null) {
                entry.parts[idx] = seg.data
                entry.received++
            }
            if (entry.received == entry.total) {
                pending.remove(seg.pktId)
                val size = entry.parts.sumOf { it?.size ?: 0 }
                val full = ByteArray(size)
                var pos = 0
                for (p in entry.parts) {
                    if (p != null) {
                        System.arraycopy(p, 0, full, pos, p.size)
                        pos += p.size
                    }
                }
                return full
            }
            return null
        }
    }

    fun encodeBase32NoPad(data: ByteArray): String {
        val sb = StringBuilder((data.size * 8 + 4) / 5)
        var buffer = 0
        var bitsLeft = 0
        for (b in data) {
            buffer = (buffer shl 8) or (b.toInt() and 0xFF)
            bitsLeft += 8
            while (bitsLeft >= 5) {
                val index = (buffer shr (bitsLeft - 5)) and 0x1F
                bitsLeft -= 5
                sb.append(B32_ALPHABET[index])
            }
        }
        if (bitsLeft > 0) {
            val index = (buffer shl (5 - bitsLeft)) and 0x1F
            sb.append(B32_ALPHABET[index])
        }
        return sb.toString()
    }

    fun encodeQname(frameBytes: ByteArray, nonceHex: String, tunnelDomain: String): String {
        val b32 = encodeBase32NoPad(frameBytes)
        val labels = b32.chunked(60)
        return (labels + nonceHex + tunnelDomain.trimEnd('.')).joinToString(".")
    }

    fun decodeTxtPayload(txtBytes: ByteArray): ByteArray? {
        return try {
            Base64.getUrlDecoder().decode(txtBytes)
        } catch (_: IllegalArgumentException) {
            null
        }
    }
}
