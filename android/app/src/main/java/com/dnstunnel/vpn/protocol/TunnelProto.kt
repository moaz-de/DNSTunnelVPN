package com.dnstunnel.vpn.protocol

import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.util.Base64
import java.util.zip.Deflater
import java.util.zip.Inflater

object TunnelProto {
    const val VERSION: Byte = 0x01
    const val HEADER_LEN: Int = 10
    const val INNER_HDR_LEN: Int = 16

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

    data class PollAck(val ackSeq: Int, val ackBits: Int) {
        fun encode(): ByteArray {
            val buf = ByteBuffer.allocate(8)
            buf.putInt(ackSeq)
            buf.putInt(ackBits)
            return buf.array()
        }

        companion object {
            fun decode(buf: ByteArray): PollAck? {
                if (buf.size < 8) return null
                val bb = ByteBuffer.wrap(buf)
                return PollAck(bb.getInt(), bb.getInt())
            }
        }
    }

    data class InnerSegment(
        val dataSeq: Int,
        val ackSeq: Int,
        val ackBits: Int,
        val pktId: Short,
        val fragIdx: Byte,
        val fragTotal: Byte,
        val data: ByteArray
    ) {
        fun encode(): ByteArray {
            val buf = ByteBuffer.allocate(INNER_HDR_LEN + data.size)
            buf.putInt(dataSeq)
            buf.putInt(ackSeq)
            buf.putInt(ackBits)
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
                val dataSeq = bb.getInt()
                val ackSeq = bb.getInt()
                val ackBits = bb.getInt()
                val pktId = bb.getShort()
                val fragIdx = bb.get()
                val fragTotal = bb.get()
                val totalInt = fragTotal.toInt() and 0xFF
                val idxInt = fragIdx.toInt() and 0xFF
                if (totalInt == 0 || idxInt >= totalInt) return null
                val data = buf.copyOfRange(INNER_HDR_LEN, buf.size)
                return InnerSegment(dataSeq, ackSeq, ackBits, pktId, fragIdx, fragTotal, data)
            }
        }
    }

    class RxAckTracker {
        var cumAck: Int = 0
            private set
        var sackBits: Int = 0
            private set

        fun markReceived(seq: Int): Boolean {
            if (seq <= 0 || seq <= cumAck) return false
            var diff = seq - cumAck
            if (diff > 32) {
                val advance = diff - 32
                if (advance >= 32) {
                    cumAck = seq - 32
                    sackBits = 0
                } else {
                    cumAck += advance
                    sackBits = sackBits ushr advance
                }
                diff = seq - cumAck
            }
            val bit = 1 shl (diff - 1)
            if ((sackBits and bit) != 0) return false
            sackBits = sackBits or bit
            while ((sackBits and 1) != 0) {
                cumAck++
                sackBits = sackBits ushr 1
            }
            return true
        }
    }

    fun fragmentPacket(pktId: Short, packet: ByteArray, maxFragData: Int): List<InnerSegment> {
        if (packet.isEmpty()) return emptyList()
        val total = ((packet.size + maxFragData - 1) / maxFragData)
        val out = ArrayList<InnerSegment>(total)
        var offset = 0
        var idx = 0
        while (offset < packet.size) {
            val end = minOf(offset + maxFragData, packet.size)
            out.add(
                InnerSegment(
                    dataSeq = 0,
                    ackSeq = 0,
                    ackBits = 0,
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

    fun compressPacket(pkt: ByteArray): ByteArray {
        val deflater = Deflater(Deflater.BEST_SPEED, false)
        return try {
            deflater.setInput(pkt)
            deflater.finish()
            val out = ByteArrayOutputStream(pkt.size)
            val buf = ByteArray(256)
            while (!deflater.finished()) {
                val n = deflater.deflate(buf)
                if (n > 0) out.write(buf, 0, n) else break
            }
            val compressed = out.toByteArray()
            if (compressed.size < pkt.size) {
                byteArrayOf(0x01) + compressed
            } else {
                byteArrayOf(0x00) + pkt
            }
        } catch (_: Exception) {
            byteArrayOf(0x00) + pkt
        } finally {
            deflater.end()
        }
    }

    fun decompressPacket(buf: ByteArray): ByteArray? {
        if (buf.isEmpty()) return null
        return when (buf[0]) {
            0x00.toByte() -> buf.copyOfRange(1, buf.size)
            0x01.toByte() -> {
                val inflater = Inflater(false)
                try {
                    inflater.setInput(buf, 1, buf.size - 1)
                    val out = ByteArrayOutputStream(buf.size * 2)
                    val tmp = ByteArray(512)
                    while (!inflater.finished()) {
                        val n = inflater.inflate(tmp)
                        if (n > 0) out.write(tmp, 0, n) else if (inflater.needsInput() || inflater.needsDictionary()) break
                    }
                    out.toByteArray()
                } catch (_: Exception) {
                    null
                } finally {
                    inflater.end()
                }
            }
            else -> null
        }
    }
}
