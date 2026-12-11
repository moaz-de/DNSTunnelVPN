package com.dnstunnel.vpn.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import com.dnstunnel.vpn.protocol.DnsCodec
import com.dnstunnel.vpn.protocol.TunnelCrypto
import com.dnstunnel.vpn.protocol.TunnelProto
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.nio.ByteBuffer
import java.security.MessageDigest
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

sealed class VpnStatus {
    data object Disconnected : VpnStatus()
    data object Connecting : VpnStatus()
    data class Connected(val assignedIp: String, val bytesUp: Long, val bytesDown: Long) : VpnStatus()
    data class Error(val message: String) : VpnStatus()
}

class DnsVpnService : VpnService() {

    companion object {
        const val ACTION_CONNECT = "com.dnstunnel.vpn.CONNECT"
        const val ACTION_DISCONNECT = "com.dnstunnel.vpn.DISCONNECT"
        const val EXTRA_SERVER_IP = "server_ip"
        const val EXTRA_SERVER_PORT = "server_port"
        const val EXTRA_DOMAIN = "domain"
        const val EXTRA_PSK = "psk"
        private const val CHANNEL_ID = "dns_tunnel_vpn"
        private const val NOTIF_ID = 101

        private val _status = MutableStateFlow<VpnStatus>(VpnStatus.Disconnected)
        val status: StateFlow<VpnStatus> = _status
    }

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var vpnJob: Job? = null
    private var tunFd: ParcelFileDescriptor? = null
    private var udpSocket: DatagramSocket? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_DISCONNECT -> {
                stopTunnel()
                return START_NOT_STICKY
            }
            ACTION_CONNECT -> {
                val serverIp = intent.getStringExtra(EXTRA_SERVER_IP) ?: "10.0.2.2"
                val serverPort = intent.getIntExtra(EXTRA_SERVER_PORT, 5353)
                val domain = intent.getStringExtra(EXTRA_DOMAIN) ?: "t.example.com"
                val psk = intent.getStringExtra(EXTRA_PSK) ?: "dnstunnel-test-psk"
                startForeground(NOTIF_ID, buildNotification("Connecting..."))
                startTunnel(serverIp, serverPort, domain, psk)
            }
        }
        return START_STICKY
    }

    private fun startTunnel(serverIp: String, serverPort: Int, domain: String, pskStr: String) {
        vpnJob?.cancel()
        vpnJob = scope.launch {
            _status.value = VpnStatus.Connecting
            try {
                val sock = DatagramSocket()
                if (!protect(sock)) {
                    throw IllegalStateException("VpnService.protect() failed")
                }
                sock.soTimeout = 3000
                val serverAddr = InetAddress.getByName(serverIp)
                udpSocket = sock

                // 1. Handshake (up to 3 attempts)
                val psk = pskStr.toByteArray(Charsets.UTF_8)
                val eph = TunnelCrypto.generateEphemeral()
                val nowSec = System.currentTimeMillis() / 1000L
                val tag = TunnelCrypto.computeInitTag(psk, eph.pubBytes, nowSec)

                val initPayload = ByteBuffer.allocate(72)
                    .put(eph.pubBytes)
                    .putLong(nowSec)
                    .put(tag)
                    .array()

                val initFrame = TunnelProto.TunnelFrame(
                    frameType = TunnelProto.TYPE_HANDSHAKE_INIT,
                    sessionId = 0,
                    seq = 0,
                    payload = initPayload
                )
                val txId = AtomicInteger(1)
                val recvBuf = ByteArray(2048)
                val recvPkt = DatagramPacket(recvBuf, recvBuf.size)
                var handshakeOk = false
                for (attempt in 0 until 3) {
                    val qname = TunnelProto.encodeQname(initFrame.encode(), "h$attempt", domain)
                    val queryBytes = DnsCodec.buildTxtQuery(txId.getAndIncrement(), qname)
                    sock.send(DatagramPacket(queryBytes, queryBytes.size, serverAddr, serverPort))
                    try {
                        sock.receive(recvPkt)
                        handshakeOk = true
                        break
                    } catch (_: java.net.SocketTimeoutException) {
                        if (attempt == 2) throw IllegalStateException("Handshake timed out (3 attempts)")
                    }
                }
                if (!handshakeOk) throw IllegalStateException("Handshake failed")

                val txtBytes = DnsCodec.parseTxtResponse(recvBuf.copyOf(recvPkt.length))
                    ?: throw IllegalStateException("Handshake rejected by server")
                val respBytes = TunnelProto.decodeTxtPayload(txtBytes)
                    ?: throw IllegalStateException("Invalid handshake TXT encoding")
                val respFrame = TunnelProto.TunnelFrame.decode(respBytes)
                    ?: throw IllegalStateException("Invalid handshake frame")
                if (respFrame.frameType != TunnelProto.TYPE_HANDSHAKE_RESP || respFrame.payload.size != 68) {
                    throw IllegalStateException("Unexpected handshake response")
                }

                val sessionId = respFrame.sessionId
                val srvPub = respFrame.payload.copyOfRange(0, 32)
                val assignedIpBytes = respFrame.payload.copyOfRange(32, 36)
                val respTag = respFrame.payload.copyOfRange(36, 68)
                val expectedTag = TunnelCrypto.computeRespTag(psk, srvPub, eph.pubBytes, sessionId, assignedIpBytes)
                if (!MessageDigest.isEqual(respTag, expectedTag)) {
                    throw IllegalStateException("Server authentication tag mismatch")
                }

                val keys = TunnelCrypto.deriveSessionKeys(eph.priv, srvPub, eph.pubBytes, srvPub)
                val assignedIpStr = assignedIpBytes.joinToString(".") { (it.toInt() and 0xFF).toString() }

                // 2. Establish Android TUN interface
                val builder = Builder()
                    .setSession("DNS Tunnel VPN")
                    .addAddress(assignedIpStr, 24)
                    .addRoute("0.0.0.0", 0)
                    .addDnsServer("8.8.8.8")
                    .setMtu(1280)
                val pfd = builder.establish() ?: throw IllegalStateException("TUN establish() returned null")
                tunFd = pfd

                var bytesUp = 0L
                var bytesDown = 0L
                _status.value = VpnStatus.Connected(assignedIpStr, bytesUp, bytesDown)
                updateNotification("Connected ($assignedIpStr)")

                val tunIn = FileInputStream(pfd.fileDescriptor)
                val tunOut = FileOutputStream(pfd.fileDescriptor)
                val c2sSeq = AtomicInteger(1)
                val pktIdGen = AtomicInteger(1)
                val reassembler = TunnelProto.Reassembler()
                val sendLock = Any()
                val lastDataAtMs = AtomicLong(System.currentTimeMillis())

                fun sendDns(frame: TunnelProto.TunnelFrame) {
                    val nonce = Integer.toHexString(txId.get() and 0xFFFF)
                    val q = TunnelProto.encodeQname(frame.encode(), nonce, domain)
                    val dnsReq = DnsCodec.buildTxtQuery(txId.getAndIncrement(), q)
                    synchronized(sendLock) {
                        sock.send(DatagramPacket(dnsReq, dnsReq.size, serverAddr, serverPort))
                    }
                }

                // 3. Dedicated full-duplex DNS receiver coroutine (pipelined)
                sock.soTimeout = 0 // non-blocking wait in dedicated receiver thread
                val recvJob = launch {
                    val rBuf = ByteArray(2048)
                    val rPkt = DatagramPacket(rBuf, rBuf.size)
                    while (isActive) {
                        try {
                            sock.receive(rPkt)
                        } catch (_: Exception) {
                            if (!isActive) break
                            continue
                        }
                        val respData = rBuf.copyOf(rPkt.length)
                        val txt = DnsCodec.parseTxtResponse(respData) ?: continue
                        val rawFrame = TunnelProto.decodeTxtPayload(txt) ?: continue
                        val downFrame = TunnelProto.TunnelFrame.decode(rawFrame) ?: continue
                        val plain = TunnelCrypto.aeadDecrypt(
                            keys.s2cKey,
                            TunnelCrypto.DIR_S2C,
                            downFrame.seq,
                            downFrame.headerBytes(),
                            downFrame.payload
                        ) ?: continue
                        if (downFrame.frameType == TunnelProto.TYPE_DATA && plain.isNotEmpty()) {
                            lastDataAtMs.set(System.currentTimeMillis())
                            val seg = TunnelProto.InnerSegment.decode(plain) ?: continue
                            val fullPkt = reassembler.push(seg)
                            if (fullPkt != null) {
                                synchronized(tunOut) {
                                    tunOut.write(fullPkt)
                                }
                                bytesDown += fullPkt.size
                                _status.value = VpnStatus.Connected(assignedIpStr, bytesUp, bytesDown)
                            }
                        }
                    }
                }

                // 4. Pipelined downstream poller coroutine
                val pollJob = launch {
                    while (isActive) {
                        val seq = c2sSeq.getAndIncrement()
                        val pollFrame = TunnelProto.TunnelFrame(
                            frameType = TunnelProto.TYPE_POLL,
                            sessionId = sessionId,
                            seq = seq,
                            payload = ByteArray(0)
                        )
                        val ct = TunnelCrypto.aeadEncrypt(
                            keys.c2sKey,
                            TunnelCrypto.DIR_C2S,
                            seq,
                            pollFrame.headerBytes(),
                            ByteArray(0)
                        )
                        sendDns(pollFrame.copy(payload = ct))
                        val active = (System.currentTimeMillis() - lastDataAtMs.get()) < 1500L
                        delay(if (active) 25L else 150L)
                    }
                }

                // 5. Upstream TUN read loop (pipelined)
                val buf = ByteArray(2048)
                while (isActive) {
                    val n = tunIn.read(buf)
                    if (n <= 0) continue
                    lastDataAtMs.set(System.currentTimeMillis())
                    val ipPkt = buf.copyOf(n)
                    bytesUp += n
                    _status.value = VpnStatus.Connected(assignedIpStr, bytesUp, bytesDown)

                    val pid = pktIdGen.getAndIncrement().toShort()
                    val frags = TunnelProto.fragmentPacket(pid, 0, ipPkt, 95)
                    for ((idx, seg) in frags.withIndex()) {
                        val seq = c2sSeq.getAndIncrement()
                        val hdrFrame = TunnelProto.TunnelFrame(
                            frameType = TunnelProto.TYPE_DATA,
                            sessionId = sessionId,
                            seq = seq,
                            payload = ByteArray(0)
                        )
                        val ct = TunnelCrypto.aeadEncrypt(
                            keys.c2sKey,
                            TunnelCrypto.DIR_C2S,
                            seq,
                            hdrFrame.headerBytes(),
                            seg.encode()
                        )
                        sendDns(hdrFrame.copy(payload = ct))
                        if (idx > 0 && idx % 6 == 0) delay(2L)
                    }
                }
                pollJob.cancel()
                recvJob.cancel()
            } catch (e: Exception) {
                if (isActive) {
                    _status.value = VpnStatus.Error(e.message ?: "Connection failed")
                }
            }
        }
    }

    private fun stopTunnel() {
        vpnJob?.cancel()
        vpnJob = null
        try { udpSocket?.close() } catch (_: Exception) {}
        udpSocket = null
        try { tunFd?.close() } catch (_: Exception) {}
        tunFd = null
        _status.value = VpnStatus.Disconnected
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    override fun onDestroy() {
        stopTunnel()
        scope.cancel()
        super.onDestroy()
    }

    private fun buildNotification(text: String): Notification {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = getSystemService(NotificationManager::class.java)
            if (nm.getNotificationChannel(CHANNEL_ID) == null) {
                nm.createNotificationChannel(
                    NotificationChannel(CHANNEL_ID, "DNS Tunnel VPN", NotificationManager.IMPORTANCE_LOW)
                )
            }
        }
        return Notification.Builder(this, CHANNEL_ID)
            .setContentTitle("DNS Tunnel VPN")
            .setContentText(text)
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setOngoing(true)
            .build()
    }

    private fun updateNotification(text: String) {
        val nm = getSystemService(NotificationManager::class.java)
        nm.notify(NOTIF_ID, buildNotification(text))
    }
}
