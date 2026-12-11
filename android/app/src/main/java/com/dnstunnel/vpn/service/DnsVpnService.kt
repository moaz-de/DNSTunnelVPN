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
                sock.soTimeout = 1500
                val serverAddr = InetAddress.getByName(serverIp)
                sock.connect(serverAddr, serverPort)
                udpSocket = sock

                // 1. Handshake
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
                val qname = TunnelProto.encodeQname(initFrame.encode(), "h0", domain)
                val queryBytes = DnsCodec.buildTxtQuery(txId.getAndIncrement(), qname)
                sock.send(DatagramPacket(queryBytes, queryBytes.size))

                val recvBuf = ByteArray(2048)
                val recvPkt = DatagramPacket(recvBuf, recvBuf.size)
                sock.receive(recvPkt)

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
                val sockLock = Any()

                fun exchangeDns(frame: TunnelProto.TunnelFrame): Boolean {
                    val nonce = Integer.toHexString(txId.get() and 0xFFF)
                    val q = TunnelProto.encodeQname(frame.encode(), nonce, domain)
                    val dnsReq = DnsCodec.buildTxtQuery(txId.getAndIncrement(), q)
                    val respData: ByteArray? = synchronized(sockLock) {
                        sock.send(DatagramPacket(dnsReq, dnsReq.size))
                        val rBuf = ByteArray(2048)
                        val rPkt = DatagramPacket(rBuf, rBuf.size)
                        try {
                            sock.receive(rPkt)
                            rBuf.copyOf(rPkt.length)
                        } catch (_: Exception) {
                            null
                        }
                    }
                    if (respData != null) {
                        val txt = DnsCodec.parseTxtResponse(respData) ?: return false
                        val rawFrame = TunnelProto.decodeTxtPayload(txt) ?: return false
                        val downFrame = TunnelProto.TunnelFrame.decode(rawFrame) ?: return false
                        val plain = TunnelCrypto.aeadDecrypt(
                            keys.s2cKey,
                            TunnelCrypto.DIR_S2C,
                            downFrame.seq,
                            downFrame.headerBytes(),
                            downFrame.payload
                        ) ?: return false
                        if (downFrame.frameType == TunnelProto.TYPE_DATA && plain.isNotEmpty()) {
                            val seg = TunnelProto.InnerSegment.decode(plain) ?: return true
                            val fullPkt = reassembler.push(seg)
                            if (fullPkt != null) {
                                synchronized(tunOut) {
                                    tunOut.write(fullPkt)
                                }
                                bytesDown += fullPkt.size
                                _status.value = VpnStatus.Connected(assignedIpStr, bytesUp, bytesDown)
                            }
                            return true
                        }
                    }
                    return false
                }

                // 3. Downstream adaptive polling loop
                val pollJob = launch {
                    var idleDelay = 20L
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
                        val gotData = exchangeDns(pollFrame.copy(payload = ct))
                        if (gotData) {
                            idleDelay = 15L
                            continue // Drain downstream queue immediately without sleeping
                        }
                        delay(idleDelay)
                        idleDelay = minOf(idleDelay * 2, 100L)
                    }
                }

                // 4. Upstream TUN read loop
                val buf = ByteArray(2048)
                while (isActive) {
                    val n = tunIn.read(buf)
                    if (n <= 0) continue
                    val ipPkt = buf.copyOf(n)
                    bytesUp += n
                    _status.value = VpnStatus.Connected(assignedIpStr, bytesUp, bytesDown)

                    val pid = pktIdGen.getAndIncrement().toShort()
                    val frags = TunnelProto.fragmentPacket(pid, 0, ipPkt, 95)
                    for (seg in frags) {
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
                        exchangeDns(hdrFrame.copy(payload = ct))
                    }
                }
                pollJob.cancel()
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
