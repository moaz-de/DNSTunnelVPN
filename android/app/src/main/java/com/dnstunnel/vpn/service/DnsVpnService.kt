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
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.nio.ByteBuffer
import java.security.MessageDigest
import java.util.concurrent.ConcurrentLinkedQueue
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
        const val EXTRA_USE_TCP = "use_tcp"
        const val EXTRA_DIRECT_FAST = "direct_fast"
        private const val CHANNEL_ID = "dns_tunnel_vpn"
        private const val NOTIF_ID = 101

        private val _status = MutableStateFlow<VpnStatus>(VpnStatus.Disconnected)
        val status: StateFlow<VpnStatus> = _status
    }

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var vpnJob: Job? = null
    private var tunFd: ParcelFileDescriptor? = null
    private var udpSocket: DatagramSocket? = null
    private val tcpPoolSockets = ArrayList<Socket>()

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_DISCONNECT -> {
                stopTunnel()
                return START_NOT_STICKY
            }
            ACTION_CONNECT -> {
                val serverIp = intent.getStringExtra(EXTRA_SERVER_IP) ?: "10.0.2.2"
                val serverPort = intent.getIntExtra(EXTRA_SERVER_PORT, 5353)
                val domain = intent.getStringExtra(EXTRA_DOMAIN) ?: "t.cybertik.net"
                val psk = intent.getStringExtra(EXTRA_PSK) ?: "dnstunnel-test-psk"
                val useTcp = intent.getBooleanExtra(EXTRA_USE_TCP, true)
                val directFast = intent.getBooleanExtra(EXTRA_DIRECT_FAST, false) && useTcp
                startForeground(NOTIF_ID, buildNotification("Connecting..."))
                startTunnel(serverIp, serverPort, domain, psk, useTcp, directFast)
            }
        }
        return START_STICKY
    }

    private fun startTunnel(serverIp: String, serverPort: Int, domain: String, pskStr: String, useTcp: Boolean, directFast: Boolean) {
        vpnJob?.cancel()
        vpnJob = scope.launch {
            _status.value = VpnStatus.Connecting
            try {
                val serverAddr = InetAddress.getByName(serverIp)
                val tcpPoolSize = 1

                class TcpSlot {
                    val connLock = Any()
                    val sendLock = Any()
                    @Volatile var sock: Socket? = null
                    @Volatile var inp: DataInputStream? = null
                    @Volatile var out: DataOutputStream? = null

                    fun open(timeoutMs: Int) {
                        synchronized(connLock) {
                            try { sock?.close() } catch (_: Exception) {}
                            val s = Socket()
                            s.bind(null) // allocate native fd before VpnService.protect()
                            if (!protect(s)) {
                                throw IllegalStateException("VpnService.protect() failed")
                            }
                            s.tcpNoDelay = true
                            s.soTimeout = timeoutMs
                            s.connect(InetSocketAddress(serverAddr, serverPort), 5000)
                            sock = s
                            synchronized(tcpPoolSockets) { tcpPoolSockets.add(s) }
                            inp = DataInputStream(s.getInputStream())
                            out = DataOutputStream(s.getOutputStream())
                        }
                    }

                    fun send(data: ByteArray, timeoutMs: Int) {
                        synchronized(sendLock) {
                            try {
                                val o = out ?: throw java.io.IOException("No TCP stream")
                                o.writeShort(data.size)
                                o.write(data)
                                o.flush()
                            } catch (e: java.io.IOException) {
                                open(timeoutMs)
                                val o = out ?: throw e
                                o.writeShort(data.size)
                                o.write(data)
                                o.flush()
                            }
                        }
                    }

                    fun recv(timeoutMs: Int): ByteArray {
                        val i = inp ?: throw java.io.IOException("No TCP stream")
                        try {
                            val len = i.readUnsignedShort()
                            val buf = ByteArray(len)
                            i.readFully(buf)
                            return buf
                        } catch (e: java.io.IOException) {
                            if (e is java.net.SocketTimeoutException) throw e
                            open(timeoutMs)
                            throw e
                        }
                    }
                }

                val tcpPool = if (useTcp) List(tcpPoolSize) { TcpSlot() } else emptyList()
                val poolIdx = AtomicInteger(0)
                val currentTimeoutMs = AtomicInteger(5000)

                val sendRaw: (ByteArray) -> Unit
                val setTimeout: (Int) -> Unit

                if (useTcp) {
                    tcpPool[0].open(5000)
                    sendRaw = { data ->
                        val idx = (poolIdx.getAndIncrement() and 0x7FFFFFFF) % tcpPoolSize
                        tcpPool[idx].send(data, currentTimeoutMs.get())
                    }
                    setTimeout = { ms ->
                        currentTimeoutMs.set(ms)
                        for (slot in tcpPool) slot.sock?.soTimeout = ms
                    }
                } else {
                    val sock = DatagramSocket()
                    if (!protect(sock)) {
                        throw IllegalStateException("VpnService.protect() failed")
                    }
                    sock.soTimeout = 3000
                    udpSocket = sock
                    sendRaw = { data ->
                        sock.send(DatagramPacket(data, data.size, serverAddr, serverPort))
                    }
                    setTimeout = { ms -> sock.soTimeout = ms }
                }

                // 1. Handshake on slot 0 (up to 3 attempts)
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
                var handshakeResp: ByteArray? = null
                for (attempt in 0 until 3) {
                    val qname = TunnelProto.encodeQname(initFrame.encode(), "h$attempt", domain)
                    val queryBytes = DnsCodec.buildTxtQuery(txId.getAndIncrement(), qname)
                    try {
                        if (useTcp) {
                            tcpPool[0].send(queryBytes, 5000)
                            handshakeResp = tcpPool[0].recv(5000)
                        } else {
                            sendRaw(queryBytes)
                            val rBuf = ByteArray(2048)
                            val rPkt = DatagramPacket(rBuf, rBuf.size)
                            udpSocket!!.receive(rPkt)
                            handshakeResp = rBuf.copyOf(rPkt.length)
                        }
                        break
                    } catch (e: java.io.IOException) {
                        if (attempt == 2) throw IllegalStateException("Handshake failed: ${e.message}")
                    }
                }
                val hsBytes = handshakeResp ?: throw IllegalStateException("Handshake failed")

                val txtBytes = DnsCodec.parseTxtResponse(hsBytes)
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
                    .setMtu(if (directFast) 1280 else 576)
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

                val pendingPollTimes = ConcurrentLinkedQueue<Long>()

                fun activePollCount(): Int {
                    val cutoff = System.currentTimeMillis() - 600L
                    while (true) {
                        val head = pendingPollTimes.peek() ?: break
                        if (head < cutoff) pendingPollTimes.poll() else break
                    }
                    return pendingPollTimes.size
                }

                fun sendDns(frame: TunnelProto.TunnelFrame) {
                    val frameBytes = frame.encode()
                    val dnsReq = if (directFast) {
                        DnsCodec.buildTxtQuery(txId.getAndIncrement(), "d.$domain", frameBytes)
                    } else {
                        val nonce = Integer.toHexString(txId.getAndIncrement() and 0xFFFF)
                        val q = TunnelProto.encodeQname(frameBytes, nonce, domain)
                        DnsCodec.buildTxtQuery(txId.getAndIncrement(), q)
                    }
                    try {
                        sendRaw(dnsReq)
                    } catch (_: Exception) {
                        pendingPollTimes.clear()
                    }
                }

                fun sendOnePoll() {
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
                    pendingPollTimes.add(System.currentTimeMillis())
                    sendDns(pollFrame.copy(payload = ct))
                }

                val reassemblerLock = Any()

                fun handleIncomingDns(respData: ByteArray) {
                    val txt = DnsCodec.parseTxtResponse(respData) ?: return
                    val rawFrame = TunnelProto.decodeTxtPayload(txt) ?: return
                    val downFrame = TunnelProto.TunnelFrame.decode(rawFrame) ?: return
                    val plain = TunnelCrypto.aeadDecrypt(
                        keys.s2cKey,
                        TunnelCrypto.DIR_S2C,
                        downFrame.seq,
                        downFrame.headerBytes(),
                        downFrame.payload
                    ) ?: return
                    if (downFrame.frameType == TunnelProto.TYPE_POLL) {
                        pendingPollTimes.poll()
                    } else if ((downFrame.frameType == TunnelProto.TYPE_DATA || downFrame.frameType == TunnelProto.TYPE_DATA_MORE) && plain.isNotEmpty()) {
                        pendingPollTimes.poll()
                        lastDataAtMs.set(System.currentTimeMillis())
                        val seg = TunnelProto.InnerSegment.decode(plain) ?: return
                        val packedPkt = synchronized(reassemblerLock) { reassembler.push(seg) }
                        if (packedPkt != null) {
                            val fullPkt = TunnelProto.decompressPacket(packedPkt) ?: return
                            synchronized(tunOut) {
                                tunOut.write(fullPkt)
                            }
                            bytesDown += fullPkt.size
                            _status.value = VpnStatus.Connected(assignedIpStr, bytesUp, bytesDown)
                        }
                        if ((downFrame.frameType == TunnelProto.TYPE_DATA_MORE || directFast) && activePollCount() < 8) {
                            sendOnePoll()
                        }
                    }
                }

                // 3. Open remaining TCP pool slots & launch receiver coroutines
                setTimeout(0)
                if (useTcp) {
                    for (i in 1 until tcpPoolSize) {
                        launch {
                            try { tcpPool[i].open(0) } catch (_: Exception) {}
                        }
                    }
                }
                val recvJobs = if (useTcp) {
                    tcpPool.map { slot ->
                        launch {
                            while (isActive) {
                                val respData = try {
                                    slot.recv(0)
                                } catch (_: Exception) {
                                    if (!isActive) break
                                    delay(50)
                                    continue
                                }
                                handleIncomingDns(respData)
                            }
                        }
                    }
                } else {
                    listOf(launch {
                        val rBuf = ByteArray(2048)
                        val rPkt = DatagramPacket(rBuf, rBuf.size)
                        while (isActive) {
                            val respData = try {
                                udpSocket!!.receive(rPkt)
                                rBuf.copyOf(rPkt.length)
                            } catch (_: Exception) {
                                if (!isActive) break
                                delay(50)
                                continue
                            }
                            handleIncomingDns(respData)
                        }
                    })
                }

                // 4. Windowed downstream long-poll / ticket coroutine
                val pollJob = launch {
                    if (directFast) {
                        // Keep 8 matched DNS query tickets ready on the server so port-53 DPI passes every push 1:1
                        while (isActive) {
                            if (activePollCount() < 8) {
                                sendOnePoll()
                                delay(5L)
                            } else {
                                delay(25L)
                            }
                        }
                        return@launch
                    }
                    while (isActive) {
                        val maxInFlight = if ((System.currentTimeMillis() - lastDataAtMs.get()) < 2500L) 4 else 2
                        if (activePollCount() < maxInFlight) {
                            sendOnePoll()
                            delay(5L)
                        } else {
                            delay(20L)
                        }
                    }
                }

                // 5. Upstream TUN read loop (compressed + pipelined)
                val buf = ByteArray(2048)
                val maxFrag = if (directFast) 1400 else 64
                while (isActive) {
                    val n = tunIn.read(buf)
                    if (n <= 0) continue
                    lastDataAtMs.set(System.currentTimeMillis())
                    val ipPkt = buf.copyOf(n)
                    bytesUp += n
                    _status.value = VpnStatus.Connected(assignedIpStr, bytesUp, bytesDown)

                    val packed = TunnelProto.compressPacket(ipPkt)
                    val pid = pktIdGen.getAndIncrement().toShort()
                    val frags = TunnelProto.fragmentPacket(pid, 0, packed, maxFrag)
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
                        if (idx > 0 && idx % 8 == 0) delay(1L)
                    }
                }
                pollJob.cancel()
                recvJobs.forEach { it.cancel() }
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
        synchronized(tcpPoolSockets) {
            for (s in tcpPoolSockets) {
                try { s.close() } catch (_: Exception) {}
            }
            tcpPoolSockets.clear()
        }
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
