package com.dnstunnel.vpn

import android.app.Activity
import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.dnstunnel.vpn.service.DnsVpnService
import com.dnstunnel.vpn.service.VpnStatus

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            MaterialTheme {
                Surface(modifier = Modifier.fillMaxSize()) {
                    VpnScreen()
                }
            }
        }
    }
}

@Composable
fun VpnScreen() {
    val context = LocalContext.current
    val status by DnsVpnService.status.collectAsState()

    var serverIp by remember { mutableStateOf("163.245.221.126") }
    var serverPort by remember { mutableStateOf("53") }
    var domain by remember { mutableStateOf("t.cybertik.net") }
    var psk by remember { mutableStateOf("dnstunnel-test-psk") }
    var useTcp by remember { mutableStateOf(true) }
    var directFast by remember { mutableStateOf(false) }

    fun launchVpnService() {
        val intent = Intent(context, DnsVpnService::class.java).apply {
            action = DnsVpnService.ACTION_CONNECT
            putExtra(DnsVpnService.EXTRA_SERVER_IP, serverIp.trim())
            putExtra(DnsVpnService.EXTRA_SERVER_PORT, serverPort.toIntOrNull() ?: 53)
            putExtra(DnsVpnService.EXTRA_DOMAIN, domain.trim())
            putExtra(DnsVpnService.EXTRA_PSK, psk)
            putExtra(DnsVpnService.EXTRA_USE_TCP, useTcp)
            putExtra(DnsVpnService.EXTRA_DIRECT_FAST, directFast)
        }
        context.startForegroundService(intent)
    }

    val vpnPermLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            launchVpnService()
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(24.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center
    ) {
        Text("DNS Tunnel VPN", fontSize = 26.sp, fontWeight = FontWeight.Bold)
        Spacer(Modifier.height(12.dp))

        val (statusText, statusColor) = when (val s = status) {
            is VpnStatus.Disconnected -> "Disconnected" to Color.Gray
            is VpnStatus.Connecting -> "Connecting..." to Color(0xFFF59E0B)
            is VpnStatus.Connected -> "Connected • ${s.assignedIp}" to Color(0xFF10B981)
            is VpnStatus.Error -> "Error: ${s.message}" to Color(0xFFEF4444)
        }
        Text(statusText, color = statusColor, fontWeight = FontWeight.Medium)

        if (status is VpnStatus.Connected) {
            val s = status as VpnStatus.Connected
            Spacer(Modifier.height(6.dp))
            Text("↑ ${s.bytesUp} B   ↓ ${s.bytesDown} B", fontSize = 14.sp, color = Color.DarkGray)
        }

        Spacer(Modifier.height(28.dp))

        val isConnectedOrConnecting = status is VpnStatus.Connected || status is VpnStatus.Connecting
        Button(
            onClick = {
                if (isConnectedOrConnecting) {
                    context.startService(
                        Intent(context, DnsVpnService::class.java).apply {
                            action = DnsVpnService.ACTION_DISCONNECT
                        }
                    )
                } else {
                    val prep = VpnService.prepare(context)
                    if (prep != null) {
                        vpnPermLauncher.launch(prep)
                    } else {
                        launchVpnService()
                    }
                }
            },
            shape = CircleShape,
            colors = ButtonDefaults.buttonColors(
                containerColor = if (isConnectedOrConnecting) Color(0xFFEF4444) else Color(0xFF2563EB)
            ),
            modifier = Modifier.size(160.dp)
        ) {
            Text(
                text = if (isConnectedOrConnecting) "Disconnect" else "Connect",
                fontSize = 20.sp,
                fontWeight = FontWeight.Bold
            )
        }

        Spacer(Modifier.height(32.dp))

        OutlinedTextField(
            value = serverIp,
            onValueChange = { serverIp = it },
            label = { Text("Server IP") },
            enabled = !isConnectedOrConnecting,
            singleLine = true,
            modifier = Modifier.fillMaxWidth()
        )
        Spacer(Modifier.height(8.dp))
        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedTextField(
                value = serverPort,
                onValueChange = { serverPort = it },
                label = { Text("Port") },
                enabled = !isConnectedOrConnecting,
                singleLine = true,
                modifier = Modifier.weight(1f)
            )
            OutlinedTextField(
                value = domain,
                onValueChange = { domain = it },
                label = { Text("Tunnel Domain") },
                enabled = !isConnectedOrConnecting,
                singleLine = true,
                modifier = Modifier.weight(2f)
            )
        }
        Spacer(Modifier.height(8.dp))
        OutlinedTextField(
            value = psk,
            onValueChange = { psk = it },
            label = { Text("PSK") },
            enabled = !isConnectedOrConnecting,
            singleLine = true,
            modifier = Modifier.fillMaxWidth()
        )
        Spacer(Modifier.height(8.dp))
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Text("Use DNS-over-TCP (53/tcp)", fontSize = 14.sp)
            Switch(
                checked = useTcp,
                onCheckedChange = { useTcp = it },
                enabled = !isConnectedOrConnecting
            )
        }
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Text("Direct OPT Mode (Port 5354 only)", fontSize = 14.sp)
            Switch(
                checked = directFast,
                onCheckedChange = { directFast = it },
                enabled = !isConnectedOrConnecting && useTcp
            )
        }
    }
}
