package dev.nyx.app.ui

import android.content.Context
import android.content.Intent
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Email
import androidx.compose.material.icons.filled.Person
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material3.Button
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import dev.nyx.app.NyxService
import dev.nyx.app.data.NodeController
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

private enum class Tab(val label: String, val icon: ImageVector) {
    Chats("Chats", Icons.Default.Email),
    Contacts("Contacts", Icons.Default.Person),
    Settings("Settings", Icons.Default.Settings),
}

@Composable
fun NyxRoot() {
    val context = LocalContext.current
    var identityEpoch by remember { mutableIntStateOf(0) }
    val hasIdentity = remember(identityEpoch) { NodeController.hasIdentity() }
    if (!hasIdentity) {
        OnboardingScreen(
            onCreated = {
                identityEpoch++
                startNodeService(context)
            },
        )
    } else {
        AppScaffold(
            onIdentityWiped = {
                identityEpoch++
                try {
                    context.stopService(Intent(context, NyxService::class.java))
                } catch (_: Exception) {
                }
            },
        )
    }
}

fun startNodeService(context: Context) {
    try {
        ContextCompat.startForegroundService(context, Intent(context, NyxService::class.java))
    } catch (_: Exception) {
    }
}

@Composable
private fun OnboardingScreen(onCreated: () -> Unit) {
    var name by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    val scope = rememberCoroutineScope()

    Surface(Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .verticalScroll(rememberScrollState())
                .padding(24.dp),
            verticalArrangement = Arrangement.Center,
        ) {
            Text(
                "Nyx",
                style = MaterialTheme.typography.displaySmall,
                color = MaterialTheme.colorScheme.primary,
            )
            Spacer(Modifier.height(8.dp))
            Text(
                "Serverless, encrypted, peer-to-peer messaging",
                style = MaterialTheme.typography.titleMedium,
            )
            Spacer(Modifier.height(24.dp))
            Text(
                "• Hybrid post-quantum encryption (X25519 + ML-KEM-768, Ed25519 + ML-DSA-65)\n" +
                    "• Tor-only anonymous transport (no direct connections)\n" +
                    "• Onion-routed packet mixing with cover traffic and long delays\n" +
                    "• No accounts, no servers, no phone number\n" +
                    "• Local encrypted storage with 7-day auto-expiry",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Spacer(Modifier.height(24.dp))
            OutlinedTextField(
                value = name,
                onValueChange = { if (it.length <= 64) name = it },
                label = { Text("Display name") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
            Spacer(Modifier.height(16.dp))
            Button(
                onClick = {
                    if (busy) return@Button
                    busy = true
                    error = null
                    scope.launch {
                        try {
                            withContext(Dispatchers.IO) { NodeController.createIdentity(name) }
                            onCreated()
                        } catch (e: Exception) {
                            error = e.message ?: "Unable to create identity"
                        } finally {
                            busy = false
                        }
                    }
                },
                enabled = !busy,
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text(if (busy) "Creating…" else "Create identity")
            }
            error?.let {
                Spacer(Modifier.height(12.dp))
                Text(it, color = MaterialTheme.colorScheme.error)
            }
            Spacer(Modifier.height(20.dp))
            Text(
                "Experimental software. Anonymity mode forces all traffic over Tor onion services " +
                    "(slower, but never exposes your IP to peers). Message delivery is best-effort and " +
                    "requires both peers to be online. Tor bootstrap may take a minute. Your identity " +
                    "exists only on this device — wiping the app destroys it permanently.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun AppScaffold(onIdentityWiped: () -> Unit) {
    val status by NodeController.status.collectAsState()
    var tab by remember { mutableStateOf(Tab.Chats) }
    var chat by remember { mutableStateOf<Pair<String, String>?>(null) }
    val snackbarHostState = remember { SnackbarHostState() }

    LaunchedEffect(Unit) {
        NodeController.errors.collect { msg ->
            snackbarHostState.showSnackbar(msg)
        }
    }

    val current = chat
    if (current != null) {
        ChatScreen(peer = current.first, name = current.second, onBack = { chat = null })
        return
    }

    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        topBar = {
            TopAppBar(
                title = { Text("Nyx") },
                actions = { StatusChip(status) },
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = MaterialTheme.colorScheme.background,
                ),
            )
        },
        bottomBar = {
            NavigationBar {
                Tab.values().forEach { t ->
                    NavigationBarItem(
                        selected = tab == t,
                        onClick = { tab = t },
                        icon = { Icon(t.icon, contentDescription = t.label) },
                        label = { Text(t.label) },
                    )
                }
            }
        },
        snackbarHost = { SnackbarHost(snackbarHostState) },
    ) { padding ->
        Box(
            Modifier
                .padding(padding)
                .fillMaxSize(),
        ) {
            when (tab) {
                Tab.Chats -> ChatsScreen(
                    onOpenChat = { peer, name -> chat = peer to name },
                    onGoContacts = { tab = Tab.Contacts },
                )

                Tab.Contacts -> ContactsScreen(
                    onOpenChat = { peer, name -> chat = peer to name },
                )

                Tab.Settings -> SettingsScreen(onWiped = onIdentityWiped)
            }
        }
    }
}

@Composable
private fun StatusChip(status: NodeController.StatusInfo) {
    val (text, color) = when {
        !status.running -> "starting" to Color(0xFFFBBF24)
        status.torEnabled && status.torReady -> "online · Tor" to Color(0xFF34D399)
        status.torEnabled -> "Tor bootstrapping" to Color(0xFFFBBF24)
        status.irohReady -> "online" to Color(0xFF34D399)
        else -> "connecting" to Color(0xFFFBBF24)
    }
    Row(
        verticalAlignment = Alignment.CenterVertically,
        modifier = Modifier.padding(end = 12.dp),
    ) {
        Box(
            Modifier
                .size(8.dp)
                .clip(CircleShape)
                .background(color),
        )
        Spacer(Modifier.width(6.dp))
        Text(
            text,
            style = MaterialTheme.typography.labelMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}
