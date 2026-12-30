package dev.nyx.app.ui

import android.content.Intent
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import dev.nyx.app.data.NodeController
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@Composable
fun SettingsScreen(onWiped: () -> Unit) {
    val status by NodeController.status.collectAsState()
    val context = LocalContext.current
    val clipboard = LocalClipboardManager.current
    val scope = rememberCoroutineScope()
    var editName by remember { mutableStateOf(false) }
    var confirmWipeMessages by remember { mutableStateOf(false) }
    var confirmWipeAll by remember { mutableStateOf(false) }
    var copied by remember { mutableStateOf(false) }

    LaunchedEffect(copied) {
        if (copied) {
            delay(1500)
            copied = false
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(12.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        SettingsCard("Identity") {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text(
                        status.name.ifEmpty { "…" },
                        style = MaterialTheme.typography.titleMedium,
                    )
                    Text(
                        shortPeer(status.peerId),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                TextButton(onClick = { editName = true }) { Text("Edit name") }
            }
            Spacer(Modifier.height(8.dp))
            Text(
                "Your invite",
                style = MaterialTheme.typography.labelMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Spacer(Modifier.height(4.dp))
            val torReadyForInvite = !status.torEnabled || (status.torReady && status.onion != null)
            val inviteUsable = status.invite.isNotEmpty() && torReadyForInvite
            Surface(
                color = MaterialTheme.colorScheme.surfaceVariant,
                shape = RoundedCornerShape(8.dp),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text(
                    when {
                        !inviteUsable && status.torEnabled -> "Waiting for Tor onion service…"
                        status.invite.isEmpty() -> "Waiting for node…"
                        else -> status.invite
                    },
                    modifier = Modifier
                        .padding(8.dp)
                        .heightIn(max = 96.dp)
                        .verticalScroll(rememberScrollState()),
                    style = MaterialTheme.typography.bodySmall,
                    fontFamily = FontFamily.Monospace,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            Spacer(Modifier.height(8.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(
                    onClick = {
                        clipboard.setText(AnnotatedString(status.invite))
                        copied = true
                    },
                    enabled = inviteUsable,
                ) {
                    Text(if (copied) "Copied" else "Copy invite")
                }
                OutlinedButton(
                    onClick = {
                        val share = Intent(Intent.ACTION_SEND).apply {
                            type = "text/plain"
                            putExtra(Intent.EXTRA_TEXT, status.invite)
                        }
                        context.startActivity(Intent.createChooser(share, "Share invite"))
                    },
                    enabled = inviteUsable,
                ) {
                    Text("Share")
                }
            }
        }

        SettingsCard("Network") {
            InfoRow(
                "mode",
                if (status.torEnabled) "Tor-only (anonymity, high latency)" else "iroh-only",
            )
            if (!status.torEnabled) {
                InfoRow("iroh", if (status.irohReady) "online" else if (status.running) "connecting…" else "stopped")
                status.irohRelay?.let { InfoRow("relay", it) }
            }
            InfoRow(
                "Tor",
                when {
                    !status.torEnabled -> "disabled"
                    status.torReady -> "online"
                    else -> "bootstrapping…"
                },
            )
            status.onion?.let { InfoRow("onion", it) }
            if (status.lastMessage.isNotBlank()) {
                Spacer(Modifier.height(4.dp))
                Text(
                    status.lastMessage,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            status.lastError?.let {
                Spacer(Modifier.height(4.dp))
                Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
            }
        }

        SettingsCard("Storage & privacy") {
            Text(
                "Messages are stored in a SQLCipher-encrypted database. Entries older than 7 days " +
                    "are purged automatically. Encryption keys live in the Android Keystore.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Spacer(Modifier.height(10.dp))
            OutlinedButton(
                onClick = { confirmWipeMessages = true },
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text("Delete all messages")
            }
            Spacer(Modifier.height(6.dp))
            Button(
                onClick = { confirmWipeAll = true },
                colors = ButtonDefaults.buttonColors(
                    containerColor = MaterialTheme.colorScheme.error,
                    contentColor = MaterialTheme.colorScheme.onError,
                ),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Icon(Icons.Default.Delete, contentDescription = null)
                Spacer(Modifier.height(0.dp))
                Text("Wipe everything")
            }
        }

        Text(
            "Nyx 0.1.0 · experimental research prototype. Anonymity mode: all packets travel only " +
                "over Tor onion services with mix delays and cover traffic; direct iroh connections " +
                "are disabled. Latency is intentionally high; no delivery guarantees.",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Spacer(Modifier.height(24.dp))
    }

    if (editName) {
        EditNameDialog(
            initial = status.name,
            onDismiss = { editName = false },
            onSave = { newName ->
                NodeController.updateName(newName)
                editName = false
            },
        )
    }

    if (confirmWipeMessages) {
        AlertDialog(
            onDismissRequest = { confirmWipeMessages = false },
            title = { Text("Delete all messages?") },
            text = { Text("This removes your local message history. Contacts, identity and encryption sessions remain.") },
            confirmButton = {
                TextButton(
                    onClick = {
                        confirmWipeMessages = false
                        NodeController.wipeMessages()
                    },
                ) {
                    Text("Delete")
                }
            },
            dismissButton = {
                TextButton(onClick = { confirmWipeMessages = false }) { Text("Cancel") }
            },
        )
    }

    if (confirmWipeAll) {
        AlertDialog(
            onDismissRequest = { confirmWipeAll = false },
            title = { Text("Wipe everything?") },
            text = {
                Text(
                    "Deletes your identity keys, contacts, messages, databases and Tor state on this " +
                        "device. This cannot be undone and your invite code will stop working.",
                )
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        confirmWipeAll = false
                        scope.launch {
                            withContext(Dispatchers.IO) { NodeController.wipeEverything() }
                            onWiped()
                        }
                    },
                ) {
                    Text("Wipe everything", color = MaterialTheme.colorScheme.error)
                }
            },
            dismissButton = {
                TextButton(onClick = { confirmWipeAll = false }) { Text("Cancel") }
            },
        )
    }
}

@Composable
private fun SettingsCard(title: String, content: @Composable () -> Unit) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
    ) {
        Column(Modifier.padding(14.dp)) {
            Text(
                title,
                style = MaterialTheme.typography.titleSmall,
                color = MaterialTheme.colorScheme.primary,
            )
            Spacer(Modifier.height(8.dp))
            content()
        }
    }
}

@Composable
private fun InfoRow(label: String, value: String) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 2.dp),
        verticalAlignment = Alignment.Top,
    ) {
        Text(
            label,
            style = MaterialTheme.typography.labelMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.width(56.dp),
        )
        Text(
            value,
            style = MaterialTheme.typography.bodySmall,
            fontFamily = FontFamily.Monospace,
            modifier = Modifier.weight(1f),
        )
    }
}

@Composable
private fun EditNameDialog(initial: String, onDismiss: () -> Unit, onSave: (String) -> Unit) {
    var name by remember { mutableStateOf(initial) }
    var error by remember { mutableStateOf<String?>(null) }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Display name") },
        text = {
            Column {
                OutlinedTextField(
                    value = name,
                    onValueChange = { if (it.length <= 64) { name = it; error = null } },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                error?.let {
                    Spacer(Modifier.height(6.dp))
                    Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
                }
            }
        },
        confirmButton = {
            TextButton(
                enabled = name.isNotBlank(),
                onClick = {
                    try {
                        onSave(name.trim())
                    } catch (e: Exception) {
                        error = e.message ?: "Unable to update name"
                    }
                },
            ) {
                Text("Save")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("Cancel") }
        },
    )
}
