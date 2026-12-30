package dev.nyx.app.ui

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

private val NyxColors = darkColorScheme(
    primary = Color(0xFF7DD3FC),
    onPrimary = Color(0xFF04212E),
    primaryContainer = Color(0xFF10384B),
    onPrimaryContainer = Color(0xFFD6F1FF),
    secondary = Color(0xFFC4B5FD),
    onSecondary = Color(0xFF1D1147),
    secondaryContainer = Color(0xFF2B2360),
    onSecondaryContainer = Color(0xFFE9E4FF),
    tertiary = Color(0xFF86EFAC),
    onTertiary = Color(0xFF052812),
    background = Color(0xFF0B0E14),
    onBackground = Color(0xFFE6EDF3),
    surface = Color(0xFF111722),
    onSurface = Color(0xFFE6EDF3),
    surfaceVariant = Color(0xFF1A2230),
    onSurfaceVariant = Color(0xFFB6C2D1),
    outline = Color(0xFF3A4657),
    error = Color(0xFFF87171),
    onError = Color(0xFF2B0606),
)

@Composable
fun NyxTheme(content: @Composable () -> Unit) {
    MaterialTheme(colorScheme = NyxColors, content = content)
}
