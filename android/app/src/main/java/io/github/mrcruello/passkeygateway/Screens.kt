package io.github.mrcruello.passkeygateway

import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedCard
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.PrimaryTabRow
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Tab
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp

// The colors of the gateway's web pages.
private val light = lightColorScheme(
    primary = Color(0xFF0B6B50), onPrimary = Color.White,
    primaryContainer = Color(0xFFE5F3ED), onPrimaryContainer = Color(0xFF18211E),
    background = Color(0xFFF4F6F5), onBackground = Color(0xFF18211E),
    surface = Color(0xFFF4F6F5), onSurface = Color(0xFF18211E), onSurfaceVariant = Color(0xFF56635E),
    outline = Color(0xFF8B9792), outlineVariant = Color(0xFFD9E0DD),
    error = Color(0xFFA3261C), errorContainer = Color(0xFFFDEEEC), onErrorContainer = Color(0xFFA3261C),
)
private val dark = darkColorScheme(
    primary = Color(0xFF6FD3B2), onPrimary = Color(0xFF0C1A15),
    primaryContainer = Color(0xFF17322A), onPrimaryContainer = Color(0xFFE6ECEA),
    background = Color(0xFF121615), onBackground = Color(0xFFE6ECEA),
    surface = Color(0xFF121615), onSurface = Color(0xFFE6ECEA), onSurfaceVariant = Color(0xFF9AA8A3),
    outline = Color(0xFF66736E), outlineVariant = Color(0xFF2C3532),
    error = Color(0xFFFF9D92), errorContainer = Color(0xFF3A1D1A), onErrorContainer = Color(0xFFFF9D92),
)

@Composable
fun App(model: MainModel, activity: MainActivity) = MaterialTheme(if (isSystemInDarkTheme()) dark else light) {
    var tab by rememberSaveable { mutableIntStateOf(if (model.isSetUp) 1 else 0) }
    val snackbar = remember { SnackbarHostState() }
    LaunchedEffect(model.message) {
        model.message?.let {
            snackbar.showSnackbar(it)
            model.message = null
        }
    }
    Scaffold(
        snackbarHost = { SnackbarHost(snackbar) },
    ) { insets ->
        Column(Modifier.padding(insets).fillMaxSize()) {
            PrimaryTabRow(tab) {
                Tab(tab == 0, { tab = 0 }, text = { Text("Gateways") })
                Tab(tab == 1, { tab = 1 }, text = { Text("This device") })
            }
            Column(
                Modifier.fillMaxSize().imePadding().verticalScroll(rememberScrollState()).padding(20.dp).widthIn(max = 640.dp),
                Arrangement.spacedBy(16.dp),
            ) {
                when {
                    tab == 0 -> Gateways(model, activity)
                    model.isSetUp -> Host(model, activity)
                    else -> SetUp(model, activity)
                }
            }
        }
    }
}

@Composable
private fun Title(text: String) = Text(text, Modifier.semantics { heading() }, style = MaterialTheme.typography.headlineSmall)

@Composable
private fun Section(text: String) =
    Text(text, Modifier.padding(top = 12.dp).semantics { heading() }, style = MaterialTheme.typography.titleMedium)

@Composable
private fun Hint(text: String) = Text(text, color = MaterialTheme.colorScheme.onSurfaceVariant)

@Composable
private fun Panel(bad: Boolean = false, content: @Composable ColumnScope.() -> Unit) = Card(
    Modifier.fillMaxWidth(),
    colors = CardDefaults.cardColors(
        if (bad) MaterialTheme.colorScheme.errorContainer else MaterialTheme.colorScheme.primaryContainer,
        if (bad) MaterialTheme.colorScheme.onErrorContainer else MaterialTheme.colorScheme.onPrimaryContainer,
    ),
) { Column(Modifier.padding(16.dp), Arrangement.spacedBy(8.dp), content = content) }

@Composable
private fun Field(value: String, onChange: (String) -> Unit, label: String, type: KeyboardType = KeyboardType.Text, onDone: (() -> Unit)? = null) = OutlinedTextField(
    value, onChange, Modifier.fillMaxWidth(),
    label = { Text(label) },
    singleLine = true,
    keyboardOptions = KeyboardOptions(KeyboardCapitalization.None, autoCorrectEnabled = false, keyboardType = type, imeAction = ImeAction.Done),
    keyboardActions = KeyboardActions(onDone = { if (onDone != null) onDone() else defaultKeyboardAction(ImeAction.Done) }),
)

@Composable
private fun Code(text: String) = OutlinedCard(Modifier.fillMaxWidth()) {
    SelectionContainer(Modifier.horizontalScroll(rememberScrollState())) {
        Text(text.trimEnd(), Modifier.padding(12.dp), fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
    }
}

@Composable
private fun Gateways(model: MainModel, activity: MainActivity) {
    var address by rememberSaveable { mutableStateOf("") }
    fun add() {
        if (address.isNotBlank() && model.addGateway(address)) address = ""
    }
    Title("Your gateways")
    if (model.gateways.isEmpty()) Hint("Add the sign-in address of a gateway you use. It opens in your browser, where your passkeys are.")
    for (url in model.gateways) {
        OutlinedCard({ activity.open(url) }, Modifier.fillMaxWidth()) {
            Column(Modifier.padding(16.dp, 16.dp, 16.dp, 4.dp)) {
                Text(url.substringAfter("://"), style = MaterialTheme.typography.titleMedium)
                FlowRow {
                    TextButton({ activity.open(url) }) { Text("Open") }
                    TextButton({ activity.pin(url) }) { Text("Add to home screen") }
                    TextButton({ model.removeGateway(url) }) { Text("Remove") }
                }
            }
        }
    }
    Section("Add a gateway")
    Field(address, { address = it }, "Sign-in address, e.g. auth.example.com", KeyboardType.Uri, ::add)
    Button(::add, enabled = address.isNotBlank()) { Text("Add gateway") }
}

@Composable
private fun SetUp(model: MainModel, activity: MainActivity) {
    var address by rememberSaveable { mutableStateOf("") }
    var port by rememberSaveable { mutableStateOf("7000") }
    var admin by rememberSaveable { mutableStateOf("admin") }
    Title("Run a gateway on this device")
    Text("It puts passkey sign-in in front of your web applications. You also need a Cloudflare Tunnel with cloudflared on this device, for example in Termux.")
    Field(address, { address = it }, "Sign-in address, e.g. auth.example.com", KeyboardType.Uri)
    Hint("Choose it carefully: passkeys belong to this address. If it changes later, everyone has to enroll again.")
    Field(port, { port = it }, "Gateway port for sign-in", KeyboardType.Number)
    Field(admin, { admin = it }, "Name of the first administrator")
    Panel(bad = true) { Text("Everything is stored inside this app and is never backed up. Uninstalling the app or clearing its data deletes the gateway.") }
    Button({ activity.setUp(address, port, admin) }, enabled = address.isNotBlank() && !model.busy) { Text("Set up and start") }
}

@Composable
private fun Host(model: MainModel, activity: MainActivity) {
    val state = model.state
    Title(
        when {
            state.running && model.hosting -> "Running"
            model.hosting -> if (state.problem.isEmpty()) "Starting" else "Not running"
            else -> "Stopped"
        },
    )
    // Directly below the title, so that nothing that comes and goes moves the button.
    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        if (model.hosting) OutlinedButton(model::stop) { Text("Stop") } else Button(activity::start) { Text("Start") }
        if (state.running) OutlinedButton({ activity.open(state.authUrl) }) { Text("Open sign-in and administration") }
    }
    if (state.running) Hint(state.authUrl)
    if (model.hosting && !state.running && state.problem.isNotEmpty()) {
        Panel(bad = true) { Text("${state.problem}\n\nThe app tries again every 15 seconds.") }
    }

    model.link?.let { link ->
        Panel {
            Text("Enrollment link", Modifier.semantics { heading() }, style = MaterialTheme.typography.titleMedium)
            Text("Works once, for 24 hours. Set up the tunnel below first, then open it to create a passkey. Anyone with the link can become administrator, so keep it private.")
            SelectionContainer { Text(link, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall) }
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button({ activity.open(link) }) { Text("Open link") }
                OutlinedButton({ activity.copy(link, secret = true) }) { Text("Copy link") }
                TextButton({ model.link = null }) { Text("Hide") }
            }
        }
    }

    if (model.batteryLimited) {
        Panel(bad = true) {
            Text("Android may stop the gateway to save battery.")
            Button(activity::allowBackground) { Text("Allow running in the background") }
        }
    }

    if (state.running) {
        Section("Applications")
        if (state.apps.isEmpty()) Hint("None yet. Add them in the administration pages.")
        for (app in state.apps) {
            Column {
                Text(app.name)
                Hint("${app.url.substringAfter("://")}, port ${app.port}")
                if (!app.enabled) {
                    Hint("Turned off")
                } else if (!app.open) {
                    Text(app.problem.ifEmpty { "Starting" }, color = MaterialTheme.colorScheme.error)
                }
            }
        }

        Section("Tunnel rules")
        Hint("Put these in cloudflared's config.yml, and create a DNS record for each hostname.")
        Code(state.ingress)
        OutlinedButton({ activity.copy(state.ingress) }) { Text("Copy rules") }
    }

    Section("Administrator recovery")
    Hint("Lost every passkey? This creates a new enrollment link, after you unlock with this device's screen lock.")
    var admin by rememberSaveable { mutableStateOf("admin") }
    Field(admin, { admin = it }, "Administrator's name")
    OutlinedButton({ activity.recover(admin) }, enabled = admin.isNotBlank() && !model.busy) { Text("Create recovery link") }

    Section("Log")
    OutlinedButton(model::toggleLog) { Text(if (model.log == null) "Show log" else "Hide log") }
    model.log?.let { Code(it.ifEmpty { "Empty" }) }
    Hint("Version ${BuildConfig.VERSION_NAME}")
}
