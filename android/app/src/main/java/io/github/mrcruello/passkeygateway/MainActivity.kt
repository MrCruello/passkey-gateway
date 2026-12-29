package io.github.mrcruello.passkeygateway

import android.Manifest
import android.annotation.SuppressLint
import android.app.KeyguardManager
import android.content.ActivityNotFoundException
import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.os.PersistableBundle
import android.provider.Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.browser.customtabs.CustomTabsIntent
import androidx.core.content.pm.ShortcutInfoCompat
import androidx.core.content.pm.ShortcutManagerCompat
import androidx.core.graphics.drawable.IconCompat
import androidx.core.net.toUri
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

class MainActivity : ComponentActivity() {
    private val model by viewModels<MainModel>()
    private var recovering = ""

    private val askNotifications = registerForActivityResult(ActivityResultContracts.RequestPermission()) {}
    private val confirmOwner = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) {
        if (it.resultCode == RESULT_OK) model.recover(recovering)
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        recovering = savedInstanceState?.getString("recovering").orEmpty()
        enableEdgeToEdge()
        setContent { App(model, this) }
        // Android may have ended the service, or refused to start it in the background.
        if (model.hosting) model.start()
        lifecycleScope.launch {
            repeatOnLifecycle(Lifecycle.State.STARTED) {
                while (true) {
                    model.refresh()
                    delay(1_000)
                }
            }
        }
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        outState.putString("recovering", recovering)
    }

    /** Opens a page in the browser, where the user's passkeys and sign-in are. */
    fun open(url: String) {
        try {
            CustomTabsIntent.Builder().build().launchUrl(this, url.toUri())
        } catch (_: ActivityNotFoundException) {
            model.message = "Install a browser to open this page"
        }
    }

    fun copy(text: String, secret: Boolean = false) {
        val clip = ClipData.newPlainText("Passkey Gateway", text)
        if (secret && Build.VERSION.SDK_INT >= 33) {
            clip.description.extras = PersistableBundle().apply { putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true) }
        }
        getSystemService(ClipboardManager::class.java).setPrimaryClip(clip)
        // Newer versions show their own confirmation.
        if (Build.VERSION.SDK_INT < 33) model.message = "Copied"
    }

    fun pin(url: String) {
        val shortcut = ShortcutInfoCompat.Builder(this, url)
            .setShortLabel(url.toUri().host ?: url)
            .setIcon(IconCompat.createWithResource(this, R.mipmap.ic_launcher))
            .setIntent(Intent(Intent.ACTION_VIEW, url.toUri()))
            .build()
        if (!ShortcutManagerCompat.isRequestPinShortcutSupported(this) || !ShortcutManagerCompat.requestPinShortcut(this, shortcut, null)) {
            model.message = "This home screen does not accept shortcuts"
        }
    }

    fun setUp(address: String, port: String, admin: String) {
        allowNotification()
        model.setUp(address, port, admin)
    }

    fun start() {
        allowNotification()
        model.start()
    }

    private fun allowNotification() {
        if (Build.VERSION.SDK_INT >= 33) askNotifications.launch(Manifest.permission.POST_NOTIFICATIONS)
    }

    /** The link makes an administrator, so whoever holds the unlocked phone has to prove it is theirs. */
    @Suppress("DEPRECATION") // The replacement does not cover every version this app supports.
    fun recover(admin: String) {
        val intent = getSystemService(KeyguardManager::class.java)
            .createConfirmDeviceCredentialIntent("Administrator recovery", "Creates a new enrollment link for $admin")
        if (intent == null) {
            model.message = "Set a screen lock on this device first"
            return
        }
        recovering = admin
        confirmOwner.launch(intent)
    }

    @SuppressLint("BatteryLife") // Serving in the background is the purpose of the app.
    fun allowBackground() {
        startActivity(Intent(ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS, "package:$packageName".toUri()))
    }
}
