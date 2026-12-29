package io.github.mrcruello.passkeygateway

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Handler
import android.os.HandlerThread
import android.os.IBinder
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat
import io.github.mrcruello.passkeygateway.go.mobile.Mobile

/** Keeps the gateway running while the app is closed. */
class GatewayService : Service() {
    // Both are used on the worker only.
    private var shown = ""
    private var justStarted = false

    @Volatile
    private var destroyed = false

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        val channel = NotificationChannel(CHANNEL, "Gateway running", NotificationManager.IMPORTANCE_LOW)
        getSystemService(NotificationManager::class.java).createNotificationChannel(channel)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        // Every start request has to be answered with a notification.
        ServiceCompat.startForeground(this, NOTIFICATION, notification("Starting"), ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        if (!Settings(this).hosting) {
            stopSelf(startId)
            return START_NOT_STICKY
        }
        worker.post {
            shown = ""
            justStarted = true
        }
        worker.removeCallbacks(check)
        worker.post(check)
        return START_STICKY
    }

    /** Starts the gateway, and tries again later if it could not start or has stopped. */
    private val check = object : Runnable {
        override fun run() {
            if (destroyed) return
            val text = try {
                Mobile.start(gatewayDir(this@GatewayService), BuildConfig.VERSION_NAME)
                "Running"
            } catch (e: Exception) {
                "Not running: ${e.message}"
            }
            val notifications = getSystemService(NotificationManager::class.java)
            if (text != shown) {
                shown = text
                notifications.notify(NOTIFICATION, notification(text))
            } else if (justStarted) {
                // Android may remove it together with that of a service stopped just before. Looks
                // only once, because the user may swipe it away later.
                justStarted = false
                if (notifications.activeNotifications.isEmpty()) notifications.notify(NOTIFICATION, notification(text))
            }
            worker.postDelayed(this, if (justStarted) 2_000 else 15_000)
        }
    }

    override fun onDestroy() {
        destroyed = true
        worker.removeCallbacks(check)
        worker.post { Mobile.stop() }
        super.onDestroy()
    }

    private fun notification(text: String): Notification = NotificationCompat.Builder(this, CHANNEL)
        .setSmallIcon(R.drawable.ic_key)
        .setContentTitle("Passkey Gateway")
        .setContentText(text)
        .setOngoing(true)
        .setContentIntent(
            PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE),
        )
        .setForegroundServiceBehavior(NotificationCompat.FOREGROUND_SERVICE_IMMEDIATE)
        .build()

    companion object {
        private const val CHANNEL = "gateway"
        private const val NOTIFICATION = 1

        /** Shared by successive services, so that a stop never overtakes the start that follows it. */
        private val worker = Handler(HandlerThread("gateway").apply { start() }.looper)

        fun start(context: Context) {
            Settings(context).hosting = true
            ContextCompat.startForegroundService(context, Intent(context, GatewayService::class.java))
        }

        fun stop(context: Context) {
            Settings(context).hosting = false
            // Not stopService: Android ends an app that stops a service before it has shown its notification.
            context.startService(Intent(context, GatewayService::class.java))
        }
    }
}

/** Starts the gateway again after a restart of the device or an update of the app. */
class StartReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (Settings(context).hosting) GatewayService.start(context)
    }
}
