package io.github.mrcruello.passkeygateway

import android.content.Context
import androidx.core.content.edit
import org.json.JSONObject
import java.io.File

/** What the app itself remembers. The gateway keeps its own data in [gatewayDir]. */
class Settings(context: Context) {
    private val prefs = context.getSharedPreferences("settings", Context.MODE_PRIVATE)

    /** Whether the gateway on this device should be running, also after a restart. */
    var hosting: Boolean
        get() = prefs.getBoolean("hosting", false)
        set(value) = prefs.edit(commit = true) { putBoolean("hosting", value) }

    /** Addresses of saved gateways, in the order they were added. */
    var gateways: List<String>
        get() = prefs.getString("gateways", "")!!.lines().filter { it.isNotEmpty() }
        set(value) = prefs.edit { putString("gateways", value.joinToString("\n")) }
}

/** Private to the app and never backed up. */
fun gatewayDir(context: Context): String = File(context.noBackupFilesDir, "gateway").path

data class HostedApp(val name: String, val url: String, val port: Int, val enabled: Boolean, val open: Boolean, val problem: String)

data class GatewayState(
    val running: Boolean = false,
    val problem: String = "",
    val authUrl: String = "",
    val ingress: String = "",
    val apps: List<HostedApp> = emptyList(),
) {
    companion object {
        fun parse(json: String): GatewayState {
            val o = JSONObject(json)
            val apps = o.getJSONArray("apps")
            return GatewayState(
                o.getBoolean("running"),
                o.getString("problem"),
                o.getString("authUrl"),
                o.getString("ingress"),
                List(apps.length()) { i ->
                    val a = apps.getJSONObject(i)
                    HostedApp(
                        a.getString("name"), a.getString("url"), a.getInt("port"),
                        a.getBoolean("enabled"), a.getBoolean("open"), a.getString("problem"),
                    )
                },
            )
        }
    }
}
