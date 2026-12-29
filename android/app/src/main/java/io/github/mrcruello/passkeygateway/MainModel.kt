package io.github.mrcruello.passkeygateway

import android.app.Application
import android.os.PowerManager
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import io.github.mrcruello.passkeygateway.go.mobile.Mobile
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class MainModel(private val app: Application) : AndroidViewModel(app) {
    private val settings = Settings(app)
    private val dir = gatewayDir(app)

    var gateways by mutableStateOf(settings.gateways)
        private set
    var isSetUp by mutableStateOf(Mobile.isSetUp(dir))
        private set
    var hosting by mutableStateOf(settings.hosting)
        private set
    var state by mutableStateOf(GatewayState())
        private set
    var batteryLimited by mutableStateOf(false)
        private set
    var log by mutableStateOf<String?>(null)
        private set
    var busy by mutableStateOf(false)
        private set

    /** One-time enrollment link. Kept in memory only, because it makes an administrator. */
    var link by mutableStateOf<String?>(null)
    var message by mutableStateOf<String?>(null)

    suspend fun refresh() {
        val showLog = log != null
        val (newState, newLog) = withContext(Dispatchers.IO) {
            GatewayState.parse(Mobile.state()) to if (showLog) readLog() else null
        }
        state = newState
        if (log != null && newLog != null) log = newLog
        batteryLimited = !app.getSystemService(PowerManager::class.java).isIgnoringBatteryOptimizations(app.packageName)
    }

    private fun readLog() = Mobile.recentLog(dir, 20_000).lines().filter { it.isNotEmpty() }.asReversed().joinToString("\n")

    fun toggleLog() {
        if (log != null) {
            log = null
            return
        }
        viewModelScope.launch { log = withContext(Dispatchers.IO) { readLog() } }
    }

    /** Returns whether the address was accepted. */
    fun addGateway(address: String): Boolean = try {
        val url = Mobile.cleanURL(address)
        if (url !in gateways) saveGateways(gateways + url)
        message = null
        true
    } catch (e: Exception) {
        message = sentence(e)
        false
    }

    fun removeGateway(url: String) = saveGateways(gateways - url)

    private fun saveGateways(list: List<String>) {
        gateways = list
        settings.gateways = list
    }

    fun setUp(address: String, port: String, admin: String) = work {
        link = withContext(Dispatchers.IO) { Mobile.setup(dir, address, port.toLongOrNull() ?: 0, admin) }
        isSetUp = true
        start()
    }

    fun recover(admin: String) = work {
        link = withContext(Dispatchers.IO) { Mobile.recoverAdmin(dir, admin) }
    }

    fun start() {
        GatewayService.start(app)
        hosting = true
    }

    fun stop() {
        GatewayService.stop(app)
        hosting = false
    }

    private fun work(block: suspend () -> Unit) {
        if (busy) return
        busy = true
        message = null
        viewModelScope.launch {
            try {
                block()
            } catch (e: Exception) {
                message = sentence(e)
            } finally {
                busy = false
            }
        }
    }

    private fun sentence(e: Exception) = e.message.orEmpty().replaceFirstChar { it.uppercase() }
}
