package io.github.mrcruello.passkeygateway

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import io.github.mrcruello.passkeygateway.go.mobile.Mobile
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.net.Socket

/** Checks that the Go gateway, and SQLite inside it, work on Android at all. */
@RunWith(AndroidJUnit4::class)
class GatewayTest {
    private val context = InstrumentationRegistry.getInstrumentation().targetContext

    private fun status(port: Int, host: String): Int = Socket("127.0.0.1", port).use {
        it.getOutputStream().write("GET /login HTTP/1.1\r\nHost: $host\r\nConnection: close\r\n\r\n".toByteArray())
        it.getInputStream().bufferedReader().readLine().split(" ")[1].toInt()
    }

    @Test
    fun runsOnAndroid() {
        val dir = File(context.filesDir, "engine-test").path
        val link = Mobile.setup(dir, "auth.example.com", 7300, "admin")
        assertTrue(link, link.startsWith("https://auth.example.com/enroll#"))
        repeat(2) {
            Mobile.start(dir, "test")
            assertTrue(Mobile.state(), Mobile.state().contains("\"running\":true"))
            assertEquals(200, status(7300, "auth.example.com"))
            assertEquals(421, status(7300, "evil.example.com"))
            assertTrue(Mobile.recoverAdmin(dir, "admin") != link)
            Mobile.stop()
            assertFalse(Mobile.state().contains("\"running\":true"))
        }
        File(dir).deleteRecursively()
    }
}
