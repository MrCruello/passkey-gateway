package io.github.mrcruello.passkeygateway

import android.app.NotificationManager
import android.graphics.Bitmap
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.test.ComposeTimeoutException
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performImeAction
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performSemanticsAction
import androidx.compose.ui.test.performTextReplacement
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import androidx.lifecycle.Lifecycle
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.io.IOException
import java.net.Socket

/** Goes through the app like a user. emulator-test.sh continues where this ends. */
@RunWith(AndroidJUnit4::class)
class AppTest {
    @get:Rule
    val rule = createAndroidComposeRule<MainActivity>()
    private val instrumentation = InstrumentationRegistry.getInstrumentation()

    private fun shell(command: String) =
        instrumentation.uiAutomation.executeShellCommand(command).use { android.os.ParcelFileDescriptor.AutoCloseInputStream(it).readBytes().decodeToString() }

    private fun waitFor(text: String, substring: Boolean = false) = try {
        rule.waitUntil(20_000) { rule.onAllNodesWithText(text, substring).fetchSemanticsNodes().isNotEmpty() }
    } catch (e: ComposeTimeoutException) {
        shot("failed")
        throw AssertionError("\"$text\" did not appear", e)
    }

    private fun tap(text: String) = rule.onNodeWithText(text).performScrollTo().performClick()

    /** Whether Android knows the gateway as a foreground service, and so leaves it running. */
    private fun inBackground() =
        shell("dumpsys activity services ${instrumentation.targetContext.packageName}").contains("isForeground=true")

    private fun notified() =
        instrumentation.targetContext.getSystemService(NotificationManager::class.java).activeNotifications.isNotEmpty()

    private fun inFront() = rule.activityRule.scenario.state == Lifecycle.State.RESUMED

    private fun openPrompt() {
        tap("Create recovery link")
        rule.waitUntil(10_000) { !inFront() }
        Thread.sleep(3_000)
    }

    /** Presses a button wherever it is, for taps so quick that the screen is still changing. */
    private fun press(text: String) = rule.onNodeWithText(text).performSemanticsAction(SemanticsActions.OnClick)

    private fun typeAddress(address: String) {
        rule.onNodeWithText("Sign-in address", substring = true).performTextReplacement(address)
        // The keyboard slides in and moves everything. The first time, it takes a while to come.
        rule.waitUntil(30_000) {
            ViewCompat.getRootWindowInsets(rule.activity.window.decorView)?.isVisible(WindowInsetsCompat.Type.ime()) == true
        }
        Thread.sleep(1_000)
    }

    /** Counts entries by their button, because the address being typed looks like an entry itself. */
    private fun waitForGateways(count: Int) =
        rule.waitUntil(10_000) { rule.onAllNodesWithText("Remove").fetchSemanticsNodes().size == count }

    private fun shot(name: String) {
        Thread.sleep(700)
        // Android refuses pictures of some screens, such as its PIN prompt.
        val picture = instrumentation.uiAutomation.takeScreenshot() ?: return
        val dir = File(instrumentation.targetContext.filesDir, "shots").apply { mkdirs() }
        File(dir, "$name.png").outputStream().use {
            picture.compress(Bitmap.CompressFormat.PNG, 100, it)
        }
    }

    private fun answers(port: Int): Boolean = try {
        Socket("127.0.0.1", port).use {
            it.getOutputStream().write("GET /login HTTP/1.1\r\nHost: auth.example.com\r\nConnection: close\r\n\r\n".toByteArray())
            // No reply at all when the gateway stops at this moment.
            it.getInputStream().bufferedReader().readLine().orEmpty().contains("200")
        }
    } catch (_: IOException) {
        false
    }

    @Test
    fun hostAndConnect() {
        // The question itself belongs to Android and would cover the app.
        if (android.os.Build.VERSION.SDK_INT >= 33) {
            shell("pm grant ${rule.activity.packageName} android.permission.POST_NOTIFICATIONS")
        }

        // Connect
        typeAddress("http://plain.example.com")
        tap("Add gateway")
        waitFor("must start with https", substring = true)
        typeAddress("Auth.Example.com")
        tap("Add gateway")
        waitForGateways(1)
        waitFor("auth.example.com")
        // A corrected mistake is no longer shown.
        rule.waitUntil(5_000) { rule.onAllNodesWithText("must start with https", substring = true).fetchSemanticsNodes().isEmpty() }
        typeAddress("other.example.com")
        rule.onNodeWithText("Sign-in address", substring = true).performImeAction()
        waitForGateways(2)
        waitFor("other.example.com")
        shot("1-gateways")
        rule.onAllNodesWithText("Remove")[1].performScrollTo().performClick()
        rule.waitUntil(5_000) { rule.onAllNodesWithText("other.example.com").fetchSemanticsNodes().isEmpty() }
        assertEquals(listOf("https://auth.example.com"), Settings(rule.activity).gateways)

        // Set up
        rule.onNodeWithText("This device").performClick()
        typeAddress("auth.example.com")
        shot("2-setup")
        tap("Set up and start")
        waitFor("Running")
        waitFor("https://auth.example.com/enroll#", substring = true)
        rule.waitUntil(10_000) { answers(7000) }
        shot("3-running")
        rule.onNodeWithText("Running").performScrollTo()
        shot("3-running-top")

        // The state survives a rotation, and so does the link
        rule.activityRule.scenario.recreate()
        waitFor("https://auth.example.com/enroll#", substring = true)
        rule.onNodeWithText("Hide").performScrollTo().performClick()

        // Stop and start
        tap("Stop")
        waitFor("Stopped")
        rule.waitUntil(10_000) { !answers(7000) }
        tap("Start")
        waitFor("Running")
        rule.waitUntil(10_000) { answers(7000) }

        // In quick succession, the last one counts
        repeat(5) {
            press("Stop")
            press("Start")
        }
        tap("Stop")
        rule.waitUntil(10_000) { !answers(7000) }
        Thread.sleep(17_000) // longer than the service waits before it tries again
        assertFalse("started again after a stop", answers(7000))
        assertFalse("still in the background after a stop", inBackground())
        repeat(5) {
            press("Start")
            press("Stop")
        }
        tap("Start")
        waitFor("Running")
        rule.waitUntil(10_000) { answers(7000) }
        val lost = (1..12).mapNotNull { round ->
            repeat(1 + round % 4) {
                press("Stop")
                press("Start")
            }
            Thread.sleep(4_000) // until the screen has caught up and nothing moves under the next tap
            if (inBackground() && notified() && answers(7000)) return@mapNotNull null
            shot("lost-$round")
            "round $round: service=${inBackground()} notification=${notified()} answers=${answers(7000)}\n" +
                shell("dumpsys activity services ${instrumentation.targetContext.packageName}").take(3_000)
        }
        shot("4-after-quick-taps")
        assertTrue(lost.joinToString("\n"), lost.isEmpty())

        // Recovery is refused without a screen lock, and needs it otherwise
        tap("Create recovery link")
        waitFor("Set a screen lock on this device first")
        // Time only passes for the screen when told to; until then the message covers the button.
        rule.mainClock.advanceTimeBy(6_000)
        rule.waitUntil(5_000) { rule.onAllNodesWithText("Set a screen lock", substring = true).fetchSemanticsNodes().isEmpty() }
        assertEquals(0, rule.onAllNodesWithText("/enroll#", substring = true).fetchSemanticsNodes().size)
        shell("locksettings set-pin 1357")
        assertTrue(rule.activity.getSystemService(android.app.KeyguardManager::class.java).isDeviceSecure)
        try {
            // Going back must not create a link.
            openPrompt()
            repeat(3) {
                if (!inFront()) shell("input keyevent KEYCODE_BACK")
                Thread.sleep(2_000)
            }
            assertTrue("the prompt did not close", inFront())
            waitFor("Create recovery link")
            assertEquals(0, rule.onAllNodesWithText("/enroll#", substring = true).fetchSemanticsNodes().size)

            // Neither must a wrong PIN.
            openPrompt()
            shell("input text 2468")
            shell("input keyevent KEYCODE_ENTER")
            Thread.sleep(2_000)
            assertFalse("a wrong PIN was accepted", inFront())
            repeat(6) { shell("input keyevent KEYCODE_DEL") }
            shot("5-confirm")
            shell("input text 1357")
            shell("input keyevent KEYCODE_ENTER")
            waitFor("https://auth.example.com/enroll#", substring = true)
        } finally {
            shell("locksettings clear --old 1357")
        }

        tap("Show log")
        rule.waitUntil(10_000) { rule.onAllNodes(hasText("gateway running", substring = true)).fetchSemanticsNodes().isNotEmpty() }
        rule.onNodeWithText("Hide log").performScrollTo().assertIsDisplayed()
        rule.onNodeWithText("Version", substring = true).performScrollTo()
        shot("6-log")
    }
}
