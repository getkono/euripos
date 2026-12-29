package org.getkono.euripos.verify

import android.app.Activity
import android.os.Build
import android.os.Bundle
import android.view.WindowManager
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import java.io.File
import java.util.function.Consumer
import kotlin.concurrent.thread

/**
 * Runs a scenario from the button, or at once from an intent with the extra
 * `scenario` and optionally `settings`, both as `Verify.run` takes them.
 *
 * Instructions and the end of the run go to the screen and, a line each, to
 * `steps.txt` in the app's external files directory, where the driver
 * (apps/android/drive) reads them. The report goes to `report.json` beside it.
 */
class MainActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        // Android saves a picture of the screen of an app that closes. On CI's
        // emulator of API 37.2 the system server aborted while it read one back,
        // and took every app along. A picture without the app's content is read
        // back another way.
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) setRecentsScreenshotEnabled(false)

        val scenario = EditText(this).apply { setText(intent.getStringExtra("scenario") ?: "all") }
        val settings = EditText(this).apply { setText(intent.getStringExtra("settings") ?: "{}") }
        val output = TextView(this).apply { setTextIsSelectable(true) }
        val start = Button(this).apply { text = "Run" }
        start.setOnClickListener {
            start.isEnabled = false
            run(scenario.text.toString(), settings.text.toString(), output) { start.isEnabled = true }
        }

        val column = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            fitsSystemWindows = true
            listOf(scenario, settings, start, output).forEach(::addView)
        }
        setContentView(ScrollView(this).apply { addView(column) })

        if (savedInstanceState == null && intent.hasExtra("scenario")) start.performClick()
    }

    private fun run(scenario: String, settings: String, output: TextView, done: () -> Unit) {
        val files = getExternalFilesDir(null)
        // Not the log: the system drops lines of it when it is busy.
        val steps = File(files, "steps.txt")
        val show = { line: String ->
            steps.appendText("$line\n")
            runOnUiThread { output.text = line }
        }
        thread {
            steps.writeText("")
            val report = Verify.run(this, scenario, settings, Consumer { show("ACTION: $it") })
            val file = File(files, "report.json")
            file.writeText(report ?: "")
            steps.appendText("REPORT: $file\n")
            runOnUiThread {
                output.text = report
                done()
            }
        }
    }
}
