package org.getkono.euripos.verify

import android.content.Context
import java.util.function.Consumer

/** The suite's entry point; see crates/verify/src/jni.rs. */
class Verify {
    companion object {
        init {
            System.loadLibrary("euripos_verify")
        }

        @JvmStatic
        external fun run(
            context: Context,
            scenario: String?,
            settings: String?,
            announce: Consumer<String>?,
        ): String?
    }
}
