# rustls-platform-verifier calls its Kotlin component over JNI, which R8 does
# not see. Without this rule R8 removes the component and every https request
# fails (docs/design/android.md, "Embedding").
-keep, includedescriptorclasses class org.rustls.platformverifier.** { *; }
