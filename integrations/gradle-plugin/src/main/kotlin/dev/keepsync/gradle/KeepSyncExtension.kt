package dev.keepsync.gradle

import org.gradle.api.file.RegularFileProperty
import org.gradle.api.provider.ListProperty
import org.gradle.api.provider.Property

/**
 * DSL extension for the `dev.keepsync.gradle` plugin.
 *
 * Example:
 * ```kotlin
 * keepsync {
 *     configFile.set(file("keepsync.toml"))
 *     jniClass.set("com/example/app/MainActivity")
 *     schemas.set(listOf("ksyn1"))
 *     verifyDex.set(true)
 *     strict.set(false)
 * }
 * ```
 */
abstract class KeepSyncExtension {
    /** Optional path to `keepsync.toml`. */
    abstract val configFile: RegularFileProperty

    /** Optional explicit path to the native `keepsync` / `keepsync.exe` CLI binary. */
    abstract val cliPath: RegularFileProperty

    /** Default JVM class (slash form) used for empty-target JNI markers. */
    abstract val jniClass: Property<String>

    /** Built-in marker schemas to scan (`ksyn1`). */
    abstract val schemas: ListProperty<String>

    /** Verify emitted JNI rules against the produced DEX file when available. */
    abstract val verifyDex: Property<Boolean>

    /** Treat verification warnings (e.g. orphan native methods) as build errors. */
    abstract val strict: Property<Boolean>

    init {
        jniClass.convention("")
        schemas.convention(listOf("ksyn1"))
        verifyDex.convention(false)
        strict.convention(false)
    }
}
