package dev.keepsync.gradle

import org.gradle.api.Plugin
import org.gradle.api.Project
import org.gradle.api.Task
import org.gradle.api.tasks.TaskProvider
import java.io.File

/**
 * KeepSync Android Gradle Plugin (`dev.keepsync.gradle`).
 *
 * Uses reflection against AGP APIs so the plugin stays binary-compatible with
 * AGP 8.x, 9.x, and 10.x without compile-time coupling to a specific AGP jar.
 *
 * Wires `keepsyncGenerate<Variant>Rules` cleanly before `minify<Variant>WithR8`
 * and `generate*<Variant>*Lint*` / `lint*<Variant>` using explicit task inputs
 * to avoid AGP 9 implicit dependency validation errors.
 */
class KeepSyncPlugin : Plugin<Project> {

    override fun apply(project: Project) {
        val ext = project.extensions.create("keepsync", KeepSyncExtension::class.java)

        val hook = {
            configureAndroid(project, ext)
        }
        project.pluginManager.withPlugin("com.android.application") { hook() }
        project.pluginManager.withPlugin("com.android.library") { hook() }
    }

    private fun configureAndroid(project: Project, ext: KeepSyncExtension) {
        val taskOutFile = project.layout.buildDirectory.file("generated/keepsync/keepsync-jni.pro")
        val releaseTask: TaskProvider<KeepSyncTask> = project.tasks.register(
            "keepsyncGenerateReleaseRules",
            KeepSyncTask::class.java,
        ) {
            group = "keepsync"
            description = "Scans release native binaries for KeepSync markers and emits keepsync-jni.pro."
            if (ext.configFile.isPresent) {
                configFile.set(ext.configFile)
            }
            if (ext.cliPath.isPresent) {
                cliPath.set(ext.cliPath.get().asFile.absolutePath)
            }
            jniClass.set(ext.jniClass)
            schemas.set(ext.schemas)
            verifyDex.set(ext.verifyDex)
            strict.set(ext.strict)
            r8OutputFile.set(taskOutFile)

            // Collect stripped/unstripped native libs produced by AGP CMake/NDK builds.
            val intermediates = project.layout.buildDirectory.dir("intermediates").get().asFile
            nativeLibraries.from(
                project.fileTree(File(intermediates, "merged_native_libs/release")) {
                    include("**/*.so")
                },
                project.fileTree(File(intermediates, "stripped_native_libs/release")) {
                    include("**/*.so")
                },
                project.fileTree(File(intermediates, "cxx/RelWithDebInfo")) {
                    include("**/obj/**/*.so")
                },
                project.fileTree(File(intermediates, "cxx/Release")) {
                    include("**/obj/**/*.so")
                },
            )
        }

        // Reflection-safe registration into AGP `androidComponents.onVariants`.
        registerProguardFileViaReflection(project, taskOutFile.get().asFile)

        // Wire explicit task ordering after AGP tasks are registered (no implicit deps).
        project.tasks.configureEach {
            val task = this
            val name = task.name
            if (name == "mergeReleaseNativeLibs" ||
                name == "stripReleaseDebugSymbols" ||
                name.startsWith("buildCMakeRelWithDebInfo") ||
                name.startsWith("buildCMakeRelease")
            ) {
                releaseTask.configure { dependsOn(task) }
            }
            if (isReleaseR8OrLintTask(name)) {
                wireConsumer(task, releaseTask)
            }
        }
    }

    private fun registerProguardFileViaReflection(project: Project, proguardFile: File) {
        val androidExt = project.extensions.findByName("android") ?: return
        runCatching {
            val buildTypes = androidExt.javaClass.getMethod("getBuildTypes").invoke(androidExt)
            val getByName = buildTypes.javaClass.getMethod("getByName", String::class.java)
            val release = getByName.invoke(buildTypes, "release")
            val proguardFilesMethod = release.javaClass.methods.firstOrNull {
                it.name == "getProguardFiles" && it.parameterCount == 0
            }
            @Suppress("UNCHECKED_CAST")
            val files = proguardFilesMethod?.invoke(release) as? MutableCollection<File>
            files?.add(proguardFile)
        }
    }

    private fun wireConsumer(consumer: Task, producer: TaskProvider<KeepSyncTask>) {
        // Explicit dependency avoids AGP 9 implicit-input validation failures.
        consumer.dependsOn(producer)
        if (consumer.name.contains("R8")) {
            consumer.inputs.file(producer.flatMap { it.r8OutputFile })
                .withPropertyName("keepsyncR8Rules")
        }
    }

    private fun isReleaseR8OrLintTask(name: String): Boolean {
        if (name == "minifyReleaseWithR8") return true
        if (name.startsWith("generate") && name.contains("Release") && name.contains("Lint")) return true
        if (name.startsWith("lint") && name.contains("Release")) return true
        return false
    }
}
