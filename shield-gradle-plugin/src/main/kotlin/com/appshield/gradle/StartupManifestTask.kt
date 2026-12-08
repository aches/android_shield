package com.appshield.gradle

import org.gradle.api.DefaultTask
import org.gradle.api.file.RegularFileProperty
import org.gradle.api.file.DirectoryProperty
import org.gradle.api.tasks.*
import org.gradle.work.DisableCachingByDefault
import javax.xml.parsers.DocumentBuilderFactory
import javax.xml.transform.TransformerFactory
import javax.xml.transform.dom.DOMSource
import javax.xml.transform.stream.StreamResult
import org.w3c.dom.Element

/** Install one early startup gate in every declared application process. */
@DisableCachingByDefault(because = "Manifest belongs to a task-specific protected application")
abstract class StartupManifestTask : DefaultTask() {
    @get:InputFile @get:PathSensitive(PathSensitivity.NONE)
    abstract val inputManifest: RegularFileProperty
    @get:OutputFile abstract val outputManifest: RegularFileProperty
    @get:OutputDirectory abstract val sourcesDirectory: DirectoryProperty

    @TaskAction fun protect() {
        val android = "http://schemas.android.com/apk/res/android"
        val factory = DocumentBuilderFactory.newInstance()
        factory.isNamespaceAware = true
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
        val document = factory.newDocumentBuilder().parse(inputManifest.get().asFile)
        val application = document.getElementsByTagName("application").item(0) as Element
        val packageName = document.documentElement.getAttribute("package")
        val mainProcess = application.getAttributeNS(android, "process").ifEmpty { packageName }
        val processes = linkedSetOf(mainProcess)
        val children = (0 until application.childNodes.length).map { application.childNodes.item(it) }.filterIsInstance<Element>()
        for (child in children) {
            if (child.tagName !in setOf("activity", "service", "receiver", "provider")) continue
            require(child.getAttributeNS(android, "isolatedProcess") != "true" && child.getAttributeNS(android, "useAppZygote") != "true") {
                "INTEGRITY_UNSUPPORTED: isolated services require a dedicated startup gate"
            }
            processes += child.getAttributeNS(android, "process").ifEmpty { mainProcess }
        }
        // Replace the AAR's default declaration with process-specific declarations.
        children.filter { it.tagName == "provider" && it.getAttributeNS(android, "name") == "com.appshield.runtime.ShieldStartupProvider" }
            .forEach { application.removeChild(it) }
        val sources = sourcesDirectory.get().asFile
        sources.deleteRecursively()
        for ((index, process) in processes.withIndex()) {
            val generated = java.io.File(sources, "com/internal/init/RuntimeInitProvider$index.java")
            generated.parentFile.mkdirs()
            generated.writeText(
                "package com.internal.init; " +
                "public final class RuntimeInitProvider$index extends com.appshield.runtime.ShieldStartupProvider { " +
                "@Override public boolean onCreate() { com.appshield.runtime.ShieldStartup.requireClean(getContext()); return true; } " +
                "}"
            )
            val provider = document.createElement("provider")
            provider.setAttributeNS(android, "android:name", "com.internal.init.RuntimeInitProvider$index")
            provider.setAttributeNS(android, "android:authorities", "$packageName.runtime.init.$index")
            provider.setAttributeNS(android, "android:exported", "false")
            provider.setAttributeNS(android, "android:process", process)
            provider.setAttributeNS(android, "android:initOrder", "2147483647")
            provider.setAttributeNS(android, "android:directBootAware", "true")
            application.appendChild(provider)
        }
        val output = outputManifest.get().asFile
        output.parentFile.mkdirs()
        TransformerFactory.newInstance().newTransformer().transform(DOMSource(document), StreamResult(output))
    }
}
