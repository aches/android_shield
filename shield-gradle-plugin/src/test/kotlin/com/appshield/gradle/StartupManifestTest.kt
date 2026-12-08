package com.appshield.gradle

import org.gradle.testfixtures.ProjectBuilder
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.io.TempDir
import java.io.File
import javax.xml.parsers.DocumentBuilderFactory

class StartupManifestTest {
    @TempDir lateinit var directory: File
    @Test fun `every declared process receives a distinct nonexported bootstrap`() {
        val project = ProjectBuilder.builder().withProjectDir(directory).build()
        val task = project.tasks.create("startup", StartupManifestTask::class.java)
        val input = File(directory, "input.xml")
        input.writeText("""<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.test.app"><application><provider android:name="com.appshield.runtime.ShieldStartupProvider" android:authorities="old"/><service android:name="Service" android:process=":worker"/><receiver android:name="Receiver" android:process=":worker"/></application></manifest>""")
        task.inputManifest.set(input)
        task.outputManifest.set(File(directory, "output.xml"))
        task.sourcesDirectory.set(File(directory, "generated"))
        task.protect()
        val factory = DocumentBuilderFactory.newInstance().apply { isNamespaceAware = true }
        val document = factory.newDocumentBuilder().parse(task.outputManifest.get().asFile)
        val providers = document.getElementsByTagName("provider")
        assertEquals(2, providers.length)
        val namespace = "http://schemas.android.com/apk/res/android"
        val names = (0 until providers.length).map { index ->
            val provider = providers.item(index) as org.w3c.dom.Element
            assertEquals("false", provider.getAttributeNS(namespace, "exported"))
            assertEquals("2147483647", provider.getAttributeNS(namespace, "initOrder"))
            provider.getAttributeNS(namespace, "name")
        }
        assertEquals(2, names.toSet().size)
        val generatedFiles = task.sourcesDirectory.get().asFile.walk().filter { it.extension == "java" }.toList()
        assertEquals(2, generatedFiles.size)
        assertTrue(generatedFiles.all { it.readText().contains("ShieldStartup.requireClean(getContext())") })
        assertTrue(names.none { it.contains("AppShield", ignoreCase = true) || it.contains("Shield") })
        input.writeText(input.readText().replace("<service", "<service android:isolatedProcess=\"true\""))
        assertThrows(IllegalArgumentException::class.java) { task.protect() }
    }
}
