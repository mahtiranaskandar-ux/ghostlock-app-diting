package com.sesame.app.data.profile

import com.sesame.app.data.ValueMap
import com.sesame.app.data.valueMapOf
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** The optional Garnet/Diting declaration is parsed fail-closed and carried intact. */
class Cve99491ProfileTest {
    private fun document(engine: Any?): ValueMap = valueMapOf(
        "schema_version" to 4L,
        "release" to "5.10.246-android12-9-00021-gc9ff65e4f0d7-ab15866348",
        "devices" to null,
        "kernel" to valueMapOf(),
        "ghostlock" to valueMapOf(
            "syscall" to "select_stack",
            "carrier" to "native",
        ),
        "timer" to null,
        "cve99491" to engine,
    )

    @Test
    fun `an exact two-boolean block parses and reports each variant`() {
        val block = ProfileResolver.cve99491Block(
            document(
                valueMapOf(
                    "rootserver" to true,
                    "ksu_handoff" to false,
                ),
            ),
        )!!
        assertTrue(block.rootserver)
        assertFalse(block.ksuHandoff)
        assertTrue(block.anyEnabled)
    }

    @Test
    fun `absent or null disables the engine`() {
        assertNull(ProfileResolver.cve99491Block(document(null)))
        val absent = document(null).apply { remove("cve99491") }
        assertNull(ProfileResolver.cve99491Block(absent))
    }

    @Test
    fun `malformed objects fail closed`() {
        assertNull(ProfileResolver.cve99491Block(document(valueMapOf("rootserver" to true))))
        assertNull(
            ProfileResolver.cve99491Block(
                document(valueMapOf("rootserver" to true, "ksu_handoff" to "yes")),
            ),
        )
        assertNull(
            ProfileResolver.cve99491Block(
                document(
                    valueMapOf(
                        "rootserver" to true,
                        "ksu_handoff" to true,
                        "garnet" to true,
                    ),
                ),
            ),
        )
        assertNull(ProfileResolver.cve99491Block(document(true)))
    }

    @Test
    fun `the transport carries the block without entering the native chain`() {
        val source = document(
            valueMapOf("rootserver" to true, "ksu_handoff" to true),
        )
        val rendered = ProfileTransport.document(
            source,
            route = "timer",
            carrier = null,
            pipeline = "timer",
        )
        assertEquals(source["cve99491"], rendered["cve99491"])
        assertEquals("timer", rendered["mode"])
        val ghostlock = rendered["ghostlock"] as Map<*, *>
        assertEquals("select_stack", ghostlock["syscall"])
        assertEquals("native", ghostlock["carrier"])
        assertFalse(ProfileResolver.pipelineOrder(source).contains("cve99491"))
        assertFalse(
            ProfileResolver.requiresW1(ProfileResolver.pipelineOrder(source)),
        )
        assertTrue(
            ProfileDocument.renderJson(rendered).contains("\"rootserver\": true"),
        )
    }
}
