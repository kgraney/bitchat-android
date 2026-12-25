package com.bitchat.android.features.media

import com.bitchat.android.features.media.BoundedImageDecoder.MAX_DECODED_DIMENSION
import com.bitchat.android.features.media.BoundedImageDecoder.MAX_DECODED_PIXELS
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class BoundedImageDecoderTest {
    @Test
    fun `no declared size decodes beyond the bounds`() {
        val sizes = listOf(1, 1_000, 4_032, 8_193, 26_300, 65_535, Int.MAX_VALUE)
        for (width in sizes) for (height in sizes) {
            val sample = BoundedImageDecoder.boundedSampleSize(width, height)
            val sampledWidth = (width.toLong() + sample - 1) / sample
            val sampledHeight = (height.toLong() + sample - 1) / sample
            assertTrue("$width x $height", sampledWidth * sampledHeight <= MAX_DECODED_PIXELS)
            assertTrue("$width x $height", maxOf(sampledWidth, sampledHeight) <= MAX_DECODED_DIMENSION)
        }
    }

    @Test
    fun `a long narrow picture is reduced although one side is small`() {
        assertEquals(4, BoundedImageDecoder.boundedSampleSize(1_000, 26_300))
        assertEquals(8, BoundedImageDecoder.sampleSizeToFit(1_000, 26_300, 1_080, 2_400))
    }

    @Test
    fun `a picture stays at least as sharp as the box can show`() {
        assertEquals(1, BoundedImageDecoder.sampleSizeToFit(1_600, 1_200, 1_080, 2_400))
        assertEquals(2, BoundedImageDecoder.sampleSizeToFit(4_000, 3_000, 1_080, 2_400))
        assertEquals(1, BoundedImageDecoder.sampleSizeToFit(100, 100, 0, 0))
    }

    @Test
    fun `a missing file has no picture`() {
        assertNull(BoundedImageDecoder.decodeFileToFit("", 100, 100))
    }
}
