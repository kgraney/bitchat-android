package com.bitchat.android.features.media

import android.graphics.Bitmap
import android.graphics.BitmapFactory

/**
 * Decodes image files without letting their dimensions decide how much memory is used. A file of
 * a few kilobytes can declare a picture that needs gigabytes, and other people choose the files.
 */
object BoundedImageDecoder {
    /** 32 MB as ARGB_8888: more than any screen can show. */
    const val MAX_DECODED_PIXELS = 8L * 1024L * 1024L

    /** Many GPUs cannot draw a larger texture. */
    const val MAX_DECODED_DIMENSION = 8_192

    /** Smallest power-of-two sample, at least [atLeast], that keeps the picture within bounds. */
    fun boundedSampleSize(width: Int, height: Int, atLeast: Int = 1): Int {
        var sample = atLeast.coerceAtLeast(1)
        if (width <= 0 || height <= 0) return sample
        while (sample < MAX_SAMPLE) {
            // The decoder may round up.
            val sampledWidth = (width.toLong() + sample - 1) / sample
            val sampledHeight = (height.toLong() + sample - 1) / sample
            if (maxOf(sampledWidth, sampledHeight) <= MAX_DECODED_DIMENSION &&
                sampledWidth * sampledHeight <= MAX_DECODED_PIXELS
            ) {
                break
            }
            sample *= 2
        }
        return sample
    }

    /**
     * Largest power-of-two sample that keeps the picture at least as large as a box of the given
     * size once it is scaled to fit inside that box, and within the memory bounds.
     */
    fun sampleSizeToFit(width: Int, height: Int, boxWidth: Int, boxHeight: Int): Int {
        var sample = 1
        if (width > 0 && height > 0 && boxWidth > 0 && boxHeight > 0) {
            while (width / (sample * 2L) >= boxWidth || height / (sample * 2L) >= boxHeight) {
                sample *= 2
            }
        }
        return boundedSampleSize(width, height, atLeast = sample)
    }

    /** Reads the file twice and may decode megabytes: call off the main thread. */
    fun decodeFileToFit(path: String, boxWidth: Int, boxHeight: Int): Bitmap? {
        if (path.isBlank()) return null
        // Also catches OutOfMemoryError: a picture that does not fit is shown as unavailable.
        return runCatching {
            val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
            BitmapFactory.decodeFile(path, bounds)
            if (bounds.outWidth <= 0 || bounds.outHeight <= 0) return@runCatching null
            BitmapFactory.decodeFile(
                path,
                BitmapFactory.Options().apply {
                    inSampleSize = sampleSizeToFit(
                        bounds.outWidth, bounds.outHeight, boxWidth, boxHeight
                    )
                }
            )
        }.getOrNull()
    }

    private const val MAX_SAMPLE = 1 shl 20
}
