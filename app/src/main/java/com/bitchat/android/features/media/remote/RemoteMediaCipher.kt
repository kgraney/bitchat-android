package com.bitchat.android.features.media.remote

import com.bitchat.android.features.media.remote.RemoteMediaException.Reason
import com.bitchat.android.model.RemoteMediaReference
import com.bitchat.core.RemoteMediaDescriptor
import com.bitchat.core.RemoteMediaException as CoreRemoteMediaException
import com.bitchat.core.cryptoOpenRemoteMedia
import com.bitchat.core.cryptoSealRemoteMedia

/** AES-256-GCM with a fresh key per file. The server only ever sees `nonce || ciphertext || tag`. */
internal object RemoteMediaCipher {
    private const val NONCE_BYTES = 12
    private const val TAG_BYTES = 16
    const val OVERHEAD_BYTES = NONCE_BYTES + TAG_BYTES

    class Sealed(
        val blob: ByteArray,
        val blobSha256: String,
        private val key: String,
        private val plainSha256: String,
        private val plainSize: Int
    ) {
        fun referenceAt(url: String, mimeType: String, fileName: String) = RemoteMediaReference(
            url = url,
            key = key,
            cipherSha256 = blobSha256,
            plainSha256 = plainSha256,
            mimeType = mimeType,
            fileName = fileName,
            sizeBytes = plainSize
        )
    }

    fun seal(plaintext: ByteArray): Sealed = try {
        val sealed = cryptoSealRemoteMedia(plaintext)
        Sealed(
            blob = sealed.blob,
            blobSha256 = sealed.cipherSha256,
            key = sealed.key,
            plainSha256 = sealed.plainSha256,
            plainSize = sealed.sizeBytes.toInt()
        )
    } catch (error: CoreRemoteMediaException) {
        val reason = when (error) {
            is CoreRemoteMediaException.EmptyPayload -> Reason.STORAGE
            is CoreRemoteMediaException.PayloadTooLarge -> Reason.TOO_LARGE
            else -> Reason.FAILED_SAFETY_CHECK
        }
        throw RemoteMediaException(reason, error)
    }

    /** Returns the file only if the blob, the size and the decrypted bytes all match [reference]. */
    fun open(blob: ByteArray, reference: RemoteMediaReference): ByteArray {
        if (reference.sizeBytes <= 0) {
            throw RemoteMediaException(Reason.FAILED_SAFETY_CHECK)
        }
        return try {
            cryptoOpenRemoteMedia(
                blob = blob,
                descriptor = RemoteMediaDescriptor(
                    url = reference.url,
                    key = reference.key,
                    cipherSha256 = reference.cipherSha256,
                    plainSha256 = reference.plainSha256,
                    mimeType = reference.mimeType,
                    fileName = reference.fileName,
                    sizeBytes = reference.sizeBytes.toUInt()
                )
            )
        } catch (error: CoreRemoteMediaException) {
            throw RemoteMediaException(Reason.FAILED_SAFETY_CHECK, error)
        }
    }
}
