package com.bitchat.android.model

import com.bitchat.core.RemoteMediaDescriptor
import com.bitchat.core.RemoteMediaKind
import com.bitchat.core.decodeRemoteMediaKey
import com.bitchat.core.encodeRemoteMediaDescriptor
import com.bitchat.core.nostrParseRemoteMediaStrictHttps
import com.bitchat.core.parseRemoteMediaDescriptor
import com.bitchat.core.remoteMediaKind
import com.bitchat.core.remoteMediaLocalFileName

/**
 * Points to one encrypted media file on a public server and carries everything needed to open it.
 *
 * Travels as the whole text of an encrypted private message: `[bitchat-media:v1:<base64url JSON>]`.
 * The format is shared with iOS (`EncryptedRemoteMediaDescriptor`) and implemented in `bitchat-core`.
 * [key] decrypts the file, so an encoded reference is as sensitive as the media itself: never log
 * it, copy it to the clipboard or show it.
 *
 * Parsing checks structure only. Whether [url] is safe to contact is decided where it is fetched.
 */
data class RemoteMediaReference(
    val url: String,
    /** Base64url encoded 32-byte AES-256-GCM key. */
    val key: String,
    /** Lowercase hex SHA-256 of the uploaded bytes. */
    val cipherSha256: String,
    /** Lowercase hex SHA-256 of the decrypted file. */
    val plainSha256: String,
    val mimeType: String,
    val fileName: String,
    val sizeBytes: Int
) {
    /** Name that is safe to store under: no directories and only extensions the app can play or show. */
    val localFileName: String
        get() = remoteMediaLocalFileName(toCoreDescriptor())

    fun encode(): String = encodeRemoteMediaDescriptor(toCoreDescriptor())

    /** Kind of message that shows this file. */
    val messageType: BitchatMessageType
        get() = when (remoteMediaKind(toCoreDescriptor())) {
            RemoteMediaKind.IMAGE -> BitchatMessageType.Image
            RemoteMediaKind.AUDIO -> BitchatMessageType.Audio
            RemoteMediaKind.FILE -> BitchatMessageType.File
        }

    override fun toString(): String = "RemoteMediaReference($mimeType, $sizeBytes bytes)"

    fun decodedKey(): ByteArray? = decodeRemoteMediaKey(key)

    private fun toCoreDescriptor(): RemoteMediaDescriptor = RemoteMediaDescriptor(
        url = url,
        key = key,
        cipherSha256 = cipherSha256,
        plainSha256 = plainSha256,
        mimeType = mimeType,
        fileName = fileName,
        sizeBytes = sizeBytes.toUInt()
    )

    companion object {
        const val MAX_PLAINTEXT_BYTES = 2 * 1024 * 1024
        const val KEY_BYTES = 32

        /**
         * Type for a received private message. A reference is a media message, so its text,
         * which includes the key, is never displayed.
         */
        fun messageTypeOf(content: String): BitchatMessageType =
            parse(content)?.messageType ?: BitchatMessageType.Message

        /** Returns null unless [content] is exactly one well-formed reference. */
        fun parse(content: String): RemoteMediaReference? =
            parseRemoteMediaDescriptor(content)?.let(::fromCore)

        /**
         * Strict parser that additionally enforces public-internet HTTPS URL safety via
         * `bitchat-core` (`nostrParseRemoteMediaStrictHttps`), rejecting cleartext `http://`
         * and private/loopback hosts at parse time.
         */
        fun parseStrictHttps(content: String): RemoteMediaReference? =
            nostrParseRemoteMediaStrictHttps(content)?.let(::fromCore)

        private fun fromCore(desc: RemoteMediaDescriptor): RemoteMediaReference =
            RemoteMediaReference(
                url = desc.url,
                key = desc.key,
                cipherSha256 = desc.cipherSha256,
                plainSha256 = desc.plainSha256,
                mimeType = desc.mimeType,
                fileName = desc.fileName,
                sizeBytes = desc.sizeBytes.toInt()
            )
    }
}

/** Set while this message's file is still on a server. Once loaded, `content` is the local path. */
val BitchatMessage.remoteMedia: RemoteMediaReference?
    get() = if (type == BitchatMessageType.Message) null else RemoteMediaReference.parse(content)

/** File name to show for a media message, wherever the file currently is. */
val BitchatMessage.mediaFileName: String
    get() = remoteMedia?.localFileName
        ?: content.trim().substringAfterLast('/').substringAfterLast('\\')
