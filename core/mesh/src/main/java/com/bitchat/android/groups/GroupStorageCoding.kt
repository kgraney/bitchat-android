package com.bitchat.android.groups

import com.bitchat.android.util.hexEncodedString
import com.bitchat.core.groupStorageDecodeGroupsJson
import com.bitchat.core.groupStorageDecodeOutboxJson
import com.bitchat.core.groupStorageEncodeGroupsJson
import com.bitchat.core.groupStorageEncodeOutboxJson

fun ByteArray.toHexKey(): String = hexEncodedString()

/**
 * JSON inside the sealed files, delegated to `bitchat-core`. Field names are explicit and stable
 * across release minification; damaged records are skipped without losing healthy peers/groups.
 */
object GroupStorageCoding {
    fun encodeGroups(snapshot: GroupSnapshot): ByteArray =
        groupStorageEncodeGroupsJson(snapshot.toCore())

    fun decodeGroups(data: ByteArray): GroupSnapshot =
        groupStorageDecodeGroupsJson(data).toAndroid()

    fun encodeOutbox(messages: List<OutboxMessage>): ByteArray =
        groupStorageEncodeOutboxJson(messages.map(GroupOutbox::toCoreEntry))

    fun decodeOutbox(data: ByteArray): List<OutboxMessage> =
        groupStorageDecodeOutboxJson(data).map(GroupOutbox::fromCoreEntry)
}
