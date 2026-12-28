package com.bitchat.android.ui

import androidx.annotation.StringRes
import androidx.compose.runtime.Immutable
import androidx.compose.ui.text.TextRange
import androidx.compose.ui.text.input.TextFieldValue
import com.bitchat.android.R
import com.bitchat.android.bridge.BridgeUiState
import com.bitchat.android.groups.BitchatGroup
import com.bitchat.core.ComposerCommandContextFfi
import com.bitchat.core.composerAppendMentionUtf16
import com.bitchat.core.composerCommandSuggestions
import com.bitchat.core.composerCompleteMentionUtf16
import com.bitchat.core.composerMentionQueryAtUtf16
import com.bitchat.core.composerRankMentionCandidates

/*
 * What a composer offers while something is typed: people for an `@`, commands for a `/`.
 *
 * Mid-string UTF-16 mention detection/completion, candidate ranking, and slash command filtering
 * are delegated to `bitchat-core`.
 */

// MARK: - Mentions

/** The `@name` being typed: [start] is the `@`, [end] is where the word stops. */
@Immutable
internal data class MentionQuery(val start: Int, val end: Int, val text: String)

/**
 * The mention the cursor is in, or null. It can be anywhere in the text, not only at its end. An
 * `@` inside a word, as in an email address, starts none.
 */
internal fun mentionQueryAt(value: TextFieldValue): MentionQuery? {
    if (!value.selection.collapsed) return null
    val start = value.selection.start.coerceAtLeast(0).toUInt()
    val end = value.selection.end.coerceAtLeast(0).toUInt()
    return composerMentionQueryAtUtf16(value.text, start, end)?.let {
        MentionQuery(
            start = it.startUtf16.toInt(),
            end = it.endUtf16.toInt(),
            text = it.query
        )
    }
}

/** Puts [nickname] in place of what was typed of it. The rest of the message stays. */
internal fun completeMention(value: TextFieldValue, query: MentionQuery, nickname: String): TextFieldValue {
    val result = composerCompleteMentionUtf16(
        text = value.text,
        startUtf16 = query.start.coerceAtLeast(0).toUInt(),
        endUtf16 = query.end.coerceAtLeast(0).toUInt(),
        nickname = nickname
    ) ?: return value
    return TextFieldValue(
        text = result.text,
        selection = TextRange(result.cursorUtf16.toInt())
    )
}

/** Adds a mention to what is written so far, for a tap on a name in the conversation. */
internal fun appendMention(value: TextFieldValue, nickname: String): TextFieldValue {
    val result = composerAppendMentionUtf16(value.text, nickname)
    return TextFieldValue(
        text = result.text,
        selection = TextRange(result.cursorUtf16.toInt())
    )
}

/**
 * The people to offer for [query], keeping the order of [candidates] but putting names that start
 * with it before names that only contain it.
 */
internal fun filterMentionCandidates(candidates: List<String>, query: String): List<String> =
    composerRankMentionCandidates(candidates, query)

/**
 * Mesh @-mention candidates excluding self and blocked peers, adding the same
 * `#xxxx` suffix the people list shows when two peers share a name.
 */
internal fun meshMentionCandidates(
    peerNicknames: Map<String, String>,
    myPeerID: String,
    isPeerBlocked: (String) -> Boolean
): List<String> {
    val duplicateNames = duplicateMeshBaseNames(peerNicknames)
    return peerNicknames.mapNotNull { (peerID, name) ->
        if (peerID == myPeerID || isPeerBlocked(peerID)) null
        else disambiguatedMeshDisplayName(peerID, name, duplicateNames)
    }.sortedWith(String.CASE_INSENSITIVE_ORDER)
}

/** People writing into `#mesh` from across the bridge, unless this phone keeps to nearby. */
internal fun bridgedMentionCandidates(
    bridge: BridgeUiState,
    isPubkeyBlocked: (String) -> Boolean
): List<String> {
    if (!bridge.enabled || bridge.nearbyOnly) return emptyList()
    return bridge.participants
        .filterNot { isPubkeyBlocked(it.pubkey) }
        .mapNotNull { it.nickname }
        .sortedWith(String.CASE_INSENSITIVE_ORDER)
}

/** People in a location channel, without this user and without blocked people. */
internal fun geohashMentionCandidates(
    people: List<GeoPerson>,
    myNickname: String?,
    isPubkeyBlocked: (String) -> Boolean
): List<String> {
    val present = people.filterNot { isPubkeyBlocked(it.id) }
    val duplicateNames = duplicateGeohashBaseNames(present)
    return present.mapNotNull { person ->
        val baseName = splitSuffix(person.displayName).first
        val isMyName = baseName.equals(myNickname, ignoreCase = true) &&
            canonicalNicknameBase(baseName) !in duplicateNames
        if (isMyName) null else disambiguatedGeohashDisplayName(person, duplicateNames)
    }.sortedWith(String.CASE_INSENSITIVE_ORDER)
}

/** Everyone else in a private group. */
internal fun groupMentionCandidates(group: BitchatGroup, myFingerprint: String): List<String> =
    group.members
        .filterNot { it.fingerprint.equals(myFingerprint, ignoreCase = true) }
        .map { it.nickname }
        .sortedWith(String.CASE_INSENSITIVE_ORDER)

// MARK: - Commands

/** Where a command is typed, which decides what is on offer. */
@Immutable
data class CommandContext(
    /** A joined `#channel`. */
    val isChannel: Boolean = false,
    /** A chat with one person or a private group. */
    val isPrivate: Boolean = false,
    /** A location channel, or a chat with someone met in one. */
    val isLocation: Boolean = false
)

private data class CommandResources(
    @param:StringRes val description: Int,
    @param:StringRes val nextStep: Int
)

private val CommandResourceTable: Map<String, CommandResources> = mapOf(
    "/clear" to CommandResources(R.string.command_clear, R.string.command_clear_next),
    "/hug" to CommandResources(R.string.command_hug, R.string.command_name_next),
    "/j" to CommandResources(R.string.command_join, R.string.command_join_next),
    "/pay" to CommandResources(R.string.command_pay, R.string.command_pay_next),
    "/slap" to CommandResources(R.string.command_slap, R.string.command_name_next),
    "/unblock" to CommandResources(R.string.command_unblock, R.string.command_name_next),
    "/block" to CommandResources(R.string.command_block, R.string.command_name_next),
    "/channels" to CommandResources(R.string.command_channels, R.string.command_channels_next),
    "/group" to CommandResources(R.string.command_group, R.string.command_group_next),
    "/m" to CommandResources(R.string.command_message, R.string.command_message_next),
    "/w" to CommandResources(R.string.command_who, R.string.command_who_next),
    "/pass" to CommandResources(R.string.command_pass, R.string.command_pass_next)
)

/** The commands to offer for [input], or the chosen one with what to type next. */
internal fun suggestCommands(input: String, context: CommandContext): List<CommandSuggestion> {
    val coreSuggestions = composerCommandSuggestions(
        input = input,
        context = ComposerCommandContextFfi(
            isChannel = context.isChannel,
            isPrivate = context.isPrivate,
            isLocation = context.isLocation
        )
    )
    return coreSuggestions.mapNotNull { item ->
        val res = CommandResourceTable[item.command] ?: return@mapNotNull null
        CommandSuggestion(
            command = item.command,
            aliases = item.aliases,
            description = res.description,
            nextStep = res.nextStep,
            isListed = item.isListed,
            isChosen = item.isChosen
        )
    }
}
