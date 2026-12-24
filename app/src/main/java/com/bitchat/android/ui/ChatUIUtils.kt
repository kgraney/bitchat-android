package com.bitchat.android.ui

import com.bitchat.android.core.ui.component.text.ROUNDED_HIGHLIGHT_TAG
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextDecoration
import com.bitchat.android.model.BitchatMessage
import com.bitchat.android.util.RtlBidiHelper
import com.bitchat.android.ui.theme.PaperPalette
import com.bitchat.android.ui.theme.ChatVisualTokens
import com.bitchat.android.ui.theme.colorForPeer
import com.bitchat.core.NamedPeerEntryFfi
import com.bitchat.core.NicknameResolutionFfi
import com.bitchat.core.NicknameSuffixModeFfi
import com.bitchat.core.RichTextTokenKindFfi
import com.bitchat.core.nicknameCanonical
import com.bitchat.core.nicknameCanonicalBase
import com.bitchat.core.nicknameDisambiguatedDisplayName
import com.bitchat.core.nicknameDuplicateBaseNames
import com.bitchat.core.nicknameIdentitySuffix4
import com.bitchat.core.nicknameResolvePeerId
import com.bitchat.core.protocolIsUnannouncedNickname
import com.bitchat.core.richTextTokenize
import java.text.SimpleDateFormat
import java.util.*
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * Utility functions for ChatScreen UI components
 * Extracted from ChatScreen.kt for better organization
 */

/** Opacity applied to the `#abcd` disambiguation suffix so the readable name dominates. */
internal const val SUFFIX_ALPHA = ChatVisualTokens.SenderSuffixAlpha

/** 24-hour transcript timestamp; seconds add noise without helping conversation scanning. */
internal const val CHAT_TIMESTAMP_PATTERN = "HH:mm"

/** The transcript time pattern for [locale]: `21:05`, or `9:05 PM` where the user keeps 12 hours. */
internal fun messageTimePattern(locale: Locale, is24Hour: Boolean): String =
    if (is24Hour) CHAT_TIMESTAMP_PATTERN
    else android.text.format.DateFormat.getBestDateTimePattern(locale, "hma")

/** Formats message times the way the phone's clock does. */
@Composable
internal fun rememberMessageTimeFormatter(): SimpleDateFormat {
    val locale = LocalConfiguration.current.locales[0] ?: Locale.getDefault()
    val is24Hour = android.text.format.DateFormat.is24HourFormat(LocalContext.current)
    return remember(locale, is24Hour) {
        SimpleDateFormat(messageTimePattern(locale, is24Hour), locale)
    }
}

/** Background opacity for a mention chip referring to somebody else. */
internal const val MENTION_CHIP_ALPHA = ChatVisualTokens.HighlightAlpha

/** Background opacity for a mention chip referring to you. Slightly stronger to catch the eye. */
internal const val MENTION_CHIP_ALPHA_SELF = ChatVisualTokens.HighlightAlpha

/**
 * Mention token grammar shared by rendered messages and the composer.
 *
 * The optional `#abcd` suffix is part of the mention because it disambiguates peers that use the
 * same nickname. Keeping one regex prevents the composer from styling only `@name` while the
 * rendered transcript styles the complete token.
 */
internal val MENTION_TOKEN_REGEX = Regex("@([\\p{L}0-9_]+(?:#[a-fA-F0-9]{4})?)")

/**
 * Get RSSI-based color for signal strength visualization
 */
fun getRSSIColor(rssi: Int): Color {
    return when {
        rssi >= -50 -> Color(0xFF00FF00) // Bright green
        rssi >= -60 -> Color(0xFF80FF00) // Green-yellow
        rssi >= -70 -> Color(0xFFFFFF00) // Yellow
        rssi >= -80 -> Color(0xFFFF8000) // Orange
        else -> Color(0xFFFF4444) // Red
    }
}

/** Thin space (U+2009) separating a display name from its `#abcd` disambiguation suffix. */
internal const val SUFFIX_THIN_SPACE = " "

/**
 * Append the timestamp (and optional PoW difficulty) directly after the message body so it
 * trails the final words rather than occupying its own column.
 *
 * Deliberately carries no click annotation: the timestamp is decoration, and making it
 * tappable would create dead zones inside the message body.
 */
private fun appendTimestampText(
    builder: AnnotatedString.Builder,
    message: BitchatMessage,
    timeFormatter: SimpleDateFormat
) {
    builder.append("  ")
    builder.append(timeFormatter.format(message.timestamp))
    message.powDifficulty?.takeIf { it > 0 }?.let { bits ->
        builder.append(" ⛨${bits}b")
    }
}

private fun appendBodyTimestamp(
    builder: AnnotatedString.Builder,
    message: BitchatMessage,
    palette: PaperPalette,
    timeFormatter: SimpleDateFormat,
) {
    builder.pushStyle(
        SpanStyle(
            color = palette.inkFaint,
            fontSize = ChatVisualTokens.SystemTimeFontSize,
            fontWeight = FontWeight.Normal,
        )
    )
    appendTimestampText(builder, message, timeFormatter)
    builder.pop()
}

/**
 * Build the message body: neutral text with mention/URL/geohash accents, followed by an optional
 * inline trailing timestamp.
 *
 * Body text is intentionally neutral rather than peer-colored. Colour is reserved for
 * `@names`, which is what makes a busy channel scannable.
 */
fun formatTextMessageBody(
    message: BitchatMessage,
    currentUserNickname: String,
    palette: PaperPalette,
    contentColor: Color,
    linkColor: Color,
    mentionPeerIdentities: Map<String, PeerIdentity> = emptyMap(),
    timeFormatter: SimpleDateFormat = SimpleDateFormat(CHAT_TIMESTAMP_PATTERN, Locale.getDefault()),
    includeTimestamp: Boolean = true,
    /**
     * True when the body sits on the user's own solid bubble. Peer hues have too little contrast
     * on filled self bubbles, so mentions render in the content colour without a background chip.
     */
    onInk: Boolean = false,
): AnnotatedString {
    val builder = AnnotatedString.Builder()

    appendIOSFormattedContent(
        builder = builder,
        content = message.content,
        currentUserNickname = currentUserNickname,
        palette = palette,
        contentColor = contentColor,
        linkColor = linkColor,
        mentionPeerIdentities = mentionPeerIdentities,
        onInk = onInk,
    )

    if (includeTimestamp) {
        appendBodyTimestamp(builder, message, palette, timeFormatter)
    }
    return builder.toAnnotatedString()
}

/**
 * Split a name into base and a '#abcd' suffix if present (matches iOS splitSuffix exactly)
 */
fun splitSuffix(name: String): Pair<String, String> {
    if (name.length < 5) return Pair(name, "")
    
    val suffix = name.takeLast(5)
    if (suffix.startsWith("#") && suffix.drop(1).all { 
        it.isDigit() || it.lowercaseChar() in 'a'..'f' 
    }) {
        val base = name.dropLast(5)
        return Pair(base, suffix)
    }
    
    return Pair(name, "")
}

/**
 * Resolve a typed nickname to a mesh peer ID.
 *
 * An unsuffixed name is accepted only when it identifies exactly one peer.
 * Colliding nicknames must be disambiguated with the `#xxxx` people-list suffix
 * (first four hex characters of the peer ID), matching mention coloring.
 */
internal sealed class NicknameResolution {
    data class Unique(val peerID: String) : NicknameResolution()
    data object None : NicknameResolution()
    data object Ambiguous : NicknameResolution()
}

private fun canonicalNickname(name: String): String = nicknameCanonical(name)

internal fun resolvePeerIDForNickname(
    query: String,
    nicknames: Map<String, String>,
    suffixOf: (String) -> String = { "#${it.take(4)}" },
): NicknameResolution {
    val mode = if (suffixOf("11112222").equals("#2222", ignoreCase = true)) {
        NicknameSuffixModeFfi.GEOHASH_SUFFIX4
    } else {
        NicknameSuffixModeFfi.MESH_PREFIX4
    }
    val entries = nicknames.entries.map { (peerID, nickname) ->
        NamedPeerEntryFfi(id = peerID, nickname = nickname)
    }
    return when (val resolved = nicknameResolvePeerId(query, entries, mode)) {
        is NicknameResolutionFfi.Unique -> NicknameResolution.Unique(resolved.id)
        NicknameResolutionFfi.None -> NicknameResolution.None
        NicknameResolutionFfi.Ambiguous -> NicknameResolution.Ambiguous
    }
}

internal fun uniquePeerIDForNickname(
    query: String,
    nicknames: Map<String, String>,
    suffixOf: (String) -> String = { "#${it.take(4)}" },
): String? = (resolvePeerIDForNickname(query, nicknames, suffixOf) as? NicknameResolution.Unique)?.peerID

/** First four hex characters of a mesh peer ID, matching mention coloring. */
internal fun meshPeerSuffix(peerID: String): String =
    "#${nicknameIdentitySuffix4(peerID, NicknameSuffixModeFfi.MESH_PREFIX4)}"

internal fun canonicalNicknameBase(name: String): String = nicknameCanonicalBase(name)

internal fun duplicateMeshBaseNames(nicknames: Map<String, String>): Set<String> =
    nicknameDuplicateBaseNames(nicknames.values.toList()).toSet()

/**
 * People-list / autocomplete suffix for a mesh peer.
 *
 * Mesh nicknames are stored unsuffixed, unlike some geohash announcements, so a collision
 * has to derive `#xxxx` from the peer ID, never from self-claimed nickname text.
 */
internal fun meshIdentitySuffix(
    peerID: String,
    displayName: String,
    showHashSuffix: Boolean,
): String {
    if (!showHashSuffix) return ""
    return meshPeerSuffix(peerID)
}

internal fun disambiguatedMeshDisplayName(
    peerID: String,
    displayName: String,
    duplicateBaseNames: Set<String>,
): String = nicknameDisambiguatedDisplayName(
    peerId = peerID,
    rawNickname = displayName,
    duplicateBases = duplicateBaseNames.toList(),
    mode = NicknameSuffixModeFfi.MESH_PREFIX4
)

/**
 * Build a case-insensitive mention-token lookup from canonical peer identities.
 *
 * Suffixed names such as `alice#04af` resolve exactly. Their unsuffixed base is only retained when
 * it identifies one peer; ambiguous bases are deliberately omitted rather than coloring a mention
 * as the wrong person.
 */
internal fun buildMentionPeerIdentityMap(
    messages: List<BitchatMessage>,
    knownPeers: List<Pair<String, PeerIdentity>> = emptyList(),
): Map<String, PeerIdentity> = resolveMentionCandidates(
    buildMentionCandidates(messages, knownPeers)
)

internal fun buildMentionCandidates(
    messages: List<BitchatMessage>,
    knownPeers: List<Pair<String, PeerIdentity>> = emptyList(),
): Map<String, Set<PeerIdentity>> {
    val candidates = linkedMapOf<String, MutableSet<PeerIdentity>>()

    fun add(displayName: String, identity: PeerIdentity) {
        val normalizedName = displayName.trim().removePrefix("@")
        if (normalizedName.isEmpty()) return

        val (baseName, suffix) = splitSuffix(normalizedName)
        val exactKey = normalizedName.lowercase(Locale.ROOT)
        candidates.getOrPut(exactKey) { linkedSetOf() }.add(identity)

        if (suffix.isNotEmpty()) {
            val baseKey = baseName.lowercase(Locale.ROOT)
            candidates.getOrPut(baseKey) { linkedSetOf() }.add(identity)
        }
    }

    messages
        .asSequence()
        .filterNot { it.sender == "system" }
        .forEach { add(it.sender, peerIdentityForMessage(it)) }
    knownPeers.forEach { (displayName, identity) -> add(displayName, identity) }

    return candidates
}

internal fun resolveMentionCandidates(
    history: Map<String, Set<PeerIdentity>>,
    participants: Map<String, Set<PeerIdentity>> = emptyMap(),
): Map<String, PeerIdentity> {
    val candidates = history.toMutableMap()
    participants.forEach { (token, identities) ->
        candidates[token] = candidates[token].orEmpty() + identities
    }
    return candidates.mapNotNull { (token, identities) ->
        identities.singleOrNull()?.let { token to it }
    }.toMap()
}

/** History scanning never runs during composition or because presence alone changed. */
@Composable
internal fun rememberMentionPeerIdentities(
    messages: List<BitchatMessage>,
    knownPeers: List<Pair<String, PeerIdentity>> = emptyList(),
    conversationKey: Any? = null,
): Map<String, PeerIdentity> {
    var history by remember(conversationKey) {
        mutableStateOf<Map<String, Set<PeerIdentity>>>(emptyMap())
    }
    LaunchedEffect(conversationKey, messages) {
        history = withContext(Dispatchers.Default) { buildMentionCandidates(messages) }
    }
    val participants = remember(knownPeers) { buildMentionCandidates(emptyList(), knownPeers) }
    return remember(history, participants) { resolveMentionCandidates(history, participants) }
}

internal fun resolveMentionPeerIdentity(
    mention: String,
    mentionPeerIdentities: Map<String, PeerIdentity>,
): PeerIdentity? {
    val mentionWithoutAt = mention.trim().removePrefix("@")
    val baseName = splitSuffix(mentionWithoutAt).first
    return mentionPeerIdentities[mentionWithoutAt.lowercase(Locale.ROOT)]
        ?: mentionPeerIdentities[baseName.lowercase(Locale.ROOT)]
}

/**
 * Resolve the deterministic color for a mention on every surface that displays one.
 *
 * Exact suffixed tokens win; an unsuffixed nickname is only present in the identity map when it is
 * unambiguous. The nickname fallback preserves the legacy behavior for peers with no stable ID.
 */
internal fun colorForMention(
    mention: String,
    mentionPeerIdentities: Map<String, PeerIdentity>,
    palette: PaperPalette,
): Color {
    val mentionWithoutAt = mention.trim().removePrefix("@")
    val identity = resolveMentionPeerIdentity(mentionWithoutAt, mentionPeerIdentities)
        ?: PeerIdentity.nickname(mentionWithoutAt)
    return colorForPeer(identity, palette)
}

/**
 * A bare `anon` label means the geohash heartbeat has not announced a username yet. The transport
 * may append a `#abcd` disambiguator, which does not turn it into an announced name. Names such as
 * `anon1234`, `anonymous`, and `anonracer` are real announced usernames.
 */
internal fun isUnannouncedNickname(displayName: String): Boolean =
    protocolIsUnannouncedNickname(displayName)

/**
 * iOS-style content formatting with proper hashtag and mention handling.
 *
 * Redesign notes:
 *  - Plain text renders in Material `onSurface`; colour is reserved for `@mentions`,
 *    links and geohashes.
 *  - Mentions get a tinted background chip so they read as a distinct token inside a sentence.
 *    The chip is tinted by *the mentioned peer's* colour, not the sender's, so `@alice` looks
 *    the same everywhere she is referenced.
 *  - Neither "self" nor "you were mentioned" bolds the whole body any more. Bolding entire
 *    paragraphs was the single biggest source of visual noise in the old layout; the mention
 *    chip carries that emphasis instead.
 */
private fun appendIOSFormattedContent(
    builder: AnnotatedString.Builder,
    content: String,
    currentUserNickname: String,
    palette: PaperPalette,
    contentColor: Color,
    linkColor: Color,
    mentionPeerIdentities: Map<String, PeerIdentity>,
    onInk: Boolean = false,
) {
    // Sizes are inherited from the text style, so the same spans serve the sans Soft Paper
    // transcript and the mono Matrix one.
    val plainStyle = SpanStyle(
        color = contentColor,
        fontWeight = FontWeight.Normal
    )
    // Plain sentences are the common case. Compiling a hashtag pattern and
    // running the URL detector on them dominated row formatting.
    if (content.indexOf('@') < 0 && content.indexOf('#') < 0 &&
        content.indexOf('.') < 0 && content.indexOf(':') < 0
    ) {
        if (content.isNotEmpty()) {
            builder.pushStyle(plainStyle)
            builder.append(content)
            builder.pop()
        }
        return
    }

    val tokens = richTextTokenize(content)
    val linkStyle = SpanStyle(
        color = linkColor,
        fontWeight = FontWeight.Medium,
        textDecoration = TextDecoration.Underline
    )

    var lastEnd = 0

    for (token in tokens) {
        val start = token.startUtf16.toInt()
        val end = token.endUtf16.toInt()
        if (start < lastEnd || end > content.length) continue

        // Add plain text before match
        if (lastEnd < start) {
            val beforeText = content.substring(lastEnd, start)
            if (beforeText.isNotEmpty()) {
                builder.pushStyle(plainStyle)
                builder.append(beforeText)
                builder.pop()
            }
        }

        val matchText = content.substring(start, end)
        when (val kind = token.kind) {
            is RichTextTokenKindFfi.Mention -> {
                val mentionWithoutAt = matchText.removePrefix("@")
                val (mBase, mSuffix) = splitSuffix(mentionWithoutAt)

                // Mentions targeting you are the one thing worth shouting about.
                val isMentionToMe = mBase == currentUserNickname
                val mentionColor = if (onInk) {
                    contentColor
                } else if (isMentionToMe) {
                    palette.accentOrange
                } else {
                    colorForMention(
                        mention = mentionWithoutAt,
                        mentionPeerIdentities = mentionPeerIdentities,
                        palette = palette,
                    )
                }
                val chipAlpha = if (isMentionToMe) MENTION_CHIP_ALPHA_SELF else MENTION_CHIP_ALPHA
                val mentionWeight = if (isMentionToMe || onInk) FontWeight.Bold else FontWeight.SemiBold

                val displayBase = "@${truncateNickname(mBase)}"
                val isolated = RtlBidiHelper.isolateLtr(displayBase + mSuffix)
                val tokenStart = builder.length + 1
                builder.append(isolated)
                val tokenEnd = builder.length - 1
                val baseEnd = tokenStart + displayBase.length

                if (isMentionToMe && !onInk) {
                    builder.addStringAnnotation(
                        tag = ROUNDED_HIGHLIGHT_TAG,
                        annotation = mentionColor.copy(alpha = chipAlpha).value.toString(),
                        start = tokenStart,
                        end = tokenEnd
                    )
                }
                builder.addStyle(
                    SpanStyle(
                        color = mentionColor,
                        fontWeight = mentionWeight
                    ),
                    start = tokenStart,
                    end = baseEnd
                )

                if (mSuffix.isNotEmpty()) {
                    builder.addStyle(
                        SpanStyle(
                            color = mentionColor.copy(alpha = SUFFIX_ALPHA),
                            fontWeight = mentionWeight
                        ),
                        start = baseEnd,
                        end = tokenEnd
                    )
                }
            }
            is RichTextTokenKindFfi.Hashtag -> {
                builder.pushStyle(plainStyle)
                builder.append(RtlBidiHelper.isolateLtr(matchText))
                builder.pop()
            }
            is RichTextTokenKindFfi.Geohash -> {
                builder.pushStyle(linkStyle)
                val isolated = RtlBidiHelper.isolateLtr(matchText)
                val annoStart = builder.length + 1
                builder.append(isolated)
                val annoEnd = builder.length - 1
                builder.addStringAnnotation(
                    tag = "geohash_click",
                    annotation = kind.geohash,
                    start = annoStart,
                    end = annoEnd
                )
                builder.pop()
            }
            is RichTextTokenKindFfi.Url -> {
                val linkText = kind.displayText
                builder.pushStyle(linkStyle)
                val isolated = RtlBidiHelper.isolateLtr(linkText)
                val annoStart = builder.length + 1
                builder.append(isolated)
                val annoEnd = builder.length - 1
                builder.addStringAnnotation(
                    tag = "url_click",
                    annotation = linkText,
                    start = annoStart,
                    end = annoEnd
                )
                builder.pop()
            }
        }

        lastEnd = end
    }

    // Add remaining text
    if (lastEnd < content.length) {
        val remainingText = content.substring(lastEnd)
        builder.pushStyle(plainStyle)
        builder.append(remainingText)
        builder.pop()
    }
}
