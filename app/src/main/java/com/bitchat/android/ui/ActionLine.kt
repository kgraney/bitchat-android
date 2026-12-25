package com.bitchat.android.ui

import com.bitchat.android.model.BitchatMessage
import com.bitchat.android.model.BitchatMessageType
import com.bitchat.core.iosParityOpJson
import com.google.gson.JsonObject
import com.google.gson.JsonParser

private const val MAX_ACTION_LENGTH = 200
private const val HUG_EMOJI_PREFIX = "🫂 "
private const val SLAP_EMOJI_PREFIX = "🐟 "
private const val HUG_EMOJI_SUFFIX = " a warm hug 🫂"
private const val SLAP_EMOJI_SUFFIX = " around a bit with a large trout 🐟"

/**
 * The narration in an IRC-style action such as `* alice gives bob a warm hug 🫂 *`, which `/hug`,
 * `/slap`, and iOS `/wave` send as an ordinary message; null for any other message.
 *
 * Parsing and Unicode anti-spoofing validation are delegated to `bitchat-core`'s
 * `parse_action_emote` engine. An action is drawn without its sender's name line, like an
 * announcement of the app, so only canonical emote sentences carrying the sender's own name and a
 * single-token target count.
 */
internal fun actionLineOf(message: BitchatMessage): String? {
    if (message.type != BitchatMessageType.Message || message.sender == "system") return null
    val content = message.content
    if (content.length !in 5..MAX_ACTION_LENGTH || '\n' in content) return null
    if (!content.startsWith("* ") || !content.endsWith(" *")) return null
    val action = content.substring(2, content.length - 2).trim()
    val (name, _) = splitSuffix(message.sender)
    if (name.isBlank()) return null

    val (canonicalContent, parseAsPrivate) = normalizeForCoreActionParser(
        action = action,
        senderName = name,
        isPrivate = message.isPrivate
    ) ?: return null
    val parsed = parseCoreActionEmote(canonicalContent, parseAsPrivate) ?: return null
    if (parsed.actor != name) return null
    if (parsed.target.isEmpty() || parsed.target.any(Char::isWhitespace)) return null
    return action
}

private data class CoreParsedAction(
    val actor: String,
    val target: String
)

private fun normalizeForCoreActionParser(
    action: String,
    senderName: String,
    isPrivate: Boolean
): Pair<String, Boolean>? {
    val hugPrefix = "$senderName gives "
    return when {
        action.startsWith(hugPrefix) && action.endsWith(HUG_EMOJI_SUFFIX) -> {
            // Without a target the prefix and the suffix share a space: not an action line.
            if (action.length <= hugPrefix.length + HUG_EMOJI_SUFFIX.length) return null
            val target = action.substring(
                hugPrefix.length,
                action.length - HUG_EMOJI_SUFFIX.length
            )
            "* $senderName sent $target a warm hug *" to false
        }
        action.endsWith(SLAP_EMOJI_SUFFIX) && action.contains(" slaps ") -> {
            "* ${action.removeSuffix(" 🐟")} *" to isPrivate
        }
        action.startsWith(HUG_EMOJI_PREFIX) && action.contains(" hugs ") -> {
            "* ${action.removePrefix(HUG_EMOJI_PREFIX)} *" to isPrivate
        }
        action.startsWith(SLAP_EMOJI_PREFIX) &&
            action.contains(" slaps ") &&
            action.endsWith(" around a bit with a large trout") -> {
            "* ${action.removePrefix(SLAP_EMOJI_PREFIX)} *" to isPrivate
        }
        else -> "* $action *" to isPrivate
    }
}

private fun parseCoreActionEmote(content: String, isPrivate: Boolean): CoreParsedAction? {
    val request = JsonObject().apply {
        addProperty("content", content)
        addProperty("is_private", isPrivate)
    }
    val raw = runCatching { iosParityOpJson("parse_action_emote", request.toString()) }.getOrNull()
        ?: return null
    val obj = runCatching { JsonParser.parseString(raw).asJsonObject }.getOrNull() ?: return null
    if (obj.get("matched")?.asBoolean != true) return null
    val actor = obj.get("actor")?.asString ?: return null
    val target = obj.get("target")?.asString ?: return null
    return CoreParsedAction(actor = actor, target = target)
}
