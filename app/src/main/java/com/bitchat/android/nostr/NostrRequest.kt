package com.bitchat.android.nostr

import com.bitchat.core.RelayInboundMessageFfi
import com.bitchat.core.nostrEncodeClientClose
import com.bitchat.core.nostrEncodeClientEvent
import com.bitchat.core.nostrEncodeClientReq
import com.bitchat.core.nostrParseRelayMessage
import com.google.gson.*
import java.lang.reflect.Type

/**
 * Nostr protocol request messages
 * Supports EVENT, REQ, and CLOSE message types
 */
sealed class NostrRequest {
    
    /**
     * EVENT message - publish an event
     */
    data class Event(val event: NostrEvent) : NostrRequest()
    
    /**
     * REQ message - subscribe to events
     */
    data class Subscribe(
        val subscriptionId: String,
        val filters: List<NostrFilter>
    ) : NostrRequest()
    
    /**
     * CLOSE message - close a subscription
     */
    data class Close(val subscriptionId: String) : NostrRequest()
    
    /**
     * Custom JSON serializer for NostrRequest
     */
    class RequestSerializer : JsonSerializer<NostrRequest> {
        override fun serialize(src: NostrRequest, typeOfSrc: Type, context: JsonSerializationContext): JsonElement {
            val array = JsonArray()
            
            when (src) {
                is Event -> {
                    array.add("EVENT")
                    array.add(context.serialize(src.event))
                }
                
                is Subscribe -> {
                    array.add("REQ")
                    array.add(src.subscriptionId)
                    src.filters.forEach { filter ->
                        array.add(context.serialize(filter, NostrFilter::class.java))
                    }
                }
                
                is Close -> {
                    array.add("CLOSE")
                    array.add(src.subscriptionId)
                }
            }
            
            return array
        }
    }
    
    companion object {
        /**
         * Create Gson instance with proper serializers
         */
        fun createGson(): Gson {
            return GsonBuilder()
                .registerTypeAdapter(NostrRequest::class.java, RequestSerializer())
                .registerTypeAdapter(NostrFilter::class.java, NostrFilter.FilterSerializer())
                .disableHtmlEscaping()
                .create()
        }
        
        /**
         * Serialize request to JSON string via `bitchat-core`.
         */
        fun toJson(request: NostrRequest): String = when (request) {
            is Event -> nostrEncodeClientEvent(request.event.toCoreEvent())
            is Subscribe -> nostrEncodeClientReq(
                request.subscriptionId,
                request.filters.map { it.toCore() }
            )
            is Close -> nostrEncodeClientClose(request.subscriptionId)
        }
    }
}

/**
 * Nostr protocol response messages
 * Handles EVENT, EOSE, OK, and NOTICE responses
 */
sealed class NostrResponse {
    
    /**
     * EVENT response - received event from subscription
     */
    data class Event(
        val subscriptionId: String,
        val event: NostrEvent
    ) : NostrResponse()
    
    /**
     * EOSE response - end of stored events
     */
    data class EndOfStoredEvents(
        val subscriptionId: String
    ) : NostrResponse()
    
    /**
     * OK response - event publication result
     */
    data class Ok(
        val eventId: String,
        val accepted: Boolean,
        val message: String?
    ) : NostrResponse()
    
    /**
     * NOTICE response - relay notice
     */
    data class Notice(
        val message: String
    ) : NostrResponse()

    /**
     * CLOSED response - relay closed a subscription (NIP-01)
     */
    data class Closed(
        val subscriptionId: String,
        val message: String
    ) : NostrResponse()

    /**
     * AUTH response - relay authentication challenge (NIP-42)
     */
    data class Auth(
        val challenge: String
    ) : NostrResponse()

    /**
     * Unknown response type
     */
    data class Unknown(
        val raw: String
    ) : NostrResponse()
    
    companion object {
        /**
         * Maximum inbound relay JSON frame size admitted before parsing. Accommodates BitChat's
         * maximum legacy `v2:` group envelope (`640 KiB`) plus NIP-01 JSON wrapper overhead while
         * still bounding untrusted relay frames against memory exhaustion.
         */
        const val DEFAULT_MAX_INBOUND_FRAME_BYTES: Int =
            NostrProtocol.MAXIMUM_LEGACY_ENVELOPE_CIPHERTEXT_BYTES + 4_096

        /**
         * Parse a raw NIP-01 relay-to-client JSON frame via `bitchat-core` with strict byte, tag,
         * and field bounds.
         */
        fun fromRawJson(
            rawJson: String,
            maxBytes: Int = DEFAULT_MAX_INBOUND_FRAME_BYTES
        ): NostrResponse = try {
            when (val parsed = nostrParseRelayMessage(rawJson, maxBytes.coerceAtLeast(0).toUInt())) {
                is RelayInboundMessageFfi.Event ->
                    Event(parsed.subscriptionId, parsed.event.toAndroidEvent())
                is RelayInboundMessageFfi.Eose ->
                    EndOfStoredEvents(parsed.subscriptionId)
                is RelayInboundMessageFfi.Ok ->
                    Ok(parsed.eventId, parsed.accepted, parsed.message.ifEmpty { null })
                is RelayInboundMessageFfi.Notice ->
                    Notice(parsed.message)
                is RelayInboundMessageFfi.Closed ->
                    Closed(parsed.subscriptionId, parsed.message)
                is RelayInboundMessageFfi.Auth ->
                    Auth(parsed.challenge)
                is RelayInboundMessageFfi.Unknown ->
                    Unknown(parsed.messageType)
            }
        } catch (_: Exception) {
            Unknown(rawJson)
        }

        /**
         * Parse JSON array response via `bitchat-core`.
         */
        fun fromJsonArray(jsonArray: JsonArray): NostrResponse =
            fromRawJson(jsonArray.toString())
    }
}
