package com.bitchat.android.ui

import com.bitchat.android.geohash.ChannelID
import com.bitchat.android.model.BitchatMessage
import com.bitchat.android.noise.NoiseChannelEncryption
import com.bitchat.android.services.DataManager
import kotlinx.coroutines.CoroutineScope
import java.util.*

/**
 * Handles channel management including creation, joining, leaving, and encryption
 */
class ChannelManager(
    private val state: ChatState,
    private val messageManager: MessageManager,
    private val dataManager: DataManager,
    private val coroutineScope: CoroutineScope,
    private val onSwitchToMeshLocation: () -> Unit = {}
) {
    
    // Channel encryption and security backed by bitchat-core ChannelEncryptionStore
    private val channelEncryption = NoiseChannelEncryption()
    
    // MARK: - Channel Lifecycle
    
    fun joinChannel(channel: String, password: String? = null, myPeerID: String): Boolean {
        val channelTag = if (channel.startsWith("#")) channel else "#$channel"
        
        // Check if already joined
        if (state.getJoinedChannelsValue().contains(channelTag)) {
            if (state.getPasswordProtectedChannelsValue().contains(channelTag) && !channelEncryption.hasChannelKey(channelTag)) {
                // Need password verification
                if (password != null) {
                    return refuseUnverifiablePassword(channelTag)
                } else {
                    state.setPasswordPromptChannel(channelTag)
                    state.setShowPasswordPrompt(true)
                    return false
                }
            }
            switchToChannel(channelTag)
            return true
        }
        
        // If password protected and no key yet
        if (state.getPasswordProtectedChannelsValue().contains(channelTag) && !channelEncryption.hasChannelKey(channelTag)) {
            if (dataManager.isChannelCreator(channelTag, myPeerID)) {
                // Channel creator bypass
            } else if (password != null) {
                return refuseUnverifiablePassword(channelTag)
            } else {
                state.setPasswordPromptChannel(channelTag)
                state.setShowPasswordPrompt(true)
                return false
            }
        }
        
        // Join the channel
        val updatedChannels = state.getJoinedChannelsValue().toMutableSet()
        updatedChannels.add(channelTag)
        state.setJoinedChannels(updatedChannels)
        
        // Set as creator if new channel
        if (!dataManager.channelCreators.containsKey(channelTag) && !state.getPasswordProtectedChannelsValue().contains(channelTag)) {
            dataManager.addChannelCreator(channelTag, myPeerID)
        }
        
        // Add ourselves as member
        dataManager.addChannelMember(channelTag, myPeerID)
        
        // Initialize channel messages if needed
        if (!state.getChannelMessagesValue().containsKey(channelTag)) {
            val updatedChannelMessages = state.getChannelMessagesValue().toMutableMap()
            updatedChannelMessages[channelTag] = emptyList()
            state.setChannelMessages(updatedChannelMessages)
        }
        
        switchToChannel(channelTag)
        saveChannelData()
        return true
    }
    
    fun leaveChannel(channel: String) {
        val updatedChannels = state.getJoinedChannelsValue().toMutableSet()
        updatedChannels.remove(channel)
        state.setJoinedChannels(updatedChannels)
        
        // Exit channel if currently in it
        if (state.getCurrentChannelValue() == channel) {
            state.setCurrentChannel(null)
        }
        
        // Cleanup
        messageManager.removeChannelMessages(channel)
        dataManager.removeChannelMembers(channel)
        channelEncryption.removeChannelPassword(channel)
        dataManager.removeChannelCreator(channel)
        
        saveChannelData()
    }
    
    fun switchToChannel(channel: String?, switchToMeshLocation: Boolean = true) {
        state.setCurrentChannel(channel)
        state.setSelectedPrivateChatPeer(null)
        if (switchToMeshLocation) {
            state.setSelectedLocationChannel(ChannelID.Mesh)
            onSwitchToMeshLocation()
        }
        
        // Clear unread count
        channel?.let { ch ->
            messageManager.clearChannelUnreadCount(ch)
        }
    }
    
    // MARK: - Channel Password and Encryption
    
    /**
     * Refuses a submitted channel password. Nothing exists to check one against (no key
     * commitment and no encrypted channel format), so accepting it would be claiming a
     * verification that never happened.
     */
    private fun refuseUnverifiablePassword(channel: String): Boolean {
        hidePasswordPrompt()
        messageManager.addSystemMessageToActiveTimeline(
            "could not join $channel: password-protected channels can't be verified yet."
        )
        return false
    }
    
    fun decryptChannelMessage(encryptedContent: ByteArray, channel: String): String? {
        if (!channelEncryption.hasChannelKey(channel)) return null
        return runCatching {
            channelEncryption.decryptChannelMessage(encryptedContent, channel)
        }.getOrNull()
    }
    
    /**
     * Refuses a send to a password-protected channel and tells the user, returning true when
     * refused. There is no encrypted channel format, and the transport would carry the content
     * as plaintext, so callers must check this before echoing anything locally.
     */
    fun refuseSendIfPasswordProtected(channel: String): Boolean {
        if (!isChannelPasswordProtected(channel)) return false
        addChannelMessage(
            channel,
            BitchatMessage(
                sender = "system",
                content = "not sent: password-protected channels can't send messages yet.",
                timestamp = Date(),
                isRelay = false
            ),
            senderPeerID = null
        )
        return true
    }
    
    // MARK: - Channel Management
    
    fun addChannelMessage(channel: String, message: BitchatMessage, senderPeerID: String?) {
        messageManager.addChannelMessage(channel, message)
        
        // Track as channel member
        senderPeerID?.let { peerID ->
            dataManager.addChannelMember(channel, peerID)
        }
    }
    
    fun removeChannelMember(channel: String, peerID: String) {
        dataManager.removeChannelMember(channel, peerID)
    }
    
    fun cleanupDisconnectedMembers(connectedPeers: List<String>, myPeerID: String) {
        dataManager.cleanupAllDisconnectedMembers(connectedPeers, myPeerID)
    }
    
    // MARK: - Channel Information
    
    fun isChannelPasswordProtected(channel: String): Boolean {
        return state.getPasswordProtectedChannelsValue().contains(channel)
    }
    
    fun getChannelPassword(channel: String): String? {
        return channelEncryption.getChannelPassword(channel)
    }
    
    fun isChannelCreator(channel: String, peerID: String): Boolean {
        return dataManager.isChannelCreator(channel, peerID)
    }
    
    fun getJoinedChannelsList(): List<String> {
        return state.getJoinedChannelsValue().toList().sorted()
    }
    
    // MARK: - Data Persistence
    
    private fun saveChannelData() {
        dataManager.saveChannelData(state.getJoinedChannelsValue(), state.getPasswordProtectedChannelsValue())
    }
    
    fun loadChannelData(): Pair<Set<String>, Set<String>> {
        return dataManager.loadChannelData()
    }
    
    // MARK: - Password Management
    
    fun hidePasswordPrompt() {
        state.setShowPasswordPrompt(false)
        state.setPasswordPromptChannel(null)
    }

    fun setChannelPassword(channel: String, password: String) {
        channelEncryption.setChannelPassword(password = password, channel = channel)

        state.setPasswordProtectedChannels(
            state.getPasswordProtectedChannelsValue().toMutableSet().apply { add(channel) }
        )

        dataManager.saveChannelData(
            state.getJoinedChannelsValue(),
            state.getPasswordProtectedChannelsValue()
        )
    }
    
    // MARK: - Emergency Clear
    
    fun clearAllChannels() {
        state.setJoinedChannels(emptySet())
        state.setCurrentChannel(null)
        state.setPasswordProtectedChannels(emptySet())
        state.setShowPasswordPrompt(false)
        state.setPasswordPromptChannel(null)
        
        channelEncryption.clear()
    }
}
