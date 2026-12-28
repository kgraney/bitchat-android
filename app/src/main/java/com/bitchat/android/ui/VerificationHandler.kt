package com.bitchat.android.ui

import kotlinx.coroutines.delay
import kotlinx.coroutines.Job
import com.bitchat.android.services.AppStateStore
import com.bitchat.android.services.ContactDirectory
import android.content.Context
import com.bitchat.android.R
import com.bitchat.android.favorites.FavoritesPersistenceService
import com.bitchat.android.identity.SecureIdentityStateManager
import com.bitchat.android.mesh.MeshService
import com.bitchat.android.model.BitchatMessage
import com.bitchat.android.noise.NoiseSession
import com.bitchat.android.nostr.GeohashAliasRegistry
import com.bitchat.android.services.ContactIdentityResolver
import com.bitchat.android.services.VerificationService
import com.bitchat.android.util.dataFromHexString
import com.bitchat.android.util.hexEncodedString
import com.bitchat.core.BeginVerificationAction
import com.bitchat.core.QrVerificationSession
import com.bitchat.core.ReceiveChallengeOutcome
import com.bitchat.core.ReceiveResponseOutcome
import com.bitchat.core.contactIsMeshPeerId
import com.bitchat.core.contactIsNoiseKeyHex
import com.bitchat.core.contactIsNostrAlias
import com.bitchat.core.publicKeyFingerprintHex
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import com.bitchat.android.service.notifications.NotificationManager

/** How scanning somebody's code went. */
sealed interface QrScan {
    /** Not a bitchat code, or one that was tampered with. */
    data object NotACode : QrScan
    data object Expired : QrScan
    data object OwnCode : QrScan
    data class NotConnected(val name: String) : QrScan

    /** Asked their phone to prove that the code is theirs. */
    data class Checking(val name: String) : QrScan
    data class NoAnswer(val name: String) : QrScan
    data class Verified(val name: String) : QrScan
}

/** Enough for a handshake and the answer over a slow link. */
private const val QR_ANSWER_TIMEOUT_MS = 20_000L

/**
 * Handles QR verification logic and state, extracted from ChatViewModel.
 */
class VerificationHandler(
    private val context: Context,
    private val scope: CoroutineScope,
    private val getMeshService: () -> MeshService,
    private val identityManager: SecureIdentityStateManager,
    private val state: ChatState,
    private val notificationManager: NotificationManager,
    private val messageManager: MessageManager,
    private val findNoiseKeyByNostrPubkey: (String) -> ByteArray? = {
        FavoritesPersistenceService.shared.findNoiseKey(it)
    },
    private val clockMs: () -> Long = { System.currentTimeMillis() }
) {
    companion object {
        private const val PENDING_VERIFICATION_TIMEOUT_MS = 20_000L
    }

    // Helper to get current mesh service (may change after panic clear)
    private val meshService: MeshService
        get() = getMeshService()

    private val _verifiedFingerprints = MutableStateFlow<Set<String>>(emptySet())
    val verifiedFingerprints: StateFlow<Set<String>> = _verifiedFingerprints.asStateFlow()

    // Shared Rust QR verification state machine: enforces 20 s pending timeout, disconnect cleanup,
    // nonce replay dedup, strict active-session fingerprint binding, and 60 s mutual toast cooldown.
    private val verificationSession = QrVerificationSession(PENDING_VERIFICATION_TIMEOUT_MS.toULong())
    private val _hasUnsentPendingVerifications = MutableStateFlow(false)
    val hasUnsentPendingVerifications: StateFlow<Boolean> = _hasUnsentPendingVerifications.asStateFlow()

    private fun nowMsU64(): ULong = clockMs().coerceAtLeast(0L).toULong()

    /** How the last scan went, for as long as the scanner is open. */
    val qrScan: StateFlow<QrScan?> get() = _qrScan.asStateFlow()
    private val _qrScan = MutableStateFlow<QrScan?>(null)
    private var qrAnswerTimeout: Job? = null

    /** Whose answer the scanner is waiting for. */
    @Volatile
    private var checkedPeerID: String? = null

    private fun refreshUnsentPendingState() {
        _hasUnsentPendingVerifications.value = verificationSession.hasUnsentPending(nowMsU64())
    }

    fun pruneExpiredVerifications() {
        verificationSession.pruneExpired(nowMsU64())
        refreshUnsentPendingState()
    }

    fun onPeerDisconnected(peerID: String) {
        verificationSession.onPeerDisconnected(peerID)
        refreshUnsentPendingState()
    }

    fun onHandshakeRequired(peerID: String) {
        verificationSession.onHandshakeRequired(peerID, nowMsU64())
        refreshUnsentPendingState()
    }

    fun loadVerifiedFingerprints() {
        _verifiedFingerprints.value = identityManager.getVerifiedFingerprints()
    }

    fun isPeerVerified(peerID: String): Boolean {
        if (contactIsNostrAlias(peerID)) return false
        val fingerprint = getPeerFingerprintForDisplay(peerID)
        return fingerprint != null && _verifiedFingerprints.value.contains(fingerprint)
    }

    fun isNoisePublicKeyVerified(noisePublicKey: ByteArray): Boolean {
        val fingerprint = fingerprintFromNoiseBytes(noisePublicKey)
        return _verifiedFingerprints.value.contains(fingerprint)
    }

    fun unverifyFingerprint(peerID: String) {
        val fingerprint = meshService.getPeerFingerprint(peerID) ?: return
        identityManager.setVerifiedFingerprint(fingerprint, false)
        val current = _verifiedFingerprints.value.toMutableSet()
        current.remove(fingerprint)
        _verifiedFingerprints.value = current
    }

    /** Reads a scanned [code] and starts verifying the person it belongs to. See [qrScan]. */
    fun scanQR(code: String) {
        val qr = when (val scanned = VerificationService.readScannedQR(code)) {
            VerificationService.ScannedQR.Invalid -> return report(QrScan.NotACode)
            VerificationService.ScannedQR.Expired -> return report(QrScan.Expired)
            is VerificationService.ScannedQR.Valid -> scanned.qr
        }
        val myNoiseHex = meshService.getStaticNoisePublicKey()?.hexEncodedString()
        if (qr.noiseKeyHex.equals(myNoiseHex, ignoreCase = true)) return report(QrScan.OwnCode)
        val name = qr.nickname.trim().ifEmpty { "anon" }
        val peerID = connectedPeerWithKey(qr.noiseKeyHex) ?: return report(QrScan.NotConnected(name))

        report(QrScan.Checking(name))
        checkedPeerID = peerID
        beginQRVerification(peerID, qr)
        qrAnswerTimeout = scope.launch {
            delay(QR_ANSWER_TIMEOUT_MS)
            // The question stays open: a late answer still counts.
            _qrScan.compareAndSet(QrScan.Checking(name), QrScan.NoAnswer(name))
        }
    }

    /** The scanner was closed, so what it said last is old news. */
    fun clearQrScan() {
        qrAnswerTimeout?.cancel()
        checkedPeerID = null
        _qrScan.value = null
    }

    private fun report(scan: QrScan) {
        qrAnswerTimeout?.cancel()
        checkedPeerID = null
        _qrScan.value = scan
    }

    private fun connectedPeerWithKey(noiseKeyHex: String): String? =
        state.getConnectedPeersValue().firstOrNull { pid ->
            meshService.getPeerInfo(pid)?.noisePublicKey?.hexEncodedString().equals(noiseKeyHex, ignoreCase = true)
        }

    fun beginQRVerification(qr: VerificationService.VerificationQR): Boolean {
        val peerID = connectedPeerWithKey(qr.noiseKeyHex) ?: return false
        return beginQRVerification(peerID, qr)
    }

    private fun beginQRVerification(peerID: String, qr: VerificationService.VerificationQR): Boolean {
        val hasSession = meshService.getSessionState(peerID) is NoiseSession.NoiseSessionState.Established
        val action = try {
            verificationSession.beginVerification(
                peerId = peerID,
                qrNoiseKeyHex = qr.noiseKeyHex,
                qrSignKeyHex = qr.signKeyHex,
                hasEstablishedSession = hasSession,
                nowMs = nowMsU64()
            )
        } catch (_: Exception) {
            return false
        }

        when (action) {
            is BeginVerificationAction.SendChallenge -> {
                meshService.sendVerifyChallenge(peerID, action.noiseKeyHex, action.nonceA)
            }
            BeginVerificationAction.InitiateHandshake -> {
                meshService.initiateNoiseHandshake(peerID)
            }
            BeginVerificationAction.AlreadyPendingHandshake -> Unit
        }
        refreshUnsentPendingState()
        fingerprintFromNoiseHex(qr.noiseKeyHex)?.let { fp ->
            identityManager.cacheFingerprintNickname(fp, qr.nickname)
            identityManager.cacheNoiseFingerprint(qr.noiseKeyHex, fp)
            identityManager.cachePeerNoiseKey(peerID, qr.noiseKeyHex)
        }
        return true
    }

    fun sendPendingVerificationIfNeeded(peerID: String) {
        val challenge = verificationSession.onPeerAuthenticated(peerID, nowMsU64())
        if (challenge != null) {
            meshService.sendVerifyChallenge(peerID, challenge.noiseKeyHex, challenge.nonceA)
        }
        refreshUnsentPendingState()
    }

    fun didReceiveVerifyChallenge(peerID: String, payload: ByteArray) {
        scope.launch {
            val myNoiseHex = meshService.getStaticNoisePublicKey()?.hexEncodedString() ?: return@launch
            val fp = meshService.getPeerFingerprint(peerID)
            val peerIsAlreadyVerified = fp != null && _verifiedFingerprints.value.contains(fp)
            when (
                val outcome = verificationSession.onReceiveChallenge(
                    peerId = peerID,
                    payload = payload,
                    myNoiseKeyHex = myNoiseHex,
                    peerFingerprint = fp,
                    peerIsAlreadyVerified = peerIsAlreadyVerified,
                    nowMs = nowMsU64()
                )
            ) {
                ReceiveChallengeOutcome.Ignored -> return@launch
                is ReceiveChallengeOutcome.Respond -> {
                    if (outcome.notifyMutual) {
                        val name = resolvePeerDisplayNameForFingerprint(peerID)
                        val body = context.getString(R.string.verify_mutual_match_body, name)
                        addVerificationSystemMessage(peerID, context.getString(R.string.verify_mutual_system_message, name))
                        sendVerificationNotification(context.getString(R.string.verify_mutual_match_title), body, peerID)
                    }
                    meshService.sendVerifyResponse(peerID, outcome.noiseKeyHex, outcome.nonceA)
                }
            }
        }
    }

    fun didReceiveVerifyResponse(peerID: String, payload: ByteArray) {
        scope.launch {
            val activeFp = meshService.getPeerFingerprint(peerID)
            when (
                val outcome = verificationSession.onReceiveResponse(
                    peerId = peerID,
                    payload = payload,
                    activeSessionFingerprint = activeFp,
                    nowMs = nowMsU64()
                )
            ) {
                ReceiveResponseOutcome.Ignored,
                ReceiveResponseOutcome.RejectedSessionFingerprintMismatch -> {
                    refreshUnsentPendingState()
                    return@launch
                }
                is ReceiveResponseOutcome.Verified -> {
                    refreshUnsentPendingState()
                    val fp = outcome.fingerprint
                    identityManager.setVerifiedFingerprint(fp, true)
                    val current = _verifiedFingerprints.value.toMutableSet()
                    current.add(fp)
                    _verifiedFingerprints.value = current

                    val name = resolvePeerDisplayNameForFingerprint(peerID)
                    if (peerID == checkedPeerID) report(QrScan.Verified(name))
                    knownPeerName(peerID)?.let { identityManager.cacheFingerprintNickname(fp, it) }
                    val noiseKeyHex = try {
                        meshService.getPeerInfo(peerID)?.noisePublicKey?.hexEncodedString()
                    } catch (_: Exception) {
                        null
                    } ?: outcome.noiseKeyHex
                    identityManager.cachePeerNoiseKey(peerID, noiseKeyHex)
                    identityManager.cacheNoiseFingerprint(noiseKeyHex, fp)
                    addVerificationSystemMessage(peerID, context.getString(R.string.verify_success_system_message, name))
                    sendVerificationNotification(context.getString(R.string.verify_success_title), context.getString(R.string.verify_success_body, name), peerID)

                    if (outcome.notifyMutual) {
                        val body = context.getString(R.string.verify_mutual_match_body, name)
                        addVerificationSystemMessage(peerID, context.getString(R.string.verify_mutual_system_message, name))
                        sendVerificationNotification(context.getString(R.string.verify_mutual_match_title), body, peerID)
                    }
                }
            }
        }
    }

    fun getPeerFingerprintForDisplay(peerID: String): String? {
        val fromMap = state.getPeerFingerprintsValue()[peerID]
        if (fromMap != null) return fromMap
        return try {
            when {
                ContactIdentityResolver.isContactConversationId(peerID) -> {
                    ContactIdentityResolver.fingerprintFromContactConversationId(peerID)
                }
                contactIsNoiseKeyHex(peerID) -> {
                    identityManager.getCachedNoiseFingerprint(peerID)?.let { return it }
                    fingerprintFromNoiseHex(peerID)?.also { identityManager.cacheNoiseFingerprint(peerID, it) }
                }
                contactIsMeshPeerId(peerID) -> {
                    val meshFp = meshService.getPeerFingerprint(peerID)
                    if (meshFp != null) return meshFp
                    identityManager.getCachedPeerFingerprint(peerID)?.let { return it }
                    identityManager.getCachedNoiseKey(peerID)?.let { noiseHex ->
                        identityManager.getCachedNoiseFingerprint(noiseHex)?.let { return it }
                        return fingerprintFromNoiseHex(noiseHex)?.also { identityManager.cacheNoiseFingerprint(noiseHex, it) }
                    }
                    val favorite = try {
                        FavoritesPersistenceService.shared.getFavoriteStatus(peerID)
                    } catch (_: Exception) {
                        null
                    }
                    favorite?.peerNoisePublicKey?.let { fingerprintFromNoiseBytes(it) }
                }
                peerID.startsWith("nostr_") -> {
                    val pubHex = GeohashAliasRegistry.get(peerID)
                    val noiseKey = pubHex?.let {
                        FavoritesPersistenceService.shared.findNoiseKey(it)
                    }
                    noiseKey?.let {
                        val noiseHex = it.hexEncodedString()
                        identityManager.getCachedNoiseFingerprint(noiseHex) ?: fingerprintFromNoiseBytes(it)
                    }
                }
                peerID.startsWith("nostr:") -> {
                    val prefix = peerID.removePrefix("nostr:").trim().lowercase()
                    if (prefix.isEmpty()) return null
                    val pubHex = GeohashAliasRegistry
                        .snapshot()
                        .values
                        .asSequence()
                        .map { it.lowercase() }
                        .filter { it.startsWith(prefix) }
                        .distinct()
                        .singleOrNull()
                    val noiseKey = pubHex?.let(findNoiseKeyByNostrPubkey)
                    noiseKey?.let {
                        val noiseHex = it.hexEncodedString()
                        identityManager.getCachedNoiseFingerprint(noiseHex) ?: fingerprintFromNoiseBytes(it)
                    }
                }
                else -> {
                    val meshFp = meshService.getPeerFingerprint(peerID)
                    if (meshFp != null) return meshFp
                    identityManager.getCachedPeerFingerprint(peerID)?.let { return it }
                    identityManager.getCachedNoiseKey(peerID)?.let { noiseHex ->
                        identityManager.getCachedNoiseFingerprint(noiseHex)?.let { return it }
                        return fingerprintFromNoiseHex(noiseHex)?.also { identityManager.cacheNoiseFingerprint(noiseHex, it) }
                    }
                    val favorite = try {
                        FavoritesPersistenceService.shared.getFavoriteStatus(peerID)
                    } catch (_: Exception) {
                        null
                    }
                    favorite?.peerNoisePublicKey?.let { fingerprintFromNoiseBytes(it) }
                }
            }
        } catch (_: Exception) {
            null
        }
    }

    /** The name to show for [peerID] anywhere in the app: never an internal ID. */
    fun resolvePeerDisplayNameForFingerprint(peerID: String): String =
        knownPeerName(peerID) ?: unknownPersonLabel(context)

    /**
     * Keeps the [nickname] a group knows its member by, so that they have a name in a chat of their
     * own too. Any name we already have for them wins.
     */
    fun rememberNameOf(fingerprint: String, nickname: String) {
        val conversationID = ContactIdentityResolver.contactConversationIdForFingerprint(fingerprint) ?: return
        if (nickname.isNotBlank() && knownPeerName(conversationID) == null) {
            identityManager.cacheFingerprintNickname(fingerprint, nickname)
        }
    }

    /**
     * Every source of a person's name in one order: what they announce now, what we saved about
     * them, and last the name on the messages they sent. Null when nobody told us one.
     */
    internal fun knownPeerName(peerID: String): String? {
        fun String?.usable(): String? =
            this?.takeIf { it.isNotBlank() && !it.equals("Unknown", ignoreCase = true) }

        fun <T> attempt(block: () -> T?): T? = try { block() } catch (_: Exception) { null }

        state.peerNicknames.value[peerID].usable()?.let { return it }
        attempt { meshService.getPeerInfo(peerID)?.nickname }.usable()?.let { return it }

        val contact = attempt { ContactDirectory.resolve(peerID) }
        contact?.meshPeerID?.let { state.peerNicknames.value[it] }.usable()?.let { return it }
        contact?.displayName.usable()?.let { return it }

        val fingerprint = getPeerFingerprintForDisplay(peerID)
            ?: ContactIdentityResolver.fingerprintFromContactConversationId(peerID)
        fingerprint?.let { fp ->
            identityManager.getCachedFingerprintNickname(fp).usable()
                // Older versions saved the start of the fingerprint when no name was known.
                ?.takeUnless { it.length == 8 && fp.startsWith(it, ignoreCase = true) }
                ?.let { return it }
        }

        attempt {
            ContactIdentityResolver.bytesFromHex(peerID)
                ?.takeIf { ContactIdentityResolver.isNoiseKeyHex(peerID) }
                ?.let(FavoritesPersistenceService.shared::getFavoriteStatus)
                ?: FavoritesPersistenceService.shared.getFavoriteStatus(peerID)
        }?.peerNickname.usable()?.let { return it }

        val conversationIDs = setOfNotNull(peerID, contact?.conversationID)
        conversationIDs.firstNotNullOfOrNull {
            AppStateStore.privateConversationDisplayNames.value[it].usable()
        }?.let { return it }
        val me = attempt { meshService.myPeerID }.orEmpty()
        return conversationIDs.firstNotNullOfOrNull { id ->
            state.privateChats.value[id].orEmpty().lastOrNull {
                !it.isAppNotice && !it.isFromSelf(me)
            }?.sender.usable()
        }
    }

    fun getMyFingerprint(): String {
        return meshService.getIdentityFingerprint()
    }

    fun verifyFingerprintValue(fingerprint: String) {
        if (fingerprint.isBlank()) return
        identityManager.setVerifiedFingerprint(fingerprint, true)
        val current = _verifiedFingerprints.value.toMutableSet()
        current.add(fingerprint)
        _verifiedFingerprints.value = current
    }

    fun unverifyFingerprintValue(fingerprint: String) {
        if (fingerprint.isBlank()) return
        identityManager.setVerifiedFingerprint(fingerprint, false)
        val current = _verifiedFingerprints.value.toMutableSet()
        current.remove(fingerprint)
        _verifiedFingerprints.value = current
    }

    private fun addVerificationSystemMessage(peerID: String, text: String) {
        val msg = BitchatMessage.appNotice(
            content = text,
            isPrivate = true,
            senderPeerID = peerID
        )
        messageManager.addPrivateMessageNoUnread(peerID, msg)
    }

    private fun sendVerificationNotification(title: String, body: String, peerID: String) {
        notificationManager.showVerificationNotification(title, body, peerID)
    }

    private fun fingerprintFromNoiseHex(noiseHex: String): String? {
        val bytes = noiseHex.dataFromHexString() ?: return null
        return fingerprintFromNoiseBytes(bytes)
    }

    fun fingerprintFromNoiseBytes(bytes: ByteArray): String =
        publicKeyFingerprintHex(bytes)
}
