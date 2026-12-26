package com.bitchat.android.mesh

import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothGatt
import android.bluetooth.BluetoothGattCharacteristic
import android.bluetooth.BluetoothGattServer
import android.os.DeadObjectException
import com.bitchat.android.mesh.BluetoothConnectionTracker.ConnectionRole
import com.bitchat.android.mesh.BluetoothConnectionTracker.DeviceConnection
import com.bitchat.android.model.RoutedPacket
import com.bitchat.android.protocol.BitchatPacket
import com.bitchat.android.protocol.MessageType
import com.bitchat.android.protocol.SpecialRecipients
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.mockito.kotlin.any
import org.mockito.kotlin.eq
import org.mockito.kotlin.mock
import org.mockito.kotlin.whenever
import java.util.concurrent.atomic.AtomicInteger

@OptIn(ExperimentalCoroutinesApi::class)
class BluetoothPacketBroadcasterLinkGenerationTest {

    @Suppress("DEPRECATION")
    @Test
    fun `link replacement at same address stops obsolete retries while replacement link drains`() {
        val dispatcher = StandardTestDispatcher()
        val scope = TestScope(dispatcher)
        val tracker = BluetoothConnectionTracker(scope, mock())
        val broadcaster = BluetoothPacketBroadcaster(
            connectionScope = scope,
            connectionTracker = tracker,
            fragmentManager = null,
            myPeerID = LOCAL_PEER_ID
        )

        val address = "AA:BB:CC:DD:EE:01"
        val device = mockDevice(address)

        val oldChar = mock<BluetoothGattCharacteristic>()
        val oldGatt = mock<BluetoothGatt>()
        val oldWriteAttempts = AtomicInteger(0)
        whenever(oldGatt.writeCharacteristic(any())).thenAnswer {
            oldWriteAttempts.incrementAndGet()
            false // Reject initial write so broadcaster schedules a retry
        }

        val newChar = mock<BluetoothGattCharacteristic>()
        val newGatt = mock<BluetoothGatt>()
        val newWriteAttempts = AtomicInteger(0)
        whenever(newGatt.writeCharacteristic(any())).thenAnswer {
            newWriteAttempts.incrementAndGet()
            true
        }

        try {
            tracker.addDeviceConnection(
                address,
                DeviceConnection(
                    device = device,
                    gatt = oldGatt,
                    characteristic = oldChar,
                    role = ConnectionRole.CLIENT,
                    linkID = "link-gen-1"
                )
            )

            val packet = testMessagePacket()
            assertTrue(
                broadcaster.sendPacketToLink(
                    routed = RoutedPacket(packet),
                    deviceAddress = address,
                    linkID = "link-gen-1",
                    gattServer = null,
                    characteristic = null
                )
            )
            assertEquals(1, oldWriteAttempts.get())

            tracker.addDeviceConnection(
                address,
                DeviceConnection(
                    device = device,
                    gatt = newGatt,
                    characteristic = newChar,
                    role = ConnectionRole.CLIENT,
                    linkID = "link-gen-2"
                )
            )

            scope.advanceTimeBy(1_000L)
            scope.runCurrent()
            assertEquals(1, oldWriteAttempts.get())

            assertTrue(
                broadcaster.sendPacketToLink(
                    routed = RoutedPacket(packet),
                    deviceAddress = address,
                    linkID = "link-gen-2",
                    gattServer = null,
                    characteristic = null
                )
            )
            assertEquals(1, newWriteAttempts.get())
        } finally {
            broadcaster.shutdown()
            tracker.stop()
        }
    }

    @Suppress("DEPRECATION")
    @Test
    fun `server notification retries survive simultaneous client connect and disconnect at the same address`() {
        val dispatcher = StandardTestDispatcher()
        val scope = TestScope(dispatcher)
        val tracker = BluetoothConnectionTracker(scope, mock())
        val broadcaster = BluetoothPacketBroadcaster(
            connectionScope = scope,
            connectionTracker = tracker,
            fragmentManager = null,
            myPeerID = LOCAL_PEER_ID
        )

        val address = "AA:BB:CC:DD:EE:02"
        val peerID = REMOTE_PEER_ID
        val device = mockDevice(address)

        val serverChar = mock<BluetoothGattCharacteristic>()
        val serverGatt = mock<BluetoothGattServer>()
        val notifyAttempts = AtomicInteger(0)
        whenever(serverGatt.notifyCharacteristicChanged(eq(device), eq(serverChar), eq(false))).thenAnswer {
            notifyAttempts.incrementAndGet() > 1
        }

        try {
            tracker.addDeviceConnection(
                address,
                DeviceConnection(device = device, role = ConnectionRole.SERVER, linkID = "server-gen-1")
            )
            assertTrue(tracker.setServerSubscribedIfCurrent(address, "server-gen-1", subscribed = true))
            assertTrue(tracker.observePeerIfCurrent(address, "server-gen-1", peerID))

            val packet = testMessagePacket()
            assertTrue(
                broadcaster.sendPacketToLink(
                    routed = RoutedPacket(packet),
                    deviceAddress = address,
                    linkID = "server-gen-1",
                    gattServer = serverGatt,
                    characteristic = serverChar
                )
            )
            assertEquals(1, notifyAttempts.get())

            // Coexisting client link connects then disconnects before the retry fires.
            tracker.addDeviceConnection(
                address,
                DeviceConnection(device = device, gatt = mock(), role = ConnectionRole.CLIENT, linkID = "client-gen-1")
            )
            assertEquals("client-gen-1", tracker.removeDeviceConnectionIfCurrent(address, "client-gen-1")?.linkID)

            scope.advanceTimeBy(100L)
            scope.runCurrent()
            assertEquals(2, notifyAttempts.get())

            assertTrue(
                broadcaster.sendPacketToPeer(
                    routed = RoutedPacket(packet),
                    targetPeerID = peerID,
                    gattServer = serverGatt,
                    characteristic = serverChar
                )
            )
        } finally {
            broadcaster.shutdown()
            tracker.stop()
        }
    }

    @Suppress("DEPRECATION")
    @Test
    fun `DeadObjectException drops dead link, notifies callback, and falls back to live sibling client link`() {
        val dispatcher = StandardTestDispatcher()
        val scope = TestScope(dispatcher)
        val tracker = BluetoothConnectionTracker(scope, mock())
        val deadLinks = mutableListOf<Pair<String, String>>()
        val broadcaster = BluetoothPacketBroadcaster(
            connectionScope = scope,
            connectionTracker = tracker,
            fragmentManager = null,
            myPeerID = LOCAL_PEER_ID,
            onDeadLink = { addr, linkID -> deadLinks += addr to linkID }
        )

        val address = "AA:BB:CC:DD:EE:03"
        val device = mockDevice(address)
        val deadServerChar = mock<BluetoothGattCharacteristic>()
        val deadServer = mock<BluetoothGattServer>()
        val serverAttempts = AtomicInteger(0)
        whenever(deadServer.notifyCharacteristicChanged(eq(device), eq(deadServerChar), eq(false))).thenAnswer {
            serverAttempts.incrementAndGet()
            // Also exercises wrapped DeadObjectException (e.g. DeadSystemRuntimeException).
            throw RuntimeException("binder died", DeadObjectException("Bluetooth binder died"))
        }

        val liveClientChar = mock<BluetoothGattCharacteristic>()
        val liveClientGatt = mock<BluetoothGatt>()
        val clientAttempts = AtomicInteger(0)
        whenever(liveClientGatt.writeCharacteristic(any())).thenAnswer {
            clientAttempts.incrementAndGet()
            true
        }

        try {
            tracker.addDeviceConnection(
                address,
                DeviceConnection(device = device, role = ConnectionRole.SERVER, linkID = "dead-server-1", isSubscribed = true)
            )
            tracker.observePeerIfCurrent(address, "dead-server-1", REMOTE_PEER_ID)

            tracker.addDeviceConnection(
                address,
                DeviceConnection(
                    device = device,
                    gatt = liveClientGatt,
                    characteristic = liveClientChar,
                    role = ConnectionRole.CLIENT,
                    linkID = "live-client-1"
                )
            )
            tracker.observePeerIfCurrent(address, "live-client-1", REMOTE_PEER_ID)

            // sendPacketToPeer tries dead server first, gets fatal false, invokes onDeadLink,
            // and seamlessly falls back to the live client link.
            assertTrue(
                broadcaster.sendPacketToPeer(
                    routed = RoutedPacket(testMessagePacket()),
                    targetPeerID = REMOTE_PEER_ID,
                    gattServer = deadServer,
                    characteristic = deadServerChar
                )
            )
            assertEquals(1, serverAttempts.get())
            assertEquals(1, clientAttempts.get())
            assertEquals(listOf(address to "dead-server-1"), deadLinks)

            // No infinite retry loop on the dead server queue.
            scope.advanceTimeBy(5_000L)
            scope.runCurrent()
            assertEquals(1, serverAttempts.get())
        } finally {
            broadcaster.shutdown()
            tracker.stop()
        }
    }

    @Suppress("DEPRECATION")
    @Test
    fun `broadcast deduplicates data packets on dual-role address but warms both roles with ANNOUNCE`() = runBlocking {
        val dispatcher = StandardTestDispatcher()
        val scope = TestScope(dispatcher)
        val tracker = BluetoothConnectionTracker(scope, mock())
        val broadcaster = BluetoothPacketBroadcaster(
            connectionScope = scope,
            connectionTracker = tracker,
            fragmentManager = null,
            myPeerID = LOCAL_PEER_ID
        )

        val address = "AA:BB:CC:DD:EE:05"
        val device = mockDevice(address)
        val serverChar = mock<BluetoothGattCharacteristic>()
        val serverGatt = mock<BluetoothGattServer>()
        val serverSends = AtomicInteger(0)
        whenever(serverGatt.notifyCharacteristicChanged(eq(device), eq(serverChar), eq(false))).thenAnswer {
            serverSends.incrementAndGet()
            true
        }

        val clientChar = mock<BluetoothGattCharacteristic>()
        val clientGatt = mock<BluetoothGatt>()
        val clientSends = AtomicInteger(0)
        whenever(clientGatt.writeCharacteristic(any())).thenAnswer {
            clientSends.incrementAndGet()
            true
        }

        try {
            tracker.addDeviceConnection(
                address,
                DeviceConnection(device = device, role = ConnectionRole.SERVER, linkID = "server-1", isSubscribed = true)
            )
            tracker.addDeviceConnection(
                address,
                DeviceConnection(
                    device = device,
                    gatt = clientGatt,
                    characteristic = clientChar,
                    role = ConnectionRole.CLIENT,
                    linkID = "client-1"
                )
            )

            // Regular broadcast message must only transmit once to the dual-role address.
            val msgAccepted = broadcaster.broadcastControlPacketAndAwaitAcceptance(
                routed = RoutedPacket(testMessagePacket(recipientID = SpecialRecipients.BROADCAST)),
                gattServer = serverGatt,
                characteristic = serverChar
            )
            assertTrue(msgAccepted)
            assertEquals(1, serverSends.get())
            assertEquals(0, clientSends.get())

            // Complete the server notification before sending ANNOUNCE.
            broadcaster.onGattServerNotificationComplete(address, "server-1", BluetoothGatt.GATT_SUCCESS)

            // ANNOUNCE broadcasts to both roles so both links warm observedPeerID on the remote peer.
            val announcePacket = BitchatPacket(
                version = 1u,
                type = MessageType.ANNOUNCE.value,
                senderID = MeshPacketUtils.hexStringToByteArray(LOCAL_PEER_ID),
                recipientID = SpecialRecipients.BROADCAST,
                timestamp = 1_700_000_000_000uL,
                payload = byteArrayOf(1, 2, 3),
                ttl = 7u
            )
            val announceAccepted = broadcaster.broadcastControlPacketAndAwaitAcceptance(
                routed = RoutedPacket(announcePacket),
                gattServer = serverGatt,
                characteristic = serverChar
            )
            assertTrue(announceAccepted)
            assertEquals(2, serverSends.get())
            assertEquals(1, clientSends.get())
        } finally {
            broadcaster.shutdown()
            tracker.stop()
        }
    }

    @Suppress("DEPRECATION")
    @Test
    fun `unsubscribing server link stops queued notifications from continuing after completion`() {
        val dispatcher = StandardTestDispatcher()
        val scope = TestScope(dispatcher)
        val tracker = BluetoothConnectionTracker(scope, mock())
        val broadcaster = BluetoothPacketBroadcaster(
            connectionScope = scope,
            connectionTracker = tracker,
            fragmentManager = null,
            myPeerID = LOCAL_PEER_ID
        )

        val address = "AA:BB:CC:DD:EE:06"
        val device = mockDevice(address)
        val serverChar = mock<BluetoothGattCharacteristic>()
        val serverGatt = mock<BluetoothGattServer>()
        val notifyAttempts = AtomicInteger(0)
        whenever(serverGatt.notifyCharacteristicChanged(eq(device), eq(serverChar), eq(false))).thenAnswer {
            notifyAttempts.incrementAndGet()
            true
        }

        try {
            tracker.addDeviceConnection(
                address,
                DeviceConnection(device = device, role = ConnectionRole.SERVER, linkID = "server-1", isSubscribed = true)
            )
            val pkt = testMessagePacket()
            assertTrue(broadcaster.sendPacketToLink(RoutedPacket(pkt), address, "server-1", serverGatt, serverChar))
            assertTrue(broadcaster.sendPacketToLink(RoutedPacket(pkt), address, "server-1", serverGatt, serverChar))
            assertEquals(1, notifyAttempts.get())

            // Remote central unsubscribes while the second packet is queued.
            assertTrue(tracker.setServerSubscribedIfCurrent(address, "server-1", subscribed = false))
            broadcaster.onServerLinkUnsubscribed(address, "server-1")

            // Completion of the first packet must NOT start the queued second notification.
            broadcaster.onGattServerNotificationComplete(address, "server-1", BluetoothGatt.GATT_SUCCESS)
            assertEquals(1, notifyAttempts.get())
        } finally {
            broadcaster.shutdown()
            tracker.stop()
        }
    }

    @Test
    fun `sendPacketToPeer rejects unready client connection without characteristic`() {
        val dispatcher = StandardTestDispatcher()
        val scope = TestScope(dispatcher)
        val tracker = BluetoothConnectionTracker(scope, mock())
        val broadcaster = BluetoothPacketBroadcaster(
            connectionScope = scope,
            connectionTracker = tracker,
            fragmentManager = null,
            myPeerID = LOCAL_PEER_ID
        )

        val address = "AA:BB:CC:DD:EE:04"
        val device = mockDevice(address)

        try {
            tracker.addDeviceConnection(
                address,
                DeviceConnection(
                    device = device,
                    gatt = mock(),
                    characteristic = null,
                    role = ConnectionRole.CLIENT,
                    linkID = "unready-client"
                )
            )
            assertTrue(tracker.observePeerIfCurrent(address, "unready-client", REMOTE_PEER_ID))

            assertFalse(
                broadcaster.sendPacketToPeer(
                    routed = RoutedPacket(testMessagePacket()),
                    targetPeerID = REMOTE_PEER_ID,
                    gattServer = null,
                    characteristic = null
                )
            )
        } finally {
            broadcaster.shutdown()
            tracker.stop()
        }
    }

    @Suppress("DEPRECATION")
    @Test
    fun `per-link MTU fragmentation splits 512B padded Noise frame on MTU-512 link and reassembles`() {
        val dispatcher = StandardTestDispatcher()
        val scope = TestScope(dispatcher)
        val tracker = BluetoothConnectionTracker(scope, mock())
        val senderFragments = FragmentManager()
        val receiverFragments = FragmentManager()
        val broadcaster = BluetoothPacketBroadcaster(
            connectionScope = scope,
            connectionTracker = tracker,
            fragmentManager = senderFragments,
            myPeerID = LOCAL_PEER_ID
        )

        val address = "AA:BB:CC:DD:EE:06"
        val device = mockDevice(address)
        var latestValue: ByteArray? = null
        val clientChar = mock<BluetoothGattCharacteristic>()
        whenever(clientChar.setValue(any<ByteArray>())).thenAnswer {
            latestValue = (it.arguments[0] as ByteArray).copyOf()
            true
        }
        val sentFrames = mutableListOf<ByteArray>()
        val clientGatt = mock<BluetoothGatt>()
        whenever(clientGatt.writeCharacteristic(any())).thenAnswer {
            sentFrames += requireNotNull(latestValue)
            true
        }

        try {
            tracker.addDeviceConnection(
                address,
                DeviceConnection(
                    device = device,
                    gatt = clientGatt,
                    characteristic = clientChar,
                    role = ConnectionRole.CLIENT,
                    linkID = "mtu-512-client",
                    mtu = 512 // maxAttPayloadBytes = 509
                )
            )
            assertTrue(tracker.observePeerIfCurrent(address, "mtu-512-client", REMOTE_PEER_ID))

            // 240-byte payload + 30-byte header -> 270B raw -> 512B PKCS#7 padded (> 509B limit).
            val noisePacket = BitchatPacket(
                version = 1u,
                type = MessageType.NOISE_ENCRYPTED.value,
                senderID = MeshPacketUtils.hexStringToByteArray(LOCAL_PEER_ID),
                recipientID = MeshPacketUtils.hexStringToByteArray(REMOTE_PEER_ID),
                timestamp = 1_700_000_000_000uL,
                payload = ByteArray(240) { (it * 7).toByte() },
                ttl = 7u
            )
            assertEquals(512, noisePacket.toBinaryData(padding = true)!!.size)

            assertTrue(
                broadcaster.sendPacketToPeer(
                    routed = RoutedPacket(noisePacket),
                    targetPeerID = REMOTE_PEER_ID,
                    gattServer = null,
                    characteristic = null
                )
            )

            // Drain all queued fragments via write-complete callbacks.
            var safety = 0
            while (safety < 16) {
                val before = sentFrames.size
                broadcaster.onGattClientWriteComplete(address, "mtu-512-client", BluetoothGatt.GATT_SUCCESS)
                if (sentFrames.size == before) break
                safety++
            }

            assertEquals("512B padded frame on 509B ATT limit should split into 2 fragments", 2, sentFrames.size)
            assertTrue("Every fragment must fit in 509B ATT limit", sentFrames.all { it.size <= 509 })

            var reassembled: BitchatPacket? = null
            for (raw in sentFrames) {
                val outer = BitchatPacket.fromBinaryData(raw)!!
                assertEquals(MessageType.FRAGMENT.value, outer.type)
                reassembled = receiverFragments.handleFragment(outer) ?: reassembled
            }
            assertEquals(MessageType.NOISE_ENCRYPTED.value, reassembled?.type)
            assertTrue(noisePacket.payload.contentEquals(reassembled!!.payload))
        } finally {
            broadcaster.shutdown()
            senderFragments.shutdown()
            receiverFragments.shutdown()
            tracker.stop()
        }
    }

    @Suppress("DEPRECATION")
    @Test
    fun `per-link MTU fragmentation splits 256B padded voice frame on MTU-185 link and keeps 512B unfragmented on MTU-517`() {
        val dispatcher = StandardTestDispatcher()
        val scope = TestScope(dispatcher)
        val tracker = BluetoothConnectionTracker(scope, mock())
        val senderFragments = FragmentManager()
        val receiverFragments = FragmentManager()
        val broadcaster = BluetoothPacketBroadcaster(
            connectionScope = scope,
            connectionTracker = tracker,
            fragmentManager = senderFragments,
            myPeerID = LOCAL_PEER_ID
        )

        val lowMtuAddr = "AA:BB:CC:DD:EE:07"
        val highMtuAddr = "AA:BB:CC:DD:EE:08"
        val lowDevice = mockDevice(lowMtuAddr)
        val highDevice = mockDevice(highMtuAddr)

        var lowVal: ByteArray? = null
        val lowChar = mock<BluetoothGattCharacteristic>()
        whenever(lowChar.setValue(any<ByteArray>())).thenAnswer {
            lowVal = (it.arguments[0] as ByteArray).copyOf()
            true
        }
        val lowFrames = mutableListOf<ByteArray>()
        val lowGatt = mock<BluetoothGatt>()
        whenever(lowGatt.writeCharacteristic(any())).thenAnswer {
            lowFrames += requireNotNull(lowVal)
            true
        }

        var highVal: ByteArray? = null
        val highChar = mock<BluetoothGattCharacteristic>()
        whenever(highChar.setValue(any<ByteArray>())).thenAnswer {
            highVal = (it.arguments[0] as ByteArray).copyOf()
            true
        }
        val highFrames = mutableListOf<ByteArray>()
        val highGatt = mock<BluetoothGatt>()
        whenever(highGatt.writeCharacteristic(any())).thenAnswer {
            highFrames += requireNotNull(highVal)
            true
        }

        try {
            tracker.addDeviceConnection(
                lowMtuAddr,
                DeviceConnection(
                    device = lowDevice,
                    gatt = lowGatt,
                    characteristic = lowChar,
                    role = ConnectionRole.CLIENT,
                    linkID = "mtu-185",
                    mtu = 185 // maxAttPayloadBytes = 182
                )
            )
            tracker.addDeviceConnection(
                highMtuAddr,
                DeviceConnection(
                    device = highDevice,
                    gatt = highGatt,
                    characteristic = highChar,
                    role = ConnectionRole.CLIENT,
                    linkID = "mtu-517",
                    mtu = 517 // maxAttPayloadBytes = 512
                )
            )

            // 1) 140-byte encrypted voice frame -> 170B raw (<= 182B), 256B padded (> 182B):
            //    exercises synchronous per-link MTU fragmentation in framesForLink.
            val voice256 = BitchatPacket(
                version = 1u,
                type = MessageType.NOISE_ENCRYPTED.value,
                senderID = MeshPacketUtils.hexStringToByteArray(LOCAL_PEER_ID),
                recipientID = MeshPacketUtils.hexStringToByteArray(REMOTE_PEER_ID),
                timestamp = 1_700_000_000_001uL,
                payload = ByteArray(140) { (it + 3).toByte() },
                ttl = 7u
            )
            assertEquals(256, voice256.toBinaryData(padding = true)!!.size)

            assertTrue(
                broadcaster.sendPacketToLink(RoutedPacket(voice256), lowMtuAddr, "mtu-185", null, null)
            )
            var guard = 0
            while (guard < 16) {
                val before = lowFrames.size
                broadcaster.onGattClientWriteComplete(lowMtuAddr, "mtu-185", BluetoothGatt.GATT_SUCCESS)
                if (lowFrames.size == before) break
                guard++
            }
            assertEquals(2, lowFrames.size)
            assertTrue("Every fragment must fit in 182B ATT limit", lowFrames.all { it.size <= 182 })
            var reassembled: BitchatPacket? = null
            for (raw in lowFrames) {
                reassembled = receiverFragments.handleFragment(BitchatPacket.fromBinaryData(raw)!!) ?: reassembled
            }
            assertTrue(voice256.payload.contentEquals(reassembled!!.payload))

            // 2) 180-byte encrypted voice frame -> 210B raw (> 182B):
            //    exercises FragmentingPacketSender MTU-bounded async fragmentation.
            lowFrames.clear()
            val voice210Raw = voice256.copy(
                timestamp = 1_700_000_000_002uL,
                payload = ByteArray(180) { (it + 9).toByte() }
            )
            assertTrue(
                broadcaster.sendPacketToLink(RoutedPacket(voice210Raw), lowMtuAddr, "mtu-185", null, null)
            )
            scope.advanceTimeBy(100L)
            scope.runCurrent()
            guard = 0
            while (guard < 16) {
                val before = lowFrames.size
                broadcaster.onGattClientWriteComplete(lowMtuAddr, "mtu-185", BluetoothGatt.GATT_SUCCESS)
                scope.advanceTimeBy(50L)
                scope.runCurrent()
                if (lowFrames.size == before) break
                guard++
            }
            assertEquals(2, lowFrames.size)
            assertTrue("Every async fragment must fit in 182B ATT limit", lowFrames.all { it.size <= 182 })
            var reassembledAsync: BitchatPacket? = null
            for (raw in lowFrames) {
                reassembledAsync = receiverFragments.handleFragment(BitchatPacket.fromBinaryData(raw)!!) ?: reassembledAsync
            }
            assertTrue(voice210Raw.payload.contentEquals(reassembledAsync!!.payload))

            // 3) 512B padded Noise frame on MTU-517 (512B ATT limit) sends directly in 1 write.
            val noise512 = voice256.copy(payload = ByteArray(260) { (it * 5).toByte() })
            assertEquals(512, noise512.toBinaryData(padding = true)!!.size)
            assertTrue(
                broadcaster.sendPacketToLink(RoutedPacket(noise512), highMtuAddr, "mtu-517", null, null)
            )
            assertEquals(1, highFrames.size)
            assertEquals(512, highFrames.single().size)
        } finally {
            broadcaster.shutdown()
            senderFragments.shutdown()
            receiverFragments.shutdown()
            tracker.stop()
        }
    }

    private fun testMessagePacket(recipientID: ByteArray? = null) = BitchatPacket(
        version = 1u,
        type = MessageType.MESSAGE.value,
        senderID = MeshPacketUtils.hexStringToByteArray(LOCAL_PEER_ID),
        recipientID = recipientID,
        timestamp = 1_700_000_000_000uL,
        payload = "hello".toByteArray(),
        ttl = 5u
    )

    private fun mockDevice(address: String): BluetoothDevice {
        val device = mock<BluetoothDevice>()
        whenever(device.address).thenReturn(address)
        return device
    }

    private companion object {
        const val LOCAL_PEER_ID = "0102030405060708"
        const val REMOTE_PEER_ID = "0011223344556677"
    }
}
