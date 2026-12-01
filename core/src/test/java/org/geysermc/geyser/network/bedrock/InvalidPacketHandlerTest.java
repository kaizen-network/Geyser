/*
 * Copyright (c) 2026 GeyserMC. http://geysermc.org
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
 * THE SOFTWARE.
 *
 * @author GeyserMC
 * @link https://github.com/GeyserMC/Geyser
 */

package org.geysermc.geyser.network.bedrock;

import io.netty.buffer.ByteBuf;
import io.netty.buffer.Unpooled;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.embedded.EmbeddedChannel;
import io.netty.handler.codec.MessageToMessageCodec;
import io.netty.handler.codec.MessageToMessageEncoder;
import org.cloudburstmc.protocol.bedrock.netty.BedrockBatchWrapper;
import org.cloudburstmc.protocol.bedrock.netty.BedrockPacketWrapper;
import org.cloudburstmc.protocol.bedrock.netty.codec.encryption.BedrockEncryptionEncoder;
import org.cloudburstmc.protocol.bedrock.packet.BedrockPacket;
import org.cloudburstmc.protocol.bedrock.packet.SetTimePacket;
import org.cloudburstmc.protocol.bedrock.packet.TextPacket;
import org.cloudburstmc.protocol.bedrock.util.EncryptionUtils;
import org.geysermc.geyser.GeyserImpl;
import org.geysermc.geyser.GeyserLogger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.MockedStatic;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.contains;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Without a session, a kick shows as the channel being closed.
 */
class InvalidPacketHandlerTest {
    private MockedStatic<GeyserImpl> geyserInstance;
    private GeyserLogger logger;

    @BeforeEach
    void mockGeyser() {
        GeyserImpl geyser = mock(GeyserImpl.class);
        logger = mock(GeyserLogger.class);
        when(geyser.getLogger()).thenReturn(logger);
        geyserInstance = mockStatic(GeyserImpl.class);
        geyserInstance.when(GeyserImpl::getInstance).thenReturn(geyser);
    }

    @AfterEach
    void closeMocks() {
        geyserInstance.close();
    }

    @Test
    void packetAnEncoderBeforeEncryptionGivesNothingForIsDroppedWithoutKicking() throws Exception {
        EmbeddedChannel channel = new EmbeddedChannel();
        channel.pipeline()
            .addLast(BedrockEncryptionEncoder.NAME, encryption())
            // Like an extension codec after BedrockPacketCodec that cancels a packet by giving no output
            .addLast("test-encoder", new MessageToMessageCodec<ByteBuf, BedrockPacketWrapper>() {
                @Override
                protected void encode(ChannelHandlerContext ctx, BedrockPacketWrapper msg, List<Object> out) {
                    if (!(msg.getPacket() instanceof TextPacket)) {
                        out.add(msg.retain());
                    }
                }

                @Override
                protected void decode(ChannelHandlerContext ctx, ByteBuf msg, List<Object> out) {
                }
            })
            .addLast(InvalidPacketHandler.NAME, new InvalidPacketHandler());

        // A void promise, as BedrockPeer flushes its queue with
        channel.write(packet(new TextPacket()), channel.voidPromise());
        channel.write(packet(new SetTimePacket()), channel.voidPromise());
        channel.flush();

        assertTrue(channel.isOpen());
        verify(logger).warning(contains("Encoder: test-encoder, message: BedrockPacketWrapper, packet: TextPacket"));
        BedrockPacketWrapper sent = channel.readOutbound();
        assertInstanceOf(SetTimePacket.class, sent.getPacket());
        sent.release();
        assertNull(channel.readOutbound());
        channel.finishAndReleaseAll();
    }

    @Test
    void otherEncoderFailuresStillKick() {
        EmbeddedChannel channel = new EmbeddedChannel();
        channel.pipeline()
            .addLast("test-encoder", new MessageToMessageEncoder<BedrockPacketWrapper>() {
                @Override
                protected void encode(ChannelHandlerContext ctx, BedrockPacketWrapper msg, List<Object> out) {
                    throw new IllegalStateException("broken");
                }
            })
            .addLast(InvalidPacketHandler.NAME, new InvalidPacketHandler());

        channel.write(packet(new TextPacket()), channel.voidPromise());

        assertFalse(channel.isOpen());
        channel.finishAndReleaseAll();
    }

    @Test
    void emptyOutputBehindEncryptionStillKicks() throws Exception {
        // Encryption already counted this batch, so dropping it would desync the client
        EmbeddedChannel channel = new EmbeddedChannel();
        channel.pipeline()
            .addLast("test-encoder", new MessageToMessageEncoder<BedrockBatchWrapper>() {
                @Override
                protected void encode(ChannelHandlerContext ctx, BedrockBatchWrapper msg, List<Object> out) {
                }
            })
            .addLast(BedrockEncryptionEncoder.NAME, encryption())
            .addLast(InvalidPacketHandler.NAME, new InvalidPacketHandler());

        channel.write(BedrockBatchWrapper.newInstance(Unpooled.buffer().writeByte(1), null), channel.voidPromise());

        assertFalse(channel.isOpen());
        channel.finishAndReleaseAll();
    }

    private static BedrockEncryptionEncoder encryption() throws Exception {
        SecretKey key = new SecretKeySpec(new byte[32], "AES");
        return new BedrockEncryptionEncoder(key, EncryptionUtils.createCipher(true, true, key));
    }

    private static BedrockPacketWrapper packet(BedrockPacket packet) {
        return BedrockPacketWrapper.create(0, 0, 0, packet, null);
    }
}
