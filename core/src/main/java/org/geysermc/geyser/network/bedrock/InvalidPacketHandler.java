/*
 * Copyright (c) 2019-2026 GeyserMC. http://geysermc.org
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

import io.netty.channel.ChannelDuplexHandler;
import io.netty.channel.ChannelHandler;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelPromise;
import io.netty.handler.codec.EncoderException;
import io.netty.handler.codec.MessageToMessageCodec;
import io.netty.handler.codec.MessageToMessageEncoder;
import lombok.Setter;
import org.checkerframework.checker.nullness.qual.Nullable;
import org.cloudburstmc.protocol.bedrock.netty.BedrockBatchWrapper;
import org.cloudburstmc.protocol.bedrock.netty.BedrockPacketWrapper;
import org.cloudburstmc.protocol.bedrock.netty.codec.encryption.BedrockEncryptionEncoder;
import org.geysermc.geyser.GeyserImpl;
import org.geysermc.geyser.GeyserLogger;
import org.geysermc.geyser.session.GeyserSession;

import java.io.IOException;
import java.util.Arrays;
import java.util.List;
import java.util.stream.Stream;

/**
 * Kicks the client on the first exception of its connection. Added to every connection, as an exception can come
 * before the first packet has created the session.
 * <p>
 * As the outbound handler nearest the tail it also sees every packet written, so a packet that an outbound encoder
 * turned into nothing is dropped instead of kicking the client (GeyserMC/Geyser#6893).
 */
public class InvalidPacketHandler extends ChannelDuplexHandler {
    public static final String NAME = "rak-error-handler";
    private static final String EMPTY_ENCODER_OUTPUT = " must produce at least one message.";
    private static final int LOGGED_DROPS = 5;

    @Setter
    private @Nullable GeyserSession session;
    private boolean handled;
    // A write on a void promise fails through exceptionCaught before it returns, so this is set exactly then
    private @Nullable Object writing;
    // The packet, or a batch's packet types, kept as the encoder that gives nothing releases the message first
    private @Nullable Object writingPackets;
    private int droppedWrites;

    @Override
    public void write(ChannelHandlerContext ctx, Object msg, ChannelPromise promise) throws Exception {
        Object previous = writing;
        Object previousPackets = writingPackets;
        writing = msg;
        writingPackets = msg instanceof BedrockPacketWrapper wrapper ? wrapper.getPacket()
            : msg instanceof BedrockBatchWrapper batch ? packetTypes(batch) : null;
        try {
            ctx.write(msg, promise);
        } finally {
            writing = previous;
            writingPackets = previousPackets;
        }
    }

    @Override
    public void exceptionCaught(ChannelHandlerContext ctx, Throwable cause) throws Exception {
        // The rest of a batch can still fail after the close, and one report per connection is enough
        if (handled) {
            return;
        }

        // Dropping is safe while the encoder that gave nothing comes before encryption, which counts every batch it
        // encrypts. Nothing after that encoder saw the packet, and neither RakNet's frame ID nor NetherNet's frame codec
        // carries a sequence number. NetherNet has no encryption in the pipeline. Anything else still kicks.
        if (writing != null && cause instanceof EncoderException && cause.getCause() == null
                && String.valueOf(cause.getMessage()).endsWith(EMPTY_ENCODER_OUTPUT)) {
            List<String> names = ctx.pipeline().names();
            String encoder = failedEncoder(ctx, cause, names);
            ChannelHandlerContext encryption = ctx.pipeline().context(BedrockEncryptionEncoder.class);
            if (encryption == null || names.indexOf(encoder) > names.indexOf(encryption.name())) {
                logDroppedWrite(ctx, encoder, cause.getMessage(), names);
                return;
            }
        }
        handled = true;

        GeyserLogger logger = GeyserImpl.getInstance().getLogger();
        if (session == null) {
            logger.debug("Closed a connection on an exception before its session existed: " + cause);
            ctx.channel().close();
            return;
        }

        if (cause instanceof IOException) {
            // The transport lost the connection, as when a player aborts it on leaving, so nobody is at fault.
            // Closing keeps the reason the transport gave, which a disconnect would replace.
            // The name is only a placeholder before login, so the address tells connections apart
            String address = GeyserImpl.getInstance().config().logPlayerIpAddresses()
                ? String.valueOf(session.getSocketAddress()) : "<IP address withheld>";
            logger.debug("The connection of " + session.bedrockUsername() + " from " + address + " failed: " + cause);
            ctx.channel().close();
            return;
        }

        Throwable rootCause = Stream.iterate(cause, Throwable::getCause)
                .filter(element -> element.getCause() == null)
                .findFirst()
                .orElse(cause);

        if (!(rootCause instanceof IllegalPacketException)) {
            // Kick users that cause exceptions
            logger.error("Exception caught in session of " + session.bedrockUsername(), cause);
            session.disconnect("An internal error occurred!");
            session.forciblyCloseUpstream();
            return;
        }

        // Kick users that try to send illegal packets
        logger.error("Illegal packet from " + session.bedrockUsername(), cause);
        session.disconnect("Invalid packet received!");
        session.forciblyCloseUpstream();
    }

    @Override
    public void handlerRemoved(ChannelHandlerContext ctx) {
        if (droppedWrites > LOGGED_DROPS) {
            GeyserImpl.getInstance().getLogger().warning("Dropped " + droppedWrites + " packets in total to " + name()
                + " because an outbound encoder gave no output, the first " + LOGGED_DROPS + " are logged above");
        }
    }

    private void logDroppedWrite(ChannelHandlerContext ctx, @Nullable String encoder, String reason, List<String> names) {
        if (++droppedWrites > LOGGED_DROPS) {
            return;
        }
        GeyserImpl.getInstance().getLogger().warning("Dropped a packet to " + name() + " instead of disconnecting ("
            + droppedWrites + " of " + LOGGED_DROPS + " logged): " + reason
            + " Encoder: " + encoder
            + ", message: " + writing.getClass().getSimpleName()
            + (writingPackets instanceof List<?> types ? ", batch of " + types.size() + ": " + types
                : ", packet: " + (writingPackets == null ? "unknown" : writingPackets.getClass().getSimpleName()))
            + ", thread: " + Thread.currentThread().getName()
            + ", channel open: " + ctx.channel().isOpen() + ", active: " + ctx.channel().isActive()
            + (session == null ? "" : ", session closed: " + session.isClosed() + ", upstream closed: " + session.getUpstream().isClosed())
            + ", pipeline: " + names);
    }

    private String name() {
        return session == null ? "a connection without a session" : session.bedrockUsername();
    }

    /**
     * The encoder that gave nothing. Every MessageToMessage encoder or codec the write went through, in pipeline order
     * head-ward of this handler, left one frame on the stack, so the count says which one it was.
     */
    private static @Nullable String failedEncoder(ChannelHandlerContext ctx, Throwable cause, List<String> names) {
        long depth = Arrays.stream(cause.getStackTrace())
            .filter(frame -> frame.getMethodName().equals("write") && frame.getClassName().equals(MessageToMessageEncoder.class.getName()))
            .count();
        long seen = 0;
        for (int i = names.indexOf(ctx.name()) - 1; i >= 0; i--) {
            ChannelHandler handler = ctx.pipeline().get(names.get(i));
            if ((handler instanceof MessageToMessageEncoder<?> || handler instanceof MessageToMessageCodec<?, ?>) && ++seen == depth) {
                return names.get(i);
            }
        }
        return null;
    }

    private static List<String> packetTypes(BedrockBatchWrapper batch) {
        return batch.getPackets().stream()
            .map(packet -> packet.getPacket() == null ? "unknown" : packet.getPacket().getClass().getSimpleName())
            .toList();
    }
}
