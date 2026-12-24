/*
 *  _____  _   _  _____  _  _  _     
 * |_   _|| | | |/  ___|| |(_)| |     Steam    
 *   | |  | |_| |\ `--. | | _ | |__     In-Home
 *   | |  |  _  | `--. \| || || '_ \      Streaming
 *  _| |_ | | | |/\__/ /| || || |_) |       Library
 *  \___/ \_| |_/\____/ |_||_||_.__/
 *
 * Copyright (c) 2022 Mariotaku <https://github.com/mariotaku>.
 * 
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 3 of the License, or (at your option) any later version.
 * 
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 * 
 * You should have received a copy of the GNU Lesser General Public License
 * along with this program. If not, see <http://www.gnu.org/licenses/>.
 *
 */

#include <stdio.h>

#include "ch_data.h"
#include "endianness.h"
#include "session/session_pri.h"

#include "ihs_buffer_ext.h"

#define DISCARD_DIFF IHS_SESSION_PACKET_TIMESTAMP_FROM_MILLIS(60)
/* Longer than the usual round trip, so that a packet on its way is not asked for twice. */
#define GAP_REQUEST_INTERVAL IHS_SESSION_PACKET_TIMESTAMP_FROM_MILLIS(12)
/* Video gives a hole up when this request goes out, about 40 ms after the first. Age is no measure:
 * after a Wi-Fi stall 100 ms of frames arrive at once, and the answer needs only 7 ms more. */
#define GAP_REQUESTS_MAX 4

static bool NextVideoFrame(IHS_SessionChannelData *channel, IHS_SessionFrame *frame, uint32_t *discarded);

static void RequestMissing(IHS_SessionChannelData *channel);

static void DataThreadWorker(IHS_SessionChannelData *channel);

static void DataThreadInterrupt(IHS_SessionChannelData *channel);

static void ReceivedFrame(IHS_SessionChannelData *channel, IHS_SessionFrame *frame);

static const char *DataChannelName(IHS_SessionChannelType type);

IHS_SessionChannel *IHS_SessionChannelDataCreate(const IHS_SessionChannelDataClass *cls, IHS_Session *session,
                                                 IHS_SessionChannelType type, IHS_SessionChannelId id,
                                                 const void *config) {
    assert(cls->base.instanceSize >= sizeof(IHS_SessionChannelData));
    return IHS_SessionChannelCreate(&cls->base, session, type, id, config);
}

void IHS_SessionChannelDataInit(IHS_SessionChannel *channel, uint16_t windowCapacity) {
    IHS_SessionChannelData *dataCh = (IHS_SessionChannelData *) channel;
    dataCh->lock = IHS_MutexCreate();
    dataCh->windowLock = IHS_MutexCreate();
    dataCh->windowCond = IHS_CondCreate();
    dataCh->window = IHS_SessionPacketsWindowCreate(windowCapacity);
    dataCh->interrupted = false;
    dataCh->lastPacketTimestamp = 0;
    dataCh->gapOpen = false;
    char threadName[16];
    snprintf(threadName, 16, "IHS%s", DataChannelName(channel->type));
    dataCh->worker = IHS_ThreadCreate((IHS_ThreadFunction *) DataThreadWorker, threadName, dataCh);
}

void IHS_SessionChannelDataDeinit(IHS_SessionChannel *channel) {
    IHS_SessionChannelData *dataCh = (IHS_SessionChannelData *) channel;

    assert(dataCh->interrupted);

    IHS_ThreadJoin(dataCh->worker);
    IHS_SessionPacketsWindowDestroy(dataCh->window);
    IHS_MutexDestroy(dataCh->windowLock);
    IHS_CondDestroy(dataCh->windowCond);
    dataCh->window = NULL;
    IHS_MutexDestroy(dataCh->lock);
}

void IHS_SessionChannelDataReceived(IHS_SessionChannel *channel, IHS_SessionPacket *packet) {
    IHS_SessionChannelData *dataCh = (IHS_SessionChannelData *) channel;
    assert(dataCh->window != NULL);
    IHS_SessionPacketType type = packet->header.type;
    /* The host may report on our own packets here, that is no data */
    if (type != IHS_SessionPacketTypeUnreliable && type != IHS_SessionPacketTypeUnreliableFrag) return;
    const uint32_t sendTimestamp = packet->header.sendTimestamp;
    IHS_MutexLock(dataCh->windowLock);
    if (dataCh->lastPacketTimestamp == 0 || (int32_t) (sendTimestamp - dataCh->lastPacketTimestamp) > 0) {
        dataCh->lastPacketTimestamp = sendTimestamp;
    }
    if (!IHS_SessionPacketsWindowAddOrReset(dataCh->window, packet)) {
        IHS_SessionLog(channel->session, IHS_LogLevelWarn, "Data", "%s channel gap past the window, resynced at packet %u",
                       DataChannelName(channel->type), packet->header.packetId);
        IHS_SessionChannelDataLost(channel);
    }
    RequestMissing(dataCh);
    IHS_CondSignal(dataCh->windowCond);
    IHS_MutexUnlock(dataCh->windowLock);
}

/*
 * Ask the host to send lost packets again (UnreliableNack), instead of losing the frame and
 * waiting for a key frame. Called with windowLock held, for every packet that arrives.
 */
static void RequestMissing(IHS_SessionChannelData *channel) {
    IHS_SessionPacketsGap gap;
    const bool missing = IHS_SessionPacketsWindowFindGap(channel->window, &gap);
    const uint16_t gapId = missing ? (uint16_t) (gap.lastContiguousId + 1) : 0;
    const uint32_t now = IHS_SessionPacketTimestamp();
    if (channel->gapOpen && missing && gapId != channel->gapId && (int16_t) (gapId - channel->gapEnd) < 0) {
        /* The answer is coming in, packet by packet: wait for the rest of it */
        channel->gapId = gapId;
        channel->gapRequested = now;
        channel->gapRequests = 1;
        return;
    }
    if (channel->gapOpen && (!missing || gapId != channel->gapId)) {
        IHS_SessionLog(channel->base.session, IHS_LogLevelInfo, "Data", "%s: %u lost packets came again in %u ms",
                       DataChannelName(channel->base.type), (uint16_t) (channel->gapEnd - channel->gapStart),
                       (unsigned) ((uint64_t) (now - channel->gapSince) * 1000 / 65536));
        channel->gapOpen = false;
    }
    if (!missing) return;
    if (!channel->gapOpen) {
        channel->gapOpen = true;
        channel->gapStart = channel->gapId = gapId;
        channel->gapEnd = gap.nextReceivedId;
        channel->gapSince = now;
        channel->gapRequests = 0;
    } else if (now - channel->gapRequested < GAP_REQUEST_INTERVAL) {
        return;
    }
    channel->gapRequested = now;
    if (channel->gapRequests < UINT8_MAX) channel->gapRequests++;

    IHS_SessionPacket packet;
    IHS_SessionChannelInitializePacket(&channel->base, &packet, IHS_SessionPacketTypeUnreliableNack, true,
                                       gap.nextReceivedId);
    IHS_BufferAppendUInt32LE(&packet.body, channel->lastPacketTimestamp);
    IHS_BufferAppendUInt16LE(&packet.body, gap.lastContiguousId);
    IHS_BufferAppendMem(&packet.body, gap.received, gap.receivedSize);
    IHS_SessionChannelQueuePacket(&channel->base, &packet, false);
    IHS_SessionPacketClear(&packet, true);
}

void IHS_SessionChannelDataLost(IHS_SessionChannel *channel) {
    CStreamDataLostMsg message = CSTREAM_DATA_LOST_MSG__INIT;
    IHS_SessionPacket packet;
    IHS_SessionChannelInitializePacket(channel, &packet, IHS_SessionPacketTypeUnreliable, true, IHS_PACKET_ID_NEXT);
    IHS_BufferAppendUInt8(&packet.body, k_EStreamDataLost);
    IHS_BufferAppendMessage(&packet.body, (const ProtobufCMessage *) &message);
    IHS_SessionChannelQueuePacket(channel, &packet, false);
    IHS_SessionPacketClear(&packet, true);
}

void IHS_SessionChannelDataStopped(IHS_SessionChannel *channel) {
    DataThreadInterrupt((IHS_SessionChannelData *) channel);
}

size_t IHS_SessionChannelDataFrameHeaderParse(IHS_SessionDataFrameHeader *header, const IHS_Buffer *data) {
    size_t offset = 0;
    offset += IHS_ReadUInt16LE(IHS_BufferPointerAt(data, offset), &header->id);
    offset += IHS_ReadUInt32LE(IHS_BufferPointerAt(data, offset), &header->timestamp);
    offset += IHS_ReadUInt16LE(IHS_BufferPointerAt(data, offset), &header->inputMark);
    offset += IHS_ReadUInt32LE(IHS_BufferPointerAt(data, offset), &header->inputRecvTimestamp);
    return offset;
}

static void DataThreadWorker(IHS_SessionChannelData *channel) {
    const IHS_SessionChannelDataClass *cls = (const IHS_SessionChannelDataClass *) channel->base.cls;
    IHS_SessionFrame frame;
    IHS_BufferInit(&frame.body, 1024, 1024 * 1024);
    const char *channelName = DataChannelName(channel->base.type);
    IHS_SessionLog(channel->base.session, IHS_LogLevelInfo, "Data", "Starting %s channel", channelName);
    if (!cls->start((IHS_SessionChannel *) channel)) {
        IHS_SessionLog(channel->base.session, IHS_LogLevelError, "Data", "Failed to start %s channel", channelName);
        IHS_SessionDisconnect(channel->base.session);
        return;
    }
    IHS_SessionLog(channel->base.session, IHS_LogLevelInfo, "Data", "%s channel started", channelName);
    while (!channel->interrupted) {
        IHS_MutexLock(channel->windowLock);
        /* After a Wi-Fi stall the late video frames arrive together, complete. Dropping them
         * for their age costs a key frame and a visible freeze, decoding them takes a few ms.
         * The same for audio: dropping it left a hole, and xreal_audiod bounds the delay. A
         * packet that never comes is still given up by age, in PacketsWindowNext. */
        bool video = channel->base.type == IHS_SessionChannelTypeDataVideo;
        uint32_t discarded = 0;
        bool hasFrame;
        while (!(hasFrame = video ? NextVideoFrame(channel, &frame, &discarded) :
                            IHS_SessionPacketsWindowNext(channel->window, &frame, DISCARD_DIFF, &discarded))) {
            IHS_CondWait(channel->windowCond, channel->windowLock);
            if (channel->interrupted) {
                break;
            }
        }
        IHS_MutexUnlock(channel->windowLock);
        if (discarded > 0) {
            IHS_SessionLog(channel->base.session, video ? IHS_LogLevelWarn : IHS_LogLevelDebug, "Data",
                           "%s: gave up on %u packets, a fragment never came", channelName, discarded);
        }
        if (hasFrame) {
            ReceivedFrame(channel, &frame);
            IHS_SessionPacketsWindowReleaseFrame(&frame);
        }
    }
    IHS_SessionLog(channel->base.session, IHS_LogLevelInfo, "Data", "Stopping %s channel", channelName);
    IHS_BufferClear(&frame.body, true);
    cls->stop((IHS_SessionChannel *) channel);
}

static bool NextVideoFrame(IHS_SessionChannelData *channel, IHS_SessionFrame *frame, uint32_t *discarded) {
    const uint16_t headless = IHS_SessionPacketsWindowSkipHeadless(channel->window);
    if (headless > 0) {
        /* At the start this was the key frame: without a new one the decoder has nothing to begin with */
        *discarded += headless;
        IHS_SessionChannelDataLost(&channel->base);
    }
    if (IHS_SessionPacketsWindowPoll(channel->window, frame)) return true;
    if (!channel->gapOpen || channel->gapRequests < GAP_REQUESTS_MAX) return false;
    const uint16_t dropped = IHS_SessionPacketsWindowSkipGap(channel->window);
    if (dropped == 0) return false;
    *discarded += dropped;
    channel->gapOpen = false; /* the next hole gets requests of its own */
    return IHS_SessionPacketsWindowPoll(channel->window, frame);
}

static void DataThreadInterrupt(IHS_SessionChannelData *channel) {
    if (channel->interrupted) {
        return;
    }
    IHS_MutexLock(channel->lock);
    channel->interrupted = true;
    IHS_MutexUnlock(channel->lock);

    IHS_MutexLock(channel->windowLock);
    IHS_CondSignal(channel->windowCond);
    IHS_MutexUnlock(channel->windowLock);
}

static void ReceivedFrame(IHS_SessionChannelData *channel, IHS_SessionFrame *frame) {
    assert(frame->header.type == IHS_SessionPacketTypeUnreliable);
    EStreamDataMessage type = *IHS_BufferPointer(&frame->body);
    IHS_BufferOffsetBy(&frame->body, 1);
    if (type != k_EStreamDataPacket) {
        return;
    }
    IHS_SessionDataFrameHeader header;
    bool hasHeader = false;
    if (frame->body.size > IHS_SESSION_DATA_FRAME_HEADER_SIZE) {
        hasHeader = true;
        size_t offset = IHS_SessionChannelDataFrameHeaderParse(&header, &frame->body);
        IHS_BufferOffsetBy(&frame->body, (int) offset);
    }
    channel->frameSendTimestamp = frame->header.sendTimestamp;
    const IHS_SessionChannelDataClass *cls = (const IHS_SessionChannelDataClass *) channel->base.cls;
    cls->dataFrame((IHS_SessionChannel *) channel, hasHeader ? &header : NULL, &frame->body);
}

static const char *DataChannelName(IHS_SessionChannelType type) {
    switch (type) {
        case IHS_SessionChannelTypeDataAudio:
            return "Audio";
        case IHS_SessionChannelTypeDataVideo:
            return "Video";
        default:
            return "Data";
    }
}