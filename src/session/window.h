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

#pragma once

#include <stdint.h>
#include <stdbool.h>

#include "packet.h"
#include "frame.h"

typedef struct IHS_SessionPacketsWindow IHS_SessionPacketsWindow;

/** First hole of the window and what has arrived behind it, as UnreliableNack reports it. */
typedef struct IHS_SessionPacketsGap {
    uint16_t lastContiguousId; /* everything up to here has arrived */
    uint16_t nextReceivedId;   /* first packet behind the hole, bit 0 of received */
    uint8_t received[40];
    uint8_t receivedSize;
} IHS_SessionPacketsGap;

/**
 * Create packets window window
 * @param capacity Maximum packets capacity
 */
IHS_SessionPacketsWindow *IHS_SessionPacketsWindowCreate(uint16_t capacity);

void IHS_SessionPacketsWindowDestroy(IHS_SessionPacketsWindow *window);

bool IHS_SessionPacketsWindowAdd(IHS_SessionPacketsWindow *window, IHS_SessionPacket *packet);

void IHS_SessionPacketsWindowReset(IHS_SessionPacketsWindow *window);

bool IHS_SessionPacketsWindowAddOrReset(IHS_SessionPacketsWindow *window, IHS_SessionPacket *packet);

bool IHS_SessionPacketsWindowPoll(IHS_SessionPacketsWindow *window, IHS_SessionFrame *frame);

/**
 * Next complete frame, however late it is. Only when the head is incomplete, packets older
 * than `diff` are given up; their number is added to `discarded`.
 */
bool IHS_SessionPacketsWindowNext(IHS_SessionPacketsWindow *window, IHS_SessionFrame *frame, uint32_t diff,
                                  uint32_t *discarded);

/** @return false if nothing is missing */
bool IHS_SessionPacketsWindowFindGap(const IHS_SessionPacketsWindow *window, IHS_SessionPacketsGap *gap);

/**
 * Give up the first hole: go on from the first frame that starts behind it.
 * @return packets dropped, missing ones included; 0 if no frame has started there yet
 */
uint16_t IHS_SessionPacketsWindowSkipGap(IHS_SessionPacketsWindow *window);

/**
 * The window can begin in the middle of a frame: the start was lost before anything arrived, or
 * a resync landed there. That is no hole, nothing asks for it, and the frame can never complete.
 * Drop up to the next frame start. Returns the number of packets skipped.
 */
uint16_t IHS_SessionPacketsWindowSkipHeadless(IHS_SessionPacketsWindow *window);

/**
 * Discard all frames with timestamp difference between tail larger than `diff`
 * @param window
 * @param diff
 */
uint16_t IHS_SessionPacketsWindowDiscard(IHS_SessionPacketsWindow *window, uint32_t diff);

void IHS_SessionPacketsWindowReleaseFrame(IHS_SessionFrame *frame);

uint16_t IHS_SessionPacketsWindowAvailable(const IHS_SessionPacketsWindow *window);

uint16_t IHS_SessionPacketsWindowSize(const IHS_SessionPacketsWindow *window);

bool IHS_SessionPacketsWindowHasFrame(const IHS_SessionPacketsWindow *window);
