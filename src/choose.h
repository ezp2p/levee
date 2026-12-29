#pragma once

/* Which of the Puddle's devices is handed what comes in. One person may have several, each a whole Puddle with the same
 * identity; a friend's request goes to one of them, and the others copy it from that one. This is the whole of the choice,
 * kept apart so it can be changed (and tested) on its own. */

#include <cstdint>
#include <string>
#include <vector>

namespace levee {

struct Device {
    std::string id;          /* "" for a Puddle that names none (one device, from before there could be more) */
    int history = 0;         /* days of history it keeps; 0 = all of it */
    bool here = false;       /* attached now */
    int64_t last_seen = 0;   /* when it last asked for its inbox */
    int64_t answer_ms = -1;  /* how long it took over its last live request; -1 = none yet */
};

/* The index of the device to hand things to, or -1 if none is here: one keeping full history before one that doesn't; then
 * the quickest to answer (one not yet timed counts as quickest, so it gets timed); then the one heard from last. */
inline int choose_device(const std::vector<Device> &all)
{
    int best = -1;
    for (size_t i = 0; i < all.size(); i++) {
        const Device &d = all[i];
        if (!d.here)
            continue;
        if (best < 0) {
            best = (int)i;
            continue;
        }
        const Device &b = all[best];
        bool full = d.history == 0, bfull = b.history == 0;
        if (full != bfull ? full : d.answer_ms != b.answer_ms ? d.answer_ms < b.answer_ms : d.last_seen > b.last_seen)
            best = (int)i;
    }
    return best;
}

} // namespace levee
