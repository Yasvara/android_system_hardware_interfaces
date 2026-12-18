/*
 * Copyright (C) 2020 The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include "WakeupList.h"

#include <android-base/logging.h>
#include <android-base/strings.h>

namespace android {
namespace system {
namespace suspend {
namespace V1_0 {

WakeupList::WakeupList(size_t capacity)
    : mCapacity(capacity),
      mEngine(suspend_rs_wakeup_list_new(capacity), &suspend_rs_wakeup_list_free) {}

void WakeupList::getWakeupStats(std::vector<WakeupInfo>* wakeups) const {
    std::scoped_lock lock(mLock);
    if (!mEngine) {
        return;
    }

    size_t count = suspend_rs_wakeup_list_len(mEngine.get());
    if (count == 0) {
        return;
    }

    std::vector<WakeupInfoC> buf(count);
    size_t written = suspend_rs_wakeup_list_snapshot(mEngine.get(), buf.data(), buf.size());
    wakeups->reserve(wakeups->size() + written);
    for (size_t i = 0; i < written; ++i) {
        WakeupInfo w;
        w.name.assign(reinterpret_cast<const char*>(buf[i].name), buf[i].name_len);
        w.count = buf[i].count;
        wakeups->push_back(std::move(w));
    }
}

void WakeupList::update(const std::vector<std::string>& wakeupReasons) {
    if (wakeupReasons.empty()) {
        LOG(ERROR) << "WakeupList: empty wakeup reasons";
        return;
    }
    std::string key = ::android::base::Join(wakeupReasons, ";");

    std::scoped_lock lock(mLock);
    if (!mEngine) {
        return;
    }

    size_t beforeLen = suspend_rs_wakeup_list_len(mEngine.get());
    suspend_rs_wakeup_list_update(mEngine.get(), reinterpret_cast<const uint8_t*>(key.data()),
                                  key.size());
    if (mCapacity > 0 && beforeLen >= mCapacity &&
        suspend_rs_wakeup_list_len(mEngine.get()) == mCapacity) {
        LOG(ERROR) << "WakeupList: Capacity met, consider adjusting capacity to "
                      "avoid stats eviction.";
    }
}

}  // namespace V1_0
}  // namespace suspend
}  // namespace system
}  // namespace android