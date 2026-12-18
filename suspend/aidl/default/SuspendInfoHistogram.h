/*
 * Copyright (C) 2025 The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#ifndef ANDROID_SYSTEM_SYSTEM_SUSPEND_V1_0_SUSPEND_INFO_HISTOGRAM_H
#define ANDROID_SYSTEM_SYSTEM_SUSPEND_V1_0_SUSPEND_INFO_HISTOGRAM_H

#include <algorithm>
#include <memory>
#include <vector>

#include "suspend_rs.h"

namespace android {
namespace system {
namespace suspend {
namespace V1_0 {

class SuspendInfoHistogram {
   public:
    /**
     * Constructor that takes the bin configuration.
     * @param upperBounds A vector of the exclusive upper bounds for each bin
     * (e.g. {1000, 2500} creates 3 bins: <1000, 1000-2499, >=2500).
     */
    SuspendInfoHistogram(const std::vector<int64_t>& upperBounds)
        : mEngine(suspend_rs_histogram_new(upperBounds.data(), upperBounds.size()),
                  &suspend_rs_histogram_free),
          mBinCounts(upperBounds.size() + 1, 0) {}

    SuspendInfoHistogram(SuspendInfoHistogram&&) noexcept = default;
    SuspendInfoHistogram& operator=(SuspendInfoHistogram&&) noexcept = default;
    SuspendInfoHistogram(const SuspendInfoHistogram&) = delete;
    SuspendInfoHistogram& operator=(const SuspendInfoHistogram&) = delete;

    void addSample(int64_t sample) {
        if (mEngine) {
            suspend_rs_histogram_add(mEngine.get(), sample);
            suspend_rs_histogram_copy_buckets(mEngine.get(), mBinCounts.data(), mBinCounts.size());
        }
    }

    /**
     * Returns a const reference to the current bin counts.
     * @return A const std::vector<int64_t>& containing the count for each bin.
     */
    const std::vector<int64_t>& getBinCounts() const { return mBinCounts; }

   private:
    std::unique_ptr<SuspendInfoHistogramEngine, decltype(&suspend_rs_histogram_free)> mEngine;

    // Cached counts synced from the Rust NEON histogram engine
    std::vector<int64_t> mBinCounts;
};

}  // namespace V1_0
}  // namespace suspend
}  // namespace system
}  // namespace android

#endif  // ANDROID_SYSTEM_SYSTEM_SUSPEND_V1_0_SUSPEND_INFO_HISTOGRAM_H
