#include "gui/Logo.h"
#include <algorithm>
#include <cmath>

namespace velocity_dism::gui {

std::vector<unsigned char> shrinkLogo(const std::vector<unsigned char>& in, int size) {
    constexpr int kFull = kLogoSize;
    std::vector<unsigned char> out((size_t)size * size * 4);
    int x0 = kFull, y0 = kFull, x1 = 0, y1 = 0;
    for (int y = 0; y < kFull; ++y)
        for (int x = 0; x < kFull; ++x)
            if (in[(y * kFull + x) * 4 + 3] > 8) { x0 = std::min(x0, x); x1 = std::max(x1, x + 1); y0 = std::min(y0, y); y1 = std::max(y1, y + 1); }
    if (x0 >= x1) return {};
    const float side = (float)std::max(x1 - x0, y1 - y0), left = (x0 + x1 - side) / 2, top = (y0 + y1 - side) / 2, step = side / size;
    for (int y = 0; y < size; ++y)
        for (int x = 0; x < size; ++x) {
            double sum[4] = {0}, area = 0;
            const float ax = left + x * step, ay = top + y * step;
            for (int sy = (int)std::floor(ay); sy < ay + step; ++sy)
                for (int sx = (int)std::floor(ax); sx < ax + step; ++sx) {
                    const double part = (std::min<double>(sx + 1, ax + step) - std::max<double>(sx, ax)) * (std::min<double>(sy + 1, ay + step) - std::max<double>(sy, ay));
                    area += part;
                    if (sx < 0 || sy < 0 || sx >= kFull || sy >= kFull) continue;
                    const unsigned char* p = &in[(sy * kFull + sx) * 4];
                    for (int c = 0; c < 3; ++c) sum[c] += part * p[c] * p[3];
                    sum[3] += part * p[3];
                }
            unsigned char* o = &out[((size_t)y * size + x) * 4];
            for (int c = 0; c < 3; ++c) o[c] = sum[3] > 0 ? (unsigned char)std::lround(sum[c] / sum[3]) : 0;
            o[3] = (unsigned char)std::lround(sum[3] / area);
        }
    return out;
}

}
