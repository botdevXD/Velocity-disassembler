#include "core/MappedFile.h"
#include <windows.h>

namespace velocity_dism {

MappedFile::MappedFile(const std::string& path) {
    file_ = CreateFileA(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file_ == INVALID_HANDLE_VALUE) { file_ = nullptr; return; }
    LARGE_INTEGER n{};
    if (!GetFileSizeEx(file_, &n) || n.QuadPart <= 0) return;
    map_ = CreateFileMappingA(file_, nullptr, PAGE_READONLY, 0, 0, nullptr);
    if (!map_) return;
    data_ = static_cast<const u8*>(MapViewOfFile(map_, FILE_MAP_READ, 0, 0, 0));
    if (data_) size_ = static_cast<u64>(n.QuadPart);
}

MappedFile::~MappedFile() {
    if (data_) UnmapViewOfFile(data_);
    if (map_) CloseHandle(map_);
    if (file_) CloseHandle(file_);
}

}
