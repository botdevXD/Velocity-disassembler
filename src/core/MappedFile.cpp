#include "core/MappedFile.h"
#ifdef _WIN32
#include <windows.h>
#else
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace velocity_dism {

#ifdef _WIN32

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

#else

MappedFile::MappedFile(const std::string& path) {
    const int file = open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (file < 0) return;
    struct stat info {};
    if (!fstat(file, &info) && S_ISREG(info.st_mode) && info.st_size > 0) {
        void* const at = mmap(nullptr, (size_t)info.st_size, PROT_READ, MAP_PRIVATE, file, 0);
        if (at != MAP_FAILED) { data_ = static_cast<const u8*>(at); size_ = static_cast<u64>(info.st_size); }
    }
    close(file);
}

MappedFile::~MappedFile() { if (data_) munmap(const_cast<u8*>(data_), (size_t)size_); }

#endif

}
