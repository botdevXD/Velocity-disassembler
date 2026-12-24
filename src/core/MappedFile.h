#pragma once
#include "core/Types.h"
#include <string>

namespace velocity_dism {

class MappedFile {
public:
    explicit MappedFile(const std::string& path);
    ~MappedFile();
    MappedFile(const MappedFile&) = delete;
    MappedFile& operator=(const MappedFile&) = delete;

    explicit operator bool() const { return data_ != nullptr; }
    const u8* data() const { return data_; }
    u64       size() const { return size_; }

private:
#ifdef _WIN32
    void*     file_ = nullptr;
    void*     map_ = nullptr;
#endif
    const u8* data_ = nullptr;
    u64       size_ = 0;
};

}
