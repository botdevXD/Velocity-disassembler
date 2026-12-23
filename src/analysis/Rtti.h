#pragma once
#include "core/ThreadPool.h"
#include "image/Image.h"
#include <string>
#include <utility>
#include <vector>

namespace velocity_dism::analysis {

struct RttiField {
    enum Note : u8 {
        None, TypeTable, TypeSpare, TypeName,
        LocSignature, LocOffset, LocCtor, LocType, LocHierarchy, LocSelf,
        HierSignature, HierAttributes, HierCount, HierArray,
        BaseItem, BaseEnd,
        BaseType, BaseContained, BaseMember, BaseTable, BaseInTable, BaseAttributes, BaseHierarchy,
        ThrowAttributes, ThrowDestructor, ThrowForward, ThrowArray,
        CatchCount, CatchItem,
        CatchProperties, CatchType, CatchMember, CatchTable, CatchInTable, CatchSize, CatchCopy,
        Notes
    };
    u32  rva  = 0;
    u8   size = 4;
    Note note = None;
    bool ref   = false;
    bool start = false;
};

struct Rtti {
    std::vector<RttiField>                   fields;
    std::vector<std::pair<u32, std::string>> names;
    size_t classes = 0;
    size_t tables  = 0;
};

const char* noteText(RttiField::Note note);
Rtti        findRtti(const Image& img, ThreadPool& pool);

}
