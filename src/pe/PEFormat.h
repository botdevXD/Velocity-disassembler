#pragma once
#include "core/Types.h"

namespace velocity_dism::pe {

#pragma pack(push, 1)

struct DosHeader {
    u16 e_magic;
    u16 e_cblp;
    u16 e_cp;
    u16 e_crlc;
    u16 e_cparhdr;
    u16 e_minalloc;
    u16 e_maxalloc;
    u16 e_ss;
    u16 e_sp;
    u16 e_csum;
    u16 e_ip;
    u16 e_cs;
    u16 e_lfarlc;
    u16 e_ovno;
    u16 e_res[4];
    u16 e_oemid;
    u16 e_oeminfo;
    u16 e_res2[10];
    i32 e_lfanew;
};

struct FileHeader {
    u16 Machine;
    u16 NumberOfSections;
    u32 TimeDateStamp;
    u32 PointerToSymbolTable;
    u32 NumberOfSymbols;
    u16 SizeOfOptionalHeader;
    u16 Characteristics;
};

struct DataDirectory {
    u32 VirtualAddress;
    u32 Size;
};

static constexpr int kNumDirectoryEntries = 16;

struct OptionalHeader32 {
    u16 Magic;
    u8  MajorLinkerVersion;
    u8  MinorLinkerVersion;
    u32 SizeOfCode;
    u32 SizeOfInitializedData;
    u32 SizeOfUninitializedData;
    u32 AddressOfEntryPoint;
    u32 BaseOfCode;
    u32 BaseOfData;
    u32 ImageBase;
    u32 SectionAlignment;
    u32 FileAlignment;
    u16 MajorOperatingSystemVersion;
    u16 MinorOperatingSystemVersion;
    u16 MajorImageVersion;
    u16 MinorImageVersion;
    u16 MajorSubsystemVersion;
    u16 MinorSubsystemVersion;
    u32 Win32VersionValue;
    u32 SizeOfImage;
    u32 SizeOfHeaders;
    u32 CheckSum;
    u16 Subsystem;
    u16 DllCharacteristics;
    u32 SizeOfStackReserve;
    u32 SizeOfStackCommit;
    u32 SizeOfHeapReserve;
    u32 SizeOfHeapCommit;
    u32 LoaderFlags;
    u32 NumberOfRvaAndSizes;
    pe::DataDirectory DataDirectory[kNumDirectoryEntries];
};

struct OptionalHeader64 {
    u16 Magic;
    u8  MajorLinkerVersion;
    u8  MinorLinkerVersion;
    u32 SizeOfCode;
    u32 SizeOfInitializedData;
    u32 SizeOfUninitializedData;
    u32 AddressOfEntryPoint;
    u32 BaseOfCode;
    u64 ImageBase;
    u32 SectionAlignment;
    u32 FileAlignment;
    u16 MajorOperatingSystemVersion;
    u16 MinorOperatingSystemVersion;
    u16 MajorImageVersion;
    u16 MinorImageVersion;
    u16 MajorSubsystemVersion;
    u16 MinorSubsystemVersion;
    u32 Win32VersionValue;
    u32 SizeOfImage;
    u32 SizeOfHeaders;
    u32 CheckSum;
    u16 Subsystem;
    u16 DllCharacteristics;
    u64 SizeOfStackReserve;
    u64 SizeOfStackCommit;
    u64 SizeOfHeapReserve;
    u64 SizeOfHeapCommit;
    u32 LoaderFlags;
    u32 NumberOfRvaAndSizes;
    pe::DataDirectory DataDirectory[kNumDirectoryEntries];
};

struct SectionHeader {
    char Name[8];
    u32  VirtualSize;
    u32  VirtualAddress;
    u32  SizeOfRawData;
    u32  PointerToRawData;
    u32  PointerToRelocations;
    u32  PointerToLinenumbers;
    u16  NumberOfRelocations;
    u16  NumberOfLinenumbers;
    u32  Characteristics;
};

struct ImportDescriptor {
    u32 OriginalFirstThunk;
    u32 TimeDateStamp;
    u32 ForwarderChain;
    u32 Name;
    u32 FirstThunk;
};

struct ExportDirectory {
    u32 Characteristics;
    u32 TimeDateStamp;
    u16 MajorVersion;
    u16 MinorVersion;
    u32 Name;
    u32 Base;
    u32 NumberOfFunctions;
    u32 NumberOfNames;
    u32 AddressOfFunctions;
    u32 AddressOfNames;
    u32 AddressOfNameOrdinals;
};

struct BaseRelocationBlock {
    u32 VirtualAddress;
    u32 SizeOfBlock;
};

#pragma pack(pop)

static constexpr u16 kDosMagic   = 0x5A4D;
static constexpr u32 kPeSignature = 0x00004550;
static constexpr u16 kOptMagic32 = 0x010B;
static constexpr u16 kOptMagic64 = 0x020B;

static constexpr u16 kMachineI386  = 0x014C;
static constexpr u16 kMachineAMD64 = 0x8664;

static constexpr u32 kSCN_MEM_EXECUTE = 0x20000000;
static constexpr u32 kSCN_MEM_READ    = 0x40000000;
static constexpr u32 kSCN_MEM_WRITE   = 0x80000000;
static constexpr u32 kSCN_CNT_CODE    = 0x00000020;

enum DirIndex {
    DIR_EXPORT        = 0,
    DIR_IMPORT        = 1,
    DIR_RESOURCE      = 2,
    DIR_EXCEPTION     = 3,
    DIR_SECURITY      = 4,
    DIR_BASERELOC     = 5,
    DIR_DEBUG         = 6,
    DIR_TLS           = 9,
    DIR_LOAD_CONFIG   = 10,
    DIR_IAT           = 12,
    DIR_DELAY_IMPORT  = 13,
};

}
