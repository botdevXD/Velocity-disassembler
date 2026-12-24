#pragma once
#include "analysis/Program.h"
#include "core/ThreadPool.h"
#include "core/Types.h"
#include "image/Image.h"
#include <map>
#include <span>
#include <string>
#include <vector>

namespace velocity_dism::analysis {

struct PackedFile {
    static constexpr size_t kBlock = 4u << 20;
    struct Block { u64 hash = 0; std::vector<u8> data; };
    u64                size = 0;
    std::vector<Block> blocks;
};
bool packFile(std::span<const u8> raw, PackedFile& out, ThreadPool& pool, std::string& err);
bool unpackFile(const PackedFile& in, FileBytes& raw, ThreadPool& pool, std::string& err);

struct Database {
    struct Number { u64 at = 0; u32 index = 0; bool hex = false; u64 value = 0; };
    struct FunctionEdits {
        std::vector<std::string> plain;
        std::vector<Number>      numbers;
        std::map<std::string, std::string> variables;
        std::map<std::string, std::string> notes;
    };
    std::string                  source;
    VA                           base = 0;
    RVA                          cursor = 0;
    std::map<RVA, std::string>   names;
    std::map<RVA, FunctionEdits> functions;
    std::map<RVA, std::string>   comments;
    std::map<RVA, Program::MadeString> strings;
    std::vector<Number>          numbers;
    struct Point { std::string module; u64 at = 0; u8 kind = 0, size = 1; bool on = true; };
    std::vector<Point>           points;
};

bool isDatabase(const std::string& path);
bool saveDatabase(const std::string& path, const Database& db, const PackedFile& file, const PackedFile& debug, std::string& err);
bool loadDatabase(const std::string& path, Database& db, PackedFile& file, PackedFile& debug, std::string& err);

}
