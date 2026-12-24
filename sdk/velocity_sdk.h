#ifndef VELOCITY_SDK_H
#define VELOCITY_SDK_H

#include <stddef.h>
#include <stdint.h>

#define VD_SDK_VERSION 1

#ifdef _WIN32
#define VD_CALL __cdecl
#define VD_VISIBLE __declspec(dllexport)
#else
#define VD_CALL
#define VD_VISIBLE __attribute__((visibility("default")))
#endif

#ifdef __cplusplus
#define VD_EXPORT extern "C" VD_VISIBLE
#else
#define VD_EXPORT VD_VISIBLE
#endif

typedef struct VdPlugin VdPlugin;

typedef struct VdPluginInfo {
    uint32_t    sdk;
    uint32_t    reserved;
    const char* name;
    const char* version;
    const char* author;
    const char* description;
} VdPluginInfo;

#define VD_PLUGIN_INFO(name, version, author, description)                                              \
    VD_EXPORT const VdPluginInfo* VD_CALL vd_plugin_info(void) {                                        \
        static const VdPluginInfo info = { VD_SDK_VERSION, 0, name, version, author, description };     \
        return &info;                                                                                   \
    }

enum { VD_FORMAT_PE = 0, VD_FORMAT_MACHO = 1, VD_FORMAT_ELF = 2 };
enum { VD_READABLE = 1, VD_WRITABLE = 2, VD_EXECUTABLE = 4 };
enum { VD_FUNCTION_THUNK = 1, VD_FUNCTION_NO_RETURN = 2 };
enum { VD_FLOW_NORMAL = 0, VD_FLOW_CALL = 1, VD_FLOW_JUMP = 2, VD_FLOW_BRANCH = 3, VD_FLOW_RETURN = 4, VD_FLOW_INTERRUPT = 5 };
enum { VD_TARGET_NONE = 0, VD_TARGET_CODE = 1, VD_TARGET_MEMORY = 2, VD_TARGET_ADDRESS = 3 };
enum { VD_REF_CALL = 0, VD_REF_JUMP = 1, VD_REF_READ = 2, VD_REF_WRITE = 3, VD_REF_ADDRESS = 4 };
enum { VD_NEEDS_PROGRAM = 1, VD_CODE_MENU = 2 };
enum { VD_EVENT_OPENED = 1, VD_EVENT_CLOSED = 2, VD_EVENT_REBASED = 3, VD_EVENT_RENAMED = 4, VD_EVENT_COMMENTED = 5 };
enum { VD_INPUT_NONE = 0, VD_INPUT_CHANGED = 1, VD_INPUT_ENTER = 2 };

typedef struct VdProgram {
    const char* path;
    uint64_t    base;
    uint64_t    size;
    uint64_t    entry;
    uint32_t    bits;
    uint32_t    format;
    uint64_t    functions;
    uint64_t    sections;
    uint64_t    imports;
    uint64_t    exports;
} VdProgram;

typedef struct VdSection {
    const char* name;
    uint64_t    start;
    uint64_t    end;
    uint32_t    flags;
    uint32_t    reserved;
} VdSection;

typedef struct VdFunction {
    const char* name;
    uint64_t    start;
    uint64_t    end;
    uint32_t    blocks;
    uint32_t    instructions;
    uint32_t    flags;
    uint32_t    reserved;
} VdFunction;

typedef struct VdInstruction {
    uint64_t address;
    uint64_t target;
    uint32_t length;
    uint32_t flow;
    uint32_t target_kind;
    uint8_t  bytes[16];
    uint8_t  displacement_at;
    uint8_t  displacement_size;
    uint8_t  immediate_at;
    uint8_t  immediate_size;
    uint8_t  second_immediate_at;
    uint8_t  second_immediate_size;
    uint8_t  reserved[2];
    char     mnemonic[24];
} VdInstruction;

typedef struct VdImport {
    const char* module;
    const char* name;
    uint64_t    address;
    uint32_t    ordinal;
    uint32_t    reserved;
} VdImport;

typedef struct VdExport {
    const char* name;
    uint64_t    address;
    uint32_t    ordinal;
    uint32_t    reserved;
} VdExport;

typedef struct VdReference {
    uint64_t from;
    uint32_t kind;
    uint32_t reserved;
} VdReference;

typedef void (VD_CALL* VdCallback)(void* user);
typedef const char* (VD_CALL* VdCellText)(void* user, uint64_t row, int column);

typedef struct VdCommand {
    const char* title;
    const char* shortcut;
    uint32_t    flags;
    uint32_t    reserved;
    VdCallback  run;
    void*       user;
} VdCommand;

typedef struct VdApi {
    uint32_t size;
    uint32_t version;

    int         (VD_CALL* program)(VdProgram* out);
    int         (VD_CALL* section)(uint64_t index, VdSection* out);
    int         (VD_CALL* function)(uint64_t index, VdFunction* out);
    int         (VD_CALL* function_at)(uint64_t address, VdFunction* out);
    int         (VD_CALL* instruction)(uint64_t address, VdInstruction* out);
    int         (VD_CALL* import_entry)(uint64_t index, VdImport* out);
    int         (VD_CALL* export_entry)(uint64_t index, VdExport* out);
    size_t      (VD_CALL* read)(uint64_t address, void* out, size_t size);
    size_t      (VD_CALL* find)(const uint8_t* bytes, const uint8_t* mask, size_t size, uint64_t from, uint64_t to, uint64_t* out, size_t most);
    size_t      (VD_CALL* references)(uint64_t address, VdReference* out, size_t most);
    size_t      (VD_CALL* strings)(uint64_t* out, size_t most);
    const char* (VD_CALL* string)(uint64_t address);
    const char* (VD_CALL* name)(uint64_t address);
    int         (VD_CALL* address_of)(const char* name, uint64_t* out);
    const char* (VD_CALL* disassembly)(uint64_t address);
    const char* (VD_CALL* pseudocode)(uint64_t address);

    int         (VD_CALL* cursor)(uint64_t* out);
    const char* (VD_CALL* highlighted)(void);
    int         (VD_CALL* jump)(uint64_t address);
    int         (VD_CALL* rename)(uint64_t address, const char* name);
    const char* (VD_CALL* last_error)(void);

    void        (VD_CALL* print)(VdPlugin* self, const char* text);
    void        (VD_CALL* status)(const char* text);
    void        (VD_CALL* message)(VdPlugin* self, const char* text);
    void        (VD_CALL* copy)(const char* text);
    void*       (VD_CALL* window_handle)(void);
    int         (VD_CALL* add_command)(VdPlugin* self, const VdCommand* command);
    int         (VD_CALL* open_window)(VdPlugin* self, const char* title, float width, float height, VdCallback draw, void* user);
    int         (VD_CALL* close_window)(VdPlugin* self, const char* title);
    int         (VD_CALL* run_on_window)(VdPlugin* self, VdCallback run, void* user);
    const char* (VD_CALL* setting)(VdPlugin* self, const char* key);
    int         (VD_CALL* set_setting)(VdPlugin* self, const char* key, const char* value);

    void        (VD_CALL* ui_text)(const char* text);
    void        (VD_CALL* ui_note)(const char* text);
    void        (VD_CALL* ui_separator)(void);
    void        (VD_CALL* ui_same_line)(void);
    void        (VD_CALL* ui_disabled)(int disabled);
    int         (VD_CALL* ui_button)(const char* label);
    int         (VD_CALL* ui_checkbox)(const char* label, int* value);
    int         (VD_CALL* ui_choice)(const char* label, int* value, const char* const* items, int count);
    int         (VD_CALL* ui_input)(const char* label, const char* hint, char* text, size_t size);
    void        (VD_CALL* ui_code)(const char* id, const char* text, int lines);
    void        (VD_CALL* ui_progress)(float done, const char* text);
    int64_t     (VD_CALL* ui_table)(const char* id, const char* const* columns, int count, uint64_t rows, float height, VdCellText cell, void* user);

    const char* (VD_CALL* comment)(uint64_t address);
    int         (VD_CALL* set_comment)(uint64_t address, const char* text);
} VdApi;

VD_EXPORT const VdPluginInfo* VD_CALL vd_plugin_info(void);
VD_EXPORT int VD_CALL vd_plugin_load(const VdApi* api, VdPlugin* self);
VD_EXPORT void VD_CALL vd_plugin_unload(void);
VD_EXPORT void VD_CALL vd_plugin_event(int event);

#endif
