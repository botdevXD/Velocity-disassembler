#include "mcp/Server.h"
#include <algorithm>
#include <random>

namespace velocity_dism::mcp {

static const char* const kVersions[] = {"2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"};

static const char* const kInstructions =
    "Velocity Dism, a disassembler and decompiler, with the program its user has open. Start with survey_binary. "
    "Addresses can be given in hex with 0x, as an offset from the image base, or as a name; answers have them in hex at the current image base. "
    "Long results come in pages: cursor.next or next_offset says where the next one starts. "
    "Names set with rename show up in the user's window at once and are kept when the database is saved.";

static Json failure(const Json& id, int code, const std::string& message) {
    return Json().set("jsonrpc", "2.0").set("id", id).set("error", Json().set("code", code).set("message", message));
}

bool Server::start(int port, std::string& err) { return http_.start(port, [this](const Request& r) { return handle(r); }, err); }

void Server::stop() {
    {
        const std::lock_guard lock(mtx_);
        for (auto& [key, call] : calls_) { call->cancelled = true; call->progress.stop = true; }
    }
    http_.stop();
}

Response Server::handle(const Request& r) {
    if (r.path != "/mcp" && r.path != "/mcp/") return {404, "text/plain", "The address is /mcp", {}};
    if (r.method == "DELETE") return {200, "text/plain", "", {}};
    if (r.method != "POST") return {405, "text/plain", "Only POST", {{"Allow", "POST, DELETE"}}};
    std::string err;
    const auto in = Json::parse(r.body, err);
    if (!in) return {400, "application/json", failure(nullptr, -32700, "Not JSON: " + err).dump(), {}};

    std::string session = r.header("mcp-session-id");
    Response out;
    const Json* method = in->get("method");
    if (method && method->text() && *method->text() == "initialize") {
        std::random_device random;
        char b[36];
        std::snprintf(b, sizeof b, "%08x%08x%08x%08x", random(), random(), random(), random());
        out.headers.push_back({"Mcp-Session-Id", session = b});
    }
    if (const auto* many = in->items()) {
        Json all = Json::list();
        for (const Json& m : *many) if (auto a = message(m, session)) all.add(std::move(*a));
        if (many->empty()) out.body = failure(nullptr, -32600, "Nothing in it").dump();
        else if (!all.items()->empty()) out.body = all.dump();
    } else if (const auto a = message(*in, session)) out.body = a->dump();
    if (out.body.empty()) out.status = 202;
    return out;
}

std::optional<Json> Server::message(const Json& m, const std::string& session) {
    const Json* id = m.get("id");
    const Json* method = m.get("method");
    if (!m.isObject() || !method || !method->text()) {
        if (m.get("result") || m.get("error")) return std::nullopt;
        return failure(id ? *id : Json(), -32600, "Not a request");
    }
    static const Json none = Json::object();
    const std::string& what = *method->text();
    const Json& params = m.get("params") ? *m.get("params") : none;
    if (what == "notifications/cancelled") {
        if (const Json* which = params.get("requestId")) {
            const std::lock_guard lock(mtx_);
            if (const auto it = calls_.find(session + " " + which->dump()); it != calls_.end()) { it->second->cancelled = true; it->second->progress.stop = true; }
        }
        return std::nullopt;
    }
    if (!id) return std::nullopt;
    const auto result = [&](Json r) { return Json().set("jsonrpc", "2.0").set("id", *id).set("result", std::move(r)); };
    if (what == "initialize") {
        std::string version = kVersions[0];
        if (const Json* v = params.get("protocolVersion"); v && v->text() && std::find(std::begin(kVersions), std::end(kVersions), *v->text()) != std::end(kVersions)) version = *v->text();
        return result(Json().set("protocolVersion", version).set("capabilities", Json().set("tools", Json::object()))
            .set("serverInfo", Json().set("name", "velocity-dism").set("title", "Velocity Dism").set("version", "1.0.0")).set("instructions", kInstructions));
    }
    if (what == "ping") return result(Json::object());
    if (what == "tools/list") return result(Json().set("tools", tools_.list()));
    if (what == "tools/call") {
        const Json* name = params.get("name");
        if (!name || !name->text() || !tools_.has(*name->text())) return failure(*id, -32602, "There is no tool \"" + (name && name->text() ? *name->text() : std::string()) + "\"");
        return result(callTool(params, session + " " + id->dump()));
    }
    return failure(*id, -32601, "There is no method \"" + what + "\"");
}

Json Server::callTool(const Json& params, const std::string& key) {
    static const Json none = Json::object();
    const auto call = std::make_shared<Call>();
    { const std::lock_guard lock(mtx_); calls_[key] = call; }
    std::string text;
    Json value;
    bool failed = true;
    try {
        value = tools_.call(*params.get("name")->text(), params.get("arguments") ? *params.get("arguments") : none, *call);
        if (!value.isObject()) value = Json().set("result", std::move(value));
        text = value.dump();
        failed = false;
    }
    catch (const std::exception& e) { text = e.what(); }
    {
        const std::lock_guard lock(mtx_);
        if (const auto it = calls_.find(key); it != calls_.end() && it->second == call) calls_.erase(it);
    }
    Json out = Json().set("content", Json().add(Json().set("type", "text").set("text", text)));
    if (!failed) out.set("structuredContent", std::move(value));
    return out.set("isError", failed);
}

}
