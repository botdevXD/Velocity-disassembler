#pragma once
#include "core/Types.h"
#include <concepts>
#include <optional>
#include <string>
#include <utility>
#include <variant>
#include <vector>

namespace velocity_dism {

class Json {
public:
    using List   = std::vector<Json>;
    using Object = std::vector<std::pair<std::string, Json>>;

    Json() = default;
    Json(std::nullptr_t) {}
    Json(bool b) : v_(b) {}
    template <std::integral T> requires(!std::same_as<T, bool>)
    Json(T n) {
        if (std::is_unsigned_v<T> && (u64)n > (u64)INT64_MAX) v_ = (u64)n;
        else v_ = (i64)n;
    }
    Json(double d) : v_(d) {}
    Json(const char* s) : v_(std::string(s)) {}
    Json(std::string s) : v_(std::move(s)) {}
    Json(List l) : v_(std::move(l)) {}
    Json(Object o) : v_(std::move(o)) {}
    static Json list() { return Json(List{}); }
    static Json object() { return Json(Object{}); }

    bool isNull()   const { return std::holds_alternative<std::monostate>(v_); }
    bool isText()   const { return std::holds_alternative<std::string>(v_); }
    bool isList()   const { return std::holds_alternative<List>(v_); }
    bool isObject() const { return std::holds_alternative<Object>(v_); }
    bool isNumber() const { return std::holds_alternative<i64>(v_) || std::holds_alternative<u64>(v_) || std::holds_alternative<double>(v_); }

    const std::string* text()    const { return std::get_if<std::string>(&v_); }
    const List*        items()   const { return std::get_if<List>(&v_); }
    const Object*      members() const { return std::get_if<Object>(&v_); }
    std::optional<bool> flag()   const;
    std::optional<i64>  number() const;

    const Json* get(const std::string& key) const;
    Json& set(std::string key, Json value);
    Json& add(Json value);

    std::string dump() const;
    static std::optional<Json> parse(const std::string& text, std::string& err);

private:
    void write(std::string& out) const;
    std::variant<std::monostate, bool, i64, u64, double, std::string, List, Object> v_;
};

}
