#pragma once
#include <cctype>
#include <string>

namespace velocity_dism {

inline bool isWord(char c) { return std::isalnum((unsigned char)c) || c == '_' || c == '?' || c == '@' || c == '$'; }

inline bool isWordAt(const std::string& s, size_t i) {
    if (isWord(s[i])) return true;
    if (s[i] != ':') return false;
    const size_t a = i && s[i - 1] == ':' ? i - 1 : i;
    return a && a + 2 < s.size() && s[a + 1] == ':' && isWord(s[a - 1]) && isWord(s[a + 2]);
}

inline bool wholeWord(const std::string& s, size_t from, size_t to) {
    return !(from && isWordAt(s, from - 1)) && !(to < s.size() && isWordAt(s, to));
}

}
