#include "core/memory/maps_parser.h"

namespace skihook {
namespace {

bool IsBlank(char c) {
    return c == ' ' || c == '\t' || c == '\r';
}

void SkipBlanks(std::string_view* text) {
    while (!text->empty() && IsBlank(text->front())) {
        text->remove_prefix(1);
    }
    // Also consume the trailing whitespace of each line, so an empty token is never mistaken for a
    // permission string.
    while (!text->empty() && (IsBlank(text->back()) || text->back() == '\n')) {
        text->remove_suffix(1);
    }
}

int HexValue(char c) {
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    return -1;
}

// Reads consecutive hex digits; returns false if there are none or on overflow.
bool ParseHex(std::string_view text, std::uintptr_t* out) {
    if (text.empty()) {
        return false;
    }
    std::uintptr_t value = 0;
    for (const char c : text) {
        const int digit = HexValue(c);
        if (digit < 0) {
            return false;
        }
        if (value > (~static_cast<std::uintptr_t>(0) - static_cast<std::uintptr_t>(digit)) / 16) {
            return false;
        }
        value = value * 16 + static_cast<std::uintptr_t>(digit);
    }
    *out = value;
    return true;
}

// The permission string looks like "rwxp" / "r-xp" / "--xs"; the 4th character is the
// shared-mapping marker and has nothing to do with permissions.
bool ParsePerms(std::string_view token, platform::Prot* out) {
    if (token.size() < 3) {
        return false;
    }
    platform::Prot prot = platform::Prot::kNone;
    if (token[0] == 'r') {
        prot = prot | platform::Prot::kRead;
    }
    if (token[1] == 'w') {
        prot = prot | platform::Prot::kWrite;
    }
    if (token[2] == 'x') {
        prot = prot | platform::Prot::kExecute;
    }
    *out = prot;
    return true;
}

bool ParseLine(std::string_view line, MapsRange* out) {
    SkipBlanks(&line);
    if (line.empty()) {
        return false;
    }
    const std::size_t range_end = line.find_first_of(" \t");
    const std::string_view range = line.substr(0, range_end);
    const std::size_t dash = range.find('-');
    if (dash == std::string_view::npos) {
        return false;
    }
    std::uintptr_t begin = 0;
    std::uintptr_t end = 0;
    if (!ParseHex(range.substr(0, dash), &begin) || !ParseHex(range.substr(dash + 1), &end)) {
        return false;
    }
    if (end <= begin) {
        return false;
    }
    if (range_end == std::string_view::npos) {
        return false;
    }
    std::string_view rest = line.substr(range_end);
    SkipBlanks(&rest);
    if (rest.empty()) {
        return false;
    }
    const std::string_view perms = rest.substr(0, rest.find_first_of(" \t"));
    platform::Prot prot = platform::Prot::kNone;
    if (!ParsePerms(perms, &prot)) {
        return false;
    }
    out->begin = begin;
    out->end = end;
    out->prot = prot;
    return true;
}

}  // namespace

std::vector<MapsRange> ParseMaps(std::string_view text) {
    std::vector<MapsRange> ranges;
    while (!text.empty()) {
        const std::size_t eol = text.find('\n');
        const std::string_view line = text.substr(0, eol);
        MapsRange range;
        if (ParseLine(line, &range)) {
            ranges.push_back(range);
        }
        if (eol == std::string_view::npos) {
            break;
        }
        text.remove_prefix(eol + 1);
    }
    return ranges;
}

}  // namespace skihook
