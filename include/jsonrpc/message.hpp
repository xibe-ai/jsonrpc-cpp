// SPDX-License-Identifier: Apache-2.0
//
// jsonrpc/message.hpp — the wire message as a closed sum, parsed once.
//
//   Every JSON-RPC 2.0 envelope is exactly one of
//
//       Message = Call          (a request: method + params + id)
//               | Notification  (method + params, no id)
//               | Reply         (an id + result | error)
//
//   parse() decides which, once, at the edge. Everything after works on the
//   typed value with a total match() — nobody re-inspects Json for "has a
//   method? has an id? has a result?" again. A frame that is none of the
//   three is a Malformed value, not an exception.
//
//   encode() is the inverse; parse(encode(m)) == m.
#pragma once

#include <expected>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "error.hpp"

namespace jsonrpc {

struct Call {
    Id          id;
    std::string method;
    Json        params;   // object or array; {} when absent
    friend bool operator==(const Call&, const Call&) = default;
};

struct Notification {
    std::string method;
    Json        params;   // {} when absent
    friend bool operator==(const Notification&, const Notification&) = default;
};

// A reply to a call. `outcome` is the result or the error — never both,
// never neither, by construction.
struct Reply {
    Id                            id;
    std::expected<Json, RpcError> outcome;
    friend bool operator==(const Reply& a, const Reply& b) {
        if (a.id != b.id || a.outcome.has_value() != b.outcome.has_value()) return false;
        if (a.outcome) return *a.outcome == *b.outcome;
        return a.outcome.error().code == b.outcome.error().code
            && std::string_view{a.outcome.error().what()} == b.outcome.error().what()
            && a.outcome.error().data == b.outcome.error().data;
    }
};

using Message = Sum<Call, Notification, Reply>;

// What could not be parsed, and the error reply it deserves. `id` is known
// when the envelope got that far (an invalid request still carries its id).
struct Malformed {
    Maybe<Id> id;
    RpcError  error;
    // False for a broken REPLY (say, an error with a null id). Answering one
    // with an error of our own gets the same back from a peer like us, and the
    // two never stop.
    bool      answer = true;
};

// One received frame: one message, or a batch (JSON-RPC 2.0 §6). Each
// element parses independently; a bad one doesn't spoil its neighbours.
using Parsed = List<std::expected<Message, Malformed>>;

namespace detail {

inline std::expected<Message, Malformed> parse_one(Json j) {
    const bool is_reply = j.is_object() && !j.contains("method")
                       && (j.contains("result") || j.contains("error"));
    // find, not value(): that throws when the field has another type.
    const auto version = j.is_object() ? j.find("jsonrpc") : j.end();
    if (!j.is_object() || version == j.end() || *version != "2.0") {
        Maybe<Id> id;
        if (j.is_object()) if (auto it = j.find("id"); it != j.end())
            try { id = from_json<Id>(*it); } catch (const CodecError&) {}
        return std::unexpected(Malformed{std::move(id),
            RpcError(errc::InvalidRequest, "missing or invalid 'jsonrpc' field"), !is_reply});
    }
    Maybe<Id> id;
    if (auto it = j.find("id"); it != j.end() && !it->is_null()) {
        try { id = from_json<Id>(*it); }
        catch (const CodecError& e) {
            return std::unexpected(Malformed{Nothing, RpcError(errc::InvalidRequest, e.what()), !is_reply});
        }
    }
    auto params = [&]() -> Json {
        auto p = j.find("params");
        if (p == j.end() || p->is_null()) return Json::object();
        return std::move(*p);
    };
    if (auto m = j.find("method"); m != j.end()) {
        if (!m->is_string())
            return std::unexpected(Malformed{std::move(id),
                RpcError(errc::InvalidRequest, "'method' must be a string")});
        std::string method = m->get<std::string>();
        if (id) return Call{std::move(*id), std::move(method), params()};
        return Notification{std::move(method), params()};
    }
    const auto result = j.find("result");
    const auto error  = j.find("error");
    if (id && (result != j.end()) != (error != j.end())) {
        if (result != j.end()) return Reply{std::move(*id), std::move(*result)};
        try {
            return Reply{std::move(*id), std::unexpected(from_json<RpcError>(*error))};
        } catch (const CodecError& e) {
            return Reply{std::move(*id), std::unexpected(RpcError(errc::InternalError, e.what()))};
        }
    }
    return std::unexpected(Malformed{std::move(id),
        RpcError(errc::InvalidRequest, "neither a call, a notification nor a reply"), !is_reply});
}

// Nesting this deep is no real message, and building, copying and destroying
// such a value recurses until the stack is gone.
inline constexpr int kMaxDepth = 512;

[[nodiscard]] inline bool too_deep(std::string_view s) noexcept {
    int depth = 0;
    bool in_string = false;
    for (std::size_t i = 0; i < s.size(); ++i) {
        const char c = s[i];
        if (in_string) {
            if (c == '\\') ++i;
            else if (c == '"') in_string = false;
        } else if (c == '"') {
            in_string = true;
        } else if (c == '[' || c == '{') {
            if (++depth > kMaxDepth) return true;
        } else if (c == ']' || c == '}') {
            --depth;
        }
    }
    return false;
}

// A frame one bad character away from parsing: bytes that aren't UTF-8, and
// half a surrogate pair (`\ud83d` alone, what a JS server sends when it cuts a
// string in the middle of an emoji), each become U+FFFD.
[[nodiscard]] inline std::string repair_text(std::string_view s) {
    std::string out;
    out.reserve(s.size() + 16);
    const auto unit = [&](std::size_t i) -> int {   // the \uXXXX at i, or -1
        if (i + 6 > s.size() || s[i] != '\\' || s[i + 1] != 'u') return -1;
        int v = 0;
        for (std::size_t k = i + 2; k < i + 6; ++k) {
            const char c = s[k];
            const int d = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10
                        : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
            if (d < 0) return -1;
            v = v * 16 + d;
        }
        return v;
    };
    for (std::size_t i = 0; i < s.size();) {
        const auto c = static_cast<unsigned char>(s[i]);
        if (c == '\\') {
            const int u = unit(i);
            if (u >= 0xD800 && u <= 0xDBFF) {
                const int lo = unit(i + 6);
                if (lo >= 0xDC00 && lo <= 0xDFFF) { out += s.substr(i, 12); i += 12; continue; }
            }
            if (u >= 0xD800 && u <= 0xDFFF) { out += "\\ufffd"; i += 6; continue; }
            out += s.substr(i, 2);
            i += 2;
            continue;
        }
        if (c < 0x80) { out += s[i++]; continue; }
        const std::size_t len = c >= 0xC2 && c <= 0xDF ? 2 : c >= 0xE0 && c <= 0xEF ? 3
                              : c >= 0xF0 && c <= 0xF4 ? 4 : 0;
        bool ok = len != 0 && i + len <= s.size();
        for (std::size_t k = 1; ok && k < len; ++k)
            ok = (static_cast<unsigned char>(s[i + k]) & 0xC0) == 0x80;
        if (ok && len > 2) {   // overlong forms, surrogates, past U+10FFFF
            const auto n = static_cast<unsigned char>(s[i + 1]);
            ok = !(c == 0xE0 && n < 0xA0) && !(c == 0xED && n > 0x9F)
              && !(c == 0xF0 && n < 0x90) && !(c == 0xF4 && n > 0x8F);
        }
        if (ok) { out += s.substr(i, len); i += len; }
        else    { out += "\xEF\xBF\xBD"; ++i; }
    }
    return out;
}

}  // namespace detail

// Parse one received frame. Unparsable JSON is one Malformed (ParseError);
// an empty batch is one Malformed (InvalidRequest).
[[nodiscard]] inline Parsed parse(std::string_view frame) {
    Json j;
    if (detail::too_deep(frame)) {
        // Keep the top of it, which says whose message it is: the call it
        // answers then fails now rather than at its timeout.
        const RpcError why(errc::ParseError, "the message is nested too deeply");
        const Json::parser_callback_t top =
            [](int depth, Json::parse_event_t, Json&) { return depth < 8; };
        j = Json::parse(frame, top, /*allow_exceptions=*/false);
        if (!j.is_object()) return {std::unexpected(Malformed{Nothing, why})};
        auto one = detail::parse_one(std::move(j));
        if (!one) return {std::move(one)};
        if (auto* r = std::get_if<Reply>(&*one))
            return {Message{Reply{std::move(r->id), std::unexpected(why)}}};
        if (auto* c = std::get_if<Call>(&*one))
            return {std::unexpected(Malformed{std::move(c->id), why})};
        return {std::unexpected(Malformed{Nothing, why, false})};
    }
    try {
        j = Json::parse(frame, nullptr, /*allow_exceptions=*/false);
        if (j.is_discarded()) j = Json::parse(detail::repair_text(frame));
    } catch (const std::exception& e) {
        // The parser's message quotes the offending bytes. Invalid UTF-8 there
        // would make the error reply itself unencodable, so keep ASCII only.
        std::string msg = e.what();
        for (char& c : msg)
            if (static_cast<unsigned char>(c) >= 0x80 || static_cast<unsigned char>(c) < 0x20) c = '?';
        return {std::unexpected(Malformed{Nothing, RpcError(errc::ParseError, std::move(msg))})};
    }
    if (!j.is_array()) return {detail::parse_one(std::move(j))};
    if (j.empty())
        return {std::unexpected(Malformed{Nothing, RpcError(errc::InvalidRequest, "empty batch")})};
    Parsed out;
    out.reserve(j.size());
    for (auto& el : j) out.push_back(detail::parse_one(std::move(el)));
    return out;
}

[[nodiscard]] inline Json to_wire(const Message& m) {
    return match(m,
        [](const Call& c) {
            return Json{{"jsonrpc", "2.0"}, {"id", to_json(c.id)},
                        {"method", c.method}, {"params", c.params}};
        },
        [](const Notification& n) {
            return Json{{"jsonrpc", "2.0"}, {"method", n.method}, {"params", n.params}};
        },
        [](const Reply& r) {
            Json env = {{"jsonrpc", "2.0"}, {"id", to_json(r.id)}};
            if (r.outcome) env["result"] = *r.outcome;
            else           env["error"]  = to_json(r.outcome.error());
            return env;
        });
}

// Encode a frame. Invalid UTF-8 anywhere in it (a tool's raw output, a file
// name, an error quoting bytes) becomes U+FFFD rather than a throw: a frame
// that can't be written would otherwise take down the thread writing it.
[[nodiscard]] inline std::string dump_frame(const Json& j) {
    return j.dump(-1, ' ', false, Json::error_handler_t::replace);
}

// The frame for a message (one line of JSON, no trailing newline).
[[nodiscard]] inline std::string encode(const Message& m) { return dump_frame(to_wire(m)); }

// The error reply a Malformed earns. JSON-RPC answers with id null when the
// id couldn't be read.
[[nodiscard]] inline std::string encode(const Malformed& bad) {
    Json env = {{"jsonrpc", "2.0"},
                {"id", bad.id ? to_json(*bad.id) : Json(nullptr)},
                {"error", to_json(bad.error)}};
    return dump_frame(env);
}

}  // namespace jsonrpc
