#pragma once

/*
 * protobuf_lite - bounded, dependency-free protobuf wire decoding.
 *
 * Agent stores (Antigravity, ...) keep conversation state in base64-encoded
 * protobuf blobs.  This module decodes the wire format just far enough to
 * extract text safely:
 *
 *   - `parse` is a flat decoder over one message level.  It validates the tag
 *     stream and enforces byte/field/string limits; it never allocates more
 *     than the limits allow.
 *   - `extract_strings` recursively walks length-delimited payloads (bounded
 *     depth), emitting only UTF-8-valid, printable text.  Binary payloads are
 *     counted as skipped, never emitted as garbage.
 *   - `encode` produces canonical wire bytes for tests and fixtures.
 *   - `base64_decode` / `base64_encode` are strict RFC 4648 helpers.
 *
 * Every failure is typed: `err` is `NODATA:protobuf:<reason>` (or
 * `NODATA:base64:<reason>`) and is cleared on success.  A malformed blob is a
 * typed error, never a partial guess.
 */

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::pb {

enum class WireType : uint32_t {
    Varint          = 0,
    Fixed64         = 1,
    LengthDelimited = 2,
    Fixed32         = 5,
};

struct Field {
    uint32_t number = 0;
    WireType wire   = WireType::Varint;
    uint64_t varint = 0;
    std::string bytes; /* length-delimited payload, or raw fixed32/fixed64 bytes */
};

struct ParseLimits {
    std::size_t max_fields       = 1'000'000;          /* fields per message */
    std::size_t max_total_bytes  = 64u * 1024 * 1024;  /* input + stored payload bytes */
    std::size_t max_string_bytes = 1024 * 1024;        /* one length-delimited payload */
};

/* Decodes one message level into `out` (cleared first).  Rejects field number
 * 0, group wire types (3/4), unknown wire types, truncated/overlong varints,
 * truncated fixed or length-delimited fields, and limit violations.  Returns
 * false with a typed `err` on failure. */
bool parse(std::string_view buf, std::vector<Field>* out, std::string* err,
           const ParseLimits& limits = {});

/* Canonical encoder: fields in order, minimal varints.  Varint fields use
 * `varint`; fixed32/fixed64 fields use exactly 4/8 bytes of `bytes`;
 * length-delimited fields use `bytes`. */
bool encode(const std::vector<Field>& fields, std::string* out, std::string* err);

/* Strict RFC 4648 base64 (standard alphabet, optional padding).  Rejects
 * invalid characters, impossible lengths, misplaced padding and non-zero pad
 * bits. */
bool base64_decode(std::string_view in, std::string* out, std::string* err);
std::string base64_encode(std::string_view in);

struct WalkLimits {
    std::size_t max_depth              = 32;           /* nesting levels */
    std::size_t max_messages           = 100'000;
    std::size_t max_fields             = 1'000'000;
    std::size_t max_strings            = 100'000;
    std::size_t max_string_bytes       = 1024 * 1024;  /* one emitted string */
    std::size_t max_total_string_bytes = 16u * 1024 * 1024;
    std::size_t min_length             = 4;
    double      printable_ratio        = 0.95;
};

struct WalkResult {
    std::vector<std::string> strings;
    std::size_t messages = 0;
    std::size_t fields   = 0;
    std::size_t skipped  = 0; /* non-string, non-message payloads */
    std::vector<std::string> nodata; /* typed NODATA:<reason> lines, de-duplicated */
};

/* Recursively walks `buf`, collecting UTF-8-valid printable strings of at
 * least `min_length` bytes whose printable ratio is >= `printable_ratio`.
 * Non-string payloads are skipped; hitting a limit stops the walk and records
 * one typed nodata entry.  Deterministic for a given input. */
WalkResult extract_strings(std::string_view buf, const WalkLimits& limits = {});

} // namespace cyber::pb
