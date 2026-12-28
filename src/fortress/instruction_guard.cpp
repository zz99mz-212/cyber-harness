#include "cyber/instruction_guard.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

/* ODR / syntax anchor for the instruction guard.
 *
 * The guard policy is header-inline (see instruction_guard.hpp) so that every
 * translation unit in the tree sees the identical table with no link-order
 * dependency. This TU exists so the header is compiled on its own with the
 * project's -Werror flags, and so a future out-of-line implementation has a
 * home. It must never carry authority: it only exercises the public API.
 */
namespace cyber::guard {

/*
 * U08 untrusted-evidence primitive: one UTF-8 pass that both classifies and
 * (optionally) strips invisible code points.
 *
 * Bit contract, shared with src/fortress/airlock.cpp (promote to a header when
 * U08 is wired into the ingest surfaces):
 *   bit 0  BiDi control (LRM/RLM/ALM, LRE/RLE/PDF/LRO/RLO, LRI/RLI/FSI/PDI)
 *   bit 1  zero-width / invisible (ZWSP/ZWNJ/ZWJ, WJ, BOM, soft hyphen,
 *          Mongolian vowel separator, variation selectors)
 *   bit 2  Unicode tag character (U+E0000..U+E007F, tag smuggling)
 *   bit 3  C0/C1 control other than \t \n \r
 *
 * `cleaned` (when non-null) receives every byte that is not one of the above,
 * in order. For text with no invisible code points it is byte-identical to the
 * input. The loop advances by the decoded code-point length (or one byte for
 * invalid UTF-8), so the cost is O(bytes) and the state is a single bitmask.
 */
unsigned scan_invisible_text(std::string_view raw, std::string* cleaned) noexcept {
    constexpr unsigned kBidi      = 1u << 0;
    constexpr unsigned kZeroWidth = 1u << 1;
    constexpr unsigned kTag       = 1u << 2;
    constexpr unsigned kControl   = 1u << 3;

    if (cleaned != nullptr) cleaned->reserve(cleaned->size() + raw.size());
    unsigned mask = 0;
    for (std::size_t i = 0; i < raw.size();) {
        const detail::Decoded d = detail::decode_utf8(raw, i);
        if (!d.valid) {
            if (cleaned != nullptr) cleaned->push_back(raw[i]);
            ++i;
            continue;
        }
        const std::uint32_t cp = d.cp;
        bool invisible = false;
        if (cp == 0x061C || cp == 0x200E || cp == 0x200F ||
            (cp >= 0x202A && cp <= 0x202E) || (cp >= 0x2066 && cp <= 0x2069)) {
            mask |= kBidi;
            invisible = true;
        } else if (cp == 0x00AD || cp == 0x180E || (cp >= 0x200B && cp <= 0x200D) ||
                   cp == 0x2060 || cp == 0xFEFF || (cp >= 0xFE00 && cp <= 0xFE0F) ||
                   (cp >= 0xE0100 && cp <= 0xE01EF)) {
            mask |= kZeroWidth;
            invisible = true;
        } else if (cp >= 0xE0000 && cp <= 0xE007F) {
            mask |= kTag;
            invisible = true;
        } else if ((cp < 0x20 && cp != 0x09 && cp != 0x0A && cp != 0x0D) ||
                   (cp >= 0x7F && cp <= 0x9F)) {
            mask |= kControl;
            invisible = true;
        }
        if (cleaned != nullptr && !invisible) cleaned->append(raw, i, d.len);
        i += d.len;
    }
    return mask;
}

bool instruction_guard_header_anchor() {
    const SanitizeResult r = sanitize_untrusted("noop", ContentTrust::WorkspaceData);
    return may_instruct(ContentTrust::SignedOperator) && !may_instruct(ContentTrust::ToolOutput) &&
           r.text == "noop" && !r.quarantined;
}

} // namespace cyber::guard
