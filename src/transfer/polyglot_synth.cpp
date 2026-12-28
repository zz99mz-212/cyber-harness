#include "cyber/polyglot_synth.hpp"

#include "cyber/core.hpp"
#include "cyber/json_lite.hpp"

#include <algorithm>
#include <bit>
#include <cctype>
#include <cmath>
#include <cstddef>
#include <deque>
#include <fstream>
#include <numeric>
#include <sstream>
#include <stdexcept>
#include <system_error>
#include <utility>

namespace cyber::transfer {
namespace {

/* int64 arithmetic is wrapping two's complement, exactly as the generated C++
 * does with uint64 intermediates - never UB in either implementation. */
std::int64_t wrap(std::uint64_t value) noexcept {
    return static_cast<std::int64_t>(value);
}

std::uint64_t u(std::int64_t value) noexcept {
    return static_cast<std::uint64_t>(value);
}

constexpr double kExactIntBound = 9007199254740992.0; // 2^53

/* splitmix64: tiny, deterministic, and specified here rather than pulled from
 * a random library so the corpus is reproducible on every platform. */
struct SplitMix64 {
    std::uint64_t state;

    std::uint64_t next() noexcept {
        std::uint64_t z = (state += 0x9e3779b97f4a7c15ULL);
        z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
        z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
        return z ^ (z >> 31);
    }
};

std::int64_t random_value(SplitMix64& rng) noexcept {
    const std::uint64_t r = rng.next();
    switch (r & 7u) {
        case 0: return static_cast<std::int64_t>(r);
        case 1: return static_cast<std::int64_t>(r % 33u) - 16;
        case 2: return ((r >> 3) & 1u) != 0 ? std::numeric_limits<std::int64_t>::min()
                                           : std::numeric_limits<std::int64_t>::max();
        case 3: return 0;
        case 4: return ((r >> 3) & 1u) != 0 ? -1 : 1;
        default: return static_cast<std::int64_t>(r);
    }
}

std::string json_escape(std::string_view text) {
    std::string out;
    out.reserve(text.size() + 2);
    for (char raw : text) {
        const auto c = static_cast<unsigned char>(raw);
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    static constexpr char kHex[] = "0123456789abcdef";
                    out += "\\u00";
                    out.push_back(kHex[(c >> 4) & 0xfu]);
                    out.push_back(kHex[c & 0xfu]);
                } else {
                    out.push_back(static_cast<char>(c));
                }
        }
    }
    return out;
}

std::optional<std::int64_t> number_to_i64(const json::Value& value) {
    if (value.kind != json::Value::Kind::Number) return std::nullopt;
    if (!std::isfinite(value.number)) return std::nullopt;
    if (value.number < -kExactIntBound || value.number > kExactIntBound) return std::nullopt;
    if (std::floor(value.number) != value.number) return std::nullopt;
    return static_cast<std::int64_t>(value.number);
}

std::optional<std::uint32_t> number_to_u32(const json::Value& value) {
    auto as_i64 = number_to_i64(value);
    if (!as_i64 || *as_i64 < 0 || *as_i64 > 0xffffffffLL) return std::nullopt;
    return static_cast<std::uint32_t>(*as_i64);
}

std::string u64_hex(std::uint64_t value) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string digits;
    do {
        digits.push_back(kHex[value & 0xfu]);
        value >>= 4;
    } while (value != 0);
    std::reverse(digits.begin(), digits.end());
    return "0x" + digits + "ULL";
}

std::string cpp_i64(std::int64_t value) {
    if (value > std::numeric_limits<std::int64_t>::min()) {
        return std::to_string(value) + "LL";
    }
    return "static_cast<std::int64_t>(" + u64_hex(u(value)) + ")";
}

std::string cpp_u64(std::uint64_t value) { return u64_hex(value); }

std::string cpp_identifier(std::string_view symbol) {
    std::string out;
    out.reserve(symbol.size() + 1);
    for (char raw : symbol) {
        const auto c = static_cast<unsigned char>(raw);
        out.push_back((std::isalnum(c) != 0 || c == '_') ? static_cast<char>(c) : '_');
    }
    if (out.empty()) out = "kernel";
    if (std::isdigit(static_cast<unsigned char>(out.front())) != 0) out.insert(out.begin(), '_');
    return out;
}

std::string describe_buffer(const OutputBuffer& buffer) {
    std::ostringstream os;
    os << '[';
    const std::size_t shown = std::min<std::size_t>(buffer.size(), 6);
    for (std::size_t i = 0; i < shown; ++i) {
        if (i != 0) os << ',';
        os << buffer[i];
    }
    if (buffer.size() > shown) os << ",...(" << buffer.size() << ')';
    os << ']';
    return os.str();
}

/* Length-prefixed canonical digest: the framing is unambiguous, so two
 * different field vectors can never hash the same text. */
std::string framed_digest(std::string_view domain, const std::vector<std::string>& fields) {
    std::string text(domain);
    text.push_back('\n');
    for (const std::string& field : fields) {
        text += std::to_string(field.size());
        text.push_back(':');
        text += field;
        text.push_back('\n');
    }
    return core::sha256_hex(text);
}

std::string lower_ascii(std::string_view text) {
    std::string out;
    out.reserve(text.size());
    for (char raw : text) {
        out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(raw))));
    }
    return out;
}

bool has_control(std::string_view text) {
    for (char raw : text) {
        const auto c = static_cast<unsigned char>(raw);
        if (c < 0x20 || c == 0x7f) return true;
    }
    return false;
}

bool malformed_assumption(const PortAssumption& row) {
    return row.id.empty() || has_control(row.id) || has_control(row.source_assumption) ||
           has_control(row.risk) || has_control(row.discharge);
}

std::string corpus_digest(const std::vector<InputBuffer>& corpus) {
    std::vector<std::string> fields;
    fields.reserve(corpus.size());
    for (const InputBuffer& buffer : corpus) {
        std::string row;
        row.reserve(buffer.size() * 9);
        for (std::int64_t value : buffer) {
            row += std::to_string(value);
            row.push_back(',');
        }
        fields.push_back(std::move(row));
    }
    return framed_digest("PORT-CORPUS1", fields);
}

} // namespace

/* -------------------------------------------------------------------------
 * Kernel ops
 * ---------------------------------------------------------------------- */

const char* kernel_op_name(KernelOp op) noexcept {
    switch (op) {
        case KernelOp::ScaleOffset:   return "scale_offset";
        case KernelOp::Clamp:         return "clamp";
        case KernelOp::PrefixSum:     return "prefix_sum";
        case KernelOp::XorMix:        return "xor_mix";
        case KernelOp::RotateLeft:    return "rotate_left";
        case KernelOp::WindowMax:     return "window_max";
        case KernelOp::SortAscending: return "sort_ascending";
    }
    return "unknown";
}

std::optional<KernelOp> kernel_op_from_name(std::string_view name) noexcept {
    for (KernelOp op : {KernelOp::ScaleOffset, KernelOp::Clamp, KernelOp::PrefixSum,
                        KernelOp::XorMix, KernelOp::RotateLeft, KernelOp::WindowMax,
                        KernelOp::SortAscending}) {
        if (name == kernel_op_name(op)) return op;
    }
    return std::nullopt;
}

/* -------------------------------------------------------------------------
 * Spec IR JSON
 * ---------------------------------------------------------------------- */

std::string to_behavioral_spec_json(const KernelSpec& spec) {
    std::string out = "{\"schema\":\"cleanroom.kernel_spec.v1\",\"symbol\":\"";
    out += json_escape(spec.symbol);
    out += "\",\"steps\":[";
    for (std::size_t i = 0; i < spec.steps.size(); ++i) {
        const KernelStep& step = spec.steps[i];
        if (i != 0) out.push_back(',');
        out += "{\"op\":\"";
        out += kernel_op_name(step.op);
        out += "\",\"a\":" + std::to_string(step.a);
        out += ",\"b\":" + std::to_string(step.b);
        out += ",\"width\":" + std::to_string(step.width);
        out.push_back('}');
    }
    out += "],\"invariants\":[";
    const auto invariants = kernel_spec_invariants(spec);
    for (std::size_t i = 0; i < invariants.size(); ++i) {
        if (i != 0) out.push_back(',');
        out.push_back('"');
        out += json_escape(invariants[i]);
        out.push_back('"');
    }
    out += "]}";
    return out;
}

std::expected<KernelSpec, std::string> kernel_spec_from_json(std::string_view spec_json) {
    const auto parsed = json::parse(spec_json);
    if (!parsed.ok) {
        return std::unexpected(std::string("NODATA:spec-unparsable-json:") +
                              json::parse_error_name(parsed.error));
    }
    const json::Value& root = parsed.value;
    if (root.kind != json::Value::Kind::Object) {
        return std::unexpected(std::string("RED:invalid-spec:not-an-object"));
    }

    KernelSpec spec;
    std::string symbol;
    if (json::read_string(root, "symbol", &symbol)) spec.symbol = symbol;

    const json::Value* steps = root.find("steps");
    if (steps == nullptr || steps->kind != json::Value::Kind::Array || steps->items.empty()) {
        return std::unexpected(std::string("RED:invalid-spec:steps-missing"));
    }
    for (const json::Value& item : steps->items) {
        if (item.kind != json::Value::Kind::Object) {
            return std::unexpected(std::string("RED:invalid-spec:step-not-an-object"));
        }
        std::string op_name;
        if (!json::read_string(item, "op", &op_name)) {
            return std::unexpected(std::string("RED:invalid-spec:step-op-missing"));
        }
        const auto op = kernel_op_from_name(op_name);
        if (!op) return std::unexpected("RED:invalid-spec:unknown-op:" + op_name);

        KernelStep step{.op = *op};
        if (const json::Value* a = item.find("a"); a != nullptr) {
            const auto value = number_to_i64(*a);
            if (!value) return std::unexpected(std::string("RED:invalid-spec:param-a"));
            step.a = *value;
        }
        if (const json::Value* b = item.find("b"); b != nullptr) {
            const auto value = number_to_i64(*b);
            if (!value) return std::unexpected(std::string("RED:invalid-spec:param-b"));
            step.b = *value;
        }
        if (const json::Value* width = item.find("width"); width != nullptr) {
            const auto value = number_to_u32(*width);
            if (!value) return std::unexpected(std::string("RED:invalid-spec:param-width"));
            step.width = *value;
        }
        spec.steps.push_back(step);
    }

    if (auto ok = validate_kernel_spec(spec); !ok) return std::unexpected(ok.error());
    return spec;
}

std::expected<KernelSpec, std::string> kernel_spec_from_ir(const CleanRoomSpecIr& ir) {
    if (auto ok = validate_behavioral_spec(ir.behavioral_spec_json); !ok) {
        return std::unexpected(ok.error());
    }
    return kernel_spec_from_json(ir.behavioral_spec_json);
}

std::expected<void, std::string> validate_kernel_spec(const KernelSpec& spec) {
    if (spec.symbol.empty()) {
        return std::unexpected(std::string("RED:invalid-spec:symbol-empty"));
    }
    if (spec.steps.empty()) {
        // An identity pipeline would make the oracle vacuously green.
        return std::unexpected(std::string("RED:invalid-spec:empty-pipeline"));
    }
    for (std::size_t i = 0; i < spec.steps.size(); ++i) {
        const KernelStep& step = spec.steps[i];
        const std::string where = "RED:invalid-spec:step-" + std::to_string(i);
        if (step.a < -static_cast<std::int64_t>(kExactIntBound) ||
            step.a > static_cast<std::int64_t>(kExactIntBound) ||
            step.b < -static_cast<std::int64_t>(kExactIntBound) ||
            step.b > static_cast<std::int64_t>(kExactIntBound)) {
            return std::unexpected(where + ":param-not-exactly-representable");
        }
        switch (step.op) {
            case KernelOp::Clamp:
                if (step.a > step.b) return std::unexpected(where + ":clamp-bounds");
                break;
            case KernelOp::XorMix:
                if (step.a < 1 || step.a > 63) return std::unexpected(where + ":xor-shift");
                break;
            case KernelOp::RotateLeft:
                if (step.a < 0 || step.a > 63) return std::unexpected(where + ":rotate-shift");
                break;
            case KernelOp::WindowMax:
                if (step.width < 1 || step.width > 4096) {
                    return std::unexpected(where + ":window-width");
                }
                break;
            case KernelOp::ScaleOffset:
            case KernelOp::PrefixSum:
            case KernelOp::SortAscending:
                break;
        }
    }
    return {};
}

std::vector<std::string> kernel_spec_invariants(const KernelSpec& spec) {
    std::vector<std::string> invariants = {
        "output length equals input length for every input",
        "deterministic: equal inputs produce equal outputs",
        "int64 arithmetic wraps (two's complement); it is never undefined behavior",
        "the kernel reads no global state and allocates only its output buffer",
    };
    for (std::size_t i = 0; i < spec.steps.size(); ++i) {
        const KernelStep& step = spec.steps[i];
        std::string line = "step " + std::to_string(i) + " (" + kernel_op_name(step.op) + ")";
        if (step.op == KernelOp::WindowMax) {
            line += " width=" + std::to_string(step.width) +
                    ": every output is the max of its trailing window";
        } else if (step.op == KernelOp::SortAscending) {
            line += ": output is a signed ascending permutation of the input";
        } else {
            line += ": applied element-wise, preserving order";
        }
        invariants.push_back(std::move(line));
    }
    return invariants;
}

/* -------------------------------------------------------------------------
 * Reference implementation
 * ---------------------------------------------------------------------- */

KernelFn reference_kernel(const KernelSpec& spec) {
    return [steps = spec.steps](const InputBuffer& in) -> OutputBuffer {
        OutputBuffer values = in;
        for (const KernelStep& step : steps) {
            switch (step.op) {
                case KernelOp::ScaleOffset:
                    for (std::int64_t& x : values) x = wrap(u(x) * u(step.a) + u(step.b));
                    break;
                case KernelOp::Clamp:
                    for (std::int64_t& x : values) x = std::clamp(x, step.a, step.b);
                    break;
                case KernelOp::PrefixSum: {
                    std::int64_t acc = 0;
                    for (std::int64_t& x : values) {
                        acc = wrap(u(acc) + u(x));
                        x = acc;
                    }
                    break;
                }
                case KernelOp::XorMix:
                    for (std::int64_t& x : values) {
                        x = wrap(u(x) ^ (u(x) >> static_cast<unsigned>(step.a)));
                    }
                    break;
                case KernelOp::RotateLeft:
                    for (std::int64_t& x : values) {
                        x = wrap(std::rotl(u(x), static_cast<int>(step.a)));
                    }
                    break;
                case KernelOp::WindowMax: {
                    const std::size_t width = step.width;
                    OutputBuffer out(values.size());
                    for (std::size_t i = 0; i < values.size(); ++i) {
                        const std::size_t lo = (i + 1 > width) ? i + 1 - width : 0;
                        std::int64_t best = values[lo];
                        for (std::size_t j = lo + 1; j <= i; ++j) best = std::max(best, values[j]);
                        out[i] = best;
                    }
                    values.swap(out);
                    break;
                }
                case KernelOp::SortAscending:
                    std::stable_sort(values.begin(), values.end());
                    break;
            }
        }
        return values;
    };
}

/* -------------------------------------------------------------------------
 * C++23 synthesis
 * ---------------------------------------------------------------------- */

KernelFn synthesize_cpp23_lowering(const KernelSpec& spec) {
    KernelFn pipeline = [](const InputBuffer& in) { return in; };
    for (const KernelStep& step : spec.steps) {
        KernelFn stage;
        switch (step.op) {
            case KernelOp::ScaleOffset:
                stage = [a = step.a, b = step.b](const InputBuffer& in) {
                    OutputBuffer out(in.size());
                    std::transform(in.begin(), in.end(), out.begin(), [a, b](std::int64_t x) {
                        return wrap(u(x) * u(a) + u(b));
                    });
                    return out;
                };
                break;
            case KernelOp::Clamp:
                stage = [a = step.a, b = step.b](const InputBuffer& in) {
                    OutputBuffer out(in.size());
                    std::transform(in.begin(), in.end(), out.begin(),
                                   [a, b](std::int64_t x) { return std::clamp(x, a, b); });
                    return out;
                };
                break;
            case KernelOp::PrefixSum:
                stage = [](const InputBuffer& in) {
                    OutputBuffer out(in.size());
                    std::inclusive_scan(in.begin(), in.end(), out.begin(),
                                        [](std::int64_t acc, std::int64_t x) {
                                            return wrap(u(acc) + u(x));
                                        },
                                        std::int64_t{0});
                    return out;
                };
                break;
            case KernelOp::XorMix:
                stage = [shift = static_cast<unsigned>(step.a)](const InputBuffer& in) {
                    OutputBuffer out(in.size());
                    std::transform(in.begin(), in.end(), out.begin(), [shift](std::int64_t x) {
                        return wrap(u(x) ^ (u(x) >> shift));
                    });
                    return out;
                };
                break;
            case KernelOp::RotateLeft:
                stage = [shift = static_cast<int>(step.a)](const InputBuffer& in) {
                    OutputBuffer out(in.size());
                    std::transform(in.begin(), in.end(), out.begin(), [shift](std::int64_t x) {
                        return wrap(std::rotl(u(x), shift));
                    });
                    return out;
                };
                break;
            case KernelOp::WindowMax:
                stage = [width = static_cast<std::size_t>(step.width)](const InputBuffer& in) {
                    OutputBuffer out(in.size());
                    std::deque<std::size_t> dq;
                    for (std::size_t i = 0; i < in.size(); ++i) {
                        while (!dq.empty() && in[dq.back()] <= in[i]) dq.pop_back();
                        dq.push_back(i);
                        while (dq.front() + width <= i) dq.pop_front();
                        out[i] = in[dq.front()];
                    }
                    return out;
                };
                break;
            case KernelOp::SortAscending:
                stage = [](const InputBuffer& in) {
                    OutputBuffer out = in;
                    std::sort(out.begin(), out.end());
                    return out;
                };
                break;
        }
        KernelFn next = [prev = std::move(pipeline), stage = std::move(stage)](
                            const InputBuffer& in) { return stage(prev(in)); };
        pipeline = std::move(next);
    }
    return pipeline;
}

std::string render_cpp23_source(const KernelSpec& spec) {
    bool needs_algorithm = false;
    bool needs_bit = false;
    bool needs_deque = false;
    bool needs_numeric = false;
    for (const KernelStep& step : spec.steps) {
        switch (step.op) {
            case KernelOp::Clamp:
            case KernelOp::SortAscending:
                needs_algorithm = true;
                break;
            case KernelOp::RotateLeft:
                needs_bit = true;
                needs_algorithm = true; // std::rotl lives in <bit>; transform in <algorithm>
                break;
            case KernelOp::WindowMax:
                needs_deque = true;
                break;
            case KernelOp::PrefixSum:
                needs_numeric = true;
                break;
            default:
                break;
        }
    }

    const std::string fn = cpp_identifier(spec.symbol);
    std::ostringstream os;
    os << "// Clean-room synthesized C++23 kernel: " << spec.symbol << "\n";
    os << "// Generated from behavioral Spec IR (ops, bounds, invariants only).\n";
    os << "// No source text was copied into this file.\n";
    if (needs_algorithm) os << "#include <algorithm>\n";
    if (needs_bit) os << "#include <bit>\n";
    os << "#include <cstdint>\n";
    if (needs_deque) os << "#include <deque>\n";
    if (needs_numeric) os << "#include <numeric>\n";
    os << "#include <vector>\n\n";
    os << "namespace cyber::cleanroom {\n\n";
    os << "std::vector<std::int64_t> " << fn
       << "(const std::vector<std::int64_t>& in) {\n";
    os << "    std::vector<std::int64_t> v = in;\n";
    for (std::size_t i = 0; i < spec.steps.size(); ++i) {
        const KernelStep& step = spec.steps[i];
        os << "    // step " << (i + 1) << '/' << spec.steps.size() << ": "
           << kernel_op_name(step.op);
        switch (step.op) {
            case KernelOp::ScaleOffset:
                os << " a=" << step.a << " b=" << step.b << "\n";
                os << "    for (std::int64_t& x : v) {\n";
                os << "        x = static_cast<std::int64_t>(static_cast<std::uint64_t>(x) * "
                   << cpp_u64(u(step.a)) << " + " << cpp_u64(u(step.b)) << ");\n";
                os << "    }\n";
                break;
            case KernelOp::Clamp:
                os << " lo=" << step.a << " hi=" << step.b << "\n";
                os << "    for (std::int64_t& x : v) {\n";
                os << "        x = std::clamp(x, " << cpp_i64(step.a) << ", " << cpp_i64(step.b)
                   << ");\n";
                os << "    }\n";
                break;
            case KernelOp::PrefixSum:
                os << "\n";
                os << "    {\n";
                os << "        std::int64_t acc = 0;\n";
                os << "        for (std::int64_t& x : v) {\n";
                os << "            acc = static_cast<std::int64_t>(static_cast<std::uint64_t>(acc) "
                      "+ static_cast<std::uint64_t>(x));\n";
                os << "            x = acc;\n";
                os << "        }\n";
                os << "    }\n";
                break;
            case KernelOp::XorMix:
                os << " shift=" << step.a << "\n";
                os << "    for (std::int64_t& x : v) {\n";
                os << "        x = static_cast<std::int64_t>(static_cast<std::uint64_t>(x) ^ "
                      "(static_cast<std::uint64_t>(x) >> "
                   << step.a << "u));\n";
                os << "    }\n";
                break;
            case KernelOp::RotateLeft:
                os << " shift=" << step.a << "\n";
                os << "    for (std::int64_t& x : v) {\n";
                os << "        x = static_cast<std::int64_t>(std::rotl(static_cast<std::uint64_t>(x), "
                   << step.a << "));\n";
                os << "    }\n";
                break;
            case KernelOp::WindowMax:
                os << " width=" << step.width << " (monotonic deque)\n";
                os << "    {\n";
                os << "        const std::size_t w = " << step.width << ";\n";
                os << "        std::deque<std::size_t> dq;\n";
                os << "        std::vector<std::int64_t> out(v.size());\n";
                os << "        for (std::size_t i = 0; i < v.size(); ++i) {\n";
                os << "            while (!dq.empty() && v[dq.back()] <= v[i]) dq.pop_back();\n";
                os << "            dq.push_back(i);\n";
                os << "            while (dq.front() + w <= i) dq.pop_front();\n";
                os << "            out[i] = v[dq.front()];\n";
                os << "        }\n";
                os << "        v.swap(out);\n";
                os << "    }\n";
                break;
            case KernelOp::SortAscending:
                os << " (signed ascending)\n";
                os << "    std::sort(v.begin(), v.end());\n";
                break;
        }
    }
    os << "    return v;\n";
    os << "}\n\n";
    os << "} // namespace cyber::cleanroom\n";
    return os.str();
}

/* -------------------------------------------------------------------------
 * Differential I/O equivalence oracle
 * ---------------------------------------------------------------------- */

std::vector<InputBuffer> make_differential_corpus(const KernelSpec& spec,
                                                 std::uint32_t fuzz_cases,
                                                 std::uint64_t seed) {
    std::vector<InputBuffer> corpus;

    std::size_t max_width = 1;
    for (const KernelStep& step : spec.steps) {
        if (step.op == KernelOp::WindowMax) {
            max_width = std::max<std::size_t>(max_width, step.width);
        }
    }

    std::vector<std::size_t> lengths = {0, 1, 2, 3, 7, 8, 16};
    lengths.push_back(max_width > 1 ? max_width - 1 : 0);
    lengths.push_back(max_width);
    lengths.push_back(max_width + 1);
    std::sort(lengths.begin(), lengths.end());
    lengths.erase(std::unique(lengths.begin(), lengths.end()), lengths.end());

    const std::int64_t lo = std::numeric_limits<std::int64_t>::min();
    const std::int64_t hi = std::numeric_limits<std::int64_t>::max();
    for (std::size_t len : lengths) {
        InputBuffer zeros(len, 0);
        InputBuffer ascending(len);
        std::iota(ascending.begin(), ascending.end(), std::int64_t{0});
        InputBuffer descending = ascending;
        std::reverse(descending.begin(), descending.end());
        InputBuffer extremes(len);
        for (std::size_t i = 0; i < len; ++i) extremes[i] = (i & 1u) != 0 ? hi : lo;
        InputBuffer constant(len, 42);
        corpus.push_back(std::move(zeros));
        corpus.push_back(std::move(ascending));
        corpus.push_back(std::move(descending));
        corpus.push_back(std::move(extremes));
        corpus.push_back(std::move(constant));
    }

    SplitMix64 rng{seed};
    for (std::uint32_t k = 0; k < fuzz_cases; ++k) {
        std::size_t len = static_cast<std::size_t>(rng.next() % 17u);
        if ((rng.next() & 7u) == 0) len = 0;
        InputBuffer buffer(len);
        for (std::int64_t& value : buffer) value = random_value(rng);
        corpus.push_back(std::move(buffer));
    }
    return corpus;
}

DifferentialReport run_differential_oracle(const KernelFn& reference,
                                           const KernelFn& candidate,
                                           const std::vector<InputBuffer>& corpus) {
    DifferentialReport report;
    report.cases = static_cast<std::uint32_t>(corpus.size());
    for (std::size_t i = 0; i < corpus.size(); ++i) {
        OutputBuffer expected;
        try {
            expected = reference(corpus[i]);
        } catch (const std::exception& error) {
            if (report.mismatches.size() < 8) {
                report.mismatches.push_back("case " + std::to_string(i) + ": reference threw: " +
                                            error.what());
            }
            continue;
        }
        OutputBuffer actual;
        try {
            actual = candidate(corpus[i]);
        } catch (const std::exception& error) {
            if (report.mismatches.size() < 8) {
                report.mismatches.push_back("case " + std::to_string(i) + ": candidate threw: " +
                                            error.what());
            }
            continue;
        }
        if (expected == actual) {
            ++report.exact_matches;
            continue;
        }
        if (report.mismatches.size() < 8) {
            std::size_t at = 0;
            while (at < expected.size() && at < actual.size() && expected[at] == actual[at]) ++at;
            report.mismatches.push_back(
                "case " + std::to_string(i) + " len=" + std::to_string(corpus[i].size()) +
                " first-diff@" + std::to_string(at) + " expected=" + describe_buffer(expected) +
                " actual=" + describe_buffer(actual));
        }
    }
    return report;
}

/* -------------------------------------------------------------------------
 * Plan 20 §6 port discipline
 * ---------------------------------------------------------------------- */

const char* port_oracle_kind_name(PortOracleKind kind) noexcept {
    switch (kind) {
        case PortOracleKind::Unbound:              return "unbound";
        case PortOracleKind::IndependentAlgorithm: return "independent-algorithm";
        case PortOracleKind::ExternalFixture:      return "external-fixture";
        case PortOracleKind::SameCodeScalarTwin:   return "same-code-scalar-twin";
    }
    return "unknown";
}

std::string PortDispatchAttestation::state() const {
    if (advertised_avx2) {
        /* Plan 20 §6.2: an advertised AVX2 kernel must show
         * avx2_calls > 0 AND scalar_calls == 0, backed by a CPUID/XCR0
         * receipt.  Scalar is oracle/control only. */
        if (host_receipt.empty()) return "RED:dispatch-unattested:no-host-receipt";
        if (avx2_calls == 0) return "RED:dispatch-unattested:avx2-zero";
        if (scalar_calls != 0) return "RED:dispatch-unattested:scalar-calls";
        if (fixed_point && wide_reference.empty()) {
            return "NODATA:fixed-point-wide-reference-absent";
        }
        return "ATTESTED:avx2-only";
    }
    if (fixed_point) {
        /* A fixed-point port needs a wide reference and a saturation ledger;
         * neither is measured by the I/O oracle alone. */
        if (wide_reference.empty()) return "NODATA:fixed-point-wide-reference-absent";
        return "NODATA:fixed-point-parity-unmeasured";
    }
    /* Typed absence: this port has no AVX2 dispatch to attest.  Never "ok". */
    return "NODATA:not-an-avx2-port";
}

std::vector<PortAssumption> port_assumption_rows(std::string_view source_lang) {
    const std::string lang = lower_ascii(source_lang);
    std::vector<PortAssumption> rows;
    auto row = [&rows](std::string id, std::string assumption, std::string risk,
                      std::string discharge) {
        PortAssumption r;
        r.id = std::move(id);
        r.source_assumption = std::move(assumption);
        r.risk = std::move(risk);
        r.discharge = std::move(discharge);
        r.discharged = true;
        rows.push_back(std::move(r));
    };

    if (lang == "python" || lang == "py") {
        row("python-arbitrary-precision-int",
            "Python integers are arbitrary precision",
            "C++ int64 is fixed width and signed overflow is undefined behavior",
            "the kernel semantics are specified as wrapping two's complement: every "
            "operation is performed in uint64 and converted back; no saturation is assumed");
        row("python-gil-and-refcount",
            "execution is serialized by the GIL and objects are reference counted",
            "C++ has no GIL and no reference counting",
            "the ported kernel is a pure single-threaded function over value types: no "
            "shared mutable state, no cross-thread hand-off and no GC-visible identity");
        row("python-dynamic-typing",
            "values are dynamically typed",
            "a wrong dynamic type becomes undefined behavior instead of a runtime error",
            "the Spec IR validates op tags and parameter ranges before synthesis and the "
            "buffers are a single concrete int64 type");
    } else if (lang == "rust" || lang == "rs") {
        row("rust-ownership-borrow",
            "the borrow checker enforces &mut exclusivity",
            "C++ does not prevent aliasing",
            "the kernel copies its input and returns a fresh buffer: no two references "
            "alias a mutation");
        row("rust-u128-wrapping",
            "u128 exists and wrapping arithmetic is defined",
            "C++ has no standard u128 and signed overflow is undefined behavior",
            "arithmetic is explicit uint64 wrapping converted to int64; no signed "
            "overflow occurs and no u128 width is assumed");
        row("rust-drop-order",
            "Drop runs in a defined order",
            "destructor order differs in C++",
            "the port owns only std::vector<int64_t> and std::function closures with no "
            "observable destructor ordering");
    } else if (lang == "typescript" || lang == "ts" || lang == "javascript" || lang == "js" ||
               lang == "tsx" || lang == "jsx") {
        row("ts-async-event-loop",
            "promises and the event loop define ordering",
            "C++ has a different concurrency model",
            "the kernel is synchronous: no promises, no event loop and no cancellation");
        row("ts-structural-typing",
            "types are structural",
            "nominal versus structural mismatch",
            "op tags are validated and buffers have one concrete int64 type; no "
            "structural coercion is relied on");
    } else if (lang == "csharp" || lang == "cs" || lang == "c#") {
        row("csharp-checked-arithmetic",
            "the checked/unchecked context decides overflow behavior",
            "the default context differs and can throw or wrap silently",
            "wrapping is explicit through uint64; no reliance on the default checked "
            "context and no exception path for overflow");
        row("csharp-gc-reference-semantics",
            "objects have reference identity and finalizers",
            "value versus reference identity differs",
            "only value types (int64 and buffers) cross the boundary; no object identity "
            "or finalizer is observed");
    } else if (lang == "go" || lang == "golang") {
        row("go-goroutines-channels",
            "goroutines, channels and select define concurrency",
            "C++ has a different scheduling model",
            "the kernel is a single-threaded pure function: no goroutines, channels or "
            "select");
        row("go-defer-panic",
            "defer and panic define unwinding",
            "unwind semantics differ",
            "the kernel has no panics or defers; the oracle catches exceptions per case");
    } else if (lang == "c" || lang == "cpp" || lang == "c++" || lang == "cxx" ||
               lang == "cc" || lang == "hpp") {
        row("cpp-signed-overflow-ub",
            "signed overflow is undefined behavior",
            "optimizer assumptions can change the result",
            "every arithmetic step goes through unsigned intermediates and converts "
            "back; no signed overflow is evaluated");
        row("cpp-aliasing",
            "restrict/aliasing rules permit optimization",
            "an aliased input and output can corrupt the result",
            "the input is copied and the output buffer is distinct; no pointer aliases");
    }
    return rows;
}

PortAssumptionLedger build_port_assumption_ledger(
    const TranspileJob& job,
    const KernelSpec& spec,
    const std::vector<PortAssumption>& additional) {
    PortAssumptionLedger ledger;
    ledger.source_lang = job.source_lang;
    ledger.target_lang = job.target_lang;
    ledger.symbol_uid = job.source_symbol_uid;
    ledger.rows = port_assumption_rows(job.source_lang);
    ledger.rows.insert(ledger.rows.end(), additional.begin(), additional.end());
    (void)spec; /* the rows are per-language; the spec is the port's subject */

    std::vector<PortAssumption> sorted = ledger.rows;
    std::sort(sorted.begin(), sorted.end(),
              [](const PortAssumption& a, const PortAssumption& b) { return a.id < b.id; });

    std::vector<std::string> fields;
    fields.reserve(sorted.size() * 5);
    for (const PortAssumption& row : sorted) {
        fields.push_back(row.id);
        fields.push_back(row.source_assumption);
        fields.push_back(row.risk);
        fields.push_back(row.discharge);
        fields.push_back(row.discharged ? "1" : "0");
    }
    ledger.root_sha256 = framed_digest("PORT-LEDGER1", fields);

    if (sorted.empty()) {
        ledger.state = "NODATA:port-spec-missing";
        return ledger;
    }
    for (const PortAssumption& row : sorted) {
        if (malformed_assumption(row)) {
            ledger.state = "NODATA:port-spec-missing";
            return ledger;
        }
        if (!row.discharged) {
            ledger.state = "RED:port-assumption-undischarged:" + row.id;
            return ledger;
        }
    }
    ledger.state = "OK:port-ledger";
    return ledger;
}

std::string PortAssumptionLedger::to_canonical_json() const {
    std::string out = "{\"source_lang\":\"" + json_escape(source_lang) +
                      "\",\"target_lang\":\"" + json_escape(target_lang) +
                      "\",\"symbol_uid\":\"" + json_escape(symbol_uid) +
                      "\",\"state\":\"" + json_escape(state) +
                      "\",\"root_sha256\":\"" + root_sha256 + "\",\"rows\":[";
    for (std::size_t i = 0; i < rows.size(); ++i) {
        const PortAssumption& row = rows[i];
        if (i != 0) out.push_back(',');
        out += "{\"id\":\"" + json_escape(row.id) +
               "\",\"source_assumption\":\"" + json_escape(row.source_assumption) +
               "\",\"risk\":\"" + json_escape(row.risk) +
               "\",\"discharge\":\"" + json_escape(row.discharge) +
               "\",\"discharged\":" + (row.discharged ? "true" : "false") + "}";
    }
    out += "]}";
    return out;
}

PortOracleBinding bind_port_oracle(const PortAssumptionLedger& ledger,
                                   PortOracleKind kind,
                                   const KernelSpec& spec,
                                   const DifferentialReport& report,
                                   const std::vector<InputBuffer>& corpus,
                                   const KernelFn& candidate,
                                   const std::vector<ExternalFixtureCase>& external_fixture,
                                   const PortDispatchAttestation& dispatch) {
    PortOracleBinding binding;
    binding.kind = kind;
    binding.dispatch = dispatch;
    switch (kind) {
        case PortOracleKind::IndependentAlgorithm:
            binding.oracle_id = "naive-loop-reference-vs-stl-closure-lowering";
            break;
        case PortOracleKind::ExternalFixture:
            binding.oracle_id = "hand-computed-external-fixture";
            break;
        case PortOracleKind::SameCodeScalarTwin:
            binding.oracle_id = "same-code-scalar-twin";
            break;
        case PortOracleKind::Unbound:
            binding.oracle_id = "unbound";
            break;
    }

    if (kind == PortOracleKind::ExternalFixture) {
        binding.external_fixture_cases =
            static_cast<std::uint32_t>(external_fixture.size());
        for (const ExternalFixtureCase& fixture : external_fixture) {
            try {
                if (candidate(fixture.input) == fixture.expected) {
                    ++binding.external_fixture_matches;
                }
            } catch (const std::exception&) {
                /* a throwing candidate is a mismatch, never an abort */
            }
        }
    }

    const std::string dispatch_state = dispatch.state();
    const bool dispatch_red = dispatch_state.rfind("RED:", 0) == 0;
    binding.evidence_sha256 = framed_digest(
        "PORT-ORACLE1",
        {port_oracle_kind_name(kind), binding.oracle_id, to_behavioral_spec_json(spec),
         corpus_digest(corpus), std::to_string(report.cases),
         std::to_string(report.exact_matches),
         std::to_string(binding.external_fixture_cases),
         std::to_string(binding.external_fixture_matches), dispatch_state,
         ledger.state, ledger.root_sha256});

    if (ledger.state != "OK:port-ledger") {
        binding.state = "NODATA:port-ledger-not-ok";
        return binding;
    }
    if (kind == PortOracleKind::SameCodeScalarTwin) {
        /* Agreement of a twin with itself is consistency, never correctness.
         * A disagreement is a real divergence and reported as such. */
        binding.consistent = report.all_match();
        binding.state = binding.consistent ? "CONSISTENT-BUT-UNSOUND" : "RED:io-divergence";
        return binding;
    }
    if (kind == PortOracleKind::Unbound) {
        binding.state = "NODATA:oracle-unbound";
        return binding;
    }
    if (dispatch_red) {
        binding.state = dispatch_state;
        return binding;
    }
    if (report.cases == 0) {
        binding.state = "NODATA:empty-corpus";
        return binding;
    }
    if (!report.all_match()) {
        binding.state = "RED:io-divergence";
        return binding;
    }
    if (kind == PortOracleKind::ExternalFixture) {
        if (external_fixture.empty()) {
            binding.state = "NODATA:external-fixture-absent";
        } else if (binding.external_fixture_matches != binding.external_fixture_cases) {
            binding.state = "RED:external-fixture-mismatch:" +
                            std::to_string(binding.external_fixture_matches) + "/" +
                            std::to_string(binding.external_fixture_cases);
        } else {
            binding.state = "PASS:independent-oracle";
        }
        return binding;
    }
    binding.state = "PASS:independent-oracle";
    return binding;
}

/* -------------------------------------------------------------------------
 * Receipt and pipeline
 * ---------------------------------------------------------------------- */

std::string compute_receipt_sha256(const TransferReceipt& receipt) {
    std::string canonical = "transfer-receipt-v1;";
    auto field = [&canonical](std::string_view name, std::string_view value) {
        canonical.append(name);
        canonical.push_back('=');
        canonical.append(std::to_string(value.size()));
        canonical.push_back(':');
        canonical.append(value);
        canonical.push_back(';');
    };
    field("rights_cleared", receipt.rights_cleared ? "true" : "false");
    field("plagiarism_40char_clean", receipt.plagiarism_40char_clean ? "true" : "false");
    field("differential_cases", std::to_string(receipt.differential_cases));
    field("exact_io_matches", std::to_string(receipt.exact_io_matches));
    field("verdict", receipt.verdict);
    field("port_ledger_sha256", receipt.port_ledger_sha256);
    field("oracle_kind", receipt.oracle_kind);
    field("oracle_state", receipt.oracle_state);
    field("dispatch_state", receipt.dispatch_state);
    field("external_fixture_cases", std::to_string(receipt.external_fixture_cases));
    field("external_fixture_matches", std::to_string(receipt.external_fixture_matches));
    return core::sha256_hex(canonical);
}

TransferReceipt transpile_cleanroom(const CleanRoomSpecIr& ir,
                                    const TranspileJob& job,
                                    const TranspileOptions& options) {
    TransferReceipt receipt;

    // Seal every path, including every early refusal, with the same receipt hash.
    auto seal = [&receipt]() {
        receipt.receipt_sha256 = compute_receipt_sha256(receipt);
        return receipt;
    };

    // 1. RightsAndLicenseGate - default-deny + CopyleftGpl, before any other work.
    if (auto gate = rights_gate_for_transfer(ir.source_rights_class, job.target_rights); !gate) {
        receipt.verdict = std::string(kRedRightsDenied);
        return seal();
    }
    receipt.rights_cleared = true;

    if (job.target_lang != "cpp23") {
        receipt.verdict = std::string("NODATA:target-lang-unsupported");
        return seal();
    }

    // 2. SpecIrExtraction -> typed kernel spec (behavior only).
    auto spec = kernel_spec_from_ir(ir);
    if (!spec) {
        receipt.verdict = std::string(kRedInvalidSpec);
        return seal();
    }

    // 2b. Plan 20 §6.1 port assumption ledger. No ledger rows is
    // NODATA:port-spec-missing; an undischarged assumption is RED. Both write
    // zero bytes: a port is a semantic claim, not a syntax rewrite.
    const PortAssumptionLedger port_ledger = build_port_assumption_ledger(
        job, *spec, options.additional_port_assumptions);
    receipt.port_ledger_sha256 = port_ledger.root_sha256;
    if (port_ledger.state != "OK:port-ledger") {
        receipt.verdict = port_ledger.state;
        return seal();
    }

    // 3. TargetLangSynthesis.
    const KernelFn candidate = options.hook ? options.hook(*spec) : synthesize_cpp23_lowering(*spec);
    const KernelFn reference = reference_kernel(*spec);
    const std::string generated = render_cpp23_source(*spec);

    // 4. CleanRoom40CharFirewall. No source text means no evidence: NODATA, not a pass.
    if (options.firewall_source_text.empty()) {
        receipt.verdict = std::string(kNodataFirewallSource);
        return seal();
    }
    std::string offending_run;
    if (!passes_40char_cleanroom_firewall(options.firewall_source_text, generated,
                                         &offending_run)) {
        receipt.verdict = std::string(kRedCleanroomViolation);
        return seal();
    }
    receipt.plagiarism_40char_clean = true;

    // 5. DifferentialIoEquivalenceOracle.
    const std::vector<InputBuffer> corpus =
        make_differential_corpus(*spec, options.fuzz_cases, options.seed);
    const DifferentialReport report = run_differential_oracle(reference, candidate, corpus);
    receipt.differential_cases = report.cases;
    receipt.exact_io_matches = report.exact_matches;

    // 5b. Plan 20 §6.2 oracle binding: the parity evidence is bound to an
    // oracle identity. The built-in lowering is a known independent algorithm;
    // a caller hook must declare its oracle (an undeclared hook is
    // NODATA:oracle-unbound, a same-code twin can never certify).
    const PortOracleKind oracle_kind =
        options.oracle_kind != PortOracleKind::Unbound
            ? options.oracle_kind
            : (options.hook ? PortOracleKind::Unbound
                            : PortOracleKind::IndependentAlgorithm);
    const PortOracleBinding binding =
        bind_port_oracle(port_ledger, oracle_kind, *spec, report, corpus, candidate,
                         options.external_fixture, options.dispatch);
    receipt.oracle_kind = port_oracle_kind_name(oracle_kind);
    receipt.oracle_state = binding.state;
    receipt.dispatch_state = binding.dispatch.state();
    receipt.external_fixture_cases = binding.external_fixture_cases;
    receipt.external_fixture_matches = binding.external_fixture_matches;

    if (!report.all_match()) {
        receipt.verdict = std::string(kRedIoDivergence);
        return seal();
    }
    if (binding.state.rfind("PASS:", 0) != 0) {
        receipt.verdict = binding.state;
        return seal();
    }

    // 6. Artifact write - the only filesystem mutation, after every gate.
    if (options.write_artifact) {
        if (job.target_repo_root.empty()) {
            receipt.verdict = std::string(kRedArtifactWrite);
            return seal();
        }
        std::error_code ec;
        std::filesystem::create_directories(job.target_repo_root, ec);
        if (ec) {
            receipt.verdict = std::string(kRedArtifactWrite);
            return seal();
        }
        const std::filesystem::path artifact =
            job.target_repo_root / (cpp_identifier(spec->symbol) + ".cpp");
        std::ofstream out(artifact, std::ios::binary | std::ios::trunc);
        out << generated;
        out.close();
        if (!out) {
            receipt.verdict = std::string(kRedArtifactWrite);
            return seal();
        }
    }

    receipt.verdict = std::string(kTranspiledCertified);
    return seal();
}

TransferReceipt run_port_oracle_probe() {
    KernelSpec spec;
    spec.symbol = "port_probe_kernel";
    spec.steps = {
        KernelStep{.op = KernelOp::ScaleOffset, .a = 3, .b = 7},
        KernelStep{.op = KernelOp::PrefixSum},
        KernelStep{.op = KernelOp::WindowMax, .a = 0, .b = 0, .width = 4},
        KernelStep{.op = KernelOp::SortAscending},
    };

    TranspileJob job;
    job.source_repo_uid = "port_probe";
    job.source_commit = "port_probe_commit";
    job.source_symbol_uid = spec.symbol;
    job.source_lang = "python";
    job.target_lang = "cpp23";
    job.clean_room_required = true;

    CleanRoomSpecIr ir;
    ir.ir_id = "cleanroom-ir:port_probe:" + spec.symbol;
    ir.source_repo_uid = job.source_repo_uid;
    ir.source_commit = job.source_commit;
    ir.source_rights_class = "OperatorOwned";
    ir.behavioral_spec_json = to_behavioral_spec_json(spec);
    ir.property_invariants = kernel_spec_invariants(spec);
    ir.ir_sha256 = compute_ir_sha256(ir);

    TranspileOptions options;
    options.write_artifact = false;
    options.fuzz_cases = 64;
    options.firewall_source_text =
        "def port_probe_kernel(values):\n"
        "    # behavioural contract only\n"
        "    return sorted(values)\n";
    return transpile_cleanroom(ir, job, options);
}

} // namespace cyber::transfer
