#include "cyber/hardware.hpp"

#include "cyber/core.hpp"
#include "cyber/platform.hpp"
#include "cyber/storage.hpp"
#include "cyber/substrate12d.hpp"

#if defined(__GNUC__) || defined(__clang__)
#include <cpuid.h>
#endif

#include <dirent.h>
#include <unistd.h>
#if defined(__linux__)
#include <dlfcn.h>
#include <linux/perf_event.h>
#include <sys/syscall.h>
#endif

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cmath>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iomanip>
#include <limits>
#include <mutex>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace cyber::hardware {

namespace {

/* ------------------------------------------------------------------ CPUID */

struct CpuidRegs {
    uint32_t eax = 0;
    uint32_t ebx = 0;
    uint32_t ecx = 0;
    uint32_t edx = 0;
};

/* Thread-local test seam: nullptr in production. Detect_hardware_masked()
 * installs a mask only for the duration of its probe. */
thread_local const CpuidMask* t_cpuid_mask = nullptr;

bool cpuid_leaf(uint32_t leaf, uint32_t subleaf, CpuidRegs& out) noexcept {
#if defined(__GNUC__) || defined(__clang__)
    if (t_cpuid_mask != nullptr) {
        const CpuidMask& m = *t_cpuid_mask;
        if ((leaf == 0 && m.hide_leaf0) || (leaf == 1 && m.hide_leaf1) ||
            (leaf == 7 && m.hide_leaf7) ||
            ((leaf == 4 || leaf == 0x8000001Du) && m.hide_cache_leaves) ||
            (leaf == 0x80000000u && m.hide_extended_leaf) ||
            ((leaf == 0x1Fu || leaf == 0x0Bu) && m.hide_topology_leaves) ||
            (leaf == 0x16u && m.hide_freq_leaf)) {
            return false;
        }
    }
    uint32_t a = 0, b = 0, c = 0, d = 0;
    if (__get_cpuid_count(leaf, subleaf, &a, &b, &c, &d) == 0) return false;
    if (t_cpuid_mask != nullptr) {
        const CpuidMask& m = *t_cpuid_mask;
        if (leaf == 1) {
            if (m.clear_sse42) c &= ~(1u << 20);
            if (m.clear_osxsave) c &= ~(1u << 27);
            if (m.clear_avx) c &= ~(1u << 28);
            if (m.clear_fma) c &= ~(1u << 12);
        } else if (leaf == 7 && subleaf == 0) {
            if (m.clear_avx2) b &= ~(1u << 5);
            if (m.clear_avx512) b &= ~((1u << 16) | (1u << 30) | (1u << 31));
        }
    }
    out = CpuidRegs{a, b, c, d};
    return true;
#else
    (void)leaf;
    (void)subleaf;
    (void)out;
    return false;
#endif
}

uint64_t read_xcr0() noexcept {
#if defined(__GNUC__) || defined(__clang__)
    uint32_t eax = 0, edx = 0;
    __asm__ __volatile__("xgetbv" : "=a"(eax), "=d"(edx) : "c"(0));
    uint64_t value = (static_cast<uint64_t>(edx) << 32) | static_cast<uint64_t>(eax);
    if (t_cpuid_mask != nullptr) value &= t_cpuid_mask->xcr0_and;
    return value;
#else
    return 0;
#endif
}

/* -------------------------------------------------------------- sysfs I/O */

/* Every sysfs read goes through the platform seam: it owns the Linux file
 * open and the typed NODATA fallback on other OSes. The root authority is
 * cyber::platform::sysfs_root() (CYBER_SYSFS_ROOT override or "/sys"). */
bool read_text_file(const std::string& path, std::string& out) noexcept {
    std::string err;
    try {
        return cyber::platform::sysfs_text(path, &out, &err);
    } catch (...) {
        return false;
    }
}

/* Rooted sysfs path; an allocation failure yields "" which the reader rejects
 * as an empty path instead of escaping a noexcept caller. */
std::string sysfs_path(const std::string& suffix) noexcept {
    try {
        return cyber::platform::sysfs_root() + suffix;
    } catch (...) {
        return {};
    }
}

bool meminfo_kib(const std::string& text, std::string_view key, uint64_t& out) noexcept {
    size_t pos = 0;
    while (pos < text.size()) {
        size_t eol = text.find('\n', pos);
        if (eol == std::string::npos) eol = text.size();
        const std::string_view line(text.data() + pos, eol - pos);
        if (line.size() >= key.size() && line.substr(0, key.size()) == key &&
            (line.size() == key.size() || line[key.size()] == ':' || line[key.size()] == ' ')) {
            size_t p = key.size();
            while (p < line.size() && (line[p] < '0' || line[p] > '9')) ++p;
            uint64_t value = 0;
            bool any = false;
            while (p < line.size() && line[p] >= '0' && line[p] <= '9') {
                value = value * 10 + static_cast<uint64_t>(line[p] - '0');
                ++p;
                any = true;
            }
            if (any) {
                out = value;
                return true;
            }
            return false;
        }
        pos = eol + 1;
    }
    return false;
}

bool parse_u64_text(std::string_view text, uint64_t& out) noexcept {
    size_t i = 0;
    while (i < text.size() && (text[i] == ' ' || text[i] == '\t')) ++i;
    uint64_t value = 0;
    bool any = false;
    while (i < text.size() && text[i] >= '0' && text[i] <= '9') {
        value = value * 10 + static_cast<uint64_t>(text[i] - '0');
        ++i;
        any = true;
    }
    if (!any) return false;
    out = value;
    return true;
}

/* Parses the sysfs cache "size" form, e.g. "32K", "512K", "8192K". */
bool parse_scaled_size(std::string_view text, uint64_t& out) noexcept {
    uint64_t value = 0;
    if (!parse_u64_text(text, value)) return false;
    size_t i = 0;
    while (i < text.size() && (text[i] == ' ' || text[i] == '\t')) ++i;
    while (i < text.size() && text[i] >= '0' && text[i] <= '9') ++i;
    uint64_t scale = 1;
    if (i < text.size()) {
        if (text[i] == 'K' || text[i] == 'k') scale = 1024ULL;
        else if (text[i] == 'M' || text[i] == 'm') scale = 1024ULL * 1024ULL;
        else if (text[i] == 'G' || text[i] == 'g') scale = 1024ULL * 1024ULL * 1024ULL;
    }
    out = value * scale;
    return true;
}

/* "0-15", "0,8", "0-3,8-11" -> the CPUs they name, in ascending order.
 * A malformed token is skipped rather than guessed. */
std::vector<uint32_t> parse_cpu_list(std::string_view text) noexcept {
    std::vector<uint32_t> cpus;
    size_t i = 0;
    while (i < text.size()) {
        while (i < text.size() && (text[i] == ',' || text[i] == ' ' || text[i] == '\n')) ++i;
        if (i >= text.size()) break;
        uint64_t first = 0;
        bool any = false;
        while (i < text.size() && text[i] >= '0' && text[i] <= '9') {
            first = first * 10 + static_cast<uint64_t>(text[i] - '0');
            ++i;
            any = true;
        }
        if (!any) {
            ++i;
            continue;
        }
        if (i < text.size() && text[i] == '-') {
            ++i;
            uint64_t last = 0;
            bool any_last = false;
            while (i < text.size() && text[i] >= '0' && text[i] <= '9') {
                last = last * 10 + static_cast<uint64_t>(text[i] - '0');
                ++i;
                any_last = true;
            }
            if (any_last && last >= first) {
                for (uint64_t cpu = first; cpu <= last; ++cpu) {
                    cpus.push_back(static_cast<uint32_t>(cpu));
                }
            }
        } else {
            cpus.push_back(static_cast<uint32_t>(first));
        }
    }
    return cpus;
}

/* Number of CPUs named by a sysfs CPU list. */
uint32_t count_cpu_list(std::string_view text) noexcept {
    return static_cast<uint32_t>(parse_cpu_list(text).size());
}

/* CPUID deterministic-cache leaves (Intel leaf 4, AMD leaf 0x8000001D). Both
 * use the same register layout. */
void probe_cpuid_caches(HardwareCaps& caps, uint32_t leaf) noexcept {
    for (uint32_t sub = 0; sub < 16; ++sub) {
        CpuidRegs r{};
        if (!cpuid_leaf(leaf, sub, r)) break;
        const uint32_t type = r.eax & 0x1Fu;
        if (type == 0) break;
        const uint32_t level = (r.eax >> 5) & 0x7u;
        const uint64_t line  = static_cast<uint64_t>(r.ebx & 0xFFFu) + 1;
        const uint64_t parts = static_cast<uint64_t>((r.ebx >> 12) & 0x3FFu) + 1;
        const uint64_t ways  = static_cast<uint64_t>((r.ebx >> 22) & 0x3FFu) + 1;
        const uint64_t sets  = static_cast<uint64_t>(r.ecx) + 1;
        const uint64_t share = static_cast<uint64_t>((r.eax >> 14) & 0xFFFu) + 1;
        const uint64_t size  = line * parts * ways * sets;

        CacheId id = CacheId::Count;
        if (level == 1) {
            id = (type == 2) ? CacheId::L1i : CacheId::L1d;
        } else if (level == 2) {
            id = CacheId::L2;
        } else if (level == 3) {
            id = CacheId::L3;
        }
        if (id == CacheId::Count) continue;

        CacheLevelInfo& info = caps.caches[static_cast<size_t>(id)];
        if (info.measured) continue;
        info.size_bytes    = size;
        info.line_size     = static_cast<uint32_t>(line);
        info.associativity = static_cast<uint32_t>(ways);
        info.sharing       = static_cast<uint32_t>(share);
        info.measured      = true;
    }
}

/* sysfs carries the same geometry on every Linux host, plus the fields CPUID
 * does not expose directly (line size is repeated, sharing is a CPU list).
 * CPUID remains the fallback for any field sysfs does not supply. */
void merge_sysfs_cache(HardwareCaps& caps) noexcept {
    SysfsCacheGeometry geometry;
    try {
        geometry = read_cache_geometry(sysfs_path("/devices/system/cpu"));
    } catch (...) {
        return;
    }
    for (size_t i = 0; i < kCacheLevelCount; ++i) {
        const CacheLevelInfo& src = geometry.levels[i];
        if (!src.measured) continue;
        CacheLevelInfo& dst = caps.caches[i];
        dst.size_bytes = src.size_bytes;
        dst.measured   = true;
        if (src.line_size != 0) dst.line_size = src.line_size;
        if (src.associativity != 0) dst.associativity = src.associativity;
        if (src.sharing != 0) dst.sharing = src.sharing;
    }
}

void finalize_cache_fields(HardwareCaps& caps) noexcept {
    const auto sync = [&](CacheId id, HwField size_field, HwField assoc_field,
                          HwField share_field) {
        const CacheLevelInfo& info = caps.caches[static_cast<size_t>(id)];
        if (!info.measured || info.size_bytes == 0) {
            caps.mark_nodata(size_field);
        } else {
            caps.nodata_fields[static_cast<size_t>(size_field)] = 0;
        }
        if (info.associativity == 0) caps.mark_nodata(assoc_field);
        else caps.nodata_fields[static_cast<size_t>(assoc_field)] = 0;
        if (info.sharing == 0) caps.mark_nodata(share_field);
        else caps.nodata_fields[static_cast<size_t>(share_field)] = 0;
    };
    sync(CacheId::L1d, HwField::L1dCache, HwField::L1dAssoc, HwField::L1dSharing);
    sync(CacheId::L1i, HwField::L1iCache, HwField::L1iAssoc, HwField::L1iSharing);
    sync(CacheId::L2,  HwField::L2Cache,  HwField::L2Assoc,  HwField::L2Sharing);
    sync(CacheId::L3,  HwField::L3Cache,  HwField::L3Assoc,  HwField::L3Sharing);

    caps.l1d_cache_bytes = caps.cache(CacheId::L1d).size_bytes;
    caps.l2_cache_bytes  = caps.cache(CacheId::L2).size_bytes;
    caps.l3_cache_bytes  = caps.cache(CacheId::L3).size_bytes;

    caps.cache_line_bytes = caps.cache(CacheId::L1d).line_size;
    if (caps.cache_line_bytes == 0) caps.cache_line_bytes = caps.cache(CacheId::L1i).line_size;
    if (caps.cache_line_bytes == 0) caps.mark_nodata(HwField::CacheLine);
    else caps.nodata_fields[static_cast<size_t>(HwField::CacheLine)] = 0;
}

uint32_t count_numa_nodes() noexcept {
    const std::string root = sysfs_path("/devices/system/node");
    if (root.empty()) return 0;
    DIR* dir = opendir(root.c_str());
    if (dir == nullptr) return 0;
    uint32_t count = 0;
    while (const dirent* entry = readdir(dir)) {
        if (std::strncmp(entry->d_name, "node", 4) != 0 || entry->d_name[4] == '\0') continue;
        bool numeric = true;
        for (const char* p = entry->d_name + 4; *p != '\0'; ++p) {
            if (*p < '0' || *p > '9') {
                numeric = false;
                break;
            }
        }
        if (numeric) ++count;
    }
    closedir(dir);
    return count;
}

/* Returns the number of readable thermal zones. `measured` is false only when
 * the thermal class itself is unreadable (typed NODATA, never a zero). */
uint32_t probe_thermal_zones(bool& measured) noexcept {
    measured = false;
    const std::string thermal_root = sysfs_path("/class/thermal");
    if (thermal_root.empty()) return 0;
    DIR* dir = opendir(thermal_root.c_str());
    if (dir == nullptr) return 0;
    measured = true;
    uint32_t count = 0;
    while (const dirent* entry = readdir(dir)) {
        if (std::strncmp(entry->d_name, "thermal_zone", 12) != 0) continue;
        const std::string temp = thermal_root + "/" + entry->d_name + "/temp";
        if (access(temp.c_str(), R_OK) == 0) ++count;
    }
    closedir(dir);
    return count;
}

bool probe_hugepage_2m(bool& measured) noexcept {
    std::string text;
    measured = read_text_file(sysfs_path("/kernel/mm/transparent_hugepage/enabled"), text);
    if (!measured) return false;
    return text.find("[never]") == std::string::npos;
}

/* 1 GiB hugepages are configured statically; their sysfs node is the probe. */
bool probe_hugepage_1g(bool& measured) noexcept {
    std::string text;
    measured = read_text_file(
        sysfs_path("/kernel/mm/hugepages/hugepages-1048576kB/nr_hugepages"), text);
    if (!measured) return false;
    uint64_t value = 0;
    return parse_u64_text(text, value) && value != 0;
}

/* RAPL (running average power limit) presence. If no powercap node is
 * readable the answer is NODATA, never "absent". */
bool probe_rapl(bool& measured) noexcept {
    static constexpr const char* kPaths[] = {
        "/class/powercap/intel-rapl",
        "/devices/virtual/powercap/intel-rapl",
        "/class/powercap/amd-rapl",
        "/devices/virtual/powercap/amd-rapl",
    };
    measured = false;
    for (const char* suffix : kPaths) {
        const std::string path = sysfs_path(suffix);
        if (path.empty()) continue;
        DIR* dir = opendir(path.c_str());
        if (dir == nullptr) continue;
        closedir(dir);
        measured = true;
        return true;
    }
    return false;
}

/* Base/max frequency in MHz: cpufreq sysfs first, then CPUID leaf 0x16. */
void probe_frequency(HardwareCaps& caps) noexcept {
    uint64_t khz = 0;
    std::string text;
    if (read_text_file(sysfs_path("/devices/system/cpu/cpu0/cpufreq/base_frequency"), text) &&
        parse_u64_text(text, khz) && khz != 0) {
        caps.base_freq_mhz = static_cast<uint32_t>(khz / 1000);
    }
    if (read_text_file(sysfs_path("/devices/system/cpu/cpu0/cpufreq/cpuinfo_max_freq"), text) &&
        parse_u64_text(text, khz) && khz != 0) {
        caps.max_freq_mhz = static_cast<uint32_t>(khz / 1000);
    }

    CpuidRegs r16{};
    if ((caps.base_freq_mhz == 0 || caps.max_freq_mhz == 0) && cpuid_leaf(0x16, 0, r16)) {
        const uint32_t base = r16.eax & 0xFFFFu;
        const uint32_t max  = r16.ebx & 0xFFFFu;
        if (caps.base_freq_mhz == 0 && base != 0) caps.base_freq_mhz = base;
        if (caps.max_freq_mhz == 0 && max != 0) caps.max_freq_mhz = max;
    }

    if (caps.base_freq_mhz == 0) caps.mark_nodata(HwField::BaseFreqMhz);
    if (caps.max_freq_mhz == 0) caps.mark_nodata(HwField::MaxFreqMhz);
}

void probe_topology_counts(uint32_t& threads_per_core, uint32_t& logical_per_pkg) noexcept {
    threads_per_core = 0;
    logical_per_pkg  = 0;
    const uint32_t leaves[2] = {0x1Fu, 0x0Bu};
    for (const uint32_t leaf : leaves) {
        for (uint32_t sub = 0; sub < 8; ++sub) {
            CpuidRegs regs{};
            if (!cpuid_leaf(leaf, sub, regs)) break;
            const uint32_t level_type = (regs.ecx >> 8) & 0xFFu;
            if (level_type == 0) break;
            const uint32_t count = regs.ebx & 0xFFFFu;
            if (level_type == 1) threads_per_core = count;
            else if (level_type == 2) logical_per_pkg = count;
        }
        if (threads_per_core != 0 || logical_per_pkg != 0) break;
    }
}

/* --------------------------------------------------------- canonical JSON */

std::string quote(std::string_view text) {
    std::string out;
    out.reserve(text.size() + 2);
    out.push_back('"');
    static constexpr char HEX[] = "0123456789abcdef";
    for (const char c : text) {
        const auto uc = static_cast<unsigned char>(c);
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (uc < 0x20) {
                    out += "\\u00";
                    out.push_back(HEX[(uc >> 4) & 0xFu]);
                    out.push_back(HEX[uc & 0xFu]);
                } else {
                    out.push_back(c);
                }
        }
    }
    out.push_back('"');
    return out;
}

std::string make_object(std::vector<std::pair<std::string, std::string>> fields) {
    std::sort(fields.begin(), fields.end(),
              [](const auto& a, const auto& b) { return a.first < b.first; });
    std::string out = "{";
    for (size_t i = 0; i < fields.size(); ++i) {
        if (i != 0) out.push_back(',');
        out.push_back('"');
        out += fields[i].first;
        out += "\":";
        out += fields[i].second;
    }
    out.push_back('}');
    return out;
}

std::string make_array(std::vector<std::string> values) {
    std::string out = "[";
    for (size_t i = 0; i < values.size(); ++i) {
        if (i != 0) out.push_back(',');
        out += values[i];
    }
    out.push_back(']');
    return out;
}

std::string hex64(uint64_t value) {
    static constexpr char HEX[] = "0123456789abcdef";
    std::string out = "0x";
    bool started = false;
    for (int shift = 60; shift >= 0; shift -= 4) {
        const unsigned digit = static_cast<unsigned>((value >> shift) & 0xFu);
        if (digit != 0 || started || shift == 0) {
            out.push_back(HEX[digit]);
            started = true;
        }
    }
    return out;
}

std::string bool_json(bool value) { return value ? "true" : "false"; }

std::string measured_or_nodata(const HardwareCaps& caps, HwField field, std::string value) {
    return caps.field_measured(field) ? std::move(value) : std::string("\"NODATA\"");
}

std::string canonical_capability_json(const HardwareCaps& caps) {
    std::vector<std::pair<std::string, std::string>> fields;

    fields.emplace_back("cache", make_object({
        {"l1d_kib", measured_or_nodata(caps, HwField::L1dCache, std::to_string(caps.l1d_cache_bytes / 1024))},
        {"l1i_kib", measured_or_nodata(caps, HwField::L1iCache,
                                        std::to_string(caps.cache(CacheId::L1i).size_bytes / 1024))},
        {"l2_kib",  measured_or_nodata(caps, HwField::L2Cache,  std::to_string(caps.l2_cache_bytes / 1024))},
        {"l3_kib",  measured_or_nodata(caps, HwField::L3Cache,  std::to_string(caps.l3_cache_bytes / 1024))},
        {"line",    measured_or_nodata(caps, HwField::CacheLine, std::to_string(caps.cache_line_bytes))},
        {"l1d_assoc", measured_or_nodata(caps, HwField::L1dAssoc,
                                         std::to_string(caps.cache(CacheId::L1d).associativity))},
        {"l1i_assoc", measured_or_nodata(caps, HwField::L1iAssoc,
                                         std::to_string(caps.cache(CacheId::L1i).associativity))},
        {"l2_assoc",  measured_or_nodata(caps, HwField::L2Assoc,
                                         std::to_string(caps.cache(CacheId::L2).associativity))},
        {"l3_assoc",  measured_or_nodata(caps, HwField::L3Assoc,
                                         std::to_string(caps.cache(CacheId::L3).associativity))},
        {"l1d_sharing", measured_or_nodata(caps, HwField::L1dSharing,
                                           std::to_string(caps.cache(CacheId::L1d).sharing))},
        {"l1i_sharing", measured_or_nodata(caps, HwField::L1iSharing,
                                           std::to_string(caps.cache(CacheId::L1i).sharing))},
        {"l2_sharing",  measured_or_nodata(caps, HwField::L2Sharing,
                                           std::to_string(caps.cache(CacheId::L2).sharing))},
        {"l3_sharing",  measured_or_nodata(caps, HwField::L3Sharing,
                                           std::to_string(caps.cache(CacheId::L3).sharing))},
    }));

    fields.emplace_back("family", measured_or_nodata(caps, HwField::Family, std::to_string(caps.family)));

    std::string avx512 = "\"NODATA\"";
    if (caps.field_measured(HwField::Avx512f) && caps.field_measured(HwField::Avx512bw) &&
        caps.field_measured(HwField::Avx512vl)) {
        avx512 = bool_json(caps.avx512f && caps.avx512bw && caps.avx512vl);
    }

    fields.emplace_back("isa", make_object({
        {"avx2",   measured_or_nodata(caps, HwField::Avx2,   bool_json(caps.avx2))},
        {"avx512", avx512},
        {"bmi2",   measured_or_nodata(caps, HwField::Bmi2,   bool_json(caps.bmi2))},
        {"fma",    measured_or_nodata(caps, HwField::Fma,    bool_json(caps.fma))},
        {"sha_ni", measured_or_nodata(caps, HwField::ShaNi,  bool_json(caps.sha_ni))},
        {"sse42",  measured_or_nodata(caps, HwField::Sse42,  bool_json(caps.sse42))},
    }));

    fields.emplace_back("kind", quote("hardware_capability"));

    fields.emplace_back("frequency", make_object({
        {"base_mhz", measured_or_nodata(caps, HwField::BaseFreqMhz, std::to_string(caps.base_freq_mhz))},
        {"max_mhz",  measured_or_nodata(caps, HwField::MaxFreqMhz,  std::to_string(caps.max_freq_mhz))},
    }));

    fields.emplace_back("memory", make_object({
        {"available_mib", measured_or_nodata(caps, HwField::AvailableRam,
                                               std::to_string(caps.available_ram_bytes / (1024 * 1024)))},
        {"hugepage_1g",   measured_or_nodata(caps, HwField::Hugepage1g, bool_json(caps.hugepage_1g))},
        {"hugepage_2m",   measured_or_nodata(caps, HwField::Hugepage2m, bool_json(caps.hugepage_2m))},
        {"total_mib",     measured_or_nodata(caps, HwField::TotalRam,
                                               std::to_string(caps.total_ram_bytes / (1024 * 1024)))},
    }));

    fields.emplace_back("power", make_object({
        {"rapl", measured_or_nodata(caps, HwField::Rapl, bool_json(caps.rapl_present))},
    }));

    fields.emplace_back("rung", quote(isa_rung_name(best_rung(caps))));

    fields.emplace_back("model", measured_or_nodata(caps, HwField::Model, std::to_string(caps.model)));

    std::vector<std::string> nodata;
    for (size_t i = 0; i < kHwFieldCount; ++i) {
        if (caps.nodata_fields[i] != 0) {
            nodata.emplace_back(quote(hw_field_name(static_cast<HwField>(i))));
        }
    }
    std::sort(nodata.begin(), nodata.end());
    fields.emplace_back("nodata", make_array(std::move(nodata)));

    fields.emplace_back("stepping", measured_or_nodata(caps, HwField::Stepping, std::to_string(caps.stepping)));

    fields.emplace_back("thermal", make_object({
        {"present", measured_or_nodata(caps, HwField::ThermalSensor,
                                        bool_json(caps.thermal_sensor_present))},
        {"zones",   measured_or_nodata(caps, HwField::ThermalZones,
                                        std::to_string(caps.thermal_zone_count))},
    }));

    fields.emplace_back("topology", make_object({
        {"cores",      measured_or_nodata(caps, HwField::PhysicalCores, std::to_string(caps.physical_cores))},
        {"logical",    measured_or_nodata(caps, HwField::LogicalCores,  std::to_string(caps.logical_cores))},
        {"numa_nodes", measured_or_nodata(caps, HwField::NumaNodes,     std::to_string(caps.numa_nodes))},
        {"smt",        measured_or_nodata(caps, HwField::Smt,           bool_json(caps.smt))},
        {"threads_per_core", measured_or_nodata(caps, HwField::Smt,
                                                std::to_string(caps.threads_per_core))},
    }));

    fields.emplace_back("vendor", measured_or_nodata(caps, HwField::Vendor, quote(caps.vendor)));

    fields.emplace_back("xcr0", measured_or_nodata(caps, HwField::Xcr0, quote(hex64(caps.xcr0))));

    /* probe_sha256 is SHA-256 over the canonical document without itself. */
    const std::string body = make_object(fields);
    fields.emplace_back("probe_sha256", quote(core::sha256_hex(body)));
    return make_object(std::move(fields));
}

/* --------------------------------------------------- rung-level counters */

std::atomic<uint64_t> g_sse42_calls{0};
std::atomic<uint64_t> g_avx2_fma_calls{0};
std::atomic<uint64_t> g_avx512_calls{0};
std::atomic<uint32_t> g_rung_selected{0};
std::atomic<uint32_t> g_hardware_rung_selected{0};

} // namespace

/* ------------------------------------------------------------- field names */

std::string_view hw_field_name(HwField field) noexcept {
    switch (field) {
        case HwField::Vendor: return "vendor";
        case HwField::Family: return "family";
        case HwField::Model: return "model";
        case HwField::Stepping: return "stepping";
        case HwField::Sse42: return "sse42";
        case HwField::Avx: return "avx";
        case HwField::Avx2: return "avx2";
        case HwField::Fma: return "fma";
        case HwField::Bmi2: return "bmi2";
        case HwField::ShaNi: return "sha_ni";
        case HwField::Avx512f: return "avx512f";
        case HwField::Avx512bw: return "avx512bw";
        case HwField::Avx512vl: return "avx512vl";
        case HwField::Xcr0: return "xcr0";
        case HwField::L1dCache: return "l1d_cache";
        case HwField::L1iCache: return "l1i_cache";
        case HwField::L2Cache: return "l2_cache";
        case HwField::L3Cache: return "l3_cache";
        case HwField::CacheLine: return "cache_line";
        case HwField::L1dAssoc: return "l1d_assoc";
        case HwField::L1iAssoc: return "l1i_assoc";
        case HwField::L2Assoc: return "l2_assoc";
        case HwField::L3Assoc: return "l3_assoc";
        case HwField::L1dSharing: return "l1d_sharing";
        case HwField::L1iSharing: return "l1i_sharing";
        case HwField::L2Sharing: return "l2_sharing";
        case HwField::L3Sharing: return "l3_sharing";
        case HwField::LogicalCores: return "logical_cores";
        case HwField::PhysicalCores: return "physical_cores";
        case HwField::Smt: return "smt";
        case HwField::NumaNodes: return "numa_nodes";
        case HwField::PageSize: return "page_size";
        case HwField::Hugepage2m: return "hugepage_2m";
        case HwField::Hugepage1g: return "hugepage_1g";
        case HwField::TotalRam: return "total_ram";
        case HwField::AvailableRam: return "available_ram";
        case HwField::BaseFreqMhz: return "base_freq_mhz";
        case HwField::MaxFreqMhz: return "max_freq_mhz";
        case HwField::ThermalSensor: return "thermal_sensor";
        case HwField::ThermalZones: return "thermal_zones";
        case HwField::Rapl: return "rapl";
        case HwField::Count: break;
    }
    return "unknown";
}

std::string_view isa_rung_name(IsaRung rung) noexcept {
    switch (rung) {
        case IsaRung::Scalar: return "SCALAR";
        case IsaRung::Sse42: return "SSE4.2";
        case IsaRung::Avx2: return "AVX2";
        case IsaRung::Avx2Fma: return "AVX2_FMA";
        case IsaRung::Avx512: return "AVX512";
    }
    return "UNKNOWN";
}

/* ---------------------------------------------------------------- detect */

HardwareCaps detect_hardware_masked(const CpuidMask& mask) noexcept {
    const CpuidMask* previous = t_cpuid_mask;
    t_cpuid_mask = &mask;
    HardwareCaps caps = detect_hardware();
    t_cpuid_mask = previous;
    return caps;
}

HardwareCaps detect_hardware() noexcept {
    HardwareCaps caps;

#if defined(__GNUC__) || defined(__clang__)
    CpuidRegs r0{};
    if (cpuid_leaf(0, 0, r0)) {
        char vendor[13] = {};
        std::memcpy(vendor, &r0.ebx, 4);
        std::memcpy(vendor + 4, &r0.edx, 4);
        std::memcpy(vendor + 8, &r0.ecx, 4);
        caps.vendor = std::string(vendor);
        while (!caps.vendor.empty() &&
               (caps.vendor.back() == ' ' || caps.vendor.back() == '\0')) {
            caps.vendor.pop_back();
        }
    } else {
        caps.mark_nodata(HwField::Vendor);
    }

    CpuidRegs r1{};
    const bool have1 = cpuid_leaf(1, 0, r1);
    bool os_ymm = false;
    bool os_evex = false;
    if (have1) {
        caps.stepping = r1.eax & 0xFu;
        const uint32_t base_model  = (r1.eax >> 4) & 0xFu;
        const uint32_t base_family = (r1.eax >> 8) & 0xFu;
        const uint32_t ext_model   = (r1.eax >> 16) & 0xFu;
        const uint32_t ext_family  = (r1.eax >> 20) & 0xFFu;
        caps.family = (base_family == 0xFu) ? base_family + ext_family : base_family;
        caps.model  = (base_family == 0x6u || base_family == 0xFu)
                          ? ((ext_model << 4) | base_model)
                          : base_model;

        const bool osxsave = (r1.ecx & (1u << 27)) != 0;
        if (osxsave) {
            caps.xcr0 = read_xcr0();
        } else {
            caps.mark_nodata(HwField::Xcr0);
        }
        os_ymm  = (caps.xcr0 & 0x6u) == 0x6u;
        os_evex = (caps.xcr0 & 0xE0u) == 0xE0u;

        caps.sse42 = (r1.ecx & (1u << 20)) != 0;
        caps.avx   = ((r1.ecx & (1u << 28)) != 0) && os_ymm;
        caps.fma   = ((r1.ecx & (1u << 12)) != 0) && os_ymm;
    } else {
        caps.mark_nodata(HwField::Family);
        caps.mark_nodata(HwField::Model);
        caps.mark_nodata(HwField::Stepping);
        caps.mark_nodata(HwField::Sse42);
        caps.mark_nodata(HwField::Avx);
        caps.mark_nodata(HwField::Fma);
        caps.mark_nodata(HwField::Xcr0);
        caps.mark_nodata(HwField::Avx2);
        caps.mark_nodata(HwField::Avx512f);
        caps.mark_nodata(HwField::Avx512bw);
        caps.mark_nodata(HwField::Avx512vl);
    }

    CpuidRegs r7{};
    if (cpuid_leaf(7, 0, r7)) {
        caps.avx2 = ((r7.ebx & (1u << 5)) != 0) && os_ymm;
        caps.bmi2 = (r7.ebx & (1u << 8)) != 0;
        caps.sha_ni = (r7.ebx & (1u << 29)) != 0;
        const bool avx512_os = os_ymm && os_evex;
        caps.avx512f  = ((r7.ebx & (1u << 16)) != 0) && avx512_os;
        caps.avx512bw = ((r7.ebx & (1u << 30)) != 0) && avx512_os;
        caps.avx512vl = ((r7.ebx & (1u << 31)) != 0) && avx512_os;
    } else {
        caps.mark_nodata(HwField::Avx2);
        caps.mark_nodata(HwField::Bmi2);
        caps.mark_nodata(HwField::ShaNi);
        caps.mark_nodata(HwField::Avx512f);
        caps.mark_nodata(HwField::Avx512bw);
        caps.mark_nodata(HwField::Avx512vl);
    }

    /* Deterministic cache parameters: Intel leaf 4, AMD leaf 0x8000001D. */
    {
        CpuidRegs ext{};
        const bool have_ext = cpuid_leaf(0x80000000u, 0, ext);
        probe_cpuid_caches(caps, 4);
        if (have_ext && ext.eax >= 0x8000001Du) probe_cpuid_caches(caps, 0x8000001Du);
    }
#else
    for (size_t i = 0; i < kHwFieldCount; ++i) {
        caps.nodata_fields[i] = 1;
    }
#endif

    /* Leaf 4 is not present on every vendor; sysfs carries the same geometry
     * plus line size, associativity and sharing. */
    merge_sysfs_cache(caps);
    finalize_cache_fields(caps);

    /* Topology: CPUID gives threads/core; sysconf gives logical CPUs. */
    {
        uint32_t threads_per_core = 0;
        uint32_t logical_per_pkg  = 0;
        probe_topology_counts(threads_per_core, logical_per_pkg);

        if (threads_per_core == 0) {
            std::string siblings;
            if (read_text_file(
                    sysfs_path("/devices/system/cpu/cpu0/topology/thread_siblings_list"),
                    siblings)) {
                threads_per_core = count_cpu_list(siblings);
            }
        }

        const long online = sysconf(_SC_NPROCESSORS_ONLN);
        if (online > 0) {
            caps.logical_cores = static_cast<uint32_t>(online);
        } else {
            caps.mark_nodata(HwField::LogicalCores);
        }

        if (threads_per_core != 0) {
            caps.threads_per_core = threads_per_core;
            caps.smt              = threads_per_core > 1;
        } else {
            caps.mark_nodata(HwField::Smt);
        }

        if (caps.logical_cores != 0 && threads_per_core != 0) {
            if (logical_per_pkg != 0 && logical_per_pkg >= threads_per_core) {
                const uint32_t cores_per_pkg = logical_per_pkg / threads_per_core;
                uint32_t packages = caps.logical_cores / logical_per_pkg;
                if (packages == 0) packages = 1;
                caps.physical_cores = cores_per_pkg * packages;
            } else {
                caps.physical_cores = caps.logical_cores / threads_per_core;
            }
        } else {
            caps.mark_nodata(HwField::PhysicalCores);
        }
    }

    caps.numa_nodes = count_numa_nodes();
    if (caps.numa_nodes == 0) caps.mark_nodata(HwField::NumaNodes);

    {
        const long page = sysconf(_SC_PAGESIZE);
        if (page > 0) {
            caps.page_size = static_cast<uint32_t>(page);
        } else {
            caps.mark_nodata(HwField::PageSize);
        }
    }

    {
        bool measured = false;
        caps.hugepage_2m = probe_hugepage_2m(measured);
        if (!measured) caps.mark_nodata(HwField::Hugepage2m);

        measured = false;
        caps.hugepage_1g = probe_hugepage_1g(measured);
        if (!measured) caps.mark_nodata(HwField::Hugepage1g);

        measured = false;
        caps.rapl_present = probe_rapl(measured);
        if (!measured) caps.mark_nodata(HwField::Rapl);
    }

    probe_frequency(caps);

    {
        std::string meminfo;
        std::string meminfo_err;
        bool have_meminfo = false;
        try {
            have_meminfo = cyber::platform::proc_text("/proc/meminfo", &meminfo, &meminfo_err);
        } catch (...) {
            have_meminfo = false;
        }
        if (have_meminfo) {
            uint64_t kib = 0;
            if (meminfo_kib(meminfo, "MemTotal", kib)) {
                caps.total_ram_bytes = kib * 1024ULL;
            } else {
                caps.mark_nodata(HwField::TotalRam);
            }
            if (meminfo_kib(meminfo, "MemAvailable", kib)) {
                caps.available_ram_bytes = kib * 1024ULL;
            } else {
                caps.mark_nodata(HwField::AvailableRam);
            }
        } else {
            caps.mark_nodata(HwField::TotalRam);
            caps.mark_nodata(HwField::AvailableRam);
        }
    }

    {
        bool measured = false;
        caps.thermal_zone_count = probe_thermal_zones(measured);
        if (!measured) {
            caps.mark_nodata(HwField::ThermalSensor);
            caps.mark_nodata(HwField::ThermalZones);
        } else {
            caps.thermal_sensor_present = caps.thermal_zone_count != 0;
            if (!caps.thermal_sensor_present) caps.mark_nodata(HwField::ThermalSensor);
        }
    }

    return caps;
}

/* ============================================================================
 * Plan 30 §12.1 - reference-workstation envelope probes
 *
 * Each probe returns a measurement or an explicit NODATA:<reason>. An absent
 * sysfs path is never turned into a zero-sized cache, a 0.0 C temperature or
 * a 0 J energy reading.
 * ========================================================================== */

SysfsCacheGeometry read_cache_geometry(std::string_view cpu_sysfs_root) noexcept {
    SysfsCacheGeometry geometry;
    const std::string root(cpu_sysfs_root);
    uint32_t found = 0;
    for (int index = 0; index < 16; ++index) {
        const std::string base = root + "/cpu0/cache/index" + std::to_string(index) + "/";
        std::string level_text, type_text, size_text, line_text, ways_text, share_text;
        if (!read_text_file(base + "level", level_text)) continue;
        if (!read_text_file(base + "type", type_text)) continue;
        if (!read_text_file(base + "size", size_text)) continue;

        uint64_t level = 0;
        uint64_t bytes = 0;
        if (!parse_u64_text(level_text, level)) continue;
        if (!parse_scaled_size(size_text, bytes) || bytes == 0) continue;

        CacheId id = CacheId::Count;
        const bool instruction = type_text.find("Instruction") != std::string::npos;
        if (level == 1) {
            id = instruction ? CacheId::L1i : CacheId::L1d;
        } else if (level == 2) {
            id = CacheId::L2;
        } else if (level == 3) {
            id = CacheId::L3;
        }
        if (id == CacheId::Count) continue;

        CacheLevelInfo& info = geometry.levels[static_cast<size_t>(id)];
        info.size_bytes = bytes;
        info.measured   = true;
        ++found;

        uint64_t value = 0;
        if (read_text_file(base + "coherency_line_size", line_text) &&
            parse_u64_text(line_text, value) && value != 0) {
            info.line_size = static_cast<uint32_t>(value);
        }
        if (read_text_file(base + "ways_of_associativity", ways_text) &&
            parse_u64_text(ways_text, value) && value != 0) {
            info.associativity = static_cast<uint32_t>(value);
        }
        if (read_text_file(base + "shared_cpu_list", share_text)) {
            const uint32_t sharing = count_cpu_list(share_text);
            if (sharing != 0) info.sharing = sharing;
        }
    }
    if (found != 0) {
        geometry.measured = true;
        geometry.state = "MEASURED";
    }
    return geometry;
}

PhysicalCoreMap read_physical_core_map() noexcept {
    PhysicalCoreMap map;
    const std::string cpu_base = sysfs_path("/devices/system/cpu");
    if (cpu_base.empty()) return map;
    DIR* dir = opendir(cpu_base.c_str());
    if (dir == nullptr) return map;

    std::vector<uint32_t> cpu_ids;
    while (const dirent* entry = readdir(dir)) {
        if (std::strncmp(entry->d_name, "cpu", 3) != 0) continue;
        const char* p = entry->d_name + 3;
        if (*p == '\0') continue;
        uint32_t id = 0;
        bool numeric = true;
        for (; *p != '\0'; ++p) {
            if (*p < '0' || *p > '9') {
                numeric = false;
                break;
            }
            id = id * 10 + static_cast<uint32_t>(*p - '0');
        }
        if (numeric) cpu_ids.push_back(id);
    }
    closedir(dir);
    std::sort(cpu_ids.begin(), cpu_ids.end());
    if (cpu_ids.empty()) return map;

    struct RawCpu {
        uint32_t cpu        = 0;
        uint32_t package_id = 0;
        uint32_t core_id    = 0;
        bool     online     = false;
        std::vector<uint32_t> siblings;
    };
    std::vector<RawCpu> raw;
    raw.reserve(cpu_ids.size());
    for (const uint32_t cpu : cpu_ids) {
        const std::string cpu_root = cpu_base + "/cpu" + std::to_string(cpu);
        std::string core_text, package_text, siblings_text, online_text;
        if (!read_text_file(cpu_root + "/topology/core_id", core_text)) return map;
        if (!read_text_file(cpu_root + "/topology/physical_package_id", package_text)) return map;
        if (!read_text_file(cpu_root + "/topology/thread_siblings_list", siblings_text)) return map;

        RawCpu entry;
        entry.cpu = cpu;
        uint64_t value = 0;
        if (!parse_u64_text(core_text, value)) return map;
        entry.core_id = static_cast<uint32_t>(value);
        if (!parse_u64_text(package_text, value)) return map;
        entry.package_id = static_cast<uint32_t>(value);
        entry.siblings = parse_cpu_list(siblings_text);
        entry.online = true;
        if (read_text_file(cpu_root + "/online", online_text)) {
            if (parse_u64_text(online_text, value)) entry.online = value != 0;
        }
        raw.push_back(std::move(entry));
    }

    /* Dense 0-based physical ids over the unique (package, core) pairs. */
    std::vector<std::pair<uint32_t, uint32_t>> keys;
    keys.reserve(raw.size());
    for (const RawCpu& entry : raw) keys.emplace_back(entry.package_id, entry.core_id);
    std::sort(keys.begin(), keys.end());
    keys.erase(std::unique(keys.begin(), keys.end()), keys.end());

    map.cpus.reserve(raw.size());
    for (RawCpu& entry : raw) {
        LogicalCpuTopology cpu;
        cpu.cpu        = entry.cpu;
        cpu.package_id = entry.package_id;
        cpu.core_id    = entry.core_id;
        const auto it = std::lower_bound(keys.begin(), keys.end(),
                                        std::make_pair(entry.package_id, entry.core_id));
        cpu.physical_id = static_cast<uint32_t>(it - keys.begin());
        cpu.online      = entry.online;
        cpu.siblings    = std::move(entry.siblings);
        map.cpus.push_back(std::move(cpu));
    }

    map.logical_count  = static_cast<uint32_t>(map.cpus.size());
    map.physical_count = static_cast<uint32_t>(keys.size());
    std::vector<uint32_t> threads(map.physical_count, 0);
    std::vector<uint32_t> first(map.physical_count, std::numeric_limits<uint32_t>::max());
    for (const LogicalCpuTopology& cpu : map.cpus) {
        if (cpu.physical_id >= map.physical_count) continue;
        ++threads[cpu.physical_id];
        if (cpu.online) first[cpu.physical_id] = std::min(first[cpu.physical_id], cpu.cpu);
    }
    /* A core with no online thread keeps its lowest logical id as primary so
     * the field is never left unset. */
    for (const LogicalCpuTopology& cpu : map.cpus) {
        if (cpu.physical_id >= map.physical_count) continue;
        if (first[cpu.physical_id] == std::numeric_limits<uint32_t>::max()) {
            first[cpu.physical_id] = std::min(first[cpu.physical_id], cpu.cpu);
        }
    }
    for (LogicalCpuTopology& cpu : map.cpus) {
        cpu.primary = cpu.physical_id < first.size() && cpu.cpu == first[cpu.physical_id];
    }
    for (const uint32_t n : threads) map.max_threads_per_core = std::max(map.max_threads_per_core, n);
    map.measured = true;
    map.state    = "MEASURED";
    return map;
}

std::vector<uint32_t> avx2_pin_cpus(const PhysicalCoreMap& map) noexcept {
    std::vector<uint32_t> pins;
    if (!map.measured || map.physical_count == 0) return pins;
    std::vector<uint32_t> chosen(map.physical_count,
                                 std::numeric_limits<uint32_t>::max());
    for (const LogicalCpuTopology& cpu : map.cpus) {
        if (!cpu.online || cpu.physical_id >= chosen.size()) continue;
        chosen[cpu.physical_id] = std::min(chosen[cpu.physical_id], cpu.cpu);
    }
    for (const uint32_t cpu : chosen) {
        if (cpu != std::numeric_limits<uint32_t>::max()) pins.push_back(cpu);
    }
    std::sort(pins.begin(), pins.end());
    return pins;
}

/* ============================================================================
 * U14 - Thermal / energy / AVX2-throttle sampling (Plan 30 §12.1, §9.3.5)
 *
 * Every field is a measurement or an explicit absence.  A missing sensor is
 * NEVER reported as 0.0 C / 0 J: the sample carries NODATA:thermal-unreadable
 * and the consumer decides.  The policy constants are the reference
 * workstation contract:
 *
 *   step down concurrency  when T > 72.0 C   OR dT/dt > +1.5 C/s
 *   hard lockout + unload  when T >= 76.0 C
 *   AVX2 throttle          when cpufreq dropped by more than 15% of max
 *
 * The public types live in hardware.hpp so governor.cpp can consume
 * `thermal_admission(sample_thermal_energy())` without a private-TU view.
 * ========================================================================== */

namespace {

bool read_first_gpu_temp_c(std::string_view drm_root, double& out) noexcept {
    const std::string root(drm_root);
    DIR* drm = opendir(root.c_str());
    if (drm == nullptr) return false;
    bool found = false;
    double hottest = -1000.0;
    while (const dirent* card = readdir(drm)) {
        if (std::strncmp(card->d_name, "card", 4) != 0) continue;
        const std::string hwmon_root = root + "/" + card->d_name + "/device/hwmon";
        DIR* hw = opendir(hwmon_root.c_str());
        if (hw == nullptr) continue;
        while (const dirent* entry = readdir(hw)) {
            if (std::strncmp(entry->d_name, "hwmon", 5) != 0) continue;
            std::string text;
            uint64_t milli_c = 0;
            if (read_text_file(hwmon_root + "/" + entry->d_name + "/temp1_input", text) &&
                parse_u64_text(text, milli_c)) {
                const double c = static_cast<double>(milli_c) / 1000.0;
                if (!found || c > hottest) {
                    hottest = c;
                    found = true;
                }
            }
        }
        closedir(hw);
    }
    closedir(drm);
    if (found) out = hottest;
    return found;
}

std::vector<std::string> rapl_energy_paths(std::string_view powercap_root) {
    if (powercap_root.empty()) {
        const std::string root = sysfs_path("");
        return {
            root + "/class/powercap/intel-rapl/intel-rapl:0/energy_uj",
            root + "/devices/virtual/powercap/intel-rapl/intel-rapl:0/energy_uj",
            root + "/class/powercap/amd-rapl/amd-rapl:0/energy_uj",
        };
    }
    const std::string root(powercap_root);
    return {
        root + "/intel-rapl/intel-rapl:0/energy_uj",
        root + "/intel-rapl:0/energy_uj",
        root + "/amd-rapl/amd-rapl:0/energy_uj",
    };
}

bool read_cpufreq_mhz(std::string_view cpu_sysfs_root, uint32_t& current_mhz,
                      uint32_t& max_mhz) noexcept {
    const std::string root(cpu_sysfs_root);
    const std::string cpufreq = root + "/cpu0/cpufreq/";
    uint64_t khz = 0;
    std::string text;
    bool have_current = false;
    if (read_text_file(cpufreq + "scaling_cur_freq", text) &&
        parse_u64_text(text, khz) && khz != 0) {
        current_mhz = static_cast<uint32_t>(khz / 1000);
        have_current = true;
    } else if (read_text_file(cpufreq + "cpuinfo_cur_freq", text) &&
               parse_u64_text(text, khz) && khz != 0) {
        current_mhz = static_cast<uint32_t>(khz / 1000);
        have_current = true;
    }
    bool have_max = false;
    if (read_text_file(cpufreq + "cpuinfo_max_freq", text) &&
        parse_u64_text(text, khz) && khz != 0) {
        max_mhz = static_cast<uint32_t>(khz / 1000);
        have_max = true;
    }
    return have_current && have_max;
}

struct ThermalPrevious {
    std::mutex mutex;
    bool       have_prev = false;
    bool       prev_temp_available = false;
    double     prev_temp_c = 0.0;
    uint64_t   prev_energy_uj = 0;
    bool       prev_energy_available = false;
    uint64_t   prev_ns = 0;
};

ThermalPrevious& thermal_previous() noexcept {
    static ThermalPrevious prev;
    return prev;
}

} // namespace

ThermalReading read_gpu_temperature(std::string_view drm_root) noexcept {
    ThermalReading reading;
    double celsius = 0.0;
    if (!read_first_gpu_temp_c(drm_root, celsius)) return reading;
    if (celsius < 0.0 || celsius > 110.0) {
        reading.celsius = celsius;
        reading.state   = "NODATA:thermal-implausible";
        return reading;
    }
    reading.available = true;
    reading.celsius   = celsius;
    reading.state     = "MEASURED";
    return reading;
}

RaplReading read_rapl_energy(std::string_view powercap_root) noexcept {
    RaplReading reading;
    for (const std::string& path : rapl_energy_paths(powercap_root)) {
        std::string text;
        if (!read_text_file(path, text)) continue;
        uint64_t value = 0;
        if (!parse_u64_text(text, value)) continue;
        reading.available = true;
        reading.energy_uj = value;
        reading.state     = "MEASURED";
        std::string max_path(path);
        const size_t name = max_path.rfind("energy_uj");
        if (name != std::string::npos) {
            max_path.replace(name, std::strlen("energy_uj"), "max_energy_range_uj");
            std::string max_text;
            if (read_text_file(max_path, max_text)) {
                (void)parse_u64_text(max_text, reading.max_energy_range_uj);
            }
        }
        return reading;
    }
    return reading;
}

RaplSeries sample_rapl_series(uint32_t count, std::string_view powercap_root) noexcept {
    RaplSeries series;
    if (count == 0) {
        series.state = "NODATA:no-samples";
        return series;
    }
    bool have_prev = false;
    bool monotone  = true;
    uint64_t previous  = 0;
    uint64_t max_range = 0;
    for (uint32_t i = 0; i < count; ++i) {
        const RaplReading reading = read_rapl_energy(powercap_root);
        if (!reading.available) {
            series.state = reading.state;
            return series;
        }
        if (reading.max_energy_range_uj != 0) max_range = reading.max_energy_range_uj;
        if (!have_prev) {
            series.first_uj = reading.energy_uj;
        } else if (reading.energy_uj < previous) {
            const bool wrapped = max_range != 0 && previous > max_range / 2 &&
                                 reading.energy_uj < max_range / 2;
            if (wrapped) {
                ++series.wraps;
            } else {
                monotone = false;
            }
        }
        previous  = reading.energy_uj;
        have_prev = true;
        series.last_uj = reading.energy_uj;
    }
    series.available      = true;
    series.samples        = count;
    series.non_decreasing = monotone;
    series.state          = monotone ? "MEASURED" : "NODATA:rapl-non-monotonic";
    return series;
}

ThermalEnergySample evaluate_thermal_energy(const ThermalEnergyInputs& in) noexcept {
    ThermalEnergySample s;

    if (in.gpu_temp_c.has_value() && std::isfinite(*in.gpu_temp_c)) {
        s.gpu_temp_c = *in.gpu_temp_c;
        s.temp_state = "MEASURED";
    }
    /* Typed absence: temp_state stays NODATA:thermal-unreadable, never 0 C. */

    if (s.gpu_temp_c.has_value() && in.prev_gpu_temp_c.has_value() && in.dt_ns > 0) {
        const double dt_s = static_cast<double>(in.dt_ns) / 1e9;
        if (dt_s > 0.0) {
            s.gpu_dt_c_per_s = (*in.gpu_temp_c - *in.prev_gpu_temp_c) / dt_s;
        }
    }

    if (in.energy_uj.has_value()) {
        s.cpu_energy_uj = *in.energy_uj;
        s.energy_state  = "MEASURED";
    }

    if (in.energy_uj.has_value() && in.prev_energy_uj.has_value() &&
        in.seals.has_value() && in.prev_seals.has_value()) {
        uint64_t delta_uj = 0;
        if (*in.energy_uj >= *in.prev_energy_uj) {
            delta_uj = *in.energy_uj - *in.prev_energy_uj;
        } else if (in.max_energy_range_uj > *in.prev_energy_uj) {
            delta_uj = in.max_energy_range_uj - *in.prev_energy_uj + *in.energy_uj;
        }
        const uint64_t seals = *in.seals > *in.prev_seals ? *in.seals - *in.prev_seals : 0;
        if (delta_uj > 0 && seals > 0) {
            s.joules_per_seal = (static_cast<double>(delta_uj) / 1e6) /
                                static_cast<double>(seals);
            s.seal_state = "MEASURED";
        }
    }

    if (in.cpu_freq_mhz.has_value() && in.cpu_max_mhz.has_value() && *in.cpu_max_mhz > 0) {
        const double ratio = static_cast<double>(*in.cpu_freq_mhz) /
                             static_cast<double>(*in.cpu_max_mhz);
        const double drop = ratio < 1.0 ? 1.0 - ratio : 0.0;
        s.avx2_freq_drop_frac = drop;
        s.avx2_throttled      = drop > kAvx2ThrottleDropRatio;
        s.cpufreq_state       = "MEASURED";
    }

    if (s.gpu_temp_c.has_value() && *s.gpu_temp_c >= kThermalLockoutC) {
        s.hard_thermal_lockout = true;
        s.reason = "thermal-lockout:gpu=" + std::to_string(*s.gpu_temp_c) + "C>=" +
                   std::to_string(kThermalLockoutC) + "C";
    } else if (s.gpu_temp_c.has_value() &&
               (*s.gpu_temp_c > kThermalStepDownC ||
                (s.gpu_dt_c_per_s.has_value() &&
                 *s.gpu_dt_c_per_s > kThermalSlopeStepDownCPerS))) {
        s.proactive_stepdown = true;
        s.reason = *s.gpu_temp_c > kThermalStepDownC
                       ? "thermal-stepdown:gpu=" + std::to_string(*s.gpu_temp_c) + "C>" +
                             std::to_string(kThermalStepDownC) + "C"
                       : "thermal-stepdown:slope=" + std::to_string(*s.gpu_dt_c_per_s) +
                             "C/s>+" + std::to_string(kThermalSlopeStepDownCPerS) + "C/s";
    } else if (s.avx2_throttled) {
        s.reason = "thermal-stepdown:avx2-freq-drop=" +
                   std::to_string(*s.avx2_freq_drop_frac) + ">" +
                   std::to_string(kAvx2ThrottleDropRatio);
    } else if (s.gpu_temp_c.has_value()) {
        s.reason = "thermal-normal:gpu=" + std::to_string(*s.gpu_temp_c) + "C";
    } else {
        s.reason = s.temp_state;
    }
    return s;
}

bool thermal_lockout(const ThermalEnergySample& sample) noexcept {
    return sample.hard_thermal_lockout;
}

void reset_thermal_energy_state() noexcept {
    std::lock_guard<std::mutex> lock(thermal_previous().mutex);
    ThermalPrevious& prev      = thermal_previous();
    prev.have_prev             = false;
    prev.prev_temp_available   = false;
    prev.prev_temp_c           = 0.0;
    prev.prev_energy_uj        = 0;
    prev.prev_energy_available = false;
    prev.prev_ns               = 0;
}

ThermalEnergySample sample_thermal_energy(std::string_view sysfs_root) noexcept {
    /* One root authority: the platform seam owns CYBER_SYSFS_ROOT and /sys. */
    std::string root;
    if (!sysfs_root.empty()) {
        root.assign(sysfs_root);
    } else {
        root = cyber::platform::sysfs_root();
    }

    ThermalEnergyInputs in;
    const ThermalReading thermal = read_gpu_temperature(root + "/class/drm");
    if (thermal.available) in.gpu_temp_c = thermal.celsius;
    /* The identity-selected card's labelled edge sensor is authoritative over
     * "hottest temp1 across every card" when both are readable. */
    const GpuIdentity gpu_identity   = read_gpu_identity(root + "/class/drm");
    const GpuTelemetry gpu_telemetry = read_gpu_telemetry(gpu_identity);
    if (gpu_telemetry.temp_edge_c.has_value()) in.gpu_temp_c = *gpu_telemetry.temp_edge_c;

    const RaplReading rapl = read_rapl_energy(root + "/class/powercap");
    if (rapl.available) {
        in.energy_uj           = rapl.energy_uj;
        in.max_energy_range_uj = rapl.max_energy_range_uj;
    }

    uint32_t current_mhz = 0;
    uint32_t max_mhz     = 0;
    if (read_cpufreq_mhz(root + "/devices/system/cpu", current_mhz, max_mhz)) {
        in.cpu_freq_mhz = current_mhz;
        in.cpu_max_mhz  = max_mhz;
    }

    const uint64_t now_ns = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(
            std::chrono::steady_clock::now().time_since_epoch())
            .count());
    {
        std::lock_guard<std::mutex> lock(thermal_previous().mutex);
        ThermalPrevious& prev = thermal_previous();
        if (prev.have_prev && now_ns > prev.prev_ns) {
            in.dt_ns = now_ns - prev.prev_ns;
            if (prev.prev_temp_available) in.prev_gpu_temp_c = prev.prev_temp_c;
            if (prev.prev_energy_available) in.prev_energy_uj = prev.prev_energy_uj;
        }
        prev.have_prev             = true;
        prev.prev_temp_available   = in.gpu_temp_c.has_value();
        prev.prev_temp_c           = in.gpu_temp_c.value_or(0.0);
        prev.prev_energy_available = in.energy_uj.has_value();
        prev.prev_energy_uj        = in.energy_uj.value_or(0);
        prev.prev_ns               = now_ns;
    }

    ThermalEnergySample sample = evaluate_thermal_energy(in);

    /* GPU residency from the same DRM tree: a measurement or a typed NODATA.
     * VRAM pressure only shrinks concurrency in thermal_admission(); it never
     * fabricates a heat lockout and never blocks a GPU that already holds
     * weights. */
    if (gpu_telemetry.gpu_busy_percent.has_value()) {
        sample.gpu_busy_percent = gpu_telemetry.gpu_busy_percent;
    }
    if (gpu_telemetry.vram_used_bytes.has_value()) {
        sample.vram_used_bytes = gpu_telemetry.vram_used_bytes;
    }
    if (gpu_identity.fields.field_measured(GpuField::VramTotal)) {
        sample.vram_total_bytes = gpu_identity.vram_total_bytes;
    }
    if (sample.vram_used_bytes.has_value() && sample.vram_total_bytes.has_value() &&
        *sample.vram_total_bytes > 0) {
        const double fraction = static_cast<double>(*sample.vram_used_bytes) /
                                static_cast<double>(*sample.vram_total_bytes);
        sample.vram_pressure = fraction >= kGpuVramStepDownFraction;
        sample.vram_state    = sample.vram_pressure ? "MEASURED:vram-pressure" : "MEASURED";
    } else {
        sample.vram_state = gpu_telemetry.vram_state;
    }
    return sample;
}

ThermalAdmission thermal_admission(const ThermalEnergySample& sample) noexcept {
    ThermalAdmission admission;
    admission.hard_lockout = sample.hard_thermal_lockout;
    admission.stepdown     = sample.proactive_stepdown || sample.avx2_throttled;
    if (sample.hard_thermal_lockout) {
        admission.local_concurrency_cap = 1;
        admission.local_batch_cap       = 1;
        admission.local_gpu_allowed     = false;
        admission.reason                = sample.reason;
    } else if (admission.stepdown) {
        admission.local_concurrency_cap = 4;
        admission.local_batch_cap       = 2;
        admission.local_gpu_allowed     = true;
        admission.reason                = sample.reason;
    } else {
        admission.reason = sample.reason.empty() ? sample.temp_state : sample.reason;
    }

    /* VRAM pressure shares the stepdown actuator but never the lockout: the
     * resident weights are not unloaded by a memory watermark. */
    if (sample.vram_pressure && !admission.hard_lockout) {
        admission.stepdown              = true;
        admission.local_concurrency_cap =
            std::min(admission.local_concurrency_cap, 4u);
        admission.local_batch_cap = std::min(admission.local_batch_cap, 2u);
        if (admission.reason.find("vram") == std::string::npos) {
            admission.reason += admission.reason.empty() ? sample.vram_state
                                                         : (";" + sample.vram_state);
        }
    }
    return admission;
}

/* ------------------------------------------------------------ rung choice */

bool rung_attested(const HardwareCaps& caps, IsaRung rung) noexcept {
    const bool os_ymm  = (caps.xcr0 & 0x6u) == 0x6u;
    const bool os_evex = (caps.xcr0 & 0xE0u) == 0xE0u;

    switch (rung) {
        case IsaRung::Scalar:
            return true;
        case IsaRung::Sse42:
            return caps.sse42 && caps.field_measured(HwField::Sse42);
        case IsaRung::Avx2:
            return caps.avx2 && os_ymm && caps.field_measured(HwField::Avx2) &&
                   caps.field_measured(HwField::Xcr0);
        case IsaRung::Avx2Fma:
            return caps.avx2 && caps.fma && os_ymm && caps.field_measured(HwField::Avx2) &&
                   caps.field_measured(HwField::Fma) && caps.field_measured(HwField::Xcr0);
        case IsaRung::Avx512:
            return caps.avx512f && caps.avx512bw && caps.avx512vl && os_ymm && os_evex &&
                   caps.field_measured(HwField::Avx512f) &&
                   caps.field_measured(HwField::Avx512bw) &&
                   caps.field_measured(HwField::Avx512vl) &&
                   caps.field_measured(HwField::Xcr0);
    }
    return false;
}

const char* baseline_state(const HardwareCaps& caps) noexcept {
    /* Masked/hidden CPUID cannot prove the shipped AVX2 baseline. */
    if (caps.field_measured(HwField::Avx2) && !caps.avx2) {
        return kUnsupportedBaselineState;
    }
    if (caps.field_measured(HwField::Avx2) && caps.avx2) {
        if (caps.field_measured(HwField::Xcr0) && (caps.xcr0 & 0x6u) == 0x6u) {
            return kMeasuredBaselineState;
        }
        return kUnsupportedBaselineState;
    }
    return kUnmeasuredBaselineState;
}

IsaRung best_rung(const HardwareCaps& caps) noexcept {
static constexpr std::array<IsaRung, 5> kPreference = {
        IsaRung::Avx512,
        IsaRung::Avx2Fma,
        IsaRung::Avx2,
        IsaRung::Sse42,
        IsaRung::Scalar,
    };
    for (const IsaRung rung : kPreference) {
        if (rung == IsaRung::Scalar || rung_attested(caps, rung)) return rung;
    }
    return IsaRung::Scalar;
}

IsaRung select_dispatch_rung(const HardwareCaps& caps) noexcept {
    const IsaRung rung = best_rung(caps);
    g_hardware_rung_selected.store(static_cast<uint32_t>(rung), std::memory_order_relaxed);
    return rung;
}

/* -------------------------------------------------------------- profile */

const KernelDispatch* HardwareProfile::find_kernel(std::string_view name) const noexcept {
    for (const KernelDispatch& entry : kernels) {
        if (entry.kernel == name) return &entry;
    }
    return nullptr;
}

KernelDispatch* HardwareProfile::find_kernel(std::string_view name) noexcept {
    for (KernelDispatch& entry : kernels) {
        if (entry.kernel == name) return &entry;
    }
    return nullptr;
}

HardwareProfile make_hardware_profile(const HardwareCaps& caps) {
    HardwareProfile profile;
    profile.caps = caps;
    profile.best = best_rung(caps);
    return profile;
}

IsaRung dispatch_kernel(HardwareProfile& profile, std::string_view kernel,
                        IsaRung requested, RungMask available) {
    /* SCALAR is the reference oracle: it is always considered implemented. */
    available = static_cast<RungMask>(available | rung_bit(IsaRung::Scalar));

    KernelDispatch* entry = profile.find_kernel(kernel);
    if (entry == nullptr) {
        profile.kernels.push_back(
            KernelDispatch{std::string(kernel), IsaRung::Scalar, IsaRung::Scalar,
                           std::string(), 0});
        entry = &profile.kernels.back();
    }
    entry->requested = requested;
    entry->entered   = true;
    entry->state     = "MEASURED";

    /* CW_A22_MAVX2_ASSUMED: a measured non-AVX2 host cannot enter the shipped
     * AVX2 baseline. Never claim a silent scalar run: refuse with the typed
     * NODATA and mark the entry as not entered. */
    if (profile.caps.field_measured(HwField::Avx2) && !profile.caps.avx2) {
        entry->selected = IsaRung::Scalar;
        entry->fallback_reason = kUnsupportedBaselineState;
        entry->state = kUnsupportedBaselineState;
        entry->entered = false;
        ++entry->calls;
        return IsaRung::Scalar;
    }

    IsaRung selected = IsaRung::Scalar;
    const uint32_t ceiling = std::min(static_cast<uint32_t>(requested),
                                      std::min(static_cast<uint32_t>(profile.best),
                                               static_cast<uint32_t>(best_rung(profile.caps))));
    for (int i = static_cast<int>(ceiling); i >= 0; --i) {
        const IsaRung rung = static_cast<IsaRung>(i);
        if ((available & rung_bit(rung)) == 0) continue;
        if (rung == IsaRung::Scalar || rung_attested(profile.caps, rung)) {
            selected = rung;
            break;
        }
    }

    std::string reason;
    if (selected != requested) {
        if ((available & rung_bit(requested)) == 0) {
            reason = "NODATA:kernel-missing-at-rung:";
        } else if (!rung_attested(profile.caps, requested)) {
            reason = "NODATA:rung-not-attested:";
        } else {
            reason = "NODATA:no-attested-implementation:";
        }
        reason += std::string(isa_rung_name(requested));
    }
    entry->selected = selected;
    entry->fallback_reason = reason;
    ++entry->calls;
    note_rung_call(selected);
    return selected;
}

IsaRung dispatch_kernel(HardwareProfile& profile, std::string_view kernel, RungMask available) {
    available = static_cast<RungMask>(available | rung_bit(IsaRung::Scalar));
    IsaRung requested = IsaRung::Scalar;
    for (uint32_t i = 0; i < kRungCount; ++i) {
        if ((available & (1u << i)) != 0) requested = static_cast<IsaRung>(i);
    }
    return dispatch_kernel(profile, kernel, requested, available);
}

std::string compile_flags_for(const HardwareProfile& profile, bool portable) {
    std::vector<std::string> flags;
    const auto add = [&](std::string flag) {
        if (std::find(flags.begin(), flags.end(), flag) == flags.end()) {
            flags.push_back(std::move(flag));
        }
    };

    add("-std=c++23");
    add("-O3");
    add("-fno-fast-math");
    add("-ffp-contract=off");

    if (!portable) {
        /* AVX2 HPC is the floor for every native build. */
        add("-mavx2");
        add("-mfma");
        /* Never emit target flags for a rung the host has not attested. */
        const uint32_t rung = std::min(static_cast<uint32_t>(profile.best),
                                      static_cast<uint32_t>(best_rung(profile.caps)));
        if (rung >= static_cast<uint32_t>(IsaRung::Sse42)) add("-msse4.2");
        if (rung >= static_cast<uint32_t>(IsaRung::Avx512)) {
            add("-mavx512f");
            add("-mavx512bw");
            add("-mavx512vl");
        }
    }

    std::string out;
    for (size_t i = 0; i < flags.size(); ++i) {
        if (i != 0) out.push_back(' ');
        out += flags[i];
    }
    return out;
}

/* ---------------------------------------------------------------- receipt */

bool CapabilityReceipt::valid() const {
    return !json.empty() && hmac_sha256.size() == 64;
}

CapabilityReceipt make_capability_receipt(const HardwareCaps& caps, const std::string& key) {
    CapabilityReceipt receipt;
    receipt.json = canonical_capability_json(caps);
    receipt.hmac_sha256 = core::hmac_sha256_hex(key, receipt.json);
    return receipt;
}

bool verify_capability_receipt(const CapabilityReceipt& receipt, const std::string& key) {
    if (!receipt.valid()) return false;
    const std::string expected = core::hmac_sha256_hex(key, receipt.json);
    if (expected.size() != receipt.hmac_sha256.size()) return false;
    unsigned diff = 0;
    for (size_t i = 0; i < expected.size(); ++i) {
        diff |= static_cast<unsigned>(static_cast<unsigned char>(expected[i]) ^
                                      static_cast<unsigned char>(receipt.hmac_sha256[i]));
    }
    return diff == 0;
}

bool persist_capability_receipt(const std::string& db_path,
                                const CapabilityReceipt& receipt,
                                uint64_t ts_ns,
                                std::string* err_out) {
    if (!receipt.valid()) {
        if (err_out != nullptr) *err_out = "NODATA:receipt-invalid";
        return false;
    }
    if (db_path.empty()) {
        if (err_out != nullptr) *err_out = "NODATA:no-database";
        return false;
    }
    const auto sql_quote = [](const std::string& text) {
        std::string out;
        out.reserve(text.size() + 8);
        for (const char c : text) {
            if (c == '\'') out.push_back('\'');
            out.push_back(c);
        }
        return out;
    };
    try {
        storage::AsyncWalWriter wal(db_path);
        const auto write = [&](const char* key, const std::string& value) {
            return wal.exec_sync("INSERT OR REPLACE INTO daemon_state(key, value, updated_ns) "
                                 "VALUES('" + std::string(key) + "', '" + sql_quote(value) +
                                 "', " + std::to_string(ts_ns) + ");");
        };
        const storage::WriteResult json_result = write("hardware_capability", receipt.json);
        if (!json_result.ok()) {
            if (err_out != nullptr) *err_out = "NODATA:daemon-state-write:" + json_result.error;
            return false;
        }
        const storage::WriteResult mac_result =
            write("hardware_capability_hmac", receipt.hmac_sha256);
        if (!mac_result.ok()) {
            if (err_out != nullptr) *err_out = "NODATA:daemon-state-write:" + mac_result.error;
            return false;
        }
        wal.flush();
        return true;
    } catch (const std::exception& e) {
        if (err_out != nullptr) *err_out = std::string("NODATA:database-unavailable:") + e.what();
        return false;
    }
}

/* ------------------------------------------------------------- roofline */

namespace {

volatile int32_t g_roofline_sink = 0;

template <typename Fn>
double best_seconds(Fn&& fn, int trials, int iters) {
    double best = std::numeric_limits<double>::infinity();
    for (int t = 0; t < trials; ++t) {
        const auto start = std::chrono::steady_clock::now();
        for (int i = 0; i < iters; ++i) fn(i);
        const auto end = std::chrono::steady_clock::now();
        const double seconds =
            std::chrono::duration<double>(end - start).count() / static_cast<double>(iters);
        if (seconds < best) best = seconds;
    }
    return best;
}

} // namespace

RooflineReport measure_roofline(const HardwareCaps& caps) {
    RooflineReport report;
    const IsaRung rung = best_rung(caps);
    const bool avx2 = rung_attested(caps, IsaRung::Avx2);

    const auto cache_level_for = [&](uint64_t bytes) -> uint32_t {
        const CacheLevelInfo& l1 = caps.cache(CacheId::L1d);
        const CacheLevelInfo& l2 = caps.cache(CacheId::L2);
        const CacheLevelInfo& l3 = caps.cache(CacheId::L3);
        if (l1.measured && l1.size_bytes != 0 && bytes <= l1.size_bytes) return 1;
        if (l2.measured && l2.size_bytes != 0 && bytes <= l2.size_bytes) return 2;
        if (l3.measured && l3.size_bytes != 0 && bytes <= l3.size_bytes) return 3;
        if (l3.measured && l3.size_bytes != 0) return 4;
        return 0;
    };

    const auto add_point = [&](std::string kernel, IsaRung point_rung, uint64_t working_set,
                               uint64_t bytes, uint64_t ops, double seconds) {
        RooflinePoint point;
        point.kernel            = std::move(kernel);
        point.rung              = point_rung;
        point.cache_level       = cache_level_for(working_set);
        point.working_set_bytes = working_set;
        point.bytes_moved       = bytes;
        point.ops               = ops;
        point.seconds           = seconds;
        if (seconds > 0.0) {
            point.gbps           = static_cast<double>(bytes) / seconds / 1e9;
            point.ops_per_second = static_cast<double>(ops) / seconds;
            point.state          = "MEASURED";
            report.measured      = true;
        } else {
            point.state = "NODATA:unmeasurable";
        }
        report.points.push_back(std::move(point));
    };

    /* FWHT over the 4096-point cube (16 KiB working set). */
    {
        std::vector<int32_t> data(substrate::kCubeSize);
        for (uint32_t i = 0; i < substrate::kCubeSize; ++i) {
            data[i] = static_cast<int32_t>((i * 2654435761u) & 0xFFFFu) - 32768;
        }
        const substrate::RooflineCounts counts =
            substrate::roofline_counts(substrate::SubstrateKernel::Fwht4096);
        const double seconds = best_seconds(
            [&](int) {
                if (avx2) substrate::fwht4096_avx2(data.data());
                else substrate::fwht4096_scalar(data.data());
                g_roofline_sink = data[0];
            },
            5, 200);
        add_point("fwht4096", avx2 ? IsaRung::Avx2 : IsaRung::Scalar,
                  static_cast<uint64_t>(substrate::kCubeSize) * sizeof(int32_t),
                  counts.bytes_moved, counts.ops, seconds);
    }

    /* Moebius transform over the same cube. */
    {
        std::vector<int32_t> data(substrate::kCubeSize);
        for (uint32_t i = 0; i < substrate::kCubeSize; ++i) {
            data[i] = static_cast<int32_t>((i * 2246822519u) & 0xFFu) - 128;
        }
        const substrate::RooflineCounts counts =
            substrate::roofline_counts(substrate::SubstrateKernel::Mobius4096);
        const double seconds = best_seconds(
            [&](int) {
                if (avx2) substrate::mobius4096_avx2(data.data());
                else substrate::mobius4096_scalar(data.data());
                g_roofline_sink = data[0];
            },
            5, 200);
        add_point("mobius4096", avx2 ? IsaRung::Avx2 : IsaRung::Scalar,
                  static_cast<uint64_t>(substrate::kCubeSize) * sizeof(int32_t),
                  counts.bytes_moved, counts.ops, seconds);
    }

    /* Dot product: 2048 floats per operand (16 KiB working set). */
    {
        constexpr size_t kDotN = 2048;
        std::vector<float> a(kDotN), b(kDotN);
        for (size_t i = 0; i < kDotN; ++i) {
            a[i] = static_cast<float>((i % 17) + 1) * 0.5f;
            b[i] = static_cast<float>((i % 13) + 1) * 0.25f;
        }
        double sink = 0.0;
        const double seconds = best_seconds(
            [&](int) {
                sink += avx2 ? hdc::dot_f64(a.data(), b.data(), kDotN)
                             : hdc::dot_f64_scalar(a.data(), b.data(), kDotN);
            },
            5, 200);
        if (sink == 0.0) g_roofline_sink = 0;
        add_point("dot_f64", avx2 ? IsaRung::Avx2 : IsaRung::Scalar,
                  kDotN * 2 * sizeof(float), kDotN * 2 * sizeof(float),
                  static_cast<uint64_t>(kDotN) * 2, seconds);
    }

    /* Triad at each measured cache level: a[i] = b[i] + c[i]. This is the
     * per-cache-level bandwidth probe; the working set is sized to the level. */
    const CacheId levels[3] = {CacheId::L1d, CacheId::L2, CacheId::L3};
    for (const CacheId id : levels) {
        const CacheLevelInfo& info = caps.cache(id);
        if (!info.measured || info.size_bytes < 4096) continue;
        size_t n = static_cast<size_t>(info.size_bytes / 3 / sizeof(float));
        n = std::max<size_t>(n, 256);
        n = std::min<size_t>(n, 1u << 20);
        std::vector<float> a(n), b(n), c(n);
        for (size_t i = 0; i < n; ++i) {
            b[i] = static_cast<float>(i % 7);
            c[i] = static_cast<float>(i % 11);
        }
        const double seconds = best_seconds(
            [&](int) {
                for (size_t i = 0; i < n; ++i) a[i] = b[i] + c[i];
                g_roofline_sink = static_cast<int32_t>(a[n - 1]);
            },
            5, 50);
        const std::string name = std::string("triad_") + std::string(hw_field_name(
            id == CacheId::L1d ? HwField::L1dCache
                               : (id == CacheId::L2 ? HwField::L2Cache : HwField::L3Cache)));
        add_point(name, rung, n * 3 * sizeof(float), n * 3 * sizeof(float), n, seconds);
    }

    report.state = report.measured ? "MEASURED" : "NODATA:no-roofline-point";
    return report;
}

/* --------------------------------------------------- roofline receipts */

const char* roofline_counter_source_name(RooflineCounterSource source) noexcept {
    switch (source) {
        case RooflineCounterSource::None: return "none";
        case RooflineCounterSource::PerfEventOpen: return "perf_event_open";
        case RooflineCounterSource::Rdpmc: return "rdpmc";
    }
    return "none";
}

RooflineCounterSource probe_roofline_counter_source() noexcept {
#if defined(__linux__) && defined(__NR_perf_event_open)
    struct perf_event_attr attr {};
    attr.type = PERF_TYPE_HARDWARE;
    attr.size = sizeof(attr);
    attr.config = PERF_COUNT_HW_CPU_CYCLES;
    attr.disabled = 1;
    attr.exclude_kernel = 1;
    attr.exclude_hv = 1;
    const long fd = ::syscall(__NR_perf_event_open, &attr, 0, -1, -1, 0);
    if (fd >= 0) {
        ::close(static_cast<int>(fd));
        return RooflineCounterSource::PerfEventOpen;
    }
#endif
    /* __rdpmc is only readable with a configured counter; without one there is
     * no counter source. Never guess: return None (NODATA). */
    return RooflineCounterSource::None;
}

std::string roofline_receipt_sha256(const RooflineReceipt& receipt) noexcept {
    try {
        return core::sha256_hex(make_object({
            {"achieved_gflops", quote(std::to_string(receipt.achieved_gflops))},
            {"arithmetic_intensity", quote(std::to_string(receipt.arithmetic_intensity))},
            {"bytes", std::to_string(receipt.bytes)},
            {"counter_source", quote(roofline_counter_source_name(receipt.counter_source))},
            {"cycles", std::to_string(receipt.cycles)},
            {"flops", std::to_string(receipt.flops)},
            {"instructions", std::to_string(receipt.instructions)},
            {"kernel", quote(receipt.kernel)},
            {"kind", quote("roofline_receipt")},
            {"llc_misses", std::to_string(receipt.llc_misses)},
            {"ridge_point", quote(std::to_string(receipt.ridge_point))},
            {"rung", quote(isa_rung_name(receipt.rung))},
            {"seconds", quote(std::to_string(receipt.seconds))},
            {"state", quote(receipt.state)},
        }));
    } catch (...) {
        return {};
    }
}

RooflineVerdict admit_roofline_speedup(const RooflineReceipt& receipt,
                                       double claimed_speedup) noexcept {
    RooflineVerdict verdict;
    if (receipt.counter_source == RooflineCounterSource::None) {
        verdict.state  = "NODATA:roofline-receipt-missing";
        verdict.reason = "NODATA:perf-unmeasured";
        return verdict;
    }
    if (receipt.state != "MEASURED" || !receipt.has_counters()) {
        verdict.state  = "NODATA:roofline-receipt-missing";
        verdict.reason = receipt.state.empty() ? "NODATA:perf-unmeasured" : receipt.state;
        return verdict;
    }
    verdict.admissible = true;
    verdict.state      = "MEASURED";
    if (!std::isfinite(claimed_speedup) || claimed_speedup <= 0.0) {
        verdict.state  = "NODATA:speedup-unmeasured";
        verdict.reason = "NODATA:speedup-unmeasured";
        verdict.admissible = false;
        return verdict;
    }
    verdict.speedup_claimed = claimed_speedup > 1.0;
    verdict.reason = verdict.speedup_claimed ? "roofline-receipt-backed"
                                             : "no-speedup-claimed";
    return verdict;
}

/* ------------------------------------------------ scalar oracle checks */

namespace {
uint64_t oracle_splitmix64(uint64_t& state) noexcept {
    uint64_t z = (state += 0x9E3779B97F4A7C15ull);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBull;
    return z ^ (z >> 31);
}
} // namespace

OracleVerification verify_scalar_oracle(std::string_view kernel,
                                        Int32TransformFn scalar_oracle,
                                        Int32TransformFn vector_kernel,
                                        uint64_t seed) noexcept {
    (void)kernel;
    OracleVerification result;
    if (scalar_oracle == nullptr || vector_kernel == nullptr) {
        result.state = "NODATA:oracle-missing";
        result.reason = "NODATA:oracle-missing";
        return result;
    }
    if (reinterpret_cast<const void*>(scalar_oracle) ==
        reinterpret_cast<const void*>(vector_kernel)) {
        result.state = "RED:oracle-same-code";
        result.reason = "RED:oracle-same-code";
        return result;
    }
    try {
        const size_t n = static_cast<size_t>(substrate::kCubeSize);
        std::vector<int32_t> scalar_input(n);
        std::vector<int32_t> vector_input(n);
        uint64_t state = seed != 0 ? seed : 0x9e3779b97f4a7c15ull;
        for (size_t i = 0; i < n; ++i) {
            const int32_t v = static_cast<int32_t>(oracle_splitmix64(state) >> 32);
            scalar_input[i] = v;
            vector_input[i] = v;
        }
        scalar_oracle(scalar_input.data());
        vector_kernel(vector_input.data());
        uint64_t diffs = 0;
        for (size_t i = 0; i < n; ++i) {
            if (scalar_input[i] != vector_input[i]) ++diffs;
        }
        result.independent = true;
        result.bit_diffs   = diffs;
        result.agrees      = diffs == 0;
        if (diffs != 0) {
            result.state  = "RED:fixedpoint-drift";
            result.reason = "RED:fixedpoint-drift";
        } else {
            result.state  = "MEASURED";
            result.reason = "MEASURED";
        }
    } catch (...) {
        result.state  = "NODATA:oracle-allocation-failed";
        result.reason = "NODATA:oracle-allocation-failed";
    }
    return result;
}

/* ------------------------------------------------------- rung accounting */

void note_rung_call(IsaRung rung) noexcept {
    g_rung_selected.store(static_cast<uint32_t>(rung), std::memory_order_relaxed);
    switch (rung) {
        case IsaRung::Sse42:
            g_sse42_calls.fetch_add(1, std::memory_order_relaxed);
            break;
        case IsaRung::Avx2Fma:
            g_avx2_fma_calls.fetch_add(1, std::memory_order_relaxed);
            break;
        case IsaRung::Avx512:
            g_avx512_calls.fetch_add(1, std::memory_order_relaxed);
            break;
        case IsaRung::Scalar:
        case IsaRung::Avx2:
            /* scalar/AVX2 are counted by the base cognitive counters. */
            break;
    }
}

void note_hardware_rung(IsaRung rung) noexcept {
    g_hardware_rung_selected.store(static_cast<uint32_t>(rung), std::memory_order_relaxed);
}

cognitive::KernelDispatchCounters hardware_dispatch_counters() noexcept {
    cognitive::KernelDispatchCounters counters = cognitive::dispatch_counters();
    counters.sse42_calls    = g_sse42_calls.load(std::memory_order_relaxed);
    counters.avx2_fma_calls = g_avx2_fma_calls.load(std::memory_order_relaxed);
    counters.avx512_calls   = g_avx512_calls.load(std::memory_order_relaxed);
    counters.rung_selected = g_rung_selected.load(std::memory_order_relaxed);
    counters.hardware_rung_selected = g_hardware_rung_selected.load(std::memory_order_relaxed);
    return counters;
}

void reset_hardware_dispatch_counters() noexcept {
    g_sse42_calls.store(0, std::memory_order_relaxed);
    g_avx2_fma_calls.store(0, std::memory_order_relaxed);
    g_avx512_calls.store(0, std::memory_order_relaxed);
    g_rung_selected.store(0, std::memory_order_relaxed);
    g_hardware_rung_selected.store(0, std::memory_order_relaxed);
}

/* ============================================================================
 * GPU envelope - DRM/amdgpu sysfs + Vulkan identity (RX 6600 / NAVI23)
 *
 * The sysfs side is plain file reads through the platform seam, so the same
 * code serves the live /sys tree and a fixture tree.  The Vulkan side loads
 * libvulkan.so.1 with dlopen and talks to it through hand-declared, ABI-checked
 * prefix structs: no Vulkan headers and no link dependency are required to
 * build or run the harness.  An absent loader, device or attribute is a typed
 * NODATA, never a zero.
 * ========================================================================== */

namespace {

bool parse_hex_u32(std::string_view text, uint32_t& out) noexcept {
    size_t i = 0;
    while (i < text.size() && (text[i] == ' ' || text[i] == '\t')) ++i;
    if (i + 1 < text.size() && text[i] == '0' && (text[i + 1] == 'x' || text[i + 1] == 'X')) i += 2;
    uint32_t value = 0;
    bool any = false;
    while (i < text.size()) {
        const char c = text[i];
        uint32_t digit = 0;
        if (c >= '0' && c <= '9') digit = static_cast<uint32_t>(c - '0');
        else if (c >= 'a' && c <= 'f') digit = static_cast<uint32_t>(c - 'a') + 10u;
        else if (c >= 'A' && c <= 'F') digit = static_cast<uint32_t>(c - 'A') + 10u;
        else break;
        value = (value << 4) | digit;
        any = true;
        ++i;
    }
    if (!any) return false;
    out = value;
    return true;
}

bool read_hex_attr(const std::string& path, uint32_t& out) noexcept {
    std::string text;
    if (!read_text_file(path, text)) return false;
    return parse_hex_u32(text, out);
}

bool read_u64_attr(const std::string& path, uint64_t& out) noexcept {
    std::string text;
    if (!read_text_file(path, text)) return false;
    return parse_u64_text(text, out);
}

std::string read_trimmed(const std::string& path) noexcept {
    std::string text;
    if (!read_text_file(path, text)) return {};
    while (!text.empty() && (text.back() == '\n' || text.back() == '\r' ||
                             text.back() == ' ' || text.back() == '\t')) {
        text.pop_back();
    }
    size_t i = 0;
    while (i < text.size() && (text[i] == ' ' || text[i] == '\t')) ++i;
    return text.substr(i);
}

/* "KEY=value" line of a sysfs uevent file. */
std::string uevent_field(std::string_view uevent, std::string_view key) noexcept {
    size_t pos = 0;
    while (pos < uevent.size()) {
        size_t eol = uevent.find('\n', pos);
        if (eol == std::string_view::npos) eol = uevent.size();
        const std::string_view line = uevent.substr(pos, eol - pos);
        if (line.size() > key.size() && line.substr(0, key.size()) == key &&
            line[key.size()] == '=') {
            return std::string(line.substr(key.size() + 1));
        }
        pos = eol + 1;
    }
    return {};
}

bool numeric_card_name(const std::string& name) noexcept {
    if (name.rfind("card", 0) != 0 || name.size() <= 4) return false;
    for (size_t i = 4; i < name.size(); ++i) {
        if (name[i] < '0' || name[i] > '9') return false;
    }
    return true;
}

bool numeric_render_name(const std::string& name) noexcept {
    if (name.rfind("renderD", 0) != 0 || name.size() <= 7) return false;
    for (size_t i = 7; i < name.size(); ++i) {
        if (name[i] < '0' || name[i] > '9') return false;
    }
    return true;
}

bool numeric_hwmon_name(const std::string& name) noexcept {
    if (name.rfind("hwmon", 0) != 0 || name.size() <= 5) return false;
    for (size_t i = 5; i < name.size(); ++i) {
        if (name[i] < '0' || name[i] > '9') return false;
    }
    return true;
}

/* Sorted direct children of `path` accepted by `keep`. */
std::vector<std::string> dir_children(const std::string& path,
                                      bool (*keep)(const std::string&) noexcept) {
    std::vector<std::string> out;
    DIR* dir = opendir(path.c_str());
    if (dir == nullptr) return out;
    while (const dirent* entry = readdir(dir)) {
        const std::string name(entry->d_name);
        if (keep == nullptr ? (name != "." && name != "..") : keep(name)) {
            out.push_back(name);
        }
    }
    closedir(dir);
    std::sort(out.begin(), out.end());
    return out;
}

std::string format_double(double value, int precision) {
    std::ostringstream out;
    out.imbue(std::locale::classic()); /* JSON always uses '.' */
    out << std::fixed << std::setprecision(precision) << value;
    return out.str();
}

std::string opt_double_json(const std::optional<double>& value, int precision = 3) {
    return value.has_value() ? format_double(*value, precision) : std::string("\"NODATA\"");
}

std::string opt_u64_json(const std::optional<uint64_t>& value) {
    return value.has_value() ? std::to_string(*value) : std::string("\"NODATA\"");
}

std::string opt_u32_json(const std::optional<uint32_t>& value) {
    return value.has_value() ? std::to_string(*value) : std::string("\"NODATA\"");
}

std::string measured_string_json(bool measured, const std::string& value) {
    return measured ? quote(value) : std::string("\"NODATA\"");
}

std::string measured_u32_json(bool measured, uint32_t value) {
    return measured ? std::to_string(value) : std::string("\"NODATA\"");
}

std::string measured_u64_json(bool measured, uint64_t value) {
    return measured ? std::to_string(value) : std::string("\"NODATA\"");
}

} // namespace

/* ------------------------------------------------------------- field mask */

void GpuFieldMask::mark_all_nodata() noexcept {
    for (size_t i = 0; i < nodata.size(); ++i) nodata[i] = 1;
}

void GpuFieldMask::mark_nodata(GpuField field) noexcept {
    const size_t i = static_cast<size_t>(field);
    if (i < nodata.size()) nodata[i] = 1;
}

void GpuFieldMask::mark_measured(GpuField field) noexcept {
    const size_t i = static_cast<size_t>(field);
    if (i < nodata.size()) nodata[i] = 0;
}

bool GpuFieldMask::field_measured(GpuField field) const noexcept {
    const size_t i = static_cast<size_t>(field);
    return i < nodata.size() && nodata[i] == 0;
}

bool GpuFieldMask::field_nodata(GpuField field) const noexcept {
    return !field_measured(field);
}

std::string_view gpu_field_name(GpuField field) noexcept {
    switch (field) {
        case GpuField::PciId: return "pci_id";
        case GpuField::SubsystemId: return "subsystem_id";
        case GpuField::Driver: return "driver";
        case GpuField::CardNode: return "card_node";
        case GpuField::RenderNode: return "render_node";
        case GpuField::Hwmon: return "hwmon";
        case GpuField::TempEdge: return "temp_edge";
        case GpuField::TempJunction: return "temp_junction";
        case GpuField::TempMem: return "temp_mem";
        case GpuField::GpuBusy: return "gpu_busy";
        case GpuField::MemBusy: return "mem_busy";
        case GpuField::VramTotal: return "vram_total";
        case GpuField::VramVisible: return "vram_visible";
        case GpuField::VramUsed: return "vram_used";
        case GpuField::GttTotal: return "gtt_total";
        case GpuField::GttUsed: return "gtt_used";
        case GpuField::Power: return "power";
        case GpuField::PowerCap: return "power_cap";
        case GpuField::Fan: return "fan";
        case GpuField::Sclk: return "sclk";
        case GpuField::Mclk: return "mclk";
        case GpuField::PcieLink: return "pcie_link";
        case GpuField::Count: return "count";
    }
    return "unknown";
}

/* ---------------------------------------------------------------- identity */

GpuIdentity read_gpu_identity(std::string_view drm_root) noexcept {
    GpuIdentity identity;
    const std::string root(drm_root);
    const std::vector<std::string> cards = dir_children(root, numeric_card_name);
    if (cards.empty()) {
        identity.state  = "NODATA:gpu-absent";
        identity.reason = "no-drm-card";
        return identity;
    }

    /* Deterministic preference, never a guess dressed as one:
     *   1. the exact NAVI23 device (1002:73ff),
     *   2. the AMD card with the largest measured VRAM (the discrete GPU on a
     *      hybrid host),
     *   3. the first AMD card,
     *   4. the first card (a non-AMD host still reports an honest identity).
     */
    std::string chosen;
    for (const std::string& card : cards) {
        uint32_t vendor = 0;
        uint32_t device = 0;
        if (read_hex_attr(root + "/" + card + "/device/vendor", vendor) &&
            read_hex_attr(root + "/" + card + "/device/device", device) &&
            vendor == kAmdPciVendorId && device == kRx6600PciDeviceId) {
            chosen = card;
            break;
        }
    }
    if (chosen.empty()) {
        uint64_t best_vram = 0;
        for (const std::string& card : cards) {
            uint32_t vendor = 0;
            if (!read_hex_attr(root + "/" + card + "/device/vendor", vendor) ||
                vendor != kAmdPciVendorId) {
                continue;
            }
            uint64_t vram = 0;
            (void)read_u64_attr(root + "/" + card + "/device/mem_info_vram_total", vram);
            if (chosen.empty() || vram > best_vram) {
                chosen = card;
                best_vram = vram;
            }
        }
    }
    if (chosen.empty()) {
        for (const std::string& card : cards) {
            uint32_t vendor = 0;
            if (read_hex_attr(root + "/" + card + "/device/vendor", vendor) &&
                vendor == kAmdPciVendorId) {
                chosen = card;
                break;
            }
        }
    }
    if (chosen.empty()) chosen = cards.front();

    const std::string base = root + "/" + chosen + "/device";
    identity.present    = true;
    identity.drm_root   = root;
    identity.card_node  = chosen;
    identity.fields.mark_measured(GpuField::CardNode);

    uint32_t vendor = 0;
    uint32_t device = 0;
    if (read_hex_attr(base + "/vendor", vendor) && read_hex_attr(base + "/device", device)) {
        identity.vendor_id = vendor;
        identity.device_id = device;
        identity.state     = "MEASURED";
        identity.fields.mark_measured(GpuField::PciId);
    } else {
        identity.state  = "NODATA:gpu-identity-unreadable";
        identity.reason = "pci-vendor-device-unreadable";
    }

    uint32_t subsystem_vendor = 0;
    uint32_t subsystem_device = 0;
    if (read_hex_attr(base + "/subsystem_vendor", subsystem_vendor) &&
        read_hex_attr(base + "/subsystem_device", subsystem_device)) {
        identity.subsystem_vendor_id = subsystem_vendor;
        identity.subsystem_device_id = subsystem_device;
        identity.fields.mark_measured(GpuField::SubsystemId);
    }

    const std::string uevent = read_trimmed(base + "/uevent");
    if (!uevent.empty()) {
        identity.pci_slot = uevent_field(uevent, "PCI_SLOT_NAME");
        identity.driver   = uevent_field(uevent, "DRIVER");
        if (!identity.driver.empty()) identity.fields.mark_measured(GpuField::Driver);
    }

    const std::vector<std::string> hwmons = dir_children(base + "/hwmon", numeric_hwmon_name);
    if (!hwmons.empty()) {
        identity.hwmon_node = hwmons.front();
        identity.hwmon_name = read_trimmed(base + "/hwmon/" + identity.hwmon_node + "/name");
        identity.fields.mark_measured(GpuField::Hwmon);
    }

    uint64_t value = 0;
    if (read_u64_attr(base + "/mem_info_vram_total", value)) {
        identity.vram_total_bytes = value;
        identity.fields.mark_measured(GpuField::VramTotal);
    }
    if (read_u64_attr(base + "/mem_info_vis_vram_total", value)) {
        identity.vram_visible_bytes = value;
        identity.fields.mark_measured(GpuField::VramVisible);
    }
    if (read_u64_attr(base + "/mem_info_gtt_total", value)) {
        identity.gtt_total_bytes = value;
        identity.fields.mark_measured(GpuField::GttTotal);
    }

    /* Render node: match the PCI slot through the render node's own uevent.
     * Without a slot there is no honest way to pair them. */
    if (!identity.pci_slot.empty()) {
        for (const std::string& render : dir_children(root, numeric_render_name)) {
            const std::string render_uevent =
                read_trimmed(root + "/" + render + "/device/uevent");
            if (uevent_field(render_uevent, "PCI_SLOT_NAME") == identity.pci_slot) {
                identity.render_node = render;
                identity.fields.mark_measured(GpuField::RenderNode);
                break;
            }
        }
    }
    return identity;
}

/* --------------------------------------------------------------- telemetry */

namespace {

void read_hwmon_telemetry(GpuTelemetry& telemetry, const std::string& hwmon_dir) {
    bool saw_temp = false;
    bool implausible = false;
    for (uint32_t i = 1; i <= 6; ++i) {
        const std::string base = hwmon_dir + "/temp" + std::to_string(i);
        uint64_t milli_c = 0;
        if (!read_u64_attr(base + "_input", milli_c)) continue;
        saw_temp = true;
        const std::string label = read_trimmed(base + "_label");
        const double celsius = static_cast<double>(milli_c) / 1000.0;
        if (!(celsius >= 0.0 && celsius <= 110.0)) {
            implausible = true;
            continue;
        }
        if (label == "edge") {
            telemetry.temp_edge_c = celsius;
            telemetry.fields.mark_measured(GpuField::TempEdge);
        } else if (label == "junction") {
            telemetry.temp_junction_c = celsius;
            telemetry.fields.mark_measured(GpuField::TempJunction);
        } else if (label == "mem") {
            telemetry.temp_mem_c = celsius;
            telemetry.fields.mark_measured(GpuField::TempMem);
        }
    }
    if (telemetry.temp_edge_c.has_value() || telemetry.temp_junction_c.has_value() ||
        telemetry.temp_mem_c.has_value()) {
        telemetry.temp_state = "MEASURED";
    } else if (implausible) {
        telemetry.temp_state = "NODATA:thermal-implausible";
    } else if (saw_temp) {
        telemetry.temp_state = "NODATA:thermal-label-absent";
    } else {
        telemetry.temp_state = "NODATA:thermal-unreadable";
    }

    uint64_t micro_watts = 0;
    if (read_u64_attr(hwmon_dir + "/power1_average", micro_watts) ||
        read_u64_attr(hwmon_dir + "/power1_input", micro_watts)) {
        telemetry.power_watts = static_cast<double>(micro_watts) / 1e6;
        telemetry.power_state = "MEASURED";
        telemetry.fields.mark_measured(GpuField::Power);
    }
    uint64_t cap_uw = 0;
    if (read_u64_attr(hwmon_dir + "/power1_cap", cap_uw)) {
        telemetry.power_cap_uw = cap_uw;
        telemetry.fields.mark_measured(GpuField::PowerCap);
    }

    uint64_t fan = 0;
    if (read_u64_attr(hwmon_dir + "/fan1_input", fan)) {
        telemetry.fan_rpm = static_cast<uint32_t>(fan);
        telemetry.fields.mark_measured(GpuField::Fan);
    }

    for (uint32_t i = 1; i <= 4; ++i) {
        const std::string base = hwmon_dir + "/freq" + std::to_string(i);
        uint64_t hz = 0;
        if (!read_u64_attr(base + "_input", hz)) continue;
        const std::string label = read_trimmed(base + "_label");
        const uint32_t mhz = static_cast<uint32_t>(hz / 1000000ull);
        if (label == "sclk") {
            telemetry.sclk_mhz = mhz;
            telemetry.fields.mark_measured(GpuField::Sclk);
        } else if (label == "mclk") {
            telemetry.mclk_mhz = mhz;
            telemetry.fields.mark_measured(GpuField::Mclk);
        }
    }
}

} // namespace

GpuTelemetry read_gpu_telemetry(const GpuIdentity& identity) noexcept {
    GpuTelemetry telemetry;
    if (!identity.present) {
        telemetry.state = identity.state;
        return telemetry;
    }
    telemetry.present   = true;
    telemetry.card_node = identity.card_node;
    const std::string root =
        identity.drm_root.empty() ? std::string("/sys/class/drm") : identity.drm_root;

    const std::string base = root + "/" + identity.card_node + "/device";
    uint64_t value = 0;
    uint32_t busy = 0;
    if (read_u64_attr(base + "/gpu_busy_percent", value)) {
        busy = static_cast<uint32_t>(value);
        telemetry.gpu_busy_percent = busy;
        telemetry.fields.mark_measured(GpuField::GpuBusy);
    }
    if (read_u64_attr(base + "/mem_busy_percent", value)) {
        telemetry.mem_busy_percent = static_cast<uint32_t>(value);
        telemetry.fields.mark_measured(GpuField::MemBusy);
    }
    if (read_u64_attr(base + "/mem_info_vram_used", value)) {
        telemetry.vram_used_bytes = value;
        telemetry.vram_state = "MEASURED";
        telemetry.fields.mark_measured(GpuField::VramUsed);
    }
    if (read_u64_attr(base + "/mem_info_gtt_used", value)) {
        telemetry.gtt_used_bytes = value;
        telemetry.fields.mark_measured(GpuField::GttUsed);
    }
    const std::string link_speed = read_trimmed(base + "/current_link_speed");
    if (!link_speed.empty()) telemetry.pcie_link_speed = link_speed;
    if (read_u64_attr(base + "/current_link_width", value)) {
        telemetry.pcie_link_width = static_cast<uint32_t>(value);
    }
    if (!telemetry.pcie_link_speed.empty() || telemetry.pcie_link_width.has_value()) {
        telemetry.fields.mark_measured(GpuField::PcieLink);
    }

    if (!identity.hwmon_node.empty()) {
        read_hwmon_telemetry(telemetry, base + "/hwmon/" + identity.hwmon_node);
    }

    const bool any = !telemetry.fields.field_nodata(GpuField::GpuBusy) ||
                     !telemetry.fields.field_nodata(GpuField::VramUsed) ||
                     !telemetry.fields.field_nodata(GpuField::TempEdge) ||
                     !telemetry.fields.field_nodata(GpuField::Power);
    telemetry.state = any ? "MEASURED" : "NODATA:gpu-sysfs-unreadable";
    return telemetry;
}

GpuTelemetry read_gpu_telemetry(std::string_view drm_root) noexcept {
    return read_gpu_telemetry(read_gpu_identity(drm_root));
}

/* -------------------------------------------------- per-process attribution */

namespace {

bool numeric_name(const std::string& name) noexcept {
    if (name.empty()) return false;
    for (const char c : name) {
        if (c < '0' || c > '9') return false;
    }
    return true;
}

/* Numeric value after "key" on its line ("drm-total-vram:\t1024 KiB" -> 1024). */
uint64_t fdinfo_value(const std::string& text, std::string_view key) noexcept {
    size_t pos = 0;
    while (pos < text.size()) {
        size_t eol = text.find('\n', pos);
        if (eol == std::string::npos) eol = text.size();
        const std::string_view line(text.data() + pos, eol - pos);
        if (line.size() > key.size() && line.substr(0, key.size()) == key) {
            uint64_t value = 0;
            if (parse_u64_text(line.substr(key.size()), value)) return value;
            return 0;
        }
        pos = eol + 1;
    }
    return 0;
}

std::string fdinfo_string(const std::string& text, std::string_view key) noexcept {
    size_t pos = 0;
    while (pos < text.size()) {
        size_t eol = text.find('\n', pos);
        if (eol == std::string::npos) eol = text.size();
        std::string_view line(text.data() + pos, eol - pos);
        if (line.size() > key.size() && line.substr(0, key.size()) == key) {
            std::string_view value = line.substr(key.size());
            while (!value.empty() && (value.front() == ' ' || value.front() == '\t')) {
                value.remove_prefix(1);
            }
            while (!value.empty() && (value.back() == ' ' || value.back() == '\t' ||
                                      value.back() == '\r')) {
                value.remove_suffix(1);
            }
            return std::string(value);
        }
        pos = eol + 1;
    }
    return {};
}

} // namespace

GpuProcessAttribution read_gpu_process_attribution(std::string_view pci_slot,
                                                   std::string_view proc_root) noexcept {
    GpuProcessAttribution attribution;
    attribution.pci_slot.assign(pci_slot);
    const std::string root(proc_root);

    DIR* proc = opendir(root.c_str());
    if (proc == nullptr) {
        attribution.state = "NODATA:proc-unreadable";
        return attribution;
    }
    std::vector<std::string> pids;
    while (const dirent* entry = readdir(proc)) {
        const std::string name(entry->d_name);
        if (numeric_name(name)) pids.push_back(name);
    }
    closedir(proc);

    for (const std::string& pid_text : pids) {
        const std::string pid_root = root + "/" + pid_text + "/fdinfo";
        DIR* fdinfo = opendir(pid_root.c_str());
        if (fdinfo == nullptr) continue; /* vanished or unreadable process */
        GpuProcessEntry entry;
        entry.pid = static_cast<uint32_t>(std::strtoul(pid_text.c_str(), nullptr, 10));
        bool any_client = false;
        while (const dirent* fd_entry = readdir(fdinfo)) {
            const std::string fd_name(fd_entry->d_name);
            if (!numeric_name(fd_name)) continue;
            std::string text;
            if (!read_text_file(pid_root + "/" + fd_name, text)) {
                ++attribution.fdinfo_unreadable;
                continue;
            }
            if (text.find("drm-driver:") == std::string::npos) continue;
            const std::string pdev = fdinfo_string(text, "drm-pdev:");
            if (!attribution.pci_slot.empty() && !pdev.empty() &&
                pdev != attribution.pci_slot) {
                continue;
            }
            ++attribution.fdinfo_readable;
            any_client = true;
            entry.vram_kib += fdinfo_value(text, "drm-total-vram:");
            entry.gtt_kib += fdinfo_value(text, "drm-total-gtt:");
            entry.gfx_engine_ns += fdinfo_value(text, "drm-engine-gfx:");
        }
        closedir(fdinfo);
        if (!any_client) continue;
        entry.comm = read_trimmed(root + "/" + pid_text + "/comm");
        attribution.total_vram_kib += entry.vram_kib;
        attribution.total_gtt_kib += entry.gtt_kib;
        attribution.processes.push_back(std::move(entry));
        ++attribution.processes_read;
    }

    std::sort(attribution.processes.begin(), attribution.processes.end(),
              [](const GpuProcessEntry& a, const GpuProcessEntry& b) {
                  if (a.vram_kib != b.vram_kib) return a.vram_kib > b.vram_kib;
                  return a.pid < b.pid;
              });
    if (attribution.processes.size() > kMaxGpuProcesses) {
        attribution.processes.resize(kMaxGpuProcesses);
        attribution.truncated = true;
    }
    attribution.measured = attribution.fdinfo_readable > 0;
    attribution.state =
        attribution.measured ? "MEASURED" : "NODATA:no-drm-client-fdinfo";
    return attribution;
}

std::string gpu_process_attribution_json(const GpuProcessAttribution& attribution) {
    std::vector<std::pair<std::string, std::string>> fields;
    fields.emplace_back("measured", bool_json(attribution.measured));
    fields.emplace_back("state", quote(attribution.state));
    fields.emplace_back("pci_slot",
                        measured_string_json(!attribution.pci_slot.empty(),
                                             attribution.pci_slot));
    fields.emplace_back("processes_read", std::to_string(attribution.processes_read));
    fields.emplace_back("fdinfo_readable", std::to_string(attribution.fdinfo_readable));
    fields.emplace_back("fdinfo_unreadable", std::to_string(attribution.fdinfo_unreadable));
    fields.emplace_back("total_vram_kib", std::to_string(attribution.total_vram_kib));
    fields.emplace_back("total_gtt_kib", std::to_string(attribution.total_gtt_kib));
    fields.emplace_back("truncated", bool_json(attribution.truncated));
    std::vector<std::string> processes;
    processes.reserve(attribution.processes.size());
    for (const GpuProcessEntry& entry : attribution.processes) {
        processes.push_back(make_object({
            {"comm", quote(entry.comm)},
            {"gfx_engine_ns", std::to_string(entry.gfx_engine_ns)},
            {"gtt_kib", std::to_string(entry.gtt_kib)},
            {"pid", std::to_string(entry.pid)},
            {"vram_kib", std::to_string(entry.vram_kib)},
        }));
    }
    fields.emplace_back("processes", make_array(std::move(processes)));
    return make_object(std::move(fields));
}

/* ----------------------------------------------------------------- Vulkan */

namespace {

/* Hand-declared Vulkan ABI prefixes.  The harness must build on a host
 * without Vulkan headers, so the few structs it touches are declared here and
 * gated by static_assert against the sizes/offsets the official headers
 * produce (checked against vulkan_core.h on this host).  Only the leading
 * fields are ever read; padding tails guarantee the loader can write the full
 * real struct without overflowing. */
struct VkApplicationInfoMin {
    uint32_t    sType              = 0;
    const void* pNext              = nullptr;
    const char* pApplicationName   = nullptr;
    uint32_t    applicationVersion = 0;
    const char* pEngineName        = nullptr;
    uint32_t    engineVersion      = 0;
    uint32_t    apiVersion         = 0;
};

struct VkInstanceCreateInfoMin {
    uint32_t                   sType                   = 0;
    const void*                pNext                   = nullptr;
    uint32_t                   flags                   = 0;
    const VkApplicationInfoMin* pApplicationInfo        = nullptr;
    uint32_t                   enabledLayerCount      = 0;
    const char* const*         ppEnabledLayerNames    = nullptr;
    uint32_t                   enabledExtensionCount  = 0;
    const char* const*         ppEnabledExtensionNames = nullptr;
};

struct VkPhysicalDevicePropertiesMin {
    uint32_t apiVersion    = 0;
    uint32_t driverVersion = 0;
    uint32_t vendorID      = 0;
    uint32_t deviceID      = 0;
    uint32_t deviceType    = 0;
    char     deviceName[256]{};
    uint8_t  tail[1024]{}; /* pipelineCacheUUID + limits + sparseProperties */
};

struct VkPhysicalDeviceProperties2Min {
    uint32_t                       sType = 0;
    void*                          pNext = nullptr;
    VkPhysicalDevicePropertiesMin  properties;
};

struct VkPhysicalDeviceDriverPropertiesMin {
    uint32_t sType       = 0;
    void*    pNext       = nullptr;
    uint32_t driverID    = 0;
    char     driverName[256]{};
    char     driverInfo[256]{};
    uint32_t conformanceVersionRaw = 0;
    uint8_t  tail[64]{};
};

struct VkMemoryTypeMin {
    uint32_t propertyFlags = 0;
    uint32_t heapIndex     = 0;
};

struct VkMemoryHeapMin {
    uint64_t size  = 0;
    uint32_t flags = 0;
    uint32_t pad   = 0;
};

struct VkPhysicalDeviceMemoryPropertiesMin {
    uint32_t         memoryTypeCount = 0;
    VkMemoryTypeMin  memoryTypes[32]{};
    uint32_t         memoryHeapCount = 0;
    VkMemoryHeapMin  memoryHeaps[16]{};
};

static_assert(sizeof(VkApplicationInfoMin) == 48, "VkApplicationInfo ABI drift");
static_assert(sizeof(VkInstanceCreateInfoMin) == 64, "VkInstanceCreateInfo ABI drift");
static_assert(offsetof(VkPhysicalDevicePropertiesMin, deviceName) == 20,
              "VkPhysicalDeviceProperties prefix ABI drift");
static_assert(sizeof(VkPhysicalDevicePropertiesMin) >= 824,
              "VkPhysicalDeviceProperties buffer too small");
static_assert(sizeof(VkPhysicalDeviceProperties2Min) >= 840,
              "VkPhysicalDeviceProperties2 buffer too small");
static_assert(offsetof(VkPhysicalDeviceDriverPropertiesMin, driverName) == 20,
              "VkPhysicalDeviceDriverProperties prefix ABI drift");
static_assert(offsetof(VkPhysicalDeviceDriverPropertiesMin, driverInfo) == 276,
              "VkPhysicalDeviceDriverProperties prefix ABI drift");
static_assert(offsetof(VkPhysicalDeviceDriverPropertiesMin, conformanceVersionRaw) == 532,
              "VkPhysicalDeviceDriverProperties prefix ABI drift");
static_assert(sizeof(VkPhysicalDeviceDriverPropertiesMin) >= 536,
              "VkPhysicalDeviceDriverProperties buffer too small");
static_assert(sizeof(VkPhysicalDeviceMemoryPropertiesMin) == 520,
              "VkPhysicalDeviceMemoryProperties ABI drift");

constexpr uint32_t kVkStructureTypeInstanceCreateInfo   = 1;
constexpr uint32_t kVkStructureTypeProperties2           = 1000059001u;
constexpr uint32_t kVkStructureTypeDriverProperties      = 1000196000u;
constexpr uint32_t kVkApiVersion11                       = 0x00401000u;
constexpr uint32_t kVkSuccess                           = 0;
constexpr uint32_t kVkIncomplete                        = 5;
constexpr uint32_t kVkMemoryHeapDeviceLocalBit          = 0x00000001u;

struct VkInstance_T;
struct VkPhysicalDevice_T;
using VkInstance       = VkInstance_T*;
using VkPhysicalDevice = VkPhysicalDevice_T*;

using PFN_vkVoidFunction                  = void (*)();
using PFN_vkGetInstanceProcAddr           = PFN_vkVoidFunction (*)(VkInstance, const char*);
using PFN_vkCreateInstance                = int32_t (*)(const VkInstanceCreateInfoMin*, const void*, VkInstance*);
using PFN_vkDestroyInstance               = void (*)(VkInstance, const void*);
using PFN_vkEnumerateInstanceVersion      = int32_t (*)(uint32_t*);
using PFN_vkEnumeratePhysicalDevices      = int32_t (*)(VkInstance, uint32_t*, VkPhysicalDevice*);
using PFN_vkGetPhysicalDeviceProperties   = void (*)(VkPhysicalDevice, VkPhysicalDevicePropertiesMin*);
using PFN_vkGetPhysicalDeviceProperties2  = void (*)(VkPhysicalDevice, VkPhysicalDeviceProperties2Min*);
using PFN_vkGetPhysicalDeviceMemoryProperties =
    void (*)(VkPhysicalDevice, VkPhysicalDeviceMemoryPropertiesMin*);

std::string fixed_string(const char* text, size_t capacity) {
    size_t length = 0;
    while (length < capacity && text[length] != '\0') ++length;
    return std::string(text, length);
}

/* Vulkan version encoding used by apiVersion and by RADV/Mesa driverVersion:
 * major << 22 | minor << 12 | patch. */
std::string vulkan_version_string(uint32_t version) {
    if (version == 0) return {};
    return std::to_string((version >> 22) & 0x7fu) + "." +
           std::to_string((version >> 12) & 0x3ffu) + "." +
           std::to_string(version & 0xfffu);
}

std::string conformance_string(uint32_t raw) {
    const unsigned char* bytes = reinterpret_cast<const unsigned char*>(&raw);
    return std::to_string(bytes[0]) + "." + std::to_string(bytes[1]) + "." +
           std::to_string(bytes[2]) + "." + std::to_string(bytes[3]);
}

#if defined(__linux__)
struct DlHandle {
    void* handle = nullptr;
    ~DlHandle() {
        if (handle != nullptr) ::dlclose(handle);
    }
};

struct VkInstanceGuard {
    VkInstance              instance = nullptr;
    PFN_vkDestroyInstance   destroy  = nullptr;
    ~VkInstanceGuard() {
        if (instance != nullptr && destroy != nullptr) destroy(instance, nullptr);
    }
};

void probe_vulkan_impl(VulkanDeviceInfo& info, uint32_t prefer_vendor,
                       uint32_t prefer_device) {
    DlHandle lib;
    lib.handle = ::dlopen("libvulkan.so.1", RTLD_NOW | RTLD_LOCAL);
    if (lib.handle == nullptr) {
        lib.handle = ::dlopen("libvulkan.so", RTLD_NOW | RTLD_LOCAL);
    }
    if (lib.handle == nullptr) {
        info.state = "NODATA:vulkan-loader-absent";
        return;
    }
    info.loader = "libvulkan.so.1";

    auto gipa = reinterpret_cast<PFN_vkGetInstanceProcAddr>(
        ::dlsym(lib.handle, "vkGetInstanceProcAddr"));
    if (gipa == nullptr) {
        info.state = "NODATA:vulkan-loader-symbol:vkGetInstanceProcAddr";
        return;
    }

    if (auto enumerate_version =
            reinterpret_cast<PFN_vkEnumerateInstanceVersion>(
                gipa(nullptr, "vkEnumerateInstanceVersion"));
        enumerate_version != nullptr) {
        uint32_t version = 0;
        if (enumerate_version(&version) == static_cast<int32_t>(kVkSuccess)) {
            info.instance_api_version = version;
        }
    }

    auto create_instance = reinterpret_cast<PFN_vkCreateInstance>(
        gipa(nullptr, "vkCreateInstance"));
    if (create_instance == nullptr) {
        info.state = "NODATA:vulkan-loader-symbol:vkCreateInstance";
        return;
    }

    VkApplicationInfoMin app;
    app.sType              = 0; /* VK_STRUCTURE_TYPE_APPLICATION_INFO */
    app.pApplicationName   = "cyber-harness";
    app.applicationVersion = 0x00020000u;
    app.pEngineName        = "cyber";
    app.engineVersion      = 0x00020000u;
    app.apiVersion         = kVkApiVersion11;

    VkInstanceCreateInfoMin create_info;
    create_info.sType             = kVkStructureTypeInstanceCreateInfo;
    create_info.pApplicationInfo  = &app;

    VkInstanceGuard instance;
    int32_t rc = create_instance(&create_info, nullptr, &instance.instance);
    if (rc != static_cast<int32_t>(kVkSuccess)) {
        /* Fall back to the loader's default (1.0) API version. */
        app.apiVersion = 0;
        rc = create_instance(&create_info, nullptr, &instance.instance);
    }
    if (rc != static_cast<int32_t>(kVkSuccess) || instance.instance == nullptr) {
        info.state = "NODATA:vulkan-instance-failed:rc=" + std::to_string(rc);
        return;
    }
    instance.destroy = reinterpret_cast<PFN_vkDestroyInstance>(
        gipa(instance.instance, "vkDestroyInstance"));

    auto enumerate_devices = reinterpret_cast<PFN_vkEnumeratePhysicalDevices>(
        gipa(instance.instance, "vkEnumeratePhysicalDevices"));
    auto get_properties = reinterpret_cast<PFN_vkGetPhysicalDeviceProperties>(
        gipa(instance.instance, "vkGetPhysicalDeviceProperties"));
    auto get_properties2 = reinterpret_cast<PFN_vkGetPhysicalDeviceProperties2>(
        gipa(instance.instance, "vkGetPhysicalDeviceProperties2"));
    auto get_memory = reinterpret_cast<PFN_vkGetPhysicalDeviceMemoryProperties>(
        gipa(instance.instance, "vkGetPhysicalDeviceMemoryProperties"));
    if (enumerate_devices == nullptr || get_properties == nullptr ||
        get_memory == nullptr) {
        info.state = "NODATA:vulkan-loader-symbol:device-query";
        return;
    }

    uint32_t count = 0;
    rc = enumerate_devices(instance.instance, &count, nullptr);
    if ((rc != static_cast<int32_t>(kVkSuccess) &&
         rc != static_cast<int32_t>(kVkIncomplete)) ||
        count == 0) {
        info.state = count == 0 ? "NODATA:vulkan-no-physical-device"
                               : "NODATA:vulkan-enumerate-failed:rc=" + std::to_string(rc);
        return;
    }
    std::vector<VkPhysicalDevice> devices(count);
    rc = enumerate_devices(instance.instance, &count, devices.data());
    if (rc != static_cast<int32_t>(kVkSuccess) &&
        rc != static_cast<int32_t>(kVkIncomplete)) {
        info.state = "NODATA:vulkan-enumerate-failed:rc=" + std::to_string(rc);
        return;
    }
    devices.resize(count);
    if (devices.empty()) {
        info.state = "NODATA:vulkan-no-physical-device";
        return;
    }

    uint32_t chosen = 0;
    bool     match  = false;
    VkPhysicalDevicePropertiesMin chosen_props;
    for (uint32_t i = 0; i < count; ++i) {
        VkPhysicalDevicePropertiesMin props;
        get_properties(devices[i], &props);
        if (i == 0) chosen_props = props;
        if (props.vendorID == prefer_vendor && props.deviceID == prefer_device) {
            chosen = i;
            chosen_props = props;
            match = true;
            break;
        }
    }

    info.available       = true;
    info.preferred_match = match;
    info.device_count    = count;
    info.device_index    = chosen;
    info.api_version     = chosen_props.apiVersion;
    info.driver_version  = chosen_props.driverVersion;
    info.vendor_id       = chosen_props.vendorID;
    info.device_id       = chosen_props.deviceID;
    info.device_type     = chosen_props.deviceType;
    info.device_name     = fixed_string(chosen_props.deviceName, sizeof(chosen_props.deviceName));
    info.api_version_string    = vulkan_version_string(info.api_version);
    info.driver_version_string = vulkan_version_string(info.driver_version);

    if (get_properties2 != nullptr) {
        VkPhysicalDeviceDriverPropertiesMin driver_props;
        driver_props.sType = kVkStructureTypeDriverProperties;
        VkPhysicalDeviceProperties2Min props2;
        props2.sType      = kVkStructureTypeProperties2;
        props2.pNext      = &driver_props;
        get_properties2(devices[chosen], &props2);
        info.driver_id   = driver_props.driverID;
        info.driver_name = fixed_string(driver_props.driverName, sizeof(driver_props.driverName));
        info.driver_info = fixed_string(driver_props.driverInfo, sizeof(driver_props.driverInfo));
        info.conformance = conformance_string(driver_props.conformanceVersionRaw);
    }

    VkPhysicalDeviceMemoryPropertiesMin memory;
    get_memory(devices[chosen], &memory);
    info.heap_count = memory.memoryHeapCount;
    for (uint32_t heap = 0; heap < memory.memoryHeapCount && heap < 16; ++heap) {
        const VkMemoryHeapMin& entry = memory.memoryHeaps[heap];
        if ((entry.flags & kVkMemoryHeapDeviceLocalBit) != 0) {
            info.device_local_bytes += entry.size;
        } else {
            info.host_visible_bytes += entry.size;
        }
    }

    info.state = match ? "MEASURED:vulkan-device" : "MEASURED:vulkan-device-unmatched";
}
#endif

} // namespace

VulkanDeviceInfo probe_vulkan_device(uint32_t prefer_vendor,
                                     uint32_t prefer_device) noexcept {
    VulkanDeviceInfo info;
#if defined(__linux__)
    try {
        probe_vulkan_impl(info, prefer_vendor, prefer_device);
    } catch (...) {
        info.state = "NODATA:vulkan-probe-exception";
    }
#else
    (void)prefer_vendor;
    (void)prefer_device;
    info.state = "NODATA:unsupported-platform:vulkan";
#endif
    return info;
}

/* ------------------------------------------------------------- admission */

bool gpu_quiet_hours(uint32_t local_hour_24, uint32_t start_hour,
                     uint32_t end_hour) noexcept {
    if (local_hour_24 > 23 || start_hour > 23 || end_hour > 23) return false;
    if (start_hour == end_hour) return false; /* window disabled */
    if (start_hour < end_hour) {
        return local_hour_24 >= start_hour && local_hour_24 < end_hour;
    }
    return local_hour_24 >= start_hour || local_hour_24 < end_hour;
}

const char* gpu_admission_verdict_name(GpuAdmissionVerdict verdict) noexcept {
    switch (verdict) {
        case GpuAdmissionVerdict::Admit: return "admit";
        case GpuAdmissionVerdict::StepDown: return "stepdown";
        case GpuAdmissionVerdict::Reject: return "reject";
        case GpuAdmissionVerdict::NoData: return "nodata";
    }
    return "nodata";
}

GpuAdmission admit_gpu_work(const GpuIdentity& identity, const GpuTelemetry& telemetry,
                            const GpuAdmissionRequest& request,
                            const GpuPolicy& policy) noexcept {
    GpuAdmission admission;
    if (!identity.present) {
        admission.state  = identity.state;
        admission.reason = identity.state;
        return admission;
    }

    bool reject   = false;
    bool stepdown = false;
    auto add_reason = [&admission](std::string entry) {
        if (!admission.reason.empty()) admission.reason.push_back(';');
        admission.reason += entry;
    };

    /* Thermal: the same 72/76 C contract as thermal_admission(). An unreadable
     * sensor is NODATA and changes nothing - it never fabricates a lockout. */
    if (telemetry.temp_edge_c.has_value()) {
        admission.thermal_state = "MEASURED";
        const double celsius = *telemetry.temp_edge_c;
        if (celsius >= policy.lockout_temp_c) {
            admission.thermal_lockout = true;
            reject = true;
            add_reason("thermal-lockout:gpu=" + format_double(celsius, 1) + "C>=" +
                       format_double(policy.lockout_temp_c, 1) + "C");
        } else if (celsius >= policy.stepdown_temp_c) {
            admission.thermal_stepdown = true;
            stepdown = true;
            add_reason("thermal-stepdown:gpu=" + format_double(celsius, 1) + "C>=" +
                       format_double(policy.stepdown_temp_c, 1) + "C");
        } else {
            add_reason("thermal-normal:gpu=" + format_double(celsius, 1) + "C");
        }
    } else {
        admission.thermal_state = telemetry.temp_state;
        add_reason(telemetry.temp_state);
    }

    /* VRAM: a request is only admitted against measured total AND used. */
    const bool vram_total_measured =
        identity.fields.field_measured(GpuField::VramTotal);
    const bool vram_used_measured = telemetry.vram_used_bytes.has_value();
    if (vram_total_measured && vram_used_measured && identity.vram_total_bytes > 0) {
        const uint64_t total = identity.vram_total_bytes;
        const uint64_t used  = *telemetry.vram_used_bytes;
        if (used > total) {
            admission.vram_state = "NODATA:vram-used-exceeds-total";
            add_reason(admission.vram_state);
        } else {
            admission.vram_headroom_bytes =
                total > used + policy.vram_reserve_bytes
                    ? total - used - policy.vram_reserve_bytes
                    : 0;
            admission.vram_state = "MEASURED";
            const double fraction = static_cast<double>(used) /
                                    static_cast<double>(total);
            if (fraction >= policy.refuse_vram_fraction) {
                admission.vram_pressure = true;
                add_reason("vram-pressure:used=" + format_double(fraction * 100.0, 1) +
                           "%>=" + format_double(policy.refuse_vram_fraction * 100.0, 1) +
                           "%");
                if (request.requested_vram_bytes > 0) reject = true;
                else stepdown = true;
            } else if (fraction >= policy.stepdown_vram_fraction) {
                admission.vram_pressure = true;
                stepdown = true;
                add_reason("vram-stepdown:used=" + format_double(fraction * 100.0, 1) +
                           "%>=" + format_double(policy.stepdown_vram_fraction * 100.0, 1) +
                           "%");
            }
        }
    } else {
        admission.vram_state = "NODATA:vram-unmeasured";
        add_reason(admission.vram_state);
    }

    if (request.requested_vram_bytes > 0) {
        if (!vram_total_measured || !vram_used_measured ||
            identity.vram_total_bytes == 0) {
            admission.verdict     = GpuAdmissionVerdict::NoData;
            admission.gpu_allowed = false;
            admission.inflight_cap = 0;
            admission.state       = "NODATA:vram-unmeasured";
            admission.reason      = admission.vram_state;
            return admission;
        }
        if (request.requested_vram_bytes > admission.vram_headroom_bytes) {
            reject = true;
            add_reason("vram-request-exceeds-headroom:requested=" +
                       std::to_string(request.requested_vram_bytes) + ",headroom=" +
                       std::to_string(admission.vram_headroom_bytes));
        }
    }

    /* Quiet hours: a resolved hour gates; an unresolved clock stays a typed
     * NODATA and is left to the fail-closed clock gate in cyber::pipeline. */
    if (request.local_hour_24 < 0 || request.local_hour_24 > 23) {
        admission.quiet_hours_state = "NODATA:local-hour-unresolved";
        add_reason(admission.quiet_hours_state);
    } else if (!policy.enforce_quiet_hours) {
        admission.quiet_hours_state = "DISABLED";
    } else {
        admission.quiet_hours = gpu_quiet_hours(
            static_cast<uint32_t>(request.local_hour_24), policy.quiet_start_hour,
            policy.quiet_end_hour);
        admission.quiet_hours_state =
            admission.quiet_hours ? "MEASURED:quiet-hours" : "MEASURED:awake-window";
        if (admission.quiet_hours && !policy.gpu_allowed_in_quiet_hours) {
            reject = true;
            add_reason("quiet-hours:local-hour=" +
                       std::to_string(request.local_hour_24) + " in [" +
                       std::to_string(policy.quiet_start_hour) + "," +
                       std::to_string(policy.quiet_end_hour) + ")");
        }
    }

    uint32_t cap = policy.max_inflight;
    if (admission.thermal_stepdown || admission.vram_pressure) {
        cap = std::max(1u, policy.max_inflight / 4u);
    }
    if (request.requested_inflight > cap) {
        stepdown = true;
        add_reason("inflight-congested:requested=" +
                   std::to_string(request.requested_inflight) + ">cap=" +
                   std::to_string(cap));
    }
    admission.inflight_cap = reject ? 0u : cap;

    if (reject) {
        admission.verdict     = GpuAdmissionVerdict::Reject;
        admission.gpu_allowed = false;
        admission.state       = "MEASURED:reject";
    } else if (stepdown) {
        admission.verdict     = GpuAdmissionVerdict::StepDown;
        admission.gpu_allowed = true;
        admission.state       = "MEASURED:stepdown";
    } else {
        admission.verdict     = GpuAdmissionVerdict::Admit;
        admission.gpu_allowed = true;
        admission.state       = "MEASURED:admit";
    }
    return admission;
}

/* ------------------------------------------------------------------ JSON */

namespace {

std::string pci_id_string(uint32_t vendor, uint32_t device) {
    std::ostringstream out;
    out << std::hex << std::setfill('0') << std::setw(4) << vendor << ":" << std::setw(4)
        << device;
    return out.str();
}

std::string gpu_nodata_json(const GpuFieldMask& mask,
                            const std::vector<GpuField>& scope) {
    std::vector<std::string> entries;
    for (const GpuField field : scope) {
        if (mask.field_nodata(field)) {
            entries.emplace_back(quote(gpu_field_name(field)));
        }
    }
    std::sort(entries.begin(), entries.end());
    return make_array(std::move(entries));
}

const std::vector<GpuField>& identity_scope() {
    static const std::vector<GpuField> scope = {
        GpuField::PciId,      GpuField::SubsystemId, GpuField::Driver,
        GpuField::CardNode,   GpuField::RenderNode,  GpuField::Hwmon,
        GpuField::VramTotal,  GpuField::VramVisible, GpuField::GttTotal,
    };
    return scope;
}

const std::vector<GpuField>& telemetry_scope() {
    static const std::vector<GpuField> scope = {
        GpuField::TempEdge, GpuField::TempJunction, GpuField::TempMem,
        GpuField::GpuBusy,  GpuField::MemBusy,      GpuField::VramUsed,
        GpuField::GttUsed,  GpuField::Power,        GpuField::PowerCap,
        GpuField::Fan,      GpuField::Sclk,         GpuField::Mclk,
        GpuField::PcieLink,
    };
    return scope;
}

const char* vulkan_device_type_name(uint32_t type) noexcept {
    switch (type) {
        case 0: return "other";
        case 1: return "integrated-gpu";
        case 2: return "discrete-gpu";
        case 3: return "virtual-gpu";
        case 4: return "cpu";
        default: return "unknown";
    }
}

} // namespace

std::string gpu_identity_json(const GpuIdentity& identity) {
    const bool pci = identity.fields.field_measured(GpuField::PciId);
    const bool sub = identity.fields.field_measured(GpuField::SubsystemId);
    std::vector<std::pair<std::string, std::string>> fields;
    fields.emplace_back("present", bool_json(identity.present));
    fields.emplace_back("state", quote(identity.state));
    fields.emplace_back("reason", quote(identity.reason));
    fields.emplace_back("is_amd", bool_json(identity.is_amd()));
    fields.emplace_back("is_rx6600", bool_json(identity.is_rx6600()));
    fields.emplace_back("vendor_id", measured_u32_json(pci, identity.vendor_id));
    fields.emplace_back("device_id", measured_u32_json(pci, identity.device_id));
    fields.emplace_back("pci_id",
                        pci ? quote(pci_id_string(identity.vendor_id, identity.device_id))
                            : std::string("\"NODATA\""));
    fields.emplace_back(
        "subsystem_id",
        sub ? quote(pci_id_string(identity.subsystem_vendor_id,
                                  identity.subsystem_device_id))
            : std::string("\"NODATA\""));
    fields.emplace_back("pci_slot",
                        measured_string_json(!identity.pci_slot.empty(),
                                             identity.pci_slot));
    fields.emplace_back("driver",
                        measured_string_json(
                            identity.fields.field_measured(GpuField::Driver),
                            identity.driver));
    fields.emplace_back("card_node",
                        measured_string_json(
                            identity.fields.field_measured(GpuField::CardNode),
                            identity.card_node));
    fields.emplace_back("render_node",
                        measured_string_json(
                            identity.fields.field_measured(GpuField::RenderNode),
                            identity.render_node));
    fields.emplace_back("hwmon_node",
                        measured_string_json(
                            identity.fields.field_measured(GpuField::Hwmon),
                            identity.hwmon_node));
    fields.emplace_back("hwmon_name",
                        measured_string_json(
                            identity.fields.field_measured(GpuField::Hwmon),
                            identity.hwmon_name));
    fields.emplace_back("vram_total_bytes",
                        measured_u64_json(
                            identity.fields.field_measured(GpuField::VramTotal),
                            identity.vram_total_bytes));
    fields.emplace_back("vram_visible_bytes",
                        measured_u64_json(
                            identity.fields.field_measured(GpuField::VramVisible),
                            identity.vram_visible_bytes));
    fields.emplace_back("gtt_total_bytes",
                        measured_u64_json(
                            identity.fields.field_measured(GpuField::GttTotal),
                            identity.gtt_total_bytes));
    fields.emplace_back("nodata", gpu_nodata_json(identity.fields, identity_scope()));
    return make_object(std::move(fields));
}

std::string gpu_telemetry_json(const GpuTelemetry& telemetry) {
    std::vector<std::pair<std::string, std::string>> fields;
    fields.emplace_back("present", bool_json(telemetry.present));
    fields.emplace_back("state", quote(telemetry.state));
    fields.emplace_back("card_node", quote(telemetry.card_node));
    fields.emplace_back("temp_edge_c", opt_double_json(telemetry.temp_edge_c, 1));
    fields.emplace_back("temp_junction_c", opt_double_json(telemetry.temp_junction_c, 1));
    fields.emplace_back("temp_mem_c", opt_double_json(telemetry.temp_mem_c, 1));
    fields.emplace_back("gpu_busy_percent", opt_u32_json(telemetry.gpu_busy_percent));
    fields.emplace_back("mem_busy_percent", opt_u32_json(telemetry.mem_busy_percent));
    fields.emplace_back("vram_used_bytes", opt_u64_json(telemetry.vram_used_bytes));
    fields.emplace_back("gtt_used_bytes", opt_u64_json(telemetry.gtt_used_bytes));
    fields.emplace_back("power_watts", opt_double_json(telemetry.power_watts, 3));
    fields.emplace_back("power_cap_uw", opt_u64_json(telemetry.power_cap_uw));
    fields.emplace_back("fan_rpm", opt_u32_json(telemetry.fan_rpm));
    fields.emplace_back("sclk_mhz", opt_u32_json(telemetry.sclk_mhz));
    fields.emplace_back("mclk_mhz", opt_u32_json(telemetry.mclk_mhz));
    fields.emplace_back("pcie_link_width", opt_u32_json(telemetry.pcie_link_width));
    fields.emplace_back("pcie_link_speed",
                        measured_string_json(!telemetry.pcie_link_speed.empty(),
                                             telemetry.pcie_link_speed));
    fields.emplace_back("temp_state", quote(telemetry.temp_state));
    fields.emplace_back("vram_state", quote(telemetry.vram_state));
    fields.emplace_back("power_state", quote(telemetry.power_state));
    fields.emplace_back("nodata", gpu_nodata_json(telemetry.fields, telemetry_scope()));
    return make_object(std::move(fields));
}

std::string vulkan_device_json(const VulkanDeviceInfo& device) {
    std::vector<std::pair<std::string, std::string>> fields;
    fields.emplace_back("available", bool_json(device.available));
    fields.emplace_back("preferred_match", bool_json(device.preferred_match));
    fields.emplace_back("state", quote(device.state));
    fields.emplace_back("loader",
                        measured_string_json(!device.loader.empty(), device.loader));
    fields.emplace_back("instance_api_version",
                        vulkan_version_string(device.instance_api_version).empty()
                            ? std::string("\"NODATA\"")
                            : quote(vulkan_version_string(device.instance_api_version)));
    fields.emplace_back("device_count", std::to_string(device.device_count));
    fields.emplace_back("device_index", std::to_string(device.device_index));
    fields.emplace_back("api_version",
                        device.api_version_string.empty()
                            ? std::string("\"NODATA\"")
                            : quote(device.api_version_string));
    fields.emplace_back("driver_version_raw", std::to_string(device.driver_version));
    fields.emplace_back("driver_version",
                        device.driver_version_string.empty()
                            ? std::string("\"NODATA\"")
                            : quote(device.driver_version_string));
    fields.emplace_back("vendor_id", std::to_string(device.vendor_id));
    fields.emplace_back("device_id", std::to_string(device.device_id));
    fields.emplace_back("device_type", quote(vulkan_device_type_name(device.device_type)));
    fields.emplace_back("device_name", quote(device.device_name));
    fields.emplace_back("driver_id", std::to_string(device.driver_id));
    fields.emplace_back("driver_name", quote(device.driver_name));
    fields.emplace_back("driver_info", quote(device.driver_info));
    fields.emplace_back("conformance", quote(device.conformance));
    fields.emplace_back("is_radv", bool_json(device.is_radv()));
    fields.emplace_back("is_rx6600", bool_json(device.is_rx6600()));
    fields.emplace_back("heap_count", std::to_string(device.heap_count));
    fields.emplace_back("device_local_bytes", std::to_string(device.device_local_bytes));
    fields.emplace_back("host_visible_bytes", std::to_string(device.host_visible_bytes));
    return make_object(std::move(fields));
}

std::string gpu_envelope_json(const GpuIdentity& identity, const GpuTelemetry& telemetry,
                              const VulkanDeviceInfo& vulkan) {
    std::vector<std::pair<std::string, std::string>> fields;
    fields.emplace_back("identity", gpu_identity_json(identity));
    fields.emplace_back("telemetry", gpu_telemetry_json(telemetry));
    fields.emplace_back("vulkan", vulkan_device_json(vulkan));
    const Rdna2Profile* base = rdna2_profile_for(identity);
    fields.emplace_back(
        "rdna2_profile",
        base != nullptr
            ? rdna2_profile_json(rdna2_autotune(*base, identity, telemetry))
            : std::string("null"));
    return make_object(std::move(fields));
}

std::string gpu_admission_json(const GpuAdmission& admission) {
    std::vector<std::pair<std::string, std::string>> fields;
    fields.emplace_back("verdict", quote(gpu_admission_verdict_name(admission.verdict)));
    fields.emplace_back("gpu_allowed", bool_json(admission.gpu_allowed));
    fields.emplace_back("inflight_cap", std::to_string(admission.inflight_cap));
    fields.emplace_back("vram_headroom_bytes",
                        std::to_string(admission.vram_headroom_bytes));
    fields.emplace_back("thermal_lockout", bool_json(admission.thermal_lockout));
    fields.emplace_back("thermal_stepdown", bool_json(admission.thermal_stepdown));
    fields.emplace_back("vram_pressure", bool_json(admission.vram_pressure));
    fields.emplace_back("quiet_hours", bool_json(admission.quiet_hours));
    fields.emplace_back("state", quote(admission.state));
    fields.emplace_back("reason", quote(admission.reason));
    fields.emplace_back("thermal_state", quote(admission.thermal_state));
    fields.emplace_back("vram_state", quote(admission.vram_state));
    fields.emplace_back("quiet_hours_state", quote(admission.quiet_hours_state));
    return make_object(std::move(fields));
}

/* ------------------------------------------------- RDNA2 / llama profile */

const Rdna2Profile* rdna2_profile_for(const GpuIdentity& identity) noexcept {
    static const Rdna2Profile profile = rdna2_safe_default();
    return identity.is_rx6600() ? &profile : nullptr;
}

Rdna2Profile rdna2_safe_default() noexcept { return Rdna2Profile{}; }

Rdna2Profile rdna2_autotune(const Rdna2Profile& base, const GpuIdentity& identity,
                           const GpuTelemetry& telemetry) noexcept {
    Rdna2Profile profile = base;
    profile.tune_state   = "MODEL:profile-default";
    profile.tune_reason  = "no measured vram/thermal input";

    const bool vram_measured = identity.fields.field_measured(GpuField::VramTotal) &&
                               telemetry.vram_used_bytes.has_value() &&
                               identity.vram_total_bytes > 0;
    if (vram_measured) {
        const uint64_t used = *telemetry.vram_used_bytes;
        const uint64_t headroom =
            identity.vram_total_bytes > used + profile.vram_reserve_bytes
                ? identity.vram_total_bytes - used - profile.vram_reserve_bytes
                : 0;
        if (headroom < (1ull << 30)) {
            profile.llama_batch  = 128;
            profile.llama_ubatch = 32;
            profile.llama_threads = 4;
        } else if (headroom < (2ull << 30)) {
            profile.llama_batch  = 256;
            profile.llama_ubatch = 64;
            profile.llama_threads = 6;
        }
        profile.tune_state  = "MODEL:autotuned-from-measured-vram";
        profile.tune_reason = "headroom_bytes=" + std::to_string(headroom);
    }

    if (telemetry.temp_edge_c.has_value() &&
        *telemetry.temp_edge_c >= kThermalStepDownC) {
        profile.llama_batch = std::min(profile.llama_batch, 256u);
        profile.llama_ubatch = std::min(profile.llama_ubatch, 64u);
        profile.llama_threads = std::min(profile.llama_threads, 4u);
        profile.tune_state = "MODEL:autotuned-thermal";
        profile.tune_reason += ";edge_c=" + format_double(*telemetry.temp_edge_c, 1);
    }
    return profile;
}

GpuOffloadPlan plan_llama_offload(const GpuIdentity& identity,
                                 const GpuTelemetry& telemetry,
                                 uint64_t model_bytes, uint64_t kv_bytes_per_layer,
                                 uint32_t layer_count,
                                 uint64_t reserve_bytes) noexcept {
    GpuOffloadPlan plan;
    plan.model_bytes  = model_bytes;
    plan.kv_bytes     = kv_bytes_per_layer * static_cast<uint64_t>(layer_count);
    plan.total_layers = layer_count;
    plan.reserve_bytes = reserve_bytes;
    if (!identity.present) {
        plan.state = identity.state;
        return plan;
    }
    if (layer_count == 0) {
        plan.state  = "NODATA:layer-count-zero";
        plan.reason = "a layer-fit estimate needs at least one layer";
        return plan;
    }
    if (!identity.fields.field_measured(GpuField::VramTotal) ||
        !telemetry.vram_used_bytes.has_value() || identity.vram_total_bytes == 0) {
        plan.state  = "NODATA:vram-unmeasured";
        plan.reason = "measured VRAM total and used are both required";
        return plan;
    }
    plan.vram_total_bytes = identity.vram_total_bytes;
    plan.vram_used_bytes  = *telemetry.vram_used_bytes;
    if (plan.vram_used_bytes > plan.vram_total_bytes) {
        plan.state  = "NODATA:vram-used-exceeds-total";
        plan.reason = "sysfs used VRAM exceeds total VRAM";
        return plan;
    }
    plan.headroom_bytes =
        plan.vram_total_bytes > plan.vram_used_bytes + reserve_bytes
            ? plan.vram_total_bytes - plan.vram_used_bytes - reserve_bytes
            : 0;

    const double per_layer =
        static_cast<double>(model_bytes) / static_cast<double>(layer_count) +
        static_cast<double>(kv_bytes_per_layer);
    if (static_cast<double>(model_bytes + plan.kv_bytes) <=
        static_cast<double>(plan.headroom_bytes)) {
        plan.gpu_layers   = layer_count;
        plan.planned_bytes = model_bytes + plan.kv_bytes;
        plan.admissible   = true;
        plan.state        = "MODEL:full-offload-fits";
        plan.reason       = "weights+kv fit in measured headroom";
        return plan;
    }

    uint32_t layers = 0;
    if (per_layer > 0.0) {
        const double fits = static_cast<double>(plan.headroom_bytes) / per_layer;
        layers = fits >= static_cast<double>(layer_count)
                     ? layer_count
                     : static_cast<uint32_t>(fits);
    }
    plan.gpu_layers    = layers;
    plan.planned_bytes = static_cast<uint64_t>(per_layer * static_cast<double>(layers));
    if (layers == 0) {
        plan.admissible = false;
        plan.state      = "MODEL:no-layer-fits";
        plan.reason     = "measured headroom fits no complete layer";
        return plan;
    }
    plan.admissible = true;
    plan.state      = "MODEL:partial-offload";
    plan.reason     = "offload the layers that fit measured headroom";
    return plan;
}

std::string rdna2_profile_json(const Rdna2Profile& profile) {
    std::vector<std::pair<std::string, std::string>> fields;
    fields.emplace_back("name", quote(profile.name));
    fields.emplace_back("gfx_target", quote(profile.gfx_target));
    fields.emplace_back("vulkan_backend", quote(profile.vulkan_backend));
    fields.emplace_back("vulkan_device_name", quote(profile.vulkan_device_name));
    fields.emplace_back("pci_id",
                        quote(pci_id_string(profile.pci_vendor_id, profile.pci_device_id)));
    fields.emplace_back("compute_units", std::to_string(profile.compute_units));
    fields.emplace_back("wave_size", std::to_string(profile.wave_size));
    fields.emplace_back("nominal_vram_bytes", std::to_string(profile.nominal_vram_bytes));
    fields.emplace_back("vram_reserve_bytes", std::to_string(profile.vram_reserve_bytes));
    fields.emplace_back("llama_gpu_layers", std::to_string(profile.llama_gpu_layers));
    fields.emplace_back("llama_batch", std::to_string(profile.llama_batch));
    fields.emplace_back("llama_ubatch", std::to_string(profile.llama_ubatch));
    fields.emplace_back("llama_threads", std::to_string(profile.llama_threads));
    fields.emplace_back("llama_flash_attn", bool_json(profile.llama_flash_attn));
    fields.emplace_back("llama_kv_type", quote(profile.llama_kv_type));
    fields.emplace_back("llama_flags", quote(rdna2_llama_flags(profile)));
    fields.emplace_back("tune_state", quote(profile.tune_state));
    fields.emplace_back("tune_reason", quote(profile.tune_reason));
    return make_object(std::move(fields));
}

std::string gpu_offload_plan_json(const GpuOffloadPlan& plan) {
    std::vector<std::pair<std::string, std::string>> fields;
    fields.emplace_back("admissible", bool_json(plan.admissible));
    fields.emplace_back("state", quote(plan.state));
    fields.emplace_back("reason", quote(plan.reason));
    fields.emplace_back("gpu_layers", std::to_string(plan.gpu_layers));
    fields.emplace_back("total_layers", std::to_string(plan.total_layers));
    fields.emplace_back("vram_total_bytes", std::to_string(plan.vram_total_bytes));
    fields.emplace_back("vram_used_bytes", std::to_string(plan.vram_used_bytes));
    fields.emplace_back("reserve_bytes", std::to_string(plan.reserve_bytes));
    fields.emplace_back("headroom_bytes", std::to_string(plan.headroom_bytes));
    fields.emplace_back("model_bytes", std::to_string(plan.model_bytes));
    fields.emplace_back("kv_bytes", std::to_string(plan.kv_bytes));
    fields.emplace_back("planned_bytes", std::to_string(plan.planned_bytes));
    return make_object(std::move(fields));
}

std::string rdna2_llama_flags(const Rdna2Profile& profile) {
    std::ostringstream out;
    out << "--n-gpu-layers " << profile.llama_gpu_layers << " --batch-size "
        << profile.llama_batch << " --ubatch-size " << profile.llama_ubatch
        << " --threads " << profile.llama_threads;
    if (profile.llama_flash_attn) out << " --flash-attn";
    if (!profile.llama_kv_type.empty()) {
        out << " --cache-type-k " << profile.llama_kv_type << " --cache-type-v "
            << profile.llama_kv_type;
    }
    return out.str();
}

std::string rdna2_llama_env(const Rdna2Profile& profile,
                           uint32_t vulkan_device_index) {
    std::ostringstream out;
    out << "AMD_VULKAN_ICD=RADV\n";
    if (!profile.vulkan_backend.empty() &&
        vulkan_device_index != std::numeric_limits<uint32_t>::max()) {
        out << "GGML_VK_VISIBLE_DEVICES=" << vulkan_device_index << "\n";
    }
    return out.str();
}

} // namespace cyber::hardware
