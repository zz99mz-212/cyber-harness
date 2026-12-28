#include "cyber/resources.hpp"

#include "cyber/control.hpp"
#include "cyber/core.hpp"
#include "cyber/hardware.hpp"
#include "cyber/platform.hpp"

#include <fcntl.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <initializer_list>
#include <limits>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace cyber::resources {

namespace {

constexpr uint64_t kMaxU64 = std::numeric_limits<uint64_t>::max();

/* Bounds for the disk walker: enough for the product tree, never unbounded. */
constexpr uint64_t kMaxWalkEntries = 1'000'000;
constexpr int      kMaxWalkDepth   = 32;

uint64_t sat_add(uint64_t a, uint64_t b) noexcept {
    return (a > kMaxU64 - b) ? kMaxU64 : a + b;
}

uint64_t sat_mul(uint64_t a, uint64_t b) noexcept {
    if (a == 0 || b == 0) return 0;
    return (a > kMaxU64 / b) ? kMaxU64 : a * b;
}

/* --------- canonical JSON fragments (sorted keys, no whitespace) --------- */

std::string json_quote(std::string_view text) {
    std::string out;
    out.reserve(text.size() + 2);
    out.push_back('"');
    static constexpr char kHex[] = "0123456789abcdef";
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
                    out.push_back(kHex[(uc >> 4) & 0xFu]);
                    out.push_back(kHex[uc & 0xFu]);
                } else {
                    out.push_back(c);
                }
        }
    }
    out.push_back('"');
    return out;
}

std::string canonical_object(
    std::initializer_list<std::pair<std::string, std::string>> fields) {
    std::vector<std::pair<std::string, std::string>> sorted(fields);
    std::sort(sorted.begin(), sorted.end(),
              [](const auto& a, const auto& b) { return a.first < b.first; });
    std::string out = "{";
    for (size_t i = 0; i < sorted.size(); ++i) {
        if (i != 0) out.push_back(',');
        out.push_back('"');
        out += sorted[i].first;
        out += "\":";
        out += sorted[i].second;
    }
    out.push_back('}');
    return out;
}

std::string canonical_array(const std::vector<std::string>& values) {
    std::string out = "[";
    for (size_t i = 0; i < values.size(); ++i) {
        if (i != 0) out.push_back(',');
        out += values[i];
    }
    out.push_back(']');
    return out;
}

std::string fixed_decimal(double value, int precision = 6) {
    if (!std::isfinite(value)) return json_quote("NODATA:non-finite");
    char buf[64];
    const int n = std::snprintf(buf, sizeof buf, "%.*f", precision, value);
    if (n <= 0 || static_cast<size_t>(n) >= sizeof buf) return json_quote("NODATA:format");
    return std::string(buf, static_cast<size_t>(n));
}

std::string json_bool(bool value) { return value ? "true" : "false"; }

/* --------------------------------------------------------------- file I/O */

/* Reads a /proc pseudo-file through the platform seam. The seam owns the
 * Linux path and the typed NODATA fallback on other OSes; this wrapper only
 * bridges its std::string result to the fixed-buffer parsers below. It is
 * noexcept because a failed allocation must leave the caller's NODATA state
 * untouched, never escape. */
bool read_proc_text(const char* path, std::string& out) noexcept {
    std::string err;
    try {
        return cyber::platform::proc_text(path, &out, &err);
    } catch (...) {
        return false;
    }
}

bool parse_u64(std::string_view text, size_t& pos, uint64_t& out) noexcept {
    while (pos < text.size() && (text[pos] == ' ' || text[pos] == '\t')) ++pos;
    uint64_t value = 0;
    bool any = false;
    while (pos < text.size() && text[pos] >= '0' && text[pos] <= '9') {
        const uint64_t digit = static_cast<uint64_t>(text[pos] - '0');
        if (value > (kMaxU64 - digit) / 10) return false; /* overflow => NODATA */
        value = value * 10 + digit;
        ++pos;
        any = true;
    }
    if (!any) return false;
    out = value;
    return true;
}

/* Reads "<key> <number> kB" from procfs text and scales to bytes. */
bool find_kib_line(std::string_view text, std::string_view key, uint64_t& out) noexcept {
    size_t pos = 0;
    while (pos < text.size()) {
        size_t eol = text.find('\n', pos);
        if (eol == std::string_view::npos) eol = text.size();
        const std::string_view line = text.substr(pos, eol - pos);
        if (line.size() >= key.size() && line.substr(0, key.size()) == key) {
            size_t p = key.size();
            uint64_t kib = 0;
            if (!parse_u64(line, p, kib)) return false;
            if (kib > kMaxU64 / 1024) return false;
            out = kib * 1024;
            return true;
        }
        pos = eol + 1;
    }
    return false;
}

/* cgroup v2 unified path from /proc/self/cgroup ("0::/path"). */
bool cgroup_v2_root(char* out, size_t capacity) noexcept {
    std::string storage;
    if (!read_proc_text("/proc/self/cgroup", storage)) return false;
    std::string base;
    try {
        base = cyber::platform::sysfs_root() + "/fs/cgroup";
    } catch (...) {
        return false;
    }
    const std::string_view text(storage);
    size_t pos = 0;
    while (pos < text.size()) {
        size_t eol = text.find('\n', pos);
        if (eol == std::string_view::npos) eol = text.size();
        const std::string_view line = text.substr(pos, eol - pos);
        if (line.size() >= 3 && line[0] == '0' && line[1] == ':' && line[2] == ':') {
            const std::string_view path = line.substr(3);
            int written = 0;
            if (path == "/" || path.empty()) {
                written = std::snprintf(out, capacity, "%s", base.c_str());
            } else {
                written = std::snprintf(out, capacity, "%s%.*s", base.c_str(),
                                        static_cast<int>(path.size()), path.data());
            }
            return written > 0 && static_cast<size_t>(written) < capacity;
        }
        pos = eol + 1;
    }
    return false;
}

/* Parses the decimal number that follows `key` (for example "some avg10=")
 * in procfs text. Overflow of the integer part is NODATA. */
bool parse_double_after(std::string_view text, std::string_view key, double& out) noexcept {
    size_t pos = text.find(key);
    if (pos == std::string_view::npos) return false;
    pos += key.size();

    uint64_t whole = 0;
    bool any = false;
    while (pos < text.size() && text[pos] >= '0' && text[pos] <= '9') {
        const uint64_t digit = static_cast<uint64_t>(text[pos] - '0');
        if (whole > (kMaxU64 - digit) / 10) return false;
        whole = whole * 10 + digit;
        ++pos;
        any = true;
    }
    if (!any) return false;

    uint64_t frac = 0;
    uint64_t scale = 1;
    if (pos < text.size() && text[pos] == '.') {
        ++pos;
        while (pos < text.size() && text[pos] >= '0' && text[pos] <= '9' && scale <= 100) {
            frac = frac * 10 + static_cast<uint64_t>(text[pos] - '0');
            scale *= 10;
            ++pos;
        }
    }
    out = static_cast<double>(whole) +
          static_cast<double>(frac) / static_cast<double>(scale);
    return true;
}

/* Parses the "some" line of a PSI file into a PsiStat. */
bool parse_psi_stat(std::string_view text, PsiStat& out) noexcept {
    size_t some = text.find("some");
    if (some == std::string_view::npos) return false;
    size_t eol = text.find('\n', some);
    if (eol == std::string_view::npos) eol = text.size();
    const std::string_view line = text.substr(some, eol - some);

    PsiStat stat;
    if (!parse_double_after(line, "avg10=", stat.avg10)) return false;
    if (!parse_double_after(line, "avg60=", stat.avg60)) return false;
    if (!parse_double_after(line, "avg300=", stat.avg300)) return false;
    stat.measured = true;
    out = stat;
    return true;
}

uint64_t clamp_u64(uint64_t value, uint64_t low, uint64_t high) noexcept {
    if (value < low) return low;
    if (value > high) return high;
    return value;
}

bool have_chargeable(const MemorySnapshot& snapshot) noexcept {
    const bool have_rss = snapshot.field_measured(HwField::Rss);
    const bool have_cgroup =
        snapshot.cgroup_present && snapshot.field_measured(HwField::CgroupCurrent) &&
        snapshot.field_measured(HwField::CgroupMax);
    return have_rss || have_cgroup;
}

uint64_t chargeable_bytes(const MemorySnapshot& snapshot) noexcept {
    uint64_t current = 0;
    if (snapshot.field_measured(HwField::Rss)) current = snapshot.rss_bytes;
    /* Only an enforced cgroup limit makes memory.current this process's
     * charge; an unlimited cgroup reports the whole scope. */
    if (snapshot.cgroup_present && snapshot.field_measured(HwField::CgroupCurrent) &&
        snapshot.field_measured(HwField::CgroupMax) &&
        snapshot.cgroup_current_bytes > current) {
        current = snapshot.cgroup_current_bytes;
    }
    return current;
}

constexpr ReclaimStep kLadder[] = {
    ReclaimStep::DropPageCache, ReclaimStep::EvictColdIndex,
    ReclaimStep::FlushAndCheckpointWal, ReclaimStep::ShrinkArena,
    ReclaimStep::DropLlmKv,
};
constexpr size_t kLadderRungs = sizeof(kLadder) / sizeof(kLadder[0]);

/* ------------------------------------------------------------- disk walk */

uint64_t directory_allocated_bytes(const std::filesystem::path& root) noexcept {
    uint64_t total = 0;
    uint64_t entries = 0;
    std::error_code ec;
    std::filesystem::recursive_directory_iterator it(
        root, std::filesystem::directory_options::skip_permission_denied, ec);
    if (ec) return 0;
    const std::filesystem::recursive_directory_iterator end;

    while (it != end) {
        if (entries >= kMaxWalkEntries) break;
        ++entries;
        if (it.depth() >= kMaxWalkDepth) it.disable_recursion_pending();

        const std::filesystem::directory_entry& entry = *it;
        std::error_code status_ec;
        const std::filesystem::file_status status = entry.symlink_status(status_ec);
        if (!status_ec && std::filesystem::is_regular_file(status)) {
            struct stat st {};
            if (::stat(entry.path().c_str(), &st) == 0 && st.st_blocks > 0) {
                /* Allocated bytes, not apparent size: sparse files cost little. */
                total = sat_add(
                    total, sat_mul(static_cast<uint64_t>(st.st_blocks), 512));
            }
        }

        it.increment(ec);
        if (ec) break;
    }
    return total;
}

/* floor(span * num / den) without overflow. */
uint64_t frac_of(uint64_t span, uint64_t num, uint64_t den) noexcept {
    return (span / den) * num + ((span % den) * num) / den;
}

size_t reclaim_index(uint64_t over, uint64_t span) noexcept {
    constexpr size_t kReclaimRungs = 5;
    if (span == 0) return kReclaimRungs - 1;
    for (size_t i = 0; i + 1 < kReclaimRungs; ++i) {
        if (over <= frac_of(span, i + 1, kReclaimRungs)) return i;
    }
    return kReclaimRungs - 1;
}

} // namespace

/* -------------------------------------------------------------- memory */

MemorySnapshot read_memory_snapshot() noexcept {
    MemorySnapshot snapshot; /* all NODATA until a read succeeds */
    std::string storage;

    if (read_proc_text("/proc/self/status", storage)) {
        const std::string_view text(storage);
        uint64_t value = 0;
        if (find_kib_line(text, "VmRSS:", value)) {
            snapshot.rss_bytes = value;
            snapshot.mark_measured(HwField::Rss);
        }
        if (find_kib_line(text, "VmSize:", value)) {
            snapshot.vm_size_bytes = value;
            snapshot.mark_measured(HwField::VmSize);
        }
    }

    if (read_proc_text("/proc/meminfo", storage)) {
        const std::string_view text(storage);
        uint64_t value = 0;
        if (find_kib_line(text, "MemAvailable:", value)) {
            snapshot.available_bytes = value;
            snapshot.mark_measured(HwField::Available);
        }
    }

    char cgroup_root[4096];
    if (cgroup_v2_root(cgroup_root, sizeof cgroup_root)) {
        char path[4200];
        int written = std::snprintf(path, sizeof path, "%s/memory.current", cgroup_root);
        if (written > 0 && static_cast<size_t>(written) < sizeof path &&
            read_proc_text(path, storage)) {
            const std::string_view text(storage);
            size_t pos = 0;
            uint64_t value = 0;
            if (parse_u64(text, pos, value)) {
                snapshot.cgroup_current_bytes = value;
                snapshot.cgroup_present = true;
                snapshot.mark_measured(HwField::CgroupCurrent);
            }
        }

        written = std::snprintf(path, sizeof path, "%s/memory.max", cgroup_root);
        if (written > 0 && static_cast<size_t>(written) < sizeof path &&
            read_proc_text(path, storage)) {
            const std::string_view text(storage);
            size_t pos = 0;
            uint64_t value = 0;
            /* "max" means no cgroup limit: leave CgroupMax NODATA. */
            if (parse_u64(text, pos, value)) {
                snapshot.cgroup_max_bytes = value;
                snapshot.mark_measured(HwField::CgroupMax);
            }
        }

        written = std::snprintf(path, sizeof path, "%s/memory.pressure", cgroup_root);
        if (written > 0 && static_cast<size_t>(written) < sizeof path &&
            read_proc_text(path, storage)) {
            const std::string_view text(storage);
            PsiStat psi;
            if (parse_psi_stat(text, psi)) {
                snapshot.psi_some_avg10 = psi.avg10;
                snapshot.psi_some_avg60 = psi.avg60;
                snapshot.psi_some_avg300 = psi.avg300;
                snapshot.psi_present = true;
                snapshot.mark_measured(HwField::PsiSome);
            }
        }
    }

    return snapshot;
}

/* ------------------------------------------------------------- budgets */

uint64_t MemoryBudget::component_total() const noexcept {
    uint64_t sum = 0;
    for (const ComponentBudget& component : components) {
        sum = sat_add(sum, component.target_bytes);
    }
    return sum;
}

uint64_t MemoryBudget::target_headroom() const noexcept {
    const uint64_t sum = component_total();
    return target_bytes > sum ? target_bytes - sum : 0;
}

uint64_t MemoryBudget::ceiling_headroom() const noexcept {
    const uint64_t sum = component_total();
    return ceiling_bytes > sum ? ceiling_bytes - sum : 0;
}

bool MemoryBudget::validate(uint64_t* headroom_out) const noexcept {
    const uint64_t sum = component_total();
    if (headroom_out != nullptr) *headroom_out = target_headroom();

    if (floor_bytes > target_bytes) return false;
    if (target_bytes > ceiling_bytes) return false;
    if (sum > ceiling_bytes) return false;
    if (sum > target_bytes) return false;
    /* The admission reserve must still fit inside the target window. */
    if (target_bytes - sum < kTargetReserveBytes) return false;
    return true;
}

MemoryBudget plan22_default_budget() noexcept {
    constexpr uint64_t kMi = 1024ull * 1024ull;
    constexpr uint64_t kTargets[kMemoryClassCount] = {
        250 * kMi, 300 * kMi, 1024 * kMi, 512 * kMi,
        384 * kMi, 512 * kMi, 512 * kMi, 64 * kMi,
    };
    constexpr uint64_t kFloors[kMemoryClassCount] = {
        250 * kMi, 256 * kMi, 512 * kMi, 256 * kMi,
        128 * kMi, 128 * kMi, 256 * kMi, 32 * kMi,
    };
    MemoryBudget budget;
    for (size_t i = 0; i < kMemoryClassCount; ++i) {
        budget.components[i].target_bytes = kTargets[i];
        budget.components[i].floor_bytes  = kFloors[i];
    }
    return budget;
}

/* ---------------------------------------------------------------- disk */

const char* disk_class_name(DiskClass disk_class) noexcept {
    switch (disk_class) {
        case DiskClass::WorkspaceIndex: return "workspace_index";
        case DiskClass::WalCheckpoints: return "wal";
        case DiskClass::ModelWeights:   return "weights";
        case DiskClass::BuildArtifacts: return "build";
        case DiskClass::SlabTensor:     return "slabs";
        case DiskClass::LogsReceipts:   return "logs";
        case DiskClass::Count:          break;
    }
    return "unknown";
}

DiskSnapshot read_disk_snapshot(const std::filesystem::path& root,
                                const DiskBudget& budget) noexcept {
    DiskSnapshot snapshot;
    try {
        struct statvfs st {};
        if (::statvfs(root.c_str(), &st) != 0) return snapshot;
        snapshot.total_bytes = sat_mul(static_cast<uint64_t>(st.f_blocks),
                                       static_cast<uint64_t>(st.f_frsize));
        snapshot.free_bytes = sat_mul(static_cast<uint64_t>(st.f_bavail),
                                      static_cast<uint64_t>(st.f_frsize));
        snapshot.valid = true;

        for (size_t i = 0; i < kDiskClassCount; ++i) {
            snapshot.classes[i].quota = budget.per_class_quota[i];
            snapshot.classes[i].bytes = directory_allocated_bytes(
                root / disk_class_name(static_cast<DiskClass>(i)));
        }
    } catch (...) {
        /* No exception escapes a noexcept boundary. */
        snapshot.valid = false;
    }
    return snapshot;
}

/* ------------------------------------------------------ system mounts */

namespace {

constexpr size_t kMaxMountinfoTokens = 64;

bool is_digit(char c) noexcept { return c >= '0' && c <= '9'; }

/* Mountinfo escapes spaces/tabs/newlines/backslashes as \040 \011 \012 \134. */
size_t unescape_into(std::string_view src, char* out, size_t capacity) noexcept {
    size_t written = 0;
    if (capacity == 0) return 0;
    for (size_t i = 0; i < src.size(); ++i) {
        char c = src[i];
        if (c == '\\' && i + 3 < src.size() && src[i + 1] >= '0' && src[i + 1] <= '7' &&
            src[i + 2] >= '0' && src[i + 2] <= '7' && src[i + 3] >= '0' && src[i + 3] <= '7') {
            c = static_cast<char>((src[i + 1] - '0') * 64 + (src[i + 2] - '0') * 8 +
                                  (src[i + 3] - '0'));
            i += 3;
        }
        if (written + 1 >= capacity) break;
        out[written++] = c;
    }
    out[written] = '\0';
    return written;
}

size_t split_tokens(std::string_view line, std::string_view* out, size_t capacity) noexcept {
    size_t count = 0;
    size_t pos   = 0;
    while (pos < line.size() && count < capacity) {
        while (pos < line.size() && (line[pos] == ' ' || line[pos] == '\t')) ++pos;
        if (pos >= line.size()) break;
        const size_t start = pos;
        while (pos < line.size() && line[pos] != ' ' && line[pos] != '\t') ++pos;
        out[count++] = line.substr(start, pos - start);
    }
    return count;
}

bool token_is(std::string_view list, std::string_view key) noexcept {
    size_t pos = 0;
    while (pos <= list.size()) {
        size_t comma = list.find(',', pos);
        if (comma == std::string_view::npos) comma = list.size();
        if (list.substr(pos, comma - pos) == key) return true;
        if (comma == list.size()) break;
        pos = comma + 1;
    }
    return false;
}

bool is_pseudo_fs(std::string_view fs_type) noexcept {
    static constexpr const char* kPseudo[] = {
        "proc",      "sysfs",     "cgroup",   "cgroup2",  "devpts",     "devtmpfs",
        "securityfs", "debugfs",  "tracefs",  "configfs", "fusectl",    "bpf",
        "pstore",    "mqueue",    "hugetlbfs", "autofs",  "rpc_pipefs", "binfmt_misc",
        "nsfs",      "efivarfs",  "selinuxfs", "fuse.lxcfs"};
    for (const char* pseudo : kPseudo) {
        if (fs_type == pseudo) return true;
    }
    return false;
}

std::string_view block_base(std::string_view device) noexcept {
    if (device.rfind("/dev/", 0) == 0) device.remove_prefix(5);
    const size_t slash = device.rfind('/');
    if (slash != std::string_view::npos) device = device.substr(slash + 1);

    if (device.rfind("nvme", 0) == 0) {
        for (size_t i = 4; i + 1 < device.size(); ++i) {
            if (device[i] == 'p' && is_digit(device[i + 1])) return device.substr(0, i);
        }
        return device;
    }
    if (device.rfind("mmcblk", 0) == 0) {
        for (size_t i = 5; i + 1 < device.size(); ++i) {
            if (device[i] == 'p' && is_digit(device[i + 1])) return device.substr(0, i);
        }
        return device;
    }
    size_t end = device.size();
    while (end > 0 && is_digit(device[end - 1])) --end;
    return device.substr(0, end);
}

DeviceClass classify_device(std::string_view base, const DeviceProbe& probe) noexcept {
    if (base.rfind("nvme", 0) == 0) return DeviceClass::Nvme;
    if (probe.removable_known && probe.removable) return DeviceClass::Removable;
    if (probe.rotational_known) return probe.rotational ? DeviceClass::Hdd : DeviceClass::Ssd;
    return DeviceClass::Unknown;
}

MountState classify_mount_state(const MountEntry& entry) noexcept {
    if (!entry.measured) return MountState::NoData;
    /* Read-only dominates the space states: no write can land here, and a
     * compressed read-only image (squashfs) must not read as "critical". */
    if (entry.read_only) return MountState::ReadOnly;
    if (entry.total_bytes == 0) return MountState::Ok;

    /* Documented reserve: min(1 GiB, 10 % of total) stays free. */
    const uint64_t reserve = std::min(kMountReserveBytes, entry.total_bytes / 10);
    const bool critical =
        entry.available_bytes < reserve ||
        entry.available_bytes < frac_of(entry.total_bytes, 2, 100);
    if (critical) return MountState::Critical;
    if (entry.available_bytes < frac_of(entry.total_bytes, 10, 100)) return MountState::LowSpace;
    if (entry.inodes_total > 0 &&
        entry.inodes_free < frac_of(entry.inodes_total, 5, 100)) {
        return MountState::InodeLow;
    }
    return MountState::Ok;
}

/* Sysfs reads go through the platform seam: it owns the Linux path and the
 * typed NODATA fallback on other OSes. The wrappers stay noexcept because a
 * failed allocation must leave the caller's NODATA state untouched. */
bool read_sysfs_u64(const char* path, uint64_t& out) noexcept {
    std::string text;
    std::string err;
    try {
        if (!cyber::platform::sysfs_text(path, &text, &err)) return false;
    } catch (...) {
        return false;
    }
    size_t pos = 0;
    return parse_u64(text, pos, out);
}

bool read_sysfs_text(const char* path, char* out, size_t capacity) noexcept {
    if (capacity == 0) return false;
    out[0] = '\0';
    std::string text;
    std::string err;
    try {
        if (!cyber::platform::sysfs_text(path, &text, &err)) return false;
    } catch (...) {
        return false;
    }
    size_t len = text.size();
    while (len > 0 && (text[len - 1] == '\n' || text[len - 1] == '\r' || text[len - 1] == ' ' ||
                      text[len - 1] == '\t')) {
        --len;
    }
    if (len == 0) return false;
    if (len >= capacity) len = capacity - 1;
    std::memcpy(out, text.data(), len);
    out[len] = '\0';
    return true;
}

bool live_statvfs(const char* mount_point, MountStatvfs& out, void* context) noexcept {
    (void)context;
    struct statvfs st {};
    if (::statvfs(mount_point, &st) != 0) return false;
    out.block_size       = st.f_frsize != 0 ? st.f_frsize : st.f_bsize;
    out.blocks           = st.f_blocks;
    out.blocks_free      = st.f_bfree;
    out.blocks_available = st.f_bavail;
    out.files            = st.f_files;
    out.files_free       = st.f_ffree;
    return true;
}

bool live_device_probe(const char* block_device, DeviceProbe& out, void* context) noexcept {
    (void)context;
    if (block_device == nullptr || block_device[0] == '\0') return false;
    std::string block_root;
    try {
        block_root = cyber::platform::sysfs_root() + "/class/block";
    } catch (...) {
        return false;
    }
    char path[512];
    uint64_t value = 0;
    bool any       = false;

    int written = std::snprintf(path, sizeof path, "%s/%s/queue/rotational",
                                block_root.c_str(), block_device);
    if (written > 0 && static_cast<size_t>(written) < sizeof path && read_sysfs_u64(path, value)) {
        out.rotational_known = true;
        out.rotational       = value != 0;
        any                  = true;
    }
    written = std::snprintf(path, sizeof path, "%s/%s/removable", block_root.c_str(),
                            block_device);
    if (written > 0 && static_cast<size_t>(written) < sizeof path && read_sysfs_u64(path, value)) {
        out.removable_known = true;
        out.removable       = value != 0;
        any                 = true;
    }
    written = std::snprintf(path, sizeof path, "%s/%s/size", block_root.c_str(), block_device);
    if (written > 0 && static_cast<size_t>(written) < sizeof path && read_sysfs_u64(path, value)) {
        out.device_bytes = sat_mul(value, 512);
        any              = true;
    }
    written = std::snprintf(path, sizeof path, "%s/%s/device/model", block_root.c_str(),
                            block_device);
    if (written > 0 && static_cast<size_t>(written) < sizeof path &&
        read_sysfs_text(path, out.model, sizeof out.model)) {
        any = true;
    }
    return any;
}

} // namespace

const char* device_class_name(DeviceClass device_class) noexcept {
    switch (device_class) {
        case DeviceClass::NoData:    return "nodata";
        case DeviceClass::Hdd:       return "hdd";
        case DeviceClass::Ssd:       return "ssd";
        case DeviceClass::Nvme:      return "nvme";
        case DeviceClass::Removable: return "removable";
        case DeviceClass::Unknown:   return "unknown";
        case DeviceClass::Count:     break;
    }
    return "unknown";
}

const char* mount_state_name(MountState state) noexcept {
    switch (state) {
        case MountState::NoData:   return "nodata";
        case MountState::Ok:       return "ok";
        case MountState::InodeLow: return "inode-low";
        case MountState::LowSpace: return "low-space";
        case MountState::ReadOnly: return "read-only";
        case MountState::Critical: return "critical";
        case MountState::Count:    break;
    }
    return "unknown";
}

bool MountEntry::low_space() const noexcept {
    return state == MountState::LowSpace || state == MountState::Critical;
}

bool MountEntry::critical() const noexcept { return state == MountState::Critical; }

bool MountEntry::inode_low() const noexcept { return state == MountState::InodeLow; }

MountState MountTable::worst_state() const noexcept {
    MountState worst = MountState::NoData;
    for (size_t i = 0; i < count; ++i) {
        if (!mounts[i].measured) continue;
        if (static_cast<uint8_t>(mounts[i].state) > static_cast<uint8_t>(worst)) {
            worst = mounts[i].state;
        }
    }
    return worst;
}

size_t MountTable::measured_count() const noexcept {
    size_t measured = 0;
    for (size_t i = 0; i < count; ++i) {
        if (mounts[i].measured) ++measured;
    }
    return measured;
}

const MountEntry* MountTable::find(const char* mount_point) const noexcept {
    if (mount_point == nullptr) return nullptr;
    for (size_t i = 0; i < count; ++i) {
        if (std::strcmp(mounts[i].mount_point, mount_point) == 0) return &mounts[i];
    }
    return nullptr;
}

const MountEntry* MountTable::containing(const char* path) const noexcept {
    if (path == nullptr) return nullptr;
    const MountEntry* best = nullptr;
    size_t best_len        = 0;
    for (size_t i = 0; i < count; ++i) {
        const size_t len = std::strlen(mounts[i].mount_point);
        if (len < best_len) continue;
        if (std::strncmp(path, mounts[i].mount_point, len) != 0) continue;
        const char next = path[len];
        if (next == '\0' || next == '/' || (len == 1 && mounts[i].mount_point[0] == '/')) {
            best     = &mounts[i];
            best_len = len;
        }
    }
    return best;
}

MountTable parse_mount_table(std::string_view text, MountSource source, MountStatFn stat_fn,
                             void* stat_context, DeviceProbeFn device_fn,
                             void* device_context) noexcept {
    MountTable table;
    std::array<std::string_view, kMaxMountinfoTokens> tokens{};
    size_t pos = 0;
    while (pos < text.size()) {
        size_t eol = text.find('\n', pos);
        if (eol == std::string_view::npos) eol = text.size();
        const std::string_view line = text.substr(pos, eol - pos);
        pos = eol + 1;
        if (line.empty()) continue;

        const size_t n = split_tokens(line, tokens.data(), tokens.size());
        std::string_view device;
        std::string_view mount_point;
        std::string_view fs_type;
        std::string_view options;
        if (source == MountSource::Mountinfo) {
            if (n < 10) continue;
            mount_point = tokens[4];
            options     = tokens[5];
            size_t dash = 6;
            while (dash < n && tokens[dash] != "-") ++dash;
            if (dash + 2 >= n) continue;
            fs_type = tokens[dash + 1];
            device  = tokens[dash + 2];
        } else {
            if (n < 4) continue;
            device      = tokens[0];
            mount_point = tokens[1];
            fs_type     = tokens[2];
            options     = tokens[3];
        }

        if (is_pseudo_fs(fs_type)) {
            ++table.skipped_pseudo;
            continue;
        }
        if (table.count >= kMaxMounts) {
            table.truncated = true;
            break;
        }

        MountEntry& entry = table.mounts[table.count];
        unescape_into(device, entry.device, sizeof entry.device);
        unescape_into(mount_point, entry.mount_point, sizeof entry.mount_point);
        unescape_into(fs_type, entry.fs_type, sizeof entry.fs_type);
        entry.read_only     = token_is(options, "ro");
        entry.memory_backed = fs_type == "tmpfs" || fs_type == "ramfs";

        MountStatvfs stat;
        if (stat_fn != nullptr && stat_fn(entry.mount_point, stat, stat_context)) {
            entry.block_size      = stat.block_size;
            entry.total_bytes     = sat_mul(stat.blocks, stat.block_size);
            entry.free_bytes      = sat_mul(stat.blocks_free, stat.block_size);
            entry.available_bytes = sat_mul(stat.blocks_available, stat.block_size);
            entry.inodes_total    = stat.files;
            entry.inodes_free     = stat.files_free;
            entry.measured        = true;
        } else {
            entry.nodata        = true;
            entry.nodata_reason = "statvfs-failed";
            ++table.nodata_count;
        }

        const std::string_view base = block_base(entry.device);
        char base_name[kDeviceNameCapacity];
        const size_t base_len = std::min(base.size(), sizeof base_name - 1);
        std::memcpy(base_name, base.data(), base_len);
        base_name[base_len] = '\0';

        DeviceProbe probe;
        if (device_fn != nullptr && base_name[0] != '\0' &&
            device_fn(base_name, probe, device_context)) {
            entry.device_class    = classify_device(base_name, probe);
            entry.removable       = probe.removable_known && probe.removable;
            entry.rotational_known = probe.rotational_known;
            entry.device_bytes    = probe.device_bytes;
            std::memcpy(entry.model, probe.model, sizeof entry.model);
        } else {
            entry.device_class = DeviceClass::NoData;
        }

        entry.state = classify_mount_state(entry);

        if (entry.measured) {
            table.total_bytes = sat_add(table.total_bytes, entry.total_bytes);
            table.free_bytes  = sat_add(table.free_bytes, entry.available_bytes);
            const size_t index = static_cast<size_t>(entry.device_class);
            if (index < kDeviceClassCount) {
                table.class_total_bytes[index] =
                    sat_add(table.class_total_bytes[index], entry.total_bytes);
                table.class_free_bytes[index] =
                    sat_add(table.class_free_bytes[index], entry.available_bytes);
            }
        }
        ++table.count;
    }
    return table;
}

MountTable read_mount_table() noexcept {
    std::string text;
    if (read_proc_text("/proc/self/mountinfo", text)) {
        return parse_mount_table(text, MountSource::Mountinfo, live_statvfs, nullptr,
                                 live_device_probe, nullptr);
    }
    if (read_proc_text("/proc/mounts", text)) {
        return parse_mount_table(text, MountSource::Mounts, live_statvfs, nullptr,
                                 live_device_probe, nullptr);
    }
    return MountTable{};
}

/* ----------------------------------------------------------- admission */

AdmissionVerdict admit_work(const MemoryBudget& budget, const MemorySnapshot& snapshot,
                            uint64_t requested_bytes, ReclaimStep* out_step) noexcept {
    if (out_step != nullptr) *out_step = ReclaimStep::None;

    const bool have_rss = snapshot.field_measured(HwField::Rss);
    const bool have_cgroup =
        snapshot.cgroup_present && snapshot.field_measured(HwField::CgroupCurrent);
    if (!have_rss && !have_cgroup) return AdmissionVerdict::NoData;

    /* Reconcile the two sources by taking the larger (Plan 22 §6.2). */
    uint64_t current = have_rss ? snapshot.rss_bytes : 0;
    if (have_cgroup && snapshot.cgroup_current_bytes > current) {
        current = snapshot.cgroup_current_bytes;
    }

    uint64_t total = sat_add(current, requested_bytes);
    total = sat_add(total, kTargetReserveBytes);

    if (total <= budget.target_bytes) return AdmissionVerdict::Admit;

    if (total > budget.ceiling_bytes) {
        if (out_step != nullptr) *out_step = ReclaimStep::RejectNewWork;
        return AdmissionVerdict::Reject;
    }

    const uint64_t over = total - budget.target_bytes;
    const uint64_t span = budget.ceiling_bytes - budget.target_bytes;
    if (out_step != nullptr) *out_step = kLadder[reclaim_index(over, span)];
    return AdmissionVerdict::Reclaim;
}

bool disk_within_budget(const DiskSnapshot& snapshot, const DiskBudget& budget,
                        uint64_t additional_bytes) noexcept {
    if (!snapshot.valid) return false;
    if (snapshot.free_bytes < additional_bytes) return false;
    if (snapshot.free_bytes - additional_bytes < budget.free_watermark_bytes) return false;
    for (size_t i = 0; i < kDiskClassCount; ++i) {
        if (snapshot.classes[i].bytes > budget.per_class_quota[i]) return false;
    }
    return true;
}

/* --------------------------------------------------------- pressure */

const char* pressure_resource_name(PressureResource resource) noexcept {
    switch (resource) {
        case PressureResource::Memory: return "memory";
        case PressureResource::Cpu:    return "cpu";
        case PressureResource::Io:     return "io";
        case PressureResource::Count:  break;
    }
    return "unknown";
}

const char* pressure_class_name(PressureClass pressure_class) noexcept {
    switch (pressure_class) {
        case PressureClass::NoData:   return "nodata";
        case PressureClass::Normal:   return "normal";
        case PressureClass::Elevated: return "elevated";
        case PressureClass::Critical: return "critical";
    }
    return "unknown";
}

bool PressureSample::any_measured() const noexcept {
    for (const PsiStat& stat : resources) {
        if (stat.measured) return true;
    }
    return false;
}

PressureClass classify_pressure(const PressureSample& sample) noexcept {
    const PressureThresholds thresholds[kPressureResourceCount] = {
        kMemoryPressureThresholds, kCpuPressureThresholds, kIoPressureThresholds};
    PressureClass worst = PressureClass::NoData;
    for (size_t i = 0; i < kPressureResourceCount; ++i) {
        const PsiStat& stat = sample.resources[i];
        if (!stat.measured) continue;
        PressureClass current = PressureClass::Normal;
        if (stat.avg10 >= thresholds[i].critical) {
            current = PressureClass::Critical;
        } else if (stat.avg10 >= thresholds[i].elevated) {
            current = PressureClass::Elevated;
        }
        if (static_cast<uint8_t>(current) > static_cast<uint8_t>(worst)) worst = current;
    }
    return worst;
}

PressureSample read_pressure_sample() noexcept {
    static constexpr const char* kPaths[kPressureResourceCount] = {
        "/proc/pressure/memory", "/proc/pressure/cpu", "/proc/pressure/io"};
    PressureSample sample;
    for (size_t i = 0; i < kPressureResourceCount; ++i) {
        std::string text;
        if (!read_proc_text(kPaths[i], text)) continue;
        const std::string_view view(text);
        PsiStat stat;
        if (parse_psi_stat(view, stat)) sample.resources[i] = stat;
    }
    return sample;
}

void PressureWindow::push(const PressureSample& sample) noexcept {
    samples[next] = sample;
    next = (next + 1) % kPressureWindowCapacity;
    if (count < kPressureWindowCapacity) ++count;
}

void PressureWindow::clear() noexcept {
    count = 0;
    next  = 0;
}

PressureClass PressureWindow::latest_class() const noexcept {
    if (count == 0) return PressureClass::NoData;
    const size_t last = (next + kPressureWindowCapacity - 1) % kPressureWindowCapacity;
    return classify_pressure(samples[last]);
}

PressureClass PressureWindow::sustained_class() const noexcept {
    if (count == 0) return PressureClass::NoData;
    const size_t needed = (count + 1) / 2; /* at least half the window */
    static constexpr PressureClass kOrder[3] = {
        PressureClass::Critical, PressureClass::Elevated, PressureClass::Normal};
    for (PressureClass candidate : kOrder) {
        size_t hits = 0;
        for (size_t i = 0; i < count; ++i) {
            if (static_cast<uint8_t>(classify_pressure(samples[i])) >=
                static_cast<uint8_t>(candidate)) {
                ++hits;
            }
        }
        if (hits >= needed) return candidate;
    }
    return PressureClass::NoData;
}

/* ---------------------------------------------------- cgroup envelope */

MemoryEnvelope effective_envelope(const MemoryBudget& budget, const MemorySnapshot& snapshot,
                                  uint64_t reserve_bytes) noexcept {
    MemoryEnvelope envelope;
    envelope.ceiling_bytes         = budget.ceiling_bytes;
    envelope.admit_threshold_bytes = budget.target_bytes;

    const auto note = [&envelope](std::string_view what) {
        if (envelope.nodata_count < envelope.nodata.size()) {
            envelope.nodata[envelope.nodata_count++] = what;
        }
    };

    if (snapshot.field_measured(HwField::CgroupMax) && snapshot.cgroup_max_bytes > 0) {
        if (snapshot.cgroup_max_bytes < envelope.ceiling_bytes) {
            envelope.ceiling_bytes      = snapshot.cgroup_max_bytes;
            envelope.cgroup_constrained = true;
        }
    } else {
        note("cgroup-memory-max");
    }

    if (snapshot.field_measured(HwField::Available)) {
        const uint64_t usable =
            snapshot.available_bytes > reserve_bytes ? snapshot.available_bytes - reserve_bytes : 0;
        if (usable < envelope.ceiling_bytes) {
            envelope.ceiling_bytes        = usable;
            envelope.available_constrained = true;
        }
    } else {
        note("memavailable");
    }

    if (envelope.admit_threshold_bytes > envelope.ceiling_bytes) {
        envelope.admit_threshold_bytes = envelope.ceiling_bytes;
    }
    return envelope;
}

/* ------------------------------------------------------------- thermal */

const char* thermal_class_name(ThermalClass thermal_class) noexcept {
    switch (thermal_class) {
        case ThermalClass::NoData:   return "nodata";
        case ThermalClass::Normal:   return "normal";
        case ThermalClass::Warm:     return "warm";
        case ThermalClass::Hot:      return "hot";
        case ThermalClass::Critical: return "critical";
    }
    return "unknown";
}

ThermalSnapshot read_thermal_snapshot() noexcept {
    ThermalSnapshot snapshot;
    double hottest = -1.0;
    size_t zones   = 0;
    try {
        std::error_code ec;
        const std::filesystem::directory_iterator end;
        const std::string thermal_root = cyber::platform::sysfs_root() + "/class/thermal";
        std::filesystem::directory_iterator it(thermal_root, ec);
        if (!ec) {
            for (; it != end; it.increment(ec)) {
                if (ec) break;
                const std::string name = it->path().filename().string();
                if (name.rfind("thermal_zone", 0) != 0) continue;
                const std::filesystem::path temp_path = it->path() / "temp";
                uint64_t milli = 0;
                if (!read_sysfs_u64(temp_path.c_str(), milli)) continue;
                ++zones;
                const double celsius = static_cast<double>(milli) / 1000.0;
                if (celsius > hottest) hottest = celsius;
            }
        }
    } catch (...) {
        /* Any filesystem failure leaves thermal NODATA. */
    }

    snapshot.zone_count = zones;
    if (zones > 0 && hottest >= 0.0) {
        snapshot.measured    = true;
        snapshot.max_celsius = hottest;
        if (hottest >= 95.0) {
            snapshot.thermal_class = ThermalClass::Critical;
        } else if (hottest >= 85.0) {
            snapshot.thermal_class = ThermalClass::Hot;
        } else if (hottest >= 70.0) {
            snapshot.thermal_class = ThermalClass::Warm;
        } else {
            snapshot.thermal_class = ThermalClass::Normal;
        }
    }
    return snapshot;
}

unsigned recommended_workers(unsigned base_workers, ThermalClass thermal_class) noexcept {
    if (base_workers == 0) return 0;
    switch (thermal_class) {
        case ThermalClass::NoData:
        case ThermalClass::Normal: return base_workers;
        case ThermalClass::Warm:   return std::max(1u, base_workers * 3 / 4);
        case ThermalClass::Hot:    return std::max(1u, base_workers / 2);
        case ThermalClass::Critical: return 1;
    }
    return base_workers;
}

/* --------------------------------------------------- reclaim ladder */

const char* reclaim_step_name(ReclaimStep step) noexcept {
    switch (step) {
        case ReclaimStep::None:                 return "none";
        case ReclaimStep::DropPageCache:        return "drop-page-cache";
        case ReclaimStep::EvictColdIndex:       return "evict-cold-index";
        case ReclaimStep::FlushAndCheckpointWal: return "flush-checkpoint-wal";
        case ReclaimStep::ShrinkArena:          return "shrink-arena";
        case ReclaimStep::DropLlmKv:            return "drop-llm-kv";
        case ReclaimStep::RejectNewWork:        return "reject-new-work";
    }
    return "unknown";
}

ReclaimEstimate estimate_reclaim(ReclaimStep step, const MemorySnapshot& snapshot) noexcept {
    constexpr uint64_t kMib = 1024ull * 1024ull;
    const uint64_t chargeable = chargeable_bytes(snapshot);
    const uint64_t rss = snapshot.field_measured(HwField::Rss) ? snapshot.rss_bytes : 0;
    ReclaimEstimate estimate;
    switch (step) {
        case ReclaimStep::None:
        case ReclaimStep::RejectNewWork:
            return estimate;
        case ReclaimStep::DropPageCache:
            estimate.expected_bytes = clamp_u64(chargeable / 20, 64 * kMib, 512 * kMib);
            return estimate;
        case ReclaimStep::EvictColdIndex:
            estimate.expected_bytes = 128 * kMib;
            return estimate;
        case ReclaimStep::FlushAndCheckpointWal:
            estimate.expected_bytes = 64 * kMib;
            return estimate;
        case ReclaimStep::ShrinkArena:
            estimate.expected_bytes = clamp_u64(rss / 10, 32 * kMib, 256 * kMib);
            return estimate;
        case ReclaimStep::DropLlmKv:
            estimate.expected_bytes = 256 * kMib;
            return estimate;
    }
    return estimate;
}

ReclaimOutcome remeasure_reclaim(ReclaimStep step, const MemorySnapshot& before,
                                 void* context) noexcept {
    (void)step;
    (void)context;
    ReclaimOutcome outcome;
    const MemorySnapshot after = read_memory_snapshot();
    if (!have_chargeable(before) || !have_chargeable(after)) return outcome; /* NODATA */
    const uint64_t prior = chargeable_bytes(before);
    const uint64_t now   = chargeable_bytes(after);
    outcome.measured        = true;
    outcome.reclaimed_bytes = prior > now ? prior - now : 0;
    return outcome;
}

/* ------------------------------------------------------------ decision */

ResourceDecision decide_memory(const MemoryBudget& budget, const MemorySnapshot& snapshot,
                               const PressureWindow& pressure_window,
                               const ThermalSnapshot& thermal, uint64_t requested_bytes,
                               ReclaimProbe probe, void* probe_context) noexcept {
    ResourceDecision decision;
    decision.pressure_class = pressure_window.sustained_class();
    decision.thermal_class  = thermal.thermal_class;

    const auto note_reason = [&decision](std::string_view what) {
        if (decision.reason_count < decision.reasons.size()) {
            decision.reasons[decision.reason_count++] = what;
        }
    };
    const auto note_nodata = [&decision](std::string_view what) {
        if (decision.nodata_count < decision.nodata.size()) {
            decision.nodata[decision.nodata_count++] = what;
        }
    };

    const MemoryEnvelope envelope = effective_envelope(budget, snapshot);
    decision.ceiling_bytes         = envelope.ceiling_bytes;
    decision.admit_threshold_bytes = envelope.admit_threshold_bytes;
    for (size_t i = 0; i < envelope.nodata_count; ++i) note_nodata(envelope.nodata[i]);
    if (envelope.cgroup_constrained) note_reason("ceiling-cgroup-constrained");
    if (envelope.available_constrained) note_reason("ceiling-available-constrained");

    if (!have_chargeable(snapshot)) {
        note_nodata("chargeable-memory");
        return decision; /* NoData */
    }

    decision.projected_bytes = sat_add(
        sat_add(chargeable_bytes(snapshot), requested_bytes), kTargetReserveBytes);

    if (decision.pressure_class == PressureClass::NoData) note_nodata("psi-window");
    if (thermal.thermal_class == ThermalClass::NoData) note_nodata("thermal-zones");
    if (snapshot.cgroup_present && snapshot.field_measured(HwField::CgroupCurrent) &&
        snapshot.field_nodata(HwField::CgroupMax)) {
        note_reason("cgroup-max-unlimited");
    }

    if (decision.pressure_class == PressureClass::Critical) {
        note_reason("pressure-critical");
        decision.verdict = AdmissionVerdict::Reject;
        decision.step    = ReclaimStep::RejectNewWork;
        return decision;
    }
    const bool elevated = decision.pressure_class == PressureClass::Elevated;
    if (elevated) note_reason("pressure-elevated");

    if (decision.projected_bytes <= decision.admit_threshold_bytes && !elevated) {
        note_reason("within-admit-threshold");
        decision.verdict = AdmissionVerdict::Admit;
        return decision;
    }

    uint64_t reclaimed = 0;
    for (size_t i = 0; i < kLadderRungs; ++i) {
        const ReclaimStep rung = kLadder[i];
        ReclaimOutcome outcome{estimate_reclaim(rung, snapshot).expected_bytes, false};
        if (probe != nullptr) outcome = probe(rung, snapshot, probe_context);
        note_reason(outcome.measured ? "reclaim-measured" : "reclaim-model");
        reclaimed = sat_add(reclaimed, outcome.reclaimed_bytes);
        decision.modeled_reclaim_bytes = reclaimed;

        const uint64_t after =
            decision.projected_bytes > reclaimed ? decision.projected_bytes - reclaimed : 0;
        if (after <= decision.admit_threshold_bytes) {
            decision.verdict = AdmissionVerdict::Reclaim;
            decision.step    = rung;
            note_reason("reclaim-suffices");
            return decision;
        }
        if (i + 1 == kLadderRungs) {
            if (after <= decision.ceiling_bytes) {
                /* Under the hard ceiling but not under the admit threshold:
                 * no OOM emergency, yet the ladder alone cannot admit. */
                decision.verdict = AdmissionVerdict::Reclaim;
                decision.step    = rung;
                note_reason("reclaim-insufficient-below-ceiling");
            } else {
                decision.verdict = AdmissionVerdict::Reject;
                decision.step    = ReclaimStep::RejectNewWork;
                note_reason("reclaim-exhausted");
            }
            return decision;
        }
    }

    /* The fixed-length ladder always returns above; keep a typed fallback. */
    decision.verdict = AdmissionVerdict::Reject;
    decision.step    = ReclaimStep::RejectNewWork;
    note_reason("reclaim-exhausted");
    return decision;
}

namespace {

int verdict_rank(AdmissionVerdict verdict) noexcept {
    switch (verdict) {
        case AdmissionVerdict::Admit:   return 0;
        case AdmissionVerdict::NoData:  return 1;
        case AdmissionVerdict::Reclaim: return 2;
        case AdmissionVerdict::Reject:  return 3;
    }
    return 0;
}

void raise_verdict(ResourceDecision& decision, AdmissionVerdict verdict) noexcept {
    if (verdict_rank(verdict) > verdict_rank(decision.verdict)) decision.verdict = verdict;
}

void raise_step(ResourceDecision& decision, ReclaimStep rung) noexcept {
    if (static_cast<int>(decision.step) < static_cast<int>(rung)) decision.step = rung;
}

} // namespace

ResourceDecision decide_resources(const MemoryBudget& budget, const MemorySnapshot& snapshot,
                                  const PressureWindow& pressure_window,
                                  const ThermalSnapshot& thermal, uint64_t requested_bytes,
                                  ReclaimProbe probe, void* probe_context,
                                  const MountTable* mounts, const MountPolicy* policy,
                                  DiskClass write_class) noexcept {
    ResourceDecision decision = decide_memory(budget, snapshot, pressure_window, thermal,
                                              requested_bytes, probe, probe_context);
    if (mounts == nullptr) return decision;

    const auto note_reason = [&decision](std::string_view what) {
        if (decision.reason_count < decision.reasons.size()) {
            decision.reasons[decision.reason_count++] = what;
        }
    };
    const auto note_nodata = [&decision](std::string_view what) {
        if (decision.nodata_count < decision.nodata.size()) {
            decision.nodata[decision.nodata_count++] = what;
        }
    };
    const auto unmeasured = [&]() {
        note_nodata("mount-unmeasured");
        if (decision.verdict == AdmissionVerdict::Admit) decision.verdict = AdmissionVerdict::NoData;
    };

    const MountEntry* target = nullptr;
    const size_t class_index = static_cast<size_t>(write_class);
    if (policy != nullptr && class_index < kDiskClassCount &&
        policy->class_mount[class_index] != nullptr) {
        target = mounts->find(policy->class_mount[class_index]);
        if (target == nullptr) {
            note_nodata("mount-not-found");
            if (decision.verdict == AdmissionVerdict::Admit) {
                decision.verdict = AdmissionVerdict::NoData;
            }
        }
    } else {
        MountState worst = MountState::NoData;
        for (size_t i = 0; i < mounts->count; ++i) {
            const MountEntry& entry = mounts->mounts[i];
            if (!entry.measured) continue;
            /* A write cannot land on a read-only mount; pin a policy to test one. */
            if (entry.read_only) continue;
            if (target == nullptr ||
                static_cast<uint8_t>(entry.state) > static_cast<uint8_t>(worst)) {
                target = &entry;
                worst  = entry.state;
            }
        }
    }

    if (target != nullptr) {
        decision.mount_point        = target->mount_point;
        decision.mount_state        = target->state;
        decision.mount_device_class = target->device_class;
        if (!target->measured) {
            unmeasured();
        } else {
            switch (target->state) {
                case MountState::Critical:
                    note_reason("mount-critical");
                    raise_verdict(decision, AdmissionVerdict::Reclaim);
                    raise_step(decision, ReclaimStep::FlushAndCheckpointWal);
                    break;
                case MountState::ReadOnly:
                    note_reason("mount-read-only");
                    raise_verdict(decision, AdmissionVerdict::Reject);
                    decision.step = ReclaimStep::RejectNewWork;
                    break;
                case MountState::LowSpace:
                    note_reason("mount-low-space");
                    raise_verdict(decision, AdmissionVerdict::Reclaim);
                    raise_step(decision, ReclaimStep::FlushAndCheckpointWal);
                    break;
                case MountState::InodeLow:
                    note_reason("mount-inode-low");
                    raise_verdict(decision, AdmissionVerdict::Reclaim);
                    raise_step(decision, ReclaimStep::EvictColdIndex);
                    break;
                case MountState::Ok:
                    note_reason("mount-ok");
                    break;
                case MountState::NoData:
                case MountState::Count:
                    unmeasured();
                    break;
            }
        }
    }

    if (mounts->measured_count() == 0) {
        note_nodata("mounts-unmeasured");
        if (decision.verdict == AdmissionVerdict::Admit) decision.verdict = AdmissionVerdict::NoData;
    }
    return decision;
}

AdmissionVerdict admit_work(const MemoryBudget& budget, const MemorySnapshot& snapshot,
                            uint64_t requested_bytes, ReclaimStep* out_step,
                            PressureClass pressure_class) noexcept {
    ReclaimStep step = ReclaimStep::None;
    const AdmissionVerdict verdict = admit_work(budget, snapshot, requested_bytes, &step);

    switch (pressure_class) {
        case PressureClass::Critical:
            /* Unmeasured charge stays NoData; a measured decision fails closed. */
            if (verdict != AdmissionVerdict::NoData) {
                if (out_step != nullptr) *out_step = ReclaimStep::RejectNewWork;
                return AdmissionVerdict::Reject;
            }
            break;
        case PressureClass::Elevated:
            if (verdict == AdmissionVerdict::Admit) {
                if (out_step != nullptr) *out_step = ReclaimStep::DropPageCache;
                return AdmissionVerdict::Reclaim;
            }
            break;
        case PressureClass::Normal:
        case PressureClass::NoData:
            break;
    }

    if (out_step != nullptr) *out_step = step;
    return verdict;
}

/* ============================================================================
 * Hysteretic memory governor (Plan 30 §7.2.2, folded from tess-governor).
 *
 * The class declaration and its documentation live in
 * include/cyber/resources.hpp; this TU holds the definitions and the probe
 * helpers they use.
 * ========================================================================== */


namespace {

constexpr uint64_t kMemMib              = 1024ull * 1024ull;
constexpr uint64_t kMemGib              = 1024ull * kMemMib;
constexpr uint64_t kMemTwoGib           = 2ull * kMemGib;
constexpr uint64_t kM2CadenceNs         = 1'000'000'000ull; /* tier m2: 1 s */
constexpr uint64_t kSmapsCostBudgetNs   = 250'000'000ull;   /* tier m3: 250 ms */
constexpr uint32_t kRestoreHoldTicks    = 64;               /* 16 s at 4 ticks/s */
constexpr uint32_t kDemoteTicks         = 2;
constexpr uint32_t kPromoteTicks        = 8;
constexpr uint32_t kPromoteFromEmergencyTicks = 16;

/* "full avg10=" of a PSI file: the share of wall time ALL tasks were stalled. */
bool parse_psi_full_avg10(std::string_view text, double& out) noexcept {
    size_t pos = text.find("full");
    if (pos == std::string_view::npos) return false;
    size_t eol = text.find('\n', pos);
    if (eol == std::string_view::npos) eol = text.size();
    return parse_double_after(text.substr(pos, eol - pos), "avg10=", out);
}

/* Tier m2: host memory envelope. `cgroup_max` is 0 for unlimited or unreadable
 * (the cgroup file says "max"); PSI is left 0.0 when unreadable, never guessed. */
bool read_host_memory_tier2(uint64_t& mem_total, uint64_t& mem_available,
                            uint64_t& swap_total, uint64_t& cgroup_max,
                            double& psi_full) noexcept {
    mem_total = 0;
    mem_available = 0;
    swap_total = 0;
    cgroup_max = 0;
    psi_full = 0.0;

    std::string storage;
    if (!read_proc_text("/proc/meminfo", storage)) return false;
    const std::string_view text(storage);
    bool any = false;
    uint64_t value = 0;
    if (find_kib_line(text, "MemTotal:", value)) { mem_total = value; any = true; }
    if (find_kib_line(text, "MemAvailable:", value)) { mem_available = value; any = true; }
    if (find_kib_line(text, "SwapTotal:", value)) { swap_total = value; any = true; }

    char cgroup_root[4096];
    if (cgroup_v2_root(cgroup_root, sizeof cgroup_root)) {
        char path[4200];
        int written = std::snprintf(path, sizeof path, "%s/memory.max", cgroup_root);
        if (written > 0 && static_cast<size_t>(written) < sizeof path &&
            read_proc_text(path, storage)) {
            size_t pos = 0;
            uint64_t max_bytes = 0;
            if (parse_u64(std::string_view(storage), pos, max_bytes)) {
                cgroup_max = max_bytes;
            }
        }
        written = std::snprintf(path, sizeof path, "%s/memory.pressure", cgroup_root);
        if (written > 0 && static_cast<size_t>(written) < sizeof path &&
            read_proc_text(path, storage)) {
            (void)parse_psi_full_avg10(std::string_view(storage), psi_full);
        }
    }
    /* The system-wide file is authoritative when present. */
    if (read_proc_text("/proc/pressure/memory", storage)) {
        (void)parse_psi_full_avg10(std::string_view(storage), psi_full);
    }
    return any;
}

/* Tier m3: proportional set size, only read when a transition is pending. */
bool read_self_smaps_pss(uint64_t& out) noexcept {
    std::string storage;
    if (!read_proc_text("/proc/self/smaps_rollup", storage)) return false;
    uint64_t bytes = 0;
    if (!find_kib_line(std::string_view(storage), "Pss:", bytes)) {
        return false;
    }
    out = bytes;
    return true;
}

} // namespace

/* Test-visible parse boundary (declared by tests/test_resources.cpp). This is
 * the same find_kib_line() the governor's m1/m2/m3 probes use, so a test that
 * feeds synthetic procfs text exercises the exact unit conversion in
 * production: "<key> <n> kB" -> bytes, applied once. Kept out of the public
 * header because it exists only to pin that boundary. */
bool parse_proc_kib_line(std::string_view text, std::string_view key,
                         uint64_t& out_bytes) noexcept {
    return find_kib_line(text, key, out_bytes);
}

HystereticMemoryGovernor::HystereticMemoryGovernor()
    : HystereticMemoryGovernor(cyber::hardware::detect_hardware(), 0.0) {}

HystereticMemoryGovernor::HystereticMemoryGovernor(double declared_ram_ceiling_gib)
    : HystereticMemoryGovernor(cyber::hardware::detect_hardware(), declared_ram_ceiling_gib) {}

HystereticMemoryGovernor::HystereticMemoryGovernor(
    const cyber::hardware::HardwareCaps& caps, double declared_ram_ceiling_gib) {
    envelope_ = cyber::control::derive_viability_envelope(caps, declared_ram_ceiling_gib);
    /* A conservative default is still a policy stop, but it must not cap a
     * real P_emg: only a measured envelope may bound the emergency ceiling. */
    envelope_measured_ = envelope_.basis.rfind("NODATA:", 0) != 0;
}

GovernorProbeSnapshot HystereticMemoryGovernor::sample_and_step(uint64_t now_ns) noexcept {
    GovernorProbeSnapshot raw;
    std::string storage;

    /* Tier m1 (~61 us): anon RSS, the OOM-relevant charge. */
    if (read_proc_text("/proc/self/status", storage)) {
        const std::string_view text(storage);
        uint64_t bytes = 0;
        if (find_kib_line(text, "RssAnon:", bytes) || find_kib_line(text, "VmRSS:", bytes)) {
            raw.rss_anon_bytes = bytes;
            raw.m1_measured = true;
        }
    }

    /* Tier m2 (1 s cadence): re-read at most once per second. */
    const bool m2_due = !m2_cached_ || now_ns < last_m2_ns_ ||
                        now_ns - last_m2_ns_ >= kM2CadenceNs;
    if (m2_due) {
        uint64_t total = 0, avail = 0, swap = 0, cgmax = 0;
        double psi = 0.0;
        if (read_host_memory_tier2(total, avail, swap, cgmax, psi)) {
            m2_mem_total_ = total;
            m2_mem_available_ = avail;
            m2_swap_total_ = swap;
            m2_cgroup_max_ = cgmax;
            m2_psi_full_ = psi;
            m2_cached_ = true;
        } else {
            m2_cached_ = false;
        }
        last_m2_ns_ = now_ns;
    }
    if (m2_cached_) {
        raw.mem_total_bytes = m2_mem_total_;
        raw.mem_available_bytes = m2_mem_available_;
        raw.swap_total_bytes = m2_swap_total_;
        raw.cgroup_max_bytes = m2_cgroup_max_;
        raw.psi_full_avg10 = m2_psi_full_;
        raw.m2_measured = true;
    }

    /* Tier m3 (cost-gated): only while a transition is pending. */
    if (band_ != MemoryBand::NORMAL || restore_hold_ticks_ > 0) {
        const auto start = std::chrono::steady_clock::now();
        uint64_t pss = 0;
        const bool ok = read_self_smaps_pss(pss);
        const auto elapsed = std::chrono::duration_cast<std::chrono::nanoseconds>(
                                 std::chrono::steady_clock::now() - start)
                                 .count();
        if (elapsed > static_cast<long long>(kSmapsCostBudgetNs)) {
            raw.smaps_cost_refused = true;
        } else if (ok) {
            raw.smaps_pss_bytes = pss;
            raw.m3_measured = true;
        } else {
            raw.smaps_cost_refused = true;
        }
    }

    return step_from_probe(raw, now_ns);
}

GovernorProbeSnapshot HystereticMemoryGovernor::step_from_probe(GovernorProbeSnapshot raw,
                                                                uint64_t now_ns) noexcept {
    (void)now_ns;
    if (!raw.m1_measured || !raw.m2_measured || raw.mem_total_bytes == 0) {
        /* Unreadable envelope: fail closed, keep the last measured P_emg. */
        last_probe_valid_ = false;
        band_ = MemoryBand::EMERGENCY;
        raw.band = band_;
        raw.restore_hold_ticks = restore_hold_ticks_;
        raw.last_refusal = TransitionRefusal::Band;
        raw.p_emg_slew_bytes = p_emg_slew_;
        return raw;
    }
    last_probe_valid_ = true;
    last_rss_bytes_ = raw.rss_anon_bytes;

    uint64_t raw_emg = raw.mem_total_bytes / 4;
    if (raw.mem_available_bytes > kMemTwoGib) {
        raw_emg = std::min(raw_emg, raw.mem_available_bytes - kMemTwoGib);
    } else {
        /* Cannot keep the full reserve: half of what is left, never zero
         * just because the machine is busy. */
        raw_emg = std::min(raw_emg, raw.mem_available_bytes / 2);
    }
    if (raw.swap_total_bytes > 0 && raw.mem_total_bytes > raw.swap_total_bytes / 2) {
        raw_emg = std::min(raw_emg, raw.mem_total_bytes - raw.swap_total_bytes / 2);
    }
    if (raw.cgroup_max_bytes > 0) raw_emg = std::min(raw_emg, raw.cgroup_max_bytes);
    if (envelope_measured_ && envelope_.rss_ceiling_mib > 0.0) {
        const double ceiling_bytes = envelope_.rss_ceiling_mib * static_cast<double>(kMemMib);
        if (ceiling_bytes < static_cast<double>(raw_emg)) {
            raw_emg = static_cast<uint64_t>(ceiling_bytes);
        }
    }
    if (raw_emg == 0) raw_emg = 1;

    /* Asymmetric slew: +4 %/tick up, instant down only under pressure. */
    if (p_emg_slew_ == 0) {
        p_emg_slew_ = raw_emg;
    } else if (raw_emg > p_emg_slew_) {
        p_emg_slew_ = std::min(raw_emg, sat_add(p_emg_slew_, p_emg_slew_ / 25));
    } else {
        const uint64_t half = p_emg_slew_ / 2;
        p_emg_slew_ = (raw.psi_full_avg10 > 0.0) ? raw_emg : std::max(raw_emg, half);
    }

    const double ratio = static_cast<double>(raw.rss_anon_bytes) /
                         static_cast<double>(std::max<uint64_t>(1, p_emg_slew_));
    MemoryBand target = MemoryBand::NORMAL;
    if (ratio > 0.92 || raw.psi_full_avg10 > 0.0) {
        target = MemoryBand::EMERGENCY;
    } else if (ratio > 0.80) {
        target = MemoryBand::HOT;
    } else if (ratio > 0.65) {
        target = MemoryBand::WARM;
    }

    TransitionRefusal refusal = TransitionRefusal::None;
    if (target > band_) {
        if (++demote_ticks_ >= kDemoteTicks) {
            band_ = target;
            demote_ticks_ = 0;
            promote_ticks_ = 0;
            restore_hold_ticks_ = kRestoreHoldTicks;
            ++transitions_;
        }
    } else if (target < band_) {
        if (restore_hold_ticks_ > 0) {
            --restore_hold_ticks_;
            refusal = TransitionRefusal::Dwell;
        } else {
            const uint32_t need = (band_ == MemoryBand::EMERGENCY)
                                      ? kPromoteFromEmergencyTicks
                                      : kPromoteTicks;
            if (++promote_ticks_ >= need) {
                band_ = target;
                promote_ticks_ = 0;
                demote_ticks_ = 0;
                ++transitions_;
            } else {
                refusal = TransitionRefusal::Dwell;
            }
        }
    } else {
        demote_ticks_ = 0;
        promote_ticks_ = 0;
        if (restore_hold_ticks_ > 0) --restore_hold_ticks_;
    }

    raw.p_emg_slew_bytes = p_emg_slew_;
    raw.band = band_;
    raw.restore_hold_ticks = restore_hold_ticks_;
    raw.last_refusal = refusal;
    return raw;
}

bool HystereticMemoryGovernor::admit_lane(uint64_t requested_bytes, uint32_t active_lanes,
                                          uint32_t phys_cores, uint32_t active_agents,
                                          std::string* refusal_reason) const {
    if (refusal_reason != nullptr) refusal_reason->clear();
    const auto refuse = [refusal_reason](std::string_view why) {
        if (refusal_reason != nullptr) *refusal_reason = std::string(why);
        return false;
    };

    if (!last_probe_valid_) return refuse("NODATA:envelope-unreadable");
    if (band_ == MemoryBand::EMERGENCY) return refuse("EMERGENCY:zero-alloc");
    if (p_emg_slew_ == 0) return refuse("NODATA:p-emg-zero");
    if (requested_bytes == 0) return refuse("request:zero-bytes");

    uint32_t max_lanes = 1;
    if (phys_cores == 0) {
        /* Unmeasured cores: one lane, never unbounded. */
        max_lanes = 1;
    } else {
        switch (band_) {
            case MemoryBand::NORMAL:    max_lanes = phys_cores; break;
            case MemoryBand::WARM:      max_lanes = std::max(1u, phys_cores * 3 / 4); break;
            case MemoryBand::HOT:       max_lanes = std::max(1u, phys_cores / 2); break;
            case MemoryBand::EMERGENCY: max_lanes = 0; break;
        }
    }
    if (active_lanes >= max_lanes) return refuse("lanes:band-ceiling");

    const uint64_t threshold = (p_emg_slew_ / 100) * 92;
    if (sat_add(last_rss_bytes_, requested_bytes) > threshold) {
        return refuse("budget:headroom");
    }
    if (active_agents > 0 && requested_bytes > p_emg_slew_ / active_agents) {
        return refuse("budget:per-agent-share");
    }
    return true;
}

uint64_t HystereticMemoryGovernor::reclaim_disk_if_needed(
    const std::filesystem::path& repo_root, uint64_t ceiling_gib) {
    static constexpr const char* kReclaimable[] = {".cyber/tmp", ".cyber/cache", "build/tmp"};
    struct Entry {
        std::filesystem::path path;
        uint64_t bytes = 0;
        std::filesystem::file_time_type mtime{};
    };
    std::vector<Entry> entries;
    uint64_t total = 0;
    uint64_t walked = 0;
    std::error_code ec;

    for (const char* rel : kReclaimable) {
        const std::filesystem::path root = repo_root / rel;
        std::filesystem::recursive_directory_iterator it(
            root, std::filesystem::directory_options::skip_permission_denied, ec);
        if (ec) {
            ec.clear();
            continue;
        }
        const std::filesystem::recursive_directory_iterator end;
        while (it != end && walked < kMaxWalkEntries) {
            ++walked;
            if (it.depth() >= kMaxWalkDepth) it.disable_recursion_pending();
            std::error_code entry_ec;
            const std::filesystem::directory_entry& entry = *it;
            const std::filesystem::file_status status = entry.symlink_status(entry_ec);
            if (!entry_ec && std::filesystem::is_regular_file(status)) {
                std::error_code size_ec;
                const uint64_t bytes = entry.file_size(size_ec);
                if (!size_ec) {
                    std::error_code time_ec;
                    const auto mtime = entry.last_write_time(time_ec);
                    entries.push_back(Entry{entry.path(), bytes,
                                            time_ec ? std::filesystem::file_time_type{}
                                                    : mtime});
                    total = sat_add(total, bytes);
                }
            }
            it.increment(ec);
            if (ec) {
                ec.clear();
                break;
            }
        }
    }

    const uint64_t budget = sat_mul(ceiling_gib, kMemGib);
    if (total <= budget) return 0;

    std::sort(entries.begin(), entries.end(), [](const Entry& a, const Entry& b) {
        return a.mtime < b.mtime;
    });
    uint64_t reclaimed = 0;
    for (const Entry& entry : entries) {
        if (total <= budget) break;
        std::error_code rm_ec;
        if (std::filesystem::remove(entry.path, rm_ec) && !rm_ec) {
            total = total > entry.bytes ? total - entry.bytes : 0;
            reclaimed = sat_add(reclaimed, entry.bytes);
        }
    }
    return reclaimed;
}

MemoryBand HystereticMemoryGovernor::band() const noexcept { return band_; }
uint64_t HystereticMemoryGovernor::p_emg_bytes() const noexcept { return p_emg_slew_; }
uint32_t HystereticMemoryGovernor::restore_hold_ticks() const noexcept {
    return restore_hold_ticks_;
}
uint64_t HystereticMemoryGovernor::transition_count() const noexcept { return transitions_; }
bool HystereticMemoryGovernor::probe_valid() const noexcept { return last_probe_valid_; }
const cyber::control::ViabilityEnvelope&
HystereticMemoryGovernor::viability_envelope() const noexcept {
    return envelope_;
}

/* ============================================================================
 * Plan 22 §22C - hugepage / THP matched-control experiment
 * ========================================================================== */

#if !defined(MADV_HUGEPAGE)
#define MADV_HUGEPAGE 14
#endif
#if !defined(MADV_NOHUGEPAGE)
#define MADV_NOHUGEPAGE 15
#endif

namespace {

uint64_t next_random(uint64_t& state) noexcept {
    state += 0x9e3779b97f4a7c15ull;
    uint64_t z = state;
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ull;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebull;
    return z ^ (z >> 31);
}

double median_sorted(const std::vector<double>& sorted) noexcept {
    if (sorted.empty()) return 0.0;
    const size_t n = sorted.size();
    if (n % 2 == 1) return sorted[n / 2];
    return (sorted[n / 2 - 1] + sorted[n / 2]) / 2.0;
}

double median_doubles(std::vector<double> values) noexcept {
    if (values.empty()) return 0.0;
    std::sort(values.begin(), values.end());
    return median_sorted(values);
}

uint64_t median_u64(std::vector<uint64_t> values) noexcept {
    if (values.empty()) return 0;
    std::sort(values.begin(), values.end());
    return values[values.size() / 2];
}

bool read_anon_hugepages_kib(uint64_t& out_kib) noexcept {
    std::string text;
    if (!read_proc_text("/proc/self/status", text)) return false;
    uint64_t bytes = 0;
    if (!find_kib_line(std::string_view(text), "AnonHugePages:", bytes)) return false;
    out_kib = bytes / 1024;
    return true;
}

bool read_minor_faults(uint64_t& out) noexcept {
    struct rusage usage {};
    if (::getrusage(RUSAGE_SELF, &usage) != 0) return false;
    out = usage.ru_minflt > 0 ? static_cast<uint64_t>(usage.ru_minflt) : 0;
    return true;
}

/* One deterministic allocation trace and kernel: fault in every page, write a
 * seeded 64-bit pattern per cache line, then read one word per page. Bounded
 * by the caller-validated size and repeats. */
void hugepage_workload(uint8_t* base, size_t size, uint64_t seed,
                       uint32_t repeats) noexcept {
    static std::atomic<uint64_t> g_sink{0};
    uint64_t state = seed ^ 0xd1b54a32d192ed03ull;
    uint64_t sum = 0;
    constexpr size_t kLineStride = 64;
    constexpr size_t kPageStride = 4096;
    for (uint32_t r = 0; r < repeats; ++r) {
        for (size_t off = 0; off + sizeof(uint64_t) <= size; off += kLineStride) {
            const uint64_t value = next_random(state);
            std::memcpy(base + off, &value, sizeof value);
            sum ^= value;
        }
        for (size_t off = 0; off + sizeof(uint64_t) <= size; off += kPageStride) {
            uint64_t value = 0;
            std::memcpy(&value, base + off, sizeof value);
            sum += value;
        }
    }
#if defined(__GNUC__) || defined(__clang__)
    __asm__ __volatile__("" : : "r"(base) : "memory");
#endif
    g_sink.store(sum, std::memory_order_relaxed);
}

struct ArmMeasurement {
    uint64_t elapsed_ns      = 0;
    uint64_t minor_faults    = 0;
    bool     faults_measured = false;
    uint64_t anon_hugepages_kib = 0;
    bool     anon_measured   = false;
};

bool run_arm_once(const HugepageArm& arm, uint64_t seed, ArmMeasurement& out,
                  std::string& err) {
    const size_t size = static_cast<size_t>(arm.size_bytes);
    void* mapped = ::mmap(nullptr, size, PROT_READ | PROT_WRITE,
                          MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mapped == MAP_FAILED) {
        err = "mmap-failed";
        return false;
    }
    const int advice = arm.advice == HugepageAdvice::Hugepage ? MADV_HUGEPAGE
                                                              : MADV_NOHUGEPAGE;
    if (::madvise(mapped, size, advice) != 0) {
        ::munmap(mapped, size);
        err = "madvise-failed";
        return false;
    }

    uint64_t faults_before = 0;
    uint64_t anon_before = 0;
    const bool have_faults_before = read_minor_faults(faults_before);
    const bool have_anon_before = read_anon_hugepages_kib(anon_before);

    const auto t0 = std::chrono::steady_clock::now();
    hugepage_workload(static_cast<uint8_t*>(mapped), size, seed, arm.repeats);
    const auto t1 = std::chrono::steady_clock::now();

    uint64_t faults_after = 0;
    uint64_t anon_after = 0;
    const bool have_faults_after = read_minor_faults(faults_after);
    const bool have_anon_after = read_anon_hugepages_kib(anon_after);
    if (::munmap(mapped, size) != 0) {
        err = "munmap-failed";
        return false;
    }

    const auto elapsed =
        std::chrono::duration_cast<std::chrono::nanoseconds>(t1 - t0).count();
    out.elapsed_ns = elapsed > 0 ? static_cast<uint64_t>(elapsed) : 0;
    if (have_faults_before && have_faults_after && faults_after >= faults_before) {
        out.minor_faults = faults_after - faults_before;
        out.faults_measured = true;
    }
    if (have_anon_before && have_anon_after && anon_after >= anon_before) {
        out.anon_hugepages_kib = anon_after - anon_before;
        out.anon_measured = true;
    }
    return true;
}

std::string hugepage_arm_json(const HugepageArm& arm) {
    return canonical_object({
        {"advice", json_quote(hugepage_advice_name(arm.advice))},
        {"name", json_quote(arm.name)},
        {"repeats", std::to_string(arm.repeats)},
        {"size_bytes", std::to_string(arm.size_bytes)},
    });
}

std::string hugepage_config_json(const HugepageExperimentConfig& config) {
    return canonical_object({
        {"baseline", hugepage_arm_json(config.baseline)},
        {"kind", json_quote("hugepage_matched_control_config")},
        {"mde_relative", fixed_decimal(config.mde_relative)},
        {"pairs", std::to_string(config.pairs)},
        {"seed", std::to_string(config.seed)},
        {"treatment", hugepage_arm_json(config.treatment)},
        {"version", "1"},
    });
}

void finalize_hugepage_result(HugepageExperimentResult& result) {
    result.config_sha256 = core::sha256_hex(hugepage_config_json(result.config));

    const HugepageArm& baseline = result.config.baseline;
    const HugepageArm& treatment = result.config.treatment;
    result.receipt_json = canonical_object({
        {"baseline_advice", json_quote(hugepage_advice_name(baseline.advice))},
        {"baseline_name", json_quote(baseline.name)},
        {"baseline_repeats", std::to_string(baseline.repeats)},
        {"baseline_size_bytes", std::to_string(baseline.size_bytes)},
        {"ci_excludes_zero", json_bool(result.effect.ci_excludes_zero)},
        {"config_sha256", json_quote(result.config_sha256)},
        {"kind", json_quote("hugepage_matched_control_receipt")},
        {"mde_met", json_bool(result.effect.mde_met)},
        {"mde_relative", fixed_decimal(result.config.mde_relative)},
        {"observed", json_bool(result.effect.observed)},
        {"pairs_completed", std::to_string(result.pairs_completed)},
        {"pairs_requested", std::to_string(result.config.pairs)},
        {"reason", json_quote(result.reason)},
        {"speedup_claimed", json_bool(result.speedup_claimed)},
        {"state", json_quote(result.state)},
        {"thp_mode", json_quote(thp_mode_name(result.thp.mode))},
        {"thp_raw", json_quote(result.thp.raw)},
        {"thp_state", json_quote(result.thp.state)},
        {"timing_volatile", "true"},
        {"treatment_advice", json_quote(hugepage_advice_name(treatment.advice))},
        {"treatment_name", json_quote(treatment.name)},
        {"treatment_repeats", std::to_string(treatment.repeats)},
        {"treatment_size_bytes", std::to_string(treatment.size_bytes)},
        {"verdict", json_quote(hugepage_verdict_name(result.verdict))},
    });
    result.receipt_sha256 = core::sha256_hex(result.receipt_json);

    const std::string excluded = canonical_array({
        json_quote("latency_ns"),
        json_quote("minor_faults"),
        json_quote("anon_hugepages_kib"),
    });
    result.measurement_record_json = canonical_object({
        {"anon_hugepages_kib_baseline_median",
         std::to_string(result.baseline_anon_hugepages_kib_median)},
        {"anon_hugepages_kib_treatment_median",
         std::to_string(result.treatment_anon_hugepages_kib_median)},
        {"anon_hugepages_measured", json_bool(result.anon_hugepages_measured)},
        {"anon_hugepages_state", json_quote(result.anon_hugepages_state)},
        {"baseline_median_ns", fixed_decimal(result.effect.baseline_median_ns, 3)},
        {"ci_excluded_from_receipt", excluded},
        {"ci_high_ns", fixed_decimal(result.effect.ci_high_ns, 3)},
        {"ci_low_ns", fixed_decimal(result.effect.ci_low_ns, 3)},
        {"faults_baseline_median", std::to_string(result.baseline_minor_faults_median)},
        {"faults_measured", json_bool(result.faults_measured)},
        {"faults_treatment_median", std::to_string(result.treatment_minor_faults_median)},
        {"kind", json_quote("hugepage_matched_control_measurement")},
        {"median_diff_ns", fixed_decimal(result.effect.median_diff_ns, 3)},
        {"receipt_sha256", json_quote(result.receipt_sha256)},
        {"relative_improvement", fixed_decimal(result.effect.relative_improvement, 6)},
        {"state", json_quote(result.state)},
        {"timing_volatile", "true"},
        {"treatment_median_ns", fixed_decimal(result.effect.treatment_median_ns, 3)},
    });
    result.measurement_record_sha256 = core::sha256_hex(result.measurement_record_json);
}

} // namespace

const char* thp_mode_name(ThpMode mode) noexcept {
    switch (mode) {
        case ThpMode::NoData:  return "nodata";
        case ThpMode::Always:  return "always";
        case ThpMode::Madvise: return "madvise";
        case ThpMode::Never:   return "never";
    }
    return "nodata";
}

const char* hugepage_advice_name(HugepageAdvice advice) noexcept {
    switch (advice) {
        case HugepageAdvice::NoHugepage: return "MADV_NOHUGEPAGE";
        case HugepageAdvice::Hugepage:   return "MADV_HUGEPAGE";
    }
    return "unknown";
}

const char* hugepage_verdict_name(HugepageVerdict verdict) noexcept {
    switch (verdict) {
        case HugepageVerdict::NoData:       return "NODATA";
        case HugepageVerdict::Inconclusive: return "INCONCLUSIVE";
        case HugepageVerdict::Observed:     return "OBSERVED";
    }
    return "NODATA";
}

ThpProbe probe_transparent_hugepage(std::string_view sysfs_root) {
    ThpProbe probe;
    std::string root;
    try {
        root = sysfs_root.empty() ? cyber::platform::sysfs_root()
                                  : std::string(sysfs_root);
    } catch (...) {
        return probe;
    }
    if (root.empty()) return probe;
    const std::string path = root + "/kernel/mm/transparent_hugepage/enabled";
    std::string text;
    std::string err;
    bool readable = false;
    try {
        readable = cyber::platform::sysfs_text(path, &text, &err);
    } catch (...) {
        readable = false;
    }
    if (!readable || text.empty()) {
        probe.state = "NODATA:thp-unreadable";
        return probe;
    }
    while (!text.empty() && (text.back() == '\n' || text.back() == '\r' ||
                             text.back() == ' ' || text.back() == '\t')) {
        text.pop_back();
    }
    probe.raw = text;
    if (text.find("[always]") != std::string::npos) {
        probe.readable = true;
        probe.mode = ThpMode::Always;
        probe.state = "MEASURED";
    } else if (text.find("[madvise]") != std::string::npos) {
        probe.readable = true;
        probe.mode = ThpMode::Madvise;
        probe.state = "MEASURED";
    } else if (text.find("[never]") != std::string::npos) {
        probe.readable = true;
        probe.mode = ThpMode::Never;
        probe.state = "MEASURED";
    } else {
        probe.state = "NODATA:thp-mode-unknown";
    }
    return probe;
}

bool validate_hugepage_experiment(const HugepageExperimentConfig& config,
                                  std::string* reason) noexcept {
    const auto reject = [reason](const char* why) {
        if (reason != nullptr) *reason = why;
        return false;
    };
    if (reason != nullptr) reason->clear();

    if (config.pairs < kHugepageMinPairs) return reject("pairs-below-30");
    if (config.pairs > kHugepageMaxPairs) return reject("pairs-above-cap");
    if (config.baseline.size_bytes != config.treatment.size_bytes) {
        return reject("unmatched-arm-sizes");
    }
    if (config.baseline.repeats != config.treatment.repeats) {
        return reject("unmatched-arm-repeats");
    }
    if (config.baseline.size_bytes < kHugepageMinBytes ||
        config.baseline.size_bytes > kHugepageMaxBytes) {
        return reject("size-out-of-range");
    }
    if (config.baseline.size_bytes % 4096 != 0) return reject("size-not-page-aligned");
    if (config.baseline.repeats == 0 || config.baseline.repeats > kHugepageMaxRepeats) {
        return reject("repeats-out-of-range");
    }
    if (config.baseline.name.empty() || config.treatment.name.empty()) {
        return reject("arm-name-empty");
    }
    if (config.baseline.name == config.treatment.name) {
        return reject("arm-names-identical");
    }
    if (config.baseline.advice == config.treatment.advice) {
        return reject("identical-arm-advice");
    }
    if (config.baseline.advice != HugepageAdvice::NoHugepage ||
        config.treatment.advice != HugepageAdvice::Hugepage) {
        return reject("arm-advice-not-paired");
    }
    if (!std::isfinite(config.mde_relative) || config.mde_relative <= 0.0 ||
        config.mde_relative >= 1.0) {
        return reject("mde-invalid");
    }
    return true;
}

std::string hugepage_config_sha256(const HugepageExperimentConfig& config) {
    return core::sha256_hex(hugepage_config_json(config));
}

HugepageEffect evaluate_hugepage_paired_timings(const std::vector<uint64_t>& baseline_ns,
                                                const std::vector<uint64_t>& treatment_ns,
                                                double mde_relative,
                                                uint64_t seed) noexcept {
    HugepageEffect effect;
    effect.mde_relative = mde_relative;
    if (baseline_ns.empty() || baseline_ns.size() != treatment_ns.size()) {
        return effect;
    }
    const size_t n = baseline_ns.size();
    std::vector<double> baseline(n);
    std::vector<double> treatment(n);
    std::vector<double> diffs(n);
    for (size_t i = 0; i < n; ++i) {
        baseline[i] = static_cast<double>(baseline_ns[i]);
        treatment[i] = static_cast<double>(treatment_ns[i]);
        diffs[i] = baseline[i] - treatment[i];
    }
    effect.baseline_median_ns = median_doubles(baseline);
    effect.treatment_median_ns = median_doubles(treatment);
    effect.median_diff_ns = median_doubles(diffs);

    /* Deterministic paired bootstrap 95 % percentile CI over the paired
     * differences. Fixed resample count; RNG seeded only by `seed`. */
    constexpr size_t kBootstrap = 512;
    std::vector<double> boot;
    boot.reserve(kBootstrap);
    std::vector<double> resample;
    resample.reserve(n);
    uint64_t rng = seed ^ 0x243f6a8885a308d3ull;
    if (rng == 0) rng = 0x13198a2e03707344ull;
    for (size_t b = 0; b < kBootstrap; ++b) {
        resample.clear();
        for (size_t i = 0; i < n; ++i) {
            const size_t pick = static_cast<size_t>(next_random(rng) % n);
            resample.push_back(diffs[pick]);
        }
        std::sort(resample.begin(), resample.end());
        boot.push_back(median_sorted(resample));
    }
    std::sort(boot.begin(), boot.end());
    const size_t last = kBootstrap - 1;
    effect.ci_low_ns = boot[(last * 25) / 1000];
    effect.ci_high_ns = boot[(last * 975) / 1000];

    if (effect.baseline_median_ns > 0.0) {
        effect.relative_improvement =
            (effect.baseline_median_ns - effect.treatment_median_ns) /
            effect.baseline_median_ns;
    }
    effect.ci_excludes_zero = effect.ci_low_ns > 0.0 || effect.ci_high_ns < 0.0;
    const double mde = std::isfinite(mde_relative) && mde_relative > 0.0
                           ? mde_relative
                           : 0.0;
    effect.mde_met = effect.baseline_median_ns > 0.0 &&
                     effect.median_diff_ns >= mde * effect.baseline_median_ns;
    effect.observed = effect.ci_excludes_zero && effect.mde_met;
    effect.speedup_claimed = effect.observed && effect.median_diff_ns > 0.0 &&
                             effect.ci_low_ns > 0.0;
    return effect;
}

HugepageExperimentResult run_hugepage_experiment(
    const HugepageExperimentConfig& config) {
    HugepageExperimentResult result;
    result.config = config;
    result.effect.mde_relative = config.mde_relative;
    result.thp = probe_transparent_hugepage(config.sysfs_root);

    std::string invalid_reason;
    if (!validate_hugepage_experiment(config, &invalid_reason)) {
        result.state = "NODATA:" + invalid_reason;
        result.verdict = HugepageVerdict::NoData;
        result.reason = invalid_reason;
        finalize_hugepage_result(result);
        return result;
    }

    if (!result.thp.readable) {
        result.state = result.thp.state.rfind("NODATA:", 0) == 0
                           ? result.thp.state
                           : std::string("NODATA:thp-unavailable");
        result.verdict = HugepageVerdict::NoData;
        result.reason = result.thp.state;
        finalize_hugepage_result(result);
        return result;
    }
    if (result.thp.mode == ThpMode::Never) {
        result.state = "NODATA:thp-disabled";
        result.verdict = HugepageVerdict::NoData;
        result.reason = "thp-enabled-mode-is-never";
        finalize_hugepage_result(result);
        return result;
    }
    if (result.thp.mode != ThpMode::Madvise && result.thp.mode != ThpMode::Always) {
        result.state = "NODATA:thp-mode-unknown";
        result.verdict = HugepageVerdict::NoData;
        result.reason = "thp-mode-unknown";
        finalize_hugepage_result(result);
        return result;
    }

    std::vector<uint64_t> baseline_ns;
    std::vector<uint64_t> treatment_ns;
    std::vector<uint64_t> baseline_faults;
    std::vector<uint64_t> treatment_faults;
    std::vector<uint64_t> baseline_anon;
    std::vector<uint64_t> treatment_anon;
    baseline_ns.reserve(config.pairs);
    treatment_ns.reserve(config.pairs);
    baseline_faults.reserve(config.pairs);
    treatment_faults.reserve(config.pairs);
    baseline_anon.reserve(config.pairs);
    treatment_anon.reserve(config.pairs);

    bool all_faults = true;
    bool all_anon = true;
    uint64_t order_rng = config.seed ^ 0x6a09e667f3bcc909ull;
    if (order_rng == 0) order_rng = 0xa54ff53a5f1d36f1ull;

    for (uint32_t p = 0; p < config.pairs; ++p) {
        const bool baseline_first = (next_random(order_rng) & 1u) == 0;
        const uint64_t pair_seed =
            config.seed ^ (static_cast<uint64_t>(p + 1) * 0x9e3779b97f4a7c15ull);
        ArmMeasurement base_m;
        ArmMeasurement treat_m;
        std::string err;
        const bool ok_base_first = baseline_first
            ? run_arm_once(config.baseline, pair_seed, base_m, err)
            : run_arm_once(config.treatment, pair_seed, treat_m, err);
        if (!ok_base_first) {
            result.state = "NODATA:" + err;
            result.verdict = HugepageVerdict::NoData;
            result.reason = err;
            result.pairs_completed = p;
            finalize_hugepage_result(result);
            return result;
        }
        const bool ok_second = baseline_first
            ? run_arm_once(config.treatment, pair_seed, treat_m, err)
            : run_arm_once(config.baseline, pair_seed, base_m, err);
        if (!ok_second) {
            result.state = "NODATA:" + err;
            result.verdict = HugepageVerdict::NoData;
            result.reason = err;
            result.pairs_completed = p;
            finalize_hugepage_result(result);
            return result;
        }
        baseline_ns.push_back(base_m.elapsed_ns);
        treatment_ns.push_back(treat_m.elapsed_ns);
        if (base_m.faults_measured && treat_m.faults_measured) {
            baseline_faults.push_back(base_m.minor_faults);
            treatment_faults.push_back(treat_m.minor_faults);
        } else {
            all_faults = false;
        }
        if (base_m.anon_measured && treat_m.anon_measured) {
            baseline_anon.push_back(base_m.anon_hugepages_kib);
            treatment_anon.push_back(treat_m.anon_hugepages_kib);
        } else {
            all_anon = false;
        }
        result.pairs_completed = p + 1;
    }

    result.effect = evaluate_hugepage_paired_timings(
        baseline_ns, treatment_ns, config.mde_relative, config.seed);
    result.verdict = result.effect.observed ? HugepageVerdict::Observed
                                            : HugepageVerdict::Inconclusive;
    result.state = result.effect.observed ? "OBSERVED" : "INCONCLUSIVE";
    result.speedup_claimed = result.effect.speedup_claimed;
    if (result.effect.observed) {
        result.reason = result.effect.speedup_claimed
                            ? "matched-control:effect-meets-mde"
                            : "matched-control:slowdown-meets-mde";
    } else if (result.effect.ci_excludes_zero) {
        result.reason = "matched-control:effect-below-mde";
    } else {
        result.reason = "matched-control:ci-includes-zero";
    }

    result.faults_measured = all_faults && !baseline_faults.empty();
    if (result.faults_measured) {
        result.baseline_minor_faults_median = median_u64(baseline_faults);
        result.treatment_minor_faults_median = median_u64(treatment_faults);
    }
    result.anon_hugepages_measured = all_anon && !baseline_anon.empty();
    if (result.anon_hugepages_measured) {
        result.baseline_anon_hugepages_kib_median = median_u64(baseline_anon);
        result.treatment_anon_hugepages_kib_median = median_u64(treatment_anon);
        result.anon_hugepages_state = "MEASURED";
    }
    finalize_hugepage_result(result);
    return result;
}

/* ============================================================================
 * Admission / reclaim audit evidence
 * ========================================================================== */

namespace {

std::string budget_canonical_json(const MemoryBudget& budget) {
    std::vector<std::string> components;
    components.reserve(kMemoryClassCount);
    for (const ComponentBudget& component : budget.components) {
        components.push_back(canonical_object({
            {"floor_bytes", std::to_string(component.floor_bytes)},
            {"target_bytes", std::to_string(component.target_bytes)},
        }));
    }
    return canonical_object({
        {"ceiling_bytes", std::to_string(budget.ceiling_bytes)},
        {"components", canonical_array(components)},
        {"floor_bytes", std::to_string(budget.floor_bytes)},
        {"floor_reserve_bytes", std::to_string(kFloorReserveBytes)},
        {"target_bytes", std::to_string(budget.target_bytes)},
        {"target_reserve_bytes", std::to_string(kTargetReserveBytes)},
    });
}

std::string snapshot_charge_canonical_json(const MemorySnapshot& snapshot) {
    const bool rss_measured = snapshot.field_measured(HwField::Rss);
    const bool cgroup_measured =
        snapshot.cgroup_present && snapshot.field_measured(HwField::CgroupCurrent);
    const bool cgroup_max_measured = snapshot.field_measured(HwField::CgroupMax);
    const bool available_measured = snapshot.field_measured(HwField::Available);
    return canonical_object({
        {"available_bytes",
         std::to_string(available_measured ? snapshot.available_bytes : 0)},
        {"available_measured", json_bool(available_measured)},
        {"cgroup_current_bytes",
         std::to_string(cgroup_measured ? snapshot.cgroup_current_bytes : 0)},
        {"cgroup_max_bytes",
         std::to_string(cgroup_max_measured ? snapshot.cgroup_max_bytes : 0)},
        {"cgroup_max_measured", json_bool(cgroup_max_measured)},
        {"cgroup_measured", json_bool(cgroup_measured)},
        {"rss_bytes", std::to_string(rss_measured ? snapshot.rss_bytes : 0)},
        {"rss_measured", json_bool(rss_measured)},
    });
}

} // namespace

std::string memory_budget_sha256(const MemoryBudget& budget) noexcept {
    try {
        return core::sha256_hex(budget_canonical_json(budget));
    } catch (...) {
        return {};
    }
}

std::string snapshot_charge_sha256(const MemorySnapshot& snapshot) noexcept {
    try {
        return core::sha256_hex(snapshot_charge_canonical_json(snapshot));
    } catch (...) {
        return {};
    }
}

AdmissionEvidence evaluate_admission(const MemoryBudget& budget, const MemorySnapshot& snapshot,
                                     uint64_t requested_bytes,
                                     PressureClass pressure_class) noexcept {
    AdmissionEvidence evidence;
    evidence.requested_bytes = requested_bytes;
    evidence.reserve_bytes = kTargetReserveBytes;
    evidence.admit_threshold_bytes = budget.target_bytes;
    evidence.ceiling_bytes = budget.ceiling_bytes;
    evidence.pressure_class = pressure_class;
    evidence.rss_measured = snapshot.field_measured(HwField::Rss);
    evidence.cgroup_measured =
        snapshot.cgroup_present && snapshot.field_measured(HwField::CgroupCurrent);
    evidence.rss_bytes = evidence.rss_measured ? snapshot.rss_bytes : 0;
    evidence.cgroup_current_bytes =
        evidence.cgroup_measured ? snapshot.cgroup_current_bytes : 0;
    evidence.chargeable_measured = evidence.rss_measured || evidence.cgroup_measured;
    if (evidence.chargeable_measured) {
        uint64_t current = evidence.rss_measured ? evidence.rss_bytes : 0;
        if (evidence.cgroup_measured && evidence.cgroup_current_bytes > current) {
            current = evidence.cgroup_current_bytes;
        }
        evidence.chargeable_bytes = current;
        evidence.projected_bytes = sat_add(
            sat_add(current, requested_bytes), kTargetReserveBytes);
    }

    evidence.step = ReclaimStep::None;
    evidence.verdict =
        admit_work(budget, snapshot, requested_bytes, &evidence.step, pressure_class);

    if (!evidence.chargeable_measured) {
        evidence.reason = "NoData:charge-unmeasured";
    } else if (evidence.verdict == AdmissionVerdict::Admit) {
        evidence.reason = "Admit:within-target";
    } else if (evidence.verdict == AdmissionVerdict::Reject) {
        evidence.reason = pressure_class == PressureClass::Critical
                              ? "Reject:pressure-critical"
                              : "Reject:beyond-ceiling";
    } else if (evidence.verdict == AdmissionVerdict::Reclaim) {
        if (pressure_class == PressureClass::Elevated &&
            evidence.projected_bytes <= evidence.admit_threshold_bytes) {
            evidence.reason = "Reclaim:pressure-elevated";
        } else {
            evidence.reason = std::string("Reclaim:ladder:") +
                              reclaim_step_name(evidence.step);
        }
    } else {
        evidence.reason = "NoData";
    }
    evidence.actuated = false;

    evidence.budget_sha256 = memory_budget_sha256(budget);
    const std::string snapshot_sha = snapshot_charge_sha256(snapshot);
    evidence.evidence_sha256 = core::sha256_hex(canonical_object({
        {"actuated", json_bool(evidence.actuated)},
        {"admit_threshold_bytes", std::to_string(evidence.admit_threshold_bytes)},
        {"budget_sha256", json_quote(evidence.budget_sha256)},
        {"ceiling_bytes", std::to_string(evidence.ceiling_bytes)},
        {"chargeable_bytes", std::to_string(evidence.chargeable_bytes)},
        {"chargeable_measured", json_bool(evidence.chargeable_measured)},
        {"cgroup_current_bytes", std::to_string(evidence.cgroup_current_bytes)},
        {"cgroup_measured", json_bool(evidence.cgroup_measured)},
        {"kind", json_quote("resource_admission_evidence")},
        {"pressure_class", json_quote(pressure_class_name(evidence.pressure_class))},
        {"projected_bytes", std::to_string(evidence.projected_bytes)},
        {"reason", json_quote(evidence.reason)},
        {"requested_bytes", std::to_string(evidence.requested_bytes)},
        {"reserve_bytes", std::to_string(evidence.reserve_bytes)},
        {"rss_bytes", std::to_string(evidence.rss_bytes)},
        {"rss_measured", json_bool(evidence.rss_measured)},
        {"snapshot_sha256", json_quote(snapshot_sha)},
        {"step", json_quote(reclaim_step_name(evidence.step))},
        {"verdict", std::to_string(static_cast<int>(evidence.verdict))},
    }));
    return evidence;
}

const char* memory_snapshot_state(const MemorySnapshot& snapshot) noexcept {
    return have_chargeable(snapshot) ? "MEASURED" : "NODATA:memory-unmeasurable";
}

ResourceTickAdmission evaluate_resource_tick(const MemoryBudget& budget,
                                              const MemorySnapshot& snapshot,
                                              uint64_t requested_bytes,
                                              PressureClass pressure_class) noexcept {
    ResourceTickAdmission tick;
    tick.pressure_class  = pressure_class;
    tick.requested_bytes = requested_bytes;
    tick.actuated        = false;

    if (!have_chargeable(snapshot)) {
        const AdmissionEvidence evidence =
            evaluate_admission(budget, snapshot, requested_bytes, pressure_class);
        tick.verdict         = AdmissionVerdict::NoData;
        tick.step            = ReclaimStep::None;
        tick.admitted        = false;
        tick.state           = "NODATA:memory-unmeasurable";
        tick.reason          = "NODATA:memory-unmeasurable";
        tick.budget_sha256   = evidence.budget_sha256;
        tick.evidence_sha256 = evidence.evidence_sha256;
        return tick;
    }

    const AdmissionEvidence evidence =
        evaluate_admission(budget, snapshot, requested_bytes, pressure_class);
    tick.verdict          = evidence.verdict;
    tick.step             = evidence.step;
    tick.admitted         = evidence.verdict == AdmissionVerdict::Admit;
    tick.chargeable_bytes = evidence.chargeable_bytes;
    tick.reason           = evidence.reason;
    tick.budget_sha256    = evidence.budget_sha256;
    tick.evidence_sha256  = evidence.evidence_sha256;
    switch (evidence.verdict) {
        case AdmissionVerdict::Admit:
            tick.state = "Admit";
            break;
        case AdmissionVerdict::Reclaim:
            tick.state = "Reclaim";
            break;
        case AdmissionVerdict::Reject:
            tick.state = "Reject";
            break;
        case AdmissionVerdict::NoData:
            tick.state = "NODATA:memory-unmeasurable";
            break;
    }
    return tick;
}

ReclaimAudit audit_reclaim(ReclaimStep step, const MemorySnapshot& before,
                           const MemorySnapshot& after,
                           const ReclaimOutcome& probe_outcome) noexcept {
    ReclaimAudit audit;
    audit.step = step;
    audit.before_measured = have_chargeable(before);
    audit.after_measured = have_chargeable(after);
    audit.before_bytes = audit.before_measured ? chargeable_bytes(before) : 0;
    audit.after_bytes = audit.after_measured ? chargeable_bytes(after) : 0;
    if (audit.before_measured && audit.after_measured) {
        audit.observed_reclaimed_bytes =
            audit.before_bytes > audit.after_bytes
                ? audit.before_bytes - audit.after_bytes
                : 0;
        audit.state = "MEASURED";
    } else {
        audit.observed_reclaimed_bytes = 0;
        audit.state = "NODATA:charge-unmeasured";
    }
    audit.probe_measured = probe_outcome.measured;
    audit.probe_reported_bytes =
        probe_outcome.measured ? probe_outcome.reclaimed_bytes : 0;
    audit.actuated = false;
    audit.evidence_sha256 = core::sha256_hex(canonical_object({
        {"actuated", json_bool(audit.actuated)},
        {"after_bytes", std::to_string(audit.after_bytes)},
        {"after_measured", json_bool(audit.after_measured)},
        {"before_bytes", std::to_string(audit.before_bytes)},
        {"before_measured", json_bool(audit.before_measured)},
        {"kind", json_quote("resource_reclaim_audit")},
        {"observed_reclaimed_bytes", std::to_string(audit.observed_reclaimed_bytes)},
        {"probe_measured", json_bool(audit.probe_measured)},
        {"probe_reported_bytes", std::to_string(audit.probe_reported_bytes)},
        {"state", json_quote(audit.state)},
        {"step", json_quote(reclaim_step_name(audit.step))},
    }));
    return audit;
}

ReclaimAudit audit_reclaim_tick(ReclaimStep step,
                                const MemorySnapshot& before) noexcept {
    const ReclaimOutcome outcome = remeasure_reclaim(step, before, nullptr);
    const MemorySnapshot after = read_memory_snapshot();
    return audit_reclaim(step, before, after, outcome);
}

/* ============================================================================
 * Plan 22 §9 - GPU/thermal/quiet-hours lease actuation
 * ========================================================================== */

namespace {

constexpr uint64_t kLeaseTickRequestBytes = 1ull << 20; /* 1 MiB lease reservation */

uint64_t lease_sub(uint64_t a, uint64_t b) noexcept { return a > b ? a - b : 0; }

/* Band/pressure/thermal reductions are integer and monotone: a worse class can
 * never yield more slots than a better one (a matched control relies on it). */
uint32_t scale_by_band(uint32_t base, MemoryBand band) noexcept {
    switch (band) {
        case MemoryBand::NORMAL:    return base;
        case MemoryBand::WARM:      return std::max(1u, (base * 3u) / 4u);
        case MemoryBand::HOT:       return std::max(1u, base / 2u);
        case MemoryBand::EMERGENCY: return base > 0 ? 1u : 0u;
    }
    return base;
}

uint32_t scale_by_pressure(uint32_t base, PressureClass pressure) noexcept {
    switch (pressure) {
        case PressureClass::Critical: return base > 0 ? 1u : 0u;
        case PressureClass::Elevated: return std::max(1u, base / 2u);
        case PressureClass::Normal:
        case PressureClass::NoData:   return base;
    }
    return base;
}

uint32_t scale_by_thermal(uint32_t base, ThermalClass thermal) noexcept {
    switch (thermal) {
        case ThermalClass::Critical: return base > 0 ? 1u : 0u;
        case ThermalClass::Hot:      return std::max(1u, base / 2u);
        case ThermalClass::Warm:     return std::max(1u, (base * 3u) / 4u);
        case ThermalClass::Normal:
        case ThermalClass::NoData:   return base; /* no sensor is not "cool" */
    }
    return base;
}

const char* memory_band_label(MemoryBand band) noexcept {
    switch (band) {
        case MemoryBand::NORMAL:    return "normal";
        case MemoryBand::WARM:      return "warm";
        case MemoryBand::HOT:       return "hot";
        case MemoryBand::EMERGENCY: return "emergency";
    }
    return "nodata";
}

const char* admission_verdict_label(AdmissionVerdict verdict) noexcept {
    switch (verdict) {
        case AdmissionVerdict::Admit:  return "admit";
        case AdmissionVerdict::Reclaim: return "reclaim";
        case AdmissionVerdict::Reject: return "reject";
        case AdmissionVerdict::NoData: return "nodata";
    }
    return "nodata";
}

std::string join_reasons(std::initializer_list<std::string_view> parts) {
    std::string out;
    for (const std::string_view part : parts) {
        if (part.empty()) continue;
        if (!out.empty()) out.push_back(';');
        out.append(part);
    }
    return out;
}

} // namespace

const char* lease_state_name(LeaseState state) noexcept {
    switch (state) {
        case LeaseState::Admit:     return "admit";
        case LeaseState::Reduced:   return "reduced";
        case LeaseState::GpuDenied: return "gpu-denied";
        case LeaseState::CpuDenied: return "cpu-denied";
        case LeaseState::NoData:    return "nodata";
    }
    return "nodata";
}

LeaseQuota actuate_lease_quota(const LeaseActuationRequest& request,
                              const cyber::hardware::GpuIdentity& identity,
                              const cyber::hardware::GpuTelemetry& telemetry,
                              const LeaseActuationPolicy& policy) noexcept {
    using cyber::hardware::GpuAdmission;
    using cyber::hardware::GpuAdmissionRequest;
    using cyber::hardware::GpuAdmissionVerdict;
    using cyber::hardware::GpuField;
    using cyber::hardware::GpuPolicy;

    LeaseQuota quota;
    quota.pressure_class = request.pressure_class;
    quota.thermal_class  = request.thermal.thermal_class;
    quota.memory_band    = request.memory_band;

    /* ---- CPU memory admission (Plan 22 §6.3, already the daemon gate) ---- */
    ReclaimStep memory_step = ReclaimStep::None;
    quota.memory_verdict = admit_work(request.budget, request.snapshot,
                                      kLeaseTickRequestBytes, &memory_step,
                                      request.pressure_class);
    quota.memory_step = memory_step;
    const bool memory_measured =
        quota.memory_verdict != AdmissionVerdict::NoData;
    quota.cpu_work_allowed = quota.memory_verdict == AdmissionVerdict::Admit;

    /* ---- CPU slots: bounded by band, pressure and host thermal class ----- */
    uint32_t cpu_slots = policy.max_parallel_slots;
    cpu_slots = scale_by_band(cpu_slots, request.memory_band);
    cpu_slots = scale_by_pressure(cpu_slots, request.pressure_class);
    cpu_slots = scale_by_thermal(cpu_slots, request.thermal.thermal_class);
    if (quota.memory_verdict == AdmissionVerdict::Reclaim) {
        cpu_slots = std::max(1u, cpu_slots / 2u); /* post-reclaim capacity */
    } else if (quota.memory_verdict == AdmissionVerdict::Reject ||
               quota.memory_verdict == AdmissionVerdict::NoData) {
        cpu_slots = 0;
    }
    quota.cpu_slots = cpu_slots;

    /* ---- GPU envelope + admission (hardware contract, not re-derived) ---- */
    quota.gpu_present = identity.present;
    quota.vram_measured =
        identity.fields.field_measured(GpuField::VramTotal) &&
        telemetry.vram_used_bytes.has_value() && identity.vram_total_bytes > 0;
    quota.gtt_measured =
        identity.fields.field_measured(GpuField::GttTotal) &&
        telemetry.gtt_used_bytes.has_value() && identity.gtt_total_bytes > 0;
    quota.thermal_measured = telemetry.temp_edge_c.has_value();
    quota.vram_state  = quota.vram_measured
                            ? std::string("MEASURED")
                            : std::string(telemetry.vram_state);
    quota.gtt_state   = quota.gtt_measured ? std::string("MEASURED")
                                          : std::string("NODATA:gtt-unmeasured");
    quota.thermal_state = quota.thermal_measured
                              ? std::string("MEASURED")
                              : std::string(telemetry.temp_state);

    GpuPolicy gpu_policy;
    gpu_policy.vram_reserve_bytes        = policy.vram_reserve_bytes;
    gpu_policy.stepdown_temp_c           = policy.thermal_stepdown_c;
    gpu_policy.lockout_temp_c            = policy.thermal_lockout_c;
    gpu_policy.enforce_quiet_hours       = policy.enforce_quiet_hours;
    gpu_policy.gpu_allowed_in_quiet_hours = policy.gpu_allowed_in_quiet_hours;
    gpu_policy.max_inflight             = policy.max_parallel_slots;

    GpuAdmissionRequest gpu_request;
    gpu_request.requested_vram_bytes = request.requested_vram_bytes;
    gpu_request.requested_inflight   = request.requested_inflight;
    gpu_request.local_hour_24        = request.local_hour_24;

    const GpuAdmission admission =
        cyber::hardware::admit_gpu_work(identity, telemetry, gpu_request, gpu_policy);
    quota.gpu_verdict       = cyber::hardware::gpu_admission_verdict_name(admission.verdict);
    quota.gpu_state         = admission.state;
    quota.quiet_hours       = admission.quiet_hours;
    quota.quiet_hours_state = admission.quiet_hours_state;
    quota.thermal_lockout   = admission.thermal_lockout;
    quota.thermal_stepdown  = admission.thermal_stepdown;
    quota.vram_pressure     = admission.vram_pressure;

    /* Requested VRAM is only meaningful against measured total AND used. */
    if (quota.vram_measured) {
        const uint64_t used = *telemetry.vram_used_bytes;
        quota.vram_budget_bytes =
            lease_sub(lease_sub(identity.vram_total_bytes, used),
                      policy.vram_reserve_bytes);
    }
    if (quota.gtt_measured) {
        const uint64_t used = *telemetry.gtt_used_bytes;
        quota.gtt_budget_bytes =
            lease_sub(lease_sub(identity.gtt_total_bytes, used),
                      policy.gtt_reserve_bytes);
    }

    /* ---- GPU slots: fail closed on unmeasured resources ------------------ */
    uint32_t gpu_slots = policy.max_parallel_slots;
    gpu_slots = scale_by_band(gpu_slots, request.memory_band);
    gpu_slots = scale_by_pressure(gpu_slots, request.pressure_class);
    uint32_t prefill = policy.max_prefill_batch;
    prefill = scale_by_band(prefill, request.memory_band);
    prefill = scale_by_pressure(prefill, request.pressure_class);

    std::string gpu_denial;
    if (!identity.present) {
        gpu_slots = 0;
        gpu_denial = identity.state; /* NODATA:gpu-absent, never a lockout */
    } else if (policy.require_vram_for_gpu && !quota.vram_measured) {
        gpu_slots = 0;
        gpu_denial = quota.vram_state;
    } else if (policy.require_thermal_for_gpu && !quota.thermal_measured) {
        gpu_slots = 0;
        gpu_denial = quota.thermal_state;
    } else {
        switch (admission.verdict) {
            case GpuAdmissionVerdict::Admit:
                break; /* full (already scaled) slots */
            case GpuAdmissionVerdict::StepDown:
                gpu_slots = std::max(1u, gpu_slots / 2u);
                prefill   = std::max(1u, prefill / 2u);
                break;
            case GpuAdmissionVerdict::Reject:
                gpu_slots = 0;
                gpu_denial = admission.reason.empty() ? "reject" : admission.reason;
                break;
            case GpuAdmissionVerdict::NoData:
                gpu_slots = 0;
                gpu_denial = admission.reason.empty() ? "NODATA:gpu-admission" : admission.reason;
                break;
        }
        /* The admission's own inflight cap is the last word. */
        if (gpu_slots > admission.inflight_cap) gpu_slots = admission.inflight_cap;
    }
    /* The system-memory envelope bounds GPU work too: GTT and driver
     * allocations are host memory, so a memory Reject/NoData is a GPU refusal
     * and a Reclaim halves the GPU slots. */
    if (quota.memory_verdict == AdmissionVerdict::Reclaim) {
        gpu_slots = std::max(1u, gpu_slots / 2u);
        prefill   = std::max(1u, prefill / 2u);
    } else if (quota.memory_verdict == AdmissionVerdict::Reject ||
               quota.memory_verdict == AdmissionVerdict::NoData) {
        gpu_slots = 0;
        if (gpu_denial.empty()) gpu_denial = "memory-admission-denied";
    }
    /* A lease is NEW work: at the refuse fraction even a residency-only check
     * is denied (the hardware admission keeps a resident device alive; the
     * lease does not open another tenant on it). */
    if (quota.vram_measured && identity.vram_total_bytes > 0) {
        const double fraction = static_cast<double>(*telemetry.vram_used_bytes) /
                                static_cast<double>(identity.vram_total_bytes);
        if (fraction >= cyber::hardware::kGpuVramRefuseFraction) {
            gpu_slots = 0;
            gpu_denial = "vram-refuse-fraction";
        }
    }
    if (request.requested_vram_bytes > 0 && quota.vram_measured &&
        request.requested_vram_bytes > quota.vram_budget_bytes) {
        gpu_slots = 0;
        gpu_denial = "vram-request-exceeds-budget";
    }
    quota.gpu_slots        = gpu_slots;
    quota.gpu_work_allowed = gpu_slots > 0;
    quota.prefill_batch    = quota.gpu_work_allowed ? prefill : 0;
    quota.thermal_cap_c    = quota.thermal_measured ? policy.thermal_stepdown_c : 0.0;

    /* ---- totals and state ------------------------------------------------
     * cpu_slots/gpu_slots are per-class ceilings (separate pools); the total
     * concurrent executor count is their sum and the in-flight cap is bounded
     * by max_wip. A GPU refusal therefore lowers the total but never zeroes
     * CPU work. */
    quota.parallel_slots = quota.cpu_slots + quota.gpu_slots;
    quota.wip_cap = std::min(policy.max_wip, quota.parallel_slots);

    quota.state_reason = join_reasons({
        memory_snapshot_state(request.snapshot),
        admission.reason,
        quota.thermal_state,
        quota.quiet_hours_state,
        gpu_denial,
    });

    if (!memory_measured) {
        quota.state = LeaseState::NoData;
    } else if (!quota.cpu_work_allowed) {
        quota.state = LeaseState::CpuDenied;
    } else if (!quota.gpu_work_allowed) {
        quota.state = LeaseState::GpuDenied;
    } else if (quota.wip_cap < policy.max_wip ||
               quota.prefill_batch < policy.max_prefill_batch ||
               quota.memory_verdict != AdmissionVerdict::Admit) {
        quota.state = LeaseState::Reduced;
    } else {
        quota.state = LeaseState::Admit;
    }

    /* Deterministic decision record: no timing, no host paths, no floats that
     * depend on a clock. The measured edge temperature is folded in as integer
     * milli-C so a 1 C change with an unchanged verdict still changes the hash;
     * an unmeasured temperature is the typed sentinel -1, never a zero. */
    const long long thermal_milli_c =
        quota.thermal_measured
            ? static_cast<long long>(std::llround(*telemetry.temp_edge_c * 1000.0))
            : -1;
    quota.evidence_sha256 = core::sha256_hex(canonical_object({
        {"cpu_slots", std::to_string(quota.cpu_slots)},
        {"cpu_work_allowed", json_bool(quota.cpu_work_allowed)},
        {"gpu_present", json_bool(quota.gpu_present)},
        {"gpu_slots", std::to_string(quota.gpu_slots)},
        {"gpu_state", json_quote(quota.gpu_state)},
        {"gpu_verdict", json_quote(quota.gpu_verdict)},
        {"gpu_work_allowed", json_bool(quota.gpu_work_allowed)},
        {"gtt_budget_bytes", std::to_string(quota.gtt_budget_bytes)},
        {"gtt_measured", json_bool(quota.gtt_measured)},
        {"kind", json_quote("plan22_lease_quota")},
        {"memory_band", json_quote(memory_band_label(quota.memory_band))},
        {"memory_step", json_quote(reclaim_step_name(quota.memory_step))},
        {"memory_verdict", json_quote(admission_verdict_label(quota.memory_verdict))},
        {"parallel_slots", std::to_string(quota.parallel_slots)},
        {"prefill_batch", std::to_string(quota.prefill_batch)},
        {"pressure_class", json_quote(pressure_class_name(quota.pressure_class))},
        {"quiet_hours", json_bool(quota.quiet_hours)},
        {"quiet_hours_state", json_quote(quota.quiet_hours_state)},
        {"requested_inflight", std::to_string(request.requested_inflight)},
        {"requested_vram_bytes", std::to_string(request.requested_vram_bytes)},
        {"state", json_quote(lease_state_name(quota.state))},
        {"thermal_class", json_quote(thermal_class_name(quota.thermal_class))},
        {"thermal_lockout", json_bool(quota.thermal_lockout)},
        {"thermal_measured", json_bool(quota.thermal_measured)},
        {"thermal_milli_c", std::to_string(thermal_milli_c)},
        {"thermal_stepdown", json_bool(quota.thermal_stepdown)},
        {"vram_budget_bytes", std::to_string(quota.vram_budget_bytes)},
        {"vram_measured", json_bool(quota.vram_measured)},
        {"vram_pressure", json_bool(quota.vram_pressure)},
        {"wip_cap", std::to_string(quota.wip_cap)},
    }));
    return quota;
}

std::string lease_quota_json(const LeaseQuota& quota) {
    return canonical_object({
        {"cpu_slots", std::to_string(quota.cpu_slots)},
        {"cpu_work_allowed", json_bool(quota.cpu_work_allowed)},
        {"evidence_sha256", json_quote(quota.evidence_sha256)},
        {"gpu_present", json_bool(quota.gpu_present)},
        {"gpu_slots", std::to_string(quota.gpu_slots)},
        {"gpu_state", json_quote(quota.gpu_state)},
        {"gpu_verdict", json_quote(quota.gpu_verdict)},
        {"gpu_work_allowed", json_bool(quota.gpu_work_allowed)},
        {"gtt_budget_bytes", std::to_string(quota.gtt_budget_bytes)},
        {"gtt_measured", json_bool(quota.gtt_measured)},
        {"gtt_state", json_quote(quota.gtt_state)},
        {"memory_band", json_quote(memory_band_label(quota.memory_band))},
        {"memory_step", json_quote(reclaim_step_name(quota.memory_step))},
        {"memory_verdict", json_quote(admission_verdict_label(quota.memory_verdict))},
        {"parallel_slots", std::to_string(quota.parallel_slots)},
        {"prefill_batch", std::to_string(quota.prefill_batch)},
        {"pressure_class", json_quote(pressure_class_name(quota.pressure_class))},
        {"quiet_hours", json_bool(quota.quiet_hours)},
        {"quiet_hours_state", json_quote(quota.quiet_hours_state)},
        {"state", json_quote(lease_state_name(quota.state))},
        {"state_reason", json_quote(quota.state_reason)},
        {"thermal_cap_c", std::to_string(quota.thermal_cap_c)},
        {"thermal_class", json_quote(thermal_class_name(quota.thermal_class))},
        {"thermal_lockout", json_bool(quota.thermal_lockout)},
        {"thermal_measured", json_bool(quota.thermal_measured)},
        {"thermal_state", json_quote(quota.thermal_state)},
        {"thermal_stepdown", json_bool(quota.thermal_stepdown)},
        {"vram_budget_bytes", std::to_string(quota.vram_budget_bytes)},
        {"vram_measured", json_bool(quota.vram_measured)},
        {"vram_pressure", json_bool(quota.vram_pressure)},
        {"vram_state", json_quote(quota.vram_state)},
        {"wip_cap", std::to_string(quota.wip_cap)},
    });
}

std::string lease_quota_sha256(const LeaseQuota& quota) noexcept {
    return quota.evidence_sha256;
}

std::string lease_quota_gate_token(const LeaseQuota& quota) {
    return std::string("plan22-lease:") + lease_state_name(quota.state) +
           ":cpu=" + std::to_string(quota.cpu_slots) +
           ":gpu=" + std::to_string(quota.gpu_slots) + ":" + quota.evidence_sha256;
}

} // namespace cyber::resources
