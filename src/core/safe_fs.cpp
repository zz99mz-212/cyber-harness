#include "cyber/safe_fs.hpp"
#include "cyber/platform.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fstream>
#include <optional>
#include <sstream>
#include <string_view>
#include <system_error>
#include <unordered_set>
#include <utility>

namespace cyber::safefs {
namespace {

/* =========================================================================
 * Small string helpers
 * ========================================================================= */
std::string basename_of(std::string_view s) {
    const auto pos = s.find_last_of('/');
    if (pos == std::string_view::npos) {
        return std::string(s);
    }
    return std::string(s.substr(pos + 1));
}

bool starts_with(std::string_view s, std::string_view prefix) {
    return s.size() >= prefix.size() && s.substr(0, prefix.size()) == prefix;
}

/* A token carrying any of these means the caller is really asking for a
 * shell. We refuse rather than try to interpret it. */
bool has_shell_metacharacter(std::string_view token) {
    static constexpr std::string_view kMeta = "|;&$()`<>";
    return token.find_first_of(kMeta) != std::string_view::npos;
}

bool is_long_flag(std::string_view t) { return starts_with(t, "--"); }

bool short_flag_has(std::string_view t, char c) {
    return t.size() > 1 && t[0] == '-' && !is_long_flag(t) && t.find(c) != std::string_view::npos;
}

bool has_token(const std::vector<std::string>& argv, std::string_view needle) {
    return std::any_of(argv.begin(), argv.end(),
                       [&](const std::string& t) { return t == needle; });
}

bool has_prefix_token(const std::vector<std::string>& argv, std::string_view prefix) {
    return std::any_of(argv.begin(), argv.end(), [&](const std::string& t) {
        return starts_with(t, prefix);
    });
}

/* =========================================================================
 * Mount point detection (used only by `mv` classification)
 * ========================================================================= */
std::filesystem::path normalized_absolute(const std::filesystem::path& p) {
    std::error_code ec;
    auto abs = std::filesystem::absolute(p, ec);
    if (ec) {
        return p.lexically_normal();
    }
    return abs.lexically_normal();
}

bool is_mount_root(const std::filesystem::path& p) {
    const auto target = normalized_absolute(p);
    if (target == target.root_path()) {
        return true; /* "/" (or a drive root) */
    }
    std::string mounts_text;
    std::string mounts_err;
    if (!cyber::platform::proc_text("/proc/self/mounts", &mounts_text, &mounts_err)) {
        return false; /* typed limitation: only "/" is known without procfs */
    }
    std::istringstream mounts(mounts_text);
    std::string line;
    while (std::getline(mounts, line)) {
        std::istringstream ss(line);
        std::string device, mountpoint;
        if (!(ss >> device >> mountpoint)) {
            continue;
        }
        /* /proc/self/mounts octal-escapes space, tab, newline and backslash. */
        std::string unescaped;
        unescaped.reserve(mountpoint.size());
        for (std::size_t i = 0; i < mountpoint.size(); ++i) {
            if (mountpoint[i] == '\\' && i + 3 < mountpoint.size()) {
                const int value = std::stoi(mountpoint.substr(i + 1, 3), nullptr, 8);
                unescaped.push_back(static_cast<char>(value));
                i += 3;
            } else {
                unescaped.push_back(mountpoint[i]);
            }
        }
        if (normalized_absolute(unescaped) == target) {
            return true;
        }
    }
    return false;
}

/* =========================================================================
 * SHA-256 (FIPS 180-4), self-contained so this module has no link
 * dependency beyond the C++ standard library.
 * ========================================================================= */
constexpr std::array<uint32_t, 64> kSha256K = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u,
    0x923f82a4u, 0xab1c5ed5u, 0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
    0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u, 0xe49b69c1u, 0xefbe4786u,
    0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u,
    0x06ca6351u, 0x14292967u, 0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
    0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u, 0xa2bfe8a1u, 0xa81a664bu,
    0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au,
    0x5b9cca4fu, 0x682e6ff3u, 0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u,
};

inline uint32_t rotr32(uint32_t x, unsigned n) { return (x >> n) | (x << (32u - n)); }

class Sha256 {
public:
    void update(const uint8_t* data, std::size_t len) {
        total_ += len;
        while (len > 0) {
            const std::size_t take = std::min(len, sizeof(buffer_) - buffered_);
            std::memcpy(buffer_.data() + buffered_, data, take);
            buffered_ += take;
            data += take;
            len -= take;
            if (buffered_ == sizeof(buffer_)) {
                compress(buffer_.data());
                buffered_ = 0;
            }
        }
    }

    std::string final_hex() {
        const uint64_t bit_length = total_ * 8u;
        const uint8_t pad = 0x80;
        update(&pad, 1);
        const uint8_t zero = 0;
        while (buffered_ != 56) {
            update(&zero, 1);
        }
        uint8_t length_bytes[8];
        for (int i = 0; i < 8; ++i) {
            length_bytes[i] = static_cast<uint8_t>((bit_length >> (56 - 8 * i)) & 0xffu);
        }
        /* Bypass total_ accounting for the length word. */
        std::memcpy(buffer_.data() + buffered_, length_bytes, 8);
        compress(buffer_.data());
        buffered_ = 0;

        static constexpr char kHex[] = "0123456789abcdef";
        std::string out;
        out.reserve(64);
        for (uint32_t word : h_) {
            for (int shift = 28; shift >= 0; shift -= 4) {
                out.push_back(kHex[(word >> shift) & 0xfu]);
            }
        }
        return out;
    }

private:
    void compress(const uint8_t block[64]) {
        uint32_t w[64];
        for (int i = 0; i < 16; ++i) {
            w[i] = (static_cast<uint32_t>(block[4 * i]) << 24) |
                   (static_cast<uint32_t>(block[4 * i + 1]) << 16) |
                   (static_cast<uint32_t>(block[4 * i + 2]) << 8) |
                   static_cast<uint32_t>(block[4 * i + 3]);
        }
        for (int i = 16; i < 64; ++i) {
            const uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
            const uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        uint32_t a = h_[0], b = h_[1], c = h_[2], d = h_[3];
        uint32_t e = h_[4], f = h_[5], g = h_[6], h = h_[7];
        for (int i = 0; i < 64; ++i) {
            const uint32_t s1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
            const uint32_t ch = (e & f) ^ (~e & g);
            const uint32_t t1 = h + s1 + ch + kSha256K[static_cast<std::size_t>(i)] + w[i];
            const uint32_t s0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
            const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            const uint32_t t2 = s0 + maj;
            h = g;
            g = f;
            f = e;
            e = d + t1;
            d = c;
            c = b;
            b = a;
            a = t1 + t2;
        }
        h_[0] += a;
        h_[1] += b;
        h_[2] += c;
        h_[3] += d;
        h_[4] += e;
        h_[5] += f;
        h_[6] += g;
        h_[7] += h;
    }

    std::array<uint32_t, 8> h_ = {0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
                                 0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u};
    std::array<uint8_t, 64> buffer_{};
    std::size_t            buffered_ = 0;
    uint64_t               total_ = 0;
};

bool sha256_file(const std::filesystem::path& path, std::string* out, std::string* why) {
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        if (why) {
            *why = "cannot open '" + path.string() + "' for hashing";
        }
        return false;
    }
    Sha256 hash;
    std::array<char, 64 * 1024> chunk{};
    while (in) {
        in.read(chunk.data(), static_cast<std::streamsize>(chunk.size()));
        const std::streamsize got = in.gcount();
        if (got > 0) {
            hash.update(reinterpret_cast<const uint8_t*>(chunk.data()),
                        static_cast<std::size_t>(got));
        }
    }
    if (in.bad()) {
        if (why) {
            *why = "read error while hashing '" + path.string() + "'";
        }
        return false;
    }
    *out = hash.final_hex();
    return true;
}

/* =========================================================================
 * Copy + verify, then (and only then) remove the source.
 *
 * The harness rule is "never unlink user data". The single exception is the
 * documented cross-device trash path required by the XDG spec: once every
 * copied byte has been SHA-256 verified in the trash, the source would
 * otherwise remain as a stale duplicate. Removal there uses
 * std::filesystem::remove only - never ::unlink and never remove_all.
 * ========================================================================= */
bool copy_tree_verified(const std::filesystem::path& src, const std::filesystem::path& dst,
                        std::string* why);

bool copy_file_verified(const std::filesystem::path& src, const std::filesystem::path& dst,
                        std::string* why) {
    std::error_code ec;
    std::filesystem::copy_file(src, dst, std::filesystem::copy_options::none, ec);
    if (ec) {
        if (why) {
            *why = "copy failed for '" + src.string() + "': " + ec.message();
        }
        return false;
    }
    std::string src_hash, dst_hash;
    if (!sha256_file(src, &src_hash, why) || !sha256_file(dst, &dst_hash, why)) {
        return false;
    }
    if (src_hash != dst_hash) {
        if (why) {
            *why = "SHA-256 mismatch after copy of '" + src.string() + "'";
        }
        return false;
    }
    return true;
}

bool copy_tree_verified(const std::filesystem::path& src, const std::filesystem::path& dst,
                        std::string* why) {
    std::error_code ec;
    const auto status = std::filesystem::symlink_status(src, ec);
    if (ec) {
        if (why) {
            *why = "cannot stat '" + src.string() + "': " + ec.message();
        }
        return false;
    }
    if (std::filesystem::is_symlink(status)) {
        const auto target = std::filesystem::read_symlink(src, ec);
        if (ec) {
            if (why) {
                *why = "cannot read symlink '" + src.string() + "': " + ec.message();
            }
            return false;
        }
        std::filesystem::create_symlink(target, dst, ec);
        if (ec) {
            if (why) {
                *why = "cannot create symlink '" + dst.string() + "': " + ec.message();
            }
            return false;
        }
        const auto copied = std::filesystem::read_symlink(dst, ec);
        if (ec || copied != target) {
            if (why) {
                *why = "symlink verification failed for '" + src.string() + "'";
            }
            return false;
        }
        return true;
    }
    if (std::filesystem::is_regular_file(status)) {
        return copy_file_verified(src, dst, why);
    }
    if (std::filesystem::is_directory(status)) {
        std::filesystem::create_directory(dst, ec);
        if (ec) {
            if (why) {
                *why = "cannot create directory '" + dst.string() + "': " + ec.message();
            }
            return false;
        }
        std::filesystem::directory_iterator it(src, ec);
        const std::filesystem::directory_iterator end;
        if (ec) {
            if (why) {
                *why = "cannot list '" + src.string() + "': " + ec.message();
            }
            return false;
        }
        for (; it != end; it.increment(ec)) {
            if (ec) {
                if (why) {
                    *why = "error listing '" + src.string() + "': " + ec.message();
                }
                return false;
            }
            if (!copy_tree_verified(it->path(), dst / it->path().filename(), why)) {
                return false;
            }
        }
        return true;
    }
    if (why) {
        *why = "refusing to trash unsupported file type at '" + src.string() + "'";
    }
    return false;
}

/* Removes a tree using std::filesystem::remove only (post-order). Used for
 * (a) verified cross-device source removal and (b) cleaning up our own
 * partial trash copies. It never follows symlinks. */
bool remove_tree_quietly(const std::filesystem::path& path, std::string* why) {
    std::error_code ec;
    const auto status = std::filesystem::symlink_status(path, ec);
    if (ec) {
        if (why) {
            *why = "cannot stat '" + path.string() + "': " + ec.message();
        }
        return false;
    }
    if (!std::filesystem::exists(status)) {
        return true;
    }
    if (std::filesystem::is_directory(status) && !std::filesystem::is_symlink(status)) {
        std::filesystem::directory_iterator it(path, ec);
        const std::filesystem::directory_iterator end;
        if (ec) {
            if (why) {
                *why = "cannot list '" + path.string() + "': " + ec.message();
            }
            return false;
        }
        for (; it != end; it.increment(ec)) {
            if (ec) {
                if (why) {
                    *why = "error listing '" + path.string() + "': " + ec.message();
                }
                return false;
            }
            if (!remove_tree_quietly(it->path(), why)) {
                return false;
            }
        }
    }
    std::filesystem::remove(path, ec);
    if (ec) {
        if (why) {
            *why = "cannot remove '" + path.string() + "': " + ec.message();
        }
        return false;
    }
    return true;
}

/* =========================================================================
 * .trashinfo encoding helpers (XDG: Path is percent-encoded)
 * ========================================================================= */
std::string percent_encode(std::string_view in) {
    static constexpr char kHex[] = "0123456789ABCDEF";
    std::string out;
    out.reserve(in.size());
    for (unsigned char c : in) {
        if (c == '%' || c == ' ' || c < 0x20 || c >= 0x7f) {
            out.push_back('%');
            out.push_back(kHex[(c >> 4) & 0xfu]);
            out.push_back(kHex[c & 0xfu]);
        } else {
            out.push_back(static_cast<char>(c));
        }
    }
    return out;
}

std::string percent_decode(std::string_view in) {
    auto hex_value = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    std::string out;
    out.reserve(in.size());
    for (std::size_t i = 0; i < in.size(); ++i) {
        if (in[i] == '%' && i + 2 < in.size()) {
            const int hi = hex_value(in[i + 1]);
            const int lo = hex_value(in[i + 2]);
            if (hi >= 0 && lo >= 0) {
                out.push_back(static_cast<char>((hi << 4) | lo));
                i += 2;
                continue;
            }
        }
        out.push_back(in[i]);
    }
    return out;
}

std::string iso8601_utc_now() {
    const auto now = std::chrono::system_clock::now();
    const std::time_t t = std::chrono::system_clock::to_time_t(now);
    std::tm tm{};
    gmtime_r(&t, &tm);
    char buf[32];
    std::strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%S", &tm);
    return buf;
}

std::optional<std::chrono::system_clock::time_point> parse_iso8601(const std::string& s) {
    int y = 0, mo = 0, d = 0, h = 0, mi = 0, se = 0;
    if (std::sscanf(s.c_str(), "%d-%d-%dT%d:%d:%d", &y, &mo, &d, &h, &mi, &se) != 6) {
        return std::nullopt;
    }
    using namespace std::chrono;
    const year_month_day ymd{year{y}, month{static_cast<unsigned>(mo)},
                            day{static_cast<unsigned>(d)}};
    if (!ymd.ok()) {
        return std::nullopt;
    }
    return sys_days{ymd} + hours{h} + minutes{mi} + seconds{se};
}

struct TrashInfoFile {
    std::string path;
    std::string deletion_date;
};

bool read_trashinfo(const std::filesystem::path& info, TrashInfoFile* out, std::string* why) {
    std::ifstream in(info);
    if (!in) {
        if (why) {
            *why = "cannot read '" + info.string() + "'";
        }
        return false;
    }
    bool in_section = false;
    std::string line;
    while (std::getline(in, line)) {
        if (!line.empty() && line.back() == '\r') {
            line.pop_back();
        }
        if (line == "[Trash Info]") {
            in_section = true;
            continue;
        }
        if (!in_section) {
            continue;
        }
        const auto eq = line.find('=');
        if (eq == std::string::npos) {
            continue;
        }
        const std::string key = line.substr(0, eq);
        const std::string value = line.substr(eq + 1);
        if (key == "Path") {
            out->path = percent_decode(value);
        } else if (key == "DeletionDate") {
            out->deletion_date = value;
        }
    }
    if (out->path.empty()) {
        if (why) {
            *why = "no Path= entry in '" + info.string() + "'";
        }
        return false;
    }
    return true;
}

/* True when `child` is `parent` itself or lies underneath it. */
bool same_or_nested(const std::filesystem::path& parent, const std::filesystem::path& child) {
    auto p = parent.begin();
    auto c = child.begin();
    for (; p != parent.end(); ++p, ++c) {
        if (c == child.end() || *p != *c) {
            return false;
        }
    }
    return true;
}

std::string unique_entry_name(const std::filesystem::path& files_dir,
                              const std::filesystem::path& info_dir,
                              const std::string& base) {
    std::string name = base;
    for (std::size_t counter = 1;; ++counter) {
        const auto file_candidate = files_dir / name;
        const auto info_candidate = info_dir / (name + ".trashinfo");
        std::error_code ec1, ec2;
        const bool file_exists = std::filesystem::exists(
            std::filesystem::symlink_status(file_candidate, ec1));
        const bool info_exists = std::filesystem::exists(info_candidate, ec2);
        if (!file_exists && !info_exists) {
            return name;
        }
        name = base + "." + std::to_string(counter);
    }
}

} // namespace

/* =========================================================================
 * Command classification
 * ========================================================================= */
CommandClass classify_command(const std::vector<std::string>& argv, std::string* reason) {
    auto set_reason = [reason](std::string r) {
        if (reason) {
            *reason = std::move(r);
        }
    };

    if (argv.empty()) {
        set_reason("empty argv");
        return CommandClass::Unknown;
    }

    /* 1. Shell-shaped tokens: fork bomb, redirects to device nodes, then any
     *    generic metacharacter. */
    for (std::size_t i = 0; i < argv.size(); ++i) {
        const std::string& t = argv[i];
        if (t.find(":(){") != std::string::npos) {
            set_reason("fork bomb pattern in argv token '" + t + "'");
            return CommandClass::Destructive;
        }
        std::string_view rest = t;
        if (starts_with(rest, ">>")) {
            rest.remove_prefix(2);
        } else if (starts_with(rest, ">")) {
            rest.remove_prefix(1);
        } else if (rest == "<" && i + 1 < argv.size() &&
                   starts_with(argv[i + 1], "/dev/")) {
            set_reason("shell redirect from device node '" + argv[i + 1] + "'");
            return CommandClass::Destructive;
        } else {
            rest = {};
        }
        if (!rest.empty() && starts_with(rest, "/dev/")) {
            set_reason("shell redirect to device node '" + std::string(rest) + "'");
            return CommandClass::Destructive;
        }
        if ((t == ">" || t == ">>") && i + 1 < argv.size() &&
            starts_with(argv[i + 1], "/dev/")) {
            set_reason("shell redirect to device node '" + argv[i + 1] + "'");
            return CommandClass::Destructive;
        }
    }
    for (const auto& t : argv) {
        if (has_shell_metacharacter(t)) {
            set_reason("shell metacharacter in token '" + t +
                       "' implies a shell; the harness only accepts argv");
            return CommandClass::Destructive;
        }
    }

    const std::string base = basename_of(argv[0]);

    /* 2. Explicitly destructive programs. */
    if (base == "rm") {
        bool recursive = false;
        bool force = false;
        for (std::size_t i = 1; i < argv.size(); ++i) {
            const std::string& t = argv[i];
            if (t == "--recursive" || t == "-r" || t == "-R" ||
                short_flag_has(t, 'r') || short_flag_has(t, 'R')) {
                recursive = true;
            }
            if (t == "--force" || t == "-f" || short_flag_has(t, 'f')) {
                force = true;
            }
        }
        set_reason(recursive || force
                       ? "rm with recursive/force flags performs irreversible removal"
                       : "rm performs file removal; use safefs::safe_remove (system trash)");
        return CommandClass::Destructive;
    }
    if (base == "dd") {
        set_reason("dd can overwrite raw devices and files");
        return CommandClass::Destructive;
    }
    if (starts_with(base, "mkfs")) {
        set_reason("mkfs destroys a filesystem");
        return CommandClass::Destructive;
    }
    if (base == "shred") {
        set_reason("shred irreversibly overwrites data");
        return CommandClass::Destructive;
    }
    if (base == "truncate") {
        set_reason("truncate discards file contents");
        return CommandClass::Destructive;
    }
    if (base == "wipefs") {
        set_reason("wipefs destroys filesystem signatures");
        return CommandClass::Destructive;
    }
    if (base == "fdisk" || base == "parted" || base == "sgdisk" || base == "sfdisk") {
        set_reason(base + " rewrites partition tables");
        return CommandClass::Destructive;
    }
    if (base == "git") {
        const std::string sub = argv.size() > 1 ? argv[1] : "";
        if (sub == "reset" && has_token(argv, "--hard")) {
            set_reason("git reset --hard discards working-tree changes");
            return CommandClass::Destructive;
        }
        if (sub == "clean") {
            bool force = false;
            for (std::size_t i = 2; i < argv.size(); ++i) {
                if (short_flag_has(argv[i], 'f') || argv[i] == "--force") {
                    force = true;
                }
            }
            if (force) {
                set_reason("git clean -f deletes untracked files");
                return CommandClass::Destructive;
            }
        }
        static const std::unordered_set<std::string> kSafeGit = {
            "",     "status", "diff",  "log",   "show", "branch",
            "rev-parse", "ls-files", "blame", "remote", "grep", "describe",
        };
        if (kSafeGit.count(sub) != 0) {
            set_reason("git subcommand '" + sub + "' is read-only");
            return CommandClass::Safe;
        }
        set_reason("git subcommand '" + sub + "' is not on the read-only allowlist");
        return CommandClass::Unknown;
    }
    if (base == "find") {
        if (has_token(argv, "-delete")) {
            set_reason("find -delete removes matched paths");
            return CommandClass::Destructive;
        }
        if (has_token(argv, "-exec") || has_token(argv, "-execdir") ||
            has_token(argv, "-ok") || has_token(argv, "-okdir")) {
            set_reason("find -exec can run arbitrary commands");
            return CommandClass::Unknown;
        }
        set_reason("find without -delete/-exec is read-only");
        return CommandClass::Safe;
    }
    if (base == "chmod" || base == "chown" || base == "chgrp") {
        if (has_token(argv, "--recursive") ||
            std::any_of(argv.begin() + 1, argv.end(),
                        [](const std::string& t) { return short_flag_has(t, 'R'); })) {
            set_reason(base + " -R rewrites permissions/ownership recursively");
            return CommandClass::Destructive;
        }
        set_reason(base + " without -R does not remove data");
        return CommandClass::Safe;
    }
    if (base == "mv") {
        const std::string dest = argv.size() > 1 ? argv.back() : "";
        if (dest.empty()) {
            set_reason("mv without a destination");
            return CommandClass::Unknown;
        }
        if (is_mount_root(dest)) {
            set_reason("mv onto a mount root ('" + dest + "') would hide data");
            return CommandClass::Destructive;
        }
        set_reason("mv may overwrite its destination");
        return CommandClass::Unknown;
    }
    if (base == "rsync") {
        if (has_prefix_token(argv, "--delete")) {
            set_reason("rsync --delete removes files at the destination");
            return CommandClass::Destructive;
        }
        set_reason("rsync without --delete copies only");
        return CommandClass::Safe;
    }
    if (base == "sed") {
        if (has_token(argv, "-i") || has_prefix_token(argv, "--in-place")) {
            set_reason("sed -i rewrites files in place");
            return CommandClass::Unknown;
        }
        set_reason("sed without -i only reads");
        return CommandClass::Safe;
    }
    if (base == "make") {
        for (std::size_t i = 1; i < argv.size(); ++i) {
            if (argv[i] == "clean" || argv[i] == "distclean" || argv[i] == "mrproper") {
                set_reason("make target '" + argv[i] + "' may delete build outputs");
                return CommandClass::Unknown;
            }
        }
        set_reason("make build target");
        return CommandClass::Safe;
    }
    if (base == "cmake") {
        for (std::size_t i = 0; i + 1 < argv.size(); ++i) {
            if (argv[i] == "-E" &&
                (argv[i + 1] == "remove" || argv[i + 1] == "remove_directory" ||
                 argv[i + 1] == "rm")) {
                set_reason("cmake -E " + argv[i + 1] + " removes files");
                return CommandClass::Destructive;
            }
        }
        set_reason("cmake configure/build");
        return CommandClass::Safe;
    }

    /* 3. Read-only / build allowlist. */
    static const std::unordered_set<std::string> kSafe = {
        "ls",   "cat",  "echo", "printf", "pwd",  "head", "tail", "wc",
        "sort", "uniq", "grep", "rg",     "diff", "cmp",  "stat", "file",
        "which", "env", "date", "true",   "false", "test", "mkdir", "touch",
        "cp",   "ninja", "g++", "gcc",    "clang", "clang++", "ar", "nm",
        "objdump", "readelf", "awk",
    };
    if (kSafe.count(base) != 0) {
        set_reason("'" + base + "' is on the read-only/build safe allowlist");
        return CommandClass::Safe;
    }

    /* 4. Unknown: deny by default. Call out destructive-looking flags. */
    static const std::unordered_set<std::string> kDestructiveFlags = {
        "--force", "-f", "--recursive", "-r", "-R", "--delete", "--hard", "-delete", "-rf", "-fr",
    };
    for (const auto& t : argv) {
        if (kDestructiveFlags.count(t) != 0 || short_flag_has(t, 'f') ||
            short_flag_has(t, 'R')) {
            set_reason("unknown command '" + base + "' with destructive flag '" + t +
                       "' (deny by default)");
            return CommandClass::Unknown;
        }
    }
    set_reason("command '" + base + "' is not on the safe allowlist (deny by default)");
    return CommandClass::Unknown;
}

bool command_allowed(const std::vector<std::string>& argv, std::string* reason) {
    std::string why;
    const CommandClass cls = classify_command(argv, &why);
    if (cls == CommandClass::Safe) {
        if (reason) {
            *reason = "allowed: " + why;
        }
        return true;
    }
    if (reason) {
        *reason = (cls == CommandClass::Destructive ? "destructive: " : "refused: ") + why;
    }
    return false;
}

/* =========================================================================
 * Trash
 * ========================================================================= */
std::filesystem::path default_trash() {
    if (const char* xdg = std::getenv("XDG_DATA_HOME"); xdg != nullptr && *xdg != '\0') {
        return std::filesystem::path(xdg) / "Trash";
    }
    if (const char* home = std::getenv("HOME"); home != nullptr && *home != '\0') {
        return std::filesystem::path(home) / ".local" / "share" / "Trash";
    }
    return {};
}

TrashResult safe_remove(const std::filesystem::path& path,
                        const std::filesystem::path& trash_root) {
    TrashResult result;
    result.action = "refused";

    if (path.empty()) {
        result.reason = "empty path";
        return result;
    }
    std::error_code ec;
    const auto status = std::filesystem::symlink_status(path, ec);
    if (ec) {
        /* Typed absence: a missing path is NODATA, not a successful deletion
         * and not an opaque stat error. */
        if (ec == std::errc::no_such_file_or_directory) {
            result.reason = "NODATA: '" + path.string() + "' does not exist";
        } else {
            result.reason = "cannot stat '" + path.string() + "': " + ec.message();
        }
        return result;
    }
    if (!std::filesystem::exists(status)) {
        /* Typed absence: a missing path is not a successful deletion. */
        result.reason = "NODATA: '" + path.string() + "' does not exist";
        return result;
    }
    if (trash_root.empty()) {
        result.reason = "no trash location (XDG_DATA_HOME and HOME are unset)";
        return result;
    }

    const auto source = normalized_absolute(path);
    if (source == source.root_path()) {
        result.reason = "refusing to trash a filesystem root";
        return result;
    }
    if (source.filename().empty() || source.filename() == "." || source.filename() == "..") {
        result.reason = "refusing to trash '" + source.string() + "' (no usable name)";
        return result;
    }
    if (is_mount_root(source)) {
        result.reason = "refusing to trash mount root '" + source.string() + "'";
        return result;
    }
    const auto trash_abs = normalized_absolute(trash_root);
    if (same_or_nested(source, trash_abs) || source == trash_abs) {
        result.reason = "refusing to trash '" + source.string() +
                        "': it contains the trash root";
        return result;
    }

    const auto files_dir = trash_abs / "files";
    const auto info_dir = trash_abs / "info";
    std::filesystem::create_directories(files_dir, ec);
    if (ec) {
        result.reason = "trash unavailable: cannot create '" + files_dir.string() +
                        "': " + ec.message();
        return result;
    }
    std::filesystem::create_directories(info_dir, ec);
    if (ec) {
        result.reason = "trash unavailable: cannot create '" + info_dir.string() +
                        "': " + ec.message();
        return result;
    }

    const std::string entry = unique_entry_name(files_dir, info_dir, source.filename().string());
    const auto trashed = files_dir / entry;
    const auto info = info_dir / (entry + ".trashinfo");

    {
        std::ofstream out(info);
        if (!out) {
            result.reason = "trash unavailable: cannot write '" + info.string() + "'";
            return result;
        }
        out << "[Trash Info]\n"
            << "Path=" << percent_encode(source.string()) << "\n"
            << "DeletionDate=" << iso8601_utc_now() << "\n";
        out.flush();
        if (!out) {
            out.close();
            std::filesystem::remove(info, ec);
            result.reason = "trash unavailable: write failed for '" + info.string() + "'";
            return result;
        }
    }

    std::filesystem::rename(source, trashed, ec);
    if (!ec) {
        result.ok = true;
        result.action = "trashed";
        result.reason = "renamed within the filesystem";
        result.trashed_path = trashed.string();
        result.info_path = info.string();
        return result;
    }
    if (ec.value() != EXDEV) {
        const std::string rename_error = ec.message();
        std::filesystem::remove(info, ec);
        result.reason = "cannot move '" + source.string() + "' into the trash: " + rename_error;
        return result;
    }

    /* Cross device: copy, verify every byte with SHA-256, then remove source. */
    std::string why;
    if (!copy_tree_verified(source, trashed, &why)) {
        std::string cleanup_why;
        remove_tree_quietly(trashed, &cleanup_why);
        std::filesystem::remove(info, ec);
        result.reason = "cross-device copy not verified, refusing: " + why;
        return result;
    }
    std::string remove_why;
    if (!remove_tree_quietly(source, &remove_why)) {
        result.reason = "verified copy is in the trash but the source could not be removed: " +
                        remove_why;
        result.trashed_path = trashed.string();
        result.info_path = info.string();
        return result;
    }
    result.ok = true;
    result.action = "trashed";
    result.reason = "cross-device copy verified by SHA-256, then source removed";
    result.trashed_path = trashed.string();
    result.info_path = info.string();
    return result;
}

/* Trash-only deletion confined to a protected root (a U01 shadow worktree
 * path). There is no unlink fallback: the entry either lands in the XDG trash
 * or the call refuses. The trash itself must live outside the protected root,
 * otherwise the "deleted" file would still be visible to git as an untracked
 * file and the deletion would not be a deletion. */
TrashResult safe_remove_within(const std::filesystem::path& allowed_root,
                               const std::filesystem::path& path,
                               const std::filesystem::path& trash_root) {
    TrashResult result;
    result.action = "refused";
    if (allowed_root.empty()) {
        result.reason = "no containment root configured";
        return result;
    }
    if (path.empty()) {
        result.reason = "empty path";
        return result;
    }
    if (!path_within(allowed_root, path)) {
        result.reason = "OUTSIDE_ROOT: '" + path.string() + "' is not within '" +
                        allowed_root.string() + "'";
        return result;
    }
    const auto root_abs = normalized_absolute(allowed_root);
    const auto path_abs = normalized_absolute(path);
    if (root_abs == path_abs) {
        result.reason = "refusing to trash the containment root itself";
        return result;
    }
    const auto effective_trash = trash_root.empty() ? default_trash() : trash_root;
    if (!effective_trash.empty()) {
        const auto trash_abs = normalized_absolute(effective_trash);
        if (same_or_nested(root_abs, trash_abs)) {
            result.reason = "refusing: trash root '" + trash_abs.string() +
                            "' is inside the protected root '" + root_abs.string() + "'";
            return result;
        }
        if (same_or_nested(trash_abs, root_abs)) {
            result.reason = "refusing: protected root '" + root_abs.string() +
                            "' is inside the trash '" + trash_abs.string() + "'";
            return result;
        }
    }
    return safe_remove(path, effective_trash);
}

bool restore_from_trash(const std::string& info_path, std::string* why) {
    const std::filesystem::path info(info_path);
    TrashInfoFile record;
    std::string local_why;
    if (!read_trashinfo(info, &record, &local_why)) {
        if (why) {
            *why = local_why;
        }
        return false;
    }
    if (info.extension() != ".trashinfo") {
        if (why) {
            *why = "'" + info_path + "' is not a .trashinfo file";
        }
        return false;
    }
    const auto trash_root = info.parent_path().parent_path();
    const auto trashed = trash_root / "files" / info.stem();
    std::error_code ec;
    const auto trashed_status = std::filesystem::symlink_status(trashed, ec);
    if (ec || !std::filesystem::exists(trashed_status)) {
        if (why) {
            *why = "trashed entry missing: '" + trashed.string() + "'";
        }
        return false;
    }
    const std::filesystem::path target(record.path);
    const auto target_status = std::filesystem::symlink_status(target, ec);
    if (!ec && std::filesystem::exists(target_status)) {
        if (why) {
            *why = "destination already exists: '" + target.string() + "'";
        }
        return false;
    }
    const auto parent = target.parent_path();
    if (!parent.empty()) {
        std::filesystem::create_directories(parent, ec);
        if (ec) {
            if (why) {
                *why = "cannot create '" + parent.string() + "': " + ec.message();
            }
            return false;
        }
    }

    std::filesystem::rename(trashed, target, ec);
    if (ec) {
        if (ec.value() != EXDEV) {
            if (why) {
                *why = "cannot restore '" + trashed.string() + "': " + ec.message();
            }
            return false;
        }
        std::string copy_why;
        if (!copy_tree_verified(trashed, target, &copy_why)) {
            if (why) {
                *why = "cross-device restore not verified: " + copy_why;
            }
            return false;
        }
        std::string remove_why;
        if (!remove_tree_quietly(trashed, &remove_why)) {
            if (why) {
                *why = "restored but trash copy not removed: " + remove_why;
            }
            return false;
        }
    }
    std::filesystem::remove(info, ec);
    return true;
}

std::vector<std::string> list_trash(const std::filesystem::path& trash_root) {
    std::vector<std::string> entries;
    std::error_code ec;
    std::filesystem::directory_iterator it(trash_root / "info", ec);
    const std::filesystem::directory_iterator end;
    if (ec) {
        return entries;
    }
    for (; it != end; it.increment(ec)) {
        if (ec) {
            break;
        }
        if (it->path().extension() != ".trashinfo") {
            continue;
        }
        TrashInfoFile record;
        if (read_trashinfo(it->path(), &record, nullptr)) {
            entries.push_back(record.path);
        }
    }
    std::sort(entries.begin(), entries.end());
    return entries;
}

bool path_within(const std::filesystem::path& root, const std::filesystem::path& path) {
    if (root.empty()) {
        return true; /* documented: no root configured means no restriction */
    }
    std::error_code ec;
    auto resolve = [&](const std::filesystem::path& p) {
        const auto abs = normalized_absolute(p);
        const auto weak = std::filesystem::weakly_canonical(abs, ec);
        if (ec) {
            ec.clear();
            return abs;
        }
        return weak;
    };
    const auto resolved_root = resolve(root);
    const auto resolved_path = resolve(path);
    return same_or_nested(resolved_root, resolved_path);
}

std::string sha256_hex(std::string_view bytes) {
    Sha256 hash;
    hash.update(reinterpret_cast<const uint8_t*>(bytes.data()), bytes.size());
    return hash.final_hex();
}

std::size_t empty_trash(std::size_t age_days, const std::filesystem::path& trash_root) {
    if (age_days == 0 || trash_root.empty()) {
        return 0; /* an explicit age is required */
    }
    const auto now = std::chrono::system_clock::now();
    const auto max_age = std::chrono::hours(24) * static_cast<std::int64_t>(age_days);
    std::size_t removed = 0;
    std::error_code ec;
    std::filesystem::directory_iterator it(trash_root / "info", ec);
    const std::filesystem::directory_iterator end;
    if (ec) {
        return 0;
    }
    std::vector<std::filesystem::path> to_remove;
    for (; it != end; it.increment(ec)) {
        if (ec) {
            break;
        }
        if (it->path().extension() != ".trashinfo") {
            continue;
        }
        TrashInfoFile record;
        if (!read_trashinfo(it->path(), &record, nullptr)) {
            continue;
        }
        const auto deleted = parse_iso8601(record.deletion_date);
        if (!deleted.has_value()) {
            continue;
        }
        if (now - *deleted >= max_age) {
            to_remove.push_back(it->path());
        }
    }
    for (const auto& info : to_remove) {
        const auto trashed = trash_root / "files" / info.stem();
        std::string why;
        if (remove_tree_quietly(trashed, &why)) {
            std::filesystem::remove(info, ec);
            ++removed;
        }
    }
    return removed;
}

} // namespace cyber::safefs
