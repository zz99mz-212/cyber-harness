#include "cyber/symbol_resolver.hpp"

#include "cyber/semantic_edge_eval.hpp"
#include "cyber/core.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdio>
#include <map>
#include <string>
#include <string_view>
#include <tuple>
#include <unordered_map>
#include <utility>
#include <vector>

namespace cyber::kg {

namespace {

constexpr char kUnitSep = '\x1f';

std::string encode_identity(std::string_view repo_uid,
                            std::string_view unit_id,
                            std::string_view language,
                            std::string_view usr) {
    std::string out;
    const auto add = [&out](std::string_view part) {
        out += std::to_string(part.size());
        out += ':';
        if (!part.empty()) out.append(part.data(), part.size());
        out += kUnitSep;
    };
    add(repo_uid);
    add(unit_id);
    add(language);
    add(usr);
    return out;
}

bool is_separator(char c) noexcept {
    return c == ':' || c == '.' || c == '/' || c == '#';
}

bool has_separator(std::string_view s) noexcept {
    for (const char c : s) {
        if (is_separator(c)) return true;
    }
    return false;
}

std::string_view simple_name(std::string_view s) noexcept {
    size_t pos = std::string_view::npos;
    for (const char sep : {':', '.', '/', '#'}) {
        const size_t p = s.rfind(sep);
        if (p != std::string_view::npos && (pos == std::string_view::npos || p > pos)) {
            pos = p;
        }
    }
    return pos == std::string_view::npos ? s : s.substr(pos + 1);
}

/* A qualified reference suffix: "lib::bar" resolves the tail of
 * "ns::lib::bar" on a component boundary, but never merely by substring. */
bool qualified_suffix(std::string_view ref_name, std::string_view qname) noexcept {
    if (ref_name.empty() || ref_name.size() >= qname.size()) return false;
    if (!has_separator(ref_name)) return false;
    if (!qname.ends_with(ref_name)) return false;
    const char before = qname[qname.size() - ref_name.size() - 1];
    return is_separator(before);
}

std::vector<std::string> sorted_uids(const std::vector<std::string>& uids) {
    std::vector<std::string> out = uids;
    std::sort(out.begin(), out.end());
    out.erase(std::unique(out.begin(), out.end()), out.end());
    return out;
}

int confidence_rank(Confidence c) noexcept {
    return static_cast<int>(c);
}

bool is_sha256_hex(std::string_view s) noexcept {
    if (s.size() != 64) return false;
    for (const char c : s) {
        const bool digit = c >= '0' && c <= '9';
        const bool lower = c >= 'a' && c <= 'f';
        const bool upper = c >= 'A' && c <= 'F';
        if (!digit && !lower && !upper) return false;
    }
    return true;
}

void encode_field(std::string& out, std::string_view part) {
    out += std::to_string(part.size());
    out += ':';
    if (!part.empty()) out.append(part.data(), part.size());
    out += kUnitSep;
}

/* Canonical encoding of one assertion (no chain state).  Shared by digest(),
 * the chain hash and the serialized log so all three agree by construction. */
void encode_assertion(std::string& out, const SymbolEdgeAssertion& a) {
    encode_field(out, a.from_uid);
    encode_field(out, a.to_uid);
    encode_field(out, a.relation);
    encode_field(out, confidence_name(a.confidence));
    encode_field(out, a.producer);
    encode_field(out, a.evidence_sha256);
    encode_field(out, std::to_string(a.generation));
}

/* One link: H(prev_chain | seq | canonical row).  The sequence number binds a
 * row to its position, so a removed record cannot pass as a shorter chain. */
std::string chain_hash(std::string_view prev_chain, uint64_t seq,
                       const SymbolEdgeAssertion& a) {
    std::string canon;
    encode_field(canon, prev_chain);
    encode_field(canon, std::to_string(seq));
    encode_assertion(canon, a);
    return core::sha256_hex(canon);
}

std::string hex_encode(std::string_view bytes) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(bytes.size() * 2);
    for (const char c : bytes) {
        const auto b = static_cast<unsigned char>(c);
        out.push_back(kHex[b >> 4]);
        out.push_back(kHex[b & 0xF]);
    }
    return out;
}

int hex_digit(char c) noexcept {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

bool hex_decode(std::string_view hex, std::string* out) {
    if (out == nullptr || hex.size() % 2 != 0) return false;
    std::string bytes;
    bytes.reserve(hex.size() / 2);
    for (size_t i = 0; i < hex.size(); i += 2) {
        const int hi = hex_digit(hex[i]);
        const int lo = hex_digit(hex[i + 1]);
        if (hi < 0 || lo < 0) return false;
        bytes.push_back(static_cast<char>((hi << 4) | lo));
    }
    *out = std::move(bytes);
    return true;
}

/* Decode exactly `expected` length-prefixed fields and consume the whole
 * buffer; anything else is a malformed canonical encoding. */
bool decode_fields(std::string_view canon, size_t expected,
                   std::vector<std::string_view>* out) {
    if (out == nullptr) return false;
    std::vector<std::string_view> fields;
    size_t pos = 0;
    while (pos < canon.size()) {
        const size_t colon = canon.find(':', pos);
        if (colon == std::string_view::npos || colon == pos) return false;
        size_t len = 0;
        for (size_t i = pos; i < colon; ++i) {
            if (canon[i] < '0' || canon[i] > '9') return false;
            len = len * 10 + static_cast<size_t>(canon[i] - '0');
            if (len > canon.size()) return false;
        }
        const size_t begin = colon + 1;
        if (begin + len >= canon.size()) return false;
        if (canon[begin + len] != kUnitSep) return false;
        fields.emplace_back(canon.substr(begin, len));
        pos = begin + len + 1;
    }
    if (fields.size() != expected) return false;
    *out = std::move(fields);
    return true;
}

std::string_view chain_status_name(ChainStatus status) noexcept {
    switch (status) {
        case ChainStatus::Ok:     return "OK";
        case ChainStatus::Broken: return "RED:chain-broken";
        case ChainStatus::Gap:    return "NODATA:chain-gap";
    }
    return "NODATA:chain-unknown";
}

using EdgeKey = std::tuple<std::string, std::string, std::string>;

EdgeKey edge_key(const SymbolEdgeAssertion& a) {
    return EdgeKey{a.from_uid, a.to_uid, a.relation};
}

/* ============================ W13 proposal triage ==========================
 *
 * Plan 30 §5.13 / §8.8 L7.4.  A resolver proposal is promoted to an edge only
 * when an independent evidence class names exactly one candidate:
 *
 *   exact-usr               the candidate's semantic USR equals the reference
 *   build-dep-unique-qname  a declared build dependency AND a globally unique
 *                           qualified name (not merely unique inside the dep)
 *
 * Name-only, import-path and ambiguous proposals are never promoted by this
 * queue.  The precision of an admitted class is reported as the Clopper-Pearson
 * exact one-sided 95% lower bound: with k successes in n trials,
 *
 *   lower = BetaInv(alpha; k, n - k + 1),  alpha = 0.05
 *
 * A class is certified only when lower >= 0.99.  With no contradiction that
 * needs n >= 299 trials (0.05^(1/298) < 0.99 <= 0.05^(1/299)), so a small
 * sample is honestly "uncertified", never a claimed 99%.
 */

enum class PromotionEvidence : uint8_t {
    None = 0,
    ExactUsr = 1,
    BuildDepUniqueQname = 2,
    ImportPathUniqueSuffix = 3,
    NameOnly = 4
};

constexpr size_t kPromotionEvidenceCount = 5;
constexpr double kTriageAlpha = 0.05;
constexpr double kTriageTarget = 0.99;

const char* promotion_evidence_name(PromotionEvidence e) noexcept {
    switch (e) {
        case PromotionEvidence::ExactUsr:               return "exact-usr";
        case PromotionEvidence::BuildDepUniqueQname:    return "build-dep-unique-qname";
        case PromotionEvidence::ImportPathUniqueSuffix: return "import-path-unique-suffix";
        case PromotionEvidence::NameOnly:               return "name-only";
        case PromotionEvidence::None:                   break;
    }
    return "none";
}

/* Continued fraction for the incomplete beta function (Lentz). */
double beta_continued_fraction(double a, double b, double x) {
    constexpr int    kMaxIter = 300;
    constexpr double kEps     = 3e-14;
    constexpr double kFpMin   = 1e-300;
    const double qab = a + b;
    const double qap = a + 1.0;
    const double qam = a - 1.0;
    double c = 1.0;
    double d = 1.0 - qab * x / qap;
    if (std::fabs(d) < kFpMin) d = kFpMin;
    d = 1.0 / d;
    double h = d;
    for (int m = 1; m <= kMaxIter; ++m) {
        const int m2 = 2 * m;
        double aa = m * (b - m) * x / ((qam + m2) * (a + m2));
        d = 1.0 + aa * d;
        if (std::fabs(d) < kFpMin) d = kFpMin;
        c = 1.0 + aa / c;
        if (std::fabs(c) < kFpMin) c = kFpMin;
        d = 1.0 / d;
        h *= d * c;
        aa = -(a + m) * (qab + m) * x / ((a + m2) * (qap + m2));
        d = 1.0 + aa * d;
        if (std::fabs(d) < kFpMin) d = kFpMin;
        c = 1.0 + aa / c;
        if (std::fabs(c) < kFpMin) c = kFpMin;
        d = 1.0 / d;
        const double del = d * c;
        h *= del;
        if (std::fabs(del - 1.0) < kEps) break;
    }
    return h;
}

double regularized_incomplete_beta(double a, double b, double x) {
    if (x <= 0.0) return 0.0;
    if (x >= 1.0) return 1.0;
    const double lbeta = std::lgamma(a + b) - std::lgamma(a) - std::lgamma(b);
    const double front = std::exp(lbeta + a * std::log(x) + b * std::log1p(-x));
    if (x < (a + 1.0) / (a + b + 2.0)) {
        return front * beta_continued_fraction(a, b, x) / a;
    }
    return 1.0 - front * beta_continued_fraction(b, a, 1.0 - x) / b;
}

double clopper_pearson_lower(uint64_t successes, uint64_t trials,
                             double alpha = kTriageAlpha) {
    if (trials == 0 || successes == 0) return 0.0;
    if (successes >= trials) {
        if (alpha <= 0.0) return 1.0;
        return std::pow(alpha, 1.0 / static_cast<double>(trials));
    }
    const double a = static_cast<double>(successes);
    const double b = static_cast<double>(trials - successes + 1);
    double lo = 0.0;
    double hi = 1.0;
    for (int i = 0; i < 200; ++i) {
        const double mid = 0.5 * (lo + hi);
        if (regularized_incomplete_beta(a, b, mid) < alpha) {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    return 0.5 * (lo + hi);
}

struct TriageStats {
    uint64_t trials      = 0;
    uint64_t promoted    = 0;
    uint64_t contradicted = 0;
};

class ProposalTriageQueue {
public:
    struct Decision {
        bool              promote   = false;
        PromotionEvidence evidence  = PromotionEvidence::None;
        std::string       label;
        double            cp_lower  = 0.0;
        bool              certified = false;
    };

    /* Only these three classes are ever promotable.  Import-path is the
     * weakest of them, but it is a structural proof (reachable import path AND
     * a unique qualified suffix), so it is measured on its own CP stratum
     * rather than conflated with name-only. */
    static bool promotable(PromotionEvidence ev) noexcept {
        return ev == PromotionEvidence::ExactUsr ||
               ev == PromotionEvidence::BuildDepUniqueQname ||
               ev == PromotionEvidence::ImportPathUniqueSuffix;
    }

    /* One triage decision.  `admissible` is the caller's structural proof for
     * the candidate (exact USR match, or build dep + globally unique qname). */
    Decision decide(PromotionEvidence ev, bool admissible) {
        Decision d;
        d.evidence = ev;
        d.label    = promotion_evidence_name(ev);
        TriageStats& s = stats_[static_cast<size_t>(ev)];
        ++s.trials;
        const double cp_now = clopper_pearson_lower(s.promoted + (admissible && promotable(ev) ? 1 : 0),
                                                    s.trials);
        if (admissible && promotable(ev) && (s.trials < kCertificationTrials ||
                                             cp_now >= kTriageTarget)) {
            ++s.promoted;
            d.promote = true;
        } else if (admissible) {
            /* A name-only / import-path candidate is a contradiction of the
             * precision claim, never a promotion. */
            ++s.contradicted;
            if (ev == PromotionEvidence::NameOnly) ++name_only_promotions_;
        }
        d.cp_lower  = clopper_pearson_lower(s.promoted, s.trials);
        d.certified = d.cp_lower >= kTriageTarget;
        return d;
    }

    /* Measured precision state of one class for a receipt. */
    std::string receipt(PromotionEvidence ev) const {
        const TriageStats& s = stats_[static_cast<size_t>(ev)];
        const double cp = clopper_pearson_lower(s.promoted, s.trials);
        char buf[96];
        std::snprintf(buf, sizeof buf, "n=%llu;k=%llu;cp95=%.4f;%s",
                      static_cast<unsigned long long>(s.trials),
                      static_cast<unsigned long long>(s.promoted), cp,
                      cp >= kTriageTarget ? "certified" : "uncertified");
        return buf;
    }

    uint64_t name_only_promotions() const noexcept { return name_only_promotions_; }

private:
    /* 0.05^(1/298) < 0.99, so 299 all-successful trials are the first sample
     * whose Clopper-Pearson lower bound reaches the 0.99 target. */
    static constexpr uint64_t kCertificationTrials = 299;
    std::array<TriageStats, kPromotionEvidenceCount> stats_{};
    uint64_t name_only_promotions_ = 0;
};

/* ---------------------------------------------------------------------------
 * W13 / DSC-06 promotion precision audit.
 *
 * The triage queue is a producer: it stamps a basis label and a running
 * Clopper-Pearson bound on every promoted edge.  The audit is the independent
 * judge: it takes the promoted edges, a ground-truth verdict per edge (supplied
 * by a verifier, never by the triage itself - producer != judge) and computes
 * the 95% one-sided Clopper-Pearson lower bound of precision over a
 * deterministic stratified sample.  A drain batch may only proceed when that
 * lower bound reaches 0.99; otherwise it is refused with the typed verdict
 * RED:promotion-precision-below-0.99.
 * ------------------------------------------------------------------------- */

constexpr uint64_t kDefaultAuditSample = 200;
constexpr char kAuditFieldSep = '\x1f';

/* Deterministic, order-independent ranking key for the sample.  No RNG state
 * and no clock: the same promotion always ranks the same way. */
std::string audit_rank_key(std::string_view basis, std::string_view from_uid,
                           std::string_view to_uid) {
    std::string key;
    key.reserve(basis.size() + from_uid.size() + to_uid.size() + 2);
    key.append(basis);
    key.push_back(kAuditFieldSep);
    key.append(from_uid);
    key.push_back(kAuditFieldSep);
    key.append(to_uid);
    return core::sha256_hex(key);
}

std::string audit_receipt_row(uint64_t sampled, uint64_t promoted, double cp,
                              const std::string& verdict, const std::string& sha) {
    char buf[256];
    std::snprintf(buf, sizeof buf,
                  "sampled=%llu;promoted=%llu;cp95_lower=%.6f;verdict=%s;sha256=%s",
                  static_cast<unsigned long long>(sampled),
                  static_cast<unsigned long long>(promoted), cp, verdict.c_str(),
                  sha.c_str());
    return buf;
}

std::string triage_suffix(const ProposalTriageQueue::Decision& d) {
    /* The sample size grows while references are processed, so the running CP
     * value is order-dependent.  Emit a placeholder and fill in the final,
     * order-independent per-class bound after the pass (see resolve()). */
    return ";triage=" + d.label + ";cp95=PENDING";
}

} // namespace

/* Path-free SEMANTIC identity (Plan 20 §2.2).  It is used for resolution and
 * evidence, never as the workspace ledger's row key: two declarations with the
 * same USR in different files share it.  The ledger keys rows by the versioned
 * locator-bearing identity in workspace_index.cpp (symbol_identity_v2), whose
 * "sym2_" prefix keeps the two visibly distinct. */
std::string make_symbol_uid(std::string_view repo_uid,
                            std::string_view unit_id,
                            std::string_view language,
                            std::string_view usr) {
    const std::string identity = encode_identity(repo_uid, unit_id, language, usr);
    return "sym_" + core::sha256_hex(identity);
}

std::string_view symbol_kind_name(SymbolKind kind) noexcept {
    switch (kind) {
        case SymbolKind::Function: return "function";
        case SymbolKind::Method:   return "method";
        case SymbolKind::Type:     return "type";
        case SymbolKind::Field:    return "field";
        case SymbolKind::Module:   return "module";
        case SymbolKind::Macro:    return "macro";
        case SymbolKind::Unknown:  return "unknown";
    }
    return "unknown";
}

std::string_view confidence_name(Confidence confidence) noexcept {
    switch (confidence) {
        case Confidence::Exact:  return "EXACT";
        case Confidence::High:   return "HIGH";
        case Confidence::Medium: return "MEDIUM";
        case Confidence::Low:    return "LOW";
        case Confidence::NoData: return "NODATA";
    }
    return "NODATA";
}

bool EvidenceLedger::has_required_evidence(const SymbolEdgeAssertion& assertion) noexcept {
    return !assertion.producer.empty() && is_sha256_hex(assertion.evidence_sha256);
}

LedgerAppend EvidenceLedger::append(SymbolEdgeAssertion assertion) {
    if (assertion.producer.empty()) return LedgerAppend::RejectedEmptyProducer;
    if (assertion.evidence_sha256.empty()) return LedgerAppend::RejectedMissingEvidence;
    if (!has_required_evidence(assertion)) return LedgerAppend::RejectedInvalidEvidence;
    const uint64_t seq = seq_.empty() ? 0 : seq_.back() + 1;
    const std::string prev = chain_.empty() ? std::string{} : chain_.back();
    rows_.push_back(std::move(assertion));
    chain_.push_back(chain_hash(prev, seq, rows_.back()));
    seq_.push_back(seq);
    if (declared_count_ < rows_.size()) declared_count_ = rows_.size();
    return LedgerAppend::Appended;
}

std::vector<SymbolEdgeAssertion> EvidenceLedger::current() const {
    std::map<EdgeKey, size_t> best;
    for (size_t i = 0; i < rows_.size(); ++i) {
        const EdgeKey key = edge_key(rows_[i]);
        const auto it = best.find(key);
        /* A later generation wins; equal generations keep the later append. */
        if (it == best.end() || rows_[i].generation >= rows_[it->second].generation) {
            best[key] = i;
        }
    }
    std::vector<SymbolEdgeAssertion> out;
    out.reserve(best.size());
    for (const auto& entry : best) out.push_back(rows_[entry.second]);
    return out;
}

bool EvidenceLedger::superseded(size_t index) const {
    if (index >= rows_.size()) return false;
    const EdgeKey key = edge_key(rows_[index]);
    for (size_t i = 0; i < rows_.size(); ++i) {
        if (i == index) continue;
        if (edge_key(rows_[i]) == key && rows_[i].generation > rows_[index].generation) {
            return true;
        }
    }
    return false;
}

std::string EvidenceLedger::digest() const {
    std::string canonical;
    for (const auto& a : rows_) encode_assertion(canonical, a);
    return core::sha256_hex(canonical);
}

std::string EvidenceLedger::chain_sha256(std::size_t index) const {
    return index < chain_.size() ? chain_[index] : std::string{};
}

std::string EvidenceLedger::serialize_chain() const {
    std::string out = "EVL1 " + std::to_string(rows_.size()) + "\n";
    for (std::size_t i = 0; i < rows_.size(); ++i) {
        std::string canon;
        encode_assertion(canon, rows_[i]);
        out += std::to_string(seq_[i]);
        out.push_back(' ');
        out += chain_[i];
        out.push_back(' ');
        out += hex_encode(canon);
        out.push_back('\n');
    }
    return out;
}

bool EvidenceLedger::load_chain(std::string_view log, EvidenceLedger* out, std::string* err) {
    const auto fail = [err](std::string_view why) {
        if (err) *err = "NODATA:" + std::string(why);
        return false;
    };
    if (out == nullptr) return fail("null-out");

    const std::size_t header_end = log.find('\n');
    if (header_end == std::string_view::npos) return fail("chain-header-missing");
    const std::string_view header = log.substr(0, header_end);
    if (header.rfind("EVL1 ", 0) != 0) return fail("chain-header-invalid");
    std::string_view count_text = header.substr(5);
    if (count_text.empty()) return fail("chain-header-invalid");
    std::size_t declared = 0;
    for (const char c : count_text) {
        if (c < '0' || c > '9') return fail("chain-header-invalid");
        declared = declared * 10 + static_cast<std::size_t>(c - '0');
        if (declared > 100000000) return fail("chain-header-invalid");
    }

    EvidenceLedger loaded;
    std::string_view rest = log.substr(header_end + 1);
    while (!rest.empty()) {
        const std::size_t eol = rest.find('\n');
        if (eol == std::string_view::npos) return fail("chain-line-unterminated");
        const std::string_view line = rest.substr(0, eol);
        rest.remove_prefix(eol + 1);

        const std::size_t sp1 = line.find(' ');
        const std::size_t sp2 = sp1 == std::string_view::npos
                                    ? std::string_view::npos
                                    : line.find(' ', sp1 + 1);
        if (sp1 == std::string_view::npos || sp2 == std::string_view::npos) {
            return fail("chain-line-invalid");
        }
        std::string_view seq_text = line.substr(0, sp1);
        const std::string_view chain_text = line.substr(sp1 + 1, sp2 - sp1 - 1);
        const std::string_view row_text = line.substr(sp2 + 1);
        if (seq_text.empty()) return fail("chain-line-invalid");
        uint64_t seq = 0;
        for (const char c : seq_text) {
            if (c < '0' || c > '9') return fail("chain-line-invalid");
            seq = seq * 10 + static_cast<uint64_t>(c - '0');
        }
        if (chain_text.size() != 64 || !is_sha256_hex(chain_text)) {
            return fail("chain-line-invalid");
        }

        std::string canon;
        if (!hex_decode(row_text, &canon)) return fail("chain-row-invalid");
        std::vector<std::string_view> f;
        if (!decode_fields(canon, 7, &f)) return fail("chain-row-invalid");

        SymbolEdgeAssertion a;
        a.from_uid        = std::string(f[0]);
        a.to_uid          = std::string(f[1]);
        a.relation        = std::string(f[2]);
        a.producer        = std::string(f[4]);
        a.evidence_sha256 = std::string(f[5]);
        a.confidence      = Confidence::NoData;
        bool conf_ok = false;
        for (const Confidence c : {Confidence::Exact, Confidence::High, Confidence::Medium,
                                   Confidence::Low, Confidence::NoData}) {
            if (f[3] == confidence_name(c)) {
                a.confidence = c;
                conf_ok = true;
                break;
            }
        }
        if (!conf_ok) return fail("chain-row-invalid");
        if (f[6].empty()) return fail("chain-row-invalid");
        uint64_t generation = 0;
        for (const char c : f[6]) {
            if (c < '0' || c > '9') return fail("chain-row-invalid");
            generation = generation * 10 + static_cast<uint64_t>(c - '0');
        }
        a.generation = generation;

        loaded.rows_.push_back(std::move(a));
        loaded.chain_.emplace_back(chain_text);
        loaded.seq_.push_back(seq);
    }

    if (loaded.rows_.size() > declared) return fail("chain-count-exceeded");
    loaded.declared_count_ = declared;
    *out = std::move(loaded);
    return true;
}

EvidenceChainReport EvidenceLedger::verify_chain() const {
    EvidenceChainReport report;
    const std::size_t total = std::max(declared_count_, rows_.size());
    std::string prev;
    for (std::size_t i = 0; i < total; ++i) {
        if (i >= rows_.size()) {
            report.status = ChainStatus::Gap;
            report.index  = i;
            report.detail = std::string(chain_status_name(report.status)) + ":" +
                            std::to_string(i);
            return report;
        }
        if (seq_[i] != i) {
            /* A sequence jump means a record was removed: the gap is reported
             * at the position it should occupy, never silently skipped. */
            report.status = ChainStatus::Gap;
            report.index  = i;
            report.detail = std::string(chain_status_name(report.status)) + ":" +
                            std::to_string(i);
            return report;
        }
        if (i >= chain_.size()) {
            report.status = ChainStatus::Gap;
            report.index  = i;
            report.detail = std::string(chain_status_name(report.status)) + ":" +
                            std::to_string(i);
            return report;
        }
        const std::string expected = chain_hash(prev, seq_[i], rows_[i]);
        if (chain_[i] != expected) {
            report.status = ChainStatus::Broken;
            report.index  = i;
            report.detail = std::string(chain_status_name(report.status)) + ":" +
                            std::to_string(i);
            return report;
        }
        prev = chain_[i];
    }
    return report;
}

void CrossRepoResolver::add_decl(SymbolDecl decl) {
    decls_.push_back(std::move(decl));
}

void CrossRepoResolver::add_ref(SymbolRef ref) {
    refs_.push_back(std::move(ref));
}

void CrossRepoResolver::add_build_edge(std::string_view from_repo,
                                       std::string_view to_repo,
                                       std::string_view evidence) {
    build_edges_.push_back(BuildEdge{std::string(from_repo),
                                     std::string(to_repo),
                                     std::string(evidence)});
}

ResolutionResult CrossRepoResolver::resolve() {
    ResolutionResult result;
    ProposalTriageQueue triage;

    std::unordered_map<std::string, size_t> uid_to_decl;
    uid_to_decl.reserve(decls_.size());
    for (size_t i = 0; i < decls_.size(); ++i) {
        uid_to_decl.emplace(decls_[i].symbol_uid, i);
    }

    /* Candidate indexes, built once per resolve() so a reference never
     * rescans every declaration.  Every bucket keeps decls_ order, which is
     * exactly the order the former linear scans produced, so the candidate
     * vectors are bit-identical to the scan-based ones. */
    std::unordered_map<std::string, std::vector<size_t>> by_usr;
    std::unordered_map<std::string, std::vector<size_t>> by_qname;
    std::unordered_map<std::string, std::vector<size_t>> by_simple;
    for (size_t i = 0; i < decls_.size(); ++i) {
        const SymbolDecl& d = decls_[i];
        if (!d.usr.empty()) by_usr[d.usr].push_back(i);
        if (!d.qname.empty()) {
            by_qname[d.qname].push_back(i);
            by_simple[std::string(simple_name(d.qname))].push_back(i);
        }
    }

    /* Dependency adjacency is kept sorted so every derived decision is
     * independent of insertion order.  It is built on first use: a reference
     * whose origin declaration is absent (the common case for include/import
     * rows) never consults it, and building it per reference group was pure
     * overhead. */
    std::map<std::string, std::vector<std::string>> dep_adj;
    bool dep_adj_ready = false;
    const auto ensure_dep_adj = [&]() {
        if (dep_adj_ready) return;
        dep_adj_ready = true;
        for (const auto& edge : build_edges_) {
            dep_adj[edge.from_repo].push_back(edge.to_repo);
        }
        for (auto& entry : dep_adj) {
            auto& targets = entry.second;
            std::sort(targets.begin(), targets.end());
            targets.erase(std::unique(targets.begin(), targets.end()), targets.end());
        }
    };

    const auto reachable_from = [&dep_adj](const std::string& from) {
        std::map<std::string, int> dist;
        if (from.empty()) return dist;
        dist.emplace(from, 0);
        std::vector<std::string> frontier{from};
        int depth = 0;
        while (!frontier.empty()) {
            ++depth;
            std::vector<std::string> next;
            for (const auto& current : frontier) {
                const auto it = dep_adj.find(current);
                if (it == dep_adj.end()) continue;
                for (const auto& target : it->second) {
                    if (dist.emplace(target, depth).second) {
                        next.push_back(target);
                    }
                }
            }
            frontier.swap(next);
        }
        return dist;
    };

    /* Best (lexicographically smallest) evidence per repo pair, folded once
     * instead of rescanning every build edge on each lookup. */
    std::map<std::pair<std::string, std::string>, std::string> build_best;
    bool build_best_ready = false;
    const auto ensure_build_best = [&]() {
        if (build_best_ready) return;
        build_best_ready = true;
        for (const auto& e : build_edges_) {
            std::string& best = build_best[{e.from_repo, e.to_repo}];
            if (best.empty() || e.evidence < best) best = e.evidence;
        }
    };
    const auto build_evidence = [&](const std::string& from_repo,
                                    const std::string& to_repo) {
        ensure_build_best();
        const auto it = build_best.find({from_repo, to_repo});
        return it == build_best.end() ? std::string{} : it->second;
    };

    /* Reachability is a function of the origin repository only, so one BFS per
     * repository replaces one per reference. */
    std::unordered_map<std::string, std::map<std::string, int>> reach_cache;

    for (const auto& ref : refs_) {
        const SymbolDecl* from = nullptr;
        const auto from_it = uid_to_decl.find(ref.from_uid);
        if (from_it != uid_to_decl.end()) from = &decls_[from_it->second];

        const std::string from_repo = from ? from->repo_uid : std::string{};
        const std::string from_unit = from ? from->unit_id : std::string{};

        static const std::map<std::string, int> kEmptyReach;
        const std::map<std::string, int>* reach = &kEmptyReach;
        std::vector<std::string> direct;
        if (from) {
            ensure_dep_adj();
            auto rit = reach_cache.find(from_repo);
            if (rit == reach_cache.end()) {
                rit = reach_cache.emplace(from_repo, reachable_from(from_repo)).first;
            }
            reach = &rit->second;
            const auto it = dep_adj.find(from_repo);
            if (it != dep_adj.end()) direct = it->second;
        }
        const auto in_direct = [&direct](const std::string& repo) {
            return std::find(direct.begin(), direct.end(), repo) != direct.end();
        };
        const auto in_reach = [reach](const std::string& repo) {
            return reach->find(repo) != reach->end();
        };

        std::vector<size_t> usr_c;
        std::vector<size_t> qname_c;
        std::vector<size_t> name_c;
        std::string_view ref_simple;
        if (!ref.name.empty()) {
            ref_simple = simple_name(ref.name);
            const auto u = by_usr.find(ref.name);
            if (u != by_usr.end()) usr_c = u->second;
            const auto q = by_qname.find(ref.name);
            if (q != by_qname.end()) qname_c = q->second;
            const auto n = by_simple.find(std::string(ref_simple));
            if (n != by_simple.end()) name_c = n->second;
        }

        const auto uids_of = [this](const std::vector<size_t>& idxs) {
            std::vector<std::string> uids;
            uids.reserve(idxs.size());
            for (const size_t i : idxs) uids.push_back(decls_[i].symbol_uid);
            return sorted_uids(uids);
        };

        const auto emit_proposal = [&](const std::vector<size_t>& idxs, Confidence conf) {
            Proposal p;
            p.ref = ref;
            p.candidate_uids = uids_of(idxs);
            p.max_confidence = conf;
            result.proposals.push_back(std::move(p));
            ++result.unresolved;
        };

        const auto emit_edge = [&](const SymbolDecl& to, Confidence conf,
                                   std::string evidence) {
            ResolvedEdge e;
            e.from_uid = ref.from_uid;
            e.to_uid = to.symbol_uid;
            e.relation = "references";
            e.confidence = conf;
            e.evidence = std::move(evidence);
            result.edges.push_back(std::move(e));
        };

        /* ---- EXACT: semantic identity (usr) ------------------------------ */
        if (!usr_c.empty()) {
            std::vector<size_t> chosen;
            if (from) {
                for (const size_t i : usr_c) {
                    if (decls_[i].repo_uid == from_repo && decls_[i].unit_id == from_unit) {
                        chosen.push_back(i);
                    }
                }
                if (chosen.empty()) {
                    std::vector<size_t> reachable;
                    for (const size_t i : usr_c) {
                        if (decls_[i].repo_uid != from_repo &&
                            in_reach(decls_[i].repo_uid)) {
                            reachable.push_back(i);
                        }
                    }
                    if (reachable.size() == 1) {
                        chosen = reachable;
                    } else if (!reachable.empty()) {
                        emit_proposal(reachable, Confidence::NoData);
                        continue;
                    }
                }
            } else if (usr_c.size() == 1) {
                chosen = usr_c;
            }

            if (chosen.size() == 1) {
                const SymbolDecl& to = decls_[chosen.front()];
                const auto tri =
                    triage.decide(PromotionEvidence::ExactUsr, true);
                emit_edge(to, Confidence::Exact,
                          "usr:" + to.usr + "@" + to.repo_uid + "/" + to.unit_id +
                              triage_suffix(tri));
                continue;
            }
            if (chosen.size() > 1) {
                emit_proposal(chosen, Confidence::NoData);
                continue;
            }
            /* A usr exists but is not admissible from this site: never merge. */
            emit_proposal(usr_c, Confidence::NoData);
            continue;
        }

        /* ---- HIGH: declared dependency + globally unique qname ----------- */
        if (from && !direct.empty() && !qname_c.empty()) {
            std::vector<size_t> dep;
            for (const size_t i : qname_c) {
                if (in_direct(decls_[i].repo_uid)) dep.push_back(i);
            }
            /* "unique qname" is global: a second repository declaring the same
             * qualified name (main(), init(), parse()) means the name alone
             * cannot identify the target, even inside a declared dependency. */
            if (dep.size() == 1 && qname_c.size() == 1) {
                const SymbolDecl& to = decls_[dep.front()];
                const auto tri =
                    triage.decide(PromotionEvidence::BuildDepUniqueQname, true);
                emit_edge(to, Confidence::High,
                          "build:" + from_repo + "->" + to.repo_uid + ";" +
                              build_evidence(from_repo, to.repo_uid) +
                              ";qname:" + to.qname + triage_suffix(tri));
                continue;
            }
            if (!dep.empty()) {
                /* Not an instance of the admitted class: the qname is not
                 * globally unique, so a name-only policy is what would have
                 * promoted it.  Record it there - counting it against the
                 * build-dep class would conflate the naive signal with the
                 * strict one and understate the strict class's precision. */
                if (dep.size() == 1) {
                    (void)triage.decide(PromotionEvidence::NameOnly, true);
                }
                emit_proposal(dep.size() > 1 ? dep : qname_c, Confidence::NoData);
                continue;
            }
        }

        /* ---- MEDIUM: import path reachable + unique name ---------------- */
        if (from && !reach->empty()) {
            std::vector<size_t> imported;
            /* qualified_suffix(ref, qname) implies the two share a simple
             * name, so the simple-name bucket is the complete candidate set. */
            const auto nb = by_simple.find(std::string(ref_simple));
            if (nb != by_simple.end()) {
                for (const size_t i : nb->second) {
                    if (qualified_suffix(ref.name, decls_[i].qname) &&
                        in_reach(decls_[i].repo_uid)) {
                        imported.push_back(i);
                    }
                }
            }
            if (imported.size() == 1) {
                const SymbolDecl& to = decls_[imported.front()];
                /* The structural proof is unchanged (reachable import path +
                 * unique qualified suffix); the triage call only attaches the
                 * per-class CP receipt so this class is auditable too. */
                const auto tri = triage.decide(
                    PromotionEvidence::ImportPathUniqueSuffix, true);
                emit_edge(to, Confidence::Medium,
                          "import:" + from_repo + "->" + to.repo_uid +
                              ";name:" + ref.name + triage_suffix(tri));
                continue;
            }
            if (imported.size() > 1) {
                emit_proposal(imported, Confidence::NoData);
                continue;
            }
        }

        /* ---- LOW: unique name inside a declared dependency -------------- */
        if (from && !direct.empty() && !name_c.empty()) {
            std::vector<size_t> dep;
            for (const size_t i : name_c) {
                if (in_direct(decls_[i].repo_uid)) dep.push_back(i);
            }
            if (dep.size() == 1) {
                /* A unique name inside a dependency is the strongest
                 * name-only signal there is, and it is still refused: the
                 * triage records the contradiction so the receipt shows what
                 * a name-only policy would have promoted (and got wrong). */
                (void)triage.decide(PromotionEvidence::NameOnly, true);
                emit_proposal(dep, Confidence::Low);
                continue;
            }
            if (dep.size() > 1) {
                emit_proposal(dep, Confidence::NoData);
                continue;
            }
        }

        /* ---- NODATA: name-only or ambiguous; never an edge -------------- */
        std::vector<size_t> any = usr_c;
        any.insert(any.end(), qname_c.begin(), qname_c.end());
        any.insert(any.end(), name_c.begin(), name_c.end());
        if (!ref.name.empty()) {
            const auto nb = by_simple.find(std::string(ref_simple));
            if (nb != by_simple.end()) {
                for (const size_t i : nb->second) {
                    if (qualified_suffix(ref.name, decls_[i].qname)) any.push_back(i);
                }
            }
        }

        if (!any.empty()) {
            std::sort(any.begin(), any.end());
            any.erase(std::unique(any.begin(), any.end()), any.end());
            emit_proposal(any, Confidence::NoData);
        } else {
            ++result.unresolved;
        }
    }

    /* Fill the order-independent Clopper-Pearson bound into every triage
     * annotation.  Per-class counts are final only after every reference, so
     * emitting the running value inline would make the result depend on
     * insertion order. */
    for (ResolvedEdge& e : result.edges) {
        const std::size_t tp = e.evidence.rfind(";triage=");
        if (tp == std::string::npos) continue;
        const std::size_t lp = tp + 8;
        const std::size_t cp = e.evidence.find(";cp95=", lp);
        if (cp == std::string::npos) continue;
        const std::string label = e.evidence.substr(lp, cp - lp);
        for (std::size_t i = 0; i < kPromotionEvidenceCount; ++i) {
            const auto ev = static_cast<PromotionEvidence>(i);
            if (label != promotion_evidence_name(ev)) continue;
            e.evidence = e.evidence.substr(0, cp) + ";cp95=" + triage.receipt(ev);
            break;
        }
    }

    /* Deterministic output.  Edges keep the strongest confidence for a
     * (from, to, relation) triple. */
    std::sort(result.edges.begin(), result.edges.end(),
              [](const ResolvedEdge& a, const ResolvedEdge& b) {
                  if (a.from_uid != b.from_uid) return a.from_uid < b.from_uid;
                  if (a.to_uid != b.to_uid) return a.to_uid < b.to_uid;
                  if (a.relation != b.relation) return a.relation < b.relation;
                  return confidence_rank(a.confidence) < confidence_rank(b.confidence);
              });
    result.edges.erase(
        std::unique(result.edges.begin(), result.edges.end(),
                    [](const ResolvedEdge& a, const ResolvedEdge& b) {
                        return a.from_uid == b.from_uid && a.to_uid == b.to_uid &&
                               a.relation == b.relation;
                    }),
        result.edges.end());

    std::sort(result.proposals.begin(), result.proposals.end(),
              [](const Proposal& a, const Proposal& b) {
                  if (a.ref.from_uid != b.ref.from_uid) return a.ref.from_uid < b.ref.from_uid;
                  if (a.ref.name != b.ref.name) return a.ref.name < b.ref.name;
                  if (a.ref.file != b.ref.file) return a.ref.file < b.ref.file;
                  if (a.ref.line != b.ref.line) return a.ref.line < b.ref.line;
                  if (a.max_confidence != b.max_confidence) {
                      return confidence_rank(a.max_confidence) <
                             confidence_rank(b.max_confidence);
                  }
                  return a.candidate_uids < b.candidate_uids;
              });

    return result;
}

/* Plan 26 §6 / REQ-A26-12: resolved edges -> semantic candidates through the
 * honesty adapter.  Proposals are deliberately not converted: a LOW/NODATA
 * name-only match stays unresolved, never a candidate edge. */
std::vector<SemanticCandidate> semantic_candidates_from_resolution(
    const ResolutionResult& result) {
    std::vector<SemanticCandidate> out;
    out.reserve(result.edges.size());
    for (const ResolvedEdge& edge : result.edges) {
        out.push_back(semantic_candidate_from_resolved(edge));
    }
    return out;
}

/* W13 / DSC-06 promotion precision audit (declared in
 * include/cyber/symbol_resolver.hpp).
 *
 * Inputs are parallel vectors, one entry per promoted edge:
 *   from_uids/to_uids  the promoted edge identity (locator-free uids)
 *   bases              the triage basis label ("exact-usr", "build-dep-unique-
 *                      qname", "import-path-unique-suffix", ...)
 *   correct            the verifier's ground-truth verdict for that promotion
 * sample_limit is the maximum number of edges audited (0 means the 200
 * default); sampling is stratified by basis and deterministic (see
 * audit_rank_key).  The returned verdict is duplicated into *receipt_row as
 * one receipt row: sampled;promoted;cp95_lower;verdict;sha256.
 *
 * Note: with n all-correct samples the CP95 lower bound is 0.05^(1/n), so a
 * 200-edge sample (0.9852) can never certify 0.99.  The 200 default is a
 * floor, not a certification size: 299 all-correct edges are the minimum. */
std::string audit_promotion_precision(const std::vector<std::string>& from_uids,
                                     const std::vector<std::string>& to_uids,
                                     const std::vector<std::string>& bases,
                                     const std::vector<bool>& correct,
                                     uint64_t sample_limit,
                                     std::string* receipt_row) {
    const std::size_t total = from_uids.size();
    if (to_uids.size() != total || bases.size() != total || correct.size() != total) {
        const std::string verdict = "NODATA:audit-input-mismatch";
        const std::string sha     = core::sha256_hex(verdict);
        if (receipt_row) *receipt_row = audit_receipt_row(0, 0, 0.0, verdict, sha);
        return verdict;
    }

    const uint64_t limit = sample_limit == 0 ? kDefaultAuditSample : sample_limit;

    /* Stratify by basis.  std::map keeps the strata in a fixed order so the
     * allocation never depends on the caller's input order. */
    std::map<std::string, std::vector<std::size_t>> strata;
    for (std::size_t i = 0; i < total; ++i) strata[bases[i]].push_back(i);

    std::vector<std::size_t> chosen;
    if (total <= limit) {
        for (std::size_t i = 0; i < total; ++i) chosen.push_back(i);
    } else {
        std::vector<std::string> names;
        names.reserve(strata.size());
        for (const auto& entry : strata) names.push_back(entry.first);

        /* Allocation: at least one row per basis when the budget allows it
         * (a basis with no sample has no measured precision), then the
         * remainder by largest deficit to the proportional quota. */
        std::map<std::string, std::size_t> alloc;
        std::size_t assigned = 0;
        if (names.size() <= limit) {
            for (const auto& name : names) {
                alloc[name] = 1;
                ++assigned;
            }
        } else {
            std::sort(names.begin(), names.end(),
                      [&strata](const std::string& a, const std::string& b) {
                          if (strata[a].size() != strata[b].size()) {
                              return strata[a].size() > strata[b].size();
                          }
                          return a < b;
                      });
            for (std::size_t i = 0; i < limit; ++i) {
                alloc[names[i]] = 1;
                ++assigned;
            }
        }
        while (assigned < limit) {
            std::string best;
            double best_deficit = 0.0;
            bool found = false;
            for (const auto& name : names) {
                const std::size_t m = strata[name].size();
                if (alloc[name] >= m) continue;
                const double quota =
                    static_cast<double>(limit) * static_cast<double>(m) /
                    static_cast<double>(total);
                const double deficit = quota - static_cast<double>(alloc[name]);
                if (!found || deficit > best_deficit ||
                    (deficit == best_deficit && name < best)) {
                    best = name;
                    best_deficit = deficit;
                    found = true;
                }
            }
            if (!found) break;
            ++alloc[best];
            ++assigned;
        }

        /* Within a stratum, take the rows with the smallest deterministic
         * rank key. */
        for (const auto& name : names) {
            std::vector<std::pair<std::string, std::size_t>> ranked;
            ranked.reserve(strata[name].size());
            for (const std::size_t i : strata[name]) {
                ranked.emplace_back(audit_rank_key(name, from_uids[i], to_uids[i]), i);
            }
            std::sort(ranked.begin(), ranked.end(),
                      [&](const auto& a, const auto& b) {
                          if (a.first != b.first) return a.first < b.first;
                          if (from_uids[a.second] != from_uids[b.second]) {
                              return from_uids[a.second] < from_uids[b.second];
                          }
                          if (to_uids[a.second] != to_uids[b.second]) {
                              return to_uids[a.second] < to_uids[b.second];
                          }
                          return a.second < b.second;
                      });
            for (std::size_t j = 0; j < alloc[name]; ++j) {
                chosen.push_back(ranked[j].second);
            }
        }
    }

    uint64_t promoted = 0;
    for (const std::size_t i : chosen) {
        if (correct[i]) ++promoted;
    }
    const uint64_t sampled = static_cast<uint64_t>(chosen.size());
    const double cp = sampled == 0
                          ? 0.0
                          : clopper_pearson_lower(promoted, sampled);
    const std::string verdict =
        sampled == 0
            ? std::string("NODATA:no-promotions-sampled")
            : (cp >= kTriageTarget ? std::string("PASS:promotion-precision-certified")
                                   : std::string("RED:promotion-precision-below-0.99"));

    /* Canonical receipt content: the sampled rows in a fixed order plus the
     * measured summary, hashed with SHA-256. */
    std::vector<std::size_t> rows = chosen;
    std::sort(rows.begin(), rows.end(),
              [&](std::size_t a, std::size_t b) {
                  if (bases[a] != bases[b]) return bases[a] < bases[b];
                  if (from_uids[a] != from_uids[b]) return from_uids[a] < from_uids[b];
                  if (to_uids[a] != to_uids[b]) return to_uids[a] < to_uids[b];
                  return a < b;
              });
    std::string canon;
    canon.reserve(64 + rows.size() * 96);
    canon += "W13-AUDIT-1\n";
    {
        char head[224];
        std::snprintf(head, sizeof head, "sampled=%llu;promoted=%llu;cp95_lower=%.6f;verdict=%s\n",
                      static_cast<unsigned long long>(sampled),
                      static_cast<unsigned long long>(promoted), cp, verdict.c_str());
        canon += head;
    }
    for (const std::size_t i : rows) {
        canon += bases[i];
        canon += '\t';
        canon += from_uids[i];
        canon += '\t';
        canon += to_uids[i];
        canon += correct[i] ? "\t1\n" : "\t0\n";
    }
    const std::string sha = core::sha256_hex(canon);

    if (receipt_row) *receipt_row = audit_receipt_row(sampled, promoted, cp, verdict, sha);
    return verdict;
}

PromotionBatchPrecheck promotion_batch_precheck(
    const std::vector<std::string>& from_uids,
    const std::vector<std::string>& to_uids,
    const std::vector<std::string>& bases,
    const std::vector<bool>& correct,
    uint64_t sample_limit) {
    PromotionBatchPrecheck out;
    out.verdict = audit_promotion_precision(from_uids, to_uids, bases, correct,
                                            sample_limit, &out.receipt_row);

    const auto field = [&out](const char* key) -> std::string {
        const std::string pat = std::string(key) + "=";
        const std::size_t p = out.receipt_row.find(pat);
        if (p == std::string::npos) return {};
        const std::size_t b = p + pat.size();
        const std::size_t e = out.receipt_row.find(';', b);
        return out.receipt_row.substr(
            b, e == std::string::npos ? std::string::npos : e - b);
    };
    const std::string sampled  = field("sampled");
    const std::string promoted = field("promoted");
    const std::string cp       = field("cp95_lower");
    if (!sampled.empty())  out.sampled    = std::stoull(sampled);
    if (!promoted.empty()) out.promoted   = std::stoull(promoted);
    if (!cp.empty())       out.cp95_lower = std::stod(cp);

    /* A PASS is only trusted with the measured bound in hand.  NODATA (no
     * sample) and RED are refusals: a promotion without a precision receipt is
     * never silently trusted. */
    out.allowed = out.verdict.rfind("PASS:", 0) == 0 && out.cp95_lower >= kTriageTarget;
    if (!out.allowed && out.verdict.rfind("PASS:", 0) == 0) {
        out.verdict = "RED:promotion-precision-below-0.99";
    }
    return out;
}

/* Rolling-window precheck (declared in include/cyber/symbol_resolver.hpp).
 *
 * The window is the most recent `window_limit` judge rows, ranked by
 * (pass_seq, insertion order).  Pruning is deterministic: a stable sort on
 * pass_seq keeps insertion order for ties, and only the tail is kept, so the
 * same input always yields the same window.  Every kept row is measured (the
 * window is already bounded by the sample limit), which keeps every basis
 * stratum represented. */
PromotionBatchPrecheck promotion_window_precheck(
    const std::vector<PromotionAuditRow>& window_rows,
    uint64_t window_limit,
    uint64_t min_rows,
    uint64_t retracted) {
    PromotionBatchPrecheck out;
    const uint64_t limit = window_limit == 0 ? kPromotionWindowLimit : window_limit;

    std::vector<std::size_t> order(window_rows.size());
    for (std::size_t i = 0; i < order.size(); ++i) order[i] = i;
    std::stable_sort(order.begin(), order.end(),
                     [&window_rows](std::size_t a, std::size_t b) {
                         return window_rows[a].pass_seq < window_rows[b].pass_seq;
                     });
    const std::size_t keep =
        std::min<std::size_t>(order.size(), static_cast<std::size_t>(limit));
    std::vector<std::size_t> window(order.end() - static_cast<std::ptrdiff_t>(keep),
                                    order.end());

    uint64_t promoted = 0;
    uint64_t contradictions = 0;
    for (const std::size_t i : window) {
        if (window_rows[i].correct) {
            ++promoted;
        } else {
            ++contradictions;
        }
    }
    const uint64_t sampled = static_cast<uint64_t>(window.size());
    const double cp = sampled == 0 ? 0.0 : clopper_pearson_lower(promoted, sampled);
    /* Order matters: a short window is absent evidence, a CP shortfall is the
     * measured RED, and the per-row veto is the extra refusal that CP alone
     * cannot express.  A wrong row never turns a PASS into a PASS. */
    const std::string verdict =
        sampled == 0
            ? std::string("NODATA:no-promotions-sampled")
            : (sampled < min_rows
                   ? std::string("NODATA:insufficient-sample")
                   : (cp < kTriageTarget
                          ? std::string("RED:promotion-precision-below-0.99")
                          : (contradictions != 0
                                 ? std::string("RED:promotion-contradicted:") +
                                       std::to_string(contradictions)
                                 : std::string("PASS:promotion-precision-certified"))));

    /* Canonical receipt: summary plus every window row in a fixed order.  The
     * window (and therefore the CP) still contains every contradicted row:
     * retraction is reported, never subtracted. */
    std::vector<std::size_t> rows = window;
    std::sort(rows.begin(), rows.end(), [&window_rows](std::size_t a, std::size_t b) {
        if (window_rows[a].basis != window_rows[b].basis)
            return window_rows[a].basis < window_rows[b].basis;
        if (window_rows[a].from_uid != window_rows[b].from_uid)
            return window_rows[a].from_uid < window_rows[b].from_uid;
        if (window_rows[a].to_uid != window_rows[b].to_uid)
            return window_rows[a].to_uid < window_rows[b].to_uid;
        if (window_rows[a].pass_seq != window_rows[b].pass_seq)
            return window_rows[a].pass_seq < window_rows[b].pass_seq;
        return a < b;
    });
    std::string canon;
    canon.reserve(64 + rows.size() * 96);
    canon += "W13-WINDOW-1\n";
    {
        char head[384];
        std::snprintf(head, sizeof head,
                      "rows=%llu;window=%llu;sampled=%llu;promoted=%llu;"
                      "contradictions=%llu;retracted=%llu;"
                      "cp95_lower=%.6f;verdict=%s\n",
                      static_cast<unsigned long long>(window_rows.size()),
                      static_cast<unsigned long long>(sampled),
                      static_cast<unsigned long long>(sampled),
                      static_cast<unsigned long long>(promoted),
                      static_cast<unsigned long long>(contradictions),
                      static_cast<unsigned long long>(retracted), cp, verdict.c_str());
        canon += head;
    }
    for (const std::size_t i : rows) {
        canon += window_rows[i].basis;
        canon += '\t';
        canon += window_rows[i].from_uid;
        canon += '\t';
        canon += window_rows[i].to_uid;
        canon += '\t';
        canon += std::to_string(window_rows[i].pass_seq);
        canon += window_rows[i].correct ? "\t1\n" : "\t0\n";
    }
    const std::string sha = core::sha256_hex(canon);

    char row[640];
    std::snprintf(row, sizeof row,
                  "rows=%llu;window=%llu;sampled=%llu;promoted=%llu;"
                  "contradictions=%llu;retracted=%llu;"
                  "cp95_lower=%.6f;verdict=%s;sha256=%s",
                  static_cast<unsigned long long>(window_rows.size()),
                  static_cast<unsigned long long>(sampled),
                  static_cast<unsigned long long>(sampled),
                  static_cast<unsigned long long>(promoted),
                  static_cast<unsigned long long>(contradictions),
                  static_cast<unsigned long long>(retracted), cp, verdict.c_str(),
                  sha.c_str());
    out.receipt_row    = row;
    out.verdict        = verdict;
    out.sampled        = sampled;
    out.promoted       = promoted;
    out.contradictions = contradictions;
    out.retracted      = retracted;
    out.cp95_lower     = cp;
    out.allowed        = verdict.rfind("PASS:", 0) == 0 && cp >= kTriageTarget;
    return out;
}

ConceptMiningOutcome mine_concept_proposals(const std::vector<ConceptNode>& source_nodes,
                                            const std::vector<ConceptNode>& target_nodes,
                                            const MiningConfig& config) {
    ConceptMiningOutcome out;
    out.result = mine_concept_isomorphisms(source_nodes, target_nodes, config);
    out.audit = promotion_audit(out.result);
    if (!out.result.ok()) {
        out.status = out.result.status;
        out.verdict = out.result.status;
        return out;
    }
    if (out.result.promoted != 0 || out.audit.promoted != 0 || !out.audit.ok()) {
        out.status = "RED:miner-auto-promoted";
        out.verdict = out.status;
        return out;
    }
    /* Independently re-verify every proposal; one bad candidate fails the
     * whole outcome closed (never return a partially verified proposal set). */
    for (const auto& candidate : out.result.candidates) {
        const CandidateVerification v = verify_candidate(candidate);
        if (!v.ok() || candidate.corroborating_signals < 2 ||
            candidate.state != PromotionState::Proposed) {
            ++out.rejected_candidates;
            out.status = v.ok() ? std::string("RED:candidate-tampered") : v.detail;
            out.verdict = out.status;
            return out;
        }
        ++out.verified_candidates;
    }
    if (out.result.rejected_tampered > 0) {
        out.status = "RED:evidence-tamper";
        out.verdict = out.status;
        return out;
    }
    out.status = "OK";
    out.verdict = "OK:proposal-only";
    return out;
}

} // namespace cyber::kg
