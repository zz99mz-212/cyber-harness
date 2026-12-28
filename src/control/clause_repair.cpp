#include "cyber/clause_repair.hpp"

#include "cyber/core.hpp"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <map>
#include <sstream>
#include <utility>

namespace cyber::clause_repair {
namespace {

struct LineInfo {
    std::uint32_t num = 0;
    std::size_t start = 0;
    std::size_t end = 0; /* includes terminator */
    std::string_view body; /* without terminator */
};

std::vector<LineInfo> lines_of(std::string_view text) {
    std::vector<LineInfo> out;
    std::size_t i = 0;
    std::uint32_t num = 1;
    while (i < text.size()) {
        std::size_t j = i;
        while (j < text.size() && text[j] != '\n') ++j;
        std::size_t body_end = j;
        if (body_end > i && text[body_end - 1] == '\r') --body_end;
        const std::size_t end = j < text.size() ? j + 1 : j;
        out.push_back(LineInfo{num++, i, end, text.substr(i, body_end - i)});
        i = end;
    }
    if (text.empty()) {
        out.push_back(LineInfo{1, 0, 0, text});
    }
    return out;
}

bool is_blank(std::string_view s) {
    for (char c : s) {
        if (c != ' ' && c != '\t' && c != '\r') return false;
    }
    return true;
}

double clamp_confidence(double c) {
    if (!std::isfinite(c)) return 0.5;
    return std::clamp(c, 0.0, 1.0);
}

double failure_score(const VerifierFailure& f) {
    const double sev = std::isfinite(f.severity) ? f.severity : 1.0;
    return sev * (2.0 - clamp_confidence(f.confidence));
}

std::string sha(std::string_view s) { return cyber::core::sha256_hex(s); }

std::string summarize_failures(const std::vector<VerifierFailure>& failures) {
    std::ostringstream oss;
    const std::size_t cap = 8;
    for (std::size_t i = 0; i < failures.size() && i < cap; ++i) {
        if (i) oss << ';';
        const auto& f = failures[i];
        oss << f.clause_id;
        if (f.start_line) oss << "@L" << f.start_line << "-L" << (f.end_line ? f.end_line : f.start_line);
        else oss << "@B" << f.byte_start << "-" << f.byte_end;
        if (!f.reason.empty()) oss << "(" << f.reason << ")";
    }
    if (failures.size() > cap) oss << ";+" << (failures.size() - cap) << "more";
    return oss.str();
}

std::string span_signature(const std::vector<ClauseSpan>& spans) {
    std::ostringstream oss;
    for (const auto& s : spans) {
        oss << s.start_line << '-' << s.end_line << ':' << s.clause_id << ';';
    }
    return oss.str();
}

bool spans_overlap_lines(const ClauseSpan& span, const VerifierFailure& f) {
    std::uint32_t lo = f.start_line;
    std::uint32_t hi = f.end_line ? f.end_line : f.start_line;
    if (lo == 0) return false; /* byte failures: caller expands separately */
    return lo <= span.end_line && span.start_line <= hi;
}

} // namespace

const char* clause_repair_outcome_name(ClauseRepairOutcome outcome) noexcept {
    switch (outcome) {
    case ClauseRepairOutcome::AcceptedClean: return "accepted-clean";
    case ClauseRepairOutcome::AcceptedViaResampling: return "accepted-via-resampling";
    case ClauseRepairOutcome::StallFixedPoint: return "stall-fixed-point";
    case ClauseRepairOutcome::BudgetExhausted: return "budget-exhausted";
    case ClauseRepairOutcome::DegradedToResampling: return "degraded-to-resampling";
    case ClauseRepairOutcome::DisabledRejected: return "disabled-rejected";
    case ClauseRepairOutcome::NoVerifier: return "no-verifier";
    case ClauseRepairOutcome::NoInfillCallback: return "no-infill-callback";
    case ClauseRepairOutcome::AlreadyClean: return "already-clean";
    case ClauseRepairOutcome::Count: return "count";
    }
    return "unknown";
}

bool is_protected_line(std::string_view line, const std::vector<std::string>& markers) {
    for (const auto& m : markers) {
        if (!m.empty() && line.find(m) != std::string_view::npos) return true;
    }
    /* A bare filesystem path line (e.g. "src/control/x.cpp") is protected
     * evidence, not a clause the filler may silently rewrite. */
    std::string_view t = line;
    while (!t.empty() && (t.front() == ' ' || t.front() == '\t')) t.remove_prefix(1);
    if (t.size() >= 2 && t.substr(t.size() - 2) == ".h" ) return true;
    const std::string_view exts[] = {".cpp", ".hpp", ".cc", ".txt", ".md", ".json"};
    for (std::string_view e : exts) {
        if (t.size() > e.size() && t.substr(t.size() - e.size()) == e &&
            t.find_first_of(" \t") == std::string_view::npos) {
            return true;
        }
    }
    return false;
}

bool expand_failure_to_clause(std::string_view text, const VerifierFailure& failure,
                              const std::vector<std::string>& protected_markers,
                              ClauseSpan* out) {
    if (out == nullptr) return false;
    const std::vector<LineInfo> lines = lines_of(text);
    std::uint32_t lo = 0;
    std::uint32_t hi = 0;
    if (failure.start_line > 0) {
        lo = std::min<std::uint32_t>(failure.start_line, static_cast<std::uint32_t>(lines.size()));
        hi = failure.end_line >= lo ? failure.end_line : lo;
        hi = std::min<std::uint32_t>(hi, static_cast<std::uint32_t>(lines.size()));
        if (hi < lo) hi = lo;
    } else {
        if (text.empty() || failure.byte_start >= text.size()) return false;
        const std::size_t bs = failure.byte_start;
        std::size_t be = std::max(failure.byte_end, bs + 1);
        be = std::min(be, text.size());
        lo = static_cast<std::uint32_t>(lines.size());
        hi = 0;
        for (const auto& li : lines) {
            if (li.end > bs && li.start < be) {
                lo = std::min(lo, li.num);
                hi = std::max(hi, li.num);
            }
        }
        if (hi == 0) return false;
    }
    ClauseSpan span;
    span.start_line = lo;
    span.end_line = hi;
    span.byte_start = lines[lo - 1].start;
    span.byte_end = lines[hi - 1].end;
    span.clause_id = failure.clause_id;
    span.score = failure_score(failure);
    for (std::uint32_t n = lo; n <= hi; ++n) {
        if (is_protected_line(lines[n - 1].body, protected_markers)) {
            span.protected_line = true;
            break;
        }
    }
    *out = span;
    return true;
}

std::vector<ClauseSpan> select_worst_spans(std::string_view text,
                                           const std::vector<VerifierFailure>& failures,
                                           std::uint32_t max_spans,
                                           const std::vector<std::string>& protected_markers) {
    struct Group {
        ClauseSpan span;
        double best_score = -1.0;
        std::string best_id;
        std::string best_reason;
    };
    std::vector<Group> groups;
    for (const auto& f : failures) {
        ClauseSpan s;
        if (!expand_failure_to_clause(text, f, protected_markers, &s)) continue;
        const double sc = failure_score(f);
        bool merged = false;
        for (auto& g : groups) {
            /* Merge overlapping or directly adjacent clause spans: one
             * mask, one fill, one call for a contiguous bad region. */
            if (s.start_line <= g.span.end_line + 1 && g.span.start_line <= s.end_line + 1) {
                const std::uint32_t lo = std::min(g.span.start_line, s.start_line);
                const std::uint32_t hi = std::max(g.span.end_line, s.end_line);
                ClauseSpan m;
                (void)expand_failure_to_clause(
                    text, VerifierFailure{"", "", lo, hi, 0, 0, 0.5, 1.0}, protected_markers, &m);
                m.protected_line = g.span.protected_line || s.protected_line;
                if (sc > g.best_score || (sc == g.best_score && f.clause_id < g.best_id)) {
                    g.best_score = sc;
                    g.best_id = f.clause_id;
                    g.best_reason = f.reason;
                }
                m.clause_id = g.best_id;
                m.score = g.best_score;
                g.span = m;
                merged = true;
                break;
            }
        }
        if (!merged) {
            Group g;
            g.span = s;
            g.best_score = sc;
            g.best_id = f.clause_id;
            g.best_reason = f.reason;
            groups.push_back(std::move(g));
        }
    }
    std::sort(groups.begin(), groups.end(), [](const Group& a, const Group& b) {
        if (a.best_score != b.best_score) return a.best_score > b.best_score;
        if (a.span.start_line != b.span.start_line) return a.span.start_line < b.span.start_line;
        return a.best_id < b.best_id;
    });
    if (max_spans > 0 && groups.size() > max_spans) groups.resize(max_spans);
    std::vector<ClauseSpan> out;
    out.reserve(groups.size());
    for (auto& g : groups) out.push_back(g.span);
    std::sort(out.begin(), out.end(), [](const ClauseSpan& a, const ClauseSpan& b) {
        return a.start_line < b.start_line;
    });
    return out;
}

std::string mask_placeholder(std::uint32_t index, const ClauseSpan& span) {
    std::ostringstream oss;
    oss << "<<CLAUSE_MASK_" << index << ":L" << span.start_line << "-L" << span.end_line << ">>";
    return oss.str();
}

std::string mask_spans(std::string_view text, const std::vector<ClauseSpan>& spans,
                       std::vector<std::string>* placeholders) {
    if (placeholders) {
        placeholders->clear();
        for (std::size_t i = 0; i < spans.size(); ++i) {
            placeholders->push_back(mask_placeholder(static_cast<std::uint32_t>(i), spans[i]));
        }
    }
    std::string out(text);
    for (std::size_t k = spans.size(); k-- > 0;) {
        const ClauseSpan& s = spans[k];
        if (s.byte_start > out.size() || s.byte_end > out.size() || s.byte_end < s.byte_start) continue;
        std::string replacement = placeholders ? (*placeholders)[k]
                                               : mask_placeholder(static_cast<std::uint32_t>(k), s);
        if (s.byte_end > s.byte_start && out[s.byte_end - 1] == '\n') replacement += '\n';
        out.replace(s.byte_start, s.byte_end - s.byte_start, replacement);
    }
    return out;
}

std::string splice_fills(std::string_view masked_text,
                         const std::vector<std::string>& placeholders,
                         const std::vector<std::string>& fills) {
    std::string out(masked_text);
    const std::size_t n = std::min(placeholders.size(), fills.size());
    for (std::size_t i = 0; i < n; ++i) {
        const std::size_t pos = out.find(placeholders[i]);
        if (pos == std::string::npos) continue;
        out.replace(pos, placeholders[i].size(), fills[i]);
    }
    return out;
}

std::string mask_receipt_to_line(const MaskReceipt& r) {
    std::ostringstream oss;
    oss << "step=" << r.step << " span=L" << r.span.start_line << "-L" << r.span.end_line
        << " clause=" << r.span.clause_id << " reason=" << r.reason
        << " before_sha=" << r.before_sha << " after_sha=" << r.after_sha
        << " draft_before_sha=" << r.draft_before_sha.substr(0, 12)
        << " draft_after_sha=" << r.draft_after_sha.substr(0, 12)
        << " placeholder=" << r.placeholder << " protected=" << (r.protected_line ? 1 : 0)
        << " verdict=" << r.verdict;
    return oss.str();
}

ClauseRepairResult run_clause_repair(std::string_view draft, const VerifierFn& verifier,
                                     const InfillFn& infill, const ClauseRepairConfig& cfg,
                                     const ResampleFn& resampler) {
    const auto t0 = std::chrono::steady_clock::now();
    ClauseRepairResult result;
    result.text = std::string(draft);
    auto elapsed = [&]() {
        return std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
    };
    auto verify = [&](std::string_view text) {
        ++result.verifier_calls;
        return verifier(text);
    };

    if (!verifier) {
        result.outcome = ClauseRepairOutcome::NoVerifier;
        result.typed_reason = "NODATA:clause-repair-no-verifier";
        result.trace_lines.push_back("outcome=no-verifier typed=" + result.typed_reason);
        result.elapsed_seconds = elapsed();
        return result;
    }

    VerifierReport report = verify(draft);
    if (report.clean()) {
        result.accepted = true;
        result.outcome = ClauseRepairOutcome::AlreadyClean;
        result.trace_lines.push_back("step=0 already-clean verifier_calls=1");
        result.elapsed_seconds = elapsed();
        return result;
    }
    result.remaining_failures = report.failures;

    if (!cfg.enabled) {
        result.outcome = ClauseRepairOutcome::DisabledRejected;
        result.typed_reason = "NODATA:clause-repair-disabled:" + summarize_failures(report.failures);
        result.trace_lines.push_back("outcome=disabled-rejected model_calls=0 typed=" +
                                     result.typed_reason);
        result.elapsed_seconds = elapsed();
        return result;
    }

    const std::uint32_t max_steps = cfg.max_steps == 0 ? 1 : cfg.max_steps;

    auto degrade_and_maybe_resample = [&](const VerifierReport& rep, double clause_frac,
                                          double byte_frac) {
        result.degraded = true;
        std::ostringstream why;
        why << "clause_fraction=" << clause_frac << " byte_fraction=" << byte_frac;
        result.trace_lines.push_back("degrade-to-resampling " + why.str());
        if (!resampler) {
            result.outcome = ClauseRepairOutcome::DegradedToResampling;
            result.typed_reason =
                "NODATA:clause-repair-degraded-to-resampling:" + why.str() +
                ":remaining=" + summarize_failures(rep.failures);
            result.remaining_failures = rep.failures;
            result.text = std::string(draft);
            return;
        }
        VerifierReport last = rep;
        for (std::uint32_t attempt = 0; attempt < max_steps; ++attempt) {
            std::string cand = resampler(cfg.seed, attempt);
            ++result.resample_calls;
            if (cand.empty()) continue;
            last = verify(cand);
            result.trace_lines.push_back("resample attempt=" + std::to_string(attempt) +
                                         " clean=" + (last.clean() ? "1" : "0"));
            if (last.clean()) {
                result.accepted = true;
                result.outcome = ClauseRepairOutcome::AcceptedViaResampling;
                result.text = cand;
                result.remaining_failures.clear();
                MaskReceipt r;
                r.step = attempt;
                r.span.clause_id = "WHOLE_RESAMPLE";
                r.reason = "degraded-clause-repair:" + why.str();
                r.before_sha = sha(draft);
                r.after_sha = sha(cand);
                r.draft_before_sha = r.before_sha;
                r.draft_after_sha = r.after_sha;
                r.verdict = "verified-clean:whole-resample";
                result.receipts.push_back(r);
                result.trace_lines.push_back(mask_receipt_to_line(r));
                return;
            }
        }
        result.outcome = ClauseRepairOutcome::DegradedToResampling;
        result.typed_reason =
            "NODATA:clause-repair-degraded-to-resampling:" + why.str() +
            ":resample-exhausted:remaining=" + summarize_failures(last.failures);
        result.remaining_failures = last.failures;
        result.text = std::string(draft);
    };

    if (!infill) {
        if (resampler) {
            degrade_and_maybe_resample(report, 1.0, 1.0);
        } else {
            result.outcome = ClauseRepairOutcome::NoInfillCallback;
            result.typed_reason = "NODATA:clause-repair-no-infill-callback";
        }
        result.elapsed_seconds = elapsed();
        return result;
    }

    std::string current(draft);
    std::string prev_signature;
    std::string prev_before_sha;
    bool finished = false;

    for (std::uint32_t step = 1; step <= max_steps && !finished; ++step) {
        /* report always describes `current` here. */
        std::vector<ClauseSpan> selected =
            select_worst_spans(current, report.failures, cfg.max_spans_per_step,
                               cfg.protected_markers);
        std::vector<ClauseSpan> maskable;
        std::vector<ClauseSpan> protected_spans;
        for (const auto& s : selected) {
            if (s.protected_line && !cfg.mask_protected) protected_spans.push_back(s);
            else maskable.push_back(s);
        }
        if (maskable.empty()) {
            if (!protected_spans.empty()) {
                result.outcome = ClauseRepairOutcome::StallFixedPoint;
                std::ostringstream oss;
                oss << "NODATA:clause-repair-protected-span-not-masked:";
                for (std::size_t i = 0; i < protected_spans.size(); ++i) {
                    if (i) oss << ';';
                    oss << "L" << protected_spans[i].start_line << "-L" << protected_spans[i].end_line
                        << ":" << protected_spans[i].clause_id;
                }
                oss << ":remaining=" << summarize_failures(report.failures);
                result.typed_reason = oss.str();
                result.trace_lines.push_back("step=" + std::to_string(step) +
                                             " stall-protected-not-removed typed=" +
                                             result.typed_reason);
            } else {
                result.outcome = ClauseRepairOutcome::StallFixedPoint;
                result.typed_reason =
                    "NODATA:clause-repair-no-maskable-span:remaining=" +
                    summarize_failures(report.failures);
                result.trace_lines.push_back("step=" + std::to_string(step) +
                                             " stall-no-maskable-span");
            }
            result.remaining_failures = report.failures;
            result.text = current;
            finished = true;
            break;
        }

        /* Degradation: masking most of the draft is resampling. The share
         * is measured over ALL failed clauses, not just this step's cap,
         * so widespread damage degrades even when the per-step cap would
         * hide it. */
        {
            const auto lines = lines_of(current);
            std::size_t total_clauses = 0;
            for (const auto& li : lines) if (!is_blank(li.body)) ++total_clauses;
            const std::vector<ClauseSpan> all_failed =
                select_worst_spans(current, report.failures, 0, cfg.protected_markers);
            std::size_t masked_clauses = 0;
            std::size_t masked_bytes = 0;
            for (const auto& s : all_failed) {
                masked_clauses += (s.end_line - s.start_line + 1);
                masked_bytes += (s.byte_end - s.byte_start);
            }
            const double clause_frac = total_clauses ? static_cast<double>(masked_clauses) /
                                                         static_cast<double>(total_clauses)
                                                     : 0.0;
            const double byte_frac = current.empty() ? 0.0
                                          : static_cast<double>(masked_bytes) /
                                                static_cast<double>(current.size());
            if ((cfg.degrade_clause_fraction > 0 && clause_frac > cfg.degrade_clause_fraction) ||
                (cfg.degrade_byte_fraction > 0 && byte_frac > cfg.degrade_byte_fraction)) {
                degrade_and_maybe_resample(report, clause_frac, byte_frac);
                finished = true;
                break;
            }
        }

        /* Fixed point: identical mask re-selected on an unchanged draft. */
        const std::string signature = span_signature(maskable);
        const std::string cur_sha = sha(current);
        if (!prev_signature.empty() && signature == prev_signature && cur_sha == prev_before_sha) {
            result.outcome = ClauseRepairOutcome::StallFixedPoint;
            result.typed_reason =
                "NODATA:clause-repair-fixed-point:mask=" + signature +
                ":remaining=" + summarize_failures(report.failures);
            result.trace_lines.push_back("step=" + std::to_string(step) +
                                         " stall-fixed-point mask=" + signature);
            result.remaining_failures = report.failures;
            result.text = current;
            finished = true;
            break;
        }

        std::vector<std::string> placeholders;
        const std::string masked = mask_spans(current, maskable, &placeholders);
        const std::string draft_before_sha = cur_sha;

        std::vector<MaskReceipt> step_receipts;
        std::vector<std::string> effective_fills;
        for (std::size_t i = 0; i < maskable.size(); ++i) {
            const ClauseSpan& s = maskable[i];
            const std::string original = current.substr(s.byte_start, s.byte_end - s.byte_start);
            InfillRequest req;
            req.masked_text = masked;
            req.surviving_context = masked;
            req.placeholder = placeholders[i];
            req.span = s;
            req.seed = cfg.seed;
            req.step = step;
            for (const auto& f : report.failures) {
                ClauseSpan fs;
                if (expand_failure_to_clause(current, f, cfg.protected_markers, &fs) &&
                    fs.start_line <= s.end_line && s.start_line <= fs.end_line) {
                    req.counterexamples.push_back(f);
                }
            }
            std::string fill = infill(req);
            ++result.model_calls;

            MaskReceipt r;
            r.step = step;
            r.span = s;
            if (!req.counterexamples.empty()) {
                r.reason = req.counterexamples.front().clause_id;
                if (!req.counterexamples.front().reason.empty()) {
                    r.reason += "(" + req.counterexamples.front().reason + ")";
                }
            } else {
                r.reason = s.clause_id;
            }
            r.before_sha = sha(original);
            r.draft_before_sha = draft_before_sha;
            r.placeholder = placeholders[i];
            r.protected_line = s.protected_line;
            if (s.protected_line) {
                r.removed_text = original;
                ++result.protected_removals_recorded;
            }
            bool usable = !fill.empty();
            if (usable) {
                for (const auto& p : placeholders) {
                    if (fill.find(p) != std::string::npos) { usable = false; break; }
                }
            }
            if (!usable) {
                /* An empty/placeholder fill restores the original span. It
                 * is receipted as unverified, never as a repair, and the
                 * fixed-point check catches a looping filler next step. */
                effective_fills.push_back(original);
                r.after_sha = r.before_sha;
                r.verdict = fill.empty() ? "fill-empty-unverified:original-restored"
                                         : "fill-contains-placeholder-unverified:original-restored";
            } else {
                effective_fills.push_back(fill);
                r.after_sha = sha(fill);
                r.verdict = "filled-unverified";
            }
            result.trace_lines.push_back(
                "step=" + std::to_string(step) + " masked L" + std::to_string(s.start_line) +
                "-L" + std::to_string(s.end_line) + " clause=" + s.clause_id +
                " placeholder=" + placeholders[i] + " fill_bytes=" +
                std::to_string(effective_fills.back().size()));
            step_receipts.push_back(std::move(r));
        }

        const std::string spliced = splice_fills(masked, placeholders, effective_fills);
        const std::string draft_after_sha = sha(spliced);
        for (auto& r : step_receipts) r.draft_after_sha = draft_after_sha;

        current = spliced;
        result.text = current;
        report = verify(current);

        /* Re-verification grades every fill of this step. The draft is
         * accepted only when the whole spliced text verifies clean. */
        for (auto& r : step_receipts) {
            if (r.verdict == "filled-unverified") {
                bool cleared = true;
                std::string still;
                for (const auto& f : report.failures) {
                    ClauseSpan fs;
                    const bool hit = f.start_line > 0
                        ? spans_overlap_lines(r.span, f)
                        : (expand_failure_to_clause(current, f, cfg.protected_markers, &fs) &&
                           fs.start_line <= r.span.end_line && r.span.start_line <= fs.end_line);
                    if (hit) {
                        cleared = false;
                        if (!still.empty()) still += ';';
                        still += f.clause_id;
                    }
                }
                r.verdict = cleared ? "verified-clean:span-cleared"
                                    : "verified-failed:" + still;
            }
            result.receipts.push_back(r);
            result.trace_lines.push_back(mask_receipt_to_line(result.receipts.back()));
        }

        prev_signature = signature;
        prev_before_sha = draft_before_sha;
        result.remaining_failures = report.failures;

        if (report.clean()) {
            result.accepted = true;
            result.outcome = ClauseRepairOutcome::AcceptedClean;
            result.typed_reason.clear();
            result.remaining_failures.clear();
            result.trace_lines.push_back("step=" + std::to_string(step) +
                                         " accepted-clean model_calls=" +
                                         std::to_string(result.model_calls));
            finished = true;
            break;
        }
        if (step == max_steps) {
            result.outcome = ClauseRepairOutcome::BudgetExhausted;
            result.typed_reason =
                "NODATA:clause-repair-budget-exhausted:steps=" + std::to_string(max_steps) +
                ":remaining=" + summarize_failures(report.failures);
            result.trace_lines.push_back(
                "outcome=budget-exhausted typed=" + result.typed_reason);
            finished = true;
        }
    }

    if (!finished) {
        result.outcome = ClauseRepairOutcome::BudgetExhausted;
        result.typed_reason =
            "NODATA:clause-repair-budget-exhausted:steps=" + std::to_string(max_steps) +
            ":remaining=" + summarize_failures(result.remaining_failures);
    }
    result.elapsed_seconds = elapsed();
    return result;
}

ResamplingResult run_whole_resampling(const VerifierFn& verifier, const ResampleFn& resampler,
                                      std::uint32_t max_calls, std::uint64_t seed) {
    const auto t0 = std::chrono::steady_clock::now();
    ResamplingResult result;
    if (!verifier || !resampler || max_calls == 0) {
        result.elapsed_seconds =
            std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
        return result;
    }
    for (std::uint32_t attempt = 0; attempt < max_calls; ++attempt) {
        std::string cand = resampler(seed, attempt);
        ++result.model_calls;
        if (cand.empty()) continue;
        ++result.verifier_calls;
        if (verifier(cand).clean()) {
            result.accepted = true;
            result.text = cand;
            break;
        }
        result.text = cand;
    }
    result.elapsed_seconds =
        std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
    return result;
}

} // namespace cyber::clause_repair
