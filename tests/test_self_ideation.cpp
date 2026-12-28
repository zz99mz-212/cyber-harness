#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <fstream>
#include <set>
#include <sstream>
#include <string>
#include <vector>

#include "cyber/json_lite.hpp"
#include "cyber/self_ideation.hpp"
#include "harness_root.hpp"

using cyber::invent::ArchitectureDelta;
using cyber::invent::Candidate;
using cyber::invent::FailureFamily;
using cyber::invent::PromptTheme;
using cyber::invent::Scale;
using cyber::invent::Seed;

namespace {

int failures = 0;

void check(bool ok, const std::string& what) {
    if (ok) {
        std::printf("ok   %s\n", what.c_str());
    } else {
        std::printf("FAIL %s\n", what.c_str());
        ++failures;
    }
}

Seed make_seed(const std::string& id, const std::string& kind, const std::string& text,
               const std::string& file = {}, const std::string& symbol = {},
               const std::string& plane = {}, std::uint32_t weight = 1,
               Scale scale = Scale::Component, const std::string& line = {},
               const std::string& enclosing = {}) {
    Seed s;
    s.id = id;
    s.kind = kind;
    s.text = text;
    s.target_file = file;
    s.target_symbol = symbol;
    s.target_line = line;
    s.enclosing = enclosing;
    s.plane = plane;
    s.weight = weight;
    s.evidence = "fixture:" + id;
    s.scale = scale;
    return s;
}

// Plan signatures are a fixture corpus: tokens here are what novelty is
// measured against.
const std::vector<std::string> kSignatures = {
    "01-adapter.md dynamic project adapter mission compiler",
    "02-control.md cybernetic control plane governor seven phase dag",
    "04-kg.md native ast lsp kg avx2 gnn reasoning fabric",
};

std::string primary_op_for(const std::string& kind) {
    const Seed s = make_seed("s", kind, "fixture text about " + kind + " closing the observation",
                             "src/control/plan_gaps.cpp");
    const std::vector<Candidate> c = cyber::invent::invent({s}, kSignatures);
    return c.empty() ? std::string("EMPTY") : c.front().operator_name;
}

bool ids_sorted(const std::vector<Seed>& seeds) {
    for (std::size_t i = 1; i < seeds.size(); ++i) {
        if (seeds[i - 1].id > seeds[i].id) return false;
    }
    return true;
}

std::size_t tree_nodes(const Candidate& c) {
    std::size_t n = 1;
    for (const Candidate& ch : c.children) n += tree_nodes(ch);
    return n;
}

std::size_t tree_depth(const Candidate& c) {
    std::size_t d = 0;
    for (const Candidate& ch : c.children) d = std::max(d, 1 + tree_depth(ch));
    return d;
}

bool trees_equal(const Candidate& a, const Candidate& b) {
    if (a.id != b.id || a.score != b.score || a.scale != b.scale ||
        a.children.size() != b.children.size()) {
        return false;
    }
    for (std::size_t i = 0; i < a.children.size(); ++i) {
        if (!trees_equal(a.children[i], b.children[i])) return false;
    }
    return true;
}

const Candidate* find_plane_root(const std::vector<Candidate>& roots) {
    for (const Candidate& c : roots) {
        if (c.scale == Scale::Plane && c.children.size() >= 2) return &c;
    }
    return nullptr;
}

// ---------------------------------------------------------------------------
// CW_30_13 fixture: tests/fixtures/ideation_empty_target_llm_vs_tpl.json
//
// Two LLM proposals with an EMPTY target_file/target_symbol and titles that the
// pre-fix "|||" key collapsed onto one another. They must both survive and be
// ranked strictly ahead of the deterministic template fallback. The
// same-target control proves the dedupe is still live (so "no duplicate" in
// the empty-target run is a measurement, not a disabled check).
// ---------------------------------------------------------------------------
std::string read_text_file(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    std::ostringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

Scale scale_of(const std::string& name) {
    for (const Scale s : cyber::invent::kAllScales) {
        if (name == cyber::invent::scale_name(s)) return s;
    }
    return Scale::Symbol;
}

std::vector<Seed> read_seeds(const cyber::json::Value& root, const char* key) {
    std::vector<Seed> out;
    const cyber::json::Value* arr = root.find(key);
    if (arr == nullptr || arr->kind != cyber::json::Value::Kind::Array) return out;
    for (const cyber::json::Value& v : arr->items) {
        Seed s;
        std::string scale_name;
        double weight = 1.0;
        (void)cyber::json::read_string(v, "id", &s.id);
        (void)cyber::json::read_string(v, "kind", &s.kind);
        (void)cyber::json::read_string(v, "text", &s.text);
        (void)cyber::json::read_string(v, "target_file", &s.target_file);
        (void)cyber::json::read_string(v, "target_symbol", &s.target_symbol);
        (void)cyber::json::read_string(v, "target_line", &s.target_line);
        (void)cyber::json::read_string(v, "enclosing", &s.enclosing);
        (void)cyber::json::read_string(v, "plane", &s.plane);
        (void)cyber::json::read_string(v, "plan", &s.plan);
        (void)cyber::json::read_string(v, "evidence", &s.evidence);
        (void)cyber::json::read_string(v, "scale", &scale_name);
        (void)cyber::json::read_number(v, "weight", &weight);
        s.weight = static_cast<std::uint32_t>(weight);
        s.scale = scale_of(scale_name);
        out.push_back(std::move(s));
    }
    return out;
}

std::vector<cyber::invent::ProposedIdea> read_ideas(const cyber::json::Value& root,
                                                   const char* key) {
    std::vector<cyber::invent::ProposedIdea> out;
    const cyber::json::Value* arr = root.find(key);
    if (arr == nullptr || arr->kind != cyber::json::Value::Kind::Array) return out;
    for (const cyber::json::Value& v : arr->items) {
        cyber::invent::ProposedIdea idea;
        (void)cyber::json::read_string(v, "title", &idea.title);
        (void)cyber::json::read_string(v, "thesis", &idea.thesis);
        (void)cyber::json::read_string(v, "acceptance_test", &idea.acceptance_test);
        (void)cyber::json::read_string(v, "target_file", &idea.target_file);
        (void)cyber::json::read_string(v, "target_symbol", &idea.target_symbol);
        (void)cyber::json::read_string(v, "scale", &idea.scale);
        (void)cyber::json::read_string(v, "rationale", &idea.rationale);
        out.push_back(std::move(idea));
    }
    return out;
}

// The PRE-FIX identity key: tokenized title (lowercase alnum runs of length
// >= 3, sorted unique) joined by spaces, then the raw target signature
// file|symbol|line|enclosing. The fixture titles contain no stopwords, so this
// is exactly what the old key saw. It is computed here only as evidence of the
// collision the fixture targets; it is not the shipped key.
std::string legacy_pipe_key(const cyber::invent::ProposedIdea& idea) {
    std::vector<std::string> tokens;
    std::string cur;
    const auto flush = [&tokens, &cur]() {
        if (cur.size() >= 3) tokens.push_back(cur);
        cur.clear();
    };
    for (const char ch : idea.title) {
        const unsigned char uc = static_cast<unsigned char>(ch);
        if (std::isalnum(uc) != 0) {
            cur.push_back(static_cast<char>(std::tolower(uc)));
        } else {
            flush();
        }
    }
    flush();
    std::sort(tokens.begin(), tokens.end());
    tokens.erase(std::unique(tokens.begin(), tokens.end()), tokens.end());
    std::string joined;
    for (const std::string& t : tokens) {
        if (!joined.empty()) joined.push_back(' ');
        joined += t;
    }
    return joined + "|" + idea.target_file + "|" + idea.target_symbol + "|" + "|";
}

bool run_case_llm_vs_template(const std::string& fixture_path) {
    const std::string text = read_text_file(fixture_path);
    check(!text.empty(), "fixture is readable: " + fixture_path);
    if (text.empty()) return false;
    const cyber::json::ParseResult parsed = cyber::json::parse(text);
    check(parsed.ok, std::string("fixture parses: ") +
                         cyber::json::parse_error_name(parsed.error));
    if (!parsed.ok) return false;

    std::vector<std::string> signatures;
    (void)cyber::json::read_strings(parsed.value, "plan_signatures", &signatures);
    const std::vector<Seed> seeds = read_seeds(parsed.value, "seeds");
    const std::vector<cyber::invent::ProposedIdea> llm =
        read_ideas(parsed.value, "llm_proposals");
    const std::vector<cyber::invent::ProposedIdea> targeted =
        read_ideas(parsed.value, "same_target_control");
    check(!signatures.empty() && !seeds.empty(), "fixture carries signatures and seeds");
    check(llm.size() == 2, "fixture carries exactly two empty-target LLM proposals");
    check(targeted.size() == 2, "fixture carries the same-target dedupe control");
    if (signatures.empty() || seeds.empty() || llm.size() != 2 || targeted.size() != 2) {
        return false;
    }

    const auto proposer_of = [](const std::vector<cyber::invent::ProposedIdea>& ideas) {
        return cyber::invent::IdeationProposer(
            [ideas](const std::vector<Seed>&, std::size_t, std::string*) { return ideas; });
    };

    // A. Empty-target LLM pair: both survive, no duplicate, ahead of templates.
    {
        std::string nodata;
        const std::vector<Candidate> ranked =
            cyber::invent::invent(seeds, signatures, 16, &nodata, proposer_of(llm));
        check(nodata.find("NODATA:proposal:duplicate") == std::string::npos,
              "empty-target proposals are not reported duplicate: " + nodata);
        std::size_t proposer_survivors = 0;
        std::size_t last_proposal = 0;
        std::size_t first_template = ranked.size();
        for (std::size_t i = 0; i < ranked.size(); ++i) {
            const Candidate& c = ranked[i];
            if (c.operator_name == "PROPOSER") {
                ++proposer_survivors;
                last_proposal = i;
            } else if (i < first_template) {
                first_template = i;
            }
        }
        check(proposer_survivors == llm.size(),
              "both empty-target proposals survive dedupe and ranking: " +
                  std::to_string(proposer_survivors));
        check(first_template < ranked.size(),
              "a deterministic template fallback exists to be outranked");
        check(last_proposal < first_template,
              "every LLM proposal is ranked strictly ahead of the template fallback");
        check(legacy_pipe_key(llm[0]) == legacy_pipe_key(llm[1]),
              "the pre-fix pipe key collapses the two empty-target titles (violating input)");
    }

    // B. Same real target: the dedupe is live, so A's clean nodata is measured.
    {
        std::string nodata;
        const std::vector<Candidate> ranked =
            cyber::invent::invent(seeds, signatures, 16, &nodata, proposer_of(targeted));
        check(nodata.find("NODATA:proposal:duplicate") != std::string::npos,
              "same-target proposals are reported duplicate (control): " + nodata);
        std::size_t survivors = 0;
        for (const Candidate& c : ranked) {
            if (c.operator_name == "PROPOSER" &&
                c.target_file == targeted[0].target_file &&
                c.target_symbol == targeted[0].target_symbol) {
                ++survivors;
            }
        }
        check(survivors == 1, "exactly one same-target proposal survives");
    }
    return failures == 0;
}

} // namespace

int main(int argc, char** argv) {
    const std::string root = test_support::harness_root();
    std::string case_name;
    std::string fixture;
    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--case" && i + 1 < argc) {
            case_name = argv[++i];
        } else if (arg == "--fixture" && i + 1 < argc) {
            fixture = argv[++i];
        }
    }
    if (!case_name.empty()) {
        if (fixture.empty()) {
            fixture = root + "/tests/fixtures/ideation_empty_target_llm_vs_tpl.json";
        }
        if (case_name == "llm_outranks_template_no_pipe_collision") {
            if (!run_case_llm_vs_template(fixture)) {
                std::printf("RED:ideation:template-hijacked-llm-proposal: %s\n",
                            fixture.c_str());
                return 1;
            }
            std::printf("PASS llm_outranks_template_no_pipe_collision (%s)\n",
                        fixture.c_str());
            return 0;
        }
        std::printf("RED:ideation:template-hijacked-llm-proposal: unknown case %s\n",
                    case_name.c_str());
        return 2;
    }

    // 1. Collectors from each source.
    {
        std::vector<cyber::arch::Node> nodes(2);
        nodes[0].id = "MAG-1";
        nodes[0].name = "router";
        nodes[0].kind = cyber::arch::NodeKind::Component;
        nodes[0].evidence = cyber::arch::EvidenceState::NoData;
        nodes[0].evidence_reason = "no-receipt";
        nodes[0].master_plane = "L2";
        nodes[0].owning_plan = "02";
        nodes[0].attrs["target_file"] = "src/control/self_ideation.cpp";
        nodes[0].attrs["line"] = "42";
        nodes[0].attrs["enclosing"] = "cyber::invent";
        nodes[1].id = "MAG-2";
        nodes[1].name = "healthy";
        nodes[1].evidence = cyber::arch::EvidenceState::Observed;
        const std::vector<Seed> mag =
            cyber::invent::collect_mag_seeds(nodes, {"MAG-1"}, {"MAG-2"});
        check(mag.size() == 3, "MAG collector: 1 NoData + 1 contradiction + 1 unwired");
        bool has_gap = false, has_invariant = false, has_capability = false;
        for (const Seed& s : mag) {
            if (s.kind == "gap") has_gap = true;
            if (s.kind == "invariant") has_invariant = true;
            if (s.kind == "capability") has_capability = true;
            if (s.kind == "gap") {
                check(s.target_line == "42", "MAG line is taken from the node attr");
                check(s.enclosing == "cyber::invent", "MAG enclosing is taken from the node attr");
                check(s.scale == Scale::Component, "MAG Component node maps to Component scale");
            }
        }
        check(has_gap && has_invariant && has_capability,
              "MAG collector yields gap/invariant/capability kinds");
        check(ids_sorted(mag), "MAG seeds are sorted by id");

        std::vector<cyber::gaps::PlanGap> gaps(4);
        const char* statuses[4] = {"IMPLEMENTED", "TARGET", "PARTIAL", "NODATA"};
        for (std::size_t i = 0; i < gaps.size(); ++i) {
            gaps[i].id = "REQ-" + std::to_string(i);
            gaps[i].req_id = gaps[i].id;
            gaps[i].plan = "02";
            gaps[i].title = "requirement " + std::to_string(i);
            gaps[i].status = statuses[i];
            gaps[i].target_file = "src/control/plan_gaps.cpp";
        }
        gaps[1].evidence = "`src/control/plan_gaps.cpp:77`";
        const std::vector<Seed> gap_seeds = cyber::invent::collect_plan_gap_seeds(gaps);
        check(gap_seeds.size() == 3, "plan-gap collector skips IMPLEMENTED");
        check(ids_sorted(gap_seeds), "plan-gap seeds are sorted by id");
        std::uint32_t max_weight = 0;
        bool line_seen = false;
        for (const Seed& s : gap_seeds) {
            max_weight = std::max(max_weight, s.weight);
            if (s.target_line == "77") line_seen = true;
        }
        check(max_weight == 3, "TARGET gap carries weight 3");
        check(line_seen, "plan-gap line comes only from a trailing :NN in the evidence");

        const std::vector<PromptTheme> themes = {
            {"Adaptive routing", "systems", "prompt:12"},
            {"Proof search", "math", "prompt:7"},
        };
        const std::vector<Seed> theme_seeds = cyber::invent::collect_prompt_theme_seeds(themes);
        check(theme_seeds.size() == 2, "prompt-theme collector yields one seed per theme");
        check(theme_seeds[0].scale == Scale::Section, "prompt themes are Section scale");

        const std::vector<FailureFamily> families = {
            {"compile", "compile_error", "src/core/core.cpp", "", "ledger:compile", 4},
            {"link", "link_error", "", "", "", 1},
        };
        const std::vector<Seed> failure_seeds = cyber::invent::collect_failure_seeds(families);
        check(failure_seeds.size() == 2, "failure collector yields one seed per family");
        std::uint32_t failure_weight = 0;
        for (const Seed& s : failure_seeds) {
            if (s.id == "failure:compile:compile_error") failure_weight = s.weight;
        }
        check(failure_weight == 4, "failure weight follows the family count");

        const std::vector<std::string> sigs =
            cyber::invent::collect_plan_signatures(root + "/plans");
        check(!sigs.empty(), "plan signatures read from the real plans tree");
        bool has_heading = false;
        for (const std::string& sig : sigs) {
            if (sig.find('#') != std::string::npos) has_heading = true;
        }
        check(has_heading, "plan signatures include markdown headings");
    }

    // 2. Each seed source maps to a distinct primary operator.
    {
        const char* kinds[5] = {"gap", "prompt-theme", "failure", "invariant", "capability"};
        std::vector<std::string> ops;
        for (const char* kind : kinds) ops.push_back(primary_op_for(kind));
        bool distinct = true;
        for (std::size_t i = 0; i < ops.size(); ++i) {
            for (std::size_t j = i + 1; j < ops.size(); ++j) {
                if (ops[i] == ops[j]) distinct = false;
            }
        }
        check(ops.size() == 5 && distinct, "each seed source maps to a distinct operator");
        std::printf("primary operators:");
        for (const std::string& op : ops) std::printf(" %s", op.c_str());
        std::printf("\n");
    }

    // 3. SCALE and COMBINE are reachable.
    {
        const Seed heavy =
            make_seed("heavy", "gap", "heavy gap text about saturation", "src/control/plan_gaps.cpp",
                      {}, "L2", 3);
        bool scale = false;
        for (const Candidate& c : cyber::invent::invent({heavy}, kSignatures)) {
            if (c.operator_name == "SCALE") scale = true;
        }
        check(scale, "weight >= 3 adds a SCALE candidate");

        const Seed a = make_seed("a", "prompt-theme", "theme alpha", "src/control/plan_gaps.cpp");
        const Seed b = make_seed("b", "failure", "failure beta", "src/control/plan_gaps.cpp");
        bool combine = false;
        for (const Candidate& c : cyber::invent::invent({a, b}, kSignatures)) {
            if (c.operator_name == "COMBINE") combine = true;
        }
        check(combine, "two seeds fuse into a COMBINE candidate");
    }

    // 4. Dedupe on normalized title + target.
    {
        const Seed dup =
            make_seed("dup", "gap", "same text and same target", "src/control/plan_gaps.cpp");
        std::size_t close_loop = 0;
        for (const Candidate& c : cyber::invent::invent({dup, dup}, kSignatures)) {
            if (c.operator_name == "CLOSE-LOOP") ++close_loop;
        }
        check(close_loop == 1, "duplicate seeds dedupe to one CLOSE-LOOP candidate");
    }

    // 5. Deterministic ranking and tree.
    {
        std::vector<Seed> seeds = {
            make_seed("r1", "gap", "alpha gap", "src/control/plan_gaps.cpp", {}, "L2"),
            make_seed("r2", "failure", "beta failure", "src/control/plan_gaps.cpp", {}, "L2"),
            make_seed("r3", "prompt-theme", "gamma theme", "src/kg/macro_graph.cpp", {}, "L4"),
            make_seed("r4", "capability", "delta capability", "src/kg/macro_graph.cpp", {}, "L4", 3),
        };
        const std::vector<Candidate> first = cyber::invent::invent(seeds, kSignatures);
        const std::vector<Candidate> second = cyber::invent::invent(seeds, kSignatures);
        bool identical = first.size() == second.size();
        for (std::size_t i = 0; identical && i < first.size(); ++i) {
            if (!trees_equal(first[i], second[i])) identical = false;
        }
        check(identical, "two invent runs are byte-identical including trees");
        bool ranked = true;
        for (std::size_t i = 1; i < first.size(); ++i) {
            if (first[i - 1].score < first[i].score) ranked = false;
        }
        check(ranked, "candidates are ranked by score descending");
    }

    // 6. Scale-aware acceptance tests and rejection.
    {
        Candidate bad;
        bad.id = "BAD";
        bad.title = "bad candidate";
        bad.operator_name = "INVERT";
        bad.scale = Scale::Component;
        bad.target_file = "include/cyber/self_ideation.hpp";
        cyber::invent::cross_critique(bad, kSignatures);
        check(bad.verdict == "NODATA:no-acceptance-test",
              "candidate without acceptance test is rejected");
        check(cyber::invent::unify({bad}).items.empty(), "rejected candidate is dropped by unify");

        Candidate unreachable;
        unreachable.id = "UNR";
        unreachable.title = "unreachable";
        unreachable.operator_name = "GENERALIZE";
        unreachable.scale = Scale::Function;
        cyber::invent::cross_critique(unreachable, kSignatures);
        check(unreachable.verdict == "NODATA:test-unresolvable-at-scale:Function",
              "function-scale candidate without a target is rejected by scale");

        Candidate good;
        good.id = "GOOD";
        good.title = "good candidate";
        good.operator_name = "INVERT";
        good.scale = Scale::Class;
        good.target_file = "include/cyber/self_ideation.hpp";
        good.acceptance_test = "metric=m; control=c; threshold=t";
        cyber::invent::cross_critique(good, kSignatures);
        check(good.verdict == "CANDIDATE", "tested candidate is a CANDIDATE");
        check(good.critique.size() >= 2, "at least two critics run per candidate");
    }

    // 7. Novelty is measured, not asserted.
    {
        const Seed close = make_seed("close", "prompt-theme",
                                     "dynamic project adapter mission compiler",
                                     "src/control/plan_gaps.cpp");
        const Seed far = make_seed("far", "prompt-theme",
                                   "tesseract braid invariant closure plasma",
                                   "src/control/plan_gaps.cpp");
        const std::vector<Candidate> rc = cyber::invent::invent({close}, kSignatures);
        const std::vector<Candidate> rf = cyber::invent::invent({far}, kSignatures);
        check(!rc.empty() && !rf.empty(), "novelty fixture invents both candidates");
        if (!rc.empty() && !rf.empty()) {
            std::printf("novelty close=%.6f far=%.6f score close=%.6f far=%.6f\n", rc[0].novelty,
                        rf[0].novelty, rc[0].score, rf[0].score);
            check(rc[0].novelty < rf[0].novelty,
                  "candidate close to an existing plan has lower novelty");
            check(rc[0].score < rf[0].score,
                  "lower novelty lowers the score at equal value and feasibility");
        }
        check(cyber::invent::novelty_distance("dynamic project adapter mission compiler",
                                              kSignatures) <
                  cyber::invent::novelty_distance("tesseract braid invariant closure plasma",
                                                  kSignatures),
              "novelty_distance reports the measured distance");
    }

    // 8. Unified delta: one best per cluster, stable SHA.
    {
        std::vector<Seed> seeds = {
            make_seed("u1", "gap", "alpha gap in control plane", "src/control/plan_gaps.cpp", {},
                      "L2"),
            make_seed("u2", "failure", "beta failure in control plane",
                      "src/control/plan_gaps.cpp", {}, "L2"),
            make_seed("u3", "prompt-theme", "gamma theme in kg", "src/kg/macro_graph.cpp", {},
                      "L4"),
        };
        const std::vector<Candidate> candidates = cyber::invent::invent(seeds, kSignatures);
        const ArchitectureDelta d1 = cyber::invent::unify(candidates);
        std::vector<Candidate> reversed = candidates;
        std::reverse(reversed.begin(), reversed.end());
        const ArchitectureDelta d2 = cyber::invent::unify(reversed);
        check(!d1.items.empty(), "unified delta has items");
        check(d1.items.size() == 2, "two clusters keep two items");
        check(d1.delta_sha256 == d2.delta_sha256, "delta SHA is stable under input order");
        check(d1.delta_sha256.size() == 64, "delta SHA is 64 hex characters");
        check(d1.id.rfind("DELTA-", 0) == 0, "delta id has the DELTA- prefix");

        bool unique = true;
        for (std::size_t i = 0; i < d1.items.size(); ++i) {
            for (std::size_t j = i + 1; j < d1.items.size(); ++j) {
                if (cyber::invent::cluster_key(d1.items[i]) ==
                    cyber::invent::cluster_key(d1.items[j])) {
                    unique = false;
                }
            }
        }
        check(unique, "unified delta keeps one best per cluster");
        bool sorted = true;
        for (std::size_t i = 1; i < d1.items.size(); ++i) {
            if (cyber::invent::cluster_key(d1.items[i - 1]) >
                cyber::invent::cluster_key(d1.items[i])) {
                sorted = false;
            }
        }
        check(sorted, "delta items are sorted by cluster key");
        const ArchitectureDelta d3 =
            cyber::invent::unify(cyber::invent::invent(seeds, kSignatures));
        check(d3.delta_sha256 == d1.delta_sha256, "two runs produce the same delta SHA");

        std::printf("\n-- candidate table --\n%s",
                    cyber::invent::candidate_table(candidates).c_str());
        std::printf("\n-- unified delta --\n%s\n", cyber::invent::delta_summary(d1).c_str());
    }

    // 9. Typed absence.
    {
        std::string nodata;
        check(cyber::invent::invent({}, kSignatures, 16, &nodata).empty(),
              "empty seeds invent nothing");
        check(nodata == "NODATA:no-seeds", "empty seeds are NODATA:no-seeds");

        const ArchitectureDelta empty = cyber::invent::unify({});
        check(empty.items.empty(), "empty delta has no items");
        check(empty.rationale == "NODATA:no-candidates", "empty delta is NODATA:no-candidates");
        check(empty.delta_sha256.size() == 64, "empty delta still has a defined SHA");

        std::string blank;
        check(cyber::invent::invent({make_seed("x", "gap", "   ")}, kSignatures, 16, &blank).empty(),
              "blank seed text invents nothing");
        check(blank == "NODATA:no-seed-text", "blank seed text is NODATA:no-seed-text");

        std::string no_corpus;
        const std::vector<Candidate> unmeasured = cyber::invent::invent(
            {make_seed("y", "gap", "some gap text", "src/control/plan_gaps.cpp")}, {}, 16,
            &no_corpus);
        check(!unmeasured.empty() && no_corpus == "NODATA:no-plan-corpus",
              "missing plan corpus is typed NODATA");
        bool all_nodata = true;
        for (const Candidate& c : unmeasured) {
            if (c.verdict != "NODATA:no-plan-corpus") all_nodata = false;
        }
        check(all_nodata, "unmeasured novelty is never reported as CANDIDATE");

        const std::vector<Candidate> macro_alone = cyber::invent::invent(
            {make_seed("m", "gap", "macro only", "src/control", {}, "L2", 1, Scale::Plane)},
            kSignatures);
        check(!macro_alone.empty() &&
                  macro_alone[0].decomposition == "NODATA:no-granular-seeds",
              "macro candidate without granular seeds is NODATA:no-granular-seeds");
    }

    // 10. Every MAG NodeKind maps to its Scale and yields a candidate at it.
    {
        bool all_mapped = true;
        bool all_invented = true;
        std::string detail;
        for (const cyber::arch::NodeKind kind : cyber::arch::kAllNodeKinds) {
            const Scale expected = cyber::invent::scale_for_node_kind(kind);
            cyber::arch::Node n;
            n.id = std::string("MAG-") + cyber::arch::node_kind_name(kind);
            n.name = n.id;
            n.kind = kind;
            n.evidence = cyber::arch::EvidenceState::NoData;
            n.evidence_reason = "no-receipt";
            n.master_plane = "L2";
            n.owning_plan = "02";
            n.attrs["target_file"] = "src/control/plan_gaps.cpp";
            const std::vector<Seed> seeds = cyber::invent::collect_mag_seeds({n}, {}, {});
            if (seeds.size() != 1 || seeds[0].scale != expected) all_mapped = false;
            const std::vector<Candidate> cands = cyber::invent::invent(seeds, kSignatures, 0);
            bool found = false;
            for (const Candidate& c : cands) {
                if (c.scale == expected) found = true;
            }
            if (!found) all_invented = false;
            detail += std::string(cyber::arch::node_kind_name(kind)) + "->" +
                      cyber::invent::scale_name(expected) + " ";
        }
        check(all_mapped, "every NodeKind maps to exactly one Scale");
        check(all_invented, "every NodeKind yields a candidate at its Scale");
        std::printf("scale map: %s\n", detail.c_str());
    }

    // 11. Hierarchical decomposition: macro -> >= 2 granular children with
    //     distinct targets and valid tests, bounded depth and node count.
    {
        std::vector<cyber::arch::Node> nodes(6);
        nodes[0].id = "P";
        nodes[0].name = "control-plane";
        nodes[0].kind = cyber::arch::NodeKind::Plane;
        nodes[0].evidence = cyber::arch::EvidenceState::NoData;
        nodes[0].evidence_reason = "no-receipt";
        nodes[0].master_plane = "L2";
        nodes[0].owning_plan = "02";
        nodes[0].attrs["target_file"] = "src/control";
        const char* ids[5] = {"F1", "F2", "C1", "FN1", "FL1"};
        const cyber::arch::NodeKind kinds[5] = {
            cyber::arch::NodeKind::SourceUnit, cyber::arch::NodeKind::SourceUnit,
            cyber::arch::NodeKind::Class,      cyber::arch::NodeKind::Function,
            cyber::arch::NodeKind::Field};
        const char* files[5] = {"src/control/plan_gaps.cpp", "src/control/self_ideation.cpp",
                                "src/control/plan_gaps.cpp", "src/control/plan_gaps.cpp",
                                "src/control/plan_gaps.cpp"};
        const char* symbols[5] = {"", "", "PlanGapIndex", "rank_gaps", "severity"};
        for (std::size_t i = 0; i < 5; ++i) {
            nodes[i + 1].id = ids[i];
            nodes[i + 1].name = ids[i];
            nodes[i + 1].kind = kinds[i];
            nodes[i + 1].evidence = cyber::arch::EvidenceState::NoData;
            nodes[i + 1].evidence_reason = "no-receipt";
            nodes[i + 1].master_plane = "L2";
            nodes[i + 1].owning_plan = "02";
            nodes[i + 1].attrs["target_file"] = files[i];
            nodes[i + 1].attrs["symbol"] = symbols[i];
        }
        const std::vector<Seed> seeds = cyber::invent::collect_mag_seeds(nodes, {}, {});
        const std::vector<Candidate> roots = cyber::invent::invent(seeds, kSignatures, 0);
        const Candidate* plane_root = find_plane_root(roots);
        check(plane_root != nullptr, "a macro candidate decomposes into >=2 granular children");
        if (plane_root != nullptr) {
            check(plane_root->decomposition.rfind("DECOMPOSED:", 0) == 0,
                  "macro candidate records DECOMPOSED:n");
            bool distinct = true;
            bool valid_tests = true;
            bool deeper = true;
            for (std::size_t i = 0; i < plane_root->children.size(); ++i) {
                const Candidate& ch = plane_root->children[i];
                if (cyber::invent::scale_rank(ch.scale) <=
                    cyber::invent::scale_rank(plane_root->scale)) {
                    deeper = false;
                }
                if (ch.acceptance_test.find("metric=") == std::string::npos ||
                    ch.acceptance_test.find("control=") == std::string::npos ||
                    ch.acceptance_test.find("threshold=") == std::string::npos) {
                    valid_tests = false;
                }
                for (std::size_t j = i + 1; j < plane_root->children.size(); ++j) {
                    if (cyber::invent::cluster_key(ch) ==
                        cyber::invent::cluster_key(plane_root->children[j])) {
                        distinct = false;
                    }
                }
            }
            check(distinct, "granular children have distinct targets");
            check(valid_tests, "granular children carry metric/control/threshold tests");
            check(deeper, "granular children are at a deeper scale");
            check(tree_depth(*plane_root) <= cyber::invent::kMaxTreeDepth,
                  "tree depth is bounded");
            check(tree_nodes(*plane_root) <= cyber::invent::kMaxTreeNodes,
                  "tree node count is bounded");
        }

        std::printf("\n-- candidate tree table --\n%s\n",
                    cyber::invent::candidate_tree_table(roots).c_str());
    }

    // 12. Granular novelty is measured against the owning plan.
    {
        Seed in_plan = make_seed("gp1", "prompt-theme",
                                 "cybernetic control plane governor seven phase dag",
                                 "src/control/plan_gaps.cpp", {}, {}, 1, Scale::Function);
        in_plan.plan = "02";
        Seed off_plan = make_seed("gp2", "prompt-theme", "tesseract braid plasma closure",
                                  "src/control/plan_gaps.cpp", {}, {}, 1, Scale::Function);
        off_plan.plan = "02";
        const std::vector<Candidate> a = cyber::invent::invent({in_plan}, kSignatures);
        const std::vector<Candidate> b = cyber::invent::invent({off_plan}, kSignatures);
        check(!a.empty() && !b.empty(), "granular novelty fixture invents both");
        if (!a.empty() && !b.empty()) {
            std::printf("granular novelty in-plan=%.6f off-plan=%.6f\n", a[0].novelty,
                        b[0].novelty);
            check(a[0].novelty < b[0].novelty,
                  "a granular idea already in its plan has lower novelty");
        }
    }

    // 13. Dedupe across scales: same idea and target is one candidate.
    {
        const Seed file = make_seed("d1", "gap", "same idea across scales",
                                    "src/control/plan_gaps.cpp", {}, {}, 1, Scale::File);
        const Seed fn = make_seed("d2", "gap", "same idea across scales",
                                  "src/control/plan_gaps.cpp", {}, {}, 1, Scale::Function);
        std::size_t primary = 0;
        for (const Candidate& c : cyber::invent::invent({file, fn}, kSignatures)) {
            if (c.operator_name == "CLOSE-LOOP") ++primary;
        }
        check(primary == 1, "same idea and target across scales dedupes to one candidate");
    }

    // 14. Campaign portfolio: every kind, ranking, cap, determinism.
    {
        using cyber::invent::CampaignKind;
        using cyber::invent::ExistingCorpus;
        using cyber::invent::InventOptions;
        using cyber::invent::InventionSeed;

        const auto make_invention = [](CampaignKind kind, const std::string& id,
                                       const std::string& title, const std::string& mechanism,
                                       bool evidence = true, const std::string& kill = {}) {
            InventionSeed s;
            s.id = id;
            s.title = title;
            s.mechanism = mechanism;
            s.why_now = "available now";
            s.source = "test";
            s.kind = kind;
            if (evidence) s.evidence.push_back("fixture:" + id);
            s.kill_line = kill;
            return s;
        };

        ExistingCorpus corpus;
        corpus.entries.push_back({"plan", "01-adapter.md dynamic project adapter mission compiler"});
        corpus.entries.push_back({"recon", "R06 control bands viability kernel lyapunov governor"});

        std::vector<InventionSeed> all;
        for (const CampaignKind k : cyber::invent::kAllCampaignKinds) {
            const std::string name = cyber::invent::campaign_kind_name(k);
            all.push_back(make_invention(k, "seed-" + name, "invent a " + name + " mechanism",
                                         "novel " + name + " mechanism for the harness"));
        }

        InventOptions opts;
        opts.seeds = all;
        opts.corpus = corpus;
        opts.max_campaigns = 32;
        const std::vector<InventionSeed> campaigns = cyber::invent::invent(opts);

        std::vector<bool> covered(static_cast<std::size_t>(CampaignKind::Count), false);
        for (const InventionSeed& c : campaigns) {
            covered[static_cast<std::size_t>(c.kind)] = true;
        }
        bool all_covered = true;
        for (const CampaignKind k : cyber::invent::kAllCampaignKinds) {
            if (!covered[static_cast<std::size_t>(k)]) all_covered = false;
        }
        check(all_covered, "campaign portfolio covers every CampaignKind");

        bool canaries = true;
        bool retires = true;
        for (const InventionSeed& c : campaigns) {
            if (c.canary.empty()) canaries = false;
            if (c.retire.empty()) retires = false;
        }
        check(canaries, "every campaign carries a canary");
        check(retires, "every campaign carries a retire condition");

        bool ranked = true;
        for (std::size_t i = 1; i < campaigns.size(); ++i) {
            const auto& a = campaigns[i - 1].assessment;
            const auto& b = campaigns[i].assessment;
            if (a.expected_value < b.expected_value) {
                ranked = false;
            } else if (a.expected_value == b.expected_value && a.novelty < b.novelty) {
                ranked = false;
            } else if (a.expected_value == b.expected_value && a.novelty == b.novelty &&
                       campaigns[i - 1].id > campaigns[i].id) {
                ranked = false;
            }
        }
        check(ranked, "campaigns are ranked by expected value, novelty, id");

        const std::vector<InventionSeed> again = cyber::invent::invent(opts);
        bool identical = again.size() == campaigns.size();
        for (std::size_t i = 0; identical && i < campaigns.size(); ++i) {
            if (again[i].id != campaigns[i].id ||
                again[i].assessment.novelty != campaigns[i].assessment.novelty ||
                again[i].assessment.expected_value != campaigns[i].assessment.expected_value) {
                identical = false;
            }
        }
        check(identical, "two invent runs produce the same ranked campaigns");

        opts.max_campaigns = 3;
        check(cyber::invent::invent(opts).size() == 3, "max_campaigns caps the campaign list");
        opts.max_campaigns = 32;

        InventOptions one;
        one.seeds = {all.front()};
        one.corpus = corpus;
        one.max_campaigns = 32;
        std::vector<bool> one_covered(static_cast<std::size_t>(CampaignKind::Count), false);
        for (const InventionSeed& c : cyber::invent::invent(one)) {
            one_covered[static_cast<std::size_t>(c.kind)] = true;
        }
        bool one_all = true;
        for (const CampaignKind k : cyber::invent::kAllCampaignKinds) {
            if (!one_covered[static_cast<std::size_t>(k)]) one_all = false;
        }
        check(one_all, "one seed expands to the full portfolio");

        std::printf("\n-- campaign table --\n%s\n",
                    cyber::invent::campaign_table(campaigns).c_str());
    }

    // 15. Novelty is measured against the existing corpus; duplicates drop.
    {
        using cyber::invent::CampaignKind;
        using cyber::invent::ExistingCorpus;
        using cyber::invent::InventOptions;
        using cyber::invent::InventionSeed;

        ExistingCorpus corpus;
        corpus.entries.push_back({"plan", "proof calibration external validation"});
        corpus.entries.push_back({"recon", "tesseract braid scheduling"});

        InventionSeed dup;
        dup.id = "dup";
        dup.title = "proof calibration external validation";
        dup.mechanism = "repeat the existing plan";
        dup.why_now = "now";
        dup.source = "test";
        dup.kind = CampaignKind::Verification;
        dup.evidence.push_back("fixture:dup");

        InventionSeed fresh = dup;
        fresh.id = "fresh";
        fresh.title = "homology invariant barcodes for provenance";
        fresh.mechanism = "persistent homology over the receipt ledger";

        const cyber::invent::NoveltyScore sd = cyber::invent::score(dup, corpus);
        const cyber::invent::NoveltyScore sf = cyber::invent::score(fresh, corpus);
        check(sd.novelty < sf.novelty, "duplicate title has lower novelty");
        check(sd.novelty == 0.0, "exact duplicate scores zero novelty");
        check(!sd.nearest_existing.empty(), "nearest_existing names the corpus entry");
        check(sd.reason.rfind("DUPLICATE:", 0) == 0, "duplicate reason is typed");

        InventOptions opts;
        opts.seeds = {dup};
        opts.corpus = corpus;
        opts.complete_portfolio = false;
        check(cyber::invent::invent(opts).empty(), "duplicate campaign is dropped");
    }

    // 16. Frontier without evidence needs a pre-registered kill line.
    {
        using cyber::invent::CampaignKind;
        using cyber::invent::ExistingCorpus;
        using cyber::invent::InventOptions;
        using cyber::invent::InventionSeed;

        ExistingCorpus corpus;
        corpus.entries.push_back({"plan", "frontier substrate"});

        InventionSeed f;
        f.id = "frontier-1";
        f.title = "annealed qubo scheduling";
        f.mechanism = "anneal the schedule";
        f.why_now = "now";
        f.source = "test";
        f.kind = CampaignKind::Frontier;

        InventOptions opts;
        opts.seeds = {f};
        opts.corpus = corpus;
        opts.complete_portfolio = false;
        check(cyber::invent::invent(opts).empty(),
              "Frontier without evidence and without kill line is rejected");

        f.kill_line = "kill if the canary does not beat the matched control in 3 cycles";
        opts.seeds = {f};
        const std::vector<InventionSeed> allowed = cyber::invent::invent(opts);
        check(allowed.size() == 1, "Frontier without evidence is allowed with a kill line");
        if (!allowed.empty()) {
            check(!allowed[0].canary.empty() && !allowed[0].retire.empty(),
                  "Frontier campaign carries canary and retire condition");
        }
    }

    // 17. The expected-value MODEL formula is reproducible from public parts.
    {
        using cyber::invent::CampaignKind;
        using cyber::invent::ExistingCorpus;
        using cyber::invent::InventionSeed;

        ExistingCorpus corpus;
        corpus.entries.push_back({"plan", "unrelated corpus entry about storage"});

        InventionSeed s;
        s.id = "model-1";
        s.title = "adaptive lease rebalancing";
        s.mechanism = "move leases off the saturated shard";
        s.why_now = "the ledger shows contention";
        s.source = "test";
        s.kind = CampaignKind::Architecture;
        s.evidence = {"receipt:a", "receipt:b"};

        const cyber::invent::NoveltyScore a = cyber::invent::score(s, corpus);
        const cyber::invent::NoveltyScore b = cyber::invent::score(s, corpus);
        check(a.novelty == b.novelty && a.feasibility == b.feasibility &&
                  a.expected_value == b.expected_value,
              "score is reproducible for equal inputs");

        const double evidence_factor = std::min(1.0, 2.0 / 3.0);
        const double impact =
            cyber::invent::campaign_kind_prior(s.kind) * (0.5 + 0.5 * evidence_factor);
        const double expected =
            std::round(std::min(1.0, std::max(0.0,
                                             a.novelty * (0.5 + 0.5 * a.feasibility) * impact)) *
                       1e6) /
            1e6;
        check(std::abs(expected - a.expected_value) < 1e-9,
              "expected value follows the documented MODEL formula");
        check(a.expected_value <= a.novelty, "expected value never exceeds novelty");
        check(a.reason.rfind("MODEL:", 0) == 0, "measured score reason is MODEL");
    }

    // 18. Corpus loading reads real plan/recon files at runtime.
    {
        cyber::invent::CorpusPaths paths;
        paths.plans_dir = root + "/plans";
        paths.recon_dir = root + "/plans/recon";
        const cyber::invent::ExistingCorpus corpus = cyber::invent::load_existing_corpus(paths);
        check(!corpus.entries.empty(), "existing corpus reads plan/recon entries");
        check(corpus.read_sources.size() == 2, "both corpus paths are recorded as read");
        bool has_plan = false;
        bool has_recon = false;
        for (const cyber::invent::CorpusEntry& e : corpus.entries) {
            if (e.source == "plan") has_plan = true;
            if (e.source == "recon") has_recon = true;
        }
        check(has_plan && has_recon, "corpus carries plan and recon sources");
    }

    // 19. An external proposer (an LLM, a heuristic) proposes; the
    //     deterministic engine still validates, measures and ranks.
    {
        using cyber::invent::IdeationProposer;
        using cyber::invent::ProposedIdea;

        const Seed base = make_seed("prop-base", "gap", "proposer base gap about rank_gaps",
                                    "src/control/plan_gaps.cpp", "rank_gaps", "L2", 2,
                                    Scale::Function);

        ProposedIdea good;
        good.title = "Measure the proposer acceptance path";
        good.thesis = "the proposer must supply a falsifiable acceptance test";
        good.acceptance_test =
            "metric=unit test for propose_idea; control=HEAD without the patch; "
            "threshold=all N cases pass and a mutant is killed";
        good.target_file = "src/control/self_ideation.cpp";
        good.target_symbol = "propose_idea";
        good.scale = "Function";
        good.rationale = "the seed names rank_gaps";

        ProposedIdea no_test = good;
        no_test.title = "Idea without an acceptance test";
        no_test.target_symbol = "no_test_symbol";
        no_test.acceptance_test.clear();

        ProposedIdea duplicate = good;  // same target AND same thesis => duplicate

        ProposedIdea macro_a = good;
        macro_a.title = "Introduce an evidence ledger for ingest";
        macro_a.target_file.clear();
        macro_a.target_symbol.clear();
        macro_a.scale = "Plane";

        ProposedIdea macro_b = macro_a;
        macro_b.title = "Introduce a watermark for incremental ingest";

        ProposedIdea default_scale = good;
        default_scale.title = "Idea with no explicit scale";
        default_scale.target_symbol = "default_scale_symbol";
        default_scale.scale.clear();

        int calls = 0;
        const IdeationProposer proposer =
            [&](const std::vector<Seed>& seeds, std::size_t max_ideas, std::string* nodata) {
                ++calls;
                (void)seeds;
                (void)max_ideas;
                (void)nodata;
                return std::vector<ProposedIdea>{good, no_test, duplicate, default_scale,
                                                 macro_a, macro_b};
            };

        std::string nodata;
        const std::vector<Candidate> merged =
            cyber::invent::invent({base}, kSignatures, 16, &nodata, proposer);

        bool good_seen = false;
        bool default_seen = false;
        bool macro_a_seen = false;
        bool macro_b_seen = false;
        std::size_t propose_idea_targets = 0;
        for (const Candidate& c : merged) {
            if (c.operator_name != "PROPOSER") continue;
            if (c.title == good.title) good_seen = c.scale == Scale::Function;
            if (c.title == default_scale.title) default_seen = c.scale == Scale::Symbol;
            if (c.title == macro_a.title) macro_a_seen = true;
            if (c.title == macro_b.title) macro_b_seen = true;
            if (c.target_symbol == "propose_idea") ++propose_idea_targets;
        }
        check(calls == 1, "the proposer is called exactly once");
        check(good_seen, "a good proposal appears in the candidates at its named scale");
        check(default_seen, "a proposal without a scale defaults to Symbol");
        check(macro_a_seen && macro_b_seen,
              "macro proposals on the same empty target stay distinct ideas");
        check(nodata.find("NODATA:proposal:vacuous-acceptance") != std::string::npos,
              "a proposal without an acceptance test is rejected with a typed reason");
        check(nodata.find("NODATA:proposal:duplicate") != std::string::npos,
              "a duplicate target proposal is recorded as duplicate");
        check(propose_idea_targets == 1, "the duplicate proposal is deduped");

        const std::vector<Candidate> before = cyber::invent::invent({base}, kSignatures, 16);
        std::string empty_nodata;
        const std::vector<Candidate> after = cyber::invent::invent(
            {base}, kSignatures, 16, &empty_nodata, IdeationProposer{});
        bool same = before.size() == after.size();
        for (std::size_t i = 0; same && i < before.size(); ++i) {
            same = trees_equal(before[i], after[i]);
        }
        check(same, "an empty proposer reproduces the previous candidate set exactly");
    }

    // 20. Template-hijack ordering: LLM proposals claim their MAG nodes FIRST
    //     and templates only fill uncovered nodes. The legacy toggle reproduces
    //     the pre-fix template-first order so the fix is non-vacuous.
    {
        using cyber::invent::IdeationProposer;
        using cyber::invent::ProposedIdea;

        // Five MAG NoData nodes = five deterministic template candidates.
        std::vector<cyber::arch::Node> nodes(5);
        for (std::size_t i = 0; i < nodes.size(); ++i) {
            const std::string n = std::to_string(i);
            nodes[i].id = "MAG-" + n;
            nodes[i].name = "fixture-node-" + n;
            nodes[i].kind = cyber::arch::NodeKind::Function;
            nodes[i].evidence = cyber::arch::EvidenceState::NoData;
            nodes[i].evidence_reason = "no-receipt";
            nodes[i].master_plane = "L2";
            nodes[i].owning_plan = "02";
            nodes[i].attrs["target_file"] = "src/control/hijack_fixture_" + n + ".cpp";
            nodes[i].attrs["symbol"] = "hijack_symbol_" + n;
        }
        const std::vector<Seed> seeds = cyber::invent::collect_mag_seeds(nodes, {}, {});

        const auto make_idea = [](const std::string& title, const std::string& file,
                                  const std::string& symbol) {
            ProposedIdea idea;
            idea.title = title;
            idea.thesis = title + " closes a measured loop in the harness";
            idea.acceptance_test =
                "metric=surviving proposal count; control=template fallback count; "
                "threshold=every LLM proposal survives";
            idea.target_file = file;
            idea.target_symbol = symbol;
            idea.scale = "Function";
            idea.rationale = "fixture";
            idea.origin = "llm_frontier";
            return idea;
        };
        // Three LLM ideas over three of the five MAG nodes (distinct targets).
        const std::vector<ProposedIdea> llm = {
            make_idea("LLM frontier idea 0", "src/control/hijack_fixture_0.cpp",
                      "hijack_symbol_0"),
            make_idea("LLM frontier idea 1", "src/control/hijack_fixture_1.cpp",
                      "hijack_symbol_1"),
            make_idea("LLM frontier idea 2", "src/control/hijack_fixture_2.cpp",
                      "hijack_symbol_2"),
        };

        struct HijackFixture {
            bool legacy_template_first = false;  // the toggle under test
            std::vector<Seed> seeds;
            std::vector<ProposedIdea> llm;
        };
        const HijackFixture fixture{true, seeds, llm};

        // Legacy reference: templates first, then their target signatures
        // reject any proposal that touches the same node. This reproduces the
        // pre-fix order with public APIs only; it is evidence, not the shipped
        // path.
        if (fixture.legacy_template_first) {
            const std::vector<Candidate> legacy_templates =
                cyber::invent::invent(fixture.seeds, kSignatures, 0);
            std::set<std::string> legacy_taken;
            for (const Candidate& t : legacy_templates) {
                const std::string line = t.target_line == "NODATA:line-unresolved"
                                             ? std::string{}
                                             : t.target_line;
                legacy_taken.insert(t.target_file + "|" + t.target_symbol + "|" + line + "|" +
                                    t.enclosing);
            }
            std::size_t legacy_rejected = 0;
            for (const ProposedIdea& idea : fixture.llm) {
                if (legacy_taken.count(idea.target_file + "|" + idea.target_symbol + "||") != 0) {
                    ++legacy_rejected;
                }
            }
            check(legacy_taken.size() == 5,
                  "the five MAG nodes are exactly the template target set: " +
                      std::to_string(legacy_taken.size()));
            check(legacy_rejected == fixture.llm.size(),
                  "LEGACY template-first order rejects every LLM idea as a target "
                  "duplicate: " +
                      std::to_string(legacy_rejected) + "/" +
                      std::to_string(fixture.llm.size()));
        }

        const IdeationProposer proposer =
            [ideas = fixture.llm](const std::vector<Seed>&, std::size_t, std::string*) {
                return ideas;
            };
        std::string nodata;
        const std::vector<Candidate> ranked =
            cyber::invent::invent(fixture.seeds, kSignatures, 0, &nodata, proposer);

        std::set<std::string> proposal_targets;
        std::size_t proposals = 0;
        std::size_t templates = 0;
        std::size_t last_proposal = 0;
        std::size_t first_template = ranked.size();
        bool origins_ok = true;
        for (std::size_t i = 0; i < ranked.size(); ++i) {
            const Candidate& c = ranked[i];
            if (c.operator_name == "PROPOSER") {
                ++proposals;
                last_proposal = i;
                if (c.origin != "llm_frontier") origins_ok = false;
                proposal_targets.insert(c.target_file + "|" + c.target_symbol);
            } else {
                ++templates;
                if (i < first_template) first_template = i;
                if (c.origin != "template_fallback") origins_ok = false;
            }
        }
        check(nodata.find("NODATA:proposal:duplicate") == std::string::npos,
              "no LLM idea is rejected as a duplicate: " + nodata);
        check(proposals == fixture.llm.size(),
              "all three LLM ideas survive: " + std::to_string(proposals));
        check(templates >= 1 && templates < 5,
              "templates are reduced to the uncovered nodes: " + std::to_string(templates));
        check(first_template < ranked.size() && last_proposal < first_template,
              "every LLM idea is ranked strictly ahead of every template");
        check(origins_ok, "surviving candidates carry llm_frontier / template_fallback origins");
        bool templates_uncovered = true;
        for (const Candidate& c : ranked) {
            if (c.operator_name == "PROPOSER") continue;
            if (proposal_targets.count(c.target_file + "|" + c.target_symbol) != 0) {
                templates_uncovered = false;
            }
        }
        check(templates_uncovered, "no template re-ideates a node an LLM idea covered");
    }

    // 21. Dedupe identity: macro ideas with no target are keyed on the full
    //     title (never "|||"), while an identical (file, symbol, title-slug)
    //     still dedupes.
    {
        using cyber::invent::IdeationProposer;
        using cyber::invent::ProposedIdea;

        const auto macro = [](const std::string& title) {
            ProposedIdea idea;
            idea.title = title;
            idea.thesis = title + " is a macro architecture change";
            idea.acceptance_test =
                "metric=accepted macro proposals; control=the legacy pipe key; "
                "threshold=both distinct titles survive";
            idea.target_file.clear();
            idea.target_symbol.clear();
            idea.scale = "Component";
            idea.rationale = "macro fixture";
            idea.origin = "llm_frontier";
            return idea;
        };
        const Seed base = make_seed("macro-base", "gap", "macro gap in the control plane",
                                    "src/control/plan_gaps.cpp", {}, "L2", 1, Scale::Component);
        const auto run = [&](const std::vector<ProposedIdea>& ideas, std::string* nodata) {
            return cyber::invent::invent(
                {base}, kSignatures, 0, nodata,
                IdeationProposer([ideas](const std::vector<Seed>&, std::size_t,
                                         std::string*) { return ideas; }));
        };

        std::string distinct_nodata;
        const std::vector<Candidate> distinct =
            run({macro("Introduce an evidence ledger for ingest"),
                 macro("Introduce a watermark for incremental ingest")}, &distinct_nodata);
        std::size_t macro_survivors = 0;
        for (const Candidate& c : distinct) {
            if (c.operator_name == "PROPOSER" && c.target_file.empty() &&
                c.target_symbol.empty()) {
                ++macro_survivors;
            }
        }
        check(macro_survivors == 2,
              "two empty-target macro ideas with different titles both survive: " +
                  std::to_string(macro_survivors));
        check(distinct_nodata.find("NODATA:proposal:duplicate") == std::string::npos,
              "distinct macro titles never collide on a pipe key: " + distinct_nodata);

        /* Titles that differ only in a one-character token: a four-token slug
         * drops it, the full title key does not, so both macro ideas survive. */
        std::string short_nodata;
        const std::vector<Candidate> short_pair =
            run({macro("Macro architecture idea 0"),
                 macro("Macro architecture idea 1")}, &short_nodata);
        std::size_t short_survivors = 0;
        for (const Candidate& c : short_pair) {
            if (c.operator_name == "PROPOSER") ++short_survivors;
        }
        check(short_survivors == 2,
              "macro titles differing only by a short token both survive: " +
                  std::to_string(short_survivors));
        check(short_nodata.find("NODATA:proposal:duplicate") == std::string::npos,
              "short-token macro titles never collide: " + short_nodata);

        std::string same_nodata;
        const std::vector<Candidate> same =
            run({macro("Introduce an evidence ledger for ingest"),
                 macro("Introduce an evidence ledger for ingest")}, &same_nodata);
        std::size_t same_survivors = 0;
        for (const Candidate& c : same) {
            if (c.operator_name == "PROPOSER") ++same_survivors;
        }
        check(same_survivors == 1, "an identical macro identity still dedupes");
        check(same_nodata.find("NODATA:proposal:duplicate") != std::string::npos,
              "the identical macro identity is reported as a duplicate");

        ProposedIdea targeted = macro("Targeted idea");
        targeted.target_file = "src/control/plan_gaps.cpp";
        targeted.target_symbol = "rank_gaps";
        targeted.scale = "Function";
        std::string targeted_nodata;
        const std::vector<Candidate> targeted_out =
            run({targeted, targeted}, &targeted_nodata);
        std::size_t targeted_survivors = 0;
        for (const Candidate& c : targeted_out) {
            if (c.operator_name == "PROPOSER") ++targeted_survivors;
        }
        check(targeted_survivors == 1,
              "an identical (file, symbol, slug) targeted idea still dedupes");
    }

    // 22. No static ideation ceilings: 200 distinct proposals and 12 prompt
    //     themes are all kept (the old 16-candidate / 8-theme caps would cut
    //     them).
    {
        using cyber::invent::IdeationProposer;
        using cyber::invent::ProposedIdea;
        using cyber::invent::PromptTheme;

        std::vector<Seed> seeds;
        std::vector<ProposedIdea> ideas;
        seeds.reserve(200);
        ideas.reserve(200);
        for (int i = 0; i < 200; ++i) {
            const std::string n = std::to_string(i);
            seeds.push_back(make_seed("bulk-" + n, "gap", "bulk gap " + n,
                                      "src/bulk/file_" + n + ".cpp", "bulk_symbol_" + n, "L2",
                                      1, Scale::Symbol));
            ProposedIdea idea;
            idea.title = "Bulk proposal " + n;
            idea.thesis = "proposal " + n + " must not be truncated by a static cap";
            idea.acceptance_test =
                "metric=kept proposals; control=the old 16 cap; threshold=all 200 survive";
            idea.target_file = "src/bulk/file_" + n + ".cpp";
            idea.target_symbol = "bulk_symbol_" + n;
            idea.scale = "Symbol";
            idea.rationale = "bulk fixture";
            idea.origin = "llm_frontier";
            ideas.push_back(std::move(idea));
        }
        std::string bulk_nodata;
        const std::vector<Candidate> unbounded = cyber::invent::invent(
            seeds, kSignatures, 0, &bulk_nodata,
            IdeationProposer([ideas](const std::vector<Seed>&, std::size_t,
                                     std::string*) { return ideas; }));
        std::size_t kept = 0;
        for (const Candidate& c : unbounded) {
            if (c.operator_name == "PROPOSER") ++kept;
        }
        check(kept == 200, "200 distinct LLM proposals survive with max_candidates=0: " +
                               std::to_string(kept));

        const std::vector<Candidate> defaulted = cyber::invent::invent(
            seeds, kSignatures, 0, nullptr,
            IdeationProposer([ideas](const std::vector<Seed>&, std::size_t,
                                     std::string*) { return ideas; }));
        std::size_t default_kept = 0;
        for (const Candidate& c : defaulted) {
            if (c.operator_name == "PROPOSER") ++default_kept;
        }
        check(default_kept == 200,
              "the default invocation is unbounded (no static 16-candidate cap): " +
                  std::to_string(default_kept));

        std::vector<PromptTheme> themes;
        for (int i = 0; i < 12; ++i) {
            const std::string n = std::to_string(i);
            themes.push_back({"Theme " + n, "domain-" + n, "prompt:" + n});
        }
        const std::vector<Seed> theme_seeds = cyber::invent::collect_prompt_theme_seeds(themes);
        check(theme_seeds.size() == 12,
              "all 12 prompt themes become seeds (no themes>=8 cut): " +
                  std::to_string(theme_seeds.size()));
        const std::vector<Candidate> theme_candidates =
            cyber::invent::invent(theme_seeds, kSignatures);
        check(theme_candidates.size() >= 12,
              "all 12 theme seeds yield candidates: " +
                  std::to_string(theme_candidates.size()));
    }

    std::printf("\n%s (%d failure%s)\n", failures == 0 ? "PASS" : "FAIL", failures,
                failures == 1 ? "" : "s");
    return failures == 0 ? 0 : 1;
}
