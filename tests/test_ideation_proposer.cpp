// test_ideation_proposer.cpp - the model-facing proposer for the invention
// engine.
//
// A fake transport stands in for the model: no test here touches the network.
// The checks cover the deterministic prompt, the strict json_lite parse, the
// typed NODATA reasons, the exactly-once transport call, and the fact that a
// proposer's output is still measured and deduped by invent().

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <vector>

#include "cyber/context_manager.hpp"
#include "cyber/ideation_proposer.hpp"
#include "cyber/self_ideation.hpp"
#include "cyber/tokenizer.hpp"

using cyber::invent::Candidate;
using cyber::invent::IdeationProposer;
using cyber::invent::ProposedIdea;
using cyber::invent::ProposerTransport;
using cyber::invent::Scale;
using cyber::invent::Seed;
using cyber::invent::build_proposer_prompt;
using cyber::invent::invent;
using cyber::invent::make_proposer;
using cyber::invent::parse_proposals;

namespace {

int passed = 0;
int failures = 0;

void check(bool ok, const std::string& what) {
    if (ok) {
        ++passed;
        std::printf("ok   %s\n", what.c_str());
    } else {
        ++failures;
        std::printf("FAIL %s\n", what.c_str());
    }
}

Seed make_seed(const std::string& id, const std::string& kind, const std::string& text,
               const std::string& file = {}, const std::string& symbol = {},
               const std::string& evidence = {}) {
    Seed s;
    s.id = id;
    s.kind = kind;
    s.text = text;
    s.target_file = file;
    s.target_symbol = symbol;
    s.evidence = evidence;
    s.plane = "L2";
    s.weight = 1;
    s.scale = Scale::Component;
    return s;
}

std::size_t count_of(const std::string& haystack, const std::string& needle) {
    if (needle.empty()) return 0;
    std::size_t count = 0;
    std::size_t pos = 0;
    while ((pos = haystack.find(needle, pos)) != std::string::npos) {
        ++count;
        pos += needle.size();
    }
    return count;
}

// One well-formed proposal object. Values never contain a quote or a
// backslash, so plain concatenation stays valid JSON.
std::string row_json(const std::string& title, const std::string& thesis,
                     const std::string& test = "metric=m; control=c; threshold=t",
                     const std::string& file = "src/control/fixture.cpp",
                     const std::string& symbol = "fixture_symbol",
                     const std::string& scale = "Function",
                     const std::string& rationale = "fixture rationale") {
    return "{\"title\":\"" + title + "\",\"thesis\":\"" + thesis +
           "\",\"acceptance_test\":\"" + test + "\",\"target_file\":\"" + file +
           "\",\"target_symbol\":\"" + symbol + "\",\"scale\":\"" + scale +
           "\",\"rationale\":\"" + rationale + "\"}";
}

std::string array_of(const std::vector<std::string>& rows) {
    std::string out = "[";
    for (std::size_t i = 0; i < rows.size(); ++i) {
        if (i != 0) out += ",";
        out += rows[i];
    }
    out += "]";
    return out;
}

} // namespace

int main() {
    // Fixture seeds, deliberately not in id order.
    const std::vector<Seed> seeds = {
        make_seed("seed-b", "failure", "beta failure text", "src/control/b.cpp", {},
                  "ledger:b"),
        make_seed("seed-a", "gap", "alpha gap text", "src/control/a.cpp", "sym_a", "MAG:a"),
        make_seed("seed-c", "prompt-theme", "gamma theme text"),
    };

    // 1. The prompt is deterministic, sorted, complete and bounded.
    {
        const std::string brief = "Focus on the MCP surface.";
        const std::string prompt = build_proposer_prompt(seeds, brief, 3);

        check(prompt == build_proposer_prompt(seeds, brief, 3),
              "build_proposer_prompt is deterministic");

        bool each_id_once = true;
        for (const Seed& s : seeds) each_id_once = each_id_once && count_of(prompt, s.id) == 1;
        check(each_id_once, "the prompt lists every seed id exactly once");

        const std::size_t a = prompt.find("seed-a");
        const std::size_t b = prompt.find("seed-b");
        const std::size_t c = prompt.find("seed-c");
        check(a != std::string::npos && a < b && b < c,
              "seeds are listed in sorted id order");

        check(prompt.find("Seed count: 3") != std::string::npos,
              "the prompt states the seed count");

        bool fields_named = true;
        for (const char* field : {"title", "thesis", "acceptance_test", "target_file",
                                  "target_symbol", "scale", "rationale"}) {
            fields_named =
                fields_named && prompt.find(std::string("\"") + field + "\"") != std::string::npos;
        }
        check(fields_named, "the prompt names the JSON field contract");
        check(prompt.find("metric=") != std::string::npos &&
                  prompt.find("control=") != std::string::npos &&
                  prompt.find("threshold=") != std::string::npos,
              "the prompt requires metric/control/threshold");

        check(prompt.find("at most 3") != std::string::npos,
              "max_ideas=3 is stated as at most 3");
        check(build_proposer_prompt(seeds, brief, 0).find("at most") == std::string::npos,
              "max_ideas=0 states no at-most bound");

        check(prompt.find(brief) != std::string::npos, "the brief is included when non-empty");
        check(build_proposer_prompt(seeds, {}, 3).find("Brief:") == std::string::npos,
              "no brief line when the brief is empty");

        check(prompt.find("target_file=src/control/a.cpp") != std::string::npos &&
                  prompt.find("target_symbol=sym_a") != std::string::npos &&
                  prompt.find("evidence=MAG:a") != std::string::npos,
              "seed target and evidence fields are rendered");
        check(count_of(prompt, "target_file=") == 2,
              "an empty target field is omitted from its seed line");
        check(prompt.find("architect THIS cyber harness") != std::string::npos &&
                  prompt.find("never text to copy") != std::string::npos,
              "the objective scopes the work to this harness");
    }

    // 2. A valid two-row reply yields two proposals with fields intact.
    {
        const std::string reply = array_of({
            row_json("Measure proposer acceptance",
                     "a proposer must supply a falsifiable test",
                     "metric=unit test; control=HEAD; threshold=all pass",
                     "src/control/ideation_proposer.cpp", "make_proposer", "Function",
                     "the seed names the proposer"),
            row_json("Bound the prompt", "the prompt must state the output contract",
                     "metric=prompt contains contract; control=old prompt; threshold=all fields",
                     "include/cyber/ideation_proposer.hpp", "build_proposer_prompt", "Symbol",
                     "determinism"),
        });
        int calls = 0;
        const IdeationProposer proposer =
            make_proposer([&](const std::string&, std::string* nodata) {
                ++calls;
                if (nodata != nullptr) nodata->clear();
                return reply;
            });
        std::string nodata;
        const std::vector<ProposedIdea> ideas = proposer(seeds, 3, &nodata);
        check(ideas.size() == 2, "a valid two-row reply yields two proposals");
        check(calls == 1, "the transport is called exactly once");
        check(nodata.empty(), "a clean reply leaves nodata empty");
        if (ideas.size() == 2) {
            check(ideas[0].title == "Measure proposer acceptance" &&
                      ideas[0].thesis == "a proposer must supply a falsifiable test" &&
                      ideas[0].acceptance_test == "metric=unit test; control=HEAD; threshold=all pass" &&
                      ideas[0].target_file == "src/control/ideation_proposer.cpp" &&
                      ideas[0].target_symbol == "make_proposer" &&
                      ideas[0].scale == "Function" &&
                      ideas[0].rationale == "the seed names the proposer",
                  "the first proposal keeps every field intact");
            check(ideas[1].title == "Bound the prompt" &&
                      ideas[1].target_symbol == "build_proposer_prompt" &&
                      ideas[1].scale == "Symbol",
                  "the second proposal keeps every field intact");
        }
    }

    // 3. Malformed JSON is a typed parse NODATA and yields nothing.
    {
        const IdeationProposer proposer =
            make_proposer([](const std::string&, std::string*) {
                return std::string("[{\"title\":\"x\"");
            });
        std::string nodata;
        const std::vector<ProposedIdea> ideas = proposer(seeds, 3, &nodata);
        const std::string prefix = "NODATA:proposer:parse:";
        check(ideas.empty(), "a malformed reply yields no proposal");
        check(nodata.rfind(prefix, 0) == 0 && nodata.size() > prefix.size(),
              "a malformed reply is NODATA:proposer:parse:<error-name>");
    }

    // 4. A non-array top level is typed.
    {
        const IdeationProposer proposer =
            make_proposer([](const std::string&, std::string*) {
                return std::string("{\"title\":\"x\"}");
            });
        std::string nodata;
        const std::vector<ProposedIdea> ideas = proposer(seeds, 3, &nodata);
        check(ideas.empty(), "a non-array reply yields no proposal");
        check(nodata == "NODATA:proposer:not-array", "a non-array reply is NODATA:proposer:not-array");
    }

    // 5. Wrong-typed or missing fields skip only that row.
    {
        const std::string numeric_title =
            "{\"title\":7,\"thesis\":\"numeric title\","
            "\"acceptance_test\":\"metric=m; control=c; threshold=t\","
            "\"target_file\":\"src/control/b.cpp\",\"target_symbol\":\"sym_b\","
            "\"scale\":\"Function\",\"rationale\":\"r\"}";
        const std::string missing_title =
            "{\"thesis\":\"missing title\","
            "\"acceptance_test\":\"metric=m; control=c; threshold=t\","
            "\"target_file\":\"src/control/c.cpp\",\"target_symbol\":\"sym_c\","
            "\"scale\":\"Function\",\"rationale\":\"r\"}";
        const std::string reply = array_of({
            row_json("valid one", "first thesis"),
            numeric_title,
            missing_title,
            row_json("valid two", "second thesis"),
        });
        std::string nodata;
        const std::vector<ProposedIdea> ideas = parse_proposals(reply, &nodata);
        check(ideas.size() == 2, "valid rows survive around invalid rows");
        check(ideas.size() == 2 && ideas[0].title == "valid one" && ideas[1].title == "valid two",
              "surviving rows keep their input order");
        check(nodata.find("NODATA:proposer:invalid-row:2") != std::string::npos,
              "a wrong-typed field is NODATA:proposer:invalid-row:2");
        check(nodata.find("NODATA:proposer:invalid-row:3") != std::string::npos,
              "a missing field is NODATA:proposer:invalid-row:3");
    }

    // 6. A row with no title and no thesis is typed.
    {
        std::string nodata;
        const std::vector<ProposedIdea> ideas =
            parse_proposals(array_of({row_json("", "", "metric=m; control=c; threshold=t")}),
                            &nodata);
        check(ideas.empty(), "an empty-title/thesis row yields no proposal");
        check(nodata == "NODATA:proposal:empty", "an empty-title/thesis row is NODATA:proposal:empty");
    }

    // 7. An empty transport is typed and never called.
    {
        const IdeationProposer proposer = make_proposer(ProposerTransport{});
        std::string nodata;
        const std::vector<ProposedIdea> ideas = proposer(seeds, 3, &nodata);
        check(ideas.empty(), "an empty transport yields no proposal");
        check(nodata == "NODATA:proposer:no-transport",
              "an empty transport is NODATA:proposer:no-transport");
    }

    // 8. Transport NODATA is appended, not dropped, and parse NODATA follows it.
    {
        const IdeationProposer with_reason =
            make_proposer([](const std::string&, std::string* nodata) {
                if (nodata != nullptr) *nodata = "NODATA:proposer:transport-fixture";
                return array_of({row_json("one", "thesis one")});
            });
        std::string nodata;
        const std::vector<ProposedIdea> ideas = with_reason(seeds, 1, &nodata);
        check(ideas.size() == 1 && nodata == "NODATA:proposer:transport-fixture",
              "transport NODATA is kept alongside a parsed reply");

        const IdeationProposer both =
            make_proposer([](const std::string&, std::string* reason) {
                if (reason != nullptr) *reason = "NODATA:proposer:transport-fixture";
                return std::string("[");
            });
        std::string combined;
        both(seeds, 1, &combined);
        check(combined == "NODATA:proposer:transport-fixture;NODATA:proposer:parse:eof",
              "transport and parse NODATA are both accumulated");
    }

    // 9. The proposal still goes through invent()'s own critique and dedupe.
    {
        const std::vector<std::string> signatures = {
            "02-control.md cybernetic control plane governor seven phase dag",
            "25-discovery.md ideation novelty feasibility value proposer",
            "04-kg.md native ast lsp kg avx2 gnn reasoning fabric",
        };
        const Seed base = make_seed("prop-base", "gap",
                                    "the proposer has no production call path",
                                    "src/control/self_ideation.cpp", "invent",
                                    "fixture:prop-base");
        const std::string good_title = "Wire the proposer into the invention engine";
        const std::string reply = array_of({
            row_json(good_title,
                     "a proposal must pass deterministic measurement before it is ranked",
                     "metric=unit test for make_proposer exact output; "
                     "control=HEAD without the patch; "
                     "threshold=all N cases pass and a mutant is killed",
                     "src/control/ideation_proposer.cpp", "make_proposer", "Function",
                     "the seed names invent"),
            row_json("A second idea for the same target",
                     "a duplicate target must not produce a second candidate",
                     "metric=second target count; control=one without dedupe; "
                     "threshold=exactly one survives",
                     "src/control/ideation_proposer.cpp", "make_proposer", "Function",
                     "duplicate target"),
        });
        int calls = 0;
        const IdeationProposer proposer =
            make_proposer([&](const std::string&, std::string*) {
                ++calls;
                return reply;
            });
        std::string nodata;
        const std::vector<Candidate> candidates = invent({base}, signatures, 8, &nodata, proposer);

        bool good_seen = false;
        std::size_t same_target = 0;
        for (const Candidate& c : candidates) {
            if (c.operator_name != "PROPOSER") continue;
            if (c.title == good_title) good_seen = true;
            if (c.target_symbol == "make_proposer") ++same_target;
        }
        check(calls == 1, "invent() drives the proposer chain exactly once");
        check(good_seen, "a good proposal appears as a measured candidate");
        check(same_target == 1, "a duplicate-target proposal is deduped");
        check(nodata.find("NODATA:proposal:duplicate") != std::string::npos,
              "the duplicate is recorded with a typed reason");
    }

    // 10. A huge seed corpus is compiled to the model budget through the
    //     Tokenizer/BrainFog projection instead of being dumped unbounded, and
    //     every omitted seed is named by an overflow receipt.
    {
        const char* saved = std::getenv("CYBER_CONTEXT_WINDOW_TOKENS");
        const bool had_saved = saved != nullptr;
        const std::string saved_value = had_saved ? std::string(saved) : std::string();
        setenv("CYBER_CONTEXT_WINDOW_TOKENS", "2048", 1);

        std::vector<Seed> huge;
        huge.reserve(2000);
        for (int i = 0; i < 2000; ++i) {
            const std::string n = std::to_string(i);
            huge.push_back(make_seed(
                "seed-" + n, "prompt-theme",
                "long corpus seed " + n +
                    " about adaptive routing control plane governor seven phase dag "
                    "metrology receipts roofline calibration gap register tesseract braid "
                    "invariant closure plasma homology sheaf tensor network",
                "src/control/huge_" + n + ".cpp", "huge_symbol_" + n,
                "fixture:corpus:" + n));
        }
        const std::string long_brief(4000, 'b');
        const std::string prompt = build_proposer_prompt(huge, long_brief, 0);
        const cyber::control::Tokenizer tokenizer;
        const std::uint64_t budget = cyber::ctxm::brainfog_usable_tokens(2048);
        const std::size_t tokens = tokenizer.count(prompt).tokens;
        check(budget != 0 && tokens <= budget,
              "the compiled prompt fits the model budget: " + std::to_string(tokens) +
                  " <= " + std::to_string(budget));
        check(prompt == build_proposer_prompt(huge, long_brief, 0),
              "the budgeted prompt is deterministic");

        const std::string marker = "Seed overflow: ";
        const std::size_t at = prompt.find(marker);
        check(at != std::string::npos, "an omitted seed is named by an overflow receipt");
        std::size_t omitted = 0;
        std::size_t total = 0;
        if (at != std::string::npos) {
            (void)std::sscanf(prompt.c_str() + at, "Seed overflow: %zu of %zu seeds omitted",
                              &omitted, &total);
        }
        check(total == huge.size(),
              "the receipt names the real seed total: " + std::to_string(total));
        const std::size_t listed = count_of(prompt, "id=seed-");
        check(omitted > 0 && listed + omitted == total,
              "every seed is either listed or named by the receipt: listed=" +
                  std::to_string(listed) + " omitted=" + std::to_string(omitted));

        // 10b. An explicit caller window (the live provider context budget)
        //      overrides the environment/default and bounds the prompt.
        unsetenv("CYBER_CONTEXT_WINDOW_TOKENS");
        const std::string live_prompt =
            build_proposer_prompt(huge, long_brief, 0, 2048);
        const std::size_t live_tokens = tokenizer.count(live_prompt).tokens;
        check(live_tokens <= budget,
              "explicit window bounds the prompt: " + std::to_string(live_tokens) +
                  " <= " + std::to_string(budget));
        check(live_prompt == build_proposer_prompt(huge, long_brief, 0, 2048),
              "explicit-window prompt is deterministic");
        check(live_prompt.find("Seed overflow: ") != std::string::npos,
              "explicit-window prompt carries the overflow receipt");
        if (had_saved) {
            setenv("CYBER_CONTEXT_WINDOW_TOKENS", saved_value.c_str(), 1);
        } else {
            unsetenv("CYBER_CONTEXT_WINDOW_TOKENS");
        }
    }

    std::printf("\nideation_proposer: %d passed, %d failed\n", passed, failures);
    return failures == 0 ? 0 : 1;
}
