#include "cyber/flow_graph.hpp"

#include "scratch_root.hpp"
#include "harness_root.hpp"

#include <algorithm>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <set>
#include <string>
#include <vector>

using namespace cyber::arch;

namespace {

test_support::ScratchRoot g_scratch;
const std::string kScratch = g_scratch.path().string();

int g_checks = 0;
int g_failed = 0;

void check(bool cond, const char* msg) {
    ++g_checks;
    if (!cond) {
        ++g_failed;
        std::fprintf(stderr, "[FAIL] %s\n", msg);
    }
}

bool has(const std::vector<std::string>& v, const std::string& s) {
    for (const std::string& x : v) {
        if (x == s) return true;
    }
    return false;
}

bool has_call_edge(const MacroArchGraph& g, const std::string& from, const std::string& to) {
    for (const Edge* e : g.edges()) {
        if (e->from == from && e->to == to && e->kind == EdgeKind::DependsOn &&
            e->attrs.find("relation") != e->attrs.end() &&
            e->attrs.at("relation") == "calls") {
            return true;
        }
    }
    return false;
}

void write_file(const std::string& path, const std::string& content) {
    std::ofstream out(path, std::ios::binary);
    out << content;
}

std::size_t count_kind(const std::vector<EntryPoint>& eps, EntryKind kind) {
    std::size_t n = 0;
    for (const EntryPoint& e : eps) {
        if (e.kind == kind) ++n;
    }
    return n;
}

std::size_t count_node_kind(const MacroArchGraph& g, NodeKind kind) {
    std::size_t n = 0;
    for (const Node* node : g.nodes()) {
        if (node->kind == kind) ++n;
    }
    return n;
}

std::size_t count_edges(const MacroArchGraph& g, EdgeKind kind, const std::string& relation) {
    std::size_t n = 0;
    for (const Edge* e : g.edges()) {
        if (e->kind != kind) continue;
        const auto it = e->attrs.find("relation");
        if (it != e->attrs.end() && it->second == relation) ++n;
    }
    return n;
}

bool has_edge(const MacroArchGraph& g, EdgeKind kind, const std::string& from,
              const std::string& to) {
    for (const Edge* e : g.edges()) {
        if (e->kind == kind && e->from == from && e->to == to) return true;
    }
    return false;
}

bool same(const std::vector<std::string>& a, const std::vector<std::string>& b) {
    return a == b;
}

// Runs detect_entrypoints over a synthetic repo holding exactly one file, and
// returns the entrypoint names of `kind` in entry order. This is the public
// window onto the literal collector: for src/surfaces/cyberd.cpp it reports the
// daemon flags the collector extracted, for cyber_mcp.cpp the harness_* tools.
std::vector<std::string> entry_names(const std::string& root, const std::string& rel,
                                    EntryKind kind, const std::string& source) {
    std::error_code ec;
    std::filesystem::remove_all(root, ec);
    std::filesystem::create_directories(
        std::filesystem::path(root + "/" + rel).parent_path(), ec);
    write_file(root + "/" + rel, source);
    const std::vector<EntryPoint> eps = detect_entrypoints(root, {rel});
    std::vector<std::string> names;
    for (const EntryPoint& e : eps) {
        if (e.kind == kind) names.push_back(e.name);
    }
    return names;
}

} // namespace

int main() {
    namespace fs = std::filesystem;
    const std::string root = kScratch + "/flow_fixture";
    std::error_code ec;
    fs::remove_all(root, ec);
    fs::create_directories(root + "/src", ec);

    write_file(root + "/src/main.cpp", R"SRC(#include <cstdio>

// fake_call( in a comment must never be counted
static const char* kMsg = "fake_call( in a string must never be counted";

int g() { return 1; }
int f() { return g(); }
int h() { return 2; }

int main(int argc, char** argv) {
    (void)argc;
    (void)argv;
    std::puts(kMsg);
    return f();
}
)SRC");

    write_file(root + "/src/script.py", R"PY(#!/usr/bin/env python3
# fake_call( in a python comment

def helper():
    return 1

def run():
    return helper()

if __name__ == "__main__":
    run()
)PY");

    const std::vector<std::string> rel = {"src/main.cpp", "src/script.py"};

    /* ---- entrypoints ---------------------------------------------------- */
    const std::vector<EntryPoint> eps = detect_entrypoints(root, rel);
    check(count_kind(eps, EntryKind::Main) == 1, "exactly one C/C++ main entrypoint");
    check(count_kind(eps, EntryKind::PythonMain) == 1, "exactly one Python __main__ entrypoint");
    for (const EntryPoint& e : eps) {
        std::printf("[fixture] %-10s %-20s %s:%d\n", to_string(e.kind), e.name.c_str(),
                    e.file.c_str(), e.line);
    }

    /* ---- adversarial literal collection --------------------------------- *
     * The collector must not let a quote inside a char literal, a comment or a
     * raw string flip the string state. Each case asserts the exact daemon
     * flags extracted from a synthetic src/surfaces/cyberd.cpp.
     *
     * Non-vacuity control: the first case is cyberd.cpp:482 verbatim. The
     * previous quote-pairing collector treated the `"` inside `'"'` as an
     * opening quote, so `--daemon` landed outside a literal and was NOT
     * extracted (verified against the old implementation in the lane report). */
    struct LiteralCase {
        const char* label;
        const char* source;
        std::vector<std::string> daemon;
    };
    const std::vector<LiteralCase> literal_cases = {
        {"cyberd:482 char double-quote",
         "void f(std::string& out) { out.push_back('\"'); }\n"
         "const char* flag = \"--daemon\";\n",
         {"--daemon"}},
        {"escaped apostrophe char",
         "char c = '\\'';\nconst char* flag = \"--once\";\n",
         {"--once"}},
        {"double quote char",
         "char q = '\"';\nconst char* flag = \"--meta-once\";\n",
         {"--meta-once"}},
        {"apostrophe inside string",
         "const char* s = \"it's\";\nconst char* flag = \"--meta-daemon\";\n",
         {"--meta-daemon"}},
        {"line comment",
         "// '\"\nconst char* flag = \"--pipeline-cycle\";\n",
         {"--pipeline-cycle"}},
        {"block comment",
         "/* '\" */\nconst char* flag = \"--daemon\";\n",
         {"--daemon"}},
        {"raw string hides quotes",
         "const char* r = R\"x(he said \"hi\" and 'bye')x\";\n"
         "const char* flag = \"--once\";\n",
         {"--once"}},
        {"raw string content is a literal",
         "const char* r = R\"(--daemon)\";\n",
         {"--daemon"}},
        {"escaped and multichar literals",
         "char a = '\\\\'; char b = '\\n'; char c = '\\x41'; char d = 'ab';\n"
         "const char* flag = \"--daemon\";\n",
         {"--daemon"}},
        {"digit separator is not a char literal",
         "int n = 1'000'000;\nconst char* flag = \"--once\";\n",
         {"--once"}},
        {"line continuation inside string",
         "const char* s = \"abc\\\ndef\";\nconst char* flag = \"--daemon\";\n",
         {"--daemon"}},
    };
    for (const LiteralCase& tc : literal_cases) {
        const std::vector<std::string> got = entry_names(
            kScratch + "/flow_literals", "src/surfaces/cyberd.cpp",
            EntryKind::DaemonMode, tc.source);
        std::printf("[literal] %-32s ->", tc.label);
        for (const std::string& nm : got) std::printf(" %s", nm.c_str());
        std::printf("\n");
        check(same(got, tc.daemon), tc.label);
    }
    // The same collector feeds MCP tool detection.
    check(same(entry_names(kScratch + "/flow_literals_mcp", "src/surfaces/cyber_mcp.cpp",
                           EntryKind::McpTool,
                           "void f(std::string& out) { out.push_back('\"'); }\n"
                           "const char* tool = \"harness_status\";\n"),
               {"harness_status"}),
          "char literal does not hide MCP tool literals");
    // Line numbers stay exact across a continued string and a block comment.
    {
        const std::vector<EntryPoint> eps = [&] {
            std::error_code ec2;
            const std::string r = kScratch + "/flow_literals_lines";
            std::filesystem::remove_all(r, ec2);
            std::filesystem::create_directories(r + "/src/surfaces", ec2);
            write_file(r + "/src/surfaces/cyberd.cpp",
                       "const char* s = \"a\\\n"     // line 1 continues
                       "b\";\n"                     // line 2
                       "/* c\nd */\n"               // lines 3-4
                       "const char* flag = \"--daemon\";\n"); // line 5
            return detect_entrypoints(r, {"src/surfaces/cyberd.cpp"});
        }();
        check(eps.size() == 1 && eps[0].kind == EntryKind::DaemonMode && eps[0].line == 5,
              "literal collector keeps line numbers exact");
    }

    /* ---- call graph + reachability -------------------------------------- */
    MacroArchGraph g;
    FlowStats st;
    std::string err;
    check(extract_call_graph(root, rel, g, &st, &err), "extract_call_graph succeeds");
    if (!err.empty()) std::printf("[fixture] err=%s\n", err.c_str());

    check(g.node("sym:src/main.cpp::main") != nullptr, "main symbol exists");
    check(g.node("sym:src/main.cpp::f") != nullptr, "f symbol exists");
    check(g.node("sym:src/main.cpp::g") != nullptr, "g symbol exists");
    check(g.node("sym:src/main.cpp::h") != nullptr, "h symbol exists");
    check(g.node("sym:src/script.py::helper") != nullptr, "python helper symbol exists");
    check(g.node("sym:src/script.py::run") != nullptr, "python run symbol exists");

    check(has_call_edge(g, "sym:src/main.cpp::f", "sym:src/main.cpp::g"), "f -> g call edge");
    check(has_call_edge(g, "sym:src/main.cpp::main", "sym:src/main.cpp::f"), "main -> f call edge");
    check(has_call_edge(g, "sym:src/script.py::run", "sym:src/script.py::helper"),
          "run -> helper call edge");

    /* fake_call( appears only in a comment and a string. */
    bool fake_seen = false;
    for (const Node* n : g.nodes()) {
        if (n->name.find("fake_call") != std::string::npos) fake_seen = true;
    }
    for (const Edge* e : g.edges()) {
        if (e->from.find("fake_call") != std::string::npos ||
            e->to.find("fake_call") != std::string::npos) {
            fake_seen = true;
        }
    }
    check(!fake_seen, "fake_call( in comment/string is never a node or edge");

    /* h is never called and is not an entrypoint: unreachable. */
    const Node* h = g.node("sym:src/main.cpp::h");
    check(h != nullptr && h->evidence == EvidenceState::Observed, "h stays Observed");
    const Node* f = g.node("sym:src/main.cpp::f");
    check(f != nullptr && f->evidence == EvidenceState::Reachable, "f is Reachable");
    const Node* gg = g.node("sym:src/main.cpp::g");
    check(gg != nullptr && gg->evidence == EvidenceState::Reachable, "g is Reachable");

    const std::vector<std::string> unreachable = unreachable_from_entrypoints(g);
    check(has(unreachable, "sym:src/main.cpp::h"), "h is unreachable");
    check(!has(unreachable, "sym:src/main.cpp::f"), "f is not unreachable");
    check(!has(unreachable, "sym:src/main.cpp::g"), "g is not unreachable");
    check(same(unreachable, unreachable_symbols(g)),
          "unreachable_symbols is the canonical spelling of the same query");
    check(same(unreachable, {"sym:src/main.cpp::h"}), "exactly h is unreachable");

    check(st.functions == 6, "six functions (4 C++ + 2 Python)");
    check(st.resolved_calls == 3, "three resolved calls");
    check(st.reachable == 5, "five reachable functions");
    check(st.unreachable == 1, "one unreachable function");

    /* ---- MAG projection is exact --------------------------------------- */
    check(count_node_kind(g, NodeKind::SourceUnit) == 2, "two SourceUnit nodes");
    check(count_node_kind(g, NodeKind::Symbol) == 6, "six Symbol nodes");
    check(count_node_kind(g, NodeKind::Component) == 2, "two entrypoint Component nodes");
    check(g.node_count() == 10, "MAG has exactly 10 nodes");
    check(count_edges(g, EdgeKind::Owns, "defines") == 6, "six Owns(defines) edges");
    check(count_edges(g, EdgeKind::DependsOn, "calls") == 3, "three Calls edges");
    // The Python __main__ entry has no `main` to target, so it is wired to every
    // function in its file (run and helper): 1 + 2 entry edges.
    check(count_edges(g, EdgeKind::WiredTo, "entry") == 3, "three entry WiredTo edges");
    check(g.edge_count() == 12, "MAG has exactly 12 edges");
    check(has_edge(g, EdgeKind::WiredTo, "entry:main:src/main.cpp", "sym:src/main.cpp::main"),
          "main entry is wired to main");
    check(has_edge(g, EdgeKind::WiredTo, "entry:python-main:src/script.py",
                   "sym:src/script.py::run"),
          "python __main__ entry is wired to run");
    const Node* entry_node = g.node("entry:main:src/main.cpp");
    check(entry_node != nullptr && entry_node->kind == NodeKind::Component &&
              entry_node->attrs.at("entrypoint") == "true" &&
              entry_node->attrs.at("entry_kind") == "Main",
          "entry node is a Component marked entrypoint=true entry_kind=Main");

    /* ---- per-entry reachability queries --------------------------------- */
    check(same(reachable_from(g, "entry:main:src/main.cpp"),
               {"sym:src/main.cpp::f", "sym:src/main.cpp::g", "sym:src/main.cpp::main"}),
          "reachable_from(main) is exactly {f,g,main}");
    check(same(reachable_from(g, "entry:python-main:src/script.py"),
               {"sym:src/script.py::helper", "sym:src/script.py::run"}),
          "reachable_from(python __main__) is exactly {helper,run}");
    check(reachable_from(g, "entry:main:src/main.cpp").size() == 3 &&
              !has(reachable_from(g, "entry:main:src/main.cpp"), "sym:src/main.cpp::h"),
          "h is not reachable from main");
    check(reachable_from(g, "entry:no-such-entry").empty(),
          "unknown entry yields an empty reachable set");

    /* ---- planner summary ----------------------------------------------- */
    const FlowSummary sum = summarize_flow(g);
    check(sum.ok(), "summary has no NODATA reason");
    check(sum.entrypoints == 2, "summary: two entrypoints");
    check(sum.functions == 6, "summary: six functions");
    check(sum.calls == 3, "summary: three Calls edges");
    check(sum.reachable == 5, "summary: five reachable");
    check(sum.unreachable == 1, "summary: one unreachable");
    check(sum.entrypoints_by_kind.at("Main") == 1, "summary: one Main entrypoint");
    check(sum.entrypoints_by_kind.at("PythonMain") == 1, "summary: one PythonMain entrypoint");
    check(sum.to_text().find("flow entrypoints=2 functions=6 calls=3 reachable=5 "
                             "unreachable=1") == 0,
          "summary text is deterministic and complete");
    MacroArchGraph empty_g;
    const FlowSummary empty_sum = summarize_flow(empty_g);
    check(!empty_sum.ok() && empty_sum.nodata_reason == "NODATA:no-symbols",
          "empty graph reports NODATA:no-symbols");

    /* ---- determinism ---------------------------------------------------- */
    MacroArchGraph g2;
    FlowStats st2;
    check(extract_call_graph(root, rel, g2, &st2, &err), "second extract succeeds");
    check(g.to_json() == g2.to_json(), "two runs serialize byte-identically");
    check(sum.to_text() == summarize_flow(g2).to_text(), "summary is byte-identical across runs");

    /* ---- typed absence -------------------------------------------------- */
    MacroArchGraph g3;
    FlowStats st3;
    std::string err3;
    check(!extract_call_graph(kScratch + "/flow-no-such-repo", rel, g3, &st3, &err3),
          "missing repo root fails");
    check(err3 == "NODATA:repo-unavailable", "missing repo root reports NODATA:repo-unavailable");
    check(st3.nodata_reason == "NODATA:repo-unavailable", "stats carry the NODATA reason");

    /* ---- resolution heuristics ----------------------------------------- *
     * Each case is written so the naive name-only resolver fails (the method
     * name is defined in two unrelated classes, or the callee is never
     * followed by `(`) while the improved resolver succeeds.               */
    const std::string heur_root = kScratch + "/flow_heuristics";
    fs::remove_all(heur_root, ec);
    fs::create_directories(heur_root + "/src", ec);
    write_file(heur_root + "/src/heur.cpp", R"SRC(#include <functional>

void handler_a() {}
void handler_b() {}

struct Base { virtual void on_event(); };
struct Derived : public Base { void on_event(); };
void Base::on_event() {}
void Derived::on_event() {}

struct Widget { void tick(); void spin(); void go(); };
struct Other { void tick(); };
void Widget::tick() {}
void Other::tick() {}
void Widget::spin() {}
void Widget::go() {
    Widget w;
    w.tick();
    this->spin();
}

void register_cb(void (*cb)());
void use_callback() { register_cb(handler_a); }
void use_function() {
    std::function<void()> fn = handler_b;
    fn();
}
void use_lambda() {
    auto lam = []() { handler_a(); };
    lam();
}
void virtual_call() {
    Base* b = nullptr;
    b->on_event();
}
int main() {
    use_callback();
    use_function();
    use_lambda();
    virtual_call();
    Widget w; w.go();
    return 0;
}
)SRC");

    const std::vector<std::string> hrel = {"src/heur.cpp"};
    MacroArchGraph hg;
    FlowStats hst;
    std::string herr;
    check(extract_call_graph(heur_root, hrel, hg, &hst, &herr), "heuristics fixture extracts");

    // Class-scope: w.tick() must hit Widget::tick, never Other::tick.
    check(has_call_edge(hg, "sym:src/heur.cpp::Widget::go", "sym:src/heur.cpp::Widget::tick"),
          "class-scope method call resolves through the receiver type");
    check(!has_call_edge(hg, "sym:src/heur.cpp::Widget::go", "sym:src/heur.cpp::Other::tick"),
          "class-scope resolution does not pick the unrelated same-named method");
    check(has_call_edge(hg, "sym:src/heur.cpp::Widget::go", "sym:src/heur.cpp::Widget::spin"),
          "this->method resolves in the caller class");
    // Virtual dispatch: a Base* call reaches the override too.
    check(has_call_edge(hg, "sym:src/heur.cpp::virtual_call", "sym:src/heur.cpp::Base::on_event"),
          "virtual call reaches the base method");
    check(has_call_edge(hg, "sym:src/heur.cpp::virtual_call", "sym:src/heur.cpp::Derived::on_event"),
          "virtual call reaches the override");
    // Callback registration (no trailing parens) and std::function assignment.
    check(has_call_edge(hg, "sym:src/heur.cpp::use_callback", "sym:src/heur.cpp::handler_a"),
          "function name passed as an argument is an edge");
    check(has_call_edge(hg, "sym:src/heur.cpp::use_function", "sym:src/heur.cpp::handler_b"),
          "std::function assignment + invocation is an edge");
    // Named lambda: invoking the variable reaches the lambda body's callee.
    check(has_call_edge(hg, "sym:src/heur.cpp::use_lambda", "sym:src/heur.cpp::handler_a"),
          "named lambda invocation reaches its body callee");

    MacroArchGraph hg2;
    FlowStats hst2;
    check(extract_call_graph(heur_root, hrel, hg2, &hst2, &herr), "heuristics fixture extracts twice");
    check(hg.to_json() == hg2.to_json(), "heuristics extraction is deterministic");

    /* ---- edge forms the token graph used to miss ------------------------ *
     * Every positive case below is reachable ONLY through the edge form it
     * names: a second definition with the same simple name lives in another
     * file, so the name-only fallback is ambiguous and cannot produce the
     * edge by accident. Each was checked against the pre-change library
     * (build/fgl) where it produced no edge.                              */
    const std::string edge_root = kScratch + "/flow_edges";
    fs::remove_all(edge_root, ec);
    fs::create_directories(edge_root + "/src", ec);

    // The real class, in a namespace, with an explicit constructor.
    write_file(edge_root + "/src/wal.cpp", R"SRC(namespace cyber::storage {

class Wal {
public:
    Wal();
    void append();
};

Wal::Wal() {}

void Wal::append() {}

} // namespace cyber::storage
)SRC");

    // A namespace-local free function: the call is qualified, the definition
    // name is not.
    write_file(edge_root + "/src/ns.cpp", R"SRC(namespace cyber::demo {

int helper() { return 1; }

} // namespace cyber::demo
)SRC");

    // Unrelated classes with colliding simple names (append, run, helper), so
    // simple-name resolution is ambiguous for every call in main.cpp.
    write_file(edge_root + "/src/other.cpp", R"SRC(struct Queue {
    void append();
};
void Queue::append() {}

struct Runner {
    void run();
};
void Runner::run() {}

struct Util {
    static int helper();
};
int Util::helper() { return 2; }

void use_queue() {
    Queue q;
    q.append();
}
)SRC");

    write_file(edge_root + "/src/worker.cpp", R"SRC(struct Worker {
    void run();
};
void Worker::run() {}
)SRC");

    write_file(edge_root + "/src/main.cpp", R"SRC(#include <chrono>
#include <functional>
#include <memory>
#include <optional>
#include <vector>

namespace cyber::storage { class Wal; }
struct Worker;
struct Holder;
void spawn(void (*fn)());
void schedule(std::chrono::milliseconds timeout, std::function<void()> cb);
void use_queue();

// namespace-qualified free call -> unqualified definition `helper`
int ns_entry() { return cyber::demo::helper(); }

// namespace-qualified local type -> receiver type for `append`
void use_wal() {
    cyber::storage::Wal w;
    w.append();
}

// namespace-qualified member type -> receiver type for `append`
struct Holder {
    cyber::storage::Wal wal_;
    void go();
};
void Holder::go() { wal_.append(); }

// address-of-method argument -> edge to Worker::run
void start_worker(Worker& w) { spawn(&Worker::run); }

// smart-pointer wrapper -> receiver type for `run`
void use_wrapper() {
    std::unique_ptr<Worker> p = std::make_unique<Worker>();
    p->run();
}

// make_unique<Wal>() -> constructor edge
void use_make() {
    std::unique_ptr<Wal> w = std::make_unique<Wal>();
    w->append();
}

// assignment of a qualified method -> invoking the variable reaches it
void use_fn_ptr() {
    auto fn = Worker::run;
    fn();
}

// optional is a wrapper: o->append() is a Wal call
void use_optional(std::optional<Wal>& o) { o->append(); }

// vector is NOT a wrapper: v.append() must not be attributed to Wal
void use_vector() {
    std::vector<Wal> v;
    v.append();
}

// a lambda argument must not turn the preceding call into a definition
void use_schedule() {
    schedule(std::chrono::milliseconds(20), [] { });
}

// genuinely dead: never called from anywhere
int dead_helper() { return 0; }

int main() {
    ns_entry();
    use_wal();
    Holder h;
    h.go();
    Worker w;
    start_worker(w);
    use_wrapper();
    use_make();
    use_fn_ptr();
    std::optional<Wal> o;
    use_optional(o);
    use_vector();
    use_schedule();
    use_queue();
    return 0;
}
)SRC");

    const std::vector<std::string> erel = {"src/main.cpp", "src/wal.cpp", "src/ns.cpp",
                                          "src/other.cpp", "src/worker.cpp"};
    MacroArchGraph eg;
    FlowStats est;
    std::string eerr;
    check(extract_call_graph(edge_root, erel, eg, &est, &eerr), "edge-form fixture extracts");

    check(has_call_edge(eg, "sym:src/main.cpp::ns_entry", "sym:src/ns.cpp::helper"),
          "namespace-qualified call reaches the unqualified definition");
    check(has_call_edge(eg, "sym:src/main.cpp::use_wal", "sym:src/wal.cpp::Wal::append"),
          "namespace-qualified local type gives the receiver type");
    check(has_call_edge(eg, "sym:src/main.cpp::Holder::go", "sym:src/wal.cpp::Wal::append"),
          "namespace-qualified member type gives the receiver type");
    check(has_call_edge(eg, "sym:src/main.cpp::start_worker", "sym:src/worker.cpp::Worker::run"),
          "address-of-method argument is a call edge");
    check(has_call_edge(eg, "sym:src/main.cpp::use_wrapper", "sym:src/worker.cpp::Worker::run"),
          "unique_ptr<Worker> receiver is a Worker call");
    check(has_call_edge(eg, "sym:src/main.cpp::use_make", "sym:src/wal.cpp::Wal::Wal"),
          "make_unique<Wal> is a constructor edge");
    check(has_call_edge(eg, "sym:src/main.cpp::use_fn_ptr", "sym:src/worker.cpp::Worker::run"),
          "invoking a variable assigned a qualified method reaches it");
    check(has_call_edge(eg, "sym:src/main.cpp::use_optional", "sym:src/wal.cpp::Wal::append"),
          "optional<Wal> receiver is a Wal call");
    check(!has_call_edge(eg, "sym:src/main.cpp::use_vector", "sym:src/wal.cpp::Wal::append"),
          "vector<Wal> is not a wrapper: no element-type attribution");
    check(has_call_edge(eg, "sym:src/main.cpp::main", "sym:src/other.cpp::use_queue"),
          "plain cross-file call still resolves");

    // Precision control: the lambda argument after `milliseconds(20),` is not
    // a function definition (it used to create a bogus `std::chrono::milliseconds`
    // symbol whose body was the lambda).
    bool chrono_symbol = false;
    for (const Node* n : eg.nodes()) {
        if (n->kind == NodeKind::Symbol && n->name == "std::chrono::milliseconds") {
            chrono_symbol = true;
        }
    }
    check(!chrono_symbol, "lambda argument is not a function definition");

    // Negative control: a genuinely dead helper stays unreachable.
    const std::vector<std::string> eunreachable = unreachable_symbols(eg);
    check(has(eunreachable, "sym:src/main.cpp::dead_helper"),
          "genuinely dead helper stays unreachable");
    check(!has(eunreachable, "sym:src/main.cpp::use_wal"), "wired function is reachable");

    /* ---- namespace-qualified calls, constructors and callback tables ---- *
     * Each positive case is reachable ONLY through the edge form it names.
     * The two `run` definitions collide by simple name, so the old resolver
     * either dropped the edge or picked the caller's own file. The table
     * entries are named nowhere else: without following the initializer they
     * stay unreachable.                                                     */
    const std::string scope_root = kScratch + "/flow_scopes";
    fs::remove_all(scope_root, ec);
    fs::create_directories(scope_root + "/src", ec);

    write_file(scope_root + "/src/alpha.cpp", R"SRC(namespace cyber::alpha {

int run() { return 1; }

int table_one() { return 2; }

int never_called_anywhere() { return 3; }

} // namespace cyber::alpha
)SRC");

    write_file(scope_root + "/src/beta.cpp", R"SRC(namespace cyber::beta {

int run() { return 10; }

} // namespace cyber::beta
)SRC");

    write_file(scope_root + "/src/gamma.cpp", R"SRC(namespace cyber::gamma {

struct Widget {
    Widget();
    void go();
};

Widget::Widget() {}

void Widget::go() {}

} // namespace cyber::gamma
)SRC");

    write_file(scope_root + "/src/main.cpp", R"SRC(#include <functional>

namespace cyber::alpha { int run(); }
namespace cyber::beta { int run(); }
namespace cyber::gamma { struct Widget; }

void table_one() {}
void table_two() {}
void op_one() {}
void op_two() {}

void dispatch_function_table() {
    std::function<void()> table[] = {table_one, table_two};
    for (auto& f : table) f();
}

struct Op {
    const char* name;
    void (*fn)();
};

void dispatch_pointer_table() {
    const Op ops[] = {{"one", &op_one}, {"two", &op_two}};
    for (const auto& op : ops) op.fn();
}

void make_widget() { cyber::gamma::Widget(); }

int main() {
    cyber::alpha::run();
    cyber::beta::run();
    dispatch_function_table();
    dispatch_pointer_table();
    make_widget();
    return 0;
}
)SRC");

    write_file(scope_root + "/src/abi.cpp", R"SRC(extern "C" {

int plugin_entry() { return 0; }

} // extern "C"
)SRC");

    const std::vector<std::string> srel = {"src/abi.cpp", "src/alpha.cpp", "src/beta.cpp",
                                          "src/gamma.cpp", "src/main.cpp"};
    MacroArchGraph sg;
    FlowStats sst;
    std::string serr;
    check(extract_call_graph(scope_root, srel, sg, &sst, &serr), "scope fixture extracts");

    check(has_call_edge(sg, "sym:src/main.cpp::main", "sym:src/alpha.cpp::run"),
          "qualified call picks the namespace-matching definition (alpha)");
    check(has_call_edge(sg, "sym:src/main.cpp::main", "sym:src/beta.cpp::run"),
          "qualified call picks the namespace-matching definition (beta)");
    check(has_call_edge(sg, "sym:src/main.cpp::dispatch_function_table",
                        "sym:src/main.cpp::table_one") &&
              has_call_edge(sg, "sym:src/main.cpp::dispatch_function_table",
                            "sym:src/main.cpp::table_two"),
          "std::function table entries are reachable");
    check(has_call_edge(sg, "sym:src/main.cpp::dispatch_pointer_table",
                        "sym:src/main.cpp::op_one") &&
              has_call_edge(sg, "sym:src/main.cpp::dispatch_pointer_table",
                            "sym:src/main.cpp::op_two"),
          "function-pointer table entries are reachable");
    check(has_call_edge(sg, "sym:src/main.cpp::make_widget", "sym:src/gamma.cpp::Widget::Widget"),
          "namespace-qualified temporary resolves to the constructor");
    check(has_call_edge(sg, "sym:src/main.cpp::main", "sym:src/main.cpp::make_widget"),
          "plain call still resolves");

    const std::vector<EntryPoint> seps = detect_entrypoints(scope_root, srel);
    check(count_kind(seps, EntryKind::AbiExport) == 1,
          "an extern \"C\" export in any shipped file is an ABI entrypoint");

    const std::vector<std::string> sunreachable = unreachable_symbols(sg);
    check(has(sunreachable, "sym:src/alpha.cpp::never_called_anywhere"),
          "a genuinely unused helper stays unreachable");
    check(!has(sunreachable, "sym:src/abi.cpp::plugin_entry"), "ABI export is reachable");
    check(!has(sunreachable, "sym:src/alpha.cpp::run"), "namespace-matched call is reachable");
    check(!has(sunreachable, "sym:src/main.cpp::table_one"),
          "std::function table target is reachable");
    check(!has(sunreachable, "sym:src/main.cpp::op_two"),
          "function-pointer table target is reachable");

    /* ---- polyglot call graph: Rust match, TS arrow, Go goroutine -------- */
    /* One fixture per scanner, each with a C++ control in the same build. A
     * Rust match arm looks like `name(...) {` to the C-like scanner but is
     * never a function; a TS arrow binding is a definition only through the
     * `const f = (...) => {` form; a Go `go f()` is an ordinary call site. */
    const std::string poly_root = kScratch + "/flow_polyglot";
    fs::remove_all(poly_root, ec);
    fs::create_directories(poly_root + "/src", ec);
    write_file(poly_root + "/src/lib.rs", R"RS(struct Thing { v: i32 }

fn helper() -> i32 { 1 }

fn run(t: Thing) -> i32 {
    match t.v {
        0 => helper(),
        n if n > 0 => { helper() + n }
        _ => 0,
    }
}

impl Thing {
    fn go(&self) -> i32 { self.tick() }
    fn tick(&self) -> i32 { 2 }
}
)RS");
    write_file(poly_root + "/src/app.ts", R"TS(function helper(x: number): number { return x; }

const arrow = (x: number) => {
    return helper(x);
};

class Widget {
    tick(): void {}
    go(): void { this.tick(); }
}
)TS");
    write_file(poly_root + "/src/main.go", R"GO(package main

func worker() {
}

func run() {
    go worker()
}
)GO");
    write_file(poly_root + "/src/control.cpp", R"CPP(int g() { return 1; }
int f() { return g(); }
int main() { return f(); }
)CPP");

    const std::vector<std::string> prel = {"src/lib.rs", "src/app.ts", "src/main.go",
                                          "src/control.cpp"};
    MacroArchGraph pg;
    FlowStats pst;
    std::string perr;
    check(extract_call_graph(poly_root, prel, pg, &pst, &perr), "polyglot fixture extracts");

    // Rust: the match arm is not a definition, but the call inside it is an edge.
    check(pg.node("sym:src/lib.rs::helper") != nullptr, "Rust fn helper is defined");
    check(pg.node("sym:src/lib.rs::run") != nullptr, "Rust fn run is defined");
    check(pg.node("sym:src/lib.rs::Thing::go") != nullptr,
          "Rust impl method is qualified Thing::go");
    check(has_call_edge(pg, "sym:src/lib.rs::run", "sym:src/lib.rs::helper"),
          "Rust match-arm call produces run -> helper");
    check(!has_call_edge(pg, "sym:src/lib.rs::Thing::go", "sym:src/lib.rs::helper"),
          "Rust match arm does not leak a call into the impl method");
    // TypeScript: an arrow binding is a named definition.
    check(pg.node("sym:src/app.ts::arrow") != nullptr,
          "TS arrow binding is a function definition");
    check(has_call_edge(pg, "sym:src/app.ts::arrow", "sym:src/app.ts::helper"),
          "TS arrow function call produces arrow -> helper");
    // Go: a goroutine is a call site.
    check(pg.node("sym:src/main.go::run") != nullptr, "Go func run is defined");
    check(pg.node("sym:src/main.go::worker") != nullptr, "Go func worker is defined");
    check(has_call_edge(pg, "sym:src/main.go::run", "sym:src/main.go::worker"),
          "Go goroutine produces run -> worker");
    // C++ control: the generic path is unchanged.
    check(has_call_edge(pg, "sym:src/control.cpp::f", "sym:src/control.cpp::g"),
          "C++ control: f -> g");
    check(has_call_edge(pg, "sym:src/control.cpp::main", "sym:src/control.cpp::f"),
          "C++ control: main -> f");

    /* ---- the real src/ tree --------------------------------------------- */
    const std::string hroot = test_support::harness_root();
    std::vector<std::string> src_files;
    const std::set<std::string> exts = {".cpp", ".cc", ".cxx", ".hpp", ".h", ".hh",
                                       ".hxx", ".ipp", ".inl"};
    std::error_code walk_ec;
    for (fs::recursive_directory_iterator it(hroot + "/src", walk_ec), end;
         !walk_ec && it != end; it.increment(walk_ec)) {
        if (!it->is_regular_file()) continue;
        const std::string ext = it->path().extension().string();
        if (exts.count(ext) == 0) continue;
        const fs::path relp = it->path().lexically_relative(hroot);
        src_files.push_back(relp.generic_string());
    }
    std::sort(src_files.begin(), src_files.end());

    const std::vector<EntryPoint> real_eps = detect_entrypoints(hroot, src_files);
    MacroArchGraph real_g;
    FlowStats real_st;
    std::string real_err;
    const bool real_ok = extract_call_graph(hroot, src_files, real_g, &real_st, &real_err);

    std::printf("\n[real] files=%zu entrypoints=%zu functions=%zu calls=%zu "
                "resolved_calls=%zu reachable=%zu unreachable=%zu\n",
                real_st.files, real_st.entrypoints, real_st.functions, real_st.calls,
                real_st.resolved_calls, real_st.reachable, real_st.unreachable);
    for (const EntryPoint& e : real_eps) {
        std::printf("[real] %-10s %-34s %s:%d\n", to_string(e.kind), e.name.c_str(),
                    e.file.c_str(), e.line);
    }
    if (real_ok) {
        const FlowSummary real_sum = summarize_flow(real_g);
        std::printf("[real] %s", real_sum.to_text().c_str());
        check(real_sum.entrypoints == real_st.entrypoints,
              "real summary entrypoints agree with extraction stats");
        check(real_sum.functions == real_st.functions,
              "real summary functions agree with extraction stats");
        check(real_sum.reachable == real_st.reachable,
              "real summary reachable agree with extraction stats");
        check(count_kind(real_eps, EntryKind::DaemonMode) > 0,
              "real tree detects cyberd mode-dispatch entrypoints");
        check(count_kind(real_eps, EntryKind::McpTool) > 0,
              "real tree detects MCP tool entrypoints");
    }

    check(real_ok, "real src/ tree extracts");
    check(!real_eps.empty(), "real src/ tree has entrypoints");
    check(real_st.functions > 0, "real src/ tree has functions");

    std::printf("\n%d checks, %d failed\n", g_checks, g_failed);
    return g_failed == 0 ? 0 : 1;
}
