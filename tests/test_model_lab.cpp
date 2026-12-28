/*
 * Standalone tests for the CPU-native model laboratory.
 *
 * Build (no build-file edits; compile the new TU into the test binary and link
 * the existing library):
 *   g++ -std=c++23 -O3 -mavx2 -mfma -fno-fast-math -ffp-contract=off \
 *       -Wall -Wextra -Werror -fPIC -Iinclude tests/test_model_lab.cpp \
 *       src/cognitive/model_lab.cpp -Lbuild -lcyber_harness -ldl -lpthread \
 *       -Wl,-rpath,$PWD/build -o /tmp/b28 && /tmp/b28
 */

#include "cyber/model_lab.hpp"
#include "scratch_root.hpp"

/*
 * The model lab is not part of libcyber_harness (it is a standalone module),
 * so this test compiles the implementation into its own TU.  This keeps
 * `make build/<dir>/test_model_lab` working without editing the Makefile.
 */
#include "../src/cognitive/model_lab.cpp"

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <string>
#include <vector>

using namespace cyber::modellab;

static int g_failures = 0;
static int g_checks = 0;

#define CHECK(cond)                                                            \
    do {                                                                       \
        ++g_checks;                                                            \
        if (!(cond)) {                                                         \
            std::printf("FAIL %s:%d  %s\n", __FILE__, __LINE__, #cond);         \
            ++g_failures;                                                      \
        }                                                                      \
    } while (0)

namespace {

ModelSpec toy_spec(ModelFamily family, uint64_t seed = 0x1234ABCDULL) {
    ModelSpec s;
    s.family = family;
    s.layers = 1;
    s.width = 8;
    s.heads = 2;
    s.vocab = 8;
    s.context = 8;
    s.seed = seed;
    s.variant = "toy";
    return s;
}

std::vector<uint32_t> toy_tokens() {
    return {0, 1, 2, 3, 4, 5, 6, 7, 0, 1, 2, 3};
}

std::vector<uint32_t> cyclic_corpus(uint32_t period, uint32_t length) {
    std::vector<uint32_t> c;
    c.reserve(length);
    for (uint32_t i = 0; i < length; ++i) c.push_back(i % period);
    return c;
}

bool same_floats(const std::vector<float>& a, const std::vector<float>& b) {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i) {
        uint32_t ba = 0, bb = 0;
        std::memcpy(&ba, &a[i], sizeof(ba));
        std::memcpy(&bb, &b[i], sizeof(bb));
        if (ba != bb) return false;
    }
    return true;
}

/* ------------------------------------------------------------------ */

void test_registry() {
    std::printf("[registry]\n");
    const std::vector<ModelFamily> families = list_families();
    CHECK(families.size() == kModelFamilyCount);
    CHECK(kModelFamilyCount == 10);

    uint32_t implemented = 0;
    for (ModelFamily f : families) {
        CHECK(std::strcmp(family_name(f), "unknown") != 0);
        ModelSpec spec = toy_spec(f);
        std::unique_ptr<ModelType> m = create(spec);
        CHECK(m != nullptr);
        if (!m) continue;
        CHECK(m->family() == f);
        CHECK(!m->architecture_receipt().empty());

        if (family_implemented(f)) {
            ++implemented;
            CHECK(m->parameter_count() > 0);
            const ForwardOutput out = m->forward(toy_tokens());
            CHECK(!out.logits.empty());
            const TrainStepResult tr = m->train_step(toy_tokens(), 512.0);
            CHECK(tr.nodata_reason != kNodataFamilyNotImplemented);
        } else {
            const ForwardOutput out = m->forward(toy_tokens());
            CHECK(out.logits.empty());
            CHECK(out.receipt_sha256 == kNodataFamilyNotImplemented);
            const TrainStepResult tr = m->train_step(toy_tokens(), 1.0);
            CHECK(!tr.applied);
            CHECK(tr.nodata_reason == kNodataFamilyNotImplemented);
        }
    }
    CHECK(implemented >= 4);
    std::printf("  implemented=%u of %u\n", implemented, kModelFamilyCount);
}

void test_determinism() {
    std::printf("[determinism]\n");
    const std::vector<uint32_t> tokens = toy_tokens();
    for (ModelFamily f : list_families()) {
        if (!family_implemented(f)) continue;
        const ModelSpec spec = toy_spec(f, 0xDEADBEEFULL);
        std::unique_ptr<ModelType> a = create(spec);
        std::unique_ptr<ModelType> b = create(spec);
        if (!a || !b) {
            CHECK(false);
            continue;
        }
        const ForwardOutput fa = a->forward(tokens);
        const ForwardOutput fb = b->forward(tokens);
        CHECK(same_floats(fa.logits, fb.logits));
        CHECK(fa.hidden_q16 == fb.hidden_q16);
        CHECK(fa.receipt_sha256 == fb.receipt_sha256);
        CHECK(a->architecture_receipt() == b->architecture_receipt());

        /* Identical training sequence leaves identical weights. */
        for (int step = 0; step < 2; ++step) {
            const TrainStepResult ra = a->train_step(tokens, 256.0);
            const TrainStepResult rb = b->train_step(tokens, 256.0);
            CHECK(ra.applied == rb.applied);
            CHECK(ra.nodata_reason == rb.nodata_reason);
            if (ra.applied) CHECK(ra.loss == rb.loss);
        }
        CHECK(a->architecture_receipt() == b->architecture_receipt());
        CHECK(a->forward(tokens).receipt_sha256 == b->forward(tokens).receipt_sha256);
    }
}

void test_kernel_parity() {
    std::printf("[kernel-parity]\n");
    uint64_t state = 0x0123456789ABCDEFULL;
    auto next = [&state]() {
        uint64_t z = (state += 0x9E3779B97F4A7C15ULL);
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
        return z ^ (z >> 31);
    };

    bool all_equal = true;
    for (uint32_t n = 1; n <= 257; ++n) {
        std::vector<int32_t> a(n), b(n);
        for (uint32_t i = 0; i < n; ++i) {
            a[i] = static_cast<int32_t>(next() % 200001ULL) - 100000;
            b[i] = static_cast<int32_t>(next() % 200001ULL) - 100000;
        }
        const int64_t oracle = kernel::dot_q16_scalar(a.data(), b.data(), n);
        const int64_t avx2 = kernel::dot_q16_avx2(a.data(), b.data(), n);
        const int64_t dispatch = kernel::dot_q16(a.data(), b.data(), n);
        if (oracle != avx2 || oracle != dispatch) {
            all_equal = false;
            std::printf("  mismatch at n=%u: scalar=%lld avx2=%lld\n", n,
                        static_cast<long long>(oracle), static_cast<long long>(avx2));
        }
    }
    CHECK(all_equal);
}

void test_controls() {
    std::printf("[controls]\n");
    const std::vector<uint32_t> corpus = cyclic_corpus(4, 64);
    const double uniform = uniform_bpb(8);
    CHECK(std::isfinite(uniform));
    CHECK(std::abs(uniform - 3.0) < 1e-12);
    const double bigram = ngram_bpb(corpus, 2);
    CHECK(std::isfinite(bigram));
    CHECK(bigram < uniform);
    const double unigram = ngram_bpb(corpus, 1);
    CHECK(std::isfinite(unigram));
    CHECK(unigram < uniform);
    std::printf("  uniform=%.4f unigram=%.4f bigram=%.4f\n", uniform, unigram, bigram);
}

void test_training_and_bpb() {
    std::printf("[training + bpb]\n");
    const std::vector<uint32_t> corpus = cyclic_corpus(4, 32);
    const ModelSpec spec = toy_spec(ModelFamily::TransformerDecoder, 0x5EEDULL);
    std::unique_ptr<ModelType> model = create(spec);
    CHECK(model != nullptr);
    if (!model) return;

    double first_loss = 0.0;
    double last_loss = 0.0;
    int applied = 0;
    for (int step = 0; step < 100; ++step) {
        const TrainStepResult r = model->train_step(corpus, 1024.0);
        if (step == 0 && std::isfinite(r.loss)) first_loss = r.loss;
        if (r.applied) {
            last_loss = r.loss;
            ++applied;
        }
    }
    CHECK(applied > 0);
    CHECK(last_loss < first_loss);

    cyber::stats::Interval ci;
    const double bpb = bits_per_byte(*model, corpus, &ci);
    const double uniform = uniform_bpb(8);
    const double bigram = ngram_bpb(corpus, 2);
    CHECK(std::isfinite(bpb));
    CHECK(ci.valid);
    CHECK(ci.lo <= bpb && bpb <= ci.hi);
    CHECK(bpb < uniform);
    std::printf("  applied=%d loss %.4f -> %.4f  bpb=%.4f [%.4f, %.4f]  uniform=%.4f bigram=%.4f\n",
                applied, first_loss, last_loss, bpb, ci.lo, ci.hi, uniform, bigram);

    /* A second family must also strictly reduce its loss. */
    std::unique_ptr<ModelType> hop = create(toy_spec(ModelFamily::Hopfield, 0x5EEDULL));
    CHECK(hop != nullptr);
    if (hop) {
        double h_first = 0.0, h_last = 0.0;
        int h_applied = 0;
        for (int step = 0; step < 60; ++step) {
            const TrainStepResult r = hop->train_step(corpus, 1024.0);
            if (step == 0 && std::isfinite(r.loss)) h_first = r.loss;
            if (r.applied) {
                h_last = r.loss;
                ++h_applied;
            }
        }
        CHECK(h_applied > 0);
        CHECK(h_last < h_first);
        std::printf("  hopfield applied=%d loss %.4f -> %.4f\n", h_applied, h_first, h_last);
    }

    /* NODATA models never produce a fake measurement. */
    ModelSpec nd = toy_spec(ModelFamily::TensorNetworkMps);
    std::unique_ptr<ModelType> nodata = create(nd);
    CHECK(nodata != nullptr);
    if (nodata) {
        cyber::stats::Interval nci;
        const double nb = bits_per_byte(*nodata, corpus, &nci);
        CHECK(std::isnan(nb));
        CHECK(!nci.valid);
    }
}

ModelSpec generative_spec() {
    ModelSpec s = toy_spec(ModelFamily::TransformerDecoder, 0x5EEDULL);
    s.layers = 2;
    s.width = 16;
    s.heads = 4;
    s.context = 16;
    s.vocab = grammar::vocab_size();
    return s;
}

void test_grammar() {
    std::printf("[grammar]\n");
    using namespace grammar;
    CHECK(vocab_size() == kCount);
    CHECK(vocabulary().size() == kCount);

    Expr n;
    n.kind = Expr::Kind::Variable;
    n.var = 2;
    Expr two;
    two.kind = Expr::Kind::Number;
    two.number = 2;
    Expr sum;
    sum.kind = Expr::Kind::Binary;
    sum.op = kAdd;
    sum.children = {n, two};
    Expr sq;
    sq.kind = Expr::Kind::Binary;
    sq.op = kPow;
    sq.children = {sum, two};

    for (const Expr* e : {&n, &sum, &sq}) {
        const std::vector<uint32_t> tokens = serialize(*e);
        CHECK(is_complete(tokens));
        const std::optional<Expr> parsed = parse(tokens);
        CHECK(parsed.has_value());
        if (parsed) CHECK(serialize(*parsed) == tokens);
        const std::string infix = to_infix(*e);
        const std::optional<Expr> back = from_infix(infix);
        CHECK(back.has_value());
        if (back) CHECK(serialize(*back) == tokens);
    }

    CHECK(!is_complete({kBos, kEnd}));
    CHECK(!prefix_valid({kBos, kEnd}));
    CHECK(prefix_valid({kBos}));
    const std::vector<uint32_t> first = allowed_next({kBos});
    CHECK(std::find(first.begin(), first.end(), kEnd) == first.end());
    const std::vector<uint32_t> tight = allowed_next({kBos}, 0);
    for (uint32_t t : tight) {
        const bool closes = (t >= kNumberBase && t < kNumberBase + 9u) ||
                            (t >= kVarX && t <= kVarT);
        CHECK(closes);
    }

    const std::map<std::string, ParamRange> ranges{{"k", {0.1, 10.0}},
                                                   {"m", {0.1, 10.0}}};
    const std::map<std::string, double> values{{"k", 3.0}, {"m", 2.0}};
    const std::vector<uint32_t> pt = encode_params(values, ranges);
    const std::map<std::string, double> back = decode_params(pt, ranges);
    CHECK(back.size() == 2);
    CHECK(encode_params(back, ranges) == pt);
}

void test_generative_training() {
    std::printf("[generative training]\n");
    const std::vector<std::vector<uint32_t>> corpus = seed_expression_corpus();
    const ModelSpec spec = generative_spec();

    /* No held-out leakage: the corpus has no duplicate sequences, so the
     * train split and the held-out split are disjoint by content. */
    for (size_t i = 0; i < corpus.size(); ++i) {
        for (size_t j = i + 1; j < corpus.size(); ++j) {
            CHECK(!(corpus[i] == corpus[j]));
        }
    }
    const size_t split = corpus.size() - 2;
    for (size_t i = 0; i < split; ++i) {
        for (size_t j = split; j < corpus.size(); ++j) {
            CHECK(!(corpus[i] == corpus[j]));
        }
    }

    const TrainingReport r = train_generative(spec, corpus, 12, 512.0, 2, 2);
    CHECK(r.parameters > 0);
    CHECK(r.train_tokens > 0 && r.heldout_tokens > 0);
    CHECK(r.validation_tokens > 0);
    CHECK(std::isfinite(r.train_bpb));
    CHECK(std::isfinite(r.validation_bpb));
    CHECK(std::isfinite(r.heldout_bpb));
    CHECK(r.heldout_ci.valid);
    CHECK(r.heldout_bpb < r.uniform_control);

    /* Honest verdict: BeatsNgram only when the CI upper bound is below the
     * fair (cross-split) n-gram control.  Never a fake pass. */
    const bool ci_beats_ngram = r.heldout_ci.valid &&
                                std::isfinite(r.ngram_control) &&
                                r.heldout_ci.hi < r.ngram_control;
    if (ci_beats_ngram) {
        CHECK(r.verdict_kind == TrainingReport::Verdict::BeatsNgram);
    } else {
        CHECK(r.verdict_kind != TrainingReport::Verdict::BeatsNgram);
    }
    CHECK(r.verdict_kind != TrainingReport::Verdict::NoData);

    std::printf("  params=%llu train_bpb=%.3f val_bpb=%.3f heldout_bpb=%.3f [%.3f,%.3f] "
                "uniform=%.3f fair_ngram=%.3f (k=%.3f) ci_beats_ngram=%d verdict=%s\n",
                static_cast<unsigned long long>(r.parameters), r.train_bpb,
                r.validation_bpb, r.heldout_bpb, r.heldout_ci.lo, r.heldout_ci.hi,
                r.uniform_control, r.ngram_control, r.ngram_smoothing,
                ci_beats_ngram ? 1 : 0, r.verdict.c_str());

    /* Fixed seed: two runs are bit-identical. */
    const TrainingReport again = train_generative(spec, corpus, 12, 512.0, 2, 2);
    CHECK(r.train_bpb == again.train_bpb);
    CHECK(r.validation_bpb == again.validation_bpb);
    CHECK(r.heldout_bpb == again.heldout_bpb);
    CHECK(r.verdict_kind == again.verdict_kind);
}

void test_fair_control() {
    std::printf("[fair ngram control]\n");
    /* Train stream is a deterministic 0<->1 alternation.  The eval stream uses
     * symbol 2, which never occurs in train: a fair control can only give it
     * the add-k OOV mass, whereas an in-sample control would have counted the
     * eval stream against itself and scored it very low. */
    const std::vector<uint32_t> train = {0, 1, 0, 1, 0, 1, 0, 1};
    const std::vector<uint32_t> eval = {2, 2, 2, 2, 2, 2};
    double k = 0.0;
    const double fair = ngram_bpb_from(train, eval, 2, &k);
    const double in_sample = ngram_bpb(eval, 2);
    CHECK(std::isfinite(fair));
    CHECK(std::isfinite(in_sample));
    CHECK(k > 0.0);
    CHECK(fair > in_sample + 0.5);
    /* Fitting and scoring train itself must be far better than the OOV eval. */
    const double self = ngram_bpb_from(train, train, 2);
    CHECK(std::isfinite(self));
    CHECK(self < fair);
    /* A degenerate stream is NODATA, never a silent zero. */
    const double empty = ngram_bpb_from({}, eval, 2);
    CHECK(std::isnan(empty));
    std::printf("  fair=%.4f in_sample=%.4f k=%.3f self=%.4f\n", fair, in_sample, k,
                self);
}

void test_sampling() {
    std::printf("[constrained sampling]\n");
    const ModelSpec spec = generative_spec();
    std::unique_ptr<ModelType> model = create(spec);
    CHECK(model != nullptr);
    if (!model) return;
    const std::vector<std::vector<uint32_t>> cands =
        sample_expression_candidates(*model, 8, 14, 0xABCDEFULL);
    CHECK(!cands.empty());
    for (const std::vector<uint32_t>& c : cands) {
        CHECK(grammar::is_complete(c));
        CHECK(grammar::parse(c).has_value());
    }
    std::printf("  sampled=%zu\n", cands.size());
}

void test_verification_and_loop() {
    std::printf("[verification + loop]\n");
    using namespace grammar;

    Expr n;
    n.kind = Expr::Kind::Variable;
    n.var = 2;
    Expr square;
    square.kind = Expr::Kind::Binary;
    square.op = kMul;
    square.children = {n, n};

    const CandidateRecord good =
        verify_math_claim(serialize(square), -8, 8);
    CHECK(good.verdict == "CERTIFIED_RESTRICTED");
    CHECK(good.rank == EvidenceRank::CertifiedRestricted);
    CHECK(!good.certificate_sha256.empty());
    CHECK(good.detail.find("FiniteExhaustion") != std::string::npos);
    CHECK(good.detail.find("finite-domain") != std::string::npos);

    Expr zero;
    zero.kind = Expr::Kind::Number;
    zero.number = 0;
    Expr one;
    one.kind = Expr::Kind::Number;
    one.number = 1;
    Expr minus_one;
    minus_one.kind = Expr::Kind::Binary;
    minus_one.op = kSub;
    minus_one.children = {zero, one};
    const CandidateRecord bad =
        verify_math_claim(serialize(minus_one), -8, 8);
    CHECK(bad.verdict == "REJECTED");
    CHECK(bad.rank == EvidenceRank::Rejected);

    /* An incomplete sentence never gets a certificate: it is quarantined. */
    const CandidateRecord incomplete =
        verify_math_claim({kBos, kAdd, kEnd}, -8, 8);
    CHECK(incomplete.verdict == "QUARANTINED");
    CHECK(incomplete.rank == EvidenceRank::NoData);

    LoopConfig cfg;
    cfg.spec = generative_spec();
    cfg.train_steps = 8;
    cfg.proposals = 6;
    cfg.retrain_steps = 4;
    const LoopReport rep = run_propose_verify_learn(cfg);
    CHECK(rep.proposed == rep.records.size());
    CHECK(rep.certified + rep.invariant_checked + rep.rejected +
              rep.quarantined ==
          rep.proposed);
    CHECK(rep.archived_cells > 0);
    CHECK(rep.archived_cells + rep.unreviewed_cells <= rep.proposed);
    bool any_accepted = false;
    bool any_archived = false;
    for (const CandidateRecord& rec : rep.records) {
        /* A typed absence is never admissible: it lives only as unreviewed. */
        if (rec.rank == EvidenceRank::NoData) CHECK(!rec.archived);
        if (rec.rank == EvidenceRank::CertifiedRestricted ||
            rec.rank == EvidenceRank::InvariantChecked) {
            any_accepted = true;
            CHECK(!rec.certificate_sha256.empty());
            if (rec.archived) any_archived = true;
        }
    }
    CHECK(any_accepted);
    CHECK(any_archived);
    CHECK(rep.rejected + rep.quarantined > 0);
    /* The accepted candidates were fed into the retraining round. */
    CHECK(rep.retrained.steps == cfg.retrain_steps);
    CHECK(rep.retrained.heldout_tokens > 0);
    std::printf("  proposed=%zu certified=%zu invariant=%zu rejected=%zu "
                "quarantined=%zu archived=%zu unreviewed=%zu verdict=%s\n",
                rep.proposed, rep.certified, rep.invariant_checked,
                rep.rejected, rep.quarantined, rep.archived_cells,
                rep.unreviewed_cells, rep.verdict.c_str());
}

/* Reviewed vs unreviewed at the Plan-25 archive boundary.  ModelLab verifies
 * every proposal before archiving it, so a verified record carries a real
 * judge receipt and must be admitted through the fabrication gate; a typed
 * absence (NoData) must stay on the explicit unreviewed surface. */
void test_archive_boundary() {
    std::printf("[archive boundary: reviewed vs unreviewed]\n");
    using namespace grammar;

    /* Negative control: the pre-fix direct insert is retained by the archive,
     * but it is NOT admissible - occupied() stays 0 and the entry is visible
     * only through the named unreviewed surface. */
    cyber::discovery::DiscoveryArchive raw;
    cyber::discovery::ArchiveCell direct;
    direct.descriptor = "math/CERTIFIED_RESTRICTED";
    direct.claim = "n*n >= 0 on [-8,8]";
    direct.fitness = 1.0;
    direct.verdict = cyber::discovery::Verdict::Proven;
    CHECK(raw.insert(direct));
    CHECK(raw.occupied() == 0);
    CHECK(raw.unreviewed_entries() == 1);
    CHECK(raw.unreviewed(direct.descriptor).size() == 1);
    CHECK(!raw.best(direct.descriptor).has_value());

    /* A judged ModelLab result goes through the gate: admissible, occupies a
     * cell, and survives persistence. */
    Expr n;
    n.kind = Expr::Kind::Variable;
    n.var = 2;
    Expr square;
    square.kind = Expr::Kind::Binary;
    square.op = kMul;
    square.children = {n, n};
    const CandidateRecord good = verify_math_claim(serialize(square), -8, 8);
    CHECK(good.rank == EvidenceRank::CertifiedRestricted);

    cyber::discovery::DiscoveryArchive judged;
    const ArchiveDecision admitted = archive_candidate(judged, good);
    CHECK(admitted.reviewed);
    CHECK(admitted.retained);
    CHECK(admitted.fabrication_flags.empty());
    CHECK(!admitted.receipt_sha256.empty());
    CHECK(judged.occupied() == 1);
    CHECK(judged.best("math/CERTIFIED_RESTRICTED").has_value());

    const test_support::ScratchRoot scratch;
    const std::string db = (scratch.path() / "model_lab_archive_boundary.db").string();
    std::remove(db.c_str());
    const cyber::discovery::ArchivePersistence written =
        cyber::discovery::persist_archive(judged, db);
    CHECK(written.ok);
    CHECK(written.written == 1);
    const cyber::discovery::ArchiveLoad loaded =
        cyber::discovery::load_archive(db);
    CHECK(loaded.ok);
    CHECK(loaded.archive.occupied() == 1);
    CHECK(loaded.archive.best("math/CERTIFIED_RESTRICTED").has_value());

    /* A provisional candidate (typed absence) is only unreviewed: occupied()
     * is unchanged and it is never observable as admissible. */
    const CandidateRecord provisional =
        verify_math_claim({kBos, kAdd, kEnd}, -8, 8);
    CHECK(provisional.rank == EvidenceRank::NoData);
    const std::size_t before = judged.occupied();
    const ArchiveDecision kept = archive_candidate(judged, provisional);
    CHECK(!kept.reviewed);
    CHECK(!kept.retained);
    CHECK(kept.unreviewed);
    CHECK(judged.occupied() == before);
    CHECK(judged.unreviewed_entries() == 1);
    CHECK(judged.unreviewed("math/QUARANTINED").size() == 1);
    CHECK(!judged.best("math/QUARANTINED").has_value());
    std::remove(db.c_str());
}

/* Mean next-token bits-per-byte of a candidate set under one model. */
double mean_candidate_bpb(ModelType& model,
                          const std::vector<std::vector<uint32_t>>& cands) {
    double sum = 0.0;
    int n = 0;
    for (const std::vector<uint32_t>& c : cands) {
        const double b = bits_per_byte(model, c);
        if (std::isfinite(b)) {
            sum += b;
            ++n;
        }
    }
    return n > 0 ? sum / static_cast<double>(n)
                 : std::numeric_limits<double>::quiet_NaN();
}

/*
 * Weight retention across several seeds.  The old bug destroyed the trained
 * weights and sampled from a fresh random model; here the model returned by
 * train_generative is the one that is scored and the one that samples, and its
 * held-out bpb must beat the untrained control by a real margin for every
 * seed.
 */
void test_weight_retention_multiseed() {
    std::printf("[weight retention: the trained model is the sampler]\n");
    const std::vector<std::vector<uint32_t>> corpus = seed_expression_corpus();
    constexpr std::size_t kHoldout = 2;
    const std::size_t split = corpus.size() - kHoldout;
    std::vector<uint32_t> held_flat;
    for (std::size_t i = split; i < corpus.size(); ++i) {
        held_flat.insert(held_flat.end(), corpus[i].begin(), corpus[i].end());
    }
    const uint64_t seeds[] = {0x5EEDULL, 0x1234ABCDULL, 0xDEADBEEFULL,
                              0xC1BE2026ULL};
    int beating = 0;
    int sampler_bound = 0;
    for (uint64_t seed : seeds) {
        ModelSpec spec = generative_spec();
        spec.seed = seed;
        std::unique_ptr<ModelType> trained;
        const TrainingReport report =
            train_generative(spec, corpus, 24, 512.0, kHoldout, 0, &trained);
        CHECK(trained != nullptr);
        if (!trained) continue;
        CHECK(std::isfinite(report.heldout_bpb));
        /* The returned object is exactly the one the report measured. */
        const double trained_bpb = bits_per_byte(*trained, held_flat);
        CHECK(trained_bpb == report.heldout_bpb);

        /* Untrained control: same spec, deterministic fresh initialization. */
        std::unique_ptr<ModelType> untrained = create(spec);
        CHECK(untrained != nullptr);
        if (!untrained) continue;
        const double untrained_bpb = bits_per_byte(*untrained, held_flat);
        CHECK(std::isfinite(untrained_bpb));
        const double margin = untrained_bpb - trained_bpb;
        std::printf("  seed=%016llx trained=%.4f untrained=%.4f margin=%+.4f\n",
                    static_cast<unsigned long long>(seed), trained_bpb,
                    untrained_bpb, margin);
        CHECK(margin > 0.02);
        if (margin > 0.02) ++beating;

        /* Sampling goes through the retained weights: on the trained
         * model's own samples, the trained model must score better than the
         * untrained control. */
        const std::vector<std::vector<uint32_t>> samples =
            sample_expression_candidates(*trained, 6, 14, 0xABCDEFULL);
        CHECK(!samples.empty());
        if (!samples.empty()) {
            const double under_trained = mean_candidate_bpb(*trained, samples);
            const double under_untrained =
                mean_candidate_bpb(*untrained, samples);
            std::printf(
                "    samples=%zu mean bpb under trained=%.4f untrained=%.4f\n",
                samples.size(), under_trained, under_untrained);
            CHECK(std::isfinite(under_trained));
            CHECK(std::isfinite(under_untrained));
            CHECK(under_trained < under_untrained);
            if (under_trained < under_untrained) ++sampler_bound;
        }
    }
    CHECK(beating >= 3);
    CHECK(sampler_bound >= 3);
}

/*
 * Physics held-out split.  A trajectory is one SimulationRequest (initial
 * state + integration window), integrated deterministically.  The training
 * tuple is the canonical one; the held-out set is generated from a fixed seed
 * that is independent of the proposal, so it can never be fitted to the
 * candidate.  A train-only pass is SeenOnly and stays unarchived; only a pass
 * on the disjoint held-out set is admitted through the fabrication gate.
 */
void test_physics_held_out_split() {
    std::printf("[physics held-out split]\n");
    using namespace grammar;

    const std::map<std::string, ParamRange> ranges{{"k", {0.1, 10.0}},
                                                  {"m", {0.1, 10.0}}};
    const std::vector<uint32_t> tokens =
        encode_params({{"k", 1.0}, {"m", 1.0}}, ranges);

    /* --- the held-out set is provably disjoint from training ---------- */
    const cyber::physics::TheoryRegistry registry =
        cyber::physics::standard_registry();
    const auto harmonic = registry.create("harmonic-oscillator");
    CHECK(harmonic != nullptr);
    const PhysicsTrajectory train = canonical_physics_trajectory(*harmonic);
    const std::vector<PhysicsTrajectory> held =
        held_out_physics_trajectories(train);
    CHECK(held.size() == kPhysicsHeldOutTrajectories);
    for (std::size_t i = 0; i < held.size(); ++i) {
        CHECK(!same_physics_trajectory(held[i], train));
        CHECK(held[i].initial_state != train.initial_state);
        for (std::size_t j = i + 1; j < held.size(); ++j) {
            CHECK(!same_physics_trajectory(held[i], held[j]));
        }
    }
    /* Determinism: the same split seed reconstructs the same held-out set. */
    const std::vector<PhysicsTrajectory> held_again =
        held_out_physics_trajectories(train);
    CHECK(held.size() == held_again.size());
    for (std::size_t i = 0; i < held.size() && i < held_again.size(); ++i) {
        CHECK(same_physics_trajectory(held[i], held_again[i]));
    }

    /* --- pass on training AND held-out -> archivable ------------------- */
    const CandidateRecord pass = verify_physics_claim(tokens, ranges, 1e-3);
    CHECK(pass.rank == EvidenceRank::InvariantChecked);
    CHECK(pass.split == "HELD-OUT PASS");
    CHECK(pass.training_checks == 1);
    CHECK(pass.held_out_checks == held.size());
    CHECK(pass.param_held_out_checks > 0);
    CHECK(!pass.held_out_failed);
    const cyber::discovery::DiscoveryReceipt pass_receipt =
        discovery_receipt(pass);
    CHECK(pass_receipt.held_out ==
          pass.held_out_checks + pass.param_held_out_checks);
    CHECK(pass_receipt.held_out > 0);
    CHECK(pass_receipt.checks > 0);
    cyber::discovery::FabricationContext context;
    context.proposer_artifact = pass_receipt.claim;
    const cyber::discovery::FabricationReview pass_review =
        cyber::discovery::detect_fabrication(pass_receipt, pass.fitness, context);
    CHECK(pass_review.clean());
    cyber::discovery::DiscoveryArchive judged;
    const ArchiveDecision admitted = archive_candidate(judged, pass);
    CHECK(admitted.retained);
    CHECK(admitted.reviewed);
    CHECK(admitted.fabrication_flags.empty());
    CHECK(judged.occupied() == 1);

    /* --- negative control: training-only (held_out=0) stays unarchived -- */
    PhysicsSplit train_only;
    train_only.train = train;
    const CandidateRecord only =
        verify_physics_candidate(tokens, ranges, 1e-3, &train_only);
    CHECK(only.rank == EvidenceRank::InvariantChecked);
    CHECK(only.split == "TRAIN-ONLY");
    CHECK(only.held_out_checks == 0);
    const cyber::discovery::DiscoveryReceipt only_receipt =
        discovery_receipt(only);
    CHECK(only_receipt.held_out == 0);
    bool seen_only = false;
    for (const std::string& flag : only_receipt.fabrication_flags) {
        if (flag.find("seen-only") != std::string::npos) seen_only = true;
    }
    cyber::discovery::DiscoveryArchive provisional;
    const ArchiveDecision kept = archive_candidate(provisional, only);
    CHECK(!kept.retained);
    CHECK(provisional.occupied() == 0);
    bool flag_seen = false;
    for (const std::string& flag : kept.fabrication_flags) {
        if (flag.find("seen-only") != std::string::npos) flag_seen = true;
    }
    CHECK(flag_seen);
    (void)seen_only;

    /* --- training pass, held-out fail -> rejected with a witness ------- */
    PhysicsSplit stress;
    stress.train = train;
    PhysicsTrajectory coarse = train;
    coarse.label = "stress-coarse";
    coarse.h = 0.5;
    coarse.t1 = 40.0 * M_PI;
    stress.held_out = {coarse};
    const CandidateRecord failed =
        verify_physics_candidate(tokens, ranges, 1e-6, &stress);
    CHECK(failed.rank == EvidenceRank::Rejected);
    CHECK(failed.split == "HELD-OUT FAIL");
    CHECK(failed.held_out_failed);
    CHECK(failed.held_out_checks == 1);
    CHECK(failed.detail.find("held-out-witness=stress-coarse") !=
          std::string::npos);
    cyber::discovery::DiscoveryArchive rejected_archive;
    const ArchiveDecision withheld =
        archive_candidate(rejected_archive, failed);
    CHECK(!withheld.retained);
    CHECK(rejected_archive.occupied() == 0);

    /* --- held-out that cannot be constructed -> typed NODATA ----------- */
    PhysicsSplit uncheckable;
    uncheckable.train = train;
    PhysicsTrajectory broken = train;
    broken.label = "broken-state";
    broken.initial_state = {1.0}; /* wrong dimension for this theory */
    uncheckable.held_out = {broken};
    const CandidateRecord nodata =
        verify_physics_candidate(tokens, ranges, 1e-3, &uncheckable);
    CHECK(nodata.rank == EvidenceRank::NoData);
    CHECK(nodata.split == "NODATA");
    CHECK(nodata.held_out_checks == 0);
    CHECK(nodata.detail.find("held-out-uncheckable") != std::string::npos);

    std::printf("  pass held_out=%zu split=%s | train-only held_out=%zu | "
                "fail split=%s | nodata split=%s\n",
                pass.held_out_checks, pass.split.c_str(),
                only.held_out_checks, failed.split.c_str(),
                nodata.split.c_str());
}

/*
 * Parameter-space held-out split.  The trajectory split varies the initial
 * condition and the integration window, never the theory parameter vector
 * (the parameters are the proposal itself).  This split derives neighbouring
 * vectors inside the theory's legal [lower, upper] range from a fixed ladder
 * (+-5%, +-10% per coordinate, clamped, plus one seeded joint move) and
 * requires the invariants to hold there too.
 *
 * Negative-control semantics: with the parameter split disabled the record
 * keeps param_held_out at 0 and is archiveable only on the trajectory split's
 * evidence (a real, disjoint held-out set).  The parameter axis can never
 * rescue a TRAIN-ONLY record: it is evaluated only on the held-out
 * trajectories and rides on the trajectory split.
 */
void test_physics_parameter_held_out_split() {
    std::printf("[physics parameter held-out split]\n");
    using namespace grammar;

    const std::map<std::string, ParamRange> ranges{{"k", {0.1, 10.0}},
                                                  {"m", {0.1, 10.0}}};
    const std::vector<uint32_t> tokens =
        encode_params({{"k", 1.0}, {"m", 1.0}}, ranges);

    const cyber::physics::TheoryRegistry registry =
        cyber::physics::standard_registry();
    const auto harmonic = registry.create("harmonic-oscillator");
    CHECK(harmonic != nullptr);
    const std::vector<cyber::physics::TunableParameter> tunables =
        harmonic->tunables();
    CHECK(tunables.size() == 2);
    /* The decoded proposal, not the raw request: 9-level quantization. */
    const std::map<std::string, double> proposal =
        decode_params(tokens, ranges);

    /* --- deterministic, in range, disjoint from the proposal ---------- */
    const auto neighbours = held_out_physics_parameters(tunables, proposal);
    const auto neighbours_again =
        held_out_physics_parameters(tunables, proposal);
    CHECK(!neighbours.empty());
    CHECK(neighbours.size() == neighbours_again.size());
    for (std::size_t i = 0; i < neighbours.size() && i < neighbours_again.size();
         ++i) {
        CHECK(neighbours[i] == neighbours_again[i]);
    }
    CHECK(param_vectors_digest(neighbours) ==
          param_vectors_digest(neighbours_again));
    for (std::size_t i = 0; i < neighbours.size(); ++i) {
        CHECK(neighbours[i] != proposal);
        for (const auto& t : tunables) {
            const auto it = neighbours[i].find(t.name);
            CHECK(it != neighbours[i].end());
            CHECK(it->second >= t.lower && it->second <= t.upper);
        }
        for (std::size_t j = i + 1; j < neighbours.size(); ++j) {
            CHECK(neighbours[i] != neighbours[j]);
        }
    }

    /* --- clamping: a proposal near a bound stays inside the range ----- */
    const auto near_edge =
        held_out_physics_parameters(tunables, {{"k", 9.8}, {"m", 0.1}});
    bool clamped_upper = false;
    for (const auto& v : near_edge) {
        CHECK(v.at("k") >= 0.1 && v.at("k") <= 10.0);
        CHECK(v.at("m") >= 0.1 && v.at("m") <= 10.0);
        if (v.at("k") == 10.0) clamped_upper = true;
    }
    CHECK(clamped_upper);

    /* --- pass on both axes -> archivable ------------------------------ */
    const CandidateRecord pass = verify_physics_claim(tokens, ranges, 1e-3);
    CHECK(pass.split == "HELD-OUT PASS");
    CHECK(!pass.held_out_failed);
    CHECK(pass.held_out_checks > 0);
    CHECK(pass.param_held_out_checks == neighbours.size());
    CHECK(pass.param_held_out_digest == param_vectors_digest(neighbours));
    CHECK(pass.param_held_out_digest.size() == 64);
    CHECK(pass.param_held_out_witness.empty());
    const cyber::discovery::DiscoveryReceipt pass_receipt =
        discovery_receipt(pass);
    CHECK(pass_receipt.held_out ==
          pass.held_out_checks + pass.param_held_out_checks);
    CHECK(pass_receipt.held_out > pass.held_out_checks);
    cyber::discovery::DiscoveryArchive judged;
    const ArchiveDecision admitted = archive_candidate(judged, pass);
    CHECK(admitted.retained);
    CHECK(judged.occupied() == 1);

    /*
     * --- neighbour fail while the trajectory held-out passes ----------
     * h = 0.01 keeps the proposal's relative energy drift far below 1e-6
     * (omega = 1), while the legal corner k = 10, m = 0.1 (omega = 10)
     * drifts far above it.
     */
    PhysicsSplit neighbour_stress;
    neighbour_stress.train = canonical_physics_trajectory(*harmonic);
    PhysicsTrajectory mild = neighbour_stress.train;
    mild.label = "mild-held-out";
    mild.h = 0.01;
    mild.t1 = 2.0 * M_PI;
    neighbour_stress.held_out = {mild};
    neighbour_stress.parameter_neighbours = {
        std::map<std::string, double>{{"k", 10.0}, {"m", 0.1}}};
    const CandidateRecord neighbour_fail =
        verify_physics_candidate(tokens, ranges, 1e-6, &neighbour_stress);
    CHECK(neighbour_fail.split == "HELD-OUT FAIL");
    CHECK(neighbour_fail.held_out_failed);
    CHECK(neighbour_fail.held_out_checks == 1);
    CHECK(neighbour_fail.param_held_out_checks == 1);
    CHECK(neighbour_fail.param_held_out_witness == "k=10,m=0.1");
    CHECK(neighbour_fail.detail.find("param-held-out-witness=k=10,m=0.1") !=
          std::string::npos);
    cyber::discovery::DiscoveryArchive rejected_archive;
    const ArchiveDecision withheld =
        archive_candidate(rejected_archive, neighbour_fail);
    CHECK(!withheld.retained);
    CHECK(rejected_archive.occupied() == 0);

    /* --- explicit neighbours are clamped into the legal range --------- */
    PhysicsSplit clamped;
    clamped.train = neighbour_stress.train;
    clamped.held_out = {mild};
    clamped.parameter_neighbours = {
        std::map<std::string, double>{{"k", 99.0}, {"m", 0.001}}};
    const CandidateRecord clamped_rec =
        verify_physics_candidate(tokens, ranges, 1e-6, &clamped);
    CHECK(clamped_rec.split == "HELD-OUT FAIL");
    CHECK(clamped_rec.param_held_out_witness == "k=10,m=0.1");

    /* --- negative control: parameter split disabled ------------------- */
    PhysicsSplit disabled;
    disabled.train = neighbour_stress.train;
    disabled.held_out = held_out_physics_trajectories(disabled.train);
    disabled.parameter_held_out = false;
    const CandidateRecord only_traj =
        verify_physics_candidate(tokens, ranges, 1e-3, &disabled);
    CHECK(only_traj.split == "HELD-OUT PASS");
    CHECK(only_traj.param_held_out_checks == 0);
    CHECK(only_traj.param_held_out_digest.empty());
    CHECK(discovery_receipt(only_traj).held_out == only_traj.held_out_checks);
    cyber::discovery::DiscoveryArchive traj_archive;
    const ArchiveDecision traj_admitted =
        archive_candidate(traj_archive, only_traj);
    CHECK(traj_admitted.retained);

    /* ... and the parameter axis never rescues a TRAIN-ONLY record. */
    PhysicsSplit train_only;
    train_only.train = neighbour_stress.train;
    const CandidateRecord seen_only =
        verify_physics_candidate(tokens, ranges, 1e-3, &train_only);
    CHECK(seen_only.split == "TRAIN-ONLY");
    CHECK(seen_only.param_held_out_checks == 0);
    CHECK(seen_only.param_held_out_digest.empty());

    for (const auto& v : neighbours) {
        std::printf("  tested %s\n", param_vector_brief(v).c_str());
    }
    std::printf("  pass detail: %s\n", pass.detail.c_str());
    std::printf("  pass traj=%zu param=%zu total=%zu digest=%s | "
                "neighbour-fail split=%s witness=%s | disabled param=%zu | "
                "train-only param=%zu\n",
                pass.held_out_checks, pass.param_held_out_checks,
                pass.held_out_checks + pass.param_held_out_checks,
                pass.param_held_out_digest.c_str(),
                neighbour_fail.split.c_str(),
                neighbour_fail.param_held_out_witness.c_str(),
                only_traj.param_held_out_checks,
                seen_only.param_held_out_checks);
}

/*
 * Proposal range gate.  The decoded parameter vector IS the proposal, so a
 * value outside the selected theory's declared [lower, upper] must be a typed
 * rejection before with_parameters - never a silent clamp, never an
 * instantiation.  Neighbours stay clamped (documented), but a clamped vector
 * that is still invalid (NaN/inf survives min/max) is a typed NODATA.
 */
void test_physics_param_range_gate() {
    std::printf("[physics parameter range gate]\n");
    using namespace grammar;
    const std::map<std::string, ParamRange> ranges{{"k", {0.1, 10.0}},
                                                  {"m", {0.1, 10.0}}};
    const cyber::physics::TheoryRegistry registry =
        cyber::physics::standard_registry();
    const auto harmonic = registry.create("harmonic-oscillator");
    CHECK(harmonic != nullptr);
    if (!harmonic) return;
    const std::vector<cyber::physics::TunableParameter> tunables =
        harmonic->tunables();

    /* --- out-of-range proposal: typed rejection, no side effects ------ */
    const std::map<std::string, ParamRange> wide{{"k", {0.1, 20.0}},
                                                {"m", {0.1, 10.0}}};
    const std::vector<uint32_t> oor_tokens =
        encode_params({{"k", 20.0}, {"m", 1.0}}, wide);
    const std::map<std::string, double> oor_params =
        decode_params(oor_tokens, wide);
    CHECK(oor_params.at("k") > 10.0);
    const CandidateRecord oor =
        verify_physics_claim(oor_tokens, wide, 1e-3);
    CHECK(oor.verdict == "REJECTED");
    CHECK(oor.rank == EvidenceRank::Rejected);
    CHECK(oor.split == "PARAM-RANGE");
    CHECK(oor.detail.find("REJECTED:param-out-of-range:k=") !=
          std::string::npos);
    CHECK(oor.detail.find("not in [0.1,10]") != std::string::npos);
    /* No verification ran: no claim, no certificate, no checks. */
    CHECK(oor.claim.empty());
    CHECK(oor.certificate_sha256.empty());
    CHECK(oor.training_checks == 0);
    CHECK(oor.held_out_checks == 0);
    CHECK(oor.param_held_out_checks == 0);
    cyber::discovery::DiscoveryArchive archive;
    const ArchiveDecision decision = archive_candidate(archive, oor);
    CHECK(!decision.retained);
    CHECK(archive.occupied() == 0);

    /* --- negative control ---------------------------------------------
     * The model boundary enforces the declared tunable range, so the very
     * same vector the proposal gate rejected is refused by with_parameters
     * too - it is never instantiated.  The stable reason comes from the
     * single authority (tunable_parameter_violation), not from the caller. */
    const double boundary_nan = std::numeric_limits<double>::quiet_NaN();
    const double boundary_inf = std::numeric_limits<double>::infinity();
    CHECK(harmonic->with_parameters({{"k", 20.0}, {"m", 1.0}}) == nullptr);
    const std::string oor_reason =
        cyber::physics::tunable_parameter_violation(tunables,
                                                   {{"k", 20.0}, {"m", 1.0}});
    CHECK(oor_reason.rfind("parameter-out-of-range:k=", 0) == 0);
    CHECK(oor_reason.find("not in [0.1,10]") != std::string::npos);

    /* Non-finite values are refused even though range comparisons are false. */
    CHECK(harmonic->with_parameters({{"k", boundary_nan}, {"m", 1.0}}) ==
          nullptr);
    CHECK(harmonic->with_parameters({{"k", boundary_inf}, {"m", 1.0}}) ==
          nullptr);
    CHECK(harmonic->with_parameters({{"k", -boundary_inf}, {"m", 1.0}}) ==
          nullptr);
    CHECK(cyber::physics::tunable_parameter_violation(tunables,
                                                      {{"k", boundary_nan}})
              .rfind("non-finite-parameter:k=nan", 0) == 0);
    CHECK(cyber::physics::tunable_parameter_violation(tunables,
                                                      {{"k", boundary_inf}})
              .rfind("non-finite-parameter:k=inf", 0) == 0);

    /* Unknown names are refused, never silently ignored. */
    CHECK(harmonic->with_parameters({{"not-a-tunable", 1.0}}) == nullptr);
    CHECK(cyber::physics::tunable_parameter_violation(
              tunables, {{"not-a-tunable", 1.0}}) ==
          "unknown-parameter:not-a-tunable");

    /* Closed boundaries are accepted: the gate is a range, not a blanket
     * nullptr.  A partial map is legal too - omitted tunables keep value. */
    CHECK(harmonic->with_parameters({{"k", 0.1}, {"m", 10.0}}) != nullptr);
    CHECK(harmonic->with_parameters({{"k", 10.0}, {"m", 0.1}}) != nullptr);
    CHECK(harmonic->with_parameters({{"m", 1.0}}) != nullptr);
    CHECK(harmonic->with_parameters({}) != nullptr);

    /* --- boundary values are inside the gate -------------------------- */
    for (const auto& vec : {std::map<std::string, double>{{"k", 0.1}, {"m", 10.0}},
                            std::map<std::string, double>{{"k", 10.0}, {"m", 0.1}}}) {
        const std::vector<uint32_t> tokens = encode_params(vec, ranges);
        const std::map<std::string, double> decoded =
            decode_params(tokens, ranges);
        CHECK(std::abs(decoded.at("k") - vec.at("k")) < 1e-12);
        CHECK(std::abs(decoded.at("m") - vec.at("m")) < 1e-12);
        CHECK(physics_param_range_violation(tunables, decoded).empty());
        const CandidateRecord rec = verify_physics_claim(tokens, ranges, 1e-3);
        CHECK(rec.detail.find("param-out-of-range") == std::string::npos);
        CHECK(rec.split != "PARAM-RANGE");
    }

    /* --- NaN / inf are never in range --------------------------------- */
    const double nan = std::numeric_limits<double>::quiet_NaN();
    const double inf = std::numeric_limits<double>::infinity();
    CHECK(!physics_param_range_violation(tunables, {{"k", nan}, {"m", 1.0}})
               .empty());
    CHECK(!physics_param_range_violation(tunables, {{"k", inf}, {"m", 1.0}})
               .empty());
    /* Through the proposal path: a degenerate grammar range decodes NaN. */
    const std::map<std::string, ParamRange> nan_range{{"k", {-inf, inf}},
                                                     {"m", {0.1, 10.0}}};
    const std::vector<uint32_t> nan_tokens =
        encode_params({{"k", 0.0}, {"m", 1.0}}, nan_range);
    CHECK(std::isnan(decode_params(nan_tokens, nan_range).at("k")));
    const CandidateRecord nan_rec =
        verify_physics_claim(nan_tokens, nan_range, 1e-3);
    CHECK(nan_rec.rank == EvidenceRank::Rejected);
    CHECK(nan_rec.split == "PARAM-RANGE");
    CHECK(nan_rec.detail.find("param-out-of-range:k=nan") !=
          std::string::npos);
    /* ... and level 8 over [0.1, inf] decodes +inf. */
    const std::map<std::string, ParamRange> inf_range{{"k", {0.1, inf}},
                                                     {"m", {0.1, 10.0}}};
    const std::vector<uint32_t> inf_tokens{
        kBos, kParamBegin, kParamK,
        kParamValueBase + (kParamLevels - 1), kParamM, kParamValueBase,
        kParamEnd, kEnd};
    CHECK(std::isinf(decode_params(inf_tokens, inf_range).at("k")));
    const CandidateRecord inf_rec =
        verify_physics_claim(inf_tokens, inf_range, 1e-3);
    CHECK(inf_rec.rank == EvidenceRank::Rejected);
    CHECK(inf_rec.split == "PARAM-RANGE");
    CHECK(inf_rec.detail.find("param-out-of-range:k=inf") !=
          std::string::npos);

    /* --- neighbour clamping unchanged; NaN neighbour is typed NODATA -- */
    const auto near_edge =
        held_out_physics_parameters(tunables, {{"k", 9.8}, {"m", 0.1}});
    bool clamped_upper = false;
    for (const auto& v : near_edge) {
        CHECK(v.at("k") >= 0.1 && v.at("k") <= 10.0);
        CHECK(v.at("m") >= 0.1 && v.at("m") <= 10.0);
        if (v.at("k") == 10.0) clamped_upper = true;
    }
    CHECK(clamped_upper);
    PhysicsSplit bad;
    bad.train = canonical_physics_trajectory(*harmonic);
    bad.held_out = held_out_physics_trajectories(bad.train);
    bad.parameter_neighbours = {
        std::map<std::string, double>{{"k", nan}, {"m", 1.0}}};
    const CandidateRecord bad_rec = verify_physics_candidate(
        encode_params({{"k", 1.0}, {"m", 1.0}}, ranges), ranges, 1e-3, &bad);
    CHECK(bad_rec.rank == EvidenceRank::NoData);
    CHECK(bad_rec.split == "NODATA");
    CHECK(bad_rec.detail.find("param-held-out-out-of-range") !=
          std::string::npos);
    CHECK(bad_rec.param_held_out_checks == 0);

    std::printf("  proposal=%s -> %s | nan_k=%s | inf_k=%s | "
                "boundary gate ok | nan neighbour=%s\n",
                param_vector_brief(oor_params).c_str(),
                oor.detail.c_str(), nan_rec.split.c_str(),
                inf_rec.split.c_str(), bad_rec.split.c_str());
}

} // namespace

/* Acceptance matrix: a math candidate is accepted only when the base proof
 * succeeds AND the subject-mutation audit is NON_VACUOUS.  The cut-wire
 * (CYBER_VACUITY_AUDIT=0) restores the old base-only accept, which is the
 * negative control: the same vacuous candidate is then certified and
 * archived. */
void test_math_vacuity_acceptance() {
    std::printf("[math acceptance: base proof AND non-vacuity]\n");
    using namespace grammar;

    Expr n;
    n.kind = Expr::Kind::Variable;
    n.var  = 2;
    Expr square;
    square.kind = Expr::Kind::Binary;
    square.op   = kMul;
    square.children = {n, n};

    /* 3 is inside the grammar's number range [-4,4]; a parsed constant is
     * what the audit sees, so the test uses one the grammar can encode. */
    Expr constant;
    constant.kind   = Expr::Kind::Number;
    constant.number = 3;

    const char* saved = std::getenv("CYBER_VACUITY_AUDIT");
    const std::string saved_value = saved ? saved : "";

    /* 1. A real candidate: n*n >= 0 on [-8,8] kills every subject mutant. */
    {
        const CandidateRecord real = verify_math_claim(serialize(square), -8, 8);
        CandidateRecord archivable = real;
        const bool archived = archive_verified(archivable);
        std::printf("  matrix candidate=n*n base=%s acceptance=%s vacuity=%s "
                    "archived=%d\n",
                    real.certificate_sha256.empty() ? "none" : "certified",
                    real.acceptance.c_str(), real.vacuity_verdict.c_str(),
                    static_cast<int>(archived));
        CHECK(real.verdict == "CERTIFIED_RESTRICTED");
        CHECK(real.rank == EvidenceRank::CertifiedRestricted);
        CHECK(real.acceptance == "ACCEPTED");
        CHECK(real.vacuity_verdict == "NON_VACUOUS");
        CHECK(real.vacuity_reason.find("NON_VACUOUS:killed=") != std::string::npos);
        CHECK(real.vacuity_sha256.size() == 64);
        CHECK(real.detail.find("vacuity=NON_VACUOUS") != std::string::npos);
        CHECK(archived);
        CHECK(archivable.archived);
    }

    /* 2. A vacuous candidate: the constant 3 satisfies `>= 0`, but the
     *    off-by-one mutant (2) still satisfies it, so the specification does
     *    not pin the subject down.  The refusal names the survivor. */
    {
        CandidateRecord vacuous = verify_math_claim(serialize(constant), -8, 8);
        std::printf("  matrix candidate=3 base=%s acceptance=%s vacuity=%s "
                    "detail=%s\n",
                    vacuous.certificate_sha256.empty() ? "none" : "certified",
                    vacuous.acceptance.c_str(), vacuous.vacuity_verdict.c_str(),
                    vacuous.detail.c_str());
        CHECK(vacuous.verdict == "REJECTED");
        CHECK(vacuous.rank == EvidenceRank::Rejected);
        CHECK(vacuous.acceptance == "REFUSED");
        CHECK(vacuous.vacuity_verdict == "VACUOUS");
        CHECK(vacuous.detail.rfind("REFUSED:VACUOUS:surviving-mutant:", 0) == 0);
        CHECK(vacuous.detail.find("M2:off-by-one") != std::string::npos);
        CHECK(!vacuous.certificate_sha256.empty()); /* the base proof did succeed */
        CHECK(!archive_verified(vacuous));
        CHECK(!vacuous.archived);
    }

    /* 3. Cut-wire negative control: the audit is skipped, the base accept is
     *    back, and the same candidate becomes admissible. */
    {
        setenv("CYBER_VACUITY_AUDIT", "0", 1);
        CandidateRecord control = verify_math_claim(serialize(constant), -8, 8);
        const bool archived = archive_verified(control);
        std::printf("  matrix cut-wire candidate=3 acceptance=%s vacuity=%s "
                    "archived=%d\n",
                    control.acceptance.c_str(), control.vacuity_verdict.c_str(),
                    static_cast<int>(archived));
        unsetenv("CYBER_VACUITY_AUDIT");
        if (!saved_value.empty()) setenv("CYBER_VACUITY_AUDIT", saved_value.c_str(), 1);

        CHECK(control.verdict == "CERTIFIED_RESTRICTED");
        CHECK(control.acceptance == "ACCEPTED");
        CHECK(control.vacuity_verdict == "SKIPPED");
        CHECK(archived);
        CHECK(control.archived);
    }

    /* 4. A refuted claim stays REJECTED with its counterexample, not vacuous. */
    {
        Expr zero;
        zero.kind   = Expr::Kind::Number;
        zero.number = 0;
        Expr one;
        one.kind   = Expr::Kind::Number;
        one.number = 1;
        Expr minus_one;
        minus_one.kind     = Expr::Kind::Binary;
        minus_one.op       = kSub;
        minus_one.children = {zero, one};
        const CandidateRecord refuted = verify_math_claim(serialize(minus_one), -8, 8);
        CHECK(refuted.verdict == "REJECTED");
        CHECK(refuted.detail.rfind("counterexample=", 0) == 0);
        CHECK(refuted.vacuity_verdict == "NODATA");
    }

    if (saved_value.empty()) {
        unsetenv("CYBER_VACUITY_AUDIT");
    } else {
        setenv("CYBER_VACUITY_AUDIT", saved_value.c_str(), 1);
    }
}

int main() {
    test_registry();
    test_determinism();
    test_kernel_parity();
    test_controls();
    test_training_and_bpb();
    test_grammar();
    test_generative_training();
    test_fair_control();
    test_sampling();
    test_weight_retention_multiseed();
    test_verification_and_loop();
    test_math_vacuity_acceptance();
    test_archive_boundary();
    test_physics_held_out_split();
    test_physics_parameter_held_out_split();
    test_physics_param_range_gate();

    std::printf("\n%d checks, %d failures\n", g_checks, g_failures);
    return g_failures == 0 ? 0 : 1;
}
