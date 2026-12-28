#include "cyber/frontier_p2_continual_learning2.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cmath>
#include <fstream>
#include <limits>
#include <sstream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace cyber {
namespace frontier {
namespace p2cl2 {

namespace {

bool valid_task(int task) { return task >= 0 && task < kNumTasks; }

double sq(double v) { return v * v; }

std::string trim(const std::string & s) {
    std::size_t a = 0, b = s.size();
    while (a < b && std::isspace(static_cast<unsigned char>(s[a]))) ++a;
    while (b > a && std::isspace(static_cast<unsigned char>(s[b - 1]))) --b;
    return s.substr(a, b - a);
}

}  // namespace

// ---------------------------------------------------------------------------
// PrototypeModel
// ---------------------------------------------------------------------------
void PrototypeModel::observe(int task, const double * x) {
    if (!valid_task(task) || x == nullptr)
        throw std::invalid_argument("PrototypeModel::observe bad args");
    Stats & s = stats_[static_cast<std::size_t>(task)];
    s.n += 1;
    const double inv_n = 1.0 / static_cast<double>(s.n);
    for (int d = 0; d < kTaskDim; ++d) {
        const std::size_t di = static_cast<std::size_t>(d);
        const double delta = x[d] - s.mean[di];
        s.mean[di] += delta * inv_n;
        const double delta2 = x[d] - s.mean[di];
        s.m2[di] += delta * delta2;
    }
}

void PrototypeModel::observe_dataset(int task, const Dataset & ds) {
    if (ds.x.size() < static_cast<std::size_t>(ds.n) * kTaskDim)
        throw std::invalid_argument("PrototypeModel::observe_dataset bad dataset");
    for (int i = 0; i < ds.n; ++i) observe(task, ds.xrow(i));
}

bool PrototypeModel::has_task(int task) const {
    return valid_task(task) &&
           stats_[static_cast<std::size_t>(task)].n > 0;
}

int PrototypeModel::count(int task) const {
    return valid_task(task) ? stats_[static_cast<std::size_t>(task)].n : 0;
}

bool PrototypeModel::centroid(int task, double * out) const {
    if (!has_task(task) || out == nullptr) return false;
    const Stats & s = stats_[static_cast<std::size_t>(task)];
    for (int d = 0; d < kTaskDim; ++d)
        out[d] = s.mean[static_cast<std::size_t>(d)];
    return true;
}

double PrototypeModel::gaussian_score(int task, const double * x,
                                      double var_floor) const {
    if (!has_task(task) || x == nullptr)
        return std::numeric_limits<double>::infinity();
    const Stats & s = stats_[static_cast<std::size_t>(task)];
    const double floor_v = std::max(1e-6, var_floor);
    double sc = 0.0;
    for (int d = 0; d < kTaskDim; ++d) {
        const std::size_t di = static_cast<std::size_t>(d);
        const double var = s.n > 1 ? s.m2[di] / static_cast<double>(s.n - 1) : 0.0;
        const double v = var + floor_v;
        sc += sq(x[d] - s.mean[di]) / v + std::log(v);
    }
    return sc;
}

double PrototypeModel::euclid_score(int task, const double * x) const {
    if (!has_task(task) || x == nullptr)
        return std::numeric_limits<double>::infinity();
    const Stats & s = stats_[static_cast<std::size_t>(task)];
    double sc = 0.0;
    for (int d = 0; d < kTaskDim; ++d)
        sc += sq(x[d] - s.mean[static_cast<std::size_t>(d)]);
    return sc;
}

int PrototypeModel::predict_gaussian(const double * x,
                                     const std::vector<int> & seen,
                                     double var_floor) const {
    int best = -1;
    double best_score = std::numeric_limits<double>::infinity();
    for (int t : seen) {
        if (!has_task(t)) continue;
        const double sc = gaussian_score(t, x, var_floor);
        if (sc < best_score) {
            best_score = sc;
            best = t;
        }
    }
    return best;
}

int PrototypeModel::predict_euclid(const double * x,
                                   const std::vector<int> & seen) const {
    int best = -1;
    double best_score = std::numeric_limits<double>::infinity();
    for (int t : seen) {
        if (!has_task(t)) continue;
        const double sc = euclid_score(t, x);
        if (sc < best_score) {
            best_score = sc;
            best = t;
        }
    }
    return best;
}

std::size_t PrototypeModel::bytes() const {
    return static_cast<std::size_t>(kNumTasks) * (2 * kTaskDim) * sizeof(double);
}

// ---------------------------------------------------------------------------
// KeyBankRouter
// ---------------------------------------------------------------------------
void KeyBankRouter::add_key(int task, const double * x) {
    if (!valid_task(task) || x == nullptr)
        throw std::invalid_argument("KeyBankRouter::add_key bad args");
    std::array<double, kTaskDim> k{};
    for (int d = 0; d < kTaskDim; ++d) k[static_cast<std::size_t>(d)] = x[d];
    keys_[static_cast<std::size_t>(task)].push_back(k);
}

void KeyBankRouter::add_keys_from_dataset(int task, const Dataset & ds,
                                          int num_keys, Rng & rng) {
    if (!valid_task(task))
        throw std::invalid_argument("KeyBankRouter::add_keys_from_dataset bad task");
    if (num_keys <= 0 || ds.n <= 0) return;
    if (ds.x.size() < static_cast<std::size_t>(ds.n) * kTaskDim)
        throw std::invalid_argument("KeyBankRouter::add_keys_from_dataset bad ds");
    std::vector<int> idx(static_cast<std::size_t>(ds.n));
    for (int i = 0; i < ds.n; ++i) idx[static_cast<std::size_t>(i)] = i;
    rng.shuffle(idx);
    const int take = std::min(num_keys, ds.n);
    for (int j = 0; j < take; ++j)
        add_key(task, ds.xrow(idx[static_cast<std::size_t>(j)]));
}

void KeyBankRouter::clear() {
    for (auto & v : keys_) v.clear();
}

int KeyBankRouter::keys_for_task(int task) const {
    if (!valid_task(task)) return 0;
    return static_cast<int>(keys_[static_cast<std::size_t>(task)].size());
}

int KeyBankRouter::total_keys() const {
    int n = 0;
    for (const auto & v : keys_) n += static_cast<int>(v.size());
    return n;
}

int KeyBankRouter::predict(const double * x, const std::vector<int> & seen,
                           int k) const {
    if (x == nullptr) return -1;
    struct Ref {
        double dist;
        int task;
        int order;
    };
    std::vector<Ref> all;
    int order = 0;
    for (int t : seen) {
        if (!valid_task(t)) continue;
        for (const auto & key : keys_[static_cast<std::size_t>(t)]) {
            double d2 = 0.0;
            for (int d = 0; d < kTaskDim; ++d)
                d2 += sq(x[d] - key[static_cast<std::size_t>(d)]);
            all.push_back(Ref{d2, t, order++});
        }
    }
    if (all.empty()) return -1;
    std::sort(all.begin(), all.end(), [](const Ref & a, const Ref & b) {
        if (a.dist != b.dist) return a.dist < b.dist;
        return a.order < b.order;
    });
    const int kk = std::max(1, std::min(k, static_cast<int>(all.size())));
    std::array<int, kNumTasks> votes{};
    for (int i = 0; i < kk; ++i)
        votes[static_cast<std::size_t>(all[static_cast<std::size_t>(i)].task)] += 1;
    const int nearest_task = all[0].task;
    int best_votes = votes[static_cast<std::size_t>(nearest_task)];
    for (int t : seen) {
        if (!valid_task(t)) continue;
        best_votes = std::max(best_votes, votes[static_cast<std::size_t>(t)]);
    }
    if (votes[static_cast<std::size_t>(nearest_task)] == best_votes)
        return nearest_task;
    for (const auto & r : all) {
        if (votes[static_cast<std::size_t>(r.task)] == best_votes) return r.task;
    }
    return nearest_task;
}

std::size_t KeyBankRouter::bytes() const {
    return static_cast<std::size_t>(total_keys()) * kTaskDim * sizeof(double);
}

// ---------------------------------------------------------------------------
// BoundaryDetector
// ---------------------------------------------------------------------------
BoundaryDetector::BoundaryDetector(int window, int hop, double threshold,
                                   int min_segment)
    : window_(std::max(2, window)),
      hop_(std::max(1, hop)),
      threshold_(threshold),
      min_segment_(std::max(4, min_segment)),
      ring_(static_cast<std::size_t>(std::max(2, window))) {
    reset();
}

void BoundaryDetector::reset() {
    seen_ = 0;
    detections_ = 0;
    last_boundary_ = -1;
    last_stat_ = 0.0;
    seg_n_ = 0;
    seg_sum_.fill(0.0);
    seg_sumsq_.fill(0.0);
    for (auto & r : ring_) r.fill(0.0);
    ring_pos_ = 0;
    ring_n_ = 0;
    win_sum_.fill(0.0);
    win_sumsq_.fill(0.0);
    since_detect_ = 0;
}

void BoundaryDetector::reset_segment_from_window() {
    // The trailing window is treated as the start of the new segment; clear the
    // window so reference stats accumulate the new segment's own history.
    seg_n_ = ring_n_;
    seg_sum_ = win_sum_;
    seg_sumsq_ = win_sumsq_;
    for (auto & r : ring_) r.fill(0.0);
    ring_pos_ = 0;
    ring_n_ = 0;
    win_sum_.fill(0.0);
    win_sumsq_.fill(0.0);
    since_detect_ = 0;
}

bool BoundaryDetector::observe(const double * x) {
    if (x == nullptr) return false;
    const int idx = seen_;
    ++seen_;

    // Update segment stats (including current trailing window).
    seg_n_ += 1;
    for (int d = 0; d < kTaskDim; ++d) {
        const std::size_t di = static_cast<std::size_t>(d);
        seg_sum_[di] += x[d];
        seg_sumsq_[di] += x[d] * x[d];
    }

    // Update trailing ring/window.
    if (ring_n_ < window_) {
        std::array<double, kTaskDim> row{};
        for (int d = 0; d < kTaskDim; ++d)
            row[static_cast<std::size_t>(d)] = x[d];
        ring_[static_cast<std::size_t>(ring_pos_)] = row;
        ring_pos_ = (ring_pos_ + 1) % window_;
        ring_n_ += 1;
        for (int d = 0; d < kTaskDim; ++d) {
            const std::size_t di = static_cast<std::size_t>(d);
            win_sum_[di] += x[d];
            win_sumsq_[di] += x[d] * x[d];
        }
    } else {
        const auto & old = ring_[static_cast<std::size_t>(ring_pos_)];
        for (int d = 0; d < kTaskDim; ++d) {
            const std::size_t di = static_cast<std::size_t>(d);
            win_sum_[di] -= old[di];
            win_sumsq_[di] -= old[di] * old[di];
            win_sum_[di] += x[d];
            win_sumsq_[di] += x[d] * x[d];
        }
        std::array<double, kTaskDim> row{};
        for (int d = 0; d < kTaskDim; ++d)
            row[static_cast<std::size_t>(d)] = x[d];
        ring_[static_cast<std::size_t>(ring_pos_)] = row;
        ring_pos_ = (ring_pos_ + 1) % window_;
    }

    if (ring_n_ < window_) return false;
    ++since_detect_;
    if ((idx + 1) % hop_ != 0) return false;
    const int n_ref = seg_n_ - ring_n_;
    if (n_ref < min_segment_ || since_detect_ < min_segment_) return false;

    double stat = 0.0;
    const double win_frac = 1.0 / static_cast<double>(ring_n_);
    const double ref_frac = 1.0 / static_cast<double>(n_ref);
    for (int d = 0; d < kTaskDim; ++d) {
        const std::size_t di = static_cast<std::size_t>(d);
        const double ref_sum = seg_sum_[di] - win_sum_[di];
        const double ref_sumsq = seg_sumsq_[di] - win_sumsq_[di];
        const double ref_mean = ref_sum / static_cast<double>(n_ref);
        const double ref_var =
            std::max(0.0, ref_sumsq / static_cast<double>(n_ref) - sq(ref_mean));
        const double win_mean = win_sum_[di] / static_cast<double>(ring_n_);
        const double v = ref_var + 0.25;
        stat += sq(win_mean - ref_mean) / (v * (win_frac + ref_frac) + 1e-9);
    }
    last_stat_ = stat;
    if (stat > threshold_) {
        detections_ += 1;
        last_boundary_ = std::max(0, idx - ring_n_ + 1);
        reset_segment_from_window();
        return true;
    }
    return false;
}

std::size_t BoundaryDetector::bytes() const {
    // ring window fp64 + segment/window sums (4 vectors) + metadata.
    return static_cast<std::size_t>(window_) * kTaskDim * sizeof(double) +
           static_cast<std::size_t>(4 * kTaskDim) * sizeof(double) + 128;
}

std::vector<int> detect_boundaries(
    const std::vector<std::array<double, kTaskDim>> & stream, int window,
    int hop, double threshold, int min_segment) {
    BoundaryDetector det(window, hop, threshold, min_segment);
    std::vector<int> out;
    for (const auto & row : stream) {
        if (det.observe(row.data())) out.push_back(det.boundary_index());
    }
    return out;
}

// ---------------------------------------------------------------------------
// GenerativeReplayModel
// ---------------------------------------------------------------------------
void GenerativeReplayModel::observe(int task, const TaskSpec & spec,
                                    const double * x, const double * y) {
    if (!valid_task(task) || x == nullptr || y == nullptr)
        throw std::invalid_argument("GenerativeReplayModel::observe bad args");
    const std::size_t ti = static_cast<std::size_t>(task);
    count_[ti] += 1;
    if (spec.loss == LossKind::Classification) {
        int cls = 0;
        for (int c = 1; c < spec.active; ++c)
            if (y[c] > y[cls]) cls = c;
        if (cls < 0 || cls >= kMaxCls) cls = 0;
        const std::size_t ci = static_cast<std::size_t>(cls);
        cls_n_[ti][ci] += 1;
        const int n = cls_n_[ti][ci];
        const double inv_n = 1.0 / static_cast<double>(n);
        auto & mean = cls_mean_[ti][ci];
        auto & m2 = cls_m2_[ti][ci];
        for (int d = 0; d < kTaskDim; ++d) {
            const std::size_t di = static_cast<std::size_t>(d);
            const double delta = x[d] - mean[di];
            mean[di] += delta * inv_n;
            const double delta2 = x[d] - mean[di];
            m2[di] += delta * delta2;
        }
    } else {
        const std::size_t ri = static_cast<std::size_t>(task);
        for (int d = 0; d < kTaskDim; ++d) {
            reg_sum_[ri][static_cast<std::size_t>(d)] += x[d];
            reg_sumsq_[ri][static_cast<std::size_t>(d)] += x[d] * x[d];
        }
        for (int d = 0; d < kTaskOut; ++d) {
            const std::size_t off = static_cast<std::size_t>(kTaskDim + d);
            reg_sum_[ri][off] += y[d];
            reg_sumsq_[ri][off] += y[d] * y[d];
        }
    }
}

void GenerativeReplayModel::sample(int task, const TaskSpec & spec, Rng & rng,
                                   double * x, double * y) const {
    if (x == nullptr || y == nullptr) return;
    for (int d = 0; d < kTaskDim; ++d) x[d] = 0.0;
    for (int d = 0; d < kTaskOut; ++d) y[d] = 0.0;
    if (!valid_task(task)) return;
    const std::size_t ti = static_cast<std::size_t>(task);
    const int total = count_[ti];
    if (total <= 0) return;
    const double var_floor = 0.25;
    if (spec.loss == LossKind::Classification) {
        std::vector<int> classes;
        for (int c = 0; c < std::min(spec.active, kMaxCls); ++c)
            if (cls_n_[ti][static_cast<std::size_t>(c)] > 0)
                classes.push_back(c);
        if (classes.empty()) return;
        // Sample class uniformly among observed active classes.
        const int cls = classes[static_cast<std::size_t>(
            rng.uniform_int(static_cast<int>(classes.size())))];
        const std::size_t ci = static_cast<std::size_t>(cls);
        const int n = cls_n_[ti][ci];
        const auto & mean = cls_mean_[ti][ci];
        const auto & m2 = cls_m2_[ti][ci];
        for (int d = 0; d < kTaskDim; ++d) {
            const std::size_t di = static_cast<std::size_t>(d);
            const double var = n > 1 ? m2[di] / static_cast<double>(n - 1) : 0.0;
            const double sd = std::sqrt(var + var_floor);
            x[d] = mean[di] + sd * rng.normal();
        }
        if (cls >= 0 && cls < kTaskOut) y[cls] = 1.0;
    } else {
        const std::size_t ri = static_cast<std::size_t>(task);
        for (int d = 0; d < kTaskDim; ++d) {
            const std::size_t off = static_cast<std::size_t>(d);
            const double mean = reg_sum_[ri][off] / static_cast<double>(total);
            const double var =
                std::max(0.0, reg_sumsq_[ri][off] / static_cast<double>(total) -
                                  sq(mean));
            x[d] = mean + std::sqrt(var + var_floor) * rng.normal();
        }
        for (int c = 0; c < spec.active; ++c) {
            const std::size_t off = static_cast<std::size_t>(kTaskDim + c);
            const double mean = reg_sum_[ri][off] / static_cast<double>(total);
            const double var =
                std::max(0.0, reg_sumsq_[ri][off] / static_cast<double>(total) -
                                  sq(mean));
            y[c] = mean + std::sqrt(var + var_floor) * rng.normal();
        }
    }
}

std::size_t GenerativeReplayModel::bytes() const {
    const std::size_t per_task =
        static_cast<std::size_t>(kMaxCls) * (2 * kTaskDim) +
        static_cast<std::size_t>(2 * kJoint) + kMaxCls + 1;
    return static_cast<std::size_t>(kNumTasks) * per_task * sizeof(double);
}

// ---------------------------------------------------------------------------
// Hard-stream suites
// ---------------------------------------------------------------------------
std::vector<Task> generate_same_domain_suite(std::uint64_t seed, int n_train,
                                             int n_test, int n_ood) {
    std::vector<Task> suite = p2cl1::generate_task_suite(seed, n_train, n_test, n_ood);
    for (Task & task : suite) {
        auto center = [&](Dataset & ds) {
            for (int i = 0; i < ds.n; ++i) {
                double * xr =
                    &ds.x[static_cast<std::size_t>(i) * kTaskDim];
                for (int d = 0; d < kTaskDim; ++d)
                    xr[d] -= task.spec.mean[static_cast<std::size_t>(d)];
            }
        };
        center(task.train);
        center(task.test);
        center(task.ood);
        task.spec.mean.fill(0.0);
    }
    return suite;
}

std::vector<Task> corrupt_suite_labels(const std::vector<Task> & suite,
                                       double noise_rate,
                                       std::uint64_t seed) {
    std::vector<Task> out = suite;
    const double rate = std::max(0.0, std::min(1.0, noise_rate));
    for (std::size_t ti = 0; ti < out.size(); ++ti) {
        Task & task = out[ti];
        Dataset & ds = task.train;
        Rng rng(p2cl1::mix_seed(
            p2cl1::mix_seed(seed, 0xC0FFEE01ULL),
            static_cast<std::uint64_t>(task.spec.id + 1) * 131ULL + ti));
        for (int i = 0; i < ds.n; ++i) {
            if (rng.uniform() >= rate) continue;
            double * y = &ds.y[static_cast<std::size_t>(i) * kTaskOut];
            if (task.spec.loss == LossKind::Classification) {
                const int K = task.spec.active;
                if (K <= 1) continue;
                int cls = 0;
                for (int c = 1; c < K; ++c)
                    if (y[c] > y[cls]) cls = c;
                const int delta = 1 + rng.uniform_int(K - 1);
                const int ncls = (cls + delta) % K;
                for (int c = 0; c < kTaskOut; ++c) y[c] = 0.0;
                y[ncls] = 1.0;
            } else {
                const double sd = rate * 3.0;
                for (int c = 0; c < task.spec.active; ++c)
                    y[c] += sd * rng.normal();
            }
        }
    }
    return out;
}

void extract_text_features(const std::string & text,
                           std::array<double, kTaskDim> & feat) {
    feat.fill(0.0);
    const std::size_t n = text.size();
    if (n == 0) return;
    std::size_t spaces = 0, upper = 0, digits = 0, code_sym = 0, md_sym = 0;
    std::vector<std::string> tokens;
    std::string cur;
    auto is_tok = [](unsigned char c) {
        return std::isalnum(c) != 0 || c == '_';
    };
    for (std::size_t i = 0; i < n; ++i) {
        const unsigned char c = static_cast<unsigned char>(text[i]);
        if (std::isspace(c)) ++spaces;
        if (std::isupper(c)) ++upper;
        if (std::isdigit(c)) ++digits;
        if (std::string("{}();=<>_[]#\\").find(static_cast<char>(c)) !=
            std::string::npos)
            ++code_sym;
        if (std::string("#*|>`~").find(static_cast<char>(c)) !=
            std::string::npos)
            ++md_sym;
        if (is_tok(c)) {
            cur.push_back(static_cast<char>(std::tolower(c)));
        } else if (!cur.empty()) {
            tokens.push_back(cur);
            cur.clear();
        }
    }
    if (!cur.empty()) tokens.push_back(cur);
    const double dn = static_cast<double>(n);
    std::size_t cpp_hits = 0, prose_hits = 0;
    for (const auto & t : tokens) {
        static const char * const cpp_kw[] = {
            "int", "void", "return", "std", "const", "auto", "struct",
            "class", "if", "for", "while", "include", "template", "bool",
            "double", "uint64_t", "size_t", "namespace", "true", "false"};
        static const char * const prose_kw[] = {
            "the", "and", "for", "with", "plan", "report", "harness",
            "task", "when", "must", "not", "receipt", "lane", "this", "that",
            "from", "are", "was", "will", "into"};
        for (const char * k : cpp_kw)
            if (t == k) { ++cpp_hits; break; }
        for (const char * k : prose_kw)
            if (t == k) { ++prose_hits; break; }
    }
    const double dtok = static_cast<double>(std::max<std::size_t>(1, tokens.size()));
    feat[0] = std::log1p(static_cast<double>(n)) / 5.0;
    feat[1] = static_cast<double>(spaces) / dn;
    feat[2] = static_cast<double>(upper) / dn;
    feat[3] = static_cast<double>(digits) / dn;
    feat[4] = static_cast<double>(code_sym) / dn;
    feat[5] = static_cast<double>(md_sym) / dn;
    feat[6] = 5.0 * static_cast<double>(cpp_hits) / dtok;
    feat[7] = 5.0 * static_cast<double>(prose_hits) / dtok;
}

std::vector<Task> build_real_corpus_tasks(const std::vector<CorpusRow> & rows) {
    std::array<int, kNumTasks> max_label{};
    max_label.fill(-1);
    for (const auto & r : rows) {
        if (!valid_task(r.task) || r.split < 0 || r.split > 2) continue;
        if (r.label < 0 || r.label >= kTaskOut) continue;
        max_label[static_cast<std::size_t>(r.task)] =
            std::max(max_label[static_cast<std::size_t>(r.task)], r.label);
    }
    std::vector<Task> tasks(static_cast<std::size_t>(kNumTasks));
    for (int t = 0; t < kNumTasks; ++t) {
        const int active = max_label[static_cast<std::size_t>(t)] + 1;
        if (active <= 0) continue;
        Task & task = tasks[static_cast<std::size_t>(t)];
        task.spec.id = t;
        task.spec.name = "real_corpus_" + std::to_string(t);
        task.spec.loss = LossKind::Classification;
        task.spec.active = std::min(active, kTaskOut);
        task.spec.mean.fill(0.0);
        auto append = [&](Dataset & ds, const CorpusRow & r) {
            std::array<double, kTaskDim> f{};
            extract_text_features(r.text, f);
            const std::size_t off = static_cast<std::size_t>(ds.n) * kTaskDim;
            ds.x.resize(off + kTaskDim);
            for (int d = 0; d < kTaskDim; ++d)
                ds.x[off + static_cast<std::size_t>(d)] = f[static_cast<std::size_t>(d)];
            const std::size_t yoff = static_cast<std::size_t>(ds.n) * kTaskOut;
            ds.y.resize(yoff + kTaskOut, 0.0);
            if (r.label >= 0 && r.label < kTaskOut)
                ds.y[yoff + static_cast<std::size_t>(r.label)] = 1.0;
            ds.n += 1;
        };
        for (const auto & r : rows) {
            if (r.task != t || r.split < 0 || r.split > 2) continue;
            if (r.label < 0 || r.label >= kTaskOut) continue;
            if (r.split == 0) append(task.train, r);
            else if (r.split == 1) append(task.test, r);
            else append(task.ood, r);
        }
    }
    return tasks;
}

bool load_corpus_tsv(const std::string & path, std::vector<CorpusRow> & rows,
                     std::string & err) {
    rows.clear();
    std::ifstream f(path);
    if (!f) {
        err = "cannot open corpus file: " + path;
        return false;
    }
    std::string line;
    int line_no = 0;
    while (std::getline(f, line)) {
        ++line_no;
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.empty() || line[0] == '#') continue;
        std::array<std::string, 4> cols;
        std::size_t start = 0;
        int col = 0;
        for (int i = 0; i <= 3; ++i) {
            const std::size_t tab = line.find('\t', start);
            if (i < 3) {
                if (tab == std::string::npos) {
                    err = "malformed corpus line " + std::to_string(line_no);
                    return false;
                }
                cols[static_cast<std::size_t>(i)] = line.substr(start, tab - start);
                start = tab + 1;
            } else {
                cols[3] = line.substr(start);
            }
            ++col;
        }
        (void)col;
        CorpusRow r;
        try {
            r.task = std::stoi(cols[0]);
            r.label = std::stoi(cols[1]);
        } catch (...) {
            err = "bad numeric field at corpus line " + std::to_string(line_no);
            return false;
        }
        const std::string & sp = cols[2];
        if (sp == "train") r.split = 0;
        else if (sp == "test") r.split = 1;
        else if (sp == "ood") r.split = 2;
        else {
            try {
                r.split = std::stoi(sp);
            } catch (...) {
                err = "bad split field at corpus line " + std::to_string(line_no);
                return false;
            }
        }
        r.text = trim(cols[3]);
        if (r.text.empty()) continue;
        rows.push_back(std::move(r));
    }
    if (rows.empty()) {
        err = "corpus file has no rows";
        return false;
    }
    return true;
}

}  // namespace p2cl2
}  // namespace frontier
}  // namespace cyber
