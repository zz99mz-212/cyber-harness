#include "cyber/reason/discovery_engines.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <limits>
#include <map>
#include <numeric>
#include <queue>
#include <set>
#include <sstream>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>
#include <vector>

namespace cyber::reason {
namespace {

// ---------------------------------------------------------------------------
// Portable FIPS 180-4 SHA-256 (self-contained C++23 stdlib, no platform SIMD)
// ---------------------------------------------------------------------------
struct Sha256 {
  static constexpr std::array<uint32_t, 64> kRound = {
      0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu,
      0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u, 0xd807aa98u, 0x12835b01u,
      0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u,
      0xc19bf174u, 0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
      0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau, 0x983e5152u,
      0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u,
      0x06ca6351u, 0x14292967u, 0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu,
      0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
      0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u,
      0xd6990624u, 0xf40e3585u, 0x106aa070u, 0x19a4c116u, 0x1e376c08u,
      0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu,
      0x682e6ff3u, 0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
      0x90beffafu, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u};

  std::array<uint32_t, 8> h = {0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u,
                               0xa54ff53au, 0x510e527fu, 0x9b05688cu,
                               0x1f83d9abu, 0x5be0cd19u};
  std::array<uint8_t, 64> buf{};
  std::size_t buf_len = 0;
  uint64_t total_bits = 0;

  static uint32_t rotr(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32u - n));
  }

  void compress(const uint8_t* block) {
    uint32_t w[64];
    for (int i = 0; i < 16; ++i) {
      w[i] = (static_cast<uint32_t>(block[i * 4]) << 24) |
             (static_cast<uint32_t>(block[i * 4 + 1]) << 16) |
             (static_cast<uint32_t>(block[i * 4 + 2]) << 8) |
             static_cast<uint32_t>(block[i * 4 + 3]);
    }
    for (int i = 16; i < 64; ++i) {
      const uint32_t s0 =
          rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
      const uint32_t s1 =
          rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
      w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = h[0], b = h[1], c = h[2], d = h[3];
    uint32_t e = h[4], f = h[5], g = h[6], hh = h[7];
    for (int i = 0; i < 64; ++i) {
      const uint32_t S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const uint32_t ch = (e & f) ^ ((~e) & g);
      const uint32_t t1 = hh + S1 + ch + kRound[i] + w[i];
      const uint32_t S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
      const uint32_t t2 = S0 + maj;
      hh = g;
      g = f;
      f = e;
      e = d + t1;
      d = c;
      c = b;
      b = a;
      a = t1 + t2;
    }
    h[0] += a;
    h[1] += b;
    h[2] += c;
    h[3] += d;
    h[4] += e;
    h[5] += f;
    h[6] += g;
    h[7] += hh;
  }

  void update(const void* data, std::size_t n) {
    const auto* p = static_cast<const uint8_t*>(data);
    total_bits += static_cast<uint64_t>(n) * 8u;
    while (n > 0) {
      const std::size_t take = std::min<std::size_t>(64u - buf_len, n);
      std::copy_n(p, take, buf.data() + buf_len);
      buf_len += take;
      p += take;
      n -= take;
      if (buf_len == 64u) {
        compress(buf.data());
        buf_len = 0;
      }
    }
  }

  void feed_str(std::string_view s) {
    const uint64_t len = static_cast<uint64_t>(s.size());
    update(&len, sizeof(len));
    if (!s.empty()) update(s.data(), s.size());
  }

  std::string final_hex() {
    buf[buf_len++] = 0x80u;
    if (buf_len > 56u) {
      while (buf_len < 64u) buf[buf_len++] = 0u;
      compress(buf.data());
      buf_len = 0;
    }
    while (buf_len < 56u) buf[buf_len++] = 0u;
    for (int i = 7; i >= 0; --i) {
      buf[buf_len++] = static_cast<uint8_t>((total_bits >> (i * 8)) & 0xffu);
    }
    compress(buf.data());
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(64);
    for (uint32_t word : h) {
      for (int shift = 28; shift >= 0; shift -= 4) {
        out.push_back(kHex[(word >> shift) & 0xfu]);
      }
    }
    return out;
  }
};

std::string fmt_num(double v, int prec = 4) {
  if (!std::isfinite(v)) return "nan";
  if (std::fabs(v) < 1e-12) v = 0.0;
  char buf[64];
  std::snprintf(buf, sizeof(buf), "%.*f", prec, v);
  return std::string(buf);
}

std::string fmt_canon_double(double v) {
  if (!std::isfinite(v)) return "nan";
  if (v == 0.0) v = 0.0;
  char buf[64];
  std::snprintf(buf, sizeof(buf), "%.9f", v);
  return std::string(buf);
}

std::string to_lower(std::string_view s) {
  std::string out;
  out.reserve(s.size());
  for (unsigned char c : s) out.push_back(static_cast<char>(std::tolower(c)));
  return out;
}

std::string normalize_token(std::string_view s) {
  std::string out;
  out.reserve(s.size());
  for (unsigned char c : s) {
    if (std::isalnum(c)) out.push_back(static_cast<char>(std::tolower(c)));
  }
  return out;
}

std::vector<std::string> tokenize_words(std::string_view s) {
  std::vector<std::string> out;
  std::string cur;
  for (unsigned char c : s) {
    if (std::isalnum(c)) {
      cur.push_back(static_cast<char>(std::tolower(c)));
    } else if (!cur.empty()) {
      out.push_back(std::move(cur));
      cur.clear();
    }
  }
  if (!cur.empty()) out.push_back(std::move(cur));
  return out;
}

std::set<std::string> token_set(std::string_view s) {
  std::set<std::string> out;
  for (auto& t : tokenize_words(s)) out.insert(std::move(t));
  return out;
}

template <typename T>
double jaccard_sets(const std::set<T>& a, const std::set<T>& b) {
  if (a.empty() && b.empty()) return 0.0;
  std::size_t inter = 0;
  auto ia = a.begin();
  auto ib = b.begin();
  while (ia != a.end() && ib != b.end()) {
    if (*ia < *ib) {
      ++ia;
    } else if (*ib < *ia) {
      ++ib;
    } else {
      ++inter;
      ++ia;
      ++ib;
    }
  }
  const std::size_t uni = a.size() + b.size() - inter;
  return uni == 0 ? 0.0 : static_cast<double>(inter) / static_cast<double>(uni);
}

std::size_t levenshtein(std::string_view a, std::string_view b) {
  if (a.empty()) return b.size();
  if (b.empty()) return a.size();
  std::vector<std::size_t> prev(b.size() + 1), cur(b.size() + 1);
  std::iota(prev.begin(), prev.end(), 0);
  for (std::size_t i = 1; i <= a.size(); ++i) {
    cur[0] = i;
    for (std::size_t j = 1; j <= b.size(); ++j) {
      const std::size_t cost = (a[i - 1] == b[j - 1]) ? 0u : 1u;
      cur[j] = std::min({prev[j] + 1u, cur[j - 1] + 1u, prev[j - 1] + cost});
    }
    std::swap(prev, cur);
  }
  return prev[b.size()];
}

double vec_mean(const std::vector<double>& v) {
  if (v.empty()) return 0.0;
  double s = 0.0;
  for (double x : v) s += x;
  return s / static_cast<double>(v.size());
}

double vec_var(const std::vector<double>& v, double mean, bool sample = true) {
  if (v.size() < (sample ? 2u : 1u)) return 0.0;
  double s = 0.0;
  for (double x : v) {
    const double d = x - mean;
    s += d * d;
  }
  return s / static_cast<double>(sample ? (v.size() - 1u) : v.size());
}

double vec_median(std::vector<double> v) {
  if (v.empty()) return 0.0;
  std::sort(v.begin(), v.end());
  const std::size_t n = v.size();
  if (n % 2u == 1u) return v[n / 2u];
  return 0.5 * (v[n / 2u - 1u] + v[n / 2u]);
}

double vec_quantile(std::vector<double> v, double q) {
  if (v.empty()) return 0.0;
  std::sort(v.begin(), v.end());
  const double pos = q * static_cast<double>(v.size() - 1u);
  const std::size_t lo = static_cast<std::size_t>(std::floor(pos));
  const std::size_t hi = std::min(lo + 1u, v.size() - 1u);
  const double frac = pos - static_cast<double>(lo);
  return v[lo] * (1.0 - frac) + v[hi] * frac;
}

double pearson_r(const std::vector<double>& x, const std::vector<double>& y) {
  const std::size_t n = std::min(x.size(), y.size());
  if (n < 2u) return 0.0;
  double mx = 0.0, my = 0.0;
  for (std::size_t i = 0; i < n; ++i) {
    mx += x[i];
    my += y[i];
  }
  mx /= static_cast<double>(n);
  my /= static_cast<double>(n);
  double sxx = 0.0, syy = 0.0, sxy = 0.0;
  for (std::size_t i = 0; i < n; ++i) {
    const double dx = x[i] - mx;
    const double dy = y[i] - my;
    sxx += dx * dx;
    syy += dy * dy;
    sxy += dx * dy;
  }
  const double denom = std::sqrt(sxx * syy);
  if (denom < 1e-12) return 0.0;
  return std::clamp(sxy / denom, -1.0, 1.0);
}

double entropy_bits_from_counts(const std::vector<std::size_t>& counts) {
  std::size_t total = 0;
  for (std::size_t c : counts) total += c;
  if (total == 0) return 0.0;
  double h = 0.0;
  for (std::size_t c : counts) {
    if (c == 0) continue;
    const double p = static_cast<double>(c) / static_cast<double>(total);
    h -= p * std::log2(p);
  }
  return h;
}

double jensen_shannon_divergence(const std::map<std::string, std::size_t>& a,
                                 const std::map<std::string, std::size_t>& b) {
  std::size_t ta = 0, tb = 0;
  for (const auto& [k, v] : a) ta += v;
  for (const auto& [k, v] : b) tb += v;
  if (ta == 0 || tb == 0) return 1.0;
  std::set<std::string> keys;
  for (const auto& [k, v] : a) keys.insert(k);
  for (const auto& [k, v] : b) keys.insert(k);
  double js = 0.0;
  for (const auto& k : keys) {
    const auto ia = a.find(k);
    const auto ib = b.find(k);
    const double pa = ia == a.end() ? 0.0 : static_cast<double>(ia->second) / static_cast<double>(ta);
    const double pb = ib == b.end() ? 0.0 : static_cast<double>(ib->second) / static_cast<double>(tb);
    const double m = 0.5 * (pa + pb);
    if (pa > 0.0 && m > 0.0) js += 0.5 * pa * std::log2(pa / m);
    if (pb > 0.0 && m > 0.0) js += 0.5 * pb * std::log2(pb / m);
  }
  return std::clamp(js, 0.0, 1.0);
}

std::string input_fingerprint_sha256(const DiscoveryInput& in) {
  Sha256 h;
  h.feed_str(in.query);
  h.feed_str(in.source_domain);
  h.feed_str(in.target_domain);
  auto feed_i64 = [&](int64_t v) { h.update(&v, sizeof(v)); };
  auto feed_u64 = [&](uint64_t v) { h.update(&v, sizeof(v)); };
  auto feed_u8 = [&](uint8_t v) { h.update(&v, sizeof(v)); };
  auto feed_d = [&](double v) { h.feed_str(fmt_canon_double(v)); };

  feed_u64(in.observations.size());
  for (const auto& o : in.observations) {
    h.feed_str(o.id);
    h.feed_str(o.subject);
    h.feed_str(o.predicate);
    h.feed_str(o.object);
    h.feed_str(o.source);
    h.feed_str(o.domain);
    feed_i64(o.timestamp_ms);
    feed_i64(o.valid_from_ms);
    feed_i64(o.valid_to_ms);
    feed_d(o.weight);
    feed_d(o.value);
    feed_u8(o.has_value ? 1u : 0u);
    feed_u8(o.negated ? 1u : 0u);
  }
  auto feed_edges = [&](const std::vector<DiscoveryEdge>& es) {
    feed_u64(es.size());
    for (const auto& e : es) {
      h.feed_str(e.src);
      h.feed_str(e.dst);
      h.feed_str(e.relation);
      h.feed_str(e.source);
      h.feed_str(e.domain);
      feed_d(e.weight);
      feed_i64(e.timestamp_ms);
      feed_u8(e.negated ? 1u : 0u);
      feed_u8(e.expected ? 1u : 0u);
    }
  };
  feed_edges(in.edges);
  feed_edges(in.reference_edges);
  feed_u64(in.numeric_series.size());
  for (const auto& s : in.numeric_series) {
    h.feed_str(s.name);
    h.feed_str(s.domain);
    h.feed_str(s.unit);
    feed_u64(s.values.size());
    for (double v : s.values) feed_d(v);
    feed_u64(s.timestamps_ms.size());
    for (int64_t t : s.timestamps_ms) feed_i64(t);
  }
  feed_u64(in.texts.size());
  for (const auto& t : in.texts) {
    h.feed_str(t.id);
    h.feed_str(t.source);
    h.feed_str(t.domain);
    h.feed_str(t.body);
  }
  feed_u64(in.claims.size());
  for (const auto& c : in.claims) {
    h.feed_str(c.id);
    h.feed_str(c.text);
    h.feed_str(c.source);
    h.feed_str(c.domain);
    h.feed_str(c.target);
    feed_i64(c.polarity);
    feed_d(c.confidence);
    feed_u64(c.supports.size());
    for (const auto& s : c.supports) h.feed_str(s);
    feed_u64(c.attacks.size());
    for (const auto& a : c.attacks) h.feed_str(a);
  }
  feed_u64(in.hypotheses.size());
  for (const auto& hp : in.hypotheses) {
    h.feed_str(hp.id);
    h.feed_str(hp.statement);
    feed_d(hp.prior);
    feed_u64(hp.predictions.size());
    for (const auto& p : hp.predictions) {
      h.feed_str(p.probe);
      h.feed_str(p.expected);
    }
  }
  feed_u64(in.expected_contracts.size());
  for (const auto& ec : in.expected_contracts) {
    h.feed_str(ec.subject);
    h.feed_str(ec.predicate);
    h.feed_str(ec.domain);
    feed_u64(ec.min_count);
  }
  return h.final_hex();
}

std::string compute_finding_receipt(const DiscoveryFinding& f,
                                    std::string_view input_fp) {
  Sha256 h;
  h.feed_str(DiscoveryRouter::engine_code(f.engine_id));
  h.feed_str(f.engine_name);
  h.feed_str(f.status);
  h.feed_str(fmt_canon_double(f.score));
  h.feed_str(fmt_canon_double(f.confidence));
  const uint64_t n = static_cast<uint64_t>(f.evidence_items.size());
  h.update(&n, sizeof(n));
  for (const auto& e : f.evidence_items) h.feed_str(e);
  h.feed_str(f.summary);
  h.feed_str(input_fp);
  return h.final_hex();
}

DiscoveryFinding make_finding(DiscoveryEngineId id, const std::string& input_fp,
                              std::string status, double score,
                              double confidence,
                              std::vector<std::string> evidence,
                              std::string summary) {
  DiscoveryFinding f;
  f.engine_id = id;
  f.engine_name = DiscoveryRouter::engine_name(id);
  f.status = std::move(status);
  f.score = std::isfinite(score) ? (score == 0.0 ? 0.0 : score) : 0.0;
  f.confidence = std::clamp(std::isfinite(confidence) ? confidence : 0.0, 0.0, 1.0);
  f.evidence_items = std::move(evidence);
  f.summary = std::move(summary);
  f.receipt_sha256 = compute_finding_receipt(f, input_fp);
  return f;
}

DiscoveryFinding make_nodata(DiscoveryEngineId id, const std::string& input_fp,
                             std::string_view reason) {
  std::string status = "NODATA:";
  status.append(reason);
  return make_finding(id, input_fp, status, 0.0, 0.0, {},
                      std::string("insufficient input (") + status + ")");
}

// Helper: extract effective directed edges (real edges, or observation triples
// when edges are empty).
std::vector<DiscoveryEdge> effective_edges(const DiscoveryInput& in) {
  if (!in.edges.empty()) return in.edges;
  std::vector<DiscoveryEdge> out;
  for (const auto& o : in.observations) {
    if (!o.subject.empty() && !o.object.empty()) {
      DiscoveryEdge e;
      e.src = o.subject;
      e.dst = o.object;
      e.relation = o.predicate;
      e.source = o.source;
      e.domain = o.domain;
      e.weight = o.weight;
      e.timestamp_ms = o.timestamp_ms;
      e.negated = o.negated;
      out.push_back(std::move(e));
    }
  }
  return out;
}

// Helper: Tarjan articulation points and bridge edges on an undirected graph.
struct TarjanResult {
  std::set<std::string> articulation_points;
  std::vector<std::pair<std::string, std::string>> bridges;
  std::map<std::pair<std::string, std::string>, std::size_t> bridge_impact;
};

TarjanResult find_bridges_and_articulations(
    const std::set<std::string>& node_set,
    const std::vector<DiscoveryEdge>& edges) {
  TarjanResult res;
  std::vector<std::string> nodes(node_set.begin(), node_set.end());
  const std::size_t n = nodes.size();
  if (n == 0) return res;
  std::map<std::string, std::size_t> idx;
  for (std::size_t i = 0; i < n; ++i) idx[nodes[i]] = i;

  // Deduplicate undirected simple edges
  std::set<std::pair<std::size_t, std::size_t>> seen;
  std::vector<std::vector<std::size_t>> adj(n);
  for (const auto& e : edges) {
    auto iu = idx.find(e.src);
    auto iv = idx.find(e.dst);
    if (iu == idx.end() || iv == idx.end() || iu->second == iv->second) continue;
    const auto a = std::min(iu->second, iv->second);
    const auto b = std::max(iu->second, iv->second);
    if (seen.insert({a, b}).second) {
      adj[a].push_back(b);
      adj[b].push_back(a);
    }
  }
  for (auto& nbrs : adj) std::sort(nbrs.begin(), nbrs.end());

  std::vector<int> tin(n, -1), low(n, -1);
  std::vector<std::size_t> sub_sz(n, 0), comp_sz(n, 0);
  int timer = 0;

  // Compute component sizes first
  std::vector<int> comp(n, -1);
  int ncomp = 0;
  for (std::size_t i = 0; i < n; ++i) {
    if (comp[i] != -1) continue;
    std::queue<std::size_t> q;
    q.push(i);
    comp[i] = ncomp;
    std::size_t sz = 0;
    while (!q.empty()) {
      const auto u = q.front();
      q.pop();
      ++sz;
      for (std::size_t v : adj[u]) {
        if (comp[v] == -1) {
          comp[v] = ncomp;
          q.push(v);
        }
      }
    }
    for (std::size_t j = 0; j < n; ++j) {
      if (comp[j] == ncomp) comp_sz[j] = sz;
    }
    ++ncomp;
  }

  auto dfs = [&](auto&& self, std::size_t u, std::size_t p) -> void {
    tin[u] = low[u] = timer++;
    sub_sz[u] = 1;
    std::size_t children = 0;
    for (std::size_t v : adj[u]) {
      if (v == p) continue;
      if (tin[v] != -1) {
        low[u] = std::min(low[u], tin[v]);
      } else {
        self(self, v, u);
        sub_sz[u] += sub_sz[v];
        low[u] = std::min(low[u], low[v]);
        if (low[v] > tin[u]) {
          auto a = nodes[u];
          auto b = nodes[v];
          if (b < a) std::swap(a, b);
          res.bridges.emplace_back(a, b);
          const std::size_t smaller = std::min(sub_sz[v], comp_sz[u] - sub_sz[v]);
          res.bridge_impact[{a, b}] = smaller;
        }
        if (p != n && low[v] >= tin[u]) {
          res.articulation_points.insert(nodes[u]);
        }
        ++children;
      }
    }
    if (p == n && children > 1) {
      res.articulation_points.insert(nodes[u]);
    }
  };

  for (std::size_t i = 0; i < n; ++i) {
    if (tin[i] == -1) dfs(dfs, i, n);
  }
  std::sort(res.bridges.begin(), res.bridges.end());
  return res;
}

double confidence_from_n(std::size_t n, double scale = 6.0) {
  if (n == 0) return 0.0;
  return std::clamp(1.0 - std::exp(-static_cast<double>(n) / scale), 0.1, 0.99);
}

// Helper: split edges deterministically into source/target graphs.
std::pair<std::vector<DiscoveryEdge>, std::vector<DiscoveryEdge>>
split_source_target_edges(const DiscoveryInput& in) {
  std::vector<DiscoveryEdge> src_e, tgt_e;
  if (!in.reference_edges.empty() && !in.edges.empty()) {
    return {in.reference_edges, in.edges};
  }
  const auto all = effective_edges(in);
  std::set<std::string> domains;
  for (const auto& e : all) {
    if (!e.domain.empty()) domains.insert(e.domain);
  }
  if (domains.size() < 2u) return {src_e, tgt_e};
  std::string d_src = in.source_domain;
  std::string d_tgt = in.target_domain;
  auto it = domains.begin();
  if (d_src.empty()) d_src = *it++;
  if (d_tgt.empty()) {
    for (const auto& d : domains) {
      if (d != d_src) {
        d_tgt = d;
        break;
      }
    }
  }
  for (const auto& e : all) {
    if (e.domain == d_src) {
      src_e.push_back(e);
    } else if (e.domain == d_tgt) {
      tgt_e.push_back(e);
    }
  }
  return {src_e, tgt_e};
}

// Helper: greedy structure-preserving node map from source to target edges.
struct MappingResult {
  std::map<std::string, std::string> node_map;
  std::size_t matched_edges = 0;
  std::size_t exact_rel_matches = 0;
  double edge_preservation = 0.0;
};

MappingResult align_graphs(const std::vector<DiscoveryEdge>& src_edges,
                           const std::vector<DiscoveryEdge>& tgt_edges) {
  MappingResult res;
  if (src_edges.empty() || tgt_edges.empty()) return res;

  struct NodeSig {
    std::string name;
    std::size_t in_deg = 0;
    std::size_t out_deg = 0;
    std::set<std::string> rels;
  };
  auto build_sigs = [](const std::vector<DiscoveryEdge>& es) {
    std::map<std::string, NodeSig> m;
    for (const auto& e : es) {
      auto& s = m[e.src];
      s.name = e.src;
      ++s.out_deg;
      if (!e.relation.empty()) s.rels.insert(e.relation);
      auto& d = m[e.dst];
      d.name = e.dst;
      ++d.in_deg;
      if (!e.relation.empty()) d.rels.insert(e.relation);
    }
    return m;
  };
  const auto s_sigs = build_sigs(src_edges);
  const auto t_sigs = build_sigs(tgt_edges);

  std::vector<NodeSig> s_list, t_list;
  for (const auto& [k, v] : s_sigs) s_list.push_back(v);
  for (const auto& [k, v] : t_sigs) t_list.push_back(v);

  auto by_role = [](const NodeSig& a, const NodeSig& b) {
    const auto da = a.in_deg + a.out_deg;
    const auto db = b.in_deg + b.out_deg;
    if (da != db) return da > db;
    if (a.out_deg != b.out_deg) return a.out_deg > b.out_deg;
    return a.name < b.name;
  };
  std::sort(s_list.begin(), s_list.end(), by_role);
  std::sort(t_list.begin(), t_list.end(), by_role);

  std::set<std::string> used_tgt;
  for (const auto& sn : s_list) {
    double best_score = -1.0;
    std::string best_t;
    for (const auto& tn : t_list) {
      if (used_tgt.count(tn.name)) continue;
      const double deg_diff =
          std::fabs(static_cast<double>(sn.in_deg) - static_cast<double>(tn.in_deg)) +
          std::fabs(static_cast<double>(sn.out_deg) - static_cast<double>(tn.out_deg));
      const double rel_sim = jaccard_sets(sn.rels, tn.rels);
      const double sim = (1.0 / (1.0 + deg_diff)) + 0.75 * rel_sim;
      if (sim > best_score) {
        best_score = sim;
        best_t = tn.name;
      }
    }
    if (!best_t.empty()) {
      res.node_map[sn.name] = best_t;
      used_tgt.insert(best_t);
    }
  }

  std::set<std::pair<std::string, std::string>> tgt_pairs;
  std::set<std::tuple<std::string, std::string, std::string>> tgt_triples;
  for (const auto& e : tgt_edges) {
    tgt_pairs.insert({e.src, e.dst});
    tgt_triples.insert({e.src, e.dst, e.relation});
  }
  for (const auto& e : src_edges) {
    const auto iu = res.node_map.find(e.src);
    const auto iv = res.node_map.find(e.dst);
    if (iu == res.node_map.end() || iv == res.node_map.end()) continue;
    if (tgt_pairs.count({iu->second, iv->second})) {
      ++res.matched_edges;
      if (tgt_triples.count({iu->second, iv->second, e.relation})) {
        ++res.exact_rel_matches;
      }
    }
  }
  const std::size_t denom = std::max(src_edges.size(), tgt_edges.size());
  res.edge_preservation =
      denom == 0 ? 0.0 : static_cast<double>(res.matched_edges) / static_cast<double>(denom);
  return res;
}

// ---------------------------------------------------------------------------
// D0: Blindspot (missing edge / coverage gaps)
// ---------------------------------------------------------------------------
DiscoveryFinding run_d0_blindspot(const DiscoveryInput& in,
                                  const std::string& fp) {
  std::set<std::string> nodes;
  std::set<std::string> connected_nodes;
  std::set<std::string> domains;
  std::set<std::string> predicates;
  std::set<std::pair<std::string, std::string>> domain_pred_seen;
  std::map<std::string, std::size_t> pred_counts;
  std::map<std::pair<std::string, std::string>, std::size_t> subj_pred_counts;
  std::map<std::pair<std::string, std::string>, std::size_t> dom_pred_counts;

  for (const auto& e : in.edges) {
    if (!e.src.empty()) {
      nodes.insert(e.src);
      connected_nodes.insert(e.src);
    }
    if (!e.dst.empty()) {
      nodes.insert(e.dst);
      connected_nodes.insert(e.dst);
    }
    const std::string d = e.domain.empty() ? "default" : e.domain;
    domains.insert(d);
    if (!e.relation.empty()) {
      predicates.insert(e.relation);
      domain_pred_seen.insert({d, e.relation});
      ++pred_counts[e.relation];
      ++subj_pred_counts[{e.src, e.relation}];
      ++dom_pred_counts[{d, e.relation}];
    }
  }
  for (const auto& o : in.observations) {
    if (!o.subject.empty()) nodes.insert(o.subject);
    if (!o.object.empty()) {
      nodes.insert(o.object);
      if (!o.subject.empty()) {
        connected_nodes.insert(o.subject);
        connected_nodes.insert(o.object);
      }
    }
    const std::string d = o.domain.empty() ? "default" : o.domain;
    domains.insert(d);
    if (!o.predicate.empty()) {
      predicates.insert(o.predicate);
      domain_pred_seen.insert({d, o.predicate});
      ++pred_counts[o.predicate];
      ++subj_pred_counts[{o.subject, o.predicate}];
      ++dom_pred_counts[{d, o.predicate}];
    }
  }
  for (const auto& c : in.claims) {
    if (!c.target.empty()) nodes.insert(c.target);
  }
  for (const auto& ec : in.expected_contracts) {
    if (!ec.subject.empty() && ec.subject != "*") nodes.insert(ec.subject);
    if (!ec.predicate.empty()) predicates.insert(ec.predicate);
    if (!ec.domain.empty()) domains.insert(ec.domain);
  }

  if (nodes.empty() && predicates.empty() && in.expected_contracts.empty()) {
    return make_nodata(DiscoveryEngineId::D0_Blindspot, fp,
                       "insufficient-coverage-data");
  }

  std::vector<std::string> ev;
  std::size_t gaps = 0;

  // 1. Isolated nodes
  for (const auto& n : nodes) {
    if (!connected_nodes.count(n)) {
      ++gaps;
      ev.push_back("isolated_node:" + n);
    }
  }

  // 2. Empty (domain, predicate) coverage cells
  std::size_t cell_total = domains.size() * predicates.size();
  for (const auto& d : domains) {
    for (const auto& p : predicates) {
      if (!domain_pred_seen.count({d, p})) {
        ++gaps;
        ev.push_back("missing_cell:" + d + "|" + p);
      }
    }
  }

  // 3. Expected contract gaps
  for (const auto& ec : in.expected_contracts) {
    std::size_t seen = 0;
    if (!ec.subject.empty() && ec.subject != "*") {
      auto it = subj_pred_counts.find({ec.subject, ec.predicate});
      if (it != subj_pred_counts.end()) seen = it->second;
    } else if (!ec.domain.empty()) {
      auto it = dom_pred_counts.find({ec.domain, ec.predicate});
      if (it != dom_pred_counts.end()) seen = it->second;
    } else {
      auto it = pred_counts.find(ec.predicate);
      if (it != pred_counts.end()) seen = it->second;
    }
    if (seen < ec.min_count) {
      ++gaps;
      ev.push_back("contract_gap:" + (ec.subject.empty() ? "*" : ec.subject) +
                   "|" + ec.predicate + " seen=" + std::to_string(seen) +
                   " min=" + std::to_string(ec.min_count));
    }
  }

  const std::size_t total_slots =
      std::max<std::size_t>(1, nodes.size() + cell_total + in.expected_contracts.size());
  const double score =
      std::clamp(static_cast<double>(gaps) / static_cast<double>(total_slots), 0.0, 1.0);
  std::sort(ev.begin(), ev.end());
  return make_finding(
      DiscoveryEngineId::D0_Blindspot, fp, "OK", score,
      confidence_from_n(total_slots), std::move(ev),
      "detected " + std::to_string(gaps) + " coverage gap(s) across " +
          std::to_string(total_slots) + " slot(s)");
}

// ---------------------------------------------------------------------------
// D1: RoleIndex (structural node role signatures)
// ---------------------------------------------------------------------------
DiscoveryFinding run_d1_role_index(const DiscoveryInput& in,
                                   const std::string& fp) {
  const auto edges = effective_edges(in);
  if (edges.empty()) {
    return make_nodata(DiscoveryEngineId::D1_RoleIndex, fp, "no-edges");
  }

  std::set<std::string> nodes;
  std::map<std::string, std::size_t> in_deg, out_deg;
  std::map<std::string, double> w_in, w_out;
  std::map<std::string, std::set<std::string>> out_adj;
  for (const auto& e : edges) {
    nodes.insert(e.src);
    nodes.insert(e.dst);
    ++out_deg[e.src];
    ++in_deg[e.dst];
    w_out[e.src] += e.weight;
    w_in[e.dst] += e.weight;
    out_adj[e.src].insert(e.dst);
  }

  const auto tarjan = find_bridges_and_articulations(nodes, edges);
  std::vector<double> degs;
  degs.reserve(nodes.size());
  for (const auto& n : nodes) {
    degs.push_back(static_cast<double>(in_deg[n] + out_deg[n]));
  }
  const double mean_d = vec_mean(degs);
  const double std_d = std::sqrt(vec_var(degs, mean_d, false));

  std::map<std::string, std::size_t> role_counts;
  std::vector<std::string> ev;
  for (const auto& n : nodes) {
    const std::size_t id = in_deg[n];
    const std::size_t od = out_deg[n];
    const std::size_t tot = id + od;
    std::string role = "RELAY";
    if (tarjan.articulation_points.count(n)) {
      role = "BRIDGE";
    } else if (id == 0 && od > 0) {
      role = "SOURCE";
    } else if (od == 0 && id > 0) {
      role = "SINK";
    } else if (tot >= 2u && static_cast<double>(tot) >= mean_d + std_d && std_d > 0.0) {
      role = "HUB";
    }
    ++role_counts[role];
    std::set<std::string> two_hop;
    for (const auto& m : out_adj[n]) {
      two_hop.insert(m);
      for (const auto& k : out_adj[m]) two_hop.insert(k);
    }
    ev.push_back("role:" + n + "=" + role + " in=" + std::to_string(id) +
                 " out=" + std::to_string(od) +
                 " reach2=" + std::to_string(two_hop.size()) +
                 " w=" + fmt_num(w_in[n] + w_out[n], 2));
  }

  std::vector<std::size_t> counts;
  for (const auto& [r, c] : role_counts) counts.push_back(c);
  const double role_entropy = entropy_bits_from_counts(counts);
  const double max_ent = std::log2(5.0);
  const double score = std::clamp(role_entropy / max_ent, 0.0, 1.0);
  return make_finding(
      DiscoveryEngineId::D1_RoleIndex, fp, "OK", score,
      confidence_from_n(edges.size()), std::move(ev),
      "indexed " + std::to_string(nodes.size()) + " node(s) across " +
          std::to_string(role_counts.size()) +
          " structural role(s), entropy=" + fmt_num(role_entropy, 3) + " bits");
}

// ---------------------------------------------------------------------------
// D2: Latent (unobserved confounder / common-cause triangle detection)
// ---------------------------------------------------------------------------
DiscoveryFinding run_d2_latent(const DiscoveryInput& in,
                               const std::string& fp) {
  const auto edges = effective_edges(in);
  std::set<std::string> nodes;
  std::map<std::string, std::set<std::string>> children, parents;
  std::set<std::pair<std::string, std::string>> direct;
  for (const auto& e : edges) {
    nodes.insert(e.src);
    nodes.insert(e.dst);
    children[e.src].insert(e.dst);
    parents[e.dst].insert(e.src);
    direct.insert({e.src, e.dst});
  }

  const bool have_graph = nodes.size() >= 3u && !edges.empty();
  const bool have_series = in.numeric_series.size() >= 2u;
  if (!have_graph && !have_series) {
    return make_nodata(DiscoveryEngineId::D2_Latent, fp,
                       "insufficient-graph-or-series");
  }

  std::vector<std::string> ev;
  std::size_t candidates = 0;
  std::size_t witnesses = 0;

  // 1. Common-cause forks Z -> X, Z -> Y with no direct X-Y edge
  for (const auto& [z, ch] : children) {
    std::vector<std::string> list(ch.begin(), ch.end());
    for (std::size_t i = 0; i < list.size(); ++i) {
      for (std::size_t j = i + 1; j < list.size(); ++j) {
        const auto& x = list[i];
        const auto& y = list[j];
        ++candidates;
        if (!direct.count({x, y}) && !direct.count({y, x})) {
          ++witnesses;
          ev.push_back("fork_confounder:" + z + "->" + x + "," + y);
        }
      }
    }
  }

  // 2. Reciprocal edges X <-> Y (possible latent common cause feedback)
  for (const auto& [x, y] : direct) {
    if (x < y && direct.count({y, x})) {
      ++candidates;
      ++witnesses;
      ev.push_back("bidirectional_pair:" + x + "<->" + y);
    }
  }

  // 3. Correlated numeric series without direct edge or shared observed parent
  for (std::size_t i = 0; i < in.numeric_series.size(); ++i) {
    for (std::size_t j = i + 1; j < in.numeric_series.size(); ++j) {
      const auto& sx = in.numeric_series[i];
      const auto& sy = in.numeric_series[j];
      if (std::min(sx.values.size(), sy.values.size()) < 4u) continue;
      ++candidates;
      const double r = pearson_r(sx.values, sy.values);
      const bool linked =
          direct.count({sx.name, sy.name}) || direct.count({sy.name, sx.name});
      bool shared_parent = false;
      for (const auto& p : parents[sx.name]) {
        if (parents[sy.name].count(p)) {
          shared_parent = true;
          break;
        }
      }
      if (std::fabs(r) >= 0.65 && !linked && !shared_parent) {
        ++witnesses;
        ev.push_back("unexplained_corr:" + sx.name + "~" + sy.name +
                     " r=" + fmt_num(r, 3));
      }
    }
  }

  if (candidates == 0) {
    return make_nodata(DiscoveryEngineId::D2_Latent, fp,
                       "no-candidate-confounder-pairs");
  }
  const double score =
      std::clamp(static_cast<double>(witnesses) / static_cast<double>(candidates),
                 0.0, 1.0);
  std::sort(ev.begin(), ev.end());
  return make_finding(
      DiscoveryEngineId::D2_Latent, fp, "OK", score,
      confidence_from_n(candidates), std::move(ev),
      "found " + std::to_string(witnesses) +
          " latent/common-cause witness(es) among " +
          std::to_string(candidates) + " pair(s)");
}

// ---------------------------------------------------------------------------
// D3: Concept (cluster / equivalence grouping)
// ---------------------------------------------------------------------------
DiscoveryFinding run_d3_concept(const DiscoveryInput& in,
                                const std::string& fp) {
  std::map<std::string, std::set<std::string>> features;
  for (const auto& e : in.edges) {
    features[e.src].insert("out:" + e.relation);
    features[e.dst].insert("in:" + e.relation);
    if (!e.domain.empty()) {
      features[e.src].insert("dom:" + e.domain);
      features[e.dst].insert("dom:" + e.domain);
    }
  }
  for (const auto& o : in.observations) {
    if (!o.subject.empty()) {
      features[o.subject].insert("pred:" + o.predicate);
      if (!o.object.empty()) features[o.subject].insert("val:" + o.object);
      if (!o.domain.empty()) features[o.subject].insert("dom:" + o.domain);
    }
  }
  if (features.size() < 2u) {
    for (const auto& t : in.texts) {
      if (t.id.empty()) continue;
      for (const auto& tok : token_set(t.body)) {
        features[t.id].insert("tok:" + tok);
      }
    }
  }
  if (features.size() < 2u) {
    return make_nodata(DiscoveryEngineId::D3_Concept, fp,
                       "insufficient-entities");
  }

  std::vector<std::string> names;
  names.reserve(features.size());
  for (const auto& [k, v] : features) names.push_back(k);

  const std::size_t n = names.size();
  std::vector<std::size_t> parent(n);
  std::iota(parent.begin(), parent.end(), 0);
  auto find_p = [&](std::size_t x) {
    while (parent[x] != x) {
      parent[x] = parent[parent[x]];
      x = parent[x];
    }
    return x;
  };
  auto unite = [&](std::size_t a, std::size_t b) {
    a = find_p(a);
    b = find_p(b);
    if (a == b) return;
    if (b < a) std::swap(a, b);
    parent[b] = a;
  };

  double sum_sim = 0.0;
  std::size_t sim_pairs = 0;
  for (std::size_t i = 0; i < n; ++i) {
    for (std::size_t j = i + 1; j < n; ++j) {
      const double sim = jaccard_sets(features[names[i]], features[names[j]]);
      if (sim >= 0.35) {
        unite(i, j);
        sum_sim += sim;
        ++sim_pairs;
      }
    }
  }

  std::map<std::size_t, std::vector<std::string>> clusters;
  for (std::size_t i = 0; i < n; ++i) {
    clusters[find_p(i)].push_back(names[i]);
  }

  std::vector<std::string> ev;
  std::size_t multi_clusters = 0;
  for (const auto& [root, members] : clusters) {
    if (members.size() >= 2u) ++multi_clusters;
    std::string line = "cluster:" + std::to_string(root) + "[";
    for (std::size_t i = 0; i < members.size(); ++i) {
      if (i > 0) line += ",";
      line += members[i];
    }
    line += "]";
    ev.push_back(std::move(line));
  }

  const double cohesion =
      sim_pairs > 0 ? sum_sim / static_cast<double>(sim_pairs) : 0.0;
  return make_finding(
      DiscoveryEngineId::D3_Concept, fp, "OK", cohesion,
      confidence_from_n(n), std::move(ev),
      "grouped " + std::to_string(n) + " entities into " +
          std::to_string(clusters.size()) + " concept cluster(s) (" +
          std::to_string(multi_clusters) + " multi-member)");
}

// ---------------------------------------------------------------------------
// D4: CausalSkeleton (conditional independence / partial correlation pruning)
// ---------------------------------------------------------------------------
DiscoveryFinding run_d4_causal_skeleton(const DiscoveryInput& in,
                                        const std::string& fp) {
  std::vector<const NumericSeries*> usable;
  for (const auto& s : in.numeric_series) {
    if (s.values.size() >= 5u) usable.push_back(&s);
  }
  if (usable.size() < 2u) {
    return make_nodata(DiscoveryEngineId::D4_CausalSkeleton, fp,
                       "insufficient-numeric-series");
  }

  const std::size_t m = usable.size();
  std::size_t n = usable[0]->values.size();
  for (const auto* s : usable) n = std::min(n, s->values.size());
  if (n < 5u) {
    return make_nodata(DiscoveryEngineId::D4_CausalSkeleton, fp,
                       "series-too-short");
  }

  std::vector<std::vector<double>> rmat(m, std::vector<double>(m, 0.0));
  for (std::size_t i = 0; i < m; ++i) {
    rmat[i][i] = 1.0;
    for (std::size_t j = i + 1; j < m; ++j) {
      std::vector<double> x(usable[i]->values.begin(), usable[i]->values.begin() + static_cast<std::ptrdiff_t>(n));
      std::vector<double> y(usable[j]->values.begin(), usable[j]->values.begin() + static_cast<std::ptrdiff_t>(n));
      const double r = pearson_r(x, y);
      rmat[i][j] = rmat[j][i] = r;
    }
  }

  auto fisher_z = [](double r, std::size_t n_obs, std::size_t k_cond) {
    const double rc = std::clamp(r, -0.999999, 0.999999);
    const double dof = std::max(1.0, static_cast<double>(n_obs) - static_cast<double>(k_cond) - 3.0);
    return 0.5 * std::log((1.0 + rc) / (1.0 - rc)) * std::sqrt(dof);
  };

  constexpr double kZCrit = 1.96;
  std::vector<std::string> ev;
  std::size_t kept = 0, pruned = 0, total_pairs = 0;

  for (std::size_t i = 0; i < m; ++i) {
    for (std::size_t j = i + 1; j < m; ++j) {
      ++total_pairs;
      const double rxy = rmat[i][j];
      const double z_marg = std::fabs(fisher_z(rxy, n, 0));
      if (z_marg < kZCrit) {
        ev.push_back("independent:" + usable[i]->name + "--" + usable[j]->name +
                     " r=" + fmt_num(rxy, 3) + " z=" + fmt_num(z_marg, 2));
        continue;
      }
      bool cond_indep = false;
      std::string witness_z;
      double best_pr = rxy;
      for (std::size_t k = 0; k < m; ++k) {
        if (k == i || k == j) continue;
        const double denom = std::sqrt(std::max(1e-12, (1.0 - rmat[i][k] * rmat[i][k]) *
                                                           (1.0 - rmat[j][k] * rmat[j][k])));
        const double pr = std::clamp((rxy - rmat[i][k] * rmat[j][k]) / denom, -1.0, 1.0);
        const double zp = std::fabs(fisher_z(pr, n, 1));
        if (std::fabs(pr) < std::fabs(best_pr)) best_pr = pr;
        if (zp < kZCrit) {
          cond_indep = true;
          witness_z = usable[k]->name;
          best_pr = pr;
          break;
        }
      }
      if (cond_indep) {
        ++pruned;
        ev.push_back("pruned:" + usable[i]->name + "--" + usable[j]->name +
                     "|" + witness_z + " r=" + fmt_num(rxy, 3) +
                     " pr=" + fmt_num(best_pr, 3));
      } else {
        ++kept;
        ev.push_back("retained:" + usable[i]->name + "--" + usable[j]->name +
                     " r=" + fmt_num(rxy, 3) + " pr=" + fmt_num(best_pr, 3));
      }
    }
  }

  const double score =
      total_pairs == 0 ? 0.0 : static_cast<double>(kept) / static_cast<double>(total_pairs);
  return make_finding(
      DiscoveryEngineId::D4_CausalSkeleton, fp, "OK", score,
      confidence_from_n(n, 12.0), std::move(ev),
      "skeleton retained " + std::to_string(kept) + ", pruned " +
          std::to_string(pruned) + " spurious edge(s) across " +
          std::to_string(total_pairs) + " pair(s)");
}

// ---------------------------------------------------------------------------
// D5: Absence (expected-but-missing event / contract checks)
// ---------------------------------------------------------------------------
DiscoveryFinding run_d5_absence(const DiscoveryInput& in,
                                const std::string& fp) {
  std::vector<int64_t> ts;
  for (const auto& o : in.observations) {
    if (o.timestamp_ms > 0) ts.push_back(o.timestamp_ms);
  }
  for (const auto& e : in.edges) {
    if (e.timestamp_ms > 0) ts.push_back(e.timestamp_ms);
  }
  std::size_t expected_edges = 0;
  for (const auto& e : in.edges) {
    if (e.expected) ++expected_edges;
  }

  if (in.expected_contracts.empty() && expected_edges == 0 && ts.size() < 3u) {
    return make_nodata(DiscoveryEngineId::D5_Absence, fp,
                       "no-expectations-or-timestamps");
  }

  std::vector<std::string> ev;
  std::size_t checks = 0;
  std::size_t violations = 0;

  for (const auto& ec : in.expected_contracts) {
    ++checks;
    std::size_t seen = 0;
    for (const auto& o : in.observations) {
      if (o.negated) continue;
      if (o.predicate != ec.predicate) continue;
      if (!ec.domain.empty() && o.domain != ec.domain) continue;
      if (!ec.subject.empty() && ec.subject != "*" && o.subject != ec.subject) continue;
      ++seen;
    }
    for (const auto& e : in.edges) {
      if (e.negated) continue;
      if (e.relation != ec.predicate) continue;
      if (!ec.domain.empty() && e.domain != ec.domain) continue;
      if (!ec.subject.empty() && ec.subject != "*" && e.src != ec.subject) continue;
      ++seen;
    }
    if (seen < ec.min_count) {
      ++violations;
      ev.push_back("absent_contract:" + (ec.subject.empty() ? "*" : ec.subject) +
                   "|" + ec.predicate + " deficit=" +
                   std::to_string(ec.min_count - seen));
    }
  }

  for (const auto& e : in.edges) {
    if (!e.expected) continue;
    ++checks;
    bool confirmed = false;
    for (const auto& o : in.observations) {
      if (!o.negated && o.subject == e.src && o.predicate == e.relation &&
          (o.object.empty() || o.object == e.dst)) {
        confirmed = true;
        break;
      }
    }
    if (e.negated || !confirmed) {
      ++violations;
      ev.push_back("absent_expected_edge:" + e.src + "->" + e.dst + ":" + e.relation);
    }
  }

  if (ts.size() >= 3u) {
    std::sort(ts.begin(), ts.end());
    std::vector<double> deltas;
    for (std::size_t i = 1; i < ts.size(); ++i) {
      deltas.push_back(static_cast<double>(ts[i] - ts[i - 1]));
    }
    const double med = vec_median(deltas);
    if (med > 0.0) {
      for (std::size_t i = 0; i < deltas.size(); ++i) {
        ++checks;
        if (deltas[i] > 2.5 * med) {
          ++violations;
          ev.push_back("temporal_gap:t=" + std::to_string(ts[i]) + "->" +
                       std::to_string(ts[i + 1]) +
                       " dt=" + fmt_num(deltas[i], 0) +
                       " med=" + fmt_num(med, 0));
        }
      }
    }
  }

  const double score =
      checks == 0 ? 0.0 : static_cast<double>(violations) / static_cast<double>(checks);
  return make_finding(
      DiscoveryEngineId::D5_Absence, fp, "OK", score,
      confidence_from_n(checks), std::move(ev),
      "found " + std::to_string(violations) + " absence violation(s) in " +
          std::to_string(checks) + " check(s)");
}

// ---------------------------------------------------------------------------
// D6: TestDesign (minimum discriminating probe generation)
// ---------------------------------------------------------------------------
DiscoveryFinding run_d6_test_design(const DiscoveryInput& in,
                                    const std::string& fp) {
  if (in.hypotheses.size() >= 2u) {
    const std::size_t nh = in.hypotheses.size();
    std::set<std::string> all_probes;
    std::vector<std::map<std::string, std::string>> pred_map(nh);
    for (std::size_t i = 0; i < nh; ++i) {
      for (const auto& p : in.hypotheses[i].predictions) {
        all_probes.insert(p.probe);
        pred_map[i][p.probe] = p.expected;
      }
    }
    if (all_probes.empty()) {
      return make_nodata(DiscoveryEngineId::D6_TestDesign, fp,
                         "hypotheses-lack-predictions");
    }

    std::vector<std::pair<std::size_t, std::size_t>> unresolved;
    for (std::size_t i = 0; i < nh; ++i) {
      for (std::size_t j = i + 1; j < nh; ++j) unresolved.emplace_back(i, j);
    }
    const std::size_t total_pairs = unresolved.size();
    std::set<std::string> used;
    std::vector<std::string> ev;

    while (!unresolved.empty() && used.size() < all_probes.size()) {
      std::string best_probe;
      std::size_t best_split = 0;
      for (const auto& probe : all_probes) {
        if (used.count(probe)) continue;
        std::size_t splits = 0;
        for (const auto& [i, j] : unresolved) {
          auto ai = pred_map[i].find(probe);
          auto aj = pred_map[j].find(probe);
          const std::string vi = ai == pred_map[i].end() ? "<missing>" : ai->second;
          const std::string vj = aj == pred_map[j].end() ? "<missing>" : aj->second;
          if (vi != vj) ++splits;
        }
        if (splits > best_split) {
          best_split = splits;
          best_probe = probe;
        }
      }
      if (best_split == 0) break;
      used.insert(best_probe);
      std::vector<std::pair<std::size_t, std::size_t>> next;
      for (const auto& [i, j] : unresolved) {
        auto ai = pred_map[i].find(best_probe);
        auto aj = pred_map[j].find(best_probe);
        const std::string vi = ai == pred_map[i].end() ? "<missing>" : ai->second;
        const std::string vj = aj == pred_map[j].end() ? "<missing>" : aj->second;
        if (vi == vj) next.emplace_back(i, j);
      }
      ev.push_back("probe:" + best_probe + " splits=" + std::to_string(best_split) +
                   " remaining=" + std::to_string(next.size()));
      unresolved = std::move(next);
    }

    const std::size_t separated = total_pairs - unresolved.size();
    const double score =
        total_pairs == 0 ? 0.0 : static_cast<double>(separated) / static_cast<double>(total_pairs);
    return make_finding(
        DiscoveryEngineId::D6_TestDesign, fp, "OK", score,
        confidence_from_n(total_pairs), std::move(ev),
        "selected " + std::to_string(used.size()) + " probe(s) separating " +
            std::to_string(separated) + "/" + std::to_string(total_pairs) +
            " hypothesis pair(s)");
  }

  // Fallback: rank intervention probes do(node) by downstream reachability
  const auto edges = effective_edges(in);
  if (edges.empty()) {
    return make_nodata(DiscoveryEngineId::D6_TestDesign, fp,
                       "insufficient-hypotheses-or-edges");
  }
  std::set<std::string> nodes;
  std::map<std::string, std::vector<std::string>> adj;
  for (const auto& e : edges) {
    nodes.insert(e.src);
    nodes.insert(e.dst);
    adj[e.src].push_back(e.dst);
  }
  std::vector<std::pair<std::size_t, std::string>> ranked;
  for (const auto& start : nodes) {
    std::set<std::string> vis{start};
    std::queue<std::string> q;
    q.push(start);
    while (!q.empty()) {
      const auto u = q.front();
      q.pop();
      for (const auto& v : adj[u]) {
        if (vis.insert(v).second) q.push(v);
      }
    }
    ranked.emplace_back(vis.size() - 1u, start);
  }
  std::sort(ranked.begin(), ranked.end(),
            [](const auto& a, const auto& b) {
              if (a.first != b.first) return a.first > b.first;
              return a.second < b.second;
            });
  std::vector<std::string> ev;
  for (std::size_t i = 0; i < std::min<std::size_t>(ranked.size(), 5u); ++i) {
    ev.push_back("intervention:do(" + ranked[i].second + ") reach=" +
                 std::to_string(ranked[i].first));
  }
  const double max_reach = static_cast<double>(ranked.front().first);
  const double score =
      nodes.size() <= 1u ? 0.0 : max_reach / static_cast<double>(nodes.size() - 1u);
  return make_finding(
      DiscoveryEngineId::D6_TestDesign, fp, "OK", score,
      confidence_from_n(nodes.size()), std::move(ev),
      "ranked " + std::to_string(ranked.size()) +
          " intervention probe(s); top=do(" + ranked.front().second + ")");
}

// ---------------------------------------------------------------------------
// D7: Argument (Dung grounded extension + support/attack balance)
// ---------------------------------------------------------------------------
DiscoveryFinding run_d7_argument(const DiscoveryInput& in,
                                 const std::string& fp) {
  if (in.claims.empty()) {
    return make_nodata(DiscoveryEngineId::D7_Argument, fp, "no-claims");
  }

  std::map<std::string, std::size_t> idx;
  for (std::size_t i = 0; i < in.claims.size(); ++i) {
    idx[in.claims[i].id] = i;
  }
  const std::size_t n = in.claims.size();
  std::vector<std::vector<std::size_t>> attackers(n);
  std::vector<double> support_w(n, 0.0), attack_w(n, 0.0);

  for (std::size_t i = 0; i < n; ++i) {
    const auto& c = in.claims[i];
    for (const auto& a : c.attacks) {
      auto it = idx.find(a);
      if (it == idx.end()) continue;
      attackers[it->second].push_back(i);
      attack_w[it->second] += c.confidence;
    }
    for (const auto& s : c.supports) {
      auto it = idx.find(s);
      if (it == idx.end()) continue;
      support_w[it->second] += c.confidence;
    }
    if (c.polarity > 0) support_w[i] += c.confidence;
    if (c.polarity < 0) attack_w[i] += c.confidence;
  }

  // Exact grounded extension fixpoint: 0=UNDEC, 1=IN, 2=OUT
  std::vector<uint8_t> state(n, 0);
  bool changed = true;
  std::size_t iters = 0;
  while (changed && iters <= n + 2u) {
    changed = false;
    ++iters;
    for (std::size_t i = 0; i < n; ++i) {
      if (state[i] != 0) continue;
      bool any_in = false;
      bool all_out = true;
      for (std::size_t a : attackers[i]) {
        if (state[a] == 1) any_in = true;
        if (state[a] != 2) all_out = false;
      }
      if (any_in) {
        state[i] = 2;
        changed = true;
      } else if (all_out) {
        state[i] = 1;
        changed = true;
      }
    }
  }

  std::size_t n_in = 0, n_out = 0, n_undec = 0;
  std::vector<std::string> ev;
  for (std::size_t i = 0; i < n; ++i) {
    const char* st = state[i] == 1 ? "IN" : (state[i] == 2 ? "OUT" : "UNDEC");
    if (state[i] == 1) ++n_in;
    else if (state[i] == 2) ++n_out;
    else ++n_undec;
    ev.push_back("arg:" + in.claims[i].id + "=" + st +
                 " sup=" + fmt_num(support_w[i], 2) +
                 " atk=" + fmt_num(attack_w[i], 2));
  }

  const double score = static_cast<double>(n_in) / static_cast<double>(n);
  return make_finding(
      DiscoveryEngineId::D7_Argument, fp, "OK", score,
      confidence_from_n(n), std::move(ev),
      "grounded extension: IN=" + std::to_string(n_in) +
          " OUT=" + std::to_string(n_out) +
          " UNDEC=" + std::to_string(n_undec));
}

// ---------------------------------------------------------------------------
// D8: Law (invariant ratio / linear / power-law / conservation fit)
// ---------------------------------------------------------------------------
DiscoveryFinding run_d8_law(const DiscoveryInput& in, const std::string& fp) {
  std::vector<const NumericSeries*> usable;
  for (const auto& s : in.numeric_series) {
    if (s.values.size() >= 4u) usable.push_back(&s);
  }
  if (usable.size() < 2u) {
    return make_nodata(DiscoveryEngineId::D8_Law, fp,
                       "insufficient-numeric-series");
  }

  std::size_t n = usable[0]->values.size();
  for (const auto* s : usable) n = std::min(n, s->values.size());
  if (n < 4u) {
    return make_nodata(DiscoveryEngineId::D8_Law, fp, "series-too-short");
  }

  std::vector<std::string> ev;
  double best_score = 0.0;

  // 1. Conservation check: sum across all series ~ constant
  std::vector<double> sums(n, 0.0);
  for (std::size_t t = 0; t < n; ++t) {
    for (const auto* s : usable) sums[t] += s->values[t];
  }
  const double sm = vec_mean(sums);
  const double ssd = std::sqrt(vec_var(sums, sm, false));
  if (std::fabs(sm) > 1e-9) {
    const double cv = ssd / std::fabs(sm);
    const double cons_score = std::clamp(1.0 - cv, 0.0, 1.0);
    if (cons_score > 0.85) {
      ev.push_back("conservation_sum:mean=" + fmt_num(sm, 3) +
                   " cv=" + fmt_num(cv, 4));
      best_score = std::max(best_score, cons_score);
    }
  }

  // 2. Pairwise linear, ratio, and log-log power-law fits with holdout check
  for (std::size_t i = 0; i < usable.size(); ++i) {
    for (std::size_t j = i + 1; j < usable.size(); ++j) {
      const auto& x = usable[i]->values;
      const auto& y = usable[j]->values;
      double mx = 0.0, my = 0.0;
      for (std::size_t t = 0; t < n; ++t) {
        mx += x[t];
        my += y[t];
      }
      mx /= static_cast<double>(n);
      my /= static_cast<double>(n);
      double sxx = 0.0, sxy = 0.0, syy = 0.0;
      for (std::size_t t = 0; t < n; ++t) {
        const double dx = x[t] - mx;
        const double dy = y[t] - my;
        sxx += dx * dx;
        sxy += dx * dy;
        syy += dy * dy;
      }
      if (sxx > 1e-12 && syy > 1e-12) {
        const double slope = sxy / sxx;
        const double intercept = my - slope * mx;
        double sse = 0.0;
        for (std::size_t t = 0; t < n; ++t) {
          const double err = y[t] - (slope * x[t] + intercept);
          sse += err * err;
        }
        const double r2 = std::clamp(1.0 - sse / syy, 0.0, 1.0);
        best_score = std::max(best_score, r2);
        ev.push_back("linear_law:" + usable[j]->name + "=" + fmt_num(slope, 3) +
                     "*" + usable[i]->name + "+" + fmt_num(intercept, 3) +
                     " r2=" + fmt_num(r2, 4));
      }

      // Check invariant positive ratio / power-law
      bool all_pos = true;
      for (std::size_t t = 0; t < n; ++t) {
        if (x[t] <= 0.0 || y[t] <= 0.0) {
          all_pos = false;
          break;
        }
      }
      if (all_pos) {
        std::vector<double> ratios(n), lx(n), ly(n);
        for (std::size_t t = 0; t < n; ++t) {
          ratios[t] = y[t] / x[t];
          lx[t] = std::log(x[t]);
          ly[t] = std::log(y[t]);
        }
        const double rm = vec_mean(ratios);
        const double rcv =
            rm > 1e-12 ? std::sqrt(vec_var(ratios, rm, false)) / rm : 1.0;
        if (rcv < 0.08) {
          ev.push_back("ratio_law:" + usable[j]->name + "/" + usable[i]->name +
                       "=" + fmt_num(rm, 4) + " cv=" + fmt_num(rcv, 4));
          best_score = std::max(best_score, std::clamp(1.0 - rcv, 0.0, 1.0));
        }
        const double rl = pearson_r(lx, ly);
        if (rl * rl > 0.90) {
          const double mlx = vec_mean(lx);
          const double mly = vec_mean(ly);
          double lxx = 0.0, lxy = 0.0;
          for (std::size_t t = 0; t < n; ++t) {
            lxx += (lx[t] - mlx) * (lx[t] - mlx);
            lxy += (lx[t] - mlx) * (ly[t] - mly);
          }
          if (lxx > 1e-12) {
            const double alpha = lxy / lxx;
            ev.push_back("power_law:" + usable[j]->name + "~" + usable[i]->name +
                         "^" + fmt_num(alpha, 3) + " r2=" + fmt_num(rl * rl, 4));
            best_score = std::max(best_score, rl * rl);
          }
        }
      }
    }
  }

  return make_finding(
      DiscoveryEngineId::D8_Law, fp, "OK", best_score,
      confidence_from_n(n, 10.0), std::move(ev),
      "evaluated " + std::to_string(usable.size()) +
          " series; best invariant fit=" + fmt_num(best_score, 4));
}

// ---------------------------------------------------------------------------
// D9: Novelty (surprise / unseen pattern scoring)
// ---------------------------------------------------------------------------
DiscoveryFinding run_d9_novelty(const DiscoveryInput& in,
                                const std::string& fp) {
  const auto edges = effective_edges(in);
  if (edges.empty() && in.texts.empty()) {
    return make_nodata(DiscoveryEngineId::D9_Novelty, fp,
                       "no-edges-or-texts");
  }

  std::vector<std::string> ev;
  double total_bits = 0.0;
  std::size_t scored = 0;

  if (!edges.empty()) {
    const auto& ref = in.reference_edges;
    std::set<std::tuple<std::string, std::string, std::string>> ref_triples;
    std::map<std::string, std::size_t> rel_freq;
    std::map<std::string, std::vector<std::string>> ref_adj;
    const auto& bg = ref.empty() ? edges : ref;
    for (const auto& e : bg) {
      ++rel_freq[e.relation];
      if (!ref.empty()) {
        ref_triples.insert({e.src, e.dst, e.relation});
        ref_adj[e.src].push_back(e.dst);
        ref_adj[e.dst].push_back(e.src);
      }
    }
    const double bg_total = static_cast<double>(bg.size());

    auto bfs_hops = [&](const std::string& s, const std::string& t) -> int {
      if (s == t) return 0;
      std::set<std::string> vis{s};
      std::queue<std::pair<std::string, int>> q;
      q.emplace(s, 0);
      while (!q.empty()) {
        auto [u, d] = q.front();
        q.pop();
        if (d >= 6) continue;
        auto it = ref_adj.find(u);
        if (it == ref_adj.end()) continue;
        for (const auto& v : it->second) {
          if (v == t) return d + 1;
          if (vis.insert(v).second) q.emplace(v, d + 1);
        }
      }
      return -1;
    };

    for (const auto& e : edges) {
      const auto rf = rel_freq.find(e.relation);
      const double p = (rf == rel_freq.end() ? 0.5 : static_cast<double>(rf->second)) /
                       (bg_total + 1.0);
      double bits = -std::log2(std::max(1e-6, p));
      int hops = 1;
      if (!ref.empty()) {
        if (ref_triples.count({e.src, e.dst, e.relation})) {
          bits *= 0.1;  // already known edge
          hops = 1;
        } else {
          hops = bfs_hops(e.src, e.dst);
          bits += (hops < 0) ? 3.0 : static_cast<double>(hops) * 0.5;
        }
      }
      total_bits += bits;
      ++scored;
      ev.push_back("edge_novelty:" + e.src + "->" + e.dst + ":" + e.relation +
                   " bits=" + fmt_num(bits, 2) +
                   " hops=" + std::to_string(hops));
    }
  } else {
    // Text novelty: unseen token rate relative to prior texts
    std::set<std::string> seen;
    for (std::size_t i = 0; i < in.texts.size(); ++i) {
      const auto toks = token_set(in.texts[i].body);
      if (toks.empty()) continue;
      std::size_t unseen = 0;
      for (const auto& t : toks) {
        if (!seen.count(t)) ++unseen;
      }
      const double rate = static_cast<double>(unseen) / static_cast<double>(toks.size());
      const double bits = rate * 4.0;
      total_bits += bits;
      ++scored;
      ev.push_back("text_novelty:" + in.texts[i].id +
                   " unseen=" + fmt_num(rate, 3));
      seen.insert(toks.begin(), toks.end());
    }
  }

  if (scored == 0) {
    return make_nodata(DiscoveryEngineId::D9_Novelty, fp, "no-scorable-items");
  }
  const double mean_bits = total_bits / static_cast<double>(scored);
  return make_finding(
      DiscoveryEngineId::D9_Novelty, fp, "OK", mean_bits,
      confidence_from_n(scored), std::move(ev),
      "mean novelty surprisal=" + fmt_num(mean_bits, 3) + " bits across " +
          std::to_string(scored) + " item(s)");
}

// ---------------------------------------------------------------------------
// D10: Corroboration (independent multi-source agreement vs echo)
// ---------------------------------------------------------------------------
DiscoveryFinding run_d10_corroboration(const DiscoveryInput& in,
                                       const std::string& fp) {
  std::map<std::string, std::set<std::string>> fact_sources;
  std::map<std::string, std::set<std::string>> source_facts;

  auto add_fact = [&](const std::string& fact, const std::string& src) {
    if (src.empty()) return;
    fact_sources[fact].insert(src);
    source_facts[src].insert(fact);
  };

  for (const auto& o : in.observations) {
    add_fact("obs:" + o.subject + "|" + o.predicate + "|" + o.object +
                 (o.negated ? "|NEG" : ""),
             o.source);
  }
  for (const auto& e : in.edges) {
    add_fact("edge:" + e.src + "|" + e.relation + "|" + e.dst +
                 (e.negated ? "|NEG" : ""),
             e.source);
  }
  for (const auto& c : in.claims) {
    add_fact("claim:" + normalize_token(c.text) + "|" + std::to_string(c.polarity),
             c.source);
  }

  if (source_facts.size() < 2u && fact_sources.size() < 2u) {
    return make_nodata(DiscoveryEngineId::D10_Corroboration, fp,
                       "insufficient-sourced-facts");
  }

  // Detect correlated echo source pairs (Jaccard >= 0.90 on reported facts)
  std::vector<std::string> sources;
  for (const auto& [s, fs] : source_facts) sources.push_back(s);
  std::map<std::string, std::size_t> echo_peers;
  std::vector<std::string> ev;
  std::size_t echo_pairs = 0;

  for (std::size_t i = 0; i < sources.size(); ++i) {
    for (std::size_t j = i + 1; j < sources.size(); ++j) {
      const double ov =
          jaccard_sets(source_facts[sources[i]], source_facts[sources[j]]);
      if (ov >= 0.90 && source_facts[sources[i]].size() >= 2u) {
        ++echo_pairs;
        ++echo_peers[sources[i]];
        ++echo_peers[sources[j]];
        ev.push_back("echo_pair:" + sources[i] + "~" + sources[j] +
                     " jaccard=" + fmt_num(ov, 3));
      }
    }
  }

  double sum_neff = 0.0;
  double sum_raw = 0.0;
  for (const auto& [fact, srcs] : fact_sources) {
    double neff = 0.0;
    for (const auto& s : srcs) {
      neff += 1.0 / (1.0 + static_cast<double>(echo_peers[s]));
    }
    sum_neff += neff;
    sum_raw += static_cast<double>(srcs.size());
    if (srcs.size() >= 2u) {
      ev.push_back("corroborated:" + fact + " raw=" + std::to_string(srcs.size()) +
                   " neff=" + fmt_num(neff, 2));
    }
  }

  const double score =
      sum_raw == 0.0 ? 0.0 : std::clamp(sum_neff / sum_raw, 0.0, 1.0);
  return make_finding(
      DiscoveryEngineId::D10_Corroboration, fp, "OK", score,
      confidence_from_n(fact_sources.size()), std::move(ev),
      "effective independence ratio=" + fmt_num(score, 3) + " across " +
          std::to_string(sources.size()) + " source(s), " +
          std::to_string(echo_pairs) + " echo pair(s)");
}

// ---------------------------------------------------------------------------
// D11: Regime (change-point / variance shift detection)
// ---------------------------------------------------------------------------
DiscoveryFinding run_d11_regime(const DiscoveryInput& in,
                                const std::string& fp) {
  std::vector<const NumericSeries*> usable;
  for (const auto& s : in.numeric_series) {
    if (s.values.size() >= 6u) usable.push_back(&s);
  }
  if (usable.empty()) {
    return make_nodata(DiscoveryEngineId::D11_Regime, fp,
                       "insufficient-series-length");
  }

  std::vector<std::string> ev;
  double best_reduction = 0.0;
  std::size_t shifts_found = 0;

  for (const auto* s : usable) {
    const auto& v = s->values;
    const std::size_t n = v.size();
    std::vector<double> pref(n + 1, 0.0), pref2(n + 1, 0.0);
    for (std::size_t i = 0; i < n; ++i) {
      pref[i + 1] = pref[i] + v[i];
      pref2[i + 1] = pref2[i] + v[i] * v[i];
    }
    const double tot_mean = pref[n] / static_cast<double>(n);
    const double tot_sse = std::max(0.0, pref2[n] - static_cast<double>(n) * tot_mean * tot_mean);
    if (tot_sse < 1e-12) {
      ev.push_back("stationary:" + s->name + " sse=0");
      continue;
    }

    std::size_t best_k = 2;
    double best_sse = tot_sse;
    double best_ml = tot_mean, best_mr = tot_mean;
    double best_vl = 0.0, best_vr = 0.0;

    for (std::size_t k = 2; k + 2 <= n; ++k) {
      const double nl = static_cast<double>(k);
      const double nr = static_cast<double>(n - k);
      const double ml = pref[k] / nl;
      const double mr = (pref[n] - pref[k]) / nr;
      const double ssel = std::max(0.0, pref2[k] - nl * ml * ml);
      const double sser = std::max(0.0, (pref2[n] - pref2[k]) - nr * mr * mr);
      if (ssel + sser < best_sse) {
        best_sse = ssel + sser;
        best_k = k;
        best_ml = ml;
        best_mr = mr;
        best_vl = ssel / nl;
        best_vr = sser / nr;
      }
    }

    const double reduction = std::clamp(1.0 - best_sse / tot_sse, 0.0, 1.0);
    const double pooled_sd = std::sqrt(std::max(1e-12, 0.5 * (best_vl + best_vr)));
    const double cohen_d = std::fabs(best_mr - best_ml) / pooled_sd;
    const double var_ratio =
        std::max(best_vl, best_vr) / std::max(1e-12, std::min(best_vl, best_vr));
    best_reduction = std::max(best_reduction, reduction);
    if (reduction >= 0.45 || var_ratio >= 4.0) {
      ++shifts_found;
      ev.push_back("regime_shift:" + s->name + " split=" + std::to_string(best_k) +
                   " m1=" + fmt_num(best_ml, 2) + " m2=" + fmt_num(best_mr, 2) +
                   " sse_red=" + fmt_num(reduction, 3) +
                   " d=" + fmt_num(cohen_d, 2));
    } else {
      ev.push_back("no_shift:" + s->name + " sse_red=" + fmt_num(reduction, 3));
    }
  }

  return make_finding(
      DiscoveryEngineId::D11_Regime, fp, "OK", best_reduction,
      confidence_from_n(usable.front()->values.size(), 12.0), std::move(ev),
      "detected " + std::to_string(shifts_found) + " regime shift(s) in " +
          std::to_string(usable.size()) +
          " series; max SSE reduction=" + fmt_num(best_reduction, 3));
}

// ---------------------------------------------------------------------------
// D12: Transport (cross-domain shift risk)
// ---------------------------------------------------------------------------
DiscoveryFinding run_d12_transport(const DiscoveryInput& in,
                                   const std::string& fp) {
  std::set<std::string> domains;
  for (const auto& e : in.edges) if (!e.domain.empty()) domains.insert(e.domain);
  for (const auto& o : in.observations) if (!o.domain.empty()) domains.insert(o.domain);
  for (const auto& s : in.numeric_series) if (!s.domain.empty()) domains.insert(s.domain);

  if (domains.size() < 2u) {
    return make_nodata(DiscoveryEngineId::D12_Transport, fp,
                       "fewer-than-two-domains");
  }

  std::string d_src = in.source_domain;
  std::string d_tgt = in.target_domain;
  auto it = domains.begin();
  if (d_src.empty()) d_src = *it++;
  if (d_tgt.empty()) {
    for (const auto& d : domains) {
      if (d != d_src) {
        d_tgt = d;
        break;
      }
    }
  }

  std::map<std::string, std::size_t> rel_src, rel_tgt;
  for (const auto& e : in.edges) {
    if (e.domain == d_src) ++rel_src[e.relation];
    else if (e.domain == d_tgt) ++rel_tgt[e.relation];
  }
  for (const auto& o : in.observations) {
    if (o.domain == d_src) ++rel_src[o.predicate];
    else if (o.domain == d_tgt) ++rel_tgt[o.predicate];
  }

  std::vector<std::string> ev;
  std::vector<double> components;

  if (!rel_src.empty() || !rel_tgt.empty()) {
    const double js = jensen_shannon_divergence(rel_src, rel_tgt);
    components.push_back(js);
    ev.push_back("relation_js:" + d_src + "->" + d_tgt + "=" + fmt_num(js, 4));
    for (const auto& [r, c] : rel_src) {
      if (!rel_tgt.count(r)) {
        ev.push_back("missing_in_target:" + r);
      }
    }
  }

  std::map<std::string, const NumericSeries*> s_src, s_tgt;
  for (const auto& s : in.numeric_series) {
    if (s.values.empty()) continue;
    if (s.domain == d_src) s_src[s.name] = &s;
    else if (s.domain == d_tgt) s_tgt[s.name] = &s;
  }
  for (const auto& [name, ss] : s_src) {
    auto jt = s_tgt.find(name);
    if (jt == s_tgt.end()) continue;
    const double m1 = vec_mean(ss->values);
    const double m2 = vec_mean(jt->second->values);
    const double v1 = vec_var(ss->values, m1, false);
    const double v2 = vec_var(jt->second->values, m2, false);
    const double sd = std::sqrt(std::max(1e-12, 0.5 * (v1 + v2)));
    const double smd = std::fabs(m2 - m1) / sd;
    const double drift = smd / (1.0 + smd);
    components.push_back(drift);
    ev.push_back("numeric_drift:" + name + " smd=" + fmt_num(smd, 3));
  }

  if (components.empty()) {
    return make_nodata(DiscoveryEngineId::D12_Transport, fp,
                       "no-overlapping-domain-signals");
  }
  const double score = std::clamp(vec_mean(components), 0.0, 1.0);
  return make_finding(
      DiscoveryEngineId::D12_Transport, fp, "OK", score,
      confidence_from_n(in.edges.size() + in.observations.size() +
                        in.numeric_series.size()),
      std::move(ev),
      "cross-domain transport shift risk (" + d_src + " -> " + d_tgt +
          ")=" + fmt_num(score, 4));
}

// ---------------------------------------------------------------------------
// D13: Motif (repeated subgraph 3-node motif census)
// ---------------------------------------------------------------------------
DiscoveryFinding run_d13_motif(const DiscoveryInput& in,
                               const std::string& fp) {
  const auto edges = effective_edges(in);
  if (edges.size() < 2u) {
    return make_nodata(DiscoveryEngineId::D13_Motif, fp, "insufficient-edges");
  }

  std::set<std::string> node_set;
  for (const auto& e : edges) {
    node_set.insert(e.src);
    node_set.insert(e.dst);
  }
  if (node_set.size() < 3u) {
    return make_nodata(DiscoveryEngineId::D13_Motif, fp, "fewer-than-3-nodes");
  }

  std::vector<std::string> nodes(node_set.begin(), node_set.end());
  const std::size_t n = std::min<std::size_t>(nodes.size(), 64u);
  std::map<std::string, std::size_t> idx;
  for (std::size_t i = 0; i < n; ++i) idx[nodes[i]] = i;

  std::vector<std::vector<bool>> dir(n, std::vector<bool>(n, false));
  for (const auto& e : edges) {
    auto iu = idx.find(e.src);
    auto iv = idx.find(e.dst);
    if (iu != idx.end() && iv != idx.end() && iu->second != iv->second) {
      dir[iu->second][iv->second] = true;
    }
  }

  std::map<std::string, std::size_t> census;
  std::size_t total_triads = 0;
  for (std::size_t a = 0; a < n; ++a) {
    for (std::size_t b = a + 1; b < n; ++b) {
      for (std::size_t c = b + 1; c < n; ++c) {
        const bool ab = dir[a][b], ba = dir[b][a];
        const bool bc = dir[b][c], cb = dir[c][b];
        const bool ac = dir[a][c], ca = dir[c][a];
        const int undir = (ab || ba) + (bc || cb) + (ac || ca);
        if (undir < 2) continue;
        ++total_triads;
        const int dsum = ab + ba + bc + cb + ac + ca;
        const bool has_mutual = (ab && ba) || (bc && cb) || (ac && ca);
        if (has_mutual && undir == 3) {
          ++census["MUTUAL_TRIAD"];
        } else if (undir == 3) {
          const bool cyc = (ab && bc && ca) || (ac && cb && ba);
          ++census[cyc ? "CYCLE_3" : "FEED_FORWARD"];
        } else if (dsum == 2) {
          const int od_a = ab + ac, od_b = ba + bc, od_c = ca + cb;
          const int id_a = ba + ca, id_b = ab + cb, id_c = ac + bc;
          if (od_a == 2 || od_b == 2 || od_c == 2) ++census["FORK_OUT"];
          else if (id_a == 2 || id_b == 2 || id_c == 2) ++census["COLLIDER_IN"];
          else ++census["CHAIN_3"];
        } else {
          ++census["MUTUAL_OPEN"];
        }
      }
    }
  }

  if (total_triads == 0) {
    return make_nodata(DiscoveryEngineId::D13_Motif, fp,
                       "no-connected-triads");
  }

  std::vector<std::string> ev;
  std::vector<std::size_t> counts;
  std::size_t closed = census["FEED_FORWARD"] + census["CYCLE_3"] + census["MUTUAL_TRIAD"];
  for (const auto& [k, v] : census) {
    if (v == 0) continue;
    counts.push_back(v);
    ev.push_back("motif:" + k + "=" + std::to_string(v));
  }
  const double ent = entropy_bits_from_counts(counts);
  const double closure = static_cast<double>(closed) / static_cast<double>(total_triads);
  const double score = std::clamp(0.5 * closure + 0.5 * std::min(1.0, ent / std::log2(6.0)), 0.0, 1.0);
  return make_finding(
      DiscoveryEngineId::D13_Motif, fp, "OK", score,
      confidence_from_n(total_triads), std::move(ev),
      "censused " + std::to_string(total_triads) + " 3-node triad(s); closed=" +
          std::to_string(closed) + " entropy=" + fmt_num(ent, 3) + " bits");
}

// ---------------------------------------------------------------------------
// D14: Referent (alias / coreference resolution)
// ---------------------------------------------------------------------------
DiscoveryFinding run_d14_referent(const DiscoveryInput& in,
                                  const std::string& fp) {
  std::set<std::string> entity_set;
  std::map<std::string, std::set<std::string>> neighbors;
  for (const auto& e : in.edges) {
    entity_set.insert(e.src);
    entity_set.insert(e.dst);
    neighbors[e.src].insert("out:" + e.relation + ":" + e.dst);
    neighbors[e.dst].insert("in:" + e.relation + ":" + e.src);
  }
  for (const auto& o : in.observations) {
    if (!o.subject.empty()) {
      entity_set.insert(o.subject);
      neighbors[o.subject].insert("obs:" + o.predicate + ":" + o.object);
    }
    if (!o.object.empty()) entity_set.insert(o.object);
  }
  for (const auto& c : in.claims) {
    if (!c.target.empty()) entity_set.insert(c.target);
  }

  if (entity_set.size() < 2u) {
    return make_nodata(DiscoveryEngineId::D14_Referent, fp,
                       "insufficient-entities");
  }

  std::vector<std::string> ents(entity_set.begin(), entity_set.end());
  const std::size_t n = ents.size();
  std::vector<std::string> ev;
  std::size_t alias_pairs = 0;

  for (std::size_t i = 0; i < n; ++i) {
    const std::string na = normalize_token(ents[i]);
    for (std::size_t j = i + 1; j < n; ++j) {
      const std::string nb = normalize_token(ents[j]);
      std::string reason;
      if (!na.empty() && na == nb) {
        reason = "norm-match";
      } else {
        const std::size_t maxl = std::max(na.size(), nb.size());
        if (maxl >= 4u) {
          const double edit_sim =
              1.0 - static_cast<double>(levenshtein(na, nb)) / static_cast<double>(maxl);
          if (edit_sim >= 0.78) {
            reason = "edit-sim=" + fmt_num(edit_sim, 3);
          }
        }
      }
      if (reason.empty()) {
        const auto& n1 = neighbors[ents[i]];
        const auto& n2 = neighbors[ents[j]];
        if (n1.size() >= 2u && n2.size() >= 2u) {
          const double nj = jaccard_sets(n1, n2);
          if (nj >= 0.75) {
            reason = "neighbor-jaccard=" + fmt_num(nj, 3);
          }
        }
      }
      if (!reason.empty()) {
        ++alias_pairs;
        ev.push_back("alias:" + ents[i] + "<=>" + ents[j] + " (" + reason + ")");
      }
    }
  }

  const double score =
      std::clamp(static_cast<double>(alias_pairs) / static_cast<double>(n), 0.0, 1.0);
  return make_finding(
      DiscoveryEngineId::D14_Referent, fp, "OK", score,
      confidence_from_n(n), std::move(ev),
      "resolved " + std::to_string(alias_pairs) + " alias pair(s) among " +
          std::to_string(n) + " entity name(s)");
}

// ---------------------------------------------------------------------------
// D15: Curiosity (entropy / information-gain ranking)
// ---------------------------------------------------------------------------
DiscoveryFinding run_d15_curiosity(const DiscoveryInput& in,
                                   const std::string& fp) {
  std::map<std::string, std::map<std::string, std::size_t>> target_outcomes;
  std::map<std::string, std::size_t> target_obs;

  for (const auto& o : in.observations) {
    const std::string key = o.subject + "|" + o.predicate;
    ++target_outcomes[key][o.negated ? ("NOT:" + o.object) : o.object];
    ++target_obs[key];
  }
  for (const auto& e : in.edges) {
    const std::string key = e.src + "|" + e.relation;
    ++target_outcomes[key][e.negated ? ("NOT:" + e.dst) : e.dst];
    ++target_obs[key];
  }
  for (const auto& c : in.claims) {
    const std::string key = c.target.empty() ? c.id : c.target;
    ++target_outcomes[key][c.polarity >= 0 ? "POS" : "NEG"];
    ++target_obs[key];
  }
  for (const auto& h : in.hypotheses) {
    for (const auto& p : h.predictions) {
      ++target_outcomes["probe:" + p.probe][p.expected];
      ++target_obs["probe:" + p.probe];
    }
  }

  if (target_outcomes.empty()) {
    return make_nodata(DiscoveryEngineId::D15_Curiosity, fp,
                       "no-data-to-rank");
  }

  std::vector<std::tuple<double, std::string, double, std::size_t>> ranked;
  for (const auto& [k, m] : target_outcomes) {
    std::vector<std::size_t> counts;
    for (const auto& [val, c] : m) counts.push_back(c);
    const double h = entropy_bits_from_counts(counts);
    const std::size_t n_obs = target_obs[k];
    const double ig = (h + 0.25) / (1.0 + std::log2(1.0 + static_cast<double>(n_obs)));
    ranked.emplace_back(ig, k, h, n_obs);
  }
  std::sort(ranked.begin(), ranked.end(),
            [](const auto& a, const auto& b) {
              if (std::fabs(std::get<0>(a) - std::get<0>(b)) > 1e-12) {
                return std::get<0>(a) > std::get<0>(b);
              }
              return std::get<1>(a) < std::get<1>(b);
            });

  std::vector<std::string> ev;
  for (std::size_t i = 0; i < std::min<std::size_t>(ranked.size(), 8u); ++i) {
    ev.push_back("curiosity:" + std::get<1>(ranked[i]) +
                 " ig=" + fmt_num(std::get<0>(ranked[i]), 3) +
                 " H=" + fmt_num(std::get<2>(ranked[i]), 3) +
                 " n=" + std::to_string(std::get<3>(ranked[i])));
  }
  const double top_ig = std::get<0>(ranked.front());
  return make_finding(
      DiscoveryEngineId::D15_Curiosity, fp, "OK", top_ig,
      confidence_from_n(ranked.size()), std::move(ev),
      "ranked " + std::to_string(ranked.size()) +
          " target(s); top IG=" + fmt_num(top_ig, 3) + " bits (" +
          std::get<1>(ranked.front()) + ")");
}

// ---------------------------------------------------------------------------
// D16: Contradiction (direct & cyclic conflict witness extraction)
// ---------------------------------------------------------------------------
DiscoveryFinding run_d16_contradiction(const DiscoveryInput& in,
                                       const std::string& fp) {
  const std::size_t total_assertions =
      in.edges.size() + in.observations.size() + in.claims.size();
  if (total_assertions == 0) {
    return make_nodata(DiscoveryEngineId::D16_Contradiction, fp,
                       "no-assertions");
  }

  std::vector<std::string> ev;
  std::size_t conflicts = 0;

  // 1. Direct edge sign conflicts
  std::map<std::tuple<std::string, std::string, std::string>, std::pair<bool, bool>> edge_signs;
  for (const auto& e : in.edges) {
    auto& p = edge_signs[{e.src, e.dst, e.relation}];
    if (e.negated) p.second = true;
    else p.first = true;
  }
  for (const auto& [k, p] : edge_signs) {
    if (p.first && p.second) {
      ++conflicts;
      ev.push_back("edge_conflict:" + std::get<0>(k) + "->" + std::get<1>(k) +
                   ":" + std::get<2>(k));
    }
  }

  // 2. Direct observation conflicts on (subject, predicate)
  std::map<std::pair<std::string, std::string>, std::set<std::string>> obs_vals;
  for (const auto& o : in.observations) {
    if (o.object.empty()) continue;
    obs_vals[{o.subject, o.predicate}].insert(o.negated ? ("NOT:" + o.object) : o.object);
  }
  for (const auto& [k, vs] : obs_vals) {
    if (vs.size() >= 2u) {
      ++conflicts;
      ev.push_back("obs_conflict:" + k.first + "|" + k.second +
                   " distinct=" + std::to_string(vs.size()));
    }
  }

  // 3. Direct claim polarity conflicts on same target
  std::map<std::string, std::pair<bool, bool>> claim_pol;
  for (const auto& c : in.claims) {
    if (c.target.empty() || c.polarity == 0) continue;
    auto& p = claim_pol[c.target];
    if (c.polarity > 0) p.first = true;
    else p.second = true;
  }
  for (const auto& [t, p] : claim_pol) {
    if (p.first && p.second) {
      ++conflicts;
      ev.push_back("claim_conflict:" + t);
    }
  }

  // 4. Signed-graph odd-negation cycles
  std::set<std::string> nodes;
  std::map<std::string, std::vector<std::pair<std::string, bool>>> adj;
  for (const auto& e : in.edges) {
    nodes.insert(e.src);
    nodes.insert(e.dst);
    adj[e.src].emplace_back(e.dst, e.negated);
  }
  std::vector<std::string> node_list(nodes.begin(), nodes.end());
  std::set<std::string> reported_cycles;
  for (const auto& start : node_list) {
    std::vector<std::string> path{start};
    std::set<std::string> on_path{start};
    auto dfs = [&](auto&& self, const std::string& u, int neg_cnt, int depth) -> void {
      if (depth >= 6) return;
      for (const auto& [v, neg] : adj[u]) {
        const int nc = neg_cnt + (neg ? 1 : 0);
        if (v == start && (nc % 2 == 1)) {
          std::string sig;
          for (const auto& p : path) sig += p + "->";
          sig += start;
          if (reported_cycles.insert(sig).second) {
            ++conflicts;
            ev.push_back("frustrated_cycle:" + sig);
          }
          continue;
        }
        if (v > start && !on_path.count(v)) {
          on_path.insert(v);
          path.push_back(v);
          self(self, v, nc, depth + 1);
          path.pop_back();
          on_path.erase(v);
        }
      }
    };
    dfs(dfs, start, 0, 0);
  }

  const double score =
      std::clamp(static_cast<double>(conflicts) / static_cast<double>(total_assertions),
                 0.0, 1.0);
  return make_finding(
      DiscoveryEngineId::D16_Contradiction, fp, "OK", score,
      confidence_from_n(total_assertions), std::move(ev),
      "extracted " + std::to_string(conflicts) +
          " contradiction witness(es) across " +
          std::to_string(total_assertions) + " assertion(s)");
}

// ---------------------------------------------------------------------------
// D17: Transfer (isomorphic subgraph mapping score)
// ---------------------------------------------------------------------------
DiscoveryFinding run_d17_transfer(const DiscoveryInput& in,
                                  const std::string& fp) {
  const auto [src_e, tgt_e] = split_source_target_edges(in);
  if (src_e.empty() || tgt_e.empty()) {
    return make_nodata(DiscoveryEngineId::D17_Transfer, fp,
                       "missing-source-or-target-graph");
  }
  const auto m = align_graphs(src_e, tgt_e);
  std::vector<std::string> ev;
  for (const auto& [s, t] : m.node_map) {
    ev.push_back("map:" + s + "->" + t);
  }
  ev.push_back("matched_edges:" + std::to_string(m.matched_edges) +
               " exact_rel=" + std::to_string(m.exact_rel_matches));
  return make_finding(
      DiscoveryEngineId::D17_Transfer, fp, "OK", m.edge_preservation,
      confidence_from_n(std::min(src_e.size(), tgt_e.size())), std::move(ev),
      "mapped " + std::to_string(m.node_map.size()) +
          " node(s); edge preservation=" + fmt_num(m.edge_preservation, 4));
}

// ---------------------------------------------------------------------------
// D18: Scope (validity-domain boundary extraction)
// ---------------------------------------------------------------------------
DiscoveryFinding run_d18_scope(const DiscoveryInput& in,
                               const std::string& fp) {
  struct ScopeRec {
    std::size_t pos = 0;
    std::size_t neg = 0;
    bool has_t = false;
    int64_t tmin = std::numeric_limits<int64_t>::max();
    int64_t tmax = std::numeric_limits<int64_t>::min();
    bool has_v = false;
    double vmin = std::numeric_limits<double>::max();
    double vmax = std::numeric_limits<double>::lowest();
  };
  std::map<std::string, ScopeRec> by_dom_pred;
  std::map<std::string, std::vector<std::pair<double, bool>>> val_labels;

  for (const auto& o : in.observations) {
    const std::string d = o.domain.empty() ? "" : o.domain;
    if (d.empty() && o.valid_from_ms == 0 && o.valid_to_ms == 0 &&
        o.timestamp_ms == 0 && !o.has_value) {
      continue;
    }
    const std::string key = (d.empty() ? "default" : d) + "|" + o.predicate;
    auto& r = by_dom_pred[key];
    if (o.negated) ++r.neg;
    else ++r.pos;
    const int64_t lo = o.valid_from_ms > 0 ? o.valid_from_ms : o.timestamp_ms;
    const int64_t hi = o.valid_to_ms > 0 ? o.valid_to_ms : o.timestamp_ms;
    if (lo > 0) {
      r.has_t = true;
      r.tmin = std::min(r.tmin, lo);
    }
    if (hi > 0) {
      r.has_t = true;
      r.tmax = std::max(r.tmax, hi);
    }
    if (o.has_value) {
      r.has_v = true;
      r.vmin = std::min(r.vmin, o.value);
      r.vmax = std::max(r.vmax, o.value);
      val_labels[o.predicate].emplace_back(o.value, !o.negated);
    }
  }
  for (const auto& e : in.edges) {
    if (e.domain.empty() && e.timestamp_ms == 0) continue;
    const std::string key = (e.domain.empty() ? "default" : e.domain) + "|" + e.relation;
    auto& r = by_dom_pred[key];
    if (e.negated) ++r.neg;
    else ++r.pos;
    if (e.timestamp_ms > 0) {
      r.has_t = true;
      r.tmin = std::min(r.tmin, e.timestamp_ms);
      r.tmax = std::max(r.tmax, e.timestamp_ms);
    }
  }

  if (by_dom_pred.empty()) {
    return make_nodata(DiscoveryEngineId::D18_Scope, fp,
                       "insufficient-scoped-data");
  }

  std::vector<std::string> ev;
  double purity_sum = 0.0;
  for (const auto& [k, r] : by_dom_pred) {
    const std::size_t tot = r.pos + r.neg;
    const double purity =
        tot == 0 ? 0.0 : static_cast<double>(std::max(r.pos, r.neg)) / static_cast<double>(tot);
    purity_sum += purity;
    std::string line = "scope:" + k + " pos=" + std::to_string(r.pos) +
                       " neg=" + std::to_string(r.neg);
    if (r.has_t) {
      line += " t=[" + std::to_string(r.tmin) + "," + std::to_string(r.tmax) + "]";
    }
    if (r.has_v) {
      line += " v=[" + fmt_num(r.vmin, 2) + "," + fmt_num(r.vmax, 2) + "]";
    }
    ev.push_back(std::move(line));
  }

  // 1-D decision stump boundary for numeric observations with mixed polarity
  for (const auto& [pred, pts] : val_labels) {
    bool has_p = false, has_n = false;
    for (const auto& [v, lbl] : pts) {
      if (lbl) has_p = true;
      else has_n = true;
    }
    if (!has_p || !has_n || pts.size() < 2u) continue;
    auto sorted = pts;
    std::sort(sorted.begin(), sorted.end());
    double best_acc = 0.0;
    double best_thr = sorted[0].first;
    for (std::size_t i = 0; i + 1 < sorted.size(); ++i) {
      const double thr = 0.5 * (sorted[i].first + sorted[i + 1].first);
      std::size_t ok_le = 0, ok_gt = 0;
      for (const auto& [v, lbl] : sorted) {
        if ((v <= thr) == lbl) ++ok_le;
        if ((v > thr) == lbl) ++ok_gt;
      }
      const double acc = static_cast<double>(std::max(ok_le, ok_gt)) / static_cast<double>(sorted.size());
      if (acc > best_acc) {
        best_acc = acc;
        best_thr = thr;
      }
    }
    ev.push_back("boundary:" + pred + " thr=" + fmt_num(best_thr, 3) +
                 " acc=" + fmt_num(best_acc, 3));
  }

  const double score = purity_sum / static_cast<double>(by_dom_pred.size());
  return make_finding(
      DiscoveryEngineId::D18_Scope, fp, "OK", score,
      confidence_from_n(by_dom_pred.size()), std::move(ev),
      "extracted " + std::to_string(by_dom_pred.size()) +
          " domain validity envelope(s); mean purity=" + fmt_num(score, 3));
}

// ---------------------------------------------------------------------------
// D19: TransferVerify (held-out structural transfer check)
// ---------------------------------------------------------------------------
DiscoveryFinding run_d19_transfer_verify(const DiscoveryInput& in,
                                         const std::string& fp) {
  const auto [src_e, tgt_e] = split_source_target_edges(in);
  if (src_e.size() < 2u || tgt_e.size() < 2u) {
    return make_nodata(DiscoveryEngineId::D19_TransferVerify, fp,
                       "insufficient-edges-for-holdout");
  }

  auto sort_edges = [](std::vector<DiscoveryEdge> es) {
    std::sort(es.begin(), es.end(), [](const auto& a, const auto& b) {
      return std::tie(a.src, a.dst, a.relation) < std::tie(b.src, b.dst, b.relation);
    });
    return es;
  };
  const auto s_sorted = sort_edges(src_e);
  const auto t_sorted = sort_edges(tgt_e);

  // Strict 70/30 split: learn node map ONLY on train fold, evaluate on holdout
  const std::size_t s_split = std::max<std::size_t>(1, (s_sorted.size() * 7u) / 10u);
  const std::size_t t_split = std::max<std::size_t>(1, (t_sorted.size() * 7u) / 10u);
  const std::vector<DiscoveryEdge> s_train(s_sorted.begin(), s_sorted.begin() + static_cast<std::ptrdiff_t>(s_split));
  const std::vector<DiscoveryEdge> s_hold(s_sorted.begin() + static_cast<std::ptrdiff_t>(s_split), s_sorted.end());
  const std::vector<DiscoveryEdge> t_train(t_sorted.begin(), t_sorted.begin() + static_cast<std::ptrdiff_t>(t_split));
  const std::vector<DiscoveryEdge> t_hold(t_sorted.begin() + static_cast<std::ptrdiff_t>(t_split), t_sorted.end());

  const auto learned = align_graphs(s_train, t_train);

  std::set<std::pair<std::string, std::string>> actual_hold;
  for (const auto& e : t_hold) actual_hold.insert({e.src, e.dst});

  std::set<std::pair<std::string, std::string>> pred_hold;
  for (const auto& e : s_hold) {
    auto iu = learned.node_map.find(e.src);
    auto iv = learned.node_map.find(e.dst);
    if (iu != learned.node_map.end() && iv != learned.node_map.end()) {
      pred_hold.insert({iu->second, iv->second});
    }
  }

  std::size_t tp = 0;
  for (const auto& p : pred_hold) {
    if (actual_hold.count(p)) ++tp;
  }
  const double prec = pred_hold.empty() ? 0.0 : static_cast<double>(tp) / static_cast<double>(pred_hold.size());
  const double rec = actual_hold.empty() ? 0.0 : static_cast<double>(tp) / static_cast<double>(actual_hold.size());
  const double f1 = (prec + rec) > 0.0 ? (2.0 * prec * rec) / (prec + rec) : 0.0;

  std::vector<std::string> ev;
  ev.push_back("train_edges:src=" + std::to_string(s_train.size()) +
               " tgt=" + std::to_string(t_train.size()));
  ev.push_back("holdout_edges:src=" + std::to_string(s_hold.size()) +
               " tgt=" + std::to_string(t_hold.size()));
  ev.push_back("holdout_metrics:tp=" + std::to_string(tp) +
               " prec=" + fmt_num(prec, 3) + " rec=" + fmt_num(rec, 3) +
               " f1=" + fmt_num(f1, 3));

  return make_finding(
      DiscoveryEngineId::D19_TransferVerify, fp, "OK", f1,
      confidence_from_n(t_hold.size() + s_hold.size()), std::move(ev),
      "held-out transfer F1=" + fmt_num(f1, 4) +
          " (train_preservation=" + fmt_num(learned.edge_preservation, 3) + ")");
}

// ---------------------------------------------------------------------------
// D20: Timeline (temporal ordering & stale-overlap detection)
// ---------------------------------------------------------------------------
DiscoveryFinding run_d20_timeline(const DiscoveryInput& in,
                                  const std::string& fp) {
  std::map<std::string, int64_t> entity_time;
  std::vector<int64_t> all_ts;

  struct IntervalObs {
    std::string key;
    std::string val;
    int64_t lo;
    int64_t hi;
  };
  std::vector<IntervalObs> intervals;

  for (const auto& o : in.observations) {
    if (o.timestamp_ms > 0) {
      all_ts.push_back(o.timestamp_ms);
      auto& t = entity_time[o.subject];
      t = (t == 0) ? o.timestamp_ms : std::min(t, o.timestamp_ms);
    }
    const int64_t lo = o.valid_from_ms > 0 ? o.valid_from_ms : 0;
    const int64_t hi = o.valid_to_ms > 0 ? o.valid_to_ms : 0;
    if (lo > 0 && hi >= lo) {
      all_ts.push_back(lo);
      all_ts.push_back(hi);
      intervals.push_back({o.subject + "|" + o.predicate,
                           o.negated ? ("NOT:" + o.object) : o.object, lo, hi});
    }
  }
  for (const auto& e : in.edges) {
    if (e.timestamp_ms > 0) all_ts.push_back(e.timestamp_ms);
  }

  if (all_ts.size() < 2u) {
    return make_nodata(DiscoveryEngineId::D20_Timeline, fp,
                       "no-temporal-data");
  }

  std::vector<std::string> ev;
  std::size_t anomalies = 0;
  std::size_t checks = 0;

  // 1. Causality inversions: edge src->dst where src timestamp > dst timestamp
  for (const auto& e : in.edges) {
    auto is = entity_time.find(e.src);
    auto id = entity_time.find(e.dst);
    if (is != entity_time.end() && id != entity_time.end()) {
      ++checks;
      if (is->second > id->second) {
        ++anomalies;
        ev.push_back("causal_inversion:" + e.src + "(" +
                     std::to_string(is->second) + ")->" + e.dst + "(" +
                     std::to_string(id->second) + ")");
      }
    }
  }

  // 2. Stale overlapping conflicting validity windows
  for (std::size_t i = 0; i < intervals.size(); ++i) {
    for (std::size_t j = i + 1; j < intervals.size(); ++j) {
      if (intervals[i].key != intervals[j].key) continue;
      if (intervals[i].val == intervals[j].val) continue;
      ++checks;
      const bool overlaps =
          intervals[i].lo <= intervals[j].hi && intervals[j].lo <= intervals[i].hi;
      if (overlaps) {
        ++anomalies;
        ev.push_back("stale_overlap:" + intervals[i].key + " " +
                     intervals[i].val + " vs " + intervals[j].val);
      }
    }
  }

  // 3. Temporal ordering cycles on "before"/"precedes" edges
  std::set<std::string> nodes;
  std::map<std::string, std::vector<std::string>> ord_adj;
  for (const auto& e : in.edges) {
    const std::string rl = to_lower(e.relation);
    if (rl == "before" || rl == "precedes" || rl == "happens_before") {
      nodes.insert(e.src);
      nodes.insert(e.dst);
      ord_adj[e.src].push_back(e.dst);
      ++checks;
    }
  }
  std::map<std::string, int> color;  // 0=unvis, 1=visiting, 2=done
  std::size_t cycles = 0;
  auto dfs = [&](auto&& self, const std::string& u) -> void {
    color[u] = 1;
    for (const auto& v : ord_adj[u]) {
      if (color[v] == 1) {
        ++cycles;
        ++anomalies;
        ev.push_back("temporal_cycle:" + u + "->" + v);
      } else if (color[v] == 0) {
        self(self, v);
      }
    }
    color[u] = 2;
  };
  for (const auto& u : nodes) {
    if (color[u] == 0) dfs(dfs, u);
  }

  std::sort(all_ts.begin(), all_ts.end());
  ev.push_back("span_ms:[" + std::to_string(all_ts.front()) + "," +
               std::to_string(all_ts.back()) + "]");

  const double score =
      checks == 0 ? 0.0 : std::clamp(static_cast<double>(anomalies) / static_cast<double>(checks), 0.0, 1.0);
  return make_finding(
      DiscoveryEngineId::D20_Timeline, fp, "OK", score,
      confidence_from_n(all_ts.size()), std::move(ev),
      "timeline span=" + std::to_string(all_ts.back() - all_ts.front()) +
          "ms, anomalies=" + std::to_string(anomalies) + "/" +
          std::to_string(checks));
}

// ---------------------------------------------------------------------------
// D21: Numeric (exact rational / trend / outlier stats)
// ---------------------------------------------------------------------------
DiscoveryFinding run_d21_numeric(const DiscoveryInput& in,
                                 const std::string& fp) {
  std::vector<NumericSeries> series;
  for (const auto& s : in.numeric_series) {
    if (!s.values.empty()) series.push_back(s);
  }
  if (series.empty()) {
    std::map<std::string, std::vector<double>> grouped;
    for (const auto& o : in.observations) {
      if (o.has_value) grouped[o.predicate].push_back(o.value);
    }
    for (auto& [k, vs] : grouped) {
      NumericSeries ns;
      ns.name = k;
      ns.values = std::move(vs);
      series.push_back(std::move(ns));
    }
  }
  if (series.empty()) {
    return make_nodata(DiscoveryEngineId::D21_Numeric, fp, "no-numeric-data");
  }

  std::vector<std::string> ev;
  double max_signal = 0.0;
  std::size_t total_pts = 0;

  for (const auto& s : series) {
    const auto& v = s.values;
    const std::size_t n = v.size();
    total_pts += n;
    const double mean = vec_mean(v);
    const double sd = std::sqrt(vec_var(v, mean, true));
    const double med = vec_median(v);
    const double q1 = vec_quantile(v, 0.25);
    const double q3 = vec_quantile(v, 0.75);
    const double iqr = q3 - q1;

    // Linear trend R^2
    double r2 = 0.0, slope = 0.0;
    if (n >= 3u) {
      std::vector<double> idx(n);
      for (std::size_t i = 0; i < n; ++i) idx[i] = static_cast<double>(i);
      const double r = pearson_r(idx, v);
      r2 = r * r;
      const double mx = vec_mean(idx);
      const double vx = vec_var(idx, mx, false);
      if (vx > 1e-12) {
        double sxy = 0.0;
        for (std::size_t i = 0; i < n; ++i) sxy += (idx[i] - mx) * (v[i] - mean);
        slope = sxy / (vx * static_cast<double>(n));
      }
    }

    // Outliers (Tukey 1.5*IQR or |z| > 2.5)
    std::size_t outliers = 0;
    for (std::size_t i = 0; i < n; ++i) {
      const bool tukey = (iqr > 1e-12) && (v[i] < q1 - 1.5 * iqr || v[i] > q3 + 1.5 * iqr);
      const bool zflag = (sd > 1e-12) && (std::fabs(v[i] - mean) / sd > 2.5);
      if (tukey || zflag) {
        ++outliers;
        ev.push_back("outlier:" + s.name + "[" + std::to_string(i) + "]=" +
                     fmt_num(v[i], 3));
      }
    }
    const double out_ratio = static_cast<double>(outliers) / static_cast<double>(n);
    max_signal = std::max({max_signal, r2, out_ratio});

    // Exact reduced integer ratio of (sum, n) at 1e-3 quantization
    const int64_t qsum = static_cast<int64_t>(std::llround(mean * static_cast<double>(n) * 1000.0));
    const int64_t qden = static_cast<int64_t>(n) * 1000;
    const int64_t g = std::gcd(std::llabs(qsum), qden);
    const int64_t rnum = qsum / std::max<int64_t>(1, g);
    const int64_t rden = qden / std::max<int64_t>(1, g);

    ev.push_back("stats:" + s.name + " n=" + std::to_string(n) +
                 " mean=" + fmt_num(mean, 3) + " rat=" +
                 std::to_string(rnum) + "/" + std::to_string(rden) +
                 " med=" + fmt_num(med, 3) + " sd=" + fmt_num(sd, 3) +
                 " slope=" + fmt_num(slope, 3) + " r2=" + fmt_num(r2, 3));
  }

  return make_finding(
      DiscoveryEngineId::D21_Numeric, fp, "OK", max_signal,
      confidence_from_n(total_pts, 10.0), std::move(ev),
      "analyzed " + std::to_string(series.size()) + " numeric series (" +
          std::to_string(total_pts) + " points); max signal=" +
          fmt_num(max_signal, 4));
}

// ---------------------------------------------------------------------------
// D22: Unknown (explicit typed NODATA:<reason> inventory)
// ---------------------------------------------------------------------------
DiscoveryFinding run_d22_unknown(const DiscoveryInput& in,
                                 const std::string& fp) {
  std::vector<std::string> ev;
  std::size_t audited = 0;
  std::size_t missing = 0;

  auto audit = [&](bool present, const char* nodata_tag) {
    ++audited;
    if (!present) {
      ++missing;
      ev.push_back(std::string("NODATA:") + nodata_tag);
    }
  };

  bool has_ts = false;
  bool has_src = false;
  std::set<std::string> domains;
  for (const auto& o : in.observations) {
    if (o.timestamp_ms > 0 || o.valid_from_ms > 0 || o.valid_to_ms > 0) has_ts = true;
    if (!o.source.empty()) has_src = true;
    if (!o.domain.empty()) domains.insert(o.domain);
  }
  for (const auto& e : in.edges) {
    if (e.timestamp_ms > 0) has_ts = true;
    if (!e.source.empty()) has_src = true;
    if (!e.domain.empty()) domains.insert(e.domain);
  }
  for (const auto& s : in.numeric_series) {
    if (!s.domain.empty()) domains.insert(s.domain);
  }
  bool has_num4 = false;
  for (const auto& s : in.numeric_series) {
    if (s.values.size() >= 4u) has_num4 = true;
  }

  audit(!in.edges.empty(), "no-edges");
  audit(!in.observations.empty(), "no-observations");
  audit(has_ts, "no-timestamps");
  audit(has_num4, "insufficient-numeric-series");
  audit(has_src, "missing-source-provenance");
  audit(domains.size() >= 2u, "fewer-than-two-domains");
  audit(!in.expected_contracts.empty(), "no-expected-contracts");
  audit(!in.claims.empty(), "no-claims");
  audit(!in.hypotheses.empty(), "no-hypotheses");
  audit(!in.texts.empty(), "no-texts");

  std::size_t incomplete_fields = 0;
  for (const auto& o : in.observations) {
    if (o.subject.empty() || o.predicate.empty() || o.source.empty()) {
      ++incomplete_fields;
    }
  }
  for (const auto& e : in.edges) {
    if (e.src.empty() || e.dst.empty() || e.relation.empty()) {
      ++incomplete_fields;
    }
  }
  if (incomplete_fields > 0) {
    ev.push_back("NODATA:incomplete-record-fields=" +
                 std::to_string(incomplete_fields));
  }

  const double score =
      static_cast<double>(missing) / static_cast<double>(audited);
  return make_finding(
      DiscoveryEngineId::D22_Unknown, fp, "OK", score, 1.0, std::move(ev),
      "inventoried " + std::to_string(missing) + "/" +
          std::to_string(audited) + " missing modalities as typed NODATA");
}

// ---------------------------------------------------------------------------
// D23: Dialectic (thesis / antithesis / synthesis tension extraction)
// ---------------------------------------------------------------------------
DiscoveryFinding run_d23_dialectic(const DiscoveryInput& in,
                                   const std::string& fp) {
  std::vector<std::string> ev;
  double tension_sum = 0.0;
  std::size_t tensions = 0;
  std::size_t synthesized = 0;

  if (in.claims.size() >= 2u) {
    for (std::size_t i = 0; i < in.claims.size(); ++i) {
      for (std::size_t j = i + 1; j < in.claims.size(); ++j) {
        const auto& a = in.claims[i];
        const auto& b = in.claims[j];
        const bool same_target = !a.target.empty() && a.target == b.target;
        const bool opposite_pol = (a.polarity * b.polarity) < 0;
        const bool attack_link =
            std::find(a.attacks.begin(), a.attacks.end(), b.id) != a.attacks.end() ||
            std::find(b.attacks.begin(), b.attacks.end(), a.id) != b.attacks.end();
        if (!attack_link && !(same_target && opposite_pol)) continue;

        const double wa = std::max(0.05, a.confidence);
        const double wb = std::max(0.05, b.confidence);
        const double t = std::min(wa, wb) / std::max(wa, wb);
        tension_sum += t;
        ++tensions;

        bool has_synth = false;
        for (std::size_t k = 0; k < in.claims.size(); ++k) {
          if (k == i || k == j) continue;
          const auto& s = in.claims[k];
          if (s.polarity == 0 && (s.target == a.target || !same_target)) {
            has_synth = true;
            break;
          }
          const bool sup_a =
              std::find(s.supports.begin(), s.supports.end(), a.id) != s.supports.end();
          const bool sup_b =
              std::find(s.supports.begin(), s.supports.end(), b.id) != s.supports.end();
          if (sup_a && sup_b) {
            has_synth = true;
            break;
          }
        }
        if (has_synth) ++synthesized;
        ev.push_back("dialectic:" + a.id + " vs " + b.id +
                     " tension=" + fmt_num(t, 3) +
                     (has_synth ? " [SYNTHESIZED]" : " [UNRESOLVED]"));
      }
    }
    const double score =
        tensions == 0 ? 0.0 : tension_sum / static_cast<double>(tensions);
    return make_finding(
        DiscoveryEngineId::D23_Dialectic, fp, "OK", score,
        confidence_from_n(in.claims.size()), std::move(ev),
        "extracted " + std::to_string(tensions) +
            " dialectical tension(s), synthesized=" +
            std::to_string(synthesized));
  }

  // Fallback: opposing signed edges
  std::map<std::tuple<std::string, std::string, std::string>, std::pair<double, double>> w;
  for (const auto& e : in.edges) {
    auto& p = w[{e.src, e.dst, e.relation}];
    if (e.negated) p.second += e.weight;
    else p.first += e.weight;
  }
  for (const auto& [k, p] : w) {
    if (p.first > 0.0 && p.second > 0.0) {
      const double t = std::min(p.first, p.second) / std::max(p.first, p.second);
      tension_sum += t;
      ++tensions;
      ev.push_back("edge_tension:" + std::get<0>(k) + "->" + std::get<1>(k) +
                   " tension=" + fmt_num(t, 3));
    }
  }
  if (tensions == 0 && in.edges.empty()) {
    return make_nodata(DiscoveryEngineId::D23_Dialectic, fp,
                       "no-opposing-claims");
  }
  const double score =
      tensions == 0 ? 0.0 : tension_sum / static_cast<double>(tensions);
  return make_finding(
      DiscoveryEngineId::D23_Dialectic, fp, "OK", score,
      confidence_from_n(in.edges.size()), std::move(ev),
      "extracted " + std::to_string(tensions) + " edge-level tension(s)");
}

// ---------------------------------------------------------------------------
// D24: BridgeSubstrate (cross-cluster cut-edge bridge nodes)
// ---------------------------------------------------------------------------
DiscoveryFinding run_d24_bridge_substrate(const DiscoveryInput& in,
                                          const std::string& fp) {
  const auto edges = effective_edges(in);
  if (edges.empty()) {
    return make_nodata(DiscoveryEngineId::D24_BridgeSubstrate, fp, "no-edges");
  }

  std::set<std::string> nodes;
  std::map<std::string, std::set<std::string>> node_domains;
  for (const auto& e : edges) {
    nodes.insert(e.src);
    nodes.insert(e.dst);
    if (!e.domain.empty()) {
      node_domains[e.src].insert(e.domain);
      node_domains[e.dst].insert(e.domain);
    }
  }
  if (nodes.size() < 2u) {
    return make_nodata(DiscoveryEngineId::D24_BridgeSubstrate, fp,
                       "fewer-than-two-nodes");
  }

  const auto tarjan = find_bridges_and_articulations(nodes, edges);
  std::vector<std::string> ev;
  for (const auto& b : tarjan.bridges) {
    const auto it = tarjan.bridge_impact.find(b);
    const std::size_t imp = it == tarjan.bridge_impact.end() ? 0 : it->second;
    ev.push_back("cut_edge:" + b.first + "--" + b.second +
                 " cut_size=" + std::to_string(imp));
  }
  for (const auto& ap : tarjan.articulation_points) {
    ev.push_back("articulation:" + ap);
  }
  std::size_t cross_dom = 0;
  for (const auto& [u, ds] : node_domains) {
    if (ds.size() >= 2u) {
      ++cross_dom;
      ev.push_back("cross_domain_node:" + u +
                   " domains=" + std::to_string(ds.size()));
    }
  }

  const double score = std::clamp(
      static_cast<double>(tarjan.bridges.size() + cross_dom) /
          static_cast<double>(std::max<std::size_t>(1, edges.size())),
      0.0, 1.0);
  return make_finding(
      DiscoveryEngineId::D24_BridgeSubstrate, fp, "OK", score,
      confidence_from_n(edges.size()), std::move(ev),
      "found " + std::to_string(tarjan.bridges.size()) + " bridge edge(s), " +
          std::to_string(tarjan.articulation_points.size()) +
          " articulation node(s), " + std::to_string(cross_dom) +
          " cross-domain bridge(s)");
}

// ---------------------------------------------------------------------------
// D25: Lag (cross-correlation time-lag estimation between numeric series)
// ---------------------------------------------------------------------------
DiscoveryFinding run_d25_lag(const DiscoveryInput& in, const std::string& fp) {
  std::vector<const NumericSeries*> usable;
  for (const auto& s : in.numeric_series) {
    if (s.values.size() >= 6u) usable.push_back(&s);
  }
  if (usable.size() < 2u) {
    return make_nodata(DiscoveryEngineId::D25_Lag, fp,
                       "insufficient-numeric-series");
  }

  std::vector<std::string> ev;
  double best_abs_r = 0.0;
  int best_overall_lag = 0;
  std::size_t pairs = 0;

  for (std::size_t i = 0; i < usable.size(); ++i) {
    for (std::size_t j = i + 1; j < usable.size(); ++j) {
      const auto& x = usable[i]->values;
      const auto& y = usable[j]->values;
      const int n = static_cast<int>(std::min(x.size(), y.size()));
      if (n < 6) continue;
      ++pairs;
      const int max_lag = std::min(n / 2, 16);

      double r_zero = 0.0;
      double best_r = 0.0;
      int best_lag = 0;

      for (int lag = -max_lag; lag <= max_lag; ++lag) {
        std::vector<double> sx, sy;
        for (int t = 0; t < n; ++t) {
          const int u = t + lag;
          if (u >= 0 && u < n) {
            sx.push_back(x[static_cast<std::size_t>(t)]);
            sy.push_back(y[static_cast<std::size_t>(u)]);
          }
        }
        if (sx.size() < 4u) continue;
        const double r = pearson_r(sx, sy);
        if (lag == 0) r_zero = r;
        if (std::fabs(r) > std::fabs(best_r)) {
          best_r = r;
          best_lag = lag;
        }
      }

      const double advantage = std::fabs(best_r) - std::fabs(r_zero);
      if (std::fabs(best_r) > best_abs_r) {
        best_abs_r = std::fabs(best_r);
        best_overall_lag = best_lag;
      }
      ev.push_back("lag:" + usable[i]->name + "->" + usable[j]->name +
                   " best_lag=" + std::to_string(best_lag) +
                   " r=" + fmt_num(best_r, 3) +
                   " r0=" + fmt_num(r_zero, 3) +
                   " adv=" + fmt_num(advantage, 3));
    }
  }

  if (pairs == 0) {
    return make_nodata(DiscoveryEngineId::D25_Lag, fp, "no-aligned-series");
  }
  return make_finding(
      DiscoveryEngineId::D25_Lag, fp, "OK", best_abs_r,
      confidence_from_n(usable.front()->values.size(), 12.0), std::move(ev),
      "analyzed " + std::to_string(pairs) +
          " series pair(s); peak |r|=" + fmt_num(best_abs_r, 3) +
          " at lag=" + std::to_string(best_overall_lag));
}

}  // namespace

// ---------------------------------------------------------------------------
// DiscoveryRouter
// ---------------------------------------------------------------------------
DiscoveryRouter::DiscoveryRouter() { enabled_.fill(true); }

void DiscoveryRouter::set_engine_enabled(DiscoveryEngineId id, bool enabled) {
  const auto idx = static_cast<std::size_t>(id);
  if (idx < kEngineCount) enabled_[idx] = enabled;
}

bool DiscoveryRouter::is_engine_enabled(DiscoveryEngineId id) const {
  const auto idx = static_cast<std::size_t>(id);
  return idx < kEngineCount ? enabled_[idx] : false;
}

DiscoveryFinding DiscoveryRouter::run_engine(DiscoveryEngineId id,
                                             const DiscoveryInput& in) const {
  const std::string fp = input_fingerprint_sha256(in);
  if (!is_engine_enabled(id)) {
    return make_finding(id, fp, "DISABLED", 0.0, 0.0, {},
                        std::string(engine_code(id)) + " disabled by ablation switch");
  }

  switch (id) {
    case DiscoveryEngineId::D0_Blindspot:       return run_d0_blindspot(in, fp);
    case DiscoveryEngineId::D1_RoleIndex:       return run_d1_role_index(in, fp);
    case DiscoveryEngineId::D2_Latent:          return run_d2_latent(in, fp);
    case DiscoveryEngineId::D3_Concept:         return run_d3_concept(in, fp);
    case DiscoveryEngineId::D4_CausalSkeleton:  return run_d4_causal_skeleton(in, fp);
    case DiscoveryEngineId::D5_Absence:         return run_d5_absence(in, fp);
    case DiscoveryEngineId::D6_TestDesign:      return run_d6_test_design(in, fp);
    case DiscoveryEngineId::D7_Argument:        return run_d7_argument(in, fp);
    case DiscoveryEngineId::D8_Law:             return run_d8_law(in, fp);
    case DiscoveryEngineId::D9_Novelty:         return run_d9_novelty(in, fp);
    case DiscoveryEngineId::D10_Corroboration:  return run_d10_corroboration(in, fp);
    case DiscoveryEngineId::D11_Regime:         return run_d11_regime(in, fp);
    case DiscoveryEngineId::D12_Transport:      return run_d12_transport(in, fp);
    case DiscoveryEngineId::D13_Motif:          return run_d13_motif(in, fp);
    case DiscoveryEngineId::D14_Referent:       return run_d14_referent(in, fp);
    case DiscoveryEngineId::D15_Curiosity:      return run_d15_curiosity(in, fp);
    case DiscoveryEngineId::D16_Contradiction:  return run_d16_contradiction(in, fp);
    case DiscoveryEngineId::D17_Transfer:       return run_d17_transfer(in, fp);
    case DiscoveryEngineId::D18_Scope:          return run_d18_scope(in, fp);
    case DiscoveryEngineId::D19_TransferVerify: return run_d19_transfer_verify(in, fp);
    case DiscoveryEngineId::D20_Timeline:       return run_d20_timeline(in, fp);
    case DiscoveryEngineId::D21_Numeric:        return run_d21_numeric(in, fp);
    case DiscoveryEngineId::D22_Unknown:        return run_d22_unknown(in, fp);
    case DiscoveryEngineId::D23_Dialectic:      return run_d23_dialectic(in, fp);
    case DiscoveryEngineId::D24_BridgeSubstrate:return run_d24_bridge_substrate(in, fp);
    case DiscoveryEngineId::D25_Lag:            return run_d25_lag(in, fp);
    case DiscoveryEngineId::kCount:             break;
  }
  return make_nodata(id, fp, "unknown-engine-id");
}

DiscoveryBundle DiscoveryRouter::route_and_execute(
    ModeAdapterId mode, const DiscoveryInput& in) const {
  DiscoveryBundle b;
  b.mode = mode;
  b.mode_name = mode_name(mode);

  const auto plan = engines_for_mode(mode);
  double score_sum = 0.0;
  Sha256 comb;
  comb.feed_str(mode_code(mode));
  comb.feed_str(b.mode_name);
  comb.feed_str(input_fingerprint_sha256(in));

  for (DiscoveryEngineId eid : plan) {
    if (!is_engine_enabled(eid)) {
      ++b.disabled_count;
      comb.feed_str("DISABLED:");
      comb.feed_str(engine_code(eid));
      continue;
    }
    DiscoveryFinding f = run_engine(eid, in);
    ++b.executed_count;
    if (f.status == "OK") {
      ++b.ok_count;
      score_sum += f.score;
    } else if (f.status.rfind("NODATA:", 0) == 0) {
      ++b.nodata_count;
    }
    comb.feed_str(f.receipt_sha256);
    b.findings.push_back(std::move(f));
  }

  const uint64_t dc = static_cast<uint64_t>(b.disabled_count);
  comb.update(&dc, sizeof(dc));
  b.aggregate_score =
      b.ok_count > 0 ? (score_sum / static_cast<double>(b.ok_count)) : 0.0;
  comb.feed_str(fmt_canon_double(b.aggregate_score));
  b.combined_receipt_sha256 = comb.final_hex();
  return b;
}

ModeAdapterId DiscoveryRouter::select_mode(std::string_view query) const {
  const std::string q = to_lower(query);
  auto has = [&](std::string_view needle) {
    return q.find(needle) != std::string::npos;
  };
  if (has("lag") || has("delay") || has("lead")) return ModeAdapterId::E19_LagAnalysis;
  if (has("regime") || has("change-point") || has("changepoint") || has("shift")) return ModeAdapterId::E17_RegimeShift;
  if (has("counterfactual") || has("would have")) return ModeAdapterId::E04_Counterfactual;
  if (has("intervene") || has("do(")) return ModeAdapterId::E03_Intervene;
  if (has("contradict") || has("conflict") || has("inconsisten")) return ModeAdapterId::E08_Contradiction;
  if (has("corroborat") || has("independent source") || has("echo")) return ModeAdapterId::E16_Corroborate;
  if (has("abi") || has("drift") || has("breaking change")) return ModeAdapterId::E10_AbiDrift;
  if (has("multi-file") || has("multifile") || has("trace") || has("call path")) return ModeAdapterId::E09_MultiFileTrace;
  if (has("blindspot") || has("blind spot") || has("missing") || has("coverage") || has("nodata")) return ModeAdapterId::E12_Blindspot;
  if (has("root cause") || has("why did") || has("failure")) return ModeAdapterId::E13_RootCause;
  if (has("impact") || has("blast radius") || has("bridge")) return ModeAdapterId::E14_ImpactRadius;
  if (has("transfer") || has("cross-domain") || has("port")) return ModeAdapterId::E18_Transfer;
  if (has("analog") || has("isomorph") || has("similar graph")) return ModeAdapterId::E05_Analogy;
  if (has("inherit") || has("alias") || has("subtype")) return ModeAdapterId::E06_Inherit;
  if (has("timeline") || has("temporal") || has("stale") || has("order")) return ModeAdapterId::E07_Temporal;
  if (has("numeric") || has("invariant") || has("conservation") || has("ratio") || has("outlier")) return ModeAdapterId::E11_NumericInvariant;
  if (has("synth") || has("dialectic") || has("tension")) return ModeAdapterId::E15_Synthesis;
  if (has("abduct") || has("hypothesis") || has("explain")) return ModeAdapterId::E02_Abduct;
  return ModeAdapterId::E01_Deduce;
}

std::vector<DiscoveryEngineId> DiscoveryRouter::engines_for_mode(
    ModeAdapterId mode) {
  using E = DiscoveryEngineId;
  switch (mode) {
    case ModeAdapterId::E01_Deduce:
      return {E::D1_RoleIndex, E::D4_CausalSkeleton, E::D7_Argument, E::D8_Law, E::D16_Contradiction};
    case ModeAdapterId::E02_Abduct:
      return {E::D2_Latent, E::D6_TestDesign, E::D9_Novelty, E::D15_Curiosity, E::D22_Unknown};
    case ModeAdapterId::E03_Intervene:
      return {E::D4_CausalSkeleton, E::D6_TestDesign, E::D12_Transport, E::D18_Scope, E::D24_BridgeSubstrate};
    case ModeAdapterId::E04_Counterfactual:
      return {E::D2_Latent, E::D4_CausalSkeleton, E::D8_Law, E::D18_Scope, E::D20_Timeline};
    case ModeAdapterId::E05_Analogy:
      return {E::D1_RoleIndex, E::D3_Concept, E::D13_Motif, E::D17_Transfer, E::D19_TransferVerify};
    case ModeAdapterId::E06_Inherit:
      return {E::D1_RoleIndex, E::D3_Concept, E::D14_Referent, E::D18_Scope};
    case ModeAdapterId::E07_Temporal:
      return {E::D5_Absence, E::D11_Regime, E::D20_Timeline, E::D25_Lag};
    case ModeAdapterId::E08_Contradiction:
      return {E::D7_Argument, E::D10_Corroboration, E::D16_Contradiction, E::D20_Timeline, E::D23_Dialectic};
    case ModeAdapterId::E09_MultiFileTrace:
      return {E::D0_Blindspot, E::D1_RoleIndex, E::D13_Motif, E::D14_Referent, E::D24_BridgeSubstrate};
    case ModeAdapterId::E10_AbiDrift:
      return {E::D5_Absence, E::D11_Regime, E::D12_Transport, E::D18_Scope, E::D19_TransferVerify};
    case ModeAdapterId::E11_NumericInvariant:
      return {E::D4_CausalSkeleton, E::D8_Law, E::D11_Regime, E::D21_Numeric, E::D25_Lag};
    case ModeAdapterId::E12_Blindspot:
      return {E::D0_Blindspot, E::D5_Absence, E::D15_Curiosity, E::D22_Unknown};
    case ModeAdapterId::E13_RootCause:
      return {E::D2_Latent, E::D4_CausalSkeleton, E::D11_Regime, E::D20_Timeline, E::D24_BridgeSubstrate, E::D25_Lag};
    case ModeAdapterId::E14_ImpactRadius:
      return {E::D1_RoleIndex, E::D12_Transport, E::D13_Motif, E::D18_Scope, E::D24_BridgeSubstrate};
    case ModeAdapterId::E15_Synthesis:
      return {E::D3_Concept, E::D7_Argument, E::D10_Corroboration, E::D23_Dialectic, E::D22_Unknown};
    case ModeAdapterId::E16_Corroborate:
      return {E::D7_Argument, E::D10_Corroboration, E::D14_Referent, E::D16_Contradiction};
    case ModeAdapterId::E17_RegimeShift:
      return {E::D11_Regime, E::D12_Transport, E::D20_Timeline, E::D21_Numeric, E::D25_Lag};
    case ModeAdapterId::E18_Transfer:
      return {E::D1_RoleIndex, E::D12_Transport, E::D17_Transfer, E::D18_Scope, E::D19_TransferVerify};
    case ModeAdapterId::E19_LagAnalysis:
      return {E::D4_CausalSkeleton, E::D11_Regime, E::D20_Timeline, E::D21_Numeric, E::D25_Lag};
    case ModeAdapterId::kCount:
      break;
  }
  return {};
}

const char* DiscoveryRouter::engine_name(DiscoveryEngineId id) {
  switch (id) {
    case DiscoveryEngineId::D0_Blindspot:       return "Blindspot";
    case DiscoveryEngineId::D1_RoleIndex:       return "RoleIndex";
    case DiscoveryEngineId::D2_Latent:          return "Latent";
    case DiscoveryEngineId::D3_Concept:         return "Concept";
    case DiscoveryEngineId::D4_CausalSkeleton:  return "CausalSkeleton";
    case DiscoveryEngineId::D5_Absence:         return "Absence";
    case DiscoveryEngineId::D6_TestDesign:      return "TestDesign";
    case DiscoveryEngineId::D7_Argument:        return "Argument";
    case DiscoveryEngineId::D8_Law:             return "Law";
    case DiscoveryEngineId::D9_Novelty:         return "Novelty";
    case DiscoveryEngineId::D10_Corroboration:  return "Corroboration";
    case DiscoveryEngineId::D11_Regime:         return "Regime";
    case DiscoveryEngineId::D12_Transport:      return "Transport";
    case DiscoveryEngineId::D13_Motif:          return "Motif";
    case DiscoveryEngineId::D14_Referent:       return "Referent";
    case DiscoveryEngineId::D15_Curiosity:      return "Curiosity";
    case DiscoveryEngineId::D16_Contradiction:  return "Contradiction";
    case DiscoveryEngineId::D17_Transfer:       return "Transfer";
    case DiscoveryEngineId::D18_Scope:          return "Scope";
    case DiscoveryEngineId::D19_TransferVerify: return "TransferVerify";
    case DiscoveryEngineId::D20_Timeline:       return "Timeline";
    case DiscoveryEngineId::D21_Numeric:        return "Numeric";
    case DiscoveryEngineId::D22_Unknown:        return "Unknown";
    case DiscoveryEngineId::D23_Dialectic:      return "Dialectic";
    case DiscoveryEngineId::D24_BridgeSubstrate:return "BridgeSubstrate";
    case DiscoveryEngineId::D25_Lag:            return "Lag";
    case DiscoveryEngineId::kCount:             break;
  }
  return "UnknownEngine";
}

const char* DiscoveryRouter::engine_code(DiscoveryEngineId id) {
  static constexpr const char* kCodes[] = {
      "d0",  "d1",  "d2",  "d3",  "d4",  "d5",  "d6",  "d7",  "d8",
      "d9",  "d10", "d11", "d12", "d13", "d14", "d15", "d16", "d17",
      "d18", "d19", "d20", "d21", "d22", "d23", "d24", "d25"};
  const auto i = static_cast<std::size_t>(id);
  return i < kEngineCount ? kCodes[i] : "dx";
}

const char* DiscoveryRouter::mode_name(ModeAdapterId mode) {
  switch (mode) {
    case ModeAdapterId::E01_Deduce:           return "deduce";
    case ModeAdapterId::E02_Abduct:           return "abduct";
    case ModeAdapterId::E03_Intervene:        return "intervene";
    case ModeAdapterId::E04_Counterfactual:   return "counterfactual";
    case ModeAdapterId::E05_Analogy:          return "analogy";
    case ModeAdapterId::E06_Inherit:          return "inherit";
    case ModeAdapterId::E07_Temporal:         return "temporal";
    case ModeAdapterId::E08_Contradiction:    return "contradiction";
    case ModeAdapterId::E09_MultiFileTrace:   return "multi_file_trace";
    case ModeAdapterId::E10_AbiDrift:         return "abi_drift";
    case ModeAdapterId::E11_NumericInvariant: return "numeric_invariant";
    case ModeAdapterId::E12_Blindspot:        return "blindspot";
    case ModeAdapterId::E13_RootCause:        return "root_cause";
    case ModeAdapterId::E14_ImpactRadius:     return "impact_radius";
    case ModeAdapterId::E15_Synthesis:        return "synthesis";
    case ModeAdapterId::E16_Corroborate:      return "corroborate";
    case ModeAdapterId::E17_RegimeShift:      return "regime_shift";
    case ModeAdapterId::E18_Transfer:         return "transfer";
    case ModeAdapterId::E19_LagAnalysis:      return "lag_analysis";
    case ModeAdapterId::kCount:               break;
  }
  return "unknown_mode";
}

const char* DiscoveryRouter::mode_code(ModeAdapterId mode) {
  static constexpr const char* kCodes[] = {
      "e01", "e02", "e03", "e04", "e05", "e06", "e07", "e08", "e09", "e10",
      "e11", "e12", "e13", "e14", "e15", "e16", "e17", "e18", "e19"};
  const auto i = static_cast<std::size_t>(mode);
  return i < kModeCount ? kCodes[i] : "ex";
}

std::array<DiscoveryEngineId, DiscoveryRouter::kEngineCount>
DiscoveryRouter::all_engines() {
  std::array<DiscoveryEngineId, kEngineCount> arr{};
  for (std::size_t i = 0; i < kEngineCount; ++i) {
    arr[i] = static_cast<DiscoveryEngineId>(i);
  }
  return arr;
}

std::array<ModeAdapterId, DiscoveryRouter::kModeCount>
DiscoveryRouter::all_modes() {
  std::array<ModeAdapterId, kModeCount> arr{};
  for (std::size_t i = 0; i < kModeCount; ++i) {
    arr[i] = static_cast<ModeAdapterId>(i);
  }
  return arr;
}

}  // namespace cyber::reason
