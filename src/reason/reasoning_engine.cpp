#include "cyber/reason/reasoning_engine.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <limits>
#include <map>
#include <optional>
#include <queue>
#include <set>
#include <sstream>
#include <unordered_map>
#include <unordered_set>

namespace cyber::reason {
namespace {

constexpr int32_t kPpmOne = 1000000;
constexpr double kEps = 1e-12;

// ---------------------------------------------------------------------------
// Self-contained SHA-256 (FIPS 180-4) and FNV-1a 64-bit
// ---------------------------------------------------------------------------

uint32_t rotr32(uint32_t x, uint32_t n) {
  return (x >> n) | (x << (32u - n));
}

std::string sha256_hex_raw(const void* data, size_t len) {
  static constexpr uint32_t kK[64] = {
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
      0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u};

  uint32_t h[8] = {0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
                   0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u};

  const auto* src = static_cast<const uint8_t*>(data);
  std::vector<uint8_t> msg(src, src + len);
  msg.push_back(0x80u);
  while ((msg.size() % 64u) != 56u) msg.push_back(0x00u);
  const uint64_t bit_len = static_cast<uint64_t>(len) * 8u;
  for (int i = 7; i >= 0; --i) {
    msg.push_back(static_cast<uint8_t>((bit_len >> (i * 8)) & 0xffu));
  }

  for (size_t offset = 0; offset < msg.size(); offset += 64u) {
    uint32_t w[64] = {};
    for (size_t i = 0; i < 16u; ++i) {
      w[i] = (static_cast<uint32_t>(msg[offset + i * 4u]) << 24u) |
             (static_cast<uint32_t>(msg[offset + i * 4u + 1u]) << 16u) |
             (static_cast<uint32_t>(msg[offset + i * 4u + 2u]) << 8u) |
             static_cast<uint32_t>(msg[offset + i * 4u + 3u]);
    }
    for (size_t i = 16u; i < 64u; ++i) {
      const uint32_t s0 = rotr32(w[i - 15u], 7u) ^ rotr32(w[i - 15u], 18u) ^
                          (w[i - 15u] >> 3u);
      const uint32_t s1 = rotr32(w[i - 2u], 17u) ^ rotr32(w[i - 2u], 19u) ^
                          (w[i - 2u] >> 10u);
      w[i] = w[i - 16u] + s0 + w[i - 7u] + s1;
    }
    uint32_t a = h[0], b = h[1], c = h[2], d = h[3];
    uint32_t e = h[4], f = h[5], g = h[6], hh = h[7];
    for (size_t i = 0; i < 64u; ++i) {
      const uint32_t s1 = rotr32(e, 6u) ^ rotr32(e, 11u) ^ rotr32(e, 25u);
      const uint32_t ch = (e & f) ^ ((~e) & g);
      const uint32_t temp1 = hh + s1 + ch + kK[i] + w[i];
      const uint32_t s0 = rotr32(a, 2u) ^ rotr32(a, 13u) ^ rotr32(a, 22u);
      const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
      const uint32_t temp2 = s0 + maj;
      hh = g;
      g = f;
      f = e;
      e = d + temp1;
      d = c;
      c = b;
      b = a;
      a = temp1 + temp2;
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

  static constexpr char kHex[] = "0123456789abcdef";
  std::string out(64u, '0');
  for (size_t i = 0; i < 8u; ++i) {
    for (int j = 7; j >= 0; --j) {
      out[i * 8u + static_cast<size_t>(7 - j)] = kHex[(h[i] >> (j * 4)) & 0xfu];
    }
  }
  return out;
}

uint64_t fnv1a_64(std::string_view s) {
  uint64_t h = 14695981039346656037ull;
  for (unsigned char c : s) {
    h ^= static_cast<uint64_t>(c);
    h *= 1099511628211ull;
  }
  return h;
}

// ---------------------------------------------------------------------------
// Utility helpers
// ---------------------------------------------------------------------------

int32_t clamp_ppm(int64_t v) {
  if (v < 0) return 0;
  if (v > kPpmOne) return kPpmOne;
  return static_cast<int32_t>(v);
}

int32_t mul_ppm(int32_t a, int32_t b) {
  return clamp_ppm((static_cast<int64_t>(a) * static_cast<int64_t>(b)) /
                   kPpmOne);
}

std::string trim(std::string_view sv) {
  size_t b = 0;
  size_t e = sv.size();
  while (b < e && std::isspace(static_cast<unsigned char>(sv[b]))) ++b;
  while (e > b && std::isspace(static_cast<unsigned char>(sv[e - 1]))) --e;
  return std::string(sv.substr(b, e - b));
}

std::string to_lower(std::string_view sv) {
  std::string out(sv);
  for (char& c : out) {
    c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  }
  return out;
}

std::string escape_field(std::string_view s) {
  std::string out;
  out.reserve(s.size());
  for (char c : s) {
    if (c == '\\') {
      out += "\\\\";
    } else if (c == '\t') {
      out += "\\t";
    } else if (c == '\n') {
      out += "\\n";
    } else if (c == '\r') {
      out += "\\r";
    } else {
      out.push_back(c);
    }
  }
  return out;
}

std::string unescape_field(std::string_view s) {
  std::string out;
  out.reserve(s.size());
  for (size_t i = 0; i < s.size(); ++i) {
    if (s[i] == '\\' && i + 1 < s.size()) {
      const char n = s[++i];
      if (n == 't') out.push_back('\t');
      else if (n == 'n') out.push_back('\n');
      else if (n == 'r') out.push_back('\r');
      else out.push_back(n);
    } else {
      out.push_back(s[i]);
    }
  }
  return out;
}

std::vector<std::string> split_tabs(std::string_view line) {
  std::vector<std::string> out;
  size_t start = 0;
  for (size_t i = 0; i <= line.size(); ++i) {
    if (i == line.size() || line[i] == '\t') {
      out.emplace_back(line.substr(start, i - start));
      start = i + 1;
    }
  }
  return out;
}

bool parse_i64_strict(std::string_view s, int64_t* out) {
  if (s.empty() || out == nullptr) return false;
  size_t i = 0;
  bool neg = false;
  if (s[0] == '-') {
    neg = true;
    i = 1;
    if (s.size() == 1) return false;
  }
  uint64_t v = 0;
  for (; i < s.size(); ++i) {
    const unsigned char c = static_cast<unsigned char>(s[i]);
    if (c < '0' || c > '9') return false;
    const uint64_t d = static_cast<uint64_t>(c - '0');
    if (v > (static_cast<uint64_t>(std::numeric_limits<int64_t>::max()) - d) / 10u) {
      return false;
    }
    v = v * 10u + d;
  }
  *out = neg ? -static_cast<int64_t>(v) : static_cast<int64_t>(v);
  return true;
}

bool parse_double_strict(std::string_view s, double* out) {
  if (s.empty() || out == nullptr) return false;
  std::string tmp(s);
  char* endp = nullptr;
  const double v = std::strtod(tmp.c_str(), &endp);
  if (endp == nullptr || *endp != '\0' || !std::isfinite(v)) return false;
  *out = v;
  return true;
}

std::string fmt_double(double v) {
  char buf[64];
  std::snprintf(buf, sizeof(buf), "%.6g", v);
  return std::string(buf);
}

std::string fmt_double_exact(double v) {
  char buf[64];
  std::snprintf(buf, sizeof(buf), "%.17g", v);
  return std::string(buf);
}

std::string fmt_citation(const std::vector<ChainStep>& chain) {
  std::vector<std::string> seen;
  std::string out;
  for (const ChainStep& st : chain) {
    if (st.source.empty()) continue;
    std::string c = st.source;
    if (st.line > 0) c += ":L" + std::to_string(st.line);
    if (std::find(seen.begin(), seen.end(), c) != seen.end()) continue;
    seen.push_back(c);
    if (!out.empty()) out += "; ";
    out += c;
  }
  return out;
}

bool edge_canonical_less(const ReasonEdge& a, const ReasonEdge& b) {
  if (a.from != b.from) return a.from < b.from;
  if (a.to != b.to) return a.to < b.to;
  if (a.relation != b.relation) return a.relation < b.relation;
  if (a.t_valid_start != b.t_valid_start) return a.t_valid_start < b.t_valid_start;
  if (a.t_valid_end != b.t_valid_end) return a.t_valid_end < b.t_valid_end;
  if (a.t_open != b.t_open) return a.t_open < b.t_open;
  if (a.defeasible != b.defeasible) return a.defeasible < b.defeasible;
  if (a.overridden != b.overridden) return a.overridden < b.overridden;
  if (a.polarity != b.polarity) return a.polarity < b.polarity;
  if (a.confidence_ppm != b.confidence_ppm) return a.confidence_ppm < b.confidence_ppm;
  if (a.source != b.source) return a.source < b.source;
  return a.line < b.line;
}

bool is_taxonomic_rel(std::string_view rel) {
  return rel == "is_a" || rel == "subclass_of" || rel == "instance_of" ||
         rel == "extends" || rel == "inherits_from";
}

bool is_override_rel(std::string_view rel) {
  return rel == "overrides" || rel == "exception" ||
         rel == "unless_exception" || rel == "exception_to_rule" ||
         rel == "supersedes" || rel == "replaces" || rel == "blocks" ||
         rel == "deprecates" || rel == "cannot" || rel == "forbids" ||
         rel == "lacks" || rel == "denies";
}

bool is_causal_rel(std::string_view rel) {
  return rel == "causes" || rel == "triggers" || rel == "leads_to" ||
         rel == "results_in" || rel == "enables" || rel == "produces" ||
         rel == "affects" || rel == "influences" || rel == "drives" ||
         rel == "prevents" || rel == "inhibits" || rel == "mitigates" ||
         rel == "breaks";
}

bool is_abduct_rel(std::string_view rel) {
  if (is_causal_rel(rel)) return true;
  return rel == "depends_on" || rel == "requires" || rel == "routes_to" ||
         rel == "forwards_to" || rel == "delegates_to" || rel == "sends_to" ||
         rel == "calls" || rel == "includes" || rel == "owns" ||
         rel == "owned_by" || rel == "audited_by" || rel == "approved_by" ||
         rel == "maintained_by" || rel == "managed_by" || rel == "assigned_to" ||
         rel == "reports_to" || rel == "overrides" || rel == "supersedes" ||
         rel == "replaces" || rel == "blocks";
}

bool is_default_prop_rel(std::string_view rel) {
  return rel == "has_property" || rel == "normally" || rel == "typically" ||
         rel == "usually" || rel == "can" || rel == "supports" ||
         rel == "allows" || rel == "enables" || rel == "default";
}

bool rel_matches_target(std::string_view edge_rel, std::string_view wanted_rel) {
  if (wanted_rel.empty()) return true;
  if (edge_rel == wanted_rel) return true;
  // Mild canonical equivalences within causal family.
  if (wanted_rel == "causes" &&
      (edge_rel == "triggers" || edge_rel == "leads_to" ||
       edge_rel == "results_in")) {
    return true;
  }
  if (wanted_rel == "routes_to" &&
      (edge_rel == "forwards_to" || edge_rel == "redirects_to" ||
       edge_rel == "sends_to")) {
    return true;
  }
  if (wanted_rel == "overrides" &&
      (edge_rel == "supersedes" || edge_rel == "replaces" ||
       edge_rel == "exception")) {
    return true;
  }
  return false;
}

bool can_traverse_for_target(std::string_view edge_rel,
                             std::string_view wanted_rel) {
  if (wanted_rel.empty()) return true;
  if (rel_matches_target(edge_rel, wanted_rel)) return true;
  // Allow climbing taxonomy before matching wanted property/behavior.
  if (is_taxonomic_rel(edge_rel)) return true;
  return false;
}

ChainStep make_step(const ReasoningGraph& g, const ReasonEdge& e) {
  ChainStep s;
  s.from = e.from;
  s.to = e.to;
  s.from_name = g.node_name(e.from);
  s.to_name = g.node_name(e.to);
  s.relation = e.relation;
  s.confidence_ppm = e.confidence_ppm;
  s.t_valid_start = e.t_valid_start;
  s.t_valid_end = e.t_valid_end;
  s.t_open = e.t_open;
  s.defeasible = e.defeasible;
  s.overridden = e.overridden;
  s.polarity = e.polarity;
  s.source = e.source;
  s.line = e.line;
  return s;
}

// Binary serialization helpers (little-endian).
void put_u8(std::vector<uint8_t>* buf, uint8_t v) { buf->push_back(v); }
void put_i8(std::vector<uint8_t>* buf, int8_t v) {
  buf->push_back(static_cast<uint8_t>(v));
}
void put_u32(std::vector<uint8_t>* buf, uint32_t v) {
  for (int i = 0; i < 4; ++i) {
    buf->push_back(static_cast<uint8_t>((v >> (i * 8)) & 0xffu));
  }
}
void put_i32(std::vector<uint8_t>* buf, int32_t v) {
  put_u32(buf, static_cast<uint32_t>(v));
}
void put_i64(std::vector<uint8_t>* buf, int64_t v) {
  const uint64_t u = static_cast<uint64_t>(v);
  for (int i = 0; i < 8; ++i) {
    buf->push_back(static_cast<uint8_t>((u >> (i * 8)) & 0xffu));
  }
}
void put_double(std::vector<uint8_t>* buf, double v) {
  uint64_t u = 0;
  std::memcpy(&u, &v, sizeof(u));
  put_i64(buf, static_cast<int64_t>(u));
}
void put_str(std::vector<uint8_t>* buf, std::string_view s) {
  put_u32(buf, static_cast<uint32_t>(s.size()));
  buf->insert(buf->end(), s.begin(), s.end());
}

struct BinReader {
  const uint8_t* data = nullptr;
  size_t size = 0;
  size_t pos = 0;

  bool need(size_t n) const { return pos <= size && n <= size - pos; }
  bool get_u8(uint8_t* out) {
    if (!need(1)) return false;
    *out = data[pos++];
    return true;
  }
  bool get_i8(int8_t* out) {
    uint8_t b = 0;
    if (!get_u8(&b)) return false;
    *out = static_cast<int8_t>(b);
    return true;
  }
  bool get_u32(uint32_t* out) {
    if (!need(4)) return false;
    uint32_t v = 0;
    for (int i = 0; i < 4; ++i) {
      v |= static_cast<uint32_t>(data[pos++]) << (i * 8);
    }
    *out = v;
    return true;
  }
  bool get_i32(int32_t* out) {
    uint32_t u = 0;
    if (!get_u32(&u)) return false;
    *out = static_cast<int32_t>(u);
    return true;
  }
  bool get_i64(int64_t* out) {
    if (!need(8)) return false;
    uint64_t u = 0;
    for (int i = 0; i < 8; ++i) {
      u |= static_cast<uint64_t>(data[pos++]) << (i * 8);
    }
    *out = static_cast<int64_t>(u);
    return true;
  }
  bool get_double(double* out) {
    int64_t u = 0;
    if (!get_i64(&u)) return false;
    const uint64_t raw = static_cast<uint64_t>(u);
    std::memcpy(out, &raw, sizeof(raw));
    return std::isfinite(*out);
  }
  bool get_str(std::string* out) {
    uint32_t len = 0;
    if (!get_u32(&len)) return false;
    if (!need(len)) return false;
    out->assign(reinterpret_cast<const char*>(data + pos), len);
    pos += len;
    return true;
  }
};

// ---------------------------------------------------------------------------
// Linear SCM builder / evaluator for do_intervene & counterfactual_eval
// ---------------------------------------------------------------------------

struct ScmModel {
  size_t n = 0;
  std::vector<double> intercept;
  std::vector<double> u_base;
  std::vector<std::vector<std::pair<int32_t, double>>> parents;
  std::vector<int32_t> topo;
  bool valid_dag = false;
};

ScmModel build_scm(const std::vector<ReasonNode>& nodes,
                   const std::vector<ReasonEdge>& edges,
                   const std::vector<StructuralEq>& equations,
                   int64_t query_time,
                   bool enable_temporal) {
  ScmModel m;
  m.n = nodes.size();
  m.intercept.assign(m.n, 0.0);
  m.u_base.assign(m.n, 0.0);
  m.parents.assign(m.n, {});

  for (size_t i = 0; i < m.n; ++i) {
    m.u_base[i] = nodes[i].has_value ? nodes[i].value : 0.0;
  }

  auto edge_ok_time = [&](const ReasonEdge& e) {
    if (e.retracted || e.overridden) return false;
    if (!enable_temporal || query_time < 0) return true;
    if (!e.t_open) {
      return query_time >= e.t_valid_start && query_time <= e.t_valid_end;
    }
    if (e.t_valid_start > 0 && query_time < e.t_valid_start) return false;
    return true;
  };

  for (size_t i = 0; i < m.n; ++i) {
    if (i < equations.size() && equations[i].defined) {
      m.intercept[i] = equations[i].intercept;
      m.parents[i] = equations[i].terms;
    }
  }

  // For nodes without explicit structural equations, derive linear terms from
  // valid causal edges.
  for (const ReasonEdge& e : edges) {
    if (e.from < 0 || e.to < 0 || static_cast<size_t>(e.from) >= m.n ||
        static_cast<size_t>(e.to) >= m.n || e.from == e.to) {
      continue;
    }
    if (!edge_ok_time(e)) continue;
    if (!is_causal_rel(e.relation) && e.relation != "influences" &&
        e.relation != "drives") {
      continue;
    }
    const size_t dst = static_cast<size_t>(e.to);
    if (dst < equations.size() && equations[dst].defined) continue;
    double sign = static_cast<double>(e.polarity < 0 ? -1 : 1);
    if ((e.relation == "prevents" || e.relation == "inhibits" ||
         e.relation == "mitigates") &&
        e.polarity > 0) {
      sign = -1.0;
    }
    m.parents[dst].push_back({e.from, e.weight * sign});
  }

  // Kahn topological sort.
  std::vector<int32_t> indeg(m.n, 0);
  std::vector<std::vector<int32_t>> children(m.n);
  for (size_t v = 0; v < m.n; ++v) {
    for (const auto& [p, _] : m.parents[v]) {
      if (p < 0 || static_cast<size_t>(p) >= m.n) continue;
      ++indeg[v];
      children[static_cast<size_t>(p)].push_back(static_cast<int32_t>(v));
    }
  }
  std::queue<int32_t> q;
  for (size_t v = 0; v < m.n; ++v) {
    if (indeg[v] == 0) q.push(static_cast<int32_t>(v));
  }
  while (!q.empty()) {
    const int32_t u = q.front();
    q.pop();
    m.topo.push_back(u);
    for (int32_t c : children[static_cast<size_t>(u)]) {
      if (--indeg[static_cast<size_t>(c)] == 0) q.push(c);
    }
  }
  m.valid_dag = (m.topo.size() == m.n);
  return m;
}

std::vector<double> eval_scm(const ScmModel& m,
                             const std::vector<double>& u,
                             int32_t do_node = -1,
                             double do_val = 0.0) {
  std::vector<double> val(m.n, 0.0);
  for (int32_t v : m.topo) {
    const size_t vi = static_cast<size_t>(v);
    if (v == do_node) {
      val[vi] = do_val;
      continue;
    }
    double acc = m.intercept[vi] + u[vi];
    for (const auto& [p, w] : m.parents[vi]) {
      acc += w * val[static_cast<size_t>(p)];
    }
    val[vi] = acc;
  }
  return val;
}

// Compute exact observational E[Y | X = x_val] under independent unit-variance
// exogenous noise on each node: M = (I - W)^{-1}, Sigma = M * M^T.
double eval_observational_conditional(const ScmModel& m, int32_t x,
                                      double x_val, int32_t y) {
  const std::vector<double> mu = eval_scm(m, m.u_base);
  const size_t xi = static_cast<size_t>(x);
  const size_t yi = static_cast<size_t>(y);
  // Compute rows xi and yi of M = (I - W)^{-1} via forward impulse responses.
  std::vector<double> zero_u(m.n, 0.0);
  double var_x = 0.0;
  double cov_yx = 0.0;
  for (size_t k = 0; k < m.n; ++k) {
    zero_u[k] = 1.0;
    const std::vector<double> resp = eval_scm(m, zero_u);
    zero_u[k] = 0.0;
    var_x += resp[xi] * resp[xi];
    cov_yx += resp[yi] * resp[xi];
  }
  if (var_x < kEps) return mu[yi];
  return mu[yi] + (cov_yx / var_x) * (x_val - mu[xi]);
}

bool scm_has_confounder(const ScmModel& m, int32_t x, int32_t y,
                        std::vector<int32_t>* out_confounders) {
  if (out_confounders != nullptr) out_confounders->clear();
  // Find ancestors of x (excluding x).
  std::vector<uint8_t> anc_x(m.n, 0);
  std::vector<int32_t> stk;
  for (const auto& [p, _] : m.parents[static_cast<size_t>(x)]) {
    if (!anc_x[static_cast<size_t>(p)]) {
      anc_x[static_cast<size_t>(p)] = 1;
      stk.push_back(p);
    }
  }
  while (!stk.empty()) {
    const int32_t u = stk.back();
    stk.pop_back();
    for (const auto& [p, _] : m.parents[static_cast<size_t>(u)]) {
      if (!anc_x[static_cast<size_t>(p)]) {
        anc_x[static_cast<size_t>(p)] = 1;
        stk.push_back(p);
      }
    }
  }
  // Find ancestors of y NOT going through x.
  std::vector<uint8_t> anc_y_nox(m.n, 0);
  for (const auto& [p, _] : m.parents[static_cast<size_t>(y)]) {
    if (p == x) continue;
    if (!anc_y_nox[static_cast<size_t>(p)]) {
      anc_y_nox[static_cast<size_t>(p)] = 1;
      stk.push_back(p);
    }
  }
  while (!stk.empty()) {
    const int32_t u = stk.back();
    stk.pop_back();
    for (const auto& [p, _] : m.parents[static_cast<size_t>(u)]) {
      if (p == x) continue;
      if (!anc_y_nox[static_cast<size_t>(p)]) {
        anc_y_nox[static_cast<size_t>(p)] = 1;
        stk.push_back(p);
      }
    }
  }
  bool found = false;
  for (size_t i = 0; i < m.n; ++i) {
    if (anc_x[i] && anc_y_nox[i]) {
      found = true;
      if (out_confounders != nullptr) {
        out_confounders->push_back(static_cast<int32_t>(i));
      }
    }
  }
  return found;
}

// ---------------------------------------------------------------------------
// NL Extraction Helpers
// ---------------------------------------------------------------------------

bool is_noise_acronym(std::string_view s) {
  static const std::unordered_set<std::string_view> kAcronyms = {
      "NOTE", "TODO", "FIXME", "WARN", "INFO", "DEBUG", "ERROR", "HTTP",
      "HTTPS", "JSON", "YAML", "TOML", "SQL", "API", "SLA", "UTC",
      "GMT", "PDF", "CSV", "XML", "HTML", "CSS", "URL", "URI",
      "CPU", "GPU", "RAM", "SSD", "IPC", "RPC", "TCP", "UDP",
      "TLS", "SSL", "DNS", "CLI", "GUI", "SDK", "ABI", "EOF"};
  std::string up;
  up.reserve(s.size());
  for (char c : s) {
    if (std::islower(static_cast<unsigned char>(c))) return false;
    up.push_back(static_cast<char>(std::toupper(static_cast<unsigned char>(c))));
  }
  return kAcronyms.contains(up);
}

std::string clean_nl_entity(std::string_view raw) {
  std::string s = trim(raw);
  // Strip trailing punctuation.
  while (!s.empty() &&
         (s.back() == '.' || s.back() == ',' || s.back() == ';' ||
          s.back() == ':' || s.back() == '!' || s.back() == '?' ||
          s.back() == ')' || s.back() == '"' || s.back() == '\'')) {
    s.pop_back();
  }
  while (!s.empty() && (s.front() == '(' || s.front() == '"' ||
                        s.front() == '\'' || s.front() == '-' ||
                        s.front() == '*')) {
    s.erase(s.begin());
  }
  s = trim(s);
  // Strip leading English articles.
  const std::string low = to_lower(s);
  if (low.rfind("the ", 0) == 0) s = trim(s.substr(4));
  else if (low.rfind("an ", 0) == 0) s = trim(s.substr(3));
  else if (low.rfind("a ", 0) == 0) s = trim(s.substr(2));
  else if (low.rfind("if ", 0) == 0) s = trim(s.substr(3));
  else if (low.rfind("when ", 0) == 0) s = trim(s.substr(5));
  else if (low.rfind("all ", 0) == 0) s = trim(s.substr(4));
  else if (low.rfind("every ", 0) == 0) s = trim(s.substr(6));
  else if (low.rfind("each ", 0) == 0) s = trim(s.substr(5));
  // Strip leading/trailing whitespace collapse.
  std::string norm;
  bool prev_space = false;
  for (char c : s) {
    if (std::isspace(static_cast<unsigned char>(c))) {
      if (!prev_space && !norm.empty()) norm.push_back(' ');
      prev_space = true;
    } else {
      norm.push_back(c);
      prev_space = false;
    }
  }
  // Remove trailing " at <time>" or " only" noise if present.
  if (norm.empty() || is_noise_acronym(norm)) return "";
  return norm;
}

bool parse_bracket_meta(std::string_view line, std::string* cleaned_line,
                        int64_t* t_start, int64_t* t_end, bool* t_open,
                        int32_t* conf_ppm, std::string* src_override) {
  bool found_temporal = false;
  *cleaned_line = std::string(line);
  size_t pos = 0;
  while ((pos = cleaned_line->find('[', pos)) != std::string::npos) {
    const size_t close = cleaned_line->find(']', pos);
    if (close == std::string::npos) break;
    const std::string inner = trim(cleaned_line->substr(pos + 1, close - pos - 1));
    const std::string low = to_lower(inner);
    bool consumed = false;
    if (low.rfind("t_valid:", 0) == 0 || low.rfind("valid:", 0) == 0) {
      const size_t colon = inner.find(':');
      const std::string span = trim(inner.substr(colon + 1));
      const size_t dots = span.find("..");
      if (dots != std::string::npos) {
        const std::string a = trim(span.substr(0, dots));
        const std::string b = trim(span.substr(dots + 2));
        int64_t s_val = 0;
        if (parse_i64_strict(a, &s_val)) {
          *t_start = s_val;
          if (b.empty() || to_lower(b) == "open" || b == "*" ||
              to_lower(b) == "inf") {
            *t_open = true;
            *t_end = 0;
          } else {
            int64_t e_val = 0;
            if (parse_i64_strict(b, &e_val)) {
              *t_open = false;
              *t_end = e_val;
            }
          }
          found_temporal = true;
          consumed = true;
        }
      }
    } else if (low.rfind("conf:", 0) == 0 || low.rfind("confidence:", 0) == 0) {
      const size_t colon = inner.find(':');
      const std::string val_s = trim(inner.substr(colon + 1));
      double d = 0.0;
      if (parse_double_strict(val_s, &d)) {
        if (d <= 1.0 && d >= 0.0) {
          *conf_ppm = clamp_ppm(static_cast<int64_t>(std::llround(d * kPpmOne)));
        } else {
          *conf_ppm = clamp_ppm(static_cast<int64_t>(std::llround(d)));
        }
        consumed = true;
      }
    } else if (low.rfind("source:", 0) == 0 || low.rfind("src:", 0) == 0) {
      const size_t colon = inner.find(':');
      *src_override = trim(inner.substr(colon + 1));
      consumed = true;
    }
    if (consumed) {
      cleaned_line->erase(pos, close - pos + 1);
    } else {
      pos = close + 1;
    }
  }
  return found_temporal;
}

// ---------------------------------------------------------------------------
// Multi-file C++ Source Parsing Helpers
// ---------------------------------------------------------------------------

bool is_ident_char(char c) {
  return std::isalnum(static_cast<unsigned char>(c)) || c == '_';
}

bool is_cpp_keyword(std::string_view tok) {
  static const std::unordered_set<std::string_view> kKw = {
      "if", "else", "for", "while", "do", "switch", "case", "default",
      "return", "sizeof", "alignof", "decltype", "noexcept", "typeid",
      "static_cast", "reinterpret_cast", "const_cast", "dynamic_cast",
      "static_assert", "assert", "new", "delete", "catch", "try", "throw",
      "struct", "class", "enum", "union", "namespace", "template", "typename",
      "using", "typedef", "constexpr", "const", "volatile", "static", "extern",
      "inline", "virtual", "override", "final", "public", "private",
      "protected", "explicit", "operator", "true", "false", "nullptr",
      "void", "int", "bool", "char", "float", "double", "long", "short",
      "unsigned", "signed", "auto", "int8_t", "int16_t", "int32_t", "int64_t",
      "uint8_t", "uint16_t", "uint32_t", "uint64_t", "size_t", "ptrdiff_t"};
  return kKw.contains(tok);
}

std::string strip_comments_preserve_lines(std::string_view content) {
  std::string out;
  out.reserve(content.size());
  bool in_block = false;
  bool in_str = false;
  char str_ch = '\0';
  for (size_t i = 0; i < content.size(); ++i) {
    const char c = content[i];
    const char n = (i + 1 < content.size()) ? content[i + 1] : '\0';
    if (in_block) {
      if (c == '*' && n == '/') {
        in_block = false;
        ++i;
      } else if (c == '\n') {
        out.push_back('\n');
      } else {
        out.push_back(' ');
      }
      continue;
    }
    if (in_str) {
      out.push_back(c);
      if (c == '\\' && i + 1 < content.size()) {
        out.push_back(content[++i]);
      } else if (c == str_ch) {
        in_str = false;
      }
      continue;
    }
    if (c == '"' || c == '\'') {
      in_str = true;
      str_ch = c;
      out.push_back(c);
    } else if (c == '/' && n == '/') {
      while (i < content.size() && content[i] != '\n') ++i;
      if (i < content.size()) out.push_back('\n');
    } else if (c == '/' && n == '*') {
      in_block = true;
      out.push_back(' ');
      out.push_back(' ');
      ++i;
    } else {
      out.push_back(c);
    }
  }
  return out;
}

bool is_header_path(std::string_view path) {
  return path.ends_with(".h") || path.ends_with(".hpp") ||
         path.ends_with(".hh") || path.ends_with(".hxx");
}

std::string resolve_include_path(
    std::string_view inc,
    const std::vector<SourceFileEntry>& files) {
  for (const auto& f : files) {
    if (f.path == inc) return f.path;
  }
  const std::string suffix = "/" + std::string(inc);
  for (const auto& f : files) {
    if (f.path.size() >= suffix.size() &&
        f.path.compare(f.path.size() - suffix.size(), suffix.size(), suffix) == 0) {
      return f.path;
    }
  }
  return std::string(inc);
}

std::string canonicalize_type(std::string_view raw) {
  std::string t = trim(raw);
  std::string out;
  bool prev_space = false;
  for (char c : t) {
    if (std::isspace(static_cast<unsigned char>(c))) {
      if (!prev_space && !out.empty()) out.push_back(' ');
      prev_space = true;
    } else {
      out.push_back(c);
      prev_space = false;
    }
  }
  return out;
}

std::string normalize_int_type_name(std::string_view raw) {
  std::string t = canonicalize_type(raw);
  if (t.rfind("std::", 0) == 0) {
    const std::string_view rest(t.data() + 5, t.size() - 5);
    if (rest == "int8_t" || rest == "int16_t" || rest == "int32_t" ||
        rest == "int64_t" || rest == "uint8_t" || rest == "uint16_t" ||
        rest == "uint32_t" || rest == "uint64_t" || rest == "size_t" ||
        rest == "ptrdiff_t" || rest == "intptr_t" || rest == "uintptr_t") {
      return std::string(rest);
    }
  }
  if (t == "signed int") return "int";
  if (t == "unsigned int") return "unsigned";
  return t;
}

// Strip trailing ABI/mirror suffix from a struct/class name when present.
std::string canonical_struct_stem(std::string_view name) {
  static constexpr std::string_view kSuffixes[] = {
      "_Mirror", "_mirror", "_ABI", "_abi", "_Abi", "Mirror"};
  for (std::string_view sfx : kSuffixes) {
    if (name.size() > sfx.size() + 2 &&
        name.compare(name.size() - sfx.size(), sfx.size(), sfx) == 0) {
      return std::string(name.substr(0, name.size() - sfx.size()));
    }
  }
  return std::string(name);
}

// Parse a preprocessor directive line "# <kw> <rest>". Returns false if not "#".
bool parse_pp_directive(std::string_view line, std::string* kw_out,
                        std::string* rest_out) {
  if (line.empty() || line[0] != '#') return false;
  size_t p = 1;
  while (p < line.size() && (line[p] == ' ' || line[p] == '\t')) ++p;
  const size_t ks = p;
  while (p < line.size() && is_ident_char(line[p])) ++p;
  if (p == ks) return false;
  *kw_out = std::string(line.substr(ks, p - ks));
  *rest_out = trim(line.substr(p));
  return true;
}

// Evaluate simple constant preprocessor conditions (#if 0, #if false, #if 1,
// #if !0, #if (0), etc.). Returns nullopt for macro/unknown conditions.
std::optional<bool> eval_pp_const_condition(std::string_view raw_expr) {
  std::string expr = trim(raw_expr);
  // Unwrap balanced outer parentheses.
  while (expr.size() >= 2 && expr.front() == '(' && expr.back() == ')') {
    int depth = 0;
    bool balanced_outer = true;
    for (size_t i = 0; i < expr.size(); ++i) {
      if (expr[i] == '(') ++depth;
      else if (expr[i] == ')') {
        --depth;
        if (depth == 0 && i + 1 < expr.size()) {
          balanced_outer = false;
          break;
        }
      }
    }
    if (!balanced_outer || depth != 0) break;
    expr = trim(std::string_view(expr).substr(1, expr.size() - 2));
  }
  if (expr.empty()) return std::nullopt;
  if (expr.front() == '!') {
    const auto inner = eval_pp_const_condition(std::string_view(expr).substr(1));
    if (!inner.has_value()) return std::nullopt;
    return !(*inner);
  }
  if (expr == "false") return false;
  if (expr == "true") return true;
  // Parse simple integer literal (decimal/hex/binary/octal with optional u/l suffixes).
  std::string cleaned;
  for (char c : expr) {
    if (c == '\'') continue;
    cleaned.push_back(c);
  }
  while (!cleaned.empty()) {
    const char last = static_cast<char>(std::tolower(static_cast<unsigned char>(cleaned.back())));
    if (last == 'u' || last == 'l') cleaned.pop_back();
    else break;
  }
  if (cleaned.empty()) return std::nullopt;
  int base = 10;
  size_t pos = 0;
  if (cleaned.size() >= 2 && cleaned[0] == '0' &&
      (cleaned[1] == 'x' || cleaned[1] == 'X')) {
    base = 16;
    pos = 2;
  } else if (cleaned.size() >= 2 && cleaned[0] == '0' &&
             (cleaned[1] == 'b' || cleaned[1] == 'B')) {
    base = 2;
    pos = 2;
  } else if (cleaned.size() >= 2 && cleaned[0] == '0') {
    base = 8;
    pos = 1;
  }
  if (pos >= cleaned.size()) return std::nullopt;
  uint64_t val = 0;
  for (size_t i = pos; i < cleaned.size(); ++i) {
    const char c = cleaned[i];
    int d = -1;
    if (c >= '0' && c <= '9') d = c - '0';
    else if (c >= 'a' && c <= 'f') d = 10 + (c - 'a');
    else if (c >= 'A' && c <= 'F') d = 10 + (c - 'A');
    if (d < 0 || d >= base) return std::nullopt;
    val = val * static_cast<uint64_t>(base) + static_cast<uint64_t>(d);
  }
  return val != 0;
}

struct PreprocFrame {
  bool parent_active = true;
  bool cur_active = true;
  bool any_branch_taken = false;
  bool known = false;
};

// Returns true iff this line is a conditional preprocessor directive handled.
bool handle_pp_conditional(std::string_view kw, std::string_view rest,
                           std::vector<PreprocFrame>* if_stack) {
  auto parent_active = [&]() {
    return if_stack->empty() || if_stack->back().cur_active;
  };
  if (kw == "if") {
    const bool parent = parent_active();
    const auto cond = eval_pp_const_condition(rest);
    if (cond.has_value()) {
      if_stack->push_back({parent, parent && *cond, *cond, true});
    } else {
      if_stack->push_back({parent, parent, false, false});
    }
    return true;
  }
  if (kw == "ifdef" || kw == "ifndef") {
    const bool parent = parent_active();
    if_stack->push_back({parent, parent, false, false});
    return true;
  }
  if (kw == "elif") {
    if (!if_stack->empty()) {
      PreprocFrame& fr = if_stack->back();
      if (!fr.parent_active) {
        fr.cur_active = false;
      } else if (fr.known && fr.any_branch_taken) {
        fr.cur_active = false;
      } else {
        const auto cond = eval_pp_const_condition(rest);
        if (cond.has_value()) {
          fr.cur_active = *cond;
          fr.any_branch_taken = fr.any_branch_taken || *cond;
          fr.known = true;
        } else {
          fr.cur_active = true;
          fr.known = false;
        }
      }
    }
    return true;
  }
  if (kw == "else") {
    if (!if_stack->empty()) {
      PreprocFrame& fr = if_stack->back();
      if (!fr.parent_active) {
        fr.cur_active = false;
      } else if (fr.known) {
        fr.cur_active = !fr.any_branch_taken;
        fr.any_branch_taken = true;
      } else {
        fr.cur_active = true;
      }
    }
    return true;
  }
  if (kw == "endif") {
    if (!if_stack->empty()) if_stack->pop_back();
    return true;
  }
  return false;
}

struct FnMacroDef {
  std::vector<std::string> params;
  std::string body;
};

// Parse "#define MACRO(param1, param2) body". Returns false for object-like macros.
bool parse_fn_macro_define(std::string_view rest, std::string* name_out,
                           FnMacroDef* def_out) {
  size_t p = 0;
  while (p < rest.size() && is_ident_char(rest[p])) ++p;
  if (p == 0 || p >= rest.size() || rest[p] != '(') return false;
  const std::string name(rest.substr(0, p));
  const size_t rp = rest.find(')', p + 1);
  if (rp == std::string_view::npos) return false;
  const std::string params_raw = trim(rest.substr(p + 1, rp - (p + 1)));
  FnMacroDef def;
  if (!params_raw.empty()) {
    size_t start = 0;
    while (start <= params_raw.size()) {
      const size_t comma = params_raw.find(',', start);
      const std::string ptok =
          trim(std::string_view(params_raw).substr(
              start, comma == std::string::npos ? std::string::npos : comma - start));
      if (ptok == "...") return false;  // Skip variadic macros cleanly.
      if (ptok.empty()) return false;
      for (char c : ptok) {
        if (!is_ident_char(c)) return false;
      }
      def.params.push_back(ptok);
      if (comma == std::string::npos) break;
      start = comma + 1;
    }
  }
  def.body = trim(rest.substr(rp + 1));
  if (def.body.empty()) return false;
  *name_out = name;
  *def_out = std::move(def);
  return true;
}

std::string substitute_macro_params(
    std::string_view body,
    const std::vector<std::string>& params,
    const std::vector<std::string>& args) {
  std::string out;
  out.reserve(body.size() + 16);
  bool in_str = false;
  char str_ch = '\0';
  for (size_t i = 0; i < body.size();) {
    const char c = body[i];
    if (in_str) {
      out.push_back(c);
      if (c == '\\' && i + 1 < body.size()) {
        out.push_back(body[++i]);
      } else if (c == str_ch) {
        in_str = false;
      }
      ++i;
      continue;
    }
    if (c == '"' || c == '\'') {
      in_str = true;
      str_ch = c;
      out.push_back(c);
      ++i;
      continue;
    }
    if (is_ident_char(c) && !(c >= '0' && c <= '9')) {
      const size_t b = i;
      while (i < body.size() && is_ident_char(body[i])) ++i;
      const std::string_view tok = body.substr(b, i - b);
      bool replaced = false;
      for (size_t k = 0; k < params.size() && k < args.size(); ++k) {
        if (tok == params[k]) {
          out += args[k];
          replaced = true;
          break;
        }
      }
      if (!replaced) out.append(tok.data(), tok.size());
      continue;
    }
    out.push_back(c);
    ++i;
  }
  return out;
}

std::string expand_fn_macros_impl(
    std::string_view input,
    const std::unordered_map<std::string, FnMacroDef>& macros,
    std::unordered_set<std::string>* active,
    int depth) {
  if (depth <= 0 || macros.empty()) return std::string(input);
  std::string out;
  out.reserve(input.size() + 16);
  bool in_str = false;
  char str_ch = '\0';
  for (size_t i = 0; i < input.size();) {
    const char c = input[i];
    if (in_str) {
      out.push_back(c);
      if (c == '\\' && i + 1 < input.size()) {
        out.push_back(input[++i]);
      } else if (c == str_ch) {
        in_str = false;
      }
      ++i;
      continue;
    }
    if (c == '"' || c == '\'') {
      in_str = true;
      str_ch = c;
      out.push_back(c);
      ++i;
      continue;
    }
    if (is_ident_char(c) && !(c >= '0' && c <= '9')) {
      const size_t b = i;
      while (i < input.size() && is_ident_char(input[i])) ++i;
      const std::string tok(input.substr(b, i - b));
      const auto mit = macros.find(tok);
      if (mit != macros.end() && active->find(tok) == active->end()) {
        size_t lp = i;
        while (lp < input.size() && (input[lp] == ' ' || input[lp] == '\t')) ++lp;
        if (lp < input.size() && input[lp] == '(') {
          // Parse balanced argument list.
          std::vector<std::string> args;
          size_t j = lp + 1;
          size_t arg_start = j;
          int pdepth = 1;
          bool arg_str = false;
          char arg_str_ch = '\0';
          while (j < input.size() && pdepth > 0) {
            const char ac = input[j];
            if (arg_str) {
              if (ac == '\\' && j + 1 < input.size()) ++j;
              else if (ac == arg_str_ch) arg_str = false;
            } else if (ac == '"' || ac == '\'') {
              arg_str = true;
              arg_str_ch = ac;
            } else if (ac == '(') {
              ++pdepth;
            } else if (ac == ')') {
              --pdepth;
              if (pdepth == 0) {
                const std::string a = trim(input.substr(arg_start, j - arg_start));
                if (!a.empty() || !args.empty()) args.push_back(a);
              }
            } else if (ac == ',' && pdepth == 1) {
              args.push_back(trim(input.substr(arg_start, j - arg_start)));
              arg_start = j + 1;
            }
            ++j;
          }
          if (pdepth == 0 && args.size() == mit->second.params.size()) {
            const std::string sub =
                substitute_macro_params(mit->second.body, mit->second.params, args);
            active->insert(tok);
            const std::string rec =
                expand_fn_macros_impl(sub, macros, active, depth - 1);
            active->erase(tok);
            out += rec;
            i = j;
            continue;
          }
        }
      }
      out += tok;
      continue;
    }
    out.push_back(c);
    ++i;
  }
  return out;
}

std::string expand_fn_macros(
    std::string_view input,
    const std::unordered_map<std::string, FnMacroDef>& macros) {
  std::unordered_set<std::string> active;
  return expand_fn_macros_impl(input, macros, &active, 4);
}

// Parse a single struct member field statement (without trailing ';').
bool parse_struct_field_stmt(std::string_view raw_stmt,
                             std::string* ftype_out,
                             std::string* fname_out) {
  std::string stmt = trim(raw_stmt);
  if (stmt.empty()) return false;
  if (stmt.find('(') != std::string::npos) return false;
  if (stmt.rfind("public:", 0) == 0 || stmt.rfind("private:", 0) == 0 ||
      stmt.rfind("protected:", 0) == 0 || stmt.rfind("using ", 0) == 0 ||
      stmt.rfind("typedef ", 0) == 0 || stmt.rfind("return ", 0) == 0 ||
      stmt.rfind("static ", 0) == 0 || stmt.rfind("constexpr ", 0) == 0 ||
      stmt.rfind("enum ", 0) == 0 || stmt.rfind("friend ", 0) == 0) {
    return false;
  }
  const size_t eq = stmt.find('=');
  if (eq != std::string::npos) stmt = trim(stmt.substr(0, eq));
  // Strip default member brace initializer "{...}".
  const size_t br = stmt.find('{');
  if (br != std::string::npos) stmt = trim(stmt.substr(0, br));
  const size_t sp = stmt.find_last_of(" \t");
  if (sp == std::string::npos) return false;
  std::string ftype = canonicalize_type(stmt.substr(0, sp));
  std::string fname = trim(stmt.substr(sp + 1));
  while (!fname.empty() && (fname.front() == '*' || fname.front() == '&')) {
    ftype.push_back(fname.front());
    fname.erase(fname.begin());
  }
  const size_t brk = fname.find('[');
  if (brk != std::string::npos) {
    ftype += fname.substr(brk);
    fname = fname.substr(0, brk);
  }
  if (ftype.empty() || fname.empty() || !is_ident_char(fname.front())) return false;
  *ftype_out = std::move(ftype);
  *fname_out = std::move(fname);
  return true;
}

// Parse an enum forward declaration or definition starting at "enum ".
// Sets *has_underlying_out = true if explicit ": Type" OR scoped "enum class/struct" (defaults to "int").
bool parse_enum_decl(std::string_view line, std::string* ename_out,
                     std::string* utype_out, bool* has_underlying_out) {
  if (line.rfind("enum ", 0) != 0) return false;
  size_t p = 5;
  while (p < line.size() && std::isspace(static_cast<unsigned char>(line[p]))) ++p;
  bool is_scoped = false;
  if (line.compare(p, 5, "class") == 0 && p + 5 < line.size() &&
      !is_ident_char(line[p + 5])) {
    is_scoped = true;
    p += 5;
  } else if (line.compare(p, 6, "struct") == 0 && p + 6 < line.size() &&
             !is_ident_char(line[p + 6])) {
    is_scoped = true;
    p += 6;
  }
  while (p < line.size() && std::isspace(static_cast<unsigned char>(line[p]))) ++p;
  const size_t ns = p;
  while (p < line.size() && is_ident_char(line[p])) ++p;
  if (p == ns) return false;
  const std::string ename(line.substr(ns, p - ns));
  if (is_cpp_keyword(ename)) return false;
  while (p < line.size() && std::isspace(static_cast<unsigned char>(line[p]))) ++p;
  if (p >= line.size()) return false;
  if (line[p] == ':') {
    ++p;
    size_t end_t = p;
    while (end_t < line.size() && line[end_t] != '{' && line[end_t] != ';') ++end_t;
    if (end_t >= line.size()) return false;
    const std::string utype = normalize_int_type_name(line.substr(p, end_t - p));
    if (utype.empty()) return false;
    *ename_out = ename;
    *utype_out = utype;
    *has_underlying_out = true;
    return true;
  }
  if (line[p] == '{') {
    *ename_out = ename;
    if (is_scoped) {
      *utype_out = "int";
      *has_underlying_out = true;
    } else {
      *utype_out = "";
      *has_underlying_out = false;
    }
    return true;
  }
  return false;
}

// Parse an integer literal (decimal, hex, octal, binary, optional digit separators & suffixes).
std::optional<int64_t> parse_cpp_int_literal(std::string_view raw) {
  std::string s = trim(raw);
  if (s == "true") return 1;
  if (s == "false") return 0;
  bool neg = false;
  if (!s.empty() && s.front() == '-') {
    neg = true;
    s = trim(std::string_view(s).substr(1));
  } else if (!s.empty() && s.front() == '+') {
    s = trim(std::string_view(s).substr(1));
  }
  std::string cleaned;
  cleaned.reserve(s.size());
  for (char c : s) {
    if (c == '\'') continue;
    cleaned.push_back(c);
  }
  while (!cleaned.empty()) {
    const char last =
        static_cast<char>(std::tolower(static_cast<unsigned char>(cleaned.back())));
    if (last == 'u' || last == 'l' || last == 'z') cleaned.pop_back();
    else break;
  }
  if (cleaned.empty()) return std::nullopt;
  uint64_t base = 10;
  size_t pos = 0;
  if (cleaned.size() >= 2 && cleaned[0] == '0' &&
      (cleaned[1] == 'x' || cleaned[1] == 'X')) {
    base = 16;
    pos = 2;
  } else if (cleaned.size() >= 2 && cleaned[0] == '0' &&
             (cleaned[1] == 'b' || cleaned[1] == 'B')) {
    base = 2;
    pos = 2;
  } else if (cleaned.size() >= 2 && cleaned[0] == '0') {
    base = 8;
    pos = 1;
  }
  if (pos >= cleaned.size()) return std::nullopt;
  uint64_t val = 0;
  for (size_t i = pos; i < cleaned.size(); ++i) {
    const char c = cleaned[i];
    uint64_t d = 99;
    if (c >= '0' && c <= '9') d = static_cast<uint64_t>(c - '0');
    else if (c >= 'a' && c <= 'f') d = static_cast<uint64_t>(10 + (c - 'a'));
    else if (c >= 'A' && c <= 'F') d = static_cast<uint64_t>(10 + (c - 'A'));
    if (d >= base) return std::nullopt;
    val = val * base + d;
  }
  if (neg) return -static_cast<int64_t>(val);
  return static_cast<int64_t>(val);
}

// Safe recursive-descent integer constexpr evaluator with symbol lookup.
struct ConstExprEval {
  std::string_view src;
  size_t pos = 0;
  const std::unordered_map<std::string, int64_t>& syms;
  int depth = 0;

  void skip_ws() {
    while (pos < src.size() && std::isspace(static_cast<unsigned char>(src[pos]))) {
      ++pos;
    }
  }
  bool eat(std::string_view tok) {
    skip_ws();
    if (src.substr(pos, tok.size()) == tok) {
      pos += tok.size();
      return true;
    }
    return false;
  }
  std::optional<int64_t> parse_primary() {
    skip_ws();
    if (depth > 16 || pos >= src.size()) return std::nullopt;
    if (src[pos] == '(') {
      ++pos;
      ++depth;
      const auto v = parse_bitor();
      --depth;
      if (!v.has_value() || !eat(")")) return std::nullopt;
      return v;
    }
    if (std::isdigit(static_cast<unsigned char>(src[pos]))) {
      const size_t b = pos;
      while (pos < src.size() && (is_ident_char(src[pos]) || src[pos] == '\'')) {
        ++pos;
      }
      return parse_cpp_int_literal(src.substr(b, pos - b));
    }
    if (is_ident_char(src[pos])) {
      const size_t b = pos;
      while (pos < src.size() && is_ident_char(src[pos])) ++pos;
      const std::string ident(src.substr(b, pos - b));
      if (ident == "true") return int64_t{1};
      if (ident == "false") return int64_t{0};
      const auto it = syms.find(ident);
      if (it == syms.end()) return std::nullopt;
      return it->second;
    }
    return std::nullopt;
  }
  std::optional<int64_t> parse_unary() {
    skip_ws();
    if (pos >= src.size()) return std::nullopt;
    if (src[pos] == '+') {
      ++pos;
      return parse_unary();
    }
    if (src[pos] == '-') {
      ++pos;
      const auto v = parse_unary();
      if (!v.has_value()) return std::nullopt;
      return static_cast<int64_t>(0u - static_cast<uint64_t>(*v));
    }
    if (src[pos] == '~') {
      ++pos;
      const auto v = parse_unary();
      if (!v.has_value()) return std::nullopt;
      return static_cast<int64_t>(~static_cast<uint64_t>(*v));
    }
    return parse_primary();
  }
  std::optional<int64_t> parse_mul() {
    auto lhs = parse_unary();
    if (!lhs.has_value()) return std::nullopt;
    for (;;) {
      skip_ws();
      if (pos >= src.size()) break;
      const char op = src[pos];
      if (op != '*' && op != '/' && op != '%') break;
      ++pos;
      const auto rhs = parse_unary();
      if (!rhs.has_value()) return std::nullopt;
      if (op == '*') {
        lhs = static_cast<int64_t>(static_cast<uint64_t>(*lhs) *
                                   static_cast<uint64_t>(*rhs));
      } else if (*rhs == 0) {
        return std::nullopt;
      } else if (op == '/') {
        lhs = (*lhs) / (*rhs);
      } else {
        lhs = (*lhs) % (*rhs);
      }
    }
    return lhs;
  }
  std::optional<int64_t> parse_add() {
    auto lhs = parse_mul();
    if (!lhs.has_value()) return std::nullopt;
    for (;;) {
      skip_ws();
      if (pos >= src.size()) break;
      const char op = src[pos];
      if (op != '+' && op != '-') break;
      ++pos;
      const auto rhs = parse_mul();
      if (!rhs.has_value()) return std::nullopt;
      if (op == '+') {
        lhs = static_cast<int64_t>(static_cast<uint64_t>(*lhs) +
                                   static_cast<uint64_t>(*rhs));
      } else {
        lhs = static_cast<int64_t>(static_cast<uint64_t>(*lhs) -
                                   static_cast<uint64_t>(*rhs));
      }
    }
    return lhs;
  }
  std::optional<int64_t> parse_shift() {
    auto lhs = parse_add();
    if (!lhs.has_value()) return std::nullopt;
    for (;;) {
      skip_ws();
      if (pos + 1 >= src.size()) break;
      const bool lsh = (src[pos] == '<' && src[pos + 1] == '<');
      const bool rsh = (src[pos] == '>' && src[pos + 1] == '>');
      if (!lsh && !rsh) break;
      pos += 2;
      const auto rhs = parse_add();
      if (!rhs.has_value() || *rhs < 0 || *rhs >= 63) return std::nullopt;
      const uint64_t u = static_cast<uint64_t>(*lhs);
      lhs = static_cast<int64_t>(lsh ? (u << *rhs) : (u >> *rhs));
    }
    return lhs;
  }
  std::optional<int64_t> parse_bitand() {
    auto lhs = parse_shift();
    if (!lhs.has_value()) return std::nullopt;
    for (;;) {
      skip_ws();
      if (pos >= src.size() || src[pos] != '&') break;
      if (pos + 1 < src.size() && src[pos + 1] == '&') break;
      ++pos;
      const auto rhs = parse_shift();
      if (!rhs.has_value()) return std::nullopt;
      lhs = static_cast<int64_t>(static_cast<uint64_t>(*lhs) &
                                 static_cast<uint64_t>(*rhs));
    }
    return lhs;
  }
  std::optional<int64_t> parse_bitxor() {
    auto lhs = parse_bitand();
    if (!lhs.has_value()) return std::nullopt;
    for (;;) {
      skip_ws();
      if (pos >= src.size() || src[pos] != '^') break;
      ++pos;
      const auto rhs = parse_bitand();
      if (!rhs.has_value()) return std::nullopt;
      lhs = static_cast<int64_t>(static_cast<uint64_t>(*lhs) ^
                                 static_cast<uint64_t>(*rhs));
    }
    return lhs;
  }
  std::optional<int64_t> parse_bitor() {
    auto lhs = parse_bitxor();
    if (!lhs.has_value()) return std::nullopt;
    for (;;) {
      skip_ws();
      if (pos >= src.size() || src[pos] != '|') break;
      if (pos + 1 < src.size() && src[pos + 1] == '|') break;
      ++pos;
      const auto rhs = parse_bitxor();
      if (!rhs.has_value()) return std::nullopt;
      lhs = static_cast<int64_t>(static_cast<uint64_t>(*lhs) |
                                 static_cast<uint64_t>(*rhs));
    }
    return lhs;
  }
};

std::optional<int64_t> eval_constexpr_expr(
    std::string_view expr,
    const std::unordered_map<std::string, int64_t>& syms) {
  ConstExprEval ev{expr, 0, syms, 0};
  const auto res = ev.parse_bitor();
  if (!res.has_value()) return std::nullopt;
  ev.skip_ws();
  if (ev.pos != expr.size()) return std::nullopt;
  return res;
}

bool is_bare_ident(std::string_view s) {
  if (s.empty() || !is_ident_char(s.front()) ||
      (s.front() >= '0' && s.front() <= '9')) {
    return false;
  }
  for (char c : s) {
    if (!is_ident_char(c)) return false;
  }
  return !is_cpp_keyword(s);
}

}  // namespace

// ---------------------------------------------------------------------------
// Free helpers
// ---------------------------------------------------------------------------

const char* reason_status_name(ReasonStatus status) {
  switch (status) {
    case ReasonStatus::Ok: return "ok";
    case ReasonStatus::Refused: return "refused";
    case ReasonStatus::Unknown: return "unknown";
    case ReasonStatus::Conflict: return "conflict";
    case ReasonStatus::BelowFloor: return "below-floor";
    case ReasonStatus::Invalid: return "invalid";
    case ReasonStatus::NoData: return "nodata";
  }
  return "unknown";
}

const char* reason_mode_name(ReasonMode mode) {
  switch (mode) {
    case ReasonMode::Deduce: return "deduce";
    case ReasonMode::Abduct: return "abduct";
    case ReasonMode::ExplainPath: return "explain_path";
    case ReasonMode::Intervene: return "intervene";
    case ReasonMode::Counterfactual: return "counterfactual";
    case ReasonMode::Inherit: return "inherit";
    case ReasonMode::Analogy: return "analogy";
    case ReasonMode::BatchDeduce: return "batch_deduce";
  }
  return "unknown";
}

const char* node_kind_name(NodeKind kind) {
  switch (kind) {
    case NodeKind::Entity: return "entity";
    case NodeKind::Variable: return "variable";
    case NodeKind::Type: return "type";
    case NodeKind::Function: return "function";
    case NodeKind::Header: return "header";
    case NodeKind::Constant: return "constant";
    case NodeKind::Concept: return "concept";
    case NodeKind::Event: return "event";
  }
  return "entity";
}

std::string compute_claim_cert_sha256(const ReasonClaim& claim) {
  std::string canon;
  canon.reserve(256 + claim.chain.size() * 96);
  canon += "CYBER-CLAIM-CERT 1.0\n";
  canon += "mode\t" + std::to_string(static_cast<int32_t>(claim.mode)) + "\n";
  canon += "status\t" + std::to_string(static_cast<int32_t>(claim.status)) + "\n";
  canon += "answer\t" + escape_field(claim.answer) + "\n";
  canon += "hops\t" + std::to_string(claim.hops) + "\n";
  canon += "conf\t" + std::to_string(claim.confidence_ppm) + "\n";
  canon += "qt\t" + std::to_string(claim.query_time) + "\n";
  canon += "tpr\t" + std::string(claim.temporal_pruned ? "1" : "0") + "\n";
  canon += "def\t" + std::string(claim.defeasible_applied ? "1" : "0") + "\n";
  canon += "obs\t" + fmt_double_exact(claim.observational_value) + "\n";
  canon += "do\t" + fmt_double_exact(claim.interventional_value) + "\n";
  canon += "cf\t" + fmt_double_exact(claim.counterfactual_value) + "\n";
  canon += "diff\t" + fmt_double_exact(claim.differential) + "\n";
  canon += "cite\t" + escape_field(claim.citation) + "\n";
  canon += "conflict\t" + escape_field(claim.conflict) + "\n";
  for (const ChainStep& st : claim.chain) {
    canon += "step\t" + std::to_string(st.from) + "\t" +
             std::to_string(st.to) + "\t" + escape_field(st.from_name) + "\t" +
             escape_field(st.to_name) + "\t" + escape_field(st.relation) + "\t" +
             std::to_string(st.confidence_ppm) + "\t" +
             std::to_string(st.t_valid_start) + "\t" +
             std::to_string(st.t_valid_end) + "\t" +
             (st.t_open ? "1" : "0") + "\t" +
             (st.defeasible ? "1" : "0") + "\t" +
             (st.overridden ? "1" : "0") + "\t" +
             std::to_string(static_cast<int>(st.polarity)) + "\t" +
             escape_field(st.source) + "\t" + std::to_string(st.line) + "\n";
  }
  return sha256_hex_raw(canon.data(), canon.size());
}

std::string render_compact_derivation(const ReasonClaim& claim) {
  std::string tag;
  if (claim.status == ReasonStatus::Conflict) {
    tag = "[CONFLICT]";
  } else if (claim.status == ReasonStatus::Refused) {
    tag = "[REFUSED]";
  } else if (claim.defeasible_applied && claim.mode == ReasonMode::Inherit) {
    tag = "[OVERRIDE]";
  } else {
    switch (claim.mode) {
      case ReasonMode::Deduce:
      case ReasonMode::BatchDeduce:
        tag = claim.defeasible_applied ? "[OVERRIDE]" : "[DEDUCTION]";
        break;
      case ReasonMode::Abduct:
        tag = "[ABDUCTION]";
        break;
      case ReasonMode::ExplainPath:
        tag = "[PATH]";
        break;
      case ReasonMode::Intervene:
        tag = "[INTERVENTION]";
        break;
      case ReasonMode::Counterfactual:
        tag = "[COUNTERFACTUAL]";
        break;
      case ReasonMode::Inherit:
        tag = "[DEDUCTION]";
        break;
      case ReasonMode::Analogy:
        tag = "[ANALOGY]";
        break;
    }
  }

  std::string out = tag + " ";
  if (!claim.chain.empty()) {
    out += claim.chain.front().from_name;
    for (const ChainStep& st : claim.chain) {
      out += " -" + st.relation + "-> " + st.to_name;
    }
  } else if (!claim.answer.empty()) {
    out += claim.answer;
  } else if (!claim.explanation.empty()) {
    out += claim.explanation;
  }

  if (claim.mode == ReasonMode::Intervene) {
    out += " | obs=" + fmt_double(claim.observational_value) +
           " do=" + fmt_double(claim.interventional_value) +
           " diff=" + fmt_double(claim.differential);
  } else if (claim.mode == ReasonMode::Counterfactual) {
    out += " | obs=" + fmt_double(claim.observational_value) +
           " cf=" + fmt_double(claim.counterfactual_value) +
           " diff=" + fmt_double(claim.differential);
  } else {
    out += " | ans=" + claim.answer +
           " conf_ppm=" + std::to_string(claim.confidence_ppm);
  }
  if (claim.temporal_pruned) out += " [TEMPORAL_PRUNED]";
  if (!claim.citation.empty()) out += " (" + claim.citation + ")";
  return out;
}

// ---------------------------------------------------------------------------
// ReasoningGraph core management
// ---------------------------------------------------------------------------

void ReasoningGraph::set_config(const ReasonConfig& cfg) {
  config_ = cfg;
  config_.hop_budget = std::clamp<int32_t>(config_.hop_budget, 1, 32);
  config_.decay_ppm = clamp_ppm(config_.decay_ppm);
  config_.min_confidence_ppm = clamp_ppm(config_.min_confidence_ppm);
}

void ReasoningGraph::set_hop_budget(int32_t hops) {
  config_.hop_budget = std::clamp<int32_t>(hops, 1, 32);
}

void ReasoningGraph::set_decay_ppm(int32_t decay_ppm) {
  config_.decay_ppm = clamp_ppm(decay_ppm);
}

void ReasoningGraph::set_min_confidence_ppm(int32_t min_conf_ppm) {
  config_.min_confidence_ppm = clamp_ppm(min_conf_ppm);
}

int32_t ReasoningGraph::add_node(std::string_view name, NodeKind kind) {
  const std::string key = trim(name);
  if (key.empty()) return -1;
  const int32_t existing = find_node(key);
  if (existing >= 0) {
    if (nodes_[static_cast<size_t>(existing)].kind == NodeKind::Entity &&
        kind != NodeKind::Entity) {
      nodes_[static_cast<size_t>(existing)].kind = kind;
      mark_dirty();
    }
    return existing;
  }
  ReasonNode n;
  n.id = static_cast<int32_t>(nodes_.size());
  n.name = key;
  n.kind = kind;
  nodes_.push_back(std::move(n));
  equations_.emplace_back();
  mark_dirty();
  return static_cast<int32_t>(nodes_.size() - 1);
}

int32_t ReasoningGraph::find_node(std::string_view name) const {
  const std::string key = trim(name);
  for (size_t i = 0; i < nodes_.size(); ++i) {
    if (nodes_[i].name == key) return static_cast<int32_t>(i);
  }
  return -1;
}

bool ReasoningGraph::has_node(std::string_view name) const {
  return find_node(name) >= 0;
}

const std::string& ReasoningGraph::node_name(int32_t id) const {
  static const std::string kEmpty;
  if (id < 0 || static_cast<size_t>(id) >= nodes_.size()) return kEmpty;
  return nodes_[static_cast<size_t>(id)].name;
}

bool ReasoningGraph::set_node_value(int32_t id, double value) {
  if (id < 0 || static_cast<size_t>(id) >= nodes_.size()) return false;
  if (!std::isfinite(value)) return false;
  nodes_[static_cast<size_t>(id)].has_value = true;
  nodes_[static_cast<size_t>(id)].value = value;
  mark_dirty();
  return true;
}

bool ReasoningGraph::set_node_value(std::string_view name, double value) {
  const int32_t id = find_node(name);
  if (id < 0) return false;
  return set_node_value(id, value);
}

double ReasoningGraph::get_node_value(int32_t id, bool* has_value) const {
  if (id < 0 || static_cast<size_t>(id) >= nodes_.size()) {
    if (has_value != nullptr) *has_value = false;
    return 0.0;
  }
  const ReasonNode& n = nodes_[static_cast<size_t>(id)];
  if (has_value != nullptr) *has_value = n.has_value;
  return n.value;
}

bool ReasoningGraph::set_node_time(int32_t id, int64_t t) {
  if (id < 0 || static_cast<size_t>(id) >= nodes_.size()) return false;
  nodes_[static_cast<size_t>(id)].t_node = t;
  mark_dirty();
  return true;
}

bool ReasoningGraph::set_structural_eq(
    std::string_view target, double intercept,
    const std::vector<std::pair<std::string, double>>& terms) {
  const int32_t tid = add_node(target, NodeKind::Variable);
  if (tid < 0) return false;
  std::vector<std::pair<int32_t, double>> id_terms;
  id_terms.reserve(terms.size());
  for (const auto& [pname, coeff] : terms) {
    const int32_t pid = add_node(pname, NodeKind::Variable);
    if (pid < 0 || pid == tid) return false;
    id_terms.push_back({pid, coeff});
  }
  return set_structural_eq(tid, intercept, id_terms);
}

bool ReasoningGraph::set_structural_eq(
    int32_t target, double intercept,
    const std::vector<std::pair<int32_t, double>>& terms) {
  if (target < 0 || static_cast<size_t>(target) >= nodes_.size()) return false;
  if (!std::isfinite(intercept)) return false;
  if (equations_.size() < nodes_.size()) equations_.resize(nodes_.size());
  StructuralEq eq;
  eq.defined = true;
  eq.intercept = intercept;
  for (const auto& [pid, coeff] : terms) {
    if (pid < 0 || static_cast<size_t>(pid) >= nodes_.size() || pid == target) {
      return false;
    }
    if (!std::isfinite(coeff)) return false;
    eq.terms.push_back({pid, coeff});
  }
  equations_[static_cast<size_t>(target)] = std::move(eq);
  mark_dirty();
  return true;
}

bool ReasoningGraph::add_edge(const ReasonEdge& edge) {
  if (edge.from < 0 || edge.to < 0) return false;
  if (static_cast<size_t>(edge.from) >= nodes_.size() ||
      static_cast<size_t>(edge.to) >= nodes_.size()) {
    return false;
  }
  if (edge.relation.empty()) return false;
  ReasonEdge e = edge;
  e.confidence_ppm = clamp_ppm(e.confidence_ppm);
  if (!std::isfinite(e.weight)) e.weight = 1.0;
  e.polarity = (e.polarity < 0) ? -1 : 1;
  edges_.push_back(std::move(e));
  mark_dirty();
  return true;
}

bool ReasoningGraph::add_edge(
    int32_t from, int32_t to, std::string_view relation,
    int32_t confidence_ppm, std::string_view source, int32_t line,
    bool defeasible, bool overridden, int64_t t_valid_start,
    int64_t t_valid_end, bool t_open, double weight, int8_t polarity,
    std::string_view detail) {
  ReasonEdge e;
  e.from = from;
  e.to = to;
  e.relation = std::string(relation);
  e.confidence_ppm = confidence_ppm;
  e.t_valid_start = t_valid_start;
  e.t_valid_end = t_valid_end;
  e.t_open = t_open;
  e.defeasible = defeasible;
  e.overridden = overridden;
  e.polarity = polarity;
  e.weight = weight;
  e.source = std::string(source);
  e.line = line;
  e.detail = std::string(detail);
  return add_edge(e);
}

bool ReasoningGraph::add_named_edge(
    std::string_view from_name, std::string_view to_name,
    std::string_view relation, int32_t confidence_ppm,
    std::string_view source, int32_t line, bool defeasible, bool overridden,
    int64_t t_valid_start, int64_t t_valid_end, bool t_open, double weight,
    int8_t polarity, std::string_view detail) {
  const int32_t f = add_node(from_name);
  const int32_t t = add_node(to_name);
  if (f < 0 || t < 0) return false;
  return add_edge(f, t, relation, confidence_ppm, source, line, defeasible,
                  overridden, t_valid_start, t_valid_end, t_open, weight,
                  polarity, detail);
}

size_t ReasoningGraph::live_edge_count() const {
  size_t c = 0;
  for (const ReasonEdge& e : edges_) {
    if (!e.retracted) ++c;
  }
  return c;
}

void ReasoningGraph::add_conflict(const AbiConflict& conflict) {
  conflicts_.push_back(conflict);
  mark_dirty();
}

void ReasoningGraph::rebuild_adjacency() const {
  if (!adj_dirty_) return;
  out_adj_.assign(nodes_.size(), {});
  in_adj_.assign(nodes_.size(), {});
  for (size_t i = 0; i < edges_.size(); ++i) {
    const ReasonEdge& e = edges_[i];
    if (e.retracted) continue;
    if (e.from >= 0 && static_cast<size_t>(e.from) < nodes_.size()) {
      out_adj_[static_cast<size_t>(e.from)].push_back(static_cast<int32_t>(i));
    }
    if (e.to >= 0 && static_cast<size_t>(e.to) < nodes_.size()) {
      in_adj_[static_cast<size_t>(e.to)].push_back(static_cast<int32_t>(i));
    }
  }
  adj_dirty_ = false;
}

bool ReasoningGraph::is_edge_valid(const ReasonEdge& e, int64_t query_time,
                                   std::string* reason) const {
  if (e.retracted) {
    if (reason != nullptr) *reason = "retracted";
    return false;
  }
  if (e.overridden && config_.enable_defeasible) {
    if (reason != nullptr) *reason = "overridden";
    return false;
  }
  if (config_.enable_temporal_pruning && query_time >= 0) {
    if (!e.t_open) {
      if (query_time < e.t_valid_start || query_time > e.t_valid_end) {
        if (reason != nullptr) {
          *reason = "expired(t=" + std::to_string(query_time) + " outside [" +
                    std::to_string(e.t_valid_start) + ".." +
                    std::to_string(e.t_valid_end) + "])";
        }
        return false;
      }
    } else if (e.t_valid_start > 0 && query_time < e.t_valid_start) {
      if (reason != nullptr) {
        *reason = "not-yet-valid(t=" + std::to_string(query_time) + " < " +
                  std::to_string(e.t_valid_start) + ")";
      }
      return false;
    }
  }
  return true;
}

// ---------------------------------------------------------------------------
// Delta transactions
// ---------------------------------------------------------------------------

bool ReasoningGraph::delta_begin() {
  if (delta_active_) return false;
  delta_active_ = true;
  pending_delta_.clear();
  return true;
}

bool ReasoningGraph::delta_edge(DeltaOp op, const ReasonEdge& edge) {
  if (!delta_active_) return false;
  if (edge.from < 0 || edge.to < 0 ||
      static_cast<size_t>(edge.from) >= nodes_.size() ||
      static_cast<size_t>(edge.to) >= nodes_.size() ||
      edge.relation.empty()) {
    return false;
  }
  PendingDelta pd;
  pd.op = op;
  pd.edge = edge;
  pd.edge.confidence_ppm = clamp_ppm(pd.edge.confidence_ppm);
  pending_delta_.push_back(std::move(pd));
  return true;
}

bool ReasoningGraph::delta_edge(DeltaOp op, int32_t from, int32_t to,
                                std::string_view relation,
                                int32_t confidence_ppm,
                                std::string_view source, int32_t line) {
  ReasonEdge e;
  e.from = from;
  e.to = to;
  e.relation = std::string(relation);
  e.confidence_ppm = confidence_ppm;
  e.source = std::string(source);
  e.line = line;
  return delta_edge(op, e);
}

DeltaResult ReasoningGraph::delta_commit() {
  DeltaResult res;
  if (!delta_active_) return res;
  delta_active_ = false;
  for (const PendingDelta& pd : pending_delta_) {
    int32_t match_idx = -1;
    for (size_t i = 0; i < edges_.size(); ++i) {
      if (edges_[i].retracted) continue;
      if (edges_[i].from == pd.edge.from && edges_[i].to == pd.edge.to &&
          edges_[i].relation == pd.edge.relation) {
        match_idx = static_cast<int32_t>(i);
        break;
      }
    }
    if (pd.op == DeltaOp::AddOrUpdate) {
      if (match_idx >= 0) {
        ReasonEdge& dst = edges_[static_cast<size_t>(match_idx)];
        if (dst.confidence_ppm == pd.edge.confidence_ppm &&
            dst.overridden == pd.edge.overridden &&
            dst.t_valid_start == pd.edge.t_valid_start &&
            dst.t_valid_end == pd.edge.t_valid_end &&
            dst.t_open == pd.edge.t_open &&
            dst.source == pd.edge.source &&
            dst.line == pd.edge.line) {
          ++res.noops;
        } else {
          dst = pd.edge;
          dst.retracted = false;
          ++res.applied;
        }
      } else {
        ReasonEdge added = pd.edge;
        added.retracted = false;
        edges_.push_back(std::move(added));
        ++res.applied;
      }
    } else {
      if (match_idx >= 0) {
        edges_[static_cast<size_t>(match_idx)].retracted = true;
        ++res.retracted;
      } else {
        ++res.noops;
      }
    }
  }
  pending_delta_.clear();
  if (res.applied > 0 || res.retracted > 0) {
    ++segment_;
    mark_dirty();
  }
  res.ok = true;
  res.segment = segment_;
  res.digest = digest_u64();
  return res;
}

void ReasoningGraph::delta_abort() {
  delta_active_ = false;
  pending_delta_.clear();
}

// ---------------------------------------------------------------------------
// Digests & serialization
// ---------------------------------------------------------------------------

std::string ReasoningGraph::serialize() const {
  std::string out;
  out += "CYBER-REASON-GRAPH 1.0\n";
  for (const ReasonNode& n : nodes_) {
    out += "N\t" + std::to_string(n.id) + "\t" + escape_field(n.name) + "\t" +
           std::to_string(static_cast<int32_t>(n.kind)) + "\t" +
           (n.has_value ? "1" : "0") + "\t" + fmt_double_exact(n.value) + "\t" +
           std::to_string(n.t_node) + "\n";
  }
  std::vector<ReasonEdge> live;
  live.reserve(edges_.size());
  for (const ReasonEdge& e : edges_) {
    if (!e.retracted) live.push_back(e);
  }
  std::sort(live.begin(), live.end(), edge_canonical_less);
  for (const ReasonEdge& e : live) {
    out += "E\t" + std::to_string(e.from) + "\t" + std::to_string(e.to) + "\t" +
           escape_field(e.relation) + "\t" + std::to_string(e.confidence_ppm) +
           "\t" + std::to_string(e.t_valid_start) + "\t" +
           std::to_string(e.t_valid_end) + "\t" + (e.t_open ? "1" : "0") + "\t" +
           (e.defeasible ? "1" : "0") + "\t" + (e.overridden ? "1" : "0") + "\t" +
           std::to_string(static_cast<int>(e.polarity)) + "\t" +
           fmt_double_exact(e.weight) + "\t" + escape_field(e.source) + "\t" +
           std::to_string(e.line) + "\t" + escape_field(e.detail) + "\n";
  }
  for (size_t i = 0; i < equations_.size(); ++i) {
    if (!equations_[i].defined) continue;
    out += "Q\t" + std::to_string(i) + "\t" +
           fmt_double_exact(equations_[i].intercept);
    for (const auto& [p, w] : equations_[i].terms) {
      out += "\t" + std::to_string(p) + ":" + fmt_double_exact(w);
    }
    out += "\n";
  }
  for (const AbiConflict& c : conflicts_) {
    out += "C\t" + escape_field(c.symbol) + "\t" + escape_field(c.relation) +
           "\t" + escape_field(c.value_a) + "\t" + escape_field(c.source_a) +
           "\t" + std::to_string(c.line_a) + "\t" + escape_field(c.value_b) +
           "\t" + escape_field(c.source_b) + "\t" + std::to_string(c.line_b) +
           "\t" + escape_field(c.detail) + "\n";
  }
  return out;
}

bool ReasoningGraph::deserialize(std::string_view bytes, ReasoningGraph* out,
                                 std::string* err) {
  if (out == nullptr) return false;
  if (bytes.empty()) {
    if (err != nullptr) *err = "empty-bytes";
    return false;
  }
  ReasoningGraph g;
  size_t at = 0;
  bool header_ok = false;
  while (at < bytes.size()) {
    const size_t nl = bytes.find('\n', at);
    const std::string_view line =
        bytes.substr(at, nl == std::string_view::npos ? std::string_view::npos : nl - at);
    at = (nl == std::string_view::npos) ? bytes.size() : nl + 1;
    if (line.empty()) continue;
    if (!header_ok) {
      if (line != "CYBER-REASON-GRAPH 1.0") {
        if (err != nullptr) *err = "bad-header";
        return false;
      }
      header_ok = true;
      continue;
    }
    const auto f = split_tabs(line);
    if (f.empty()) continue;
    if (f[0] == "N" && f.size() >= 7) {
      int64_t id = 0, kind = 0, t_node = -1;
      double val = 0.0;
      if (!parse_i64_strict(f[1], &id) || !parse_i64_strict(f[3], &kind) ||
          !parse_double_strict(f[5], &val) || !parse_i64_strict(f[6], &t_node)) {
        if (err != nullptr) *err = "bad-node-row";
        return false;
      }
      const int32_t added = g.add_node(unescape_field(f[2]), static_cast<NodeKind>(kind));
      if (added != static_cast<int32_t>(id)) {
        if (err != nullptr) *err = "node-id-mismatch";
        return false;
      }
      if (f[4] == "1") g.set_node_value(added, val);
      g.set_node_time(added, t_node);
    } else if (f[0] == "E" && f.size() >= 15) {
      int64_t from = 0, to = 0, conf = 0, ts = 0, te = 0, pol = 1, ln = 0;
      double w = 1.0;
      if (!parse_i64_strict(f[1], &from) || !parse_i64_strict(f[2], &to) ||
          !parse_i64_strict(f[4], &conf) || !parse_i64_strict(f[5], &ts) ||
          !parse_i64_strict(f[6], &te) || !parse_i64_strict(f[10], &pol) ||
          !parse_double_strict(f[11], &w) || !parse_i64_strict(f[13], &ln)) {
        if (err != nullptr) *err = "bad-edge-row";
        return false;
      }
      if (!g.add_edge(static_cast<int32_t>(from), static_cast<int32_t>(to),
                      unescape_field(f[3]), static_cast<int32_t>(conf),
                      unescape_field(f[12]), static_cast<int32_t>(ln),
                      f[8] == "1", f[9] == "1", ts, te, f[7] == "1", w,
                      static_cast<int8_t>(pol), unescape_field(f[14]))) {
        if (err != nullptr) *err = "invalid-edge-endpoints";
        return false;
      }
    } else if (f[0] == "Q" && f.size() >= 3) {
      int64_t tid = 0;
      double intercept = 0.0;
      if (!parse_i64_strict(f[1], &tid) || !parse_double_strict(f[2], &intercept)) {
        if (err != nullptr) *err = "bad-eq-row";
        return false;
      }
      std::vector<std::pair<int32_t, double>> terms;
      for (size_t i = 3; i < f.size(); ++i) {
        const size_t col = f[i].find(':');
        if (col == std::string::npos) {
          if (err != nullptr) *err = "bad-eq-term";
          return false;
        }
        int64_t pid = 0;
        double coeff = 0.0;
        if (!parse_i64_strict(std::string_view(f[i]).substr(0, col), &pid) ||
            !parse_double_strict(std::string_view(f[i]).substr(col + 1), &coeff)) {
          if (err != nullptr) *err = "bad-eq-term-val";
          return false;
        }
        terms.push_back({static_cast<int32_t>(pid), coeff});
      }
      if (!g.set_structural_eq(static_cast<int32_t>(tid), intercept, terms)) {
        if (err != nullptr) *err = "invalid-eq-target";
        return false;
      }
    } else if (f[0] == "C" && f.size() >= 10) {
      int64_t la = 0, lb = 0;
      if (!parse_i64_strict(f[5], &la) || !parse_i64_strict(f[8], &lb)) {
        if (err != nullptr) *err = "bad-conflict-row";
        return false;
      }
      AbiConflict c;
      c.symbol = unescape_field(f[1]);
      c.relation = unescape_field(f[2]);
      c.value_a = unescape_field(f[3]);
      c.source_a = unescape_field(f[4]);
      c.line_a = static_cast<int32_t>(la);
      c.value_b = unescape_field(f[6]);
      c.source_b = unescape_field(f[7]);
      c.line_b = static_cast<int32_t>(lb);
      c.detail = unescape_field(f[9]);
      g.add_conflict(c);
    } else {
      if (err != nullptr) *err = "unknown-row-tag";
      return false;
    }
  }
  if (!header_ok) {
    if (err != nullptr) *err = "missing-header";
    return false;
  }
  *out = std::move(g);
  return true;
}

std::vector<uint8_t> ReasoningGraph::serialize_binary() const {
  std::vector<uint8_t> buf;
  buf.insert(buf.end(), {'C', 'R', 'B', 'G'});
  put_u32(&buf, 1u);
  put_u32(&buf, static_cast<uint32_t>(nodes_.size()));
  for (const ReasonNode& n : nodes_) {
    put_i32(&buf, n.id);
    put_str(&buf, n.name);
    put_i32(&buf, static_cast<int32_t>(n.kind));
    put_u8(&buf, n.has_value ? 1u : 0u);
    put_double(&buf, n.value);
    put_i64(&buf, n.t_node);
  }
  std::vector<ReasonEdge> live;
  for (const ReasonEdge& e : edges_) {
    if (!e.retracted) live.push_back(e);
  }
  std::sort(live.begin(), live.end(), edge_canonical_less);
  put_u32(&buf, static_cast<uint32_t>(live.size()));
  for (const ReasonEdge& e : live) {
    put_i32(&buf, e.from);
    put_i32(&buf, e.to);
    put_str(&buf, e.relation);
    put_i32(&buf, e.confidence_ppm);
    put_i64(&buf, e.t_valid_start);
    put_i64(&buf, e.t_valid_end);
    put_u8(&buf, e.t_open ? 1u : 0u);
    put_u8(&buf, e.defeasible ? 1u : 0u);
    put_u8(&buf, e.overridden ? 1u : 0u);
    put_i8(&buf, e.polarity);
    put_double(&buf, e.weight);
    put_str(&buf, e.source);
    put_i32(&buf, e.line);
    put_str(&buf, e.detail);
  }
  uint32_t eq_count = 0;
  for (const auto& eq : equations_) {
    if (eq.defined) ++eq_count;
  }
  put_u32(&buf, eq_count);
  for (size_t i = 0; i < equations_.size(); ++i) {
    if (!equations_[i].defined) continue;
    put_u32(&buf, static_cast<uint32_t>(i));
    put_double(&buf, equations_[i].intercept);
    put_u32(&buf, static_cast<uint32_t>(equations_[i].terms.size()));
    for (const auto& [p, w] : equations_[i].terms) {
      put_i32(&buf, p);
      put_double(&buf, w);
    }
  }
  put_u32(&buf, static_cast<uint32_t>(conflicts_.size()));
  for (const AbiConflict& c : conflicts_) {
    put_str(&buf, c.symbol);
    put_str(&buf, c.relation);
    put_str(&buf, c.value_a);
    put_str(&buf, c.source_a);
    put_i32(&buf, c.line_a);
    put_str(&buf, c.value_b);
    put_str(&buf, c.source_b);
    put_i32(&buf, c.line_b);
    put_str(&buf, c.detail);
  }
  const std::string sha = sha256_hex_raw(buf.data(), buf.size());
  buf.insert(buf.end(), sha.begin(), sha.end());
  return buf;
}

bool ReasoningGraph::deserialize_binary(const std::vector<uint8_t>& bytes,
                                        ReasoningGraph* out,
                                        std::string* err) {
  if (out == nullptr) return false;
  if (bytes.size() < 4u + 4u + 64u) {
    if (err != nullptr) *err = "truncated";
    return false;
  }
  const size_t payload_len = bytes.size() - 64u;
  const std::string expected_sha(reinterpret_cast<const char*>(bytes.data() + payload_len), 64u);
  const std::string actual_sha = sha256_hex_raw(bytes.data(), payload_len);
  if (expected_sha != actual_sha) {
    if (err != nullptr) *err = "sha256-mismatch";
    return false;
  }
  BinReader r{bytes.data(), payload_len, 0};
  if (r.data[0] != 'C' || r.data[1] != 'R' || r.data[2] != 'B' || r.data[3] != 'G') {
    if (err != nullptr) *err = "bad-magic";
    return false;
  }
  r.pos = 4;
  uint32_t ver = 0;
  if (!r.get_u32(&ver) || ver != 1u) {
    if (err != nullptr) *err = "bad-version";
    return false;
  }
  ReasoningGraph g;
  uint32_t n_nodes = 0;
  if (!r.get_u32(&n_nodes)) {
    if (err != nullptr) *err = "bad-node-count";
    return false;
  }
  for (uint32_t i = 0; i < n_nodes; ++i) {
    int32_t id = -1, kind = 0;
    uint8_t hv = 0;
    double val = 0.0;
    int64_t tn = -1;
    std::string name;
    if (!r.get_i32(&id) || !r.get_str(&name) || !r.get_i32(&kind) ||
        !r.get_u8(&hv) || !r.get_double(&val) || !r.get_i64(&tn)) {
      if (err != nullptr) *err = "corrupt-node";
      return false;
    }
    const int32_t added = g.add_node(name, static_cast<NodeKind>(kind));
    if (added != id) {
      if (err != nullptr) *err = "node-id-mismatch";
      return false;
    }
    if (hv != 0) g.set_node_value(added, val);
    g.set_node_time(added, tn);
  }
  uint32_t n_edges = 0;
  if (!r.get_u32(&n_edges)) {
    if (err != nullptr) *err = "bad-edge-count";
    return false;
  }
  for (uint32_t i = 0; i < n_edges; ++i) {
    ReasonEdge e;
    uint8_t topen = 1, def = 0, ovr = 0;
    if (!r.get_i32(&e.from) || !r.get_i32(&e.to) || !r.get_str(&e.relation) ||
        !r.get_i32(&e.confidence_ppm) || !r.get_i64(&e.t_valid_start) ||
        !r.get_i64(&e.t_valid_end) || !r.get_u8(&topen) || !r.get_u8(&def) ||
        !r.get_u8(&ovr) || !r.get_i8(&e.polarity) || !r.get_double(&e.weight) ||
        !r.get_str(&e.source) || !r.get_i32(&e.line) || !r.get_str(&e.detail)) {
      if (err != nullptr) *err = "corrupt-edge";
      return false;
    }
    e.t_open = (topen != 0);
    e.defeasible = (def != 0);
    e.overridden = (ovr != 0);
    if (!g.add_edge(e)) {
      if (err != nullptr) *err = "invalid-edge";
      return false;
    }
  }
  uint32_t n_eq = 0;
  if (!r.get_u32(&n_eq)) {
    if (err != nullptr) *err = "bad-eq-count";
    return false;
  }
  for (uint32_t i = 0; i < n_eq; ++i) {
    uint32_t tid = 0, n_terms = 0;
    double intercept = 0.0;
    if (!r.get_u32(&tid) || !r.get_double(&intercept) || !r.get_u32(&n_terms)) {
      if (err != nullptr) *err = "corrupt-eq";
      return false;
    }
    std::vector<std::pair<int32_t, double>> terms;
    for (uint32_t j = 0; j < n_terms; ++j) {
      int32_t pid = -1;
      double coeff = 0.0;
      if (!r.get_i32(&pid) || !r.get_double(&coeff)) {
        if (err != nullptr) *err = "corrupt-eq-term";
        return false;
      }
      terms.push_back({pid, coeff});
    }
    if (!g.set_structural_eq(static_cast<int32_t>(tid), intercept, terms)) {
      if (err != nullptr) *err = "invalid-eq";
      return false;
    }
  }
  uint32_t n_conf = 0;
  if (!r.get_u32(&n_conf)) {
    if (err != nullptr) *err = "bad-conflict-count";
    return false;
  }
  for (uint32_t i = 0; i < n_conf; ++i) {
    AbiConflict c;
    if (!r.get_str(&c.symbol) || !r.get_str(&c.relation) ||
        !r.get_str(&c.value_a) || !r.get_str(&c.source_a) ||
        !r.get_i32(&c.line_a) || !r.get_str(&c.value_b) ||
        !r.get_str(&c.source_b) || !r.get_i32(&c.line_b) ||
        !r.get_str(&c.detail)) {
      if (err != nullptr) *err = "corrupt-conflict";
      return false;
    }
    g.add_conflict(c);
  }
  if (r.pos != payload_len) {
    if (err != nullptr) *err = "trailing-bytes";
    return false;
  }
  *out = std::move(g);
  return true;
}

uint64_t ReasoningGraph::digest_u64() const {
  if (digest_dirty_) {
    cached_digest_ = fnv1a_64(serialize());
    digest_dirty_ = false;
  }
  return cached_digest_;
}

std::string ReasoningGraph::snapshot_sha256() const {
  const std::string s = serialize();
  return sha256_hex_raw(s.data(), s.size());
}

// ---------------------------------------------------------------------------
// Core reasoning modes
// ---------------------------------------------------------------------------

ReasonClaim ReasoningGraph::deduce(std::string_view from,
                                   std::string_view relation,
                                   int64_t query_time) const {
  const int32_t id = find_node(from);
  if (id < 0) {
    ReasonClaim c;
    c.mode = ReasonMode::Deduce;
    c.status = ReasonStatus::Unknown;
    c.query_time = query_time;
    c.explanation = "unknown-source-node:" + std::string(from);
    c.cert_sha256 = compute_claim_cert_sha256(c);
    return c;
  }
  return deduce(id, relation, query_time);
}

ReasonClaim ReasoningGraph::deduce(int32_t from, std::string_view relation,
                                   int64_t query_time) const {
  ReasonClaim out;
  out.mode = ReasonMode::Deduce;
  out.query_time = query_time;
  if (from < 0 || static_cast<size_t>(from) >= nodes_.size()) {
    out.status = ReasonStatus::Invalid;
    out.explanation = "node-out-of-range";
    out.cert_sha256 = compute_claim_cert_sha256(out);
    return out;
  }

  rebuild_adjacency();

  // Check if any direct override/exception from `from` supersedes a defeasible
  // edge on a broader ancestor when a specific relation is requested.
  std::set<std::string> overridden_targets;
  if (config_.enable_defeasible) {
    for (int32_t ei : out_adj_[static_cast<size_t>(from)]) {
      const ReasonEdge& e = edges_[static_cast<size_t>(ei)];
      if (e.retracted) continue;
      std::string pr;
      if (!is_edge_valid(e, query_time, &pr)) {
        if (pr == "overridden") out.defeasible_applied = true;
        continue;
      }
      if (is_override_rel(e.relation)) {
        overridden_targets.insert(node_name(e.to));
      }
    }
  }

  struct State {
    int32_t node = -1;
    int32_t conf_ppm = 0;
    int32_t hops = 0;
    bool matched = false;
    std::vector<int32_t> path_nodes;
    std::vector<int32_t> path_edges;
    bool operator<(const State& o) const {
      if (conf_ppm != o.conf_ppm) return conf_ppm < o.conf_ppm;
      if (hops != o.hops) return hops > o.hops;
      return node > o.node;
    }
  };

  std::priority_queue<State> pq;
  State start;
  start.node = from;
  start.conf_ppm = kPpmOne;
  start.hops = 0;
  start.matched = false;
  start.path_nodes.push_back(from);
  pq.push(std::move(start));

  bool have_best = false;
  State best;
  std::unordered_map<uint64_t, int32_t> best_seen;

  while (!pq.empty()) {
    State cur = pq.top();
    pq.pop();

    if (cur.matched && cur.hops >= 1) {
      if (!have_best || cur.conf_ppm > best.conf_ppm ||
          (cur.conf_ppm == best.conf_ppm && cur.hops < best.hops) ||
          (cur.conf_ppm == best.conf_ppm && cur.hops == best.hops &&
           node_name(cur.node) < node_name(best.node))) {
        best = cur;
        have_best = true;
      }
    }

    if (cur.hops >= config_.hop_budget) continue;

    for (int32_t ei : out_adj_[static_cast<size_t>(cur.node)]) {
      const ReasonEdge& e = edges_[static_cast<size_t>(ei)];
      std::string prune_why;
      if (!is_edge_valid(e, query_time, &prune_why)) {
        if (prune_why == "overridden") {
          out.defeasible_applied = true;
        } else if (prune_why.rfind("expired", 0) == 0 ||
                   prune_why.rfind("not-yet-valid", 0) == 0) {
          out.temporal_pruned = true;
        }
        out.pruned_reasons.push_back(node_name(e.from) + " -" + e.relation +
                                     "-> " + node_name(e.to) + ": " + prune_why);
        continue;
      }

      if (config_.enable_defeasible && e.defeasible && cur.hops >= 1 &&
          overridden_targets.contains(node_name(e.to))) {
        out.defeasible_applied = true;
        out.pruned_reasons.push_back(node_name(e.from) + " -" + e.relation +
                                     "-> " + node_name(e.to) +
                                     ": overridden-by-specific-rule");
        continue;
      }

      // Cycle detection.
      if (std::find(cur.path_nodes.begin(), cur.path_nodes.end(), e.to) !=
          cur.path_nodes.end()) {
        continue;
      }

      if (!can_traverse_for_target(e.relation, relation)) continue;

      const int32_t next_hops = cur.hops + 1;
      int32_t next_conf = 0;
      if (next_hops == 1) {
        next_conf = e.confidence_ppm;
      } else {
        next_conf = mul_ppm(mul_ppm(cur.conf_ppm, e.confidence_ppm),
                            config_.decay_ppm);
      }
      if (next_conf < config_.min_confidence_ppm) continue;

      const bool now_matched =
          relation.empty() ? true : rel_matches_target(e.relation, relation);

      const uint64_t key = (static_cast<uint64_t>(static_cast<uint32_t>(e.to)) << 32u) |
                           (now_matched ? 1ull : 0ull);
      auto it = best_seen.find(key);
      if (it != best_seen.end() && it->second >= next_conf) {
        continue;
      }
      best_seen[key] = next_conf;

      State nxt;
      nxt.node = e.to;
      nxt.conf_ppm = next_conf;
      nxt.hops = next_hops;
      nxt.matched = now_matched;
      nxt.path_nodes = cur.path_nodes;
      nxt.path_nodes.push_back(e.to);
      nxt.path_edges = cur.path_edges;
      nxt.path_edges.push_back(ei);
      pq.push(std::move(nxt));
    }
  }

  if (!have_best) {
    out.status = out.temporal_pruned ? ReasonStatus::Refused : ReasonStatus::Unknown;
    out.explanation = out.temporal_pruned
                          ? "all-candidate-paths-temporally-pruned"
                          : "no-valid-deduction-path";
    out.cert_sha256 = compute_claim_cert_sha256(out);
    return out;
  }

  out.status = ReasonStatus::Ok;
  out.hops = best.hops;
  out.confidence_ppm = best.conf_ppm;
  out.answer = node_name(best.node);
  for (int32_t ei : best.path_edges) {
    out.chain.push_back(make_step(*this, edges_[static_cast<size_t>(ei)]));
  }
  out.citation = fmt_citation(out.chain);
  out.explanation = node_name(from) + " => " + out.answer + " via " +
                    std::to_string(out.hops) + " hop(s)";
  out.cert_sha256 = compute_claim_cert_sha256(out);
  return out;
}

ReasonClaim ReasoningGraph::abduct(std::string_view effect,
                                   int64_t query_time) const {
  const int32_t id = find_node(effect);
  if (id < 0) {
    ReasonClaim c;
    c.mode = ReasonMode::Abduct;
    c.status = ReasonStatus::Unknown;
    c.query_time = query_time;
    c.explanation = "unknown-effect-node:" + std::string(effect);
    c.cert_sha256 = compute_claim_cert_sha256(c);
    return c;
  }
  return abduct(id, query_time);
}

ReasonClaim ReasoningGraph::abduct(int32_t effect, int64_t query_time) const {
  ReasonClaim out;
  out.mode = ReasonMode::Abduct;
  out.query_time = query_time;
  if (effect < 0 || static_cast<size_t>(effect) >= nodes_.size()) {
    out.status = ReasonStatus::Invalid;
    out.explanation = "effect-out-of-range";
    out.cert_sha256 = compute_claim_cert_sha256(out);
    return out;
  }

  rebuild_adjacency();

  struct RevState {
    int32_t node = -1;
    int32_t conf_ppm = 0;
    int32_t hops = 0;
    std::vector<int32_t> path_nodes;
    std::vector<int32_t> path_edges;  // reversed order (effect -> cause)
    bool is_root = false;
  };

  auto has_valid_predecessor = [&](int32_t n) {
    for (int32_t ei : in_adj_[static_cast<size_t>(n)]) {
      const ReasonEdge& e = edges_[static_cast<size_t>(ei)];
      if (!is_abduct_rel(e.relation)) continue;
      if (is_edge_valid(e, query_time)) return true;
    }
    return false;
  };

  std::vector<RevState> candidates;
  std::queue<RevState> q;
  RevState seed;
  seed.node = effect;
  seed.conf_ppm = kPpmOne;
  seed.hops = 0;
  seed.path_nodes.push_back(effect);
  q.push(std::move(seed));

  while (!q.empty()) {
    RevState cur = std::move(q.front());
    q.pop();

    if (cur.hops >= 1) {
      cur.is_root = !has_valid_predecessor(cur.node);
      candidates.push_back(cur);
    }
    if (cur.hops >= config_.hop_budget) continue;

    for (int32_t ei : in_adj_[static_cast<size_t>(cur.node)]) {
      const ReasonEdge& e = edges_[static_cast<size_t>(ei)];
      if (!is_abduct_rel(e.relation)) continue;
      std::string prune_why;
      if (!is_edge_valid(e, query_time, &prune_why)) {
        if (prune_why == "overridden") {
          out.defeasible_applied = true;
        } else if (prune_why.rfind("expired", 0) == 0 ||
                   prune_why.rfind("not-yet-valid", 0) == 0) {
          out.temporal_pruned = true;
        }
        out.pruned_reasons.push_back(node_name(e.from) + " -" + e.relation +
                                     "-> " + node_name(e.to) + ": " + prune_why);
        continue;
      }
      if (std::find(cur.path_nodes.begin(), cur.path_nodes.end(), e.from) !=
          cur.path_nodes.end()) {
        continue;
      }
      const int32_t next_hops = cur.hops + 1;
      const int32_t next_conf =
          (next_hops == 1)
              ? e.confidence_ppm
              : mul_ppm(mul_ppm(cur.conf_ppm, e.confidence_ppm),
                        config_.decay_ppm);
      if (next_conf < config_.min_confidence_ppm) continue;

      RevState nxt;
      nxt.node = e.from;
      nxt.conf_ppm = next_conf;
      nxt.hops = next_hops;
      nxt.path_nodes = cur.path_nodes;
      nxt.path_nodes.push_back(e.from);
      nxt.path_edges = cur.path_edges;
      nxt.path_edges.push_back(ei);
      q.push(std::move(nxt));
    }
  }

  if (candidates.empty()) {
    out.status = out.temporal_pruned ? ReasonStatus::Refused : ReasonStatus::Unknown;
    out.explanation = out.temporal_pruned
                          ? "all-upstream-causes-temporally-pruned"
                          : "no-upstream-cause-found";
    out.cert_sha256 = compute_claim_cert_sha256(out);
    return out;
  }

  std::sort(candidates.begin(), candidates.end(),
            [this](const RevState& a, const RevState& b) {
              if (a.is_root != b.is_root) return a.is_root > b.is_root;
              if (a.conf_ppm != b.conf_ppm) return a.conf_ppm > b.conf_ppm;
              if (a.hops != b.hops) return a.hops > b.hops;
              return node_name(a.node) < node_name(b.node);
            });

  const RevState& best = candidates.front();
  out.status = ReasonStatus::Ok;
  out.answer = node_name(best.node);
  out.hops = best.hops;
  out.confidence_ppm = best.conf_ppm;

  // Store chain in forward causal order: root_cause -> ... -> effect.
  for (size_t i = best.path_edges.size(); i-- > 0;) {
    out.chain.push_back(
        make_step(*this, edges_[static_cast<size_t>(best.path_edges[i])]));
  }
  out.citation = fmt_citation(out.chain);
  out.explanation = "root_cause=" + out.answer + " explains " +
                    node_name(effect) + " in " + std::to_string(out.hops) +
                    " hop(s)";
  // Record alternative distinct hypotheses as provenance notes.
  std::set<std::string> alt_seen;
  alt_seen.insert(out.answer);
  for (size_t i = 1; i < candidates.size() && alt_seen.size() < 6; ++i) {
    const std::string name = node_name(candidates[i].node);
    if (alt_seen.insert(name).second) {
      out.notes.push_back("alt_cause=" + name +
                          " conf_ppm=" + std::to_string(candidates[i].conf_ppm));
    }
  }
  out.cert_sha256 = compute_claim_cert_sha256(out);
  return out;
}

ReasonClaim ReasoningGraph::explain_path(std::string_view from,
                                         std::string_view to,
                                         int64_t query_time) const {
  ReasonClaim out;
  out.mode = ReasonMode::ExplainPath;
  out.query_time = query_time;
  const int32_t src = find_node(from);
  const int32_t dst = find_node(to);
  if (src < 0 || dst < 0) {
    out.status = ReasonStatus::Unknown;
    out.explanation = "unknown-endpoint";
    out.cert_sha256 = compute_claim_cert_sha256(out);
    return out;
  }
  rebuild_adjacency();

  struct PState {
    int32_t node = -1;
    int32_t hops = 0;
    int32_t conf_ppm = 0;
    std::vector<int32_t> path_nodes;
    std::vector<int32_t> path_edges;
    bool operator<(const PState& o) const {
      if (hops != o.hops) return hops > o.hops;
      if (conf_ppm != o.conf_ppm) return conf_ppm < o.conf_ppm;
      return node > o.node;
    }
  };

  std::priority_queue<PState> pq;
  PState s0;
  s0.node = src;
  s0.hops = 0;
  s0.conf_ppm = kPpmOne;
  s0.path_nodes.push_back(src);
  pq.push(std::move(s0));

  std::vector<int32_t> best_hops(nodes_.size(), INT32_MAX);
  std::vector<int32_t> best_conf(nodes_.size(), -1);
  best_hops[static_cast<size_t>(src)] = 0;
  best_conf[static_cast<size_t>(src)] = kPpmOne;

  while (!pq.empty()) {
    PState cur = pq.top();
    pq.pop();
    if (cur.node == dst && cur.hops >= 1) {
      out.status = ReasonStatus::Ok;
      out.answer = node_name(dst);
      out.hops = cur.hops;
      out.confidence_ppm = cur.conf_ppm;
      for (int32_t ei : cur.path_edges) {
        out.chain.push_back(make_step(*this, edges_[static_cast<size_t>(ei)]));
      }
      out.citation = fmt_citation(out.chain);
      out.explanation = "witness path of " + std::to_string(out.hops) +
                        " hop(s) from " + node_name(src) + " to " +
                        node_name(dst);
      out.cert_sha256 = compute_claim_cert_sha256(out);
      return out;
    }
    if (cur.hops >= config_.hop_budget) continue;

    for (int32_t ei : out_adj_[static_cast<size_t>(cur.node)]) {
      const ReasonEdge& e = edges_[static_cast<size_t>(ei)];
      std::string prune_why;
      if (!is_edge_valid(e, query_time, &prune_why)) {
        if (prune_why == "overridden") out.defeasible_applied = true;
        else if (prune_why.rfind("expired", 0) == 0 ||
                 prune_why.rfind("not-yet-valid", 0) == 0) {
          out.temporal_pruned = true;
        }
        continue;
      }
      if (std::find(cur.path_nodes.begin(), cur.path_nodes.end(), e.to) !=
          cur.path_nodes.end()) {
        continue;
      }
      const int32_t nh = cur.hops + 1;
      const int32_t nc = (nh == 1)
                             ? e.confidence_ppm
                             : mul_ppm(mul_ppm(cur.conf_ppm, e.confidence_ppm),
                                       config_.decay_ppm);
      const size_t ti = static_cast<size_t>(e.to);
      if (nh > best_hops[ti]) continue;
      if (nh == best_hops[ti] && nc <= best_conf[ti]) continue;
      best_hops[ti] = nh;
      best_conf[ti] = nc;

      PState nxt;
      nxt.node = e.to;
      nxt.hops = nh;
      nxt.conf_ppm = nc;
      nxt.path_nodes = cur.path_nodes;
      nxt.path_nodes.push_back(e.to);
      nxt.path_edges = cur.path_edges;
      nxt.path_edges.push_back(ei);
      pq.push(std::move(nxt));
    }
  }

  out.status = out.temporal_pruned ? ReasonStatus::Refused : ReasonStatus::Unknown;
  out.explanation = "no-valid-witness-path";
  out.cert_sha256 = compute_claim_cert_sha256(out);
  return out;
}

ReasonClaim ReasoningGraph::do_intervene(std::string_view target_x,
                                         double x_val,
                                         std::string_view query_y,
                                         int64_t query_time) const {
  ReasonClaim out;
  out.mode = ReasonMode::Intervene;
  out.query_time = query_time;
  const int32_t x = find_node(target_x);
  const int32_t y = find_node(query_y);
  if (x < 0 || y < 0) {
    out.status = ReasonStatus::Unknown;
    out.explanation = "unknown-intervention-or-query-node";
    out.cert_sha256 = compute_claim_cert_sha256(out);
    return out;
  }
  if (!std::isfinite(x_val)) {
    out.status = ReasonStatus::Invalid;
    out.explanation = "non-finite-intervention-value";
    out.cert_sha256 = compute_claim_cert_sha256(out);
    return out;
  }

  const ScmModel scm =
      build_scm(nodes_, edges_, equations_, query_time,
                config_.enable_temporal_pruning);
  if (!scm.valid_dag) {
    out.status = ReasonStatus::Refused;
    out.explanation = "cycle-in-causal-graph";
    out.cert_sha256 = compute_claim_cert_sha256(out);
    return out;
  }

  // Record cut incoming edges into X (graph surgery).
  rebuild_adjacency();
  size_t cut_count = 0;
  for (int32_t ei : in_adj_[static_cast<size_t>(x)]) {
    const ReasonEdge& e = edges_[static_cast<size_t>(ei)];
    if (!is_edge_valid(e, query_time)) continue;
    if (!is_causal_rel(e.relation) && e.relation != "influences" &&
        e.relation != "drives") {
      continue;
    }
    ++cut_count;
    out.notes.push_back("cut_incoming=" + node_name(e.from) + " -" +
                        e.relation + "-> " + node_name(e.to));
  }

  std::vector<int32_t> confounders;
  const bool has_conf = scm_has_confounder(scm, x, y, &confounders);
  for (int32_t cid : confounders) {
    out.notes.push_back("confounder=" + node_name(cid));
  }

  // Observational E[Y | X = x_val] vs Interventional E[Y | do(X = x_val)].
  const double obs_y = eval_observational_conditional(scm, x, x_val, y);
  const std::vector<double> do_vals = eval_scm(scm, scm.u_base, x, x_val);
  const double do_y = do_vals[static_cast<size_t>(y)];

  out.observational_value = obs_y;
  out.interventional_value = do_y;
  out.differential = do_y - obs_y;
  out.answer = fmt_double(do_y);
  out.status = ReasonStatus::Ok;

  // Attach witness causal path X -> ... -> Y if one exists.
  const ReasonClaim path = explain_path(target_x, query_y, query_time);
  if (path.status == ReasonStatus::Ok) {
    out.chain = path.chain;
    out.hops = path.hops;
    out.confidence_ppm = path.confidence_ppm;
    out.citation = path.citation;
  } else {
    out.hops = 0;
    out.confidence_ppm = kPpmOne;
  }

  out.explanation =
      "do(" + std::string(target_x) + "=" + fmt_double(x_val) + ") -> " +
      std::string(query_y) + "=" + fmt_double(do_y) + " (obs=" +
      fmt_double(obs_y) + ", diff=" + fmt_double(out.differential) +
      ", cut_edges=" + std::to_string(cut_count) +
      ", confounded=" + (has_conf ? "true" : "false") + ")";
  out.cert_sha256 = compute_claim_cert_sha256(out);
  return out;
}

ReasonClaim ReasoningGraph::counterfactual_eval(
    const std::vector<ObservedFact>& observed_facts,
    std::string_view intervention_x, double intervention_val,
    std::string_view query_y, int64_t query_time) const {
  ReasonClaim out;
  out.mode = ReasonMode::Counterfactual;
  out.query_time = query_time;
  const int32_t x = find_node(intervention_x);
  const int32_t y = find_node(query_y);
  if (x < 0 || y < 0) {
    out.status = ReasonStatus::Unknown;
    out.explanation = "unknown-intervention-or-query-node";
    out.cert_sha256 = compute_claim_cert_sha256(out);
    return out;
  }
  if (!std::isfinite(intervention_val)) {
    out.status = ReasonStatus::Invalid;
    out.explanation = "non-finite-intervention-value";
    out.cert_sha256 = compute_claim_cert_sha256(out);
    return out;
  }

  const ScmModel scm =
      build_scm(nodes_, edges_, equations_, query_time,
                config_.enable_temporal_pruning);
  if (!scm.valid_dag) {
    out.status = ReasonStatus::Refused;
    out.explanation = "cycle-in-causal-graph";
    out.cert_sha256 = compute_claim_cert_sha256(out);
    return out;
  }

  std::vector<uint8_t> is_obs(scm.n, 0);
  std::vector<double> obs_val(scm.n, 0.0);
  for (const ObservedFact& f : observed_facts) {
    const int32_t nid = find_node(f.node);
    if (nid < 0 || !std::isfinite(f.value)) {
      out.status = ReasonStatus::Invalid;
      out.explanation = "invalid-observed-fact:" + f.node;
      out.cert_sha256 = compute_claim_cert_sha256(out);
      return out;
    }
    is_obs[static_cast<size_t>(nid)] = 1;
    obs_val[static_cast<size_t>(nid)] = f.value;
  }

  // Step 1: Abduction — infer exogenous noise u matching observed factual world.
  std::vector<double> u_abduced = scm.u_base;
  std::vector<double> factual(scm.n, 0.0);
  for (int32_t v : scm.topo) {
    const size_t vi = static_cast<size_t>(v);
    double mech = scm.intercept[vi];
    for (const auto& [p, w] : scm.parents[vi]) {
      mech += w * factual[static_cast<size_t>(p)];
    }
    if (is_obs[vi]) {
      factual[vi] = obs_val[vi];
      u_abduced[vi] = obs_val[vi] - mech;
      out.notes.push_back("abduced_u[" + node_name(v) + "]=" +
                          fmt_double(u_abduced[vi]));
    } else {
      factual[vi] = mech + u_abduced[vi];
    }
  }

  // Step 2 & 3: Action (surgery do(X = x_val)) + Prediction with abduced u.
  const std::vector<double> do_base =
      eval_scm(scm, scm.u_base, x, intervention_val);
  const std::vector<double> cf_vals =
      eval_scm(scm, u_abduced, x, intervention_val);

  const double factual_y = factual[static_cast<size_t>(y)];
  const double do_y = do_base[static_cast<size_t>(y)];
  const double cf_y = cf_vals[static_cast<size_t>(y)];

  out.status = ReasonStatus::Ok;
  out.observational_value = factual_y;
  out.interventional_value = do_y;
  out.counterfactual_value = cf_y;
  out.differential = cf_y - factual_y;
  out.answer = fmt_double(cf_y);

  const ReasonClaim path = explain_path(intervention_x, query_y, query_time);
  if (path.status == ReasonStatus::Ok) {
    out.chain = path.chain;
    out.hops = path.hops;
    out.confidence_ppm = path.confidence_ppm;
    out.citation = path.citation;
  } else {
    out.hops = 0;
    out.confidence_ppm = kPpmOne;
  }

  out.explanation = "counterfactual " + std::string(query_y) + " | do(" +
                    std::string(intervention_x) + "=" +
                    fmt_double(intervention_val) + ") = " + fmt_double(cf_y) +
                    " (factual=" + fmt_double(factual_y) + ", delta=" +
                    fmt_double(out.differential) + ")";
  out.cert_sha256 = compute_claim_cert_sha256(out);
  return out;
}

ReasonClaim ReasoningGraph::inherit_defeasible(std::string_view entity,
                                               std::string_view property,
                                               int64_t query_time) const {
  ReasonClaim out;
  out.mode = ReasonMode::Inherit;
  out.query_time = query_time;
  const int32_t ent = find_node(entity);
  const int32_t prop = find_node(property);
  if (ent < 0 || prop < 0) {
    out.status = ReasonStatus::Unknown;
    out.explanation = "unknown-entity-or-property";
    out.cert_sha256 = compute_claim_cert_sha256(out);
    return out;
  }
  if (!config_.enable_defeasible) {
    out.status = ReasonStatus::Refused;
    out.explanation = "defeasible-reasoning-disabled";
    out.cert_sha256 = compute_claim_cert_sha256(out);
    return out;
  }
  rebuild_adjacency();

  // BFS up taxonomic hierarchy tracking depth and witness edge.
  std::vector<int32_t> depth(nodes_.size(), -1);
  std::vector<int32_t> parent_node(nodes_.size(), -1);
  std::vector<int32_t> parent_edge(nodes_.size(), -1);
  std::queue<int32_t> q;
  depth[static_cast<size_t>(ent)] = 0;
  q.push(ent);
  std::vector<int32_t> ancestors;
  while (!q.empty()) {
    const int32_t u = q.front();
    q.pop();
    ancestors.push_back(u);
    if (depth[static_cast<size_t>(u)] >= config_.hop_budget) continue;
    for (int32_t ei : out_adj_[static_cast<size_t>(u)]) {
      const ReasonEdge& e = edges_[static_cast<size_t>(ei)];
      if (!is_taxonomic_rel(e.relation)) continue;
      if (!is_edge_valid(e, query_time)) {
        out.temporal_pruned = true;
        continue;
      }
      const size_t ti = static_cast<size_t>(e.to);
      if (depth[ti] != -1) continue;
      depth[ti] = depth[static_cast<size_t>(u)] + 1;
      parent_node[ti] = u;
      parent_edge[ti] = ei;
      q.push(e.to);
    }
  }

  struct RuleHit {
    int32_t anc = -1;
    int32_t depth = 0;
    int32_t edge_idx = -1;
    int32_t conf_ppm = 0;
    bool is_exception = false;
  };
  std::vector<RuleHit> defaults;
  std::vector<RuleHit> exceptions;
  for (int32_t anc : ancestors) {
    for (int32_t ei : out_adj_[static_cast<size_t>(anc)]) {
      const ReasonEdge& e = edges_[static_cast<size_t>(ei)];
      if (e.to != prop) continue;
      if (e.retracted) continue;
      std::string pr;
      if (!is_edge_valid(e, query_time, &pr)) {
        if (pr.rfind("expired", 0) == 0 || pr.rfind("not-yet-valid", 0) == 0) {
          out.temporal_pruned = true;
        }
        continue;
      }
      const bool exc = is_override_rel(e.relation) || e.polarity < 0;
      const bool dflt = !exc && is_default_prop_rel(e.relation);
      if (!exc && !dflt) continue;
      RuleHit h{anc, depth[static_cast<size_t>(anc)], ei, e.confidence_ppm, exc};
      if (exc) exceptions.push_back(h);
      else defaults.push_back(h);
    }
  }

  auto rule_less = [](const RuleHit& a, const RuleHit& b) {
    if (a.depth != b.depth) return a.depth < b.depth;
    if (a.conf_ppm != b.conf_ppm) return a.conf_ppm > b.conf_ppm;
    return a.anc < b.anc;
  };
  std::sort(defaults.begin(), defaults.end(), rule_less);
  std::sort(exceptions.begin(), exceptions.end(), rule_less);

  auto build_chain = [&](const RuleHit& hit) {
    std::vector<int32_t> tax_edges;
    int32_t cur = hit.anc;
    while (cur != ent && cur >= 0) {
      const int32_t pe = parent_edge[static_cast<size_t>(cur)];
      if (pe < 0) break;
      tax_edges.push_back(pe);
      cur = parent_node[static_cast<size_t>(cur)];
    }
    std::reverse(tax_edges.begin(), tax_edges.end());
    for (int32_t ei : tax_edges) {
      out.chain.push_back(make_step(*this, edges_[static_cast<size_t>(ei)]));
    }
    out.chain.push_back(
        make_step(*this, edges_[static_cast<size_t>(hit.edge_idx)]));
    out.hops = static_cast<int32_t>(out.chain.size());
    out.citation = fmt_citation(out.chain);
  };

  if (defaults.empty() && exceptions.empty()) {
    out.status = ReasonStatus::Unknown;
    out.explanation = "no-default-or-exception-found";
    out.cert_sha256 = compute_claim_cert_sha256(out);
    return out;
  }

  if (defaults.empty()) {
    const RuleHit& ex = exceptions.front();
    build_chain(ex);
    out.status = ReasonStatus::Ok;
    out.defeasible_applied = true;
    out.confidence_ppm = ex.conf_ppm;
    out.answer = "false";
    out.explanation = "blocked by explicit exception on " + node_name(ex.anc);
    out.cert_sha256 = compute_claim_cert_sha256(out);
    return out;
  }

  const RuleHit& best_def = defaults.front();
  if (!exceptions.empty()) {
    const RuleHit& best_ex = exceptions.front();
    if (best_ex.depth < best_def.depth) {
      build_chain(best_ex);
      out.status = ReasonStatus::Ok;
      out.defeasible_applied = true;
      out.confidence_ppm = best_ex.conf_ppm;
      out.answer = "false";
      out.explanation = "default on " + node_name(best_def.anc) +
                        " overridden by more specific exception on " +
                        node_name(best_ex.anc);
      out.notes.push_back("overridden_default_from=" + node_name(best_def.anc));
      out.cert_sha256 = compute_claim_cert_sha256(out);
      return out;
    }
    if (best_ex.depth == best_def.depth) {
      const ReasonEdge& ex_edge = edges_[static_cast<size_t>(best_ex.edge_idx)];
      if (ex_edge.relation == "overrides" ||
          ex_edge.relation == "exception" ||
          ex_edge.relation == "unless_exception") {
        build_chain(best_ex);
        out.status = ReasonStatus::Ok;
        out.defeasible_applied = true;
        out.confidence_ppm = best_ex.conf_ppm;
        out.answer = "false";
        out.explanation = "explicit override on " + node_name(best_ex.anc) +
                          " defeats same-depth default";
        out.cert_sha256 = compute_claim_cert_sha256(out);
        return out;
      }
      build_chain(best_def);
      out.status = ReasonStatus::Conflict;
      out.conflict = "default-and-exception-equal-specificity";
      out.answer = "conflict";
      out.confidence_ppm = best_def.conf_ppm;
      out.explanation = "competing default and exception at depth " +
                        std::to_string(best_def.depth);
      out.cert_sha256 = compute_claim_cert_sha256(out);
      return out;
    }
    // Exception is more general than default -> default wins.
    out.defeasible_applied = true;
    out.notes.push_back("ignored_general_exception_from=" +
                        node_name(best_ex.anc));
  }

  build_chain(best_def);
  out.status = ReasonStatus::Ok;
  out.confidence_ppm = best_def.conf_ppm;
  out.answer = "true";
  out.explanation = "inherited " + std::string(property) + " from " +
                    node_name(best_def.anc) + " (depth=" +
                    std::to_string(best_def.depth) + ")";
  out.cert_sha256 = compute_claim_cert_sha256(out);
  return out;
}

ReasonClaim ReasoningGraph::analogy_transfer(std::string_view src_a,
                                             std::string_view src_b,
                                             std::string_view dst_c,
                                             int64_t query_time) const {
  ReasonClaim out;
  out.mode = ReasonMode::Analogy;
  out.query_time = query_time;
  const int32_t a = find_node(src_a);
  const int32_t b = find_node(src_b);
  const int32_t c = find_node(dst_c);
  if (a < 0 || b < 0 || c < 0) {
    out.status = ReasonStatus::Unknown;
    out.explanation = "unknown-analogy-node";
    out.cert_sha256 = compute_claim_cert_sha256(out);
    return out;
  }
  rebuild_adjacency();

  // Gather valid direct relations A -> B.
  struct RelTpl {
    std::string relation;
    int32_t conf_ppm = 0;
  };
  std::vector<RelTpl> tpls;
  for (int32_t ei : out_adj_[static_cast<size_t>(a)]) {
    const ReasonEdge& e = edges_[static_cast<size_t>(ei)];
    if (e.to != b) continue;
    if (!is_edge_valid(e, query_time)) continue;
    tpls.push_back({e.relation, e.confidence_ppm});
  }
  if (tpls.empty()) {
    out.status = ReasonStatus::Unknown;
    out.explanation = "no-direct-relation-between-source-pair";
    out.cert_sha256 = compute_claim_cert_sha256(out);
    return out;
  }

  auto role_sig = [&](int32_t node) {
    std::set<std::string> sig;
    for (int32_t ei : out_adj_[static_cast<size_t>(node)]) {
      const ReasonEdge& e = edges_[static_cast<size_t>(ei)];
      if (!is_edge_valid(e, query_time)) continue;
      sig.insert("out:" + e.relation);
    }
    for (int32_t ei : in_adj_[static_cast<size_t>(node)]) {
      const ReasonEdge& e = edges_[static_cast<size_t>(ei)];
      if (!is_edge_valid(e, query_time)) continue;
      sig.insert("in:" + e.relation);
    }
    return sig;
  };
  auto jaccard_ppm = [](const std::set<std::string>& s1,
                        const std::set<std::string>& s2) {
    if (s1.empty() && s2.empty()) return 0;
    size_t both = 0;
    for (const auto& x : s1) {
      if (s2.contains(x)) ++both;
    }
    const size_t uni = s1.size() + s2.size() - both;
    return uni == 0 ? 0
                    : static_cast<int32_t>((both * static_cast<size_t>(kPpmOne)) / uni);
  };

  const auto sig_b = role_sig(b);
  int32_t best_score = -1;
  int32_t best_edge = -1;
  std::string best_rel;
  for (const RelTpl& tpl : tpls) {
    for (int32_t ei : out_adj_[static_cast<size_t>(c)]) {
      const ReasonEdge& e = edges_[static_cast<size_t>(ei)];
      if (!is_edge_valid(e, query_time)) continue;
      if (e.relation != tpl.relation) continue;
      const int32_t rel_conf = mul_ppm(tpl.conf_ppm, e.confidence_ppm);
      const int32_t sim = jaccard_ppm(sig_b, role_sig(e.to));
      const int32_t score = (rel_conf * 7 + sim * 3) / 10;
      if (score > best_score ||
          (score == best_score && best_edge >= 0 &&
           node_name(e.to) < node_name(edges_[static_cast<size_t>(best_edge)].to))) {
        best_score = score;
        best_edge = ei;
        best_rel = tpl.relation;
      }
    }
  }

  if (best_edge < 0) {
    out.status = ReasonStatus::Unknown;
    out.explanation = "no-target-satisfies-transferred-relation";
    out.cert_sha256 = compute_claim_cert_sha256(out);
    return out;
  }

  const ReasonEdge& we = edges_[static_cast<size_t>(best_edge)];
  out.status = ReasonStatus::Ok;
  out.answer = node_name(we.to);
  out.hops = 1;
  out.confidence_ppm = we.confidence_ppm;
  out.chain.push_back(make_step(*this, we));
  out.citation = fmt_citation(out.chain);
  out.explanation = std::string(src_a) + ":" + std::string(src_b) + " :: " +
                    std::string(dst_c) + ":" + out.answer +
                    " via relation=" + best_rel;
  // Report structural disanalogies between A and C.
  const auto sig_a = role_sig(a);
  const auto sig_c = role_sig(c);
  for (const auto& r : sig_a) {
    if (!sig_c.contains(r)) out.notes.push_back("unmapped_left_role=" + r);
  }
  out.cert_sha256 = compute_claim_cert_sha256(out);
  return out;
}

std::vector<ReasonClaim> ReasoningGraph::batch_deduce(
    std::string_view relation, const std::vector<std::string>& from_nodes,
    int64_t query_time) const {
  std::vector<ReasonClaim> results;
  results.reserve(from_nodes.size());
  for (const std::string& name : from_nodes) {
    results.push_back(deduce(name, relation, query_time));
  }
  return results;
}

// ---------------------------------------------------------------------------
// Independent fail-closed certificate verifier
// ---------------------------------------------------------------------------

VerifyResult ReasoningGraph::verify_certificate(const ReasonClaim& claim,
                                                int64_t query_time) const {
  VerifyResult v;
  const int64_t eff_time = (query_time >= 0) ? query_time : claim.query_time;

  // 1. Check SHA-256 binding first — catches ANY single-field tamper.
  if (claim.cert_sha256.size() != 64u) {
    v.code = "digest-mismatch";
    v.detail = "missing-or-malformed-cert-sha256";
    return v;
  }
  const std::string recomputed = compute_claim_cert_sha256(claim);
  if (recomputed != claim.cert_sha256) {
    v.code = "digest-mismatch";
    v.detail = "claim-fields-do-not-match-cert-sha256";
    return v;
  }

  // 2. Only Ok claims can serve as verified proofs.
  if (claim.status != ReasonStatus::Ok) {
    v.code = "invalid-status";
    v.detail = std::string("claim status is ") + reason_status_name(claim.status);
    return v;
  }

  // 3. Structural chain checks.
  const bool chain_optional =
      (claim.mode == ReasonMode::Intervene ||
       claim.mode == ReasonMode::Counterfactual);
  if (claim.chain.empty() && !chain_optional) {
    v.code = "empty-chain";
    v.detail = "proof claim carries no edges";
    return v;
  }

  for (size_t i = 0; i < claim.chain.size(); ++i) {
    const ChainStep& st = claim.chain[i];
    if (st.from < 0 || static_cast<size_t>(st.from) >= nodes_.size() ||
        st.to < 0 || static_cast<size_t>(st.to) >= nodes_.size()) {
      v.code = "missing-node";
      v.failed_step = static_cast<int32_t>(i);
      v.detail = "step endpoint id out of bounds";
      return v;
    }
    if (node_name(st.from) != st.from_name || node_name(st.to) != st.to_name) {
      v.code = "node-name-mismatch";
      v.failed_step = static_cast<int32_t>(i);
      v.detail = "step endpoint name does not match graph node table";
      return v;
    }
    if (i > 0 && claim.chain[i - 1].to != st.from) {
      v.code = "broken-chain";
      v.failed_step = static_cast<int32_t>(i);
      v.detail = "step does not connect to previous terminal node";
      return v;
    }

    // Locate matching live edge in graph.
    bool found_any = false;
    bool expired_only = false;
    bool overridden_only = false;
    bool source_mismatch = false;
    bool line_mismatch = false;
    bool conf_mismatch = false;
    bool verified_edge = false;

    for (const ReasonEdge& e : edges_) {
      if (e.retracted) continue;
      if (e.from != st.from || e.to != st.to || e.relation != st.relation) {
        continue;
      }
      found_any = true;
      std::string why;
      if (!is_edge_valid(e, eff_time, &why)) {
        if (why == "overridden") overridden_only = true;
        else expired_only = true;
        continue;
      }
      if (e.source != st.source) {
        source_mismatch = true;
        continue;
      }
      if (e.line != st.line) {
        line_mismatch = true;
        continue;
      }
      if (e.confidence_ppm != st.confidence_ppm) {
        conf_mismatch = true;
        continue;
      }
      verified_edge = true;
      break;
    }

    if (!verified_edge) {
      v.failed_step = static_cast<int32_t>(i);
      if (!found_any) {
        v.code = "missing-edge";
        v.detail = "edge absent or retracted in graph";
      } else if (expired_only && !source_mismatch && !line_mismatch) {
        v.code = "expired-edge";
        v.detail = "edge expired at query_time=" + std::to_string(eff_time);
      } else if (overridden_only && !source_mismatch && !line_mismatch) {
        v.code = "overridden-edge";
        v.detail = "edge is marked overridden";
      } else if (source_mismatch) {
        v.code = "source-mismatch";
        v.detail = "cited source does not match graph edge";
      } else if (line_mismatch) {
        v.code = "line-mismatch";
        v.detail = "cited line does not match graph edge";
      } else if (conf_mismatch) {
        v.code = "confidence-mismatch";
        v.detail = "step confidence does not match graph edge";
      } else {
        v.code = "missing-edge";
        v.detail = "edge failed verification";
      }
      return v;
    }
  }

  // 4. Terminal answer & confidence consistency checks.
  if (!claim.chain.empty()) {
    if (claim.mode == ReasonMode::Deduce ||
        claim.mode == ReasonMode::BatchDeduce ||
        claim.mode == ReasonMode::ExplainPath ||
        claim.mode == ReasonMode::Analogy) {
      if (claim.answer != claim.chain.back().to_name) {
        v.code = "terminal-mismatch";
        v.detail = "answer does not match final chain node";
        return v;
      }
    } else if (claim.mode == ReasonMode::Abduct) {
      if (claim.answer != claim.chain.front().from_name) {
        v.code = "terminal-mismatch";
        v.detail = "abduction answer does not match root cause node";
        return v;
      }
    }

    if (claim.mode == ReasonMode::Deduce ||
        claim.mode == ReasonMode::BatchDeduce ||
        claim.mode == ReasonMode::ExplainPath ||
        claim.mode == ReasonMode::Abduct) {
      int32_t expected_conf = claim.chain.front().confidence_ppm;
      if (claim.mode == ReasonMode::Abduct) {
        expected_conf = claim.chain.back().confidence_ppm;
        for (size_t i = claim.chain.size() - 1; i-- > 0;) {
          expected_conf = mul_ppm(
              mul_ppm(expected_conf, claim.chain[i].confidence_ppm),
              config_.decay_ppm);
        }
      } else {
        for (size_t i = 1; i < claim.chain.size(); ++i) {
          expected_conf = mul_ppm(
              mul_ppm(expected_conf, claim.chain[i].confidence_ppm),
              config_.decay_ppm);
        }
      }
      if (claim.confidence_ppm != expected_conf) {
        v.code = "confidence-mismatch";
        v.detail = "claim confidence does not equal decayed chain product";
        return v;
      }
    }
  }

  v.valid = true;
  v.code = "ok";
  v.detail = "verified";
  return v;
}

// ---------------------------------------------------------------------------
// Natural-language adapter
// ---------------------------------------------------------------------------

size_t ReasoningGraph::ingest_nl_context(std::string_view text,
                                         int64_t /*query_time*/,
                                         std::string_view source) {
  struct Pattern {
    const char* phrase;
    const char* relation;
    bool reverse;
    bool defeasible;
    int8_t polarity;
  };
  static constexpr Pattern kPatterns[] = {
      {" is an exception to ", "exception", false, false, -1},
      {" exception to ", "exception", false, false, -1},
      {" is caused by ", "causes", true, false, 1},
      {" caused by ", "causes", true, false, 1},
      {" is owned by ", "owned_by", false, false, 1},
      {" owned by ", "owned_by", false, false, 1},
      {" is audited by ", "audited_by", false, false, 1},
      {" audited by ", "audited_by", false, false, 1},
      {" is approved by ", "approved_by", false, false, 1},
      {" approved by ", "approved_by", false, false, 1},
      {" is maintained by ", "maintained_by", false, false, 1},
      {" maintained by ", "maintained_by", false, false, 1},
      {" is managed by ", "managed_by", false, false, 1},
      {" managed by ", "managed_by", false, false, 1},
      {" is assigned to ", "assigned_to", false, false, 1},
      {" assigned to ", "assigned_to", false, false, 1},
      {" is a subclass of ", "subclass_of", false, false, 1},
      {" subclass of ", "subclass_of", false, false, 1},
      {" is an instance of ", "instance_of", false, false, 1},
      {" instance of ", "instance_of", false, false, 1},
      {" has property ", "has_property", false, true, 1},
      {" forwards to ", "forwards_to", false, false, 1},
      {" forwarded to ", "forwards_to", false, false, 1},
      {" routes to ", "routes_to", false, false, 1},
      {" routed to ", "routes_to", false, false, 1},
      {" redirects to ", "redirects_to", false, false, 1},
      {" delegates to ", "delegates_to", false, false, 1},
      {" connects to ", "connects_to", false, false, 1},
      {" reports to ", "reports_to", false, false, 1},
      {" results in ", "results_in", false, false, 1},
      {" resulted in ", "results_in", false, false, 1},
      {" depends on ", "depends_on", false, false, 1},
      {" sends to ", "sends_to", false, false, 1},
      {" leads to ", "leads_to", false, false, 1},
      {" led to ", "leads_to", false, false, 1},
      {" overrides ", "overrides", false, false, -1},
      {" supersedes ", "supersedes", false, false, -1},
      {" replaces ", "replaces", false, false, -1},
      {" deprecates ", "deprecates", false, false, -1},
      {" prevents ", "prevents", false, false, -1},
      {" inhibits ", "inhibits", false, false, -1},
      {" blocks ", "blocks", false, false, -1},
      {" cannot ", "cannot", false, false, -1},
      {" triggers ", "triggers", false, false, 1},
      {" triggered ", "triggers", false, false, 1},
      {" produces ", "produces", false, false, 1},
      {" produced ", "produces", false, false, 1},
      {" enables ", "enables", false, false, 1},
      {" enabled ", "enables", false, false, 1},
      {" requires ", "requires", false, false, 1},
      {" includes ", "includes", false, false, 1},
      {" invokes ", "calls", false, false, 1},
      {" calls ", "calls", false, false, 1},
      {" causes ", "causes", false, false, 1},
      {" caused ", "causes", false, false, 1},
      {" breaks ", "breaks", false, false, 1},
      {" broke ", "breaks", false, false, 1},
      {" owns ", "owns", false, false, 1},
      {" audits ", "audits", false, false, 1},
      {" approves ", "approves", false, false, 1},
      {" maintains ", "maintains", false, false, 1},
      {" manages ", "manages", false, false, 1},
      {" normally ", "normally", false, true, 1},
      {" typically ", "typically", false, true, 1},
      {" usually ", "usually", false, true, 1},
      {" extends ", "extends", false, false, 1},
      {" is an ", "is_a", false, false, 1},
      {" is a ", "is_a", false, false, 1},
      {" can ", "can", false, true, 1},
  };

  size_t extracted = 0;
  int32_t lineno = 0;
  size_t at = 0;
  while (at < text.size()) {
    const size_t nl = text.find('\n', at);
    const std::string_view raw_line =
        text.substr(at, nl == std::string_view::npos ? std::string_view::npos : nl - at);
    at = (nl == std::string_view::npos) ? text.size() : nl + 1;
    ++lineno;
    if (trim(raw_line).empty()) continue;

    // Parse line-level metadata tags like [t_valid: 10..20] or [t_valid: 5..open].
    std::string cleaned_line;
    int64_t t_start = 0;
    int64_t t_end = 0;
    bool t_open = true;
    int32_t conf_ppm = 950000;
    std::string src_override;
    parse_bracket_meta(raw_line, &cleaned_line, &t_start, &t_end, &t_open,
                       &conf_ppm, &src_override);

    const std::string eff_source =
        src_override.empty() ? std::string(source) : src_override;

    // Split on sentence delimiters ('.' followed by space/EOL, or ';').
    std::vector<std::string> clauses;
    std::string cur;
    for (size_t i = 0; i < cleaned_line.size(); ++i) {
      const char ch = cleaned_line[i];
      if (ch == ';') {
        if (!trim(cur).empty()) clauses.push_back(trim(cur));
        cur.clear();
      } else if (ch == '.' &&
                 (i + 1 == cleaned_line.size() ||
                  std::isspace(static_cast<unsigned char>(cleaned_line[i + 1])))) {
        if (!trim(cur).empty()) clauses.push_back(trim(cur));
        cur.clear();
      } else {
        cur.push_back(ch);
      }
    }
    if (!trim(cur).empty()) clauses.push_back(trim(cur));

    for (const std::string& clause : clauses) {
      const std::string low = to_lower(clause);
      for (const Pattern& p : kPatterns) {
        const size_t hit = low.find(p.phrase);
        if (hit == std::string::npos) continue;
        const std::string lhs_raw = clause.substr(0, hit);
        const std::string rhs_raw = clause.substr(hit + std::strlen(p.phrase));
        std::string lhs = clean_nl_entity(lhs_raw);
        std::string rhs = clean_nl_entity(rhs_raw);
        if (lhs.empty() || rhs.empty() || lhs == rhs) continue;
        if (lhs.size() > 80 || rhs.size() > 80) continue;

        const std::string& src_ent = p.reverse ? rhs : lhs;
        const std::string& dst_ent = p.reverse ? lhs : rhs;
        add_named_edge(src_ent, dst_ent, p.relation, conf_ppm, eff_source,
                       lineno, p.defeasible, false, t_start, t_end, t_open,
                       1.0, p.polarity);
        ++extracted;
        break;
      }
    }
  }
  return extracted;
}

// ---------------------------------------------------------------------------
// Multi-file C++ Source Bundle Adapter & ABI Conflict Detector
// ---------------------------------------------------------------------------

ReasoningGraph ReasoningGraph::build_from_multifile_sources(
    const std::vector<SourceFileEntry>& files) {
  ReasoningGraph g;

  struct ConstDef {
    std::string name;
    std::string value;
    std::string source;
    int32_t line = 0;
  };
  struct FieldDef {
    std::string type;
    std::string source;
    int32_t line = 0;
  };
  struct EnumDef {
    std::string underlying_type;
    bool has_underlying = false;
    std::string source;
    int32_t line = 0;
  };
  struct StructSig {
    std::string name;
    std::string signature;
    std::vector<std::pair<std::string, std::string>> fields;
    std::string source;
    int32_t line = 0;
  };

  std::unordered_map<std::string, ConstDef> const_defs;
  std::vector<ConstDef> const_redefs;
  std::unordered_map<std::string, FieldDef> field_defs;
  std::unordered_map<std::string, EnumDef> enum_defs;
  std::unordered_map<std::string, StructSig> struct_sigs;
  std::vector<StructSig> all_struct_sigs;
  std::unordered_map<std::string, std::string> struct_base;
  std::unordered_map<std::string, FnMacroDef> fn_macros;

  struct AssertEq {
    std::string symbol;
    std::string expected;
    std::string source;
    int32_t line = 0;
  };
  std::vector<AssertEq> assert_eqs;

  // Pre-pass: strip comments per file, create file nodes, and collect
  // function-like macros across all active (non-#if-0) branches so macro
  // expansion is independent of file ordering.
  std::vector<std::string> stripped_files;
  stripped_files.reserve(files.size());
  for (const SourceFileEntry& f : files) {
    g.add_node(f.path, is_header_path(f.path) ? NodeKind::Header : NodeKind::Entity);
    std::string stripped = strip_comments_preserve_lines(f.content);
    std::vector<PreprocFrame> if_stack;
    size_t at = 0;
    while (at < stripped.size()) {
      const size_t nl = stripped.find('\n', at);
      const std::string raw_line =
          stripped.substr(at, nl == std::string::npos ? std::string::npos : nl - at);
      at = (nl == std::string::npos) ? stripped.size() : nl + 1;
      const std::string line = trim(raw_line);
      if (line.empty()) continue;
      std::string pp_kw, pp_rest;
      if (parse_pp_directive(line, &pp_kw, &pp_rest)) {
        if (handle_pp_conditional(pp_kw, pp_rest, &if_stack)) continue;
        if (!if_stack.empty() && !if_stack.back().cur_active) continue;
        if (pp_kw == "define") {
          std::string mname;
          FnMacroDef mdef;
          if (parse_fn_macro_define(pp_rest, &mname, &mdef)) {
            fn_macros[mname] = std::move(mdef);
          }
        }
      }
    }
    stripped_files.push_back(std::move(stripped));
  }

  for (size_t fi = 0; fi < files.size(); ++fi) {
    const SourceFileEntry& f = files[fi];
    const int32_t file_id = g.find_node(f.path);
    const std::string& stripped = stripped_files[fi];

    std::vector<PreprocFrame> if_stack;
    int32_t brace_depth = 0;
    std::string cur_struct;
    int32_t cur_struct_depth = -1;
    std::vector<std::string> cur_struct_fields;
    std::vector<std::pair<std::string, std::string>> cur_struct_field_vec;
    std::string cur_fn;
    int32_t cur_fn_depth = -1;

    auto register_field = [&](const std::string& sname,
                              const std::string& ftype,
                              const std::string& fname,
                              int32_t lineno) {
      const std::string fq = sname + "::" + fname;
      const int32_t sid = g.add_node(sname, NodeKind::Type);
      const int32_t fid = g.add_node(fq, NodeKind::Variable);
      g.add_edge(sid, fid, "declares_field", kPpmOne, f.path, lineno,
                 false, false, 0, 0, true, 1.0, 1, ftype);
      auto it = field_defs.find(fq);
      if (it != field_defs.end() && it->second.type != ftype) {
        AbiConflict c;
        c.symbol = fq;
        c.relation = "declares_field";
        c.value_a = it->second.type;
        c.source_a = it->second.source;
        c.line_a = it->second.line;
        c.value_b = ftype;
        c.source_b = f.path;
        c.line_b = lineno;
        c.detail = "ABI field type mismatch on " + fq + ": " +
                   it->second.type + " vs " + ftype;
        g.add_conflict(c);
        g.add_named_edge(it->second.source, f.path, "conflicts_with",
                         kPpmOne, f.path, lineno, false, false, 0, 0,
                         true, 1.0, -1, c.detail);
      } else if (it == field_defs.end()) {
        field_defs[fq] = {ftype, f.path, lineno};
      }
    };

    auto finalize_struct = [&](const std::string& sname,
                               const std::vector<std::string>& fstrs,
                               const std::vector<std::pair<std::string, std::string>>& fvec,
                               int32_t lineno) {
      std::string sig;
      for (const std::string& fd : fstrs) {
        if (!sig.empty()) sig += "; ";
        sig += fd;
      }
      StructSig ssig{sname, sig, fvec, f.path, lineno};
      all_struct_sigs.push_back(ssig);
      auto it = struct_sigs.find(sname);
      if (it != struct_sigs.end() && it->second.signature != sig) {
        AbiConflict c;
        c.symbol = sname;
        c.relation = "defines_type";
        c.value_a = it->second.signature;
        c.source_a = it->second.source;
        c.line_a = it->second.line;
        c.value_b = sig;
        c.source_b = f.path;
        c.line_b = lineno;
        c.detail = "ABI struct layout mismatch for " + sname +
                   ": {" + it->second.signature + "} vs {" + sig + "}";
        g.add_conflict(c);
      } else if (it == struct_sigs.end()) {
        struct_sigs[sname] = std::move(ssig);
      }
    };

    auto extract_calls_from_slice = [&](std::string_view raw_slice,
                                        int32_t lineno) {
      const std::string expanded = expand_fn_macros(raw_slice, fn_macros);
      for (size_t i = 0; i < expanded.size(); ++i) {
        if (expanded[i] != '(') continue;
        size_t epos = i;
        while (epos > 0 && std::isspace(static_cast<unsigned char>(expanded[epos - 1]))) {
          --epos;
        }
        size_t bpos = epos;
        while (bpos > 0 && (is_ident_char(expanded[bpos - 1]) || expanded[bpos - 1] == ':')) {
          --bpos;
        }
        if (bpos == epos) continue;
        const std::string callee = expanded.substr(bpos, epos - bpos);
        if (is_cpp_keyword(callee) || callee == cur_fn) continue;
        if (callee.front() >= '0' && callee.front() <= '9') continue;
        const int32_t caller_id = g.add_node(cur_fn, NodeKind::Function);
        const int32_t callee_id = g.add_node(callee, NodeKind::Function);
        g.add_edge(caller_id, callee_id, "calls", kPpmOne, f.path, lineno);
      }
    };

    size_t at = 0;
    int32_t lineno = 0;
    while (at < stripped.size()) {
      const size_t nl = stripped.find('\n', at);
      const std::string raw_line =
          stripped.substr(at, nl == std::string::npos ? std::string::npos : nl - at);
      at = (nl == std::string::npos) ? stripped.size() : nl + 1;
      ++lineno;
      const std::string line = trim(raw_line);
      if (line.empty()) continue;

      // Preprocessor directives (with #if 0 / #else / #endif dead-branch skipping).
      std::string pp_kw, pp_rest;
      if (parse_pp_directive(line, &pp_kw, &pp_rest)) {
        if (handle_pp_conditional(pp_kw, pp_rest, &if_stack)) continue;
        if (!if_stack.empty() && !if_stack.back().cur_active) continue;

        // #include "x" or #include <x>
        if (pp_kw == "include") {
          const size_t q1 = pp_rest.find_first_of("\"<");
          if (q1 != std::string::npos) {
            const char close_ch = (pp_rest[q1] == '"') ? '"' : '>';
            const size_t q2 = pp_rest.find(close_ch, q1 + 1);
            if (q2 != std::string::npos) {
              const std::string inc_raw = pp_rest.substr(q1 + 1, q2 - q1 - 1);
              const std::string resolved = resolve_include_path(inc_raw, files);
              const int32_t inc_id = g.add_node(resolved, NodeKind::Header);
              g.add_edge(file_id, inc_id, "includes", kPpmOne, f.path, lineno);
            }
          }
          continue;
        }

        // #define NAME VALUE (object-like constants; fn-like macros already collected).
        if (pp_kw == "define") {
          std::istringstream iss(pp_rest);
          std::string name, val;
          if ((iss >> name) && std::getline(iss, val)) {
            val = trim(val);
            if (!name.empty() && !val.empty() && name.find('(') == std::string::npos) {
              const int32_t cid = g.add_node(name, NodeKind::Constant);
              g.add_edge(file_id, cid, "abi_constant", kPpmOne, f.path, lineno,
                         false, false, 0, 0, true, 1.0, 1, val);
              if (const_defs.find(name) == const_defs.end()) {
                const_defs[name] = {name, val, f.path, lineno};
              } else {
                const_redefs.push_back({name, val, f.path, lineno});
              }
            }
          }
          continue;
        }
        continue;
      }

      // Skip all code lines inside a suppressed preprocessor branch (#if 0, etc.).
      if (!if_stack.empty() && !if_stack.back().cur_active) continue;

      // static_assert(SYM == VAL, ...) or assert(SYM == VAL)
      if (line.find("static_assert(") != std::string::npos ||
          line.find("assert(") != std::string::npos) {
        const size_t eqeq = line.find("==");
        const size_t lp = line.find('(');
        if (lp != std::string::npos && eqeq != std::string::npos && eqeq > lp) {
          const std::string sym = trim(line.substr(lp + 1, eqeq - lp - 1));
          size_t end_v = eqeq + 2;
          int pdepth = 1;
          while (end_v < line.size()) {
            if (line[end_v] == '(') ++pdepth;
            else if (line[end_v] == ')') {
              --pdepth;
              if (pdepth == 0) break;
            } else if (line[end_v] == ',' && pdepth == 1) {
              break;
            }
            ++end_v;
          }
          const std::string expected = trim(line.substr(eqeq + 2, end_v - (eqeq + 2)));
          if (!sym.empty() && !expected.empty()) {
            assert_eqs.push_back({sym, expected, f.path, lineno});
            const int32_t sid = g.add_node(sym, NodeKind::Constant);
            g.add_edge(file_id, sid, "asserts", kPpmOne, f.path, lineno,
                       false, false, 0, 0, true, 1.0, 1, expected);
          }
        }
      }

      // constexpr / const scalar constant declaration.
      {
        const size_t eq = line.find('=');
        const size_t lp = line.find('(');
        if ((line.find("constexpr ") != std::string::npos ||
             line.find("static const ") != std::string::npos) &&
            line.find("static_assert") == std::string::npos &&
            eq != std::string::npos &&
            (lp == std::string::npos || lp > eq)) {
          const size_t semi = line.find(';', eq);
          const std::string lhs = trim(line.substr(0, eq));
          const std::string val = trim(line.substr(
              eq + 1, (semi == std::string::npos ? line.size() : semi) - (eq + 1)));
          // Last identifier token in lhs is the constant name.
          size_t epos = lhs.size();
          while (epos > 0 && !is_ident_char(lhs[epos - 1])) --epos;
          size_t bpos = epos;
          while (bpos > 0 && is_ident_char(lhs[bpos - 1])) --bpos;
          const std::string cname = lhs.substr(bpos, epos - bpos);
          if (!cname.empty() && !val.empty() && !is_cpp_keyword(cname)) {
            const int32_t cid = g.add_node(cname, NodeKind::Constant);
            g.add_edge(file_id, cid, "abi_constant", kPpmOne, f.path, lineno,
                       false, false, 0, 0, true, 1.0, 1, val);
            if (is_bare_ident(val) && val != cname) {
              g.add_named_edge(cname, val, "alias_of", kPpmOne, f.path, lineno);
            }
            if (const_defs.find(cname) == const_defs.end()) {
              const_defs[cname] = {cname, val, f.path, lineno};
            } else {
              const_redefs.push_back({cname, val, f.path, lineno});
            }
          }
        }
      }

      // enum / enum class / enum struct forward decl or definition.
      {
        std::string ename, utype;
        bool has_utype = false;
        if (parse_enum_decl(line, &ename, &utype, &has_utype)) {
          const int32_t tid = g.add_node(ename, NodeKind::Type);
          g.add_edge(file_id, tid, "defines_type", kPpmOne, f.path, lineno,
                     false, false, 0, 0, true, 1.0, 1, utype);
          auto eit = enum_defs.find(ename);
          if (eit != enum_defs.end()) {
            if (has_utype && eit->second.has_underlying &&
                eit->second.underlying_type != utype) {
              AbiConflict c;
              c.symbol = ename;
              c.relation = "enum_underlying_type";
              c.value_a = eit->second.underlying_type;
              c.source_a = eit->second.source;
              c.line_a = eit->second.line;
              c.value_b = utype;
              c.source_b = f.path;
              c.line_b = lineno;
              c.detail = "conflicting enum underlying type for " + ename + ": " +
                         eit->second.underlying_type + " vs " + utype;
              g.add_conflict(c);
              g.add_named_edge(eit->second.source, f.path, "conflicts_with",
                               kPpmOne, f.path, lineno, false, false, 0, 0,
                               true, 1.0, -1, c.detail);
            } else if (has_utype && !eit->second.has_underlying) {
              eit->second = {utype, true, f.path, lineno};
            }
          } else {
            enum_defs[ename] = {utype, has_utype, f.path, lineno};
          }
          // Update brace depth for multi-line enum body and skip further checks.
          for (char ch : line) {
            if (ch == '{') ++brace_depth;
            else if (ch == '}' && brace_depth > 0) --brace_depth;
          }
          continue;
        }
      }

      // typedef Old New;
      if (line.rfind("typedef ", 0) == 0 && line.find(';') != std::string::npos) {
        const std::string body = trim(line.substr(8, line.find(';') - 8));
        const size_t sp = body.find_last_of(" \t");
        if (sp != std::string::npos) {
          const std::string old_t = canonicalize_type(body.substr(0, sp));
          const std::string new_t = trim(body.substr(sp + 1));
          if (!old_t.empty() && !new_t.empty()) {
            const int32_t tid = g.add_node(new_t, NodeKind::Type);
            g.add_edge(file_id, tid, "defines_type", kPpmOne, f.path, lineno);
            g.add_named_edge(new_t, old_t, "alias_of", kPpmOne, f.path, lineno);
          }
        }
      }

      // using New = Old;
      if (line.rfind("using ", 0) == 0 && line.find('=') != std::string::npos &&
          line.find(';') != std::string::npos) {
        const size_t eq = line.find('=');
        const std::string new_t = trim(line.substr(6, eq - 6));
        const std::string old_t =
            canonicalize_type(line.substr(eq + 1, line.find(';') - eq - 1));
        if (!new_t.empty() && !old_t.empty() && new_t.find(' ') == std::string::npos) {
          const int32_t tid = g.add_node(new_t, NodeKind::Type);
          g.add_edge(file_id, tid, "defines_type", kPpmOne, f.path, lineno);
          g.add_named_edge(new_t, old_t, "alias_of", kPpmOne, f.path, lineno);
        }
      }

      // struct / class declaration (both multi-line and single-line bodies).
      if (line.rfind("struct ", 0) == 0 || line.rfind("class ", 0) == 0) {
        const size_t kw_len = (line.rfind("struct ", 0) == 0) ? 7u : 6u;
        size_t p = kw_len;
        while (p < line.size() && std::isspace(static_cast<unsigned char>(line[p]))) ++p;
        size_t e = p;
        while (e < line.size() && is_ident_char(line[e])) ++e;
        const std::string sname = line.substr(p, e - p);
        const size_t open_br = line.find('{', e);
        const size_t semi_before_br = line.find(';', e);
        const bool is_def = (open_br != std::string::npos) &&
                            (semi_before_br == std::string::npos || open_br < semi_before_br);
        if (!sname.empty() && !is_cpp_keyword(sname) && is_def) {
          const int32_t tid = g.add_node(sname, NodeKind::Type);
          g.add_edge(file_id, tid, "defines_type", kPpmOne, f.path, lineno);
          // Inheritance ": public Base"
          const size_t colon = line.find(':', e);
          if (colon != std::string::npos && colon < open_br) {
            std::string base_part = line.substr(colon + 1, open_br - (colon + 1));
            std::istringstream iss(base_part);
            std::string tok, last_tok;
            while (iss >> tok) {
              if (tok != "public" && tok != "private" &&
                  tok != "protected" && tok != "virtual") {
                last_tok = tok;
              }
            }
            if (!last_tok.empty()) {
              g.add_named_edge(sname, last_tok, "is_a", kPpmOne, f.path, lineno);
              struct_base[sname] = last_tok;
            }
          }
          // Find matching '}' on the same line (single-line struct body).
          int ldepth = 0;
          size_t close_br = std::string::npos;
          for (size_t k = open_br; k < line.size(); ++k) {
            if (line[k] == '{') ++ldepth;
            else if (line[k] == '}') {
              --ldepth;
              if (ldepth == 0) {
                close_br = k;
                break;
              }
            }
          }
          if (close_br != std::string::npos) {
            const std::string body =
                line.substr(open_br + 1, close_br - open_br - 1);
            std::vector<std::string> fstrs;
            std::vector<std::pair<std::string, std::string>> fvec;
            size_t start = 0;
            while (start <= body.size()) {
              const size_t sc = body.find(';', start);
              const std::string_view stmt =
                  std::string_view(body).substr(
                      start, sc == std::string::npos ? std::string::npos : sc - start);
              std::string ftype, fname;
              if (parse_struct_field_stmt(stmt, &ftype, &fname)) {
                register_field(sname, ftype, fname, lineno);
                fstrs.push_back(ftype + " " + fname);
                fvec.push_back({ftype, fname});
              }
              if (sc == std::string::npos) break;
              start = sc + 1;
            }
            finalize_struct(sname, fstrs, fvec, lineno);
            continue;
          }
          cur_struct = sname;
          cur_struct_depth = brace_depth + 1;
          cur_struct_fields.clear();
          cur_struct_field_vec.clear();
          // Also parse any complete member fields on the opening line after '{'.
          if (open_br + 1 < line.size()) {
            const std::string tail = line.substr(open_br + 1);
            size_t start = 0;
            for (;;) {
              const size_t sc = tail.find(';', start);
              if (sc == std::string::npos) break;
              std::string ftype, fname;
              if (parse_struct_field_stmt(
                      std::string_view(tail).substr(start, sc - start),
                      &ftype, &fname)) {
                register_field(cur_struct, ftype, fname, lineno);
                cur_struct_fields.push_back(ftype + " " + fname);
                cur_struct_field_vec.push_back({ftype, fname});
              }
              start = sc + 1;
            }
          }
        }
      }

      // Struct field parsing (when directly inside cur_struct).
      if (!cur_struct.empty() && brace_depth == cur_struct_depth &&
          line.find(';') != std::string::npos) {
        std::string ftype, fname;
        if (parse_struct_field_stmt(line.substr(0, line.find(';')),
                                    &ftype, &fname)) {
          register_field(cur_struct, ftype, fname, lineno);
          cur_struct_fields.push_back(ftype + " " + fname);
          cur_struct_field_vec.push_back({ftype, fname});
        }
      }

      // Function definition / method override detection.
      bool opened_fn_this_line = false;
      size_t fn_open_brace_pos = std::string::npos;
      const size_t lp = line.find('(');
      const size_t rp = (lp != std::string::npos) ? line.find(')', lp) : std::string::npos;
      if (lp != std::string::npos && rp != std::string::npos &&
          line.find('=') == std::string::npos &&
          (cur_fn.empty() || brace_depth == cur_struct_depth)) {
        // Extract identifier immediately before '('.
        size_t epos = lp;
        while (epos > 0 && std::isspace(static_cast<unsigned char>(line[epos - 1]))) {
          --epos;
        }
        size_t bpos = epos;
        while (bpos > 0 && (is_ident_char(line[bpos - 1]) || line[bpos - 1] == ':')) {
          --bpos;
        }
        const std::string fn_tok = line.substr(bpos, epos - bpos);
        const bool looks_like_fn_header =
            !fn_tok.empty() && !is_cpp_keyword(fn_tok) &&
            bpos > 0 &&
            (line.find('{') != std::string::npos ||
             line.find("override") != std::string::npos);
        if (looks_like_fn_header) {
          const std::string fq_fn =
              (!cur_struct.empty() && brace_depth == cur_struct_depth &&
               fn_tok.find("::") == std::string::npos)
                  ? (cur_struct + "::" + fn_tok)
                  : fn_tok;
          const int32_t fn_id = g.add_node(fq_fn, NodeKind::Function);
          g.add_edge(file_id, fn_id, "defines_fn", kPpmOne, f.path, lineno);

          if (line.find("override") != std::string::npos && !cur_struct.empty()) {
            auto bit = struct_base.find(cur_struct);
            if (bit != struct_base.end()) {
              const std::string base_fn = bit->second + "::" + fn_tok;
              g.add_named_edge(fq_fn, base_fn, "overrides", kPpmOne, f.path,
                               lineno);
            }
          }
          const size_t ob = line.find('{', rp);
          if (ob != std::string::npos) {
            cur_fn = fq_fn;
            cur_fn_depth = brace_depth + 1;
            opened_fn_this_line = true;
            fn_open_brace_pos = ob;
          }
        }
      }

      // Call-site extraction inside function bodies (with bounded fn-macro expansion).
      if (!cur_fn.empty() && brace_depth >= cur_fn_depth) {
        extract_calls_from_slice(line, lineno);
      } else if (opened_fn_this_line && fn_open_brace_pos + 1 < line.size()) {
        extract_calls_from_slice(
            std::string_view(line).substr(fn_open_brace_pos + 1), lineno);
      }

      // Track brace depth and scope exits.
      for (char ch : line) {
        if (ch == '{') {
          ++brace_depth;
        } else if (ch == '}') {
          if (!cur_fn.empty() && brace_depth == cur_fn_depth) {
            cur_fn.clear();
            cur_fn_depth = -1;
          }
          if (!cur_struct.empty() && brace_depth == cur_struct_depth) {
            finalize_struct(cur_struct, cur_struct_fields,
                            cur_struct_field_vec, lineno);
            cur_struct.clear();
            cur_struct_depth = -1;
            cur_struct_fields.clear();
            cur_struct_field_vec.clear();
          }
          if (brace_depth > 0) --brace_depth;
        }
      }
    }
  }

  // Pass 2a: bounded transitive resolution (up to depth 8) of constant symbols.
  std::unordered_map<std::string, int64_t> resolved_ints;
  for (int pass = 0; pass < 8; ++pass) {
    bool changed = false;
    for (const auto& [name, def] : const_defs) {
      if (resolved_ints.find(name) != resolved_ints.end()) continue;
      const auto v = eval_constexpr_expr(def.value, resolved_ints);
      if (v.has_value()) {
        resolved_ints[name] = *v;
        changed = true;
      }
    }
    if (!changed) break;
  }

  // Pass 2b: check conflicting constant redefinitions after transitive resolution.
  for (const ConstDef& rd : const_redefs) {
    const auto fit = const_defs.find(rd.name);
    if (fit == const_defs.end()) continue;
    const auto va = eval_constexpr_expr(fit->second.value, resolved_ints);
    const auto vb = eval_constexpr_expr(rd.value, resolved_ints);
    bool mismatch = false;
    std::string disp_a = fit->second.value;
    std::string disp_b = rd.value;
    if (va.has_value() && vb.has_value()) {
      mismatch = (*va != *vb);
      disp_a = std::to_string(*va);
      disp_b = std::to_string(*vb);
    } else {
      mismatch = (trim(fit->second.value) != trim(rd.value));
    }
    if (mismatch) {
      AbiConflict c;
      c.symbol = rd.name;
      c.relation = "abi_constant";
      c.value_a = disp_a;
      c.source_a = fit->second.source;
      c.line_a = fit->second.line;
      c.value_b = disp_b;
      c.source_b = rd.source;
      c.line_b = rd.line;
      c.detail = "conflicting constant " + rd.name + ": " + disp_a + " vs " + disp_b;
      g.add_conflict(c);
      g.add_named_edge(fit->second.source, rd.source, "conflicts_with",
                       kPpmOne, rd.source, rd.line, false, false, 0, 0,
                       true, 1.0, -1, c.detail);
    }
  }

  // Pass 2c: compare canonical mirror / layout-alias struct pairs (e.g. Foo vs Foo_Mirror).
  std::unordered_map<std::string, std::vector<const StructSig*>> by_stem;
  for (const StructSig& s : all_struct_sigs) {
    by_stem[canonical_struct_stem(s.name)].push_back(&s);
  }
  std::set<std::pair<std::string, std::string>> seen_mirror_pairs;
  for (const auto& [stem, vec] : by_stem) {
    if (vec.size() < 2) continue;
    for (size_t i = 0; i < vec.size(); ++i) {
      for (size_t j = i + 1; j < vec.size(); ++j) {
        const StructSig* a = vec[i];
        const StructSig* b = vec[j];
        if (a->name == b->name) continue;  // Exact-name already checked.
        const std::pair<std::string, std::string> pkey =
            (a->name < b->name) ? std::make_pair(a->name, b->name)
                                : std::make_pair(b->name, a->name);
        if (!seen_mirror_pairs.insert(pkey).second) continue;
        bool layout_mismatch = (a->fields.size() != b->fields.size());
        std::string diff_detail;
        if (!layout_mismatch) {
          for (size_t k = 0; k < a->fields.size(); ++k) {
            const std::string ta = normalize_int_type_name(a->fields[k].first);
            const std::string tb = normalize_int_type_name(b->fields[k].first);
            if (ta != tb) {
              layout_mismatch = true;
              diff_detail = "field[" + std::to_string(k) + "] " + ta + " (" +
                            a->name + "::" + a->fields[k].second + ") vs " +
                            tb + " (" + b->name + "::" + b->fields[k].second + ")";
              break;
            }
          }
        } else {
          diff_detail = "field count " + std::to_string(a->fields.size()) +
                        " (" + a->name + ") vs " + std::to_string(b->fields.size()) +
                        " (" + b->name + ")";
        }
        if (layout_mismatch) {
          AbiConflict c;
          c.symbol = stem;
          c.relation = "struct_mirror_layout";
          c.value_a = a->signature;
          c.source_a = a->source;
          c.line_a = a->line;
          c.value_b = b->signature;
          c.source_b = b->source;
          c.line_b = b->line;
          c.detail = "ABI mirror layout mismatch for " + a->name + " vs " +
                     b->name + ": " + diff_detail;
          g.add_conflict(c);
          g.add_named_edge(a->source, b->source, "conflicts_with", kPpmOne,
                           b->source, b->line, false, false, 0, 0, true, 1.0,
                           -1, c.detail);
        }
      }
    }
  }

  // Pass 2d: cross-check static_assert/assert equality against resolved constants.
  for (const AssertEq& a : assert_eqs) {
    const auto lhs_int = eval_constexpr_expr(a.symbol, resolved_ints);
    const auto rhs_int = eval_constexpr_expr(a.expected, resolved_ints);
    if (lhs_int.has_value() && rhs_int.has_value()) {
      if (*lhs_int != *rhs_int) {
        std::string src_a = a.source;
        int32_t line_a = a.line;
        auto dit = const_defs.find(a.symbol);
        if (dit != const_defs.end()) {
          src_a = dit->second.source;
          line_a = dit->second.line;
        }
        AbiConflict c;
        c.symbol = a.symbol;
        c.relation = "asserts";
        c.value_a = std::to_string(*lhs_int);
        c.source_a = src_a;
        c.line_a = line_a;
        c.value_b = std::to_string(*rhs_int);
        c.source_b = a.source;
        c.line_b = a.line;
        c.detail = "assert mismatch on " + a.symbol + ": defined=" +
                   c.value_a + " vs asserted=" + c.value_b;
        g.add_conflict(c);
        g.add_named_edge(src_a, a.source, "conflicts_with", kPpmOne,
                         a.source, a.line, false, false, 0, 0, true, 1.0, -1,
                         c.detail);
      }
      continue;
    }
    auto it = const_defs.find(a.symbol);
    if (it == const_defs.end()) continue;
    // Follow symbolic alias chain without flagging undefined external symbols.
    std::string cur_val = it->second.value;
    std::unordered_set<std::string> visited{a.symbol};
    bool is_external_alias = false;
    for (int hop = 0; hop < 8; ++hop) {
      if (!is_bare_ident(cur_val)) break;
      if (!visited.insert(cur_val).second) break;
      const auto nit = const_defs.find(cur_val);
      if (nit == const_defs.end()) {
        is_external_alias = true;
        break;
      }
      cur_val = nit->second.value;
    }
    if (is_external_alias) continue;
    if (cur_val != a.expected) {
      AbiConflict c;
      c.symbol = a.symbol;
      c.relation = "asserts";
      c.value_a = cur_val;
      c.source_a = it->second.source;
      c.line_a = it->second.line;
      c.value_b = a.expected;
      c.source_b = a.source;
      c.line_b = a.line;
      c.detail = "assert mismatch on " + a.symbol + ": defined=" +
                 cur_val + " vs asserted=" + a.expected;
      g.add_conflict(c);
      g.add_named_edge(it->second.source, a.source, "conflicts_with", kPpmOne,
                       a.source, a.line, false, false, 0, 0, true, 1.0, -1,
                       c.detail);
    }
  }

  return g;
}

}  // namespace cyber::reason
