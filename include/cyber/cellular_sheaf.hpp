#pragma once

// Interned cellular sheaf over the Macro-Architecture Graph (Plan 30 §7.3.2).
//
// A cellular sheaf (G, F, rho) assigns a real vector space F(v) to every vertex,
// F(e) to every edge and a linear restriction map rho_{v<=e}: F(v) -> F(e).
// The 0-coboundary
//
//     (d0 x)_e = rho_{dst<=e}(x_dst) - rho_{src<=e}(x_src)
//
// measures how much a vertex assignment disagrees across each contract edge.
// H^0 = ker(d0) is the space of globally consistent assignments and
// H^1 = ker(d1)/im(d0) is the space of irreducible obstructions (a 2-cell per
// independent graph cycle makes the complex exact on a consistent graph).
//
// Everything here is deterministic and allocation-linear in the graph:
//   - restriction maps are interned by content, so a 300k-edge graph stores one
//     32-bit id per edge endpoint instead of a dense d_e x d_v matrix per edge;
//   - ranks come from one-sided Jacobi SVD, which reports the spectral gap
//     explicitly (gap0, gap1) so a near-singular matrix is never silently
//     rounded into "exactly H^1" (h1_clamped).
//
// The sheaf never claims a number it did not compute: a size that cannot be
// solved densely is a typed `nodata_reason`, never a fabricated zero rank.

#include "cyber/macro_graph.hpp"

#include <cstddef>
#include <cstdint>
#include <map>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace cyber::kg {

// Interned restriction map ID: 300k edges at d=12 consume O(|E|) uint32_t IDs
// instead of O(|E|*d^2) doubles.
using RestrictionMapId = uint32_t;

// One contract edge. `src_node`/`dst_node` are interned vertex ids;
// `rho_src`/`rho_dst` are interned d_e x d_v restriction maps.
struct SheafEdge {
    uint32_t src_node{0};
    uint32_t dst_node{0};
    RestrictionMapId rho_src{0};
    RestrictionMapId rho_dst{0};
};

struct SheafCohomologyReport {
    uint32_t dim_h0{0};  // Global consistent sections
    uint32_t dim_h1{0};  // Cross-plane architectural contradictions / obstructions!
    double   rank_tol{1e-9};
    double   gap0{0.0};  // Smallest nonzero / largest zero singular gap for d0
    double   gap1{0.0};  // Singular gap for d1
    double   complex_error{0.0}; // ||d1 * d0||_max (must be ~0)
    bool     h1_clamped{false};  // True if spectral gap was too small for exact rank
    std::vector<std::string> obstruction_witnesses; // Concrete (plane_a, plane_b, node_id) conflicts
    std::string receipt_sha256;
    // Extension: typed absence when the dense solve exceeds the work cap. Empty
    // on success. `h1_clamped` is true and dim_h0/dim_h1 stay 0 in that case.
    std::string nodata_reason;
};

// O(|E| d^2) assembly + O(n^2 m) one-sided Jacobi rank. The dense solve is
// capped: beyond kMaxDenseEntries the report is a typed NODATA instead of an
// out-of-memory. Assembly (interning + edge bookkeeping) is always linear.
class InternedCellularSheaf {
public:
    // Registers `matrix_row_major` (rows x cols) and returns its interned id.
    // Identical content (including shape) returns the same id.
    // Throws std::invalid_argument when rows*cols != matrix_row_major.size().
    RestrictionMapId intern_map(std::span<const double> matrix_row_major, uint16_t rows,
                                uint16_t cols);

    // Registers a vertex label (used only for obstruction witnesses) and its
    // stalk dimension. Re-interning the same id returns the same node id; the
    // dimension is the maximum ever declared.
    uint32_t intern_node(std::string id, std::string plane = {}, uint16_t dim = 1);

    // Adds one contract edge. Endpoints are auto-registered (label "#<n>") when
    // they were never interned; their stalk dimension grows to the map's column
    // count. Throws std::invalid_argument on an unknown map id or when the two
    // maps do not share a row count (they must land in the same edge stalk).
    void add_edge(const SheafEdge& e);
    void add_edge(const SheafEdge& e, std::string label);

    // Exact numerical ranks with explicit spectral gaps. Never throws.
    SheafCohomologyReport compute_cohomology(double rank_tol = 1e-9) const;

    std::size_t node_count() const noexcept { return nodes_.size(); }
    std::size_t edge_count() const noexcept { return edges_.size(); }
    std::size_t interned_map_count() const noexcept { return maps_.size(); }

    // Clock-free deterministic work counter: one tick per interned node/map and
    // per stored edge. Linear in |V| + |E| by construction (the linear-work
    // gate reads this instead of a wall clock).
    std::uint64_t assembly_ops() const noexcept { return assembly_ops_; }

    const std::string& node_label(uint32_t node) const;
    const std::string& node_plane(uint32_t node) const;
    uint16_t node_dim(uint32_t node) const;
    const std::string& edge_label(std::size_t edge) const;

    // Largest dense d0 matrix (rows*cols doubles) the SVD path will attempt.
    static constexpr std::size_t kMaxDenseEntries = 4'000'000;

private:
    struct Map {
        uint16_t rows = 0;
        uint16_t cols = 0;
        std::vector<double> data;
    };
    struct NodeInfo {
        std::string id;
        std::string plane;
        uint16_t dim = 0;
    };
    struct StoredEdge {
        SheafEdge edge;
        std::string label;
    };

    std::vector<Map> maps_;
    std::vector<NodeInfo> nodes_;
    std::vector<StoredEdge> edges_;
    std::map<std::string, RestrictionMapId, std::less<>> map_ids_;
    std::map<std::string, uint32_t, std::less<>> node_ids_;
    std::uint64_t assembly_ops_ = 0;
};

// Projects a MAG into the observed-support sheaf and solves it:
//   F(v) = R^1, F(e) = R^1, rho_{v<=e} = 1 when v's evidence is Observed else 0.
// H^1 therefore counts contract channels the observed architecture cannot span
// (an unobserved endpoint collapses its coordinate). Contradicts edges keep a
// shared 1-D channel; the MAG's own contradictions() still reports them.
// Witnesses are the highest-energy edges of a harmonic 1-cochain that is not a
// coboundary, formatted plane_a|plane_b|node_a|node_b|edge|residual.
SheafCohomologyReport compute_mag_cohomology(const arch::MacroArchGraph& mag,
                                             double rank_tol = 1e-9);

// ============================================================================
// Workspace interface sheaf
// ============================================================================
//
// A sheaf over the workspace graph G = (V, E):
//   V = files/modules, E = interface relations (include / import / API use);
//   F(v) = R^d is the interface-fact stalk of a file (d = stalk_dim, default 4);
//   F(e) = R^{d_e} carries the channels the declared relation identifies, with
//          rho_{u<=e} / rho_{v<=e} the coordinate selectors of a channel pair.
//
// The coboundary is (d0 x)_e = rho_{v<=e} x_v - rho_{u<=e} x_u, so H0 = ker d0.
// Each independent graph cycle gets a 2-cell only when the relation is
// composable around it (the coordinate transport returns to where it started).
// A non-composable cycle is a *broken cycle*: it is reported by name and never
// filled with a face, so its defect survives in H1 = ker d1 / im d0. Ranks are
// exact integers: rank d0 = |coordinate copies| - |components| of the copy
// graph (d0 is an oriented incidence matrix), rank d1 = the number of
// independent, injective face rows. Everything is O(|V| d + |E| d_e) sparse.
//
// A `WorkspaceSheafReport` with `exact == false` is a typed NODATA: it never
// claims a dimension it did not prove. Incremental reports cache per connected
// component and are checked for exactness against the full batch recompute.

inline constexpr uint16_t kWorkspaceStalkDim = 4;

// The default stalk coordinates. They are labels for the interface facts a file
// publishes; the cohomology only depends on the declared relation, but the
// dimension and the values are carried so a report can name what it compared.
enum class InterfaceFacet : uint16_t {
    ExportedSignature = 0,  // hash of the exported symbol signatures
    TypeLayout = 1,         // hash of the public type layout
    ContractId = 2,         // declared contract identifier
    AbiFingerprint = 3,     // ABI fingerprint
};

struct FileInterfaceFacts {
    std::string file;                // node id (path or module name)
    std::string module;              // module / plane label
    std::vector<std::uint64_t> facets;  // one value per stalk coordinate (0 = absent)
};

// A directed interface relation from -> to. `pairs` is the declared
// compatibility relation as (from coordinate, to coordinate) identifications.
// Empty means the identity on every coordinate (a plain include/API use).
struct InterfaceLink {
    std::string from;
    std::string to;
    std::string label;
    std::vector<std::pair<uint16_t, uint16_t>> pairs;
};

// A graph cycle around which the declared relation does not compose. `files`
// are the endpoints of `links`, sorted and unique; `minimal` is true only when
// every proper subset was proved to have H1 == 0.
struct BrokenCycle {
    std::vector<std::string> files;
    std::vector<std::string> links;
    bool minimal{true};
    std::string detail;
};

// Exact integer dual certificate for a WorkspaceSheaf H^1 obstruction:
//   cocycle_y  is an integer 1-cochain in ker(d1) over the canonical C^1 order
//              (links sorted by label, then each link's effective pair order);
//   dual_phi   is an integer linear functional on C^1 satisfying phi o d0 == 0
//              and phi(cocycle_y) == 1, proving cocycle_y not in im(d0) in
//              O(nnz) exact arithmetic (__int128 accumulators, overflow-checked).
struct SheafDualCertificate {
    std::vector<int64_t> cocycle_y;
    std::vector<int64_t> dual_phi;
    std::vector<std::string> witness_cycle; // Sorted unique link labels in dual cycle support
    bool is_proven_minimum{false};          // True iff minimality_label == "PROVEN_MINIMUM"
    bool exact_verified{false};
    std::string minimality_label;    // "LOCALLY_SHORTENED" | "PROVEN_MINIMUM"
    std::string certificate_sha256;
};

struct SheafAdmmConfig {
    double rho{1.0};
    uint32_t max_iters{200};
    double abs_tol{1e-6};
    double rel_tol{1e-4};
};

// Advisory continuous consensus relaxation result. Strictly subordinate to exact
// integer H^1 == 0: when exact_dim_h1 > 0, override_blocked is always true and
// status is "BLOCKED_BY_EXACT_H1".
struct SheafAdmmReport {
    bool advisory_only{true};
    bool exact_h1_zero{false};
    bool override_blocked{false};
    uint32_t exact_dim_h1{0};
    bool converged{false};
    uint32_t iters{0};
    double primal_residual{0.0};
    double dual_residual{0.0};
    double objective{0.0};
    std::vector<double> consensus_x;
    std::string status; // "ADVISORY_CONVERGED" | "ADVISORY_NONCONVERGED" | "BLOCKED_BY_EXACT_H1" | "NODATA:..."
};

struct WorkspaceSheafReport {
    uint16_t stalk_dim{0};
    std::uint32_t node_count{0};
    std::uint32_t link_count{0};
    std::uint32_t node_coords{0};
    std::uint32_t edge_coords{0};
    std::uint32_t face_count{0};
    std::uint32_t rank_d0{0};
    std::uint32_t rank_d1{0};
    std::uint32_t dim_h0{0};
    std::uint32_t dim_h1{0};
    std::uint32_t components{0};
    std::uint32_t components_recomputed{0};
    std::uint32_t components_reused{0};
    bool exact{true};          // false: a typed NODATA, dimensions are not proved
    bool incremental{false};   // true when per-component cache results were reused
    bool euler_verified{false};  // dim_h0 - dim_h1 == node_coords - edge_coords + face_count
    std::vector<BrokenCycle> broken_cycles;
    std::string nodata_reason;
    std::string receipt_sha256;
};

// Exact contradiction-gate verdict (REQ-44-07). A PASS requires the exact
// integer H^0/H^1 report with verified Euler audit and dim_h1 == 0. A
// CONTRADICTION requires dim_h1 > 0 plus one or more supplied/derived exact
// integer dual certificates (y, phi) that independently verify against this
// sheaf. Missing/invalid certificates or an inexact report are typed NODATA;
// the advisory Sheaf-ADMM relaxation is never consulted and can never override
// exact H^1.
enum class SheafGateStatus : uint8_t {
    Pass = 0,
    Contradiction = 1,
    NoData = 2,
};

const char* sheaf_gate_status_name(SheafGateStatus status) noexcept;

struct SheafExactGateVerdict {
    SheafGateStatus status{SheafGateStatus::NoData};
    bool accepted{false};
    std::string status_tag;  // "PASS" | "CONTRADICTION" | "NODATA"
    std::string reason;      // "PASS:..." | "CONTRADICTION:..." | "NODATA:..."
    WorkspaceSheafReport report;
    std::vector<SheafDualCertificate> certificates;
    std::uint32_t certificates_verified{0};
    std::string certificate_sha256;  // verified dual cert SHA, or report receipt on PASS
    std::string nodata_reason;
};

struct WorkspaceSheafPatch {
    std::vector<FileInterfaceFacts> upsert_nodes;
    std::vector<std::string> remove_nodes;
    std::vector<InterfaceLink> upsert_links;
    std::vector<std::string> remove_links;
};

struct WorkspacePatchVerdict {
    bool accepted{false};
    std::string reason;  // typed: ACCEPT:... / REFUSE:...
    WorkspaceSheafReport report;
    std::vector<BrokenCycle> broken_cycles;
};

// Undo token for one applied patch: only the touched records are captured.
struct WorkspaceSheafUndo {
    std::vector<FileInterfaceFacts> restore_nodes;
    std::vector<std::string> nodes_that_were_absent;
    std::vector<InterfaceLink> restore_links;
    std::vector<std::string> links_that_were_absent;
    std::uint64_t revision{0};
};

class WorkspaceSheaf {
public:
    explicit WorkspaceSheaf(uint16_t stalk_dim = kWorkspaceStalkDim);

    uint16_t stalk_dim() const noexcept { return stalk_dim_; }
    std::size_t node_count() const noexcept { return nodes_.size(); }
    std::size_t link_count() const noexcept { return links_.size(); }
    std::uint64_t revision() const noexcept { return revision_; }

    // Node/edge mutation. Re-setting an existing key replaces it. `set_link`
    // auto-registers missing endpoints with an all-zero fact stalk (so a patch
    // can add a relation before the file's facts), and rejects malformed
    // channel pairs. Every mutation advances `revision`.
    void set_node(FileInterfaceFacts facts);
    bool remove_node(const std::string& file);
    void set_link(InterfaceLink link);
    bool remove_link(const std::string& label);
    void clear();

    // Incremental report: per connected component, reusing a cached solve when
    // no member node/link changed. Exactness equals the full batch recompute.
    WorkspaceSheafReport report() const;
    // Full batch recompute; ignores the component cache.
    WorkspaceSheafReport full_report() const;

    // Applies `patch`, recomputes only touched connected component(s) via cache,
    // and checks exact parity against full_report() (fail-closed on mismatch).
    WorkspaceSheafReport update_seam_incremental(const WorkspaceSheafPatch& patch);

    // Applies a patch and returns its undo token. `revert` restores exactly the
    // prior records.
    WorkspaceSheafUndo apply(const WorkspaceSheafPatch& patch);
    void revert(const WorkspaceSheafUndo& undo);

    // Patch gate: applies `patch` to a scratch copy and refuses when the result
    // has dim_h1 > 0 (or cannot be proved), naming the minimal broken cycle.
    // Internally consumes gate_exact(): a contradiction refusal requires an
    // independently verified exact integer dual certificate.
    WorkspacePatchVerdict gate(const WorkspaceSheafPatch& patch,
                               std::uint32_t max_named_cycles = 4) const;

    // Exact certificate contradiction gate over this sheaf (no patch).
    // `gate_exact()` derives exact dual certificates via dual_certificates();
    // `gate_exact(supplied)` consumes an explicit certificate set and returns
    // NODATA:sheaf-certificate-missing when supplied is empty on H^1 > 0.
    // Both return typed PASS / CONTRADICTION / NODATA only when the report is
    // numerically exact (exact && euler_verified) and certificates verify.
    SheafExactGateVerdict gate_exact() const;
    SheafExactGateVerdict gate_exact(
        std::span<const SheafDualCertificate> supplied_certificates) const;

    // Builds exact integer dual certificates (y, phi) for broken fundamental
    // cycles / loops that close in the copy graph (proving H^1 > 0). Each
    // returned certificate is independently checked by verify_dual_certificate().
    std::vector<SheafDualCertificate> dual_certificates() const;

    // Largest cycle the minimizer will reduce; longer cycles are named whole
    // with minimal == false (a bound, never a silent truncation).
    static constexpr std::uint32_t kMaxMinimizeLinks = 256;

    friend bool verify_dual_certificate(const WorkspaceSheaf& s,
                                        const SheafDualCertificate& cert);
    friend SheafAdmmReport sheaf_admm_consensus(const WorkspaceSheaf& s,
                                                std::span<const double> initial_x,
                                                const SheafAdmmConfig& cfg);

private:
    struct Node {
        std::string module;
        std::vector<std::uint64_t> facets;
        std::uint64_t revision{0};
    };
    struct Link {
        std::string from;
        std::string to;
        std::vector<std::pair<uint16_t, uint16_t>> pairs;
        std::uint64_t revision{0};
    };
    struct CachedComponent {
        std::uint64_t stamp{0};
        std::uint32_t dim_h0{0};
        std::uint32_t dim_h1{0};
        std::uint32_t rank_d0{0};
        std::uint32_t rank_d1{0};
        std::uint32_t faces{0};
        std::uint32_t edge_coords{0};
        bool exact{true};
        std::vector<BrokenCycle> broken;
    };

    WorkspaceSheafReport compute(bool use_cache) const;

    uint16_t stalk_dim_;
    std::uint64_t revision_ = 0;
    std::map<std::string, Node, std::less<>> nodes_;
    std::map<std::string, Link, std::less<>> links_;
    mutable std::map<std::string, CachedComponent, std::less<>> cache_;
};

// Canonical SHA-256 over (cocycle_y, dual_phi, minimality_label).
std::string sheaf_dual_certificate_sha256(const SheafDualCertificate& cert);

// Independently verifies (y, phi) against `s` in O(nnz) exact integer
// arithmetic: valid minimality label, matching SHA-256 (when non-empty),
// phi o d0 == 0, phi(cocycle_y) == 1, and d1(cocycle_y) == 0 on genuine 2-cells.
bool verify_dual_certificate(const WorkspaceSheaf& s, const SheafDualCertificate& cert);

// Advisory continuous Sheaf-ADMM consensus solver over the WorkspaceSheaf copy
// graph. Strictly subordinate to exact integer cohomology: never overrides H^1 > 0.
SheafAdmmReport sheaf_admm_consensus(const WorkspaceSheaf& s,
                                     std::span<const double> initial_x,
                                     const SheafAdmmConfig& cfg = {});

// ============================================================================
// Workspace interface extraction (semantic restriction maps)
// ============================================================================
//
// The workspace index persists, per symbol, its identity (qname, kind, file,
// line), an opaque legacy signature digest and - when the declaration scan
// produced them - structured interface components (return/parameter types,
// const/noexcept, qualifiers) as canonical JSON plus a versioned digest, plus
// include/import edges.  The bounded deterministic scanner below re-derives
// the same components from source, so a record with no persisted signature is
// still comparable; components the index does not provide (type layout, ABI
// fingerprint, contract id) stay absent (0 / empty): a typed NODATA, never a
// fabricated value.
//
// The interface sheaf assigns one stalk coordinate per distinct qname of a
// file (sorted, so the assignment is exact - no name hashing, no name
// collision), carrying a 64-bit digest of that file's canonical interface for
// the symbol.  Coordinates past every file's symbol count are canaries.  A
// source/header pair is joined by two parallel relations, `decl`
// (header -> source) and `def` (source -> header): a coordinate whose source
// definitions the header declares (a subset, so an overload defined in another
// translation unit is not a mismatch) is identified with itself, a coordinate
// the header does not declare is transported onto a canary, so the two-edge
// cycle is a genuine 2-cell only when declaration and definition agree.  A
// mismatch is therefore a broken cycle contributing one unit of H1 per
// offending symbol.  Agreement is decided on the exact canonical strings; the
// digest is only the carried witness, so a digest collision can never
// fabricate or hide a twist.

// One interface symbol as the workspace index identifies it (`qname`,
// `kind`, `file`, `line`, `signature_sha` are the `symbols` table columns)
// plus the structured signature components (persisted as `signature_json`
// when the declaration scan produced them, re-derived from source otherwise).
struct InterfaceSymbol {
    std::string qname;                 // qualified name
    std::string kind;                  // function / method / class ...
    std::string file;                  // repo-relative path
    std::uint32_t line{0};
    std::string signature_sha;         // opaque index digest
    std::string return_type;           // empty = absent
    std::vector<std::string> param_types;
    bool is_const{false};
    bool is_noexcept{false};
    std::string qualifiers;            // ref/cv qualifiers ("&", "&&", "volatile")
    std::string contract_id;           // empty = absent (index has none)
    std::uint64_t abi_fingerprint{0};  // 0 = absent
    std::uint64_t type_size{0};        // 0 = absent (layout not available)
};

// Canonical comparable interface text of one symbol: every component in a
// fixed order.  Two records for the same qname with equal canonical text are
// the same interface; any differing component makes them different.
std::string canonical_interface(const InterfaceSymbol& symbol);

// ------------------------------------------------------------ type aliases
//
// A type spelling is not a type identity: `fs::path` and
// `std::filesystem::path` name one type, and a project alias
// (`using Handle = int;`) is the same type as its target.  The table below is
// built lexically from `using X = Y;`, `typedef Y X;` and
// `namespace x = y;` declarations (comments and strings already stripped).
// It is an aid to comparison, not a compiler: an alias that is ambiguous
// (declared with two different targets), cyclic, or never terminates is a
// typed NODATA and is never silently declared equal to anything.
struct TypeAliasTable {
    std::map<std::string, std::string, std::less<>> aliases;   // spelling -> target
    std::set<std::string, std::less<>> ambiguous;              // conflicting spellings
    std::set<std::string, std::less<>> namespace_aliases;      // `namespace x = y;`
};

// Per-file alias tables plus the workspace-wide namespace aliases.  A file's
// table is global-overlaid-by-local (local declarations win).  Type aliases
// stay file-local because a lexical scan cannot see their scope; namespace
// aliases (`fs`, ...) are shared because they name a namespace, not a type.
struct WorkspaceAliasIndex {
    TypeAliasTable global;
    std::map<std::string, TypeAliasTable, std::less<>> per_file;
    TypeAliasTable for_file(std::string_view file) const;
};

// Collects alias declarations from one file's text.
void collect_type_aliases(std::string_view file_text, TypeAliasTable& out);

// Collects per-file tables from (file, text) pairs.  The standard
// `fs -> std::filesystem` spelling is supplied when any file includes
// <filesystem> (or "filesystem"), matching the namespace qualification users
// actually write.
WorkspaceAliasIndex collect_workspace_aliases(
    std::span<const std::pair<std::string, std::string>> files);

// Resolves alias spellings in one type to a canonical form.  On success
// `unresolved` is cleared.  When an alias is ambiguous or cyclic the spelling
// that could not be resolved is stored in `unresolved` and the returned text
// is `NODATA:alias-unresolved:<spelling>` - never the original spelling
// pretending to be a type.
std::string resolve_type_aliases(std::string_view type, const TypeAliasTable& aliases,
                                std::string* unresolved = nullptr);

// Alias-aware canonical interface.  `unresolved` is empty on success; when it
// is not, the canonical text carries the typed NODATA marker.
std::string canonical_interface(const InterfaceSymbol& symbol, const TypeAliasTable& aliases,
                                std::string* unresolved = nullptr);

// Bounded, deterministic C++ declaration/definition scanner.  Returns one
// record per declared or defined function (declarations in headers and
// definitions in sources produce the same qname and the same canonical
// components when they agree).  It is a lexical scanner, not a compiler: an
// unparseable construct is skipped, never guessed.
std::vector<InterfaceSymbol> parse_interface_symbols(std::string_view file_text,
                                                     std::string_view file);

// One header/source interface disagreement, with both canonical texts.  The
// list is bounded (kMaxMismatchDetails) so a pathological workspace cannot
// grow it without limit; the counter `mismatched_symbols` is never bounded.
struct InterfaceMismatch {
    std::string header;
    std::string source;
    std::uint32_t header_line{0};
    std::uint32_t source_line{0};
    std::string qname;
    std::string declared;
    std::string defined;
};

struct InterfaceSheafBuild {
    WorkspaceSheafPatch patch;
    std::uint16_t stalk_dim{0};
    bool exact{true};
    std::string nodata_reason;
    std::uint32_t files{0};
    std::uint32_t shared_symbols{0};      // qnames compared across a pair
    std::uint32_t mismatched_symbols{0};  // shared qnames whose interface differs
    std::uint32_t include_links{0};
    std::uint32_t skipped_includes{0};    // no shared symbol: nothing to compare
    std::uint32_t alias_resolved_symbols{0};    // canonical changed by alias resolution
    std::uint32_t alias_unresolved_symbols{0};  // typed NODATA, never compared
    std::vector<std::string> alias_nodata;      // file:line:qname:NODATA:alias-unresolved:<spelling>
    static constexpr std::size_t kMaxMismatchDetails = 4096;
    std::vector<InterfaceMismatch> mismatch_details;
};

// Builds the interface sheaf patch from per-file symbol records and include
// edges (from -> to).  The stalk dimension is chosen from the data: one
// coordinate per qname of the widest file plus one canary per detected
// mismatch.  A source that includes a header is joined by the decl/def pair;
// any other include edge is joined by the identity on the symbols it shares
// with equal interfaces.  Exactness is `false` with a typed reason when the
// data cannot be represented (stalk overflow), never silently truncated.
InterfaceSheafBuild build_interface_sheaf(
    std::span<const InterfaceSymbol> symbols,
    std::span<const std::pair<std::string, std::string>> includes = {});

// Alias-aware variant: each symbol is canonicalised with its file's alias
// table before comparison.  A symbol whose type contains an unresolved alias is
// recorded in `alias_nodata` and excluded from comparison (neither equal nor a
// mismatch).
InterfaceSheafBuild build_interface_sheaf(
    std::span<const InterfaceSymbol> symbols,
    std::span<const std::pair<std::string, std::string>> includes,
    const WorkspaceAliasIndex& aliases);

} // namespace cyber::kg
