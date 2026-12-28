#pragma once

/* Foundry registry transport + strict response parser.
 *
 * The Foundry is a capability registry, not an egress path.  A transport is
 * injected by the caller; this slice ships only an offline stub that is
 * honestly unavailable.  Nothing here opens a socket, and a failed transport
 * is a typed "NODATA:<reason>" with zero records - never a fabricated result.
 */

#include <string>
#include <string_view>
#include <vector>

namespace cyber::net_search {

/* One capability record from a Foundry registry response. */
struct FoundryRecord {
    std::string capability_key;
    std::string suite;
    std::string source_repo;
    std::string source_commit;
    std::string license;
    std::string clearance_sha256; /* 64-hex */
    bool        quarantined = false;
};

/* Typed fetch+parse result. `ok` is true only when a valid response parsed.
 * Otherwise `nodata` is "NODATA:<reason>" and `records` is empty. */
struct FoundryRegistryResult {
    bool                       ok = false;
    std::vector<FoundryRecord> records;
    std::string                nodata;
};

/* Transport seam.  A networked implementation would sit behind NetRails; the
 * tests inject a fixture transport, never a socket. */
class FoundryTransport {
public:
    virtual ~FoundryTransport() = default;

    /* Honest availability. On false, *why is "NODATA:<reason>". */
    virtual bool available(std::string* why) const = 0;

    /* Fetch a registry document. On failure *error is "NODATA:<reason>". */
    virtual bool fetch(std::string_view query, std::string* body,
                       std::string* error) = 0;
};

/* Strict parser for a Foundry registry document in the FOUNDRY/1 line format:
 *
 *   FOUNDRY/1
 *   record<TAB>capability_key<TAB>suite<TAB>source_repo<TAB>source_commit
 *         <TAB>license<TAB>clearance_sha256(64-hex)<TAB>quarantined(0|1)
 *
 * Empty lines are ignored; every other line must be the header or a
 * TAB-separated record with exactly 8 columns. A missing/unknown header,
 * short/long column count, empty required field, non-64-hex clearance hash or
 * non-0/1 quarantine flag is a typed parse error ("NODATA:parse-error:..."),
 * never a defaulted value; a partially parsed record is never returned. */
FoundryRegistryResult parse_foundry_registry(std::string_view body);

/* Fetch through `transport`, then parse.  An unavailable transport yields
 * "NODATA:transport-unavailable" with zero records. */
FoundryRegistryResult fetch_foundry_registry(FoundryTransport& transport,
                                             std::string_view query);

/* Offline stub: always unavailable, never invents a payload. */
class UnavailableFoundryTransport : public FoundryTransport {
public:
    explicit UnavailableFoundryTransport(std::string reason = "network-unavailable");

    bool available(std::string* why) const override;
    bool fetch(std::string_view query, std::string* body,
               std::string* error) override;

private:
    std::string reason_;
};

} // namespace cyber::net_search
