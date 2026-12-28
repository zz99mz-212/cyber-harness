#pragma once

#include "cyber/upgrade.hpp"

#include <cstddef>
#include <string>

namespace cyber::upgrade {

/* Result of loading grounded observation sources from a control ledger. Rows
 * with a real 64-hex receipt SHA become anchorable; rows without one stay
 * unanchored and therefore render typed NODATA, never a FACT. An absent or
 * unreadable ledger is typed NODATA, never zero rows treated as health. */
struct SideChatIngestReport {
    std::size_t events = 0;
    std::size_t tasks  = 0;
    std::string status = "NODATA:not-attempted";

    bool ok() const noexcept { return status == "OK"; }
};

/* Read-only ingestion of tasks/events from a control DB into `session`.
 * Emits no writes to the control ledger (mode=ro). */
SideChatIngestReport ingest_control_db_ro(SideChatSession& session,
                                          const std::string& control_db_path);

} // namespace cyber::upgrade
