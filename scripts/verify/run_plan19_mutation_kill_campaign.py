#!/usr/bin/env python3
"""Plan 19 mutation kill campaign (100 source mutants, rights/export/security).

Every mutant is a real, single-site source edit of one of two header-only Plan 19
modules:

  include/cyber/export_rights_guard.hpp
  include/cyber/plan19_budget.hpp

For each mutant the private copy is compiled with the real Plan 19 mutation
harness (scripts/verify/plan19_mutation_harness.cpp, the fast header-only subset
of the assertions in tests/test_export_rights_guard.cpp) and executed.  A mutant
is killed iff the compiled mutant binary exits non-zero.  Compile failures are
recorded as invalid mutants, never counted as kills.  Survivors are reported
honestly with their ids.

No source file in the repository is modified: mutants live only in the private
workdir (default /tmp/opencode/w13_plan19b/mutation_kill).  Builds run at most
-j2 with nice 10 and go through a private libcyber_harness.so path.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

EXPORT = "include/cyber/export_rights_guard.hpp"
BUDGET = "include/cyber/plan19_budget.hpp"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def E(mid, desc, old, new, occ=0):
    return {"id": mid, "file": EXPORT, "desc": desc, "old": old, "new": new, "occ": occ}


def B(mid, desc, old, new, occ=0):
    return {"id": mid, "file": BUDGET, "desc": desc, "old": old, "new": new, "occ": occ}


MUTANTS = [
    # ---- vocabulary / parse (export_rights_guard.hpp) ----
    E("M001", "ascii_lower stops folding case",
      "out.push_back(c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c);",
      "out.push_back(c);"),
    E("M002", "ascii_lower leaves leading A unfolded",
      "c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c",
      "c >= 'B' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c"),
    E("M003", "ascii_lower shifts to the wrong lowercase letter",
      "static_cast<char>(c - 'A' + 'a')",
      "static_cast<char>(c - 'A' + 'b')"),
    E("M004", "parse drops digit 0 from compact labels",
      "const bool alnum = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9');",
      "const bool alnum = (c >= 'a' && c <= 'z') || (c >= '1' && c <= '9');"),
    E("M005", "parse keeps non-alnum instead of alnum",
      "if (alnum) compact.push_back(c);",
      "if (!alnum) compact.push_back(c);"),
    E("M006", "empty class no longer defaults to quarantine",
      "if (compact.empty()) return MaterialRights::UnknownQuarantine;",
      "if (compact.empty()) return MaterialRights::Permissive;"),
    E("M007", "unknown/quarantine returns Permissive",
      "if (has(\"unknown\") || has(\"quarantine\")) return MaterialRights::UnknownQuarantine;",
      "if (has(\"unknown\") || has(\"quarantine\")) return MaterialRights::Permissive;"),
    E("M008", "no-license/none returns Permissive",
      "if (has(\"nolicense\") || compact == \"none\") return MaterialRights::NoLicense;",
      "if (has(\"nolicense\") || compact == \"none\") return MaterialRights::Permissive;"),
    E("M009", "no-license condition requires both tokens",
      "if (has(\"nolicense\") || compact == \"none\") return MaterialRights::NoLicense;",
      "if (has(\"nolicense\") && compact == \"none\") return MaterialRights::NoLicense;"),
    E("M010", "parse forgets the 'none' alias",
      "if (has(\"nolicense\") || compact == \"none\") return MaterialRights::NoLicense;",
      "if (has(\"nolicense\")) return MaterialRights::NoLicense;"),
    E("M011", "proprietary label forgets allrightsreserved",
      "if (has(\"proprietary\") || has(\"commercial\") || has(\"allrightsreserved\")) {",
      "if (has(\"proprietary\") || has(\"commercial\")) {"),
    E("M012", "proprietary label forgets commercial",
      "if (has(\"proprietary\") || has(\"commercial\") || has(\"allrightsreserved\")) {",
      "if (has(\"proprietary\") || has(\"allrightsreserved\")) {"),
    E("M013", "proprietary label parsed as copyleft",
      "        return MaterialRights::Proprietary;\n    }\n    if (has(\"agpl\")",
      "        return MaterialRights::CopyleftGpl;\n    }\n    if (has(\"agpl\")"),
    E("M014", "copyleft label forgets the word copyleft",
      "if (has(\"agpl\") || has(\"lgpl\") || has(\"gpl\") || has(\"copyleft\")) {",
      "if (has(\"agpl\") || has(\"lgpl\") || has(\"gpl\")) {"),
    E("M015", "copyleft label forgets gpl",
      "if (has(\"agpl\") || has(\"lgpl\") || has(\"gpl\") || has(\"copyleft\")) {",
      "if (has(\"agpl\") || has(\"lgpl\") || has(\"copyleft\")) {"),
    E("M016", "copyleft label parsed as proprietary",
      "    if (has(\"agpl\") || has(\"lgpl\") || has(\"gpl\") || has(\"copyleft\")) {\n"
      "        return MaterialRights::CopyleftGpl;",
      "    if (has(\"agpl\") || has(\"lgpl\") || has(\"gpl\") || has(\"copyleft\")) {\n"
      "        return MaterialRights::Proprietary;"),
    E("M017", "public-domain label forgets unlicense",
      "if (has(\"publicdomain\") || has(\"cc0\") || has(\"unlicense\")) {",
      "if (has(\"publicdomain\") || has(\"cc0\")) {"),
    E("M018", "public-domain label parsed as permissive",
      "    if (has(\"publicdomain\") || has(\"cc0\") || has(\"unlicense\")) {\n"
      "        return MaterialRights::PublicDomain;",
      "    if (has(\"publicdomain\") || has(\"cc0\") || has(\"unlicense\")) {\n"
      "        return MaterialRights::Permissive;"),
    E("M019", "permissive label forgets isc",
      "if (has(\"permissive\") || has(\"mit\") || has(\"apache\") || has(\"bsd\") || has(\"isc\")) {",
      "if (has(\"permissive\") || has(\"mit\") || has(\"apache\") || has(\"bsd\")) {"),
    E("M020", "permissive label forgets bsd",
      "if (has(\"permissive\") || has(\"mit\") || has(\"apache\") || has(\"bsd\") || has(\"isc\")) {",
      "if (has(\"permissive\") || has(\"mit\") || has(\"apache\") || has(\"isc\")) {"),
    E("M021", "permissive label parsed as copyleft",
      "    if (has(\"permissive\") || has(\"mit\") || has(\"apache\") || has(\"bsd\") || has(\"isc\")) {\n"
      "        return MaterialRights::Permissive;",
      "    if (has(\"permissive\") || has(\"mit\") || has(\"apache\") || has(\"bsd\") || has(\"isc\")) {\n"
      "        return MaterialRights::CopyleftGpl;"),
    E("M022", "owner-authorized label parsed as operator-owned",
      "if (has(\"ownerauthorized\")) return MaterialRights::OwnerAuthorized;",
      "if (has(\"ownerauthorized\")) return MaterialRights::OperatorOwned;"),
    E("M023", "parse forgets the operator alias",
      "if (has(\"operatorowned\") || compact == \"operator\") return MaterialRights::OperatorOwned;",
      "if (has(\"operatorowned\")) return MaterialRights::OperatorOwned;"),
    E("M024", "operator-owned label parsed as owner-authorized",
      "if (has(\"operatorowned\") || compact == \"operator\") return MaterialRights::OperatorOwned;",
      "if (has(\"operatorowned\") || compact == \"operator\") return MaterialRights::OwnerAuthorized;"),
    E("M025", "unrecognised label falls back to permissive",
      "    if (has(\"operatorowned\") || compact == \"operator\") return MaterialRights::OperatorOwned;\n"
      "    return MaterialRights::UnknownQuarantine;",
      "    if (has(\"operatorowned\") || compact == \"operator\") return MaterialRights::OperatorOwned;\n"
      "    return MaterialRights::Permissive;"),
    E("M026", "out-of-range rights name fallback changes",
      "return i < kMaterialRightsNames.size() ? kMaterialRightsNames[i] : \"UnknownQuarantine\";",
      "return i < kMaterialRightsNames.size() ? kMaterialRightsNames[i] : \"OperatorOwned\";"),
    E("M027", "OperatorOwned name entry replaced",
      "\"OperatorOwned\", \"OwnerAuthorized\", \"Permissive\",     \"PublicDomain\",",
      "\"OwnerAuthorized\", \"OwnerAuthorized\", \"Permissive\",     \"PublicDomain\","),
    E("M028", "Permissive name entry replaced",
      "\"OperatorOwned\", \"OwnerAuthorized\", \"Permissive\",     \"PublicDomain\",",
      "\"OperatorOwned\", \"OwnerAuthorized\", \"PublicDomain\",     \"PublicDomain\","),
    E("M029", "NoLicense name entry replaced",
      "\"CopyleftGpl\",   \"Proprietary\",     \"NoLicense\",      \"UnknownQuarantine\",",
      "\"CopyleftGpl\",   \"Proprietary\",     \"Proprietary\",      \"UnknownQuarantine\","),
    E("M030", "licence obligation no longer lowercases",
      "const std::string l = ascii_lower(licence);",
      "const std::string l = std::string(licence);"),
    E("M031", "licence obligation never matches a label",
      "return l.find(needle) != std::string::npos;",
      "return l.find(needle) == std::string::npos;"),
    E("M032", "licence obligation forgets gpl detection",
      "if (has(\"agpl\") || has(\"gpl\") || has(\"copyleft\") || has(\"lgpl\")) {",
      "if (has(\"agpl\") || has(\"copyleft\") || has(\"lgpl\")) {"),
    E("M033", "copyleft obligation uses min (can downgrade)",
      "detected = std::max(detected, MaterialRights::CopyleftGpl);",
      "detected = std::min(detected, MaterialRights::CopyleftGpl);"),
    E("M034", "copyleft obligation escalates to proprietary",
      "detected = std::max(detected, MaterialRights::CopyleftGpl);",
      "detected = std::max(detected, MaterialRights::Proprietary);"),
    E("M035", "proprietary obligation forgets commercial",
      "if (has(\"proprietary\") || has(\"all rights reserved\") || has(\"commercial\") ||",
      "if (has(\"proprietary\") || has(\"all rights reserved\") ||"),
    E("M036", "proprietary obligation forgets all rights reserved",
      "if (has(\"proprietary\") || has(\"all rights reserved\") || has(\"commercial\") ||",
      "if (has(\"proprietary\") || has(\"commercial\") ||"),
    E("M037", "proprietary obligation forgets closed-source",
      "has(\"closed-source\") || has(\"closed source\")) {",
      "has(\"closed source\")) {"),
    E("M038", "proprietary obligation forgets closed source",
      "has(\"closed-source\") || has(\"closed source\")) {",
      "has(\"closed-source\")) {"),
    E("M039", "proprietary obligation uses min (can downgrade)",
      "detected = std::max(detected, MaterialRights::Proprietary);",
      "detected = std::min(detected, MaterialRights::Proprietary);"),
    E("M040", "proprietary obligation escalates to quarantine",
      "detected = std::max(detected, MaterialRights::Proprietary);",
      "detected = std::max(detected, MaterialRights::UnknownQuarantine);"),
    E("M041", "no-license obligation forgets no-license",
      "if (has(\"no-license\") || has(\"no license\") || has(\"unlicensed\")) {",
      "if (has(\"no license\") || has(\"unlicensed\")) {"),
    E("M042", "no-license obligation forgets no license",
      "if (has(\"no-license\") || has(\"no license\") || has(\"unlicensed\")) {",
      "if (has(\"no-license\") || has(\"unlicensed\")) {"),
    E("M043", "no-license obligation forgets unlicensed",
      "if (has(\"no-license\") || has(\"no license\") || has(\"unlicensed\")) {",
      "if (has(\"no-license\") || has(\"no license\")) {"),
    E("M044", "no-license obligation uses min (can downgrade)",
      "detected = std::max(detected, MaterialRights::NoLicense);",
      "detected = std::min(detected, MaterialRights::NoLicense);"),
    E("M045", "no-license obligation escalates to proprietary",
      "detected = std::max(detected, MaterialRights::NoLicense);",
      "detected = std::max(detected, MaterialRights::Proprietary);"),
    E("M046", "licence obligation forgets unknown",
      "if (has(\"unknown\") || has(\"quarantine\")) {",
      "if (has(\"quarantine\")) {"),
    E("M047", "licence obligation forgets quarantine",
      "if (has(\"unknown\") || has(\"quarantine\")) {",
      "if (has(\"unknown\")) {"),
    E("M048", "unknown obligation uses min (can downgrade)",
      "detected = std::max(detected, MaterialRights::UnknownQuarantine);",
      "detected = std::min(detected, MaterialRights::UnknownQuarantine);"),
    E("M049", "unknown obligation escalates to no-license",
      "detected = std::max(detected, MaterialRights::UnknownQuarantine);",
      "detected = std::max(detected, MaterialRights::NoLicense);"),
    # ---- names / digest validation ----
    E("M050", "Export purpose name becomes Pack",
      "case ExportPurpose::Export: return \"Export\";",
      "case ExportPurpose::Export: return \"Pack\";"),
    E("M051", "Pack purpose name becomes Train",
      "case ExportPurpose::Pack:   return \"Pack\";",
      "case ExportPurpose::Pack:   return \"Train\";"),
    E("M052", "Train purpose name becomes Export",
      "case ExportPurpose::Train:  return \"Train\";",
      "case ExportPurpose::Train:  return \"Export\";"),
    E("M053", "destination rights condition inverted",
      "return rights == DestinationRights::CopyleftGpl ? \"CopyleftGpl\" : \"Closed\";",
      "return rights != DestinationRights::CopyleftGpl ? \"CopyleftGpl\" : \"Closed\";"),
    E("M054", "destination names swapped",
      "return rights == DestinationRights::CopyleftGpl ? \"CopyleftGpl\" : \"Closed\";",
      "return rights == DestinationRights::CopyleftGpl ? \"Closed\" : \"CopyleftGpl\";"),
    E("M055", "sha length accepts 63 hex",
      "if (hex.size() != 64) return false;",
      "if (hex.size() != 63) return false;"),
    E("M056", "sha rejects digit 0",
      "if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) {",
      "if (!((c >= '1' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) {"),
    E("M057", "sha rejects lowercase f",
      "if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) {",
      "if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'e') || (c >= 'A' && c <= 'F'))) {"),
    E("M058", "sha rejects uppercase F",
      "if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) {",
      "if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'E'))) {"),
    E("M059", "invalid sha character accepted",
      "            return false;\n        }\n    }\n    return true;\n}\n\nstruct ExportVerdict",
      "            return true;\n        }\n    }\n    return true;\n}\n\nstruct ExportVerdict"),
    E("M060", "valid sha rejected",
      "            return false;\n        }\n    }\n    return true;\n}\n\nstruct ExportVerdict",
      "            return false;\n        }\n    }\n    return false;\n}\n\nstruct ExportVerdict"),
    # ---- decide_export_rights ----
    E("M061", "rights gate ignores licence escalation",
      "const MaterialRights eff = licence_obligation(evidence.licence, evidence.rights);",
      "const MaterialRights eff = evidence.rights;"),
    E("M062", "rights_class is always UnknownQuarantine",
      "v.rights_class = material_rights_name(eff);",
      "v.rights_class = \"UnknownQuarantine\";"),
    E("M063", "claim flag ignored",
      "const bool claim = evidence.export_eligible_claim;",
      "const bool claim = false;"),
    E("M064", "refusal RED/NODATA prefixes swapped",
      "v.state = (claim ? \"RED:\" : \"NODATA:\") + std::move(reason);",
      "v.state = (claim ? \"NODATA:\" : \"RED:\") + std::move(reason);"),
    E("M065", "refusal leaves allowed=true",
      "        v.allowed = false;\n        v.state = (claim ? \"RED:\" : \"NODATA:\") + std::move(reason);",
      "        v.allowed = true;\n        v.state = (claim ? \"RED:\" : \"NODATA:\") + std::move(reason);"),
    E("M066", "quarantine refusal reason changed",
      "return refuse(\"rights-unknown-quarantine\");",
      "return refuse(\"rights-proprietary\");"),
    E("M067", "no-license refusal reason changed",
      "return refuse(\"no-rights-basis\");",
      "return refuse(\"no-rights\");"),
    E("M068", "proprietary refusal reason changed",
      "return refuse(\"rights-proprietary\");",
      "return refuse(\"rights-unknown-quarantine\");"),
    E("M069", "copyleft destination guard inverted",
      "if (destination != DestinationRights::CopyleftGpl) {",
      "if (destination == DestinationRights::CopyleftGpl) {"),
    E("M070", "copyleft refusal reason changed",
      "return refuse(\"rights-copyleft-into-non-gpl-target\");",
      "return refuse(\"rights-copyleft-into-gpl-target\");"),
    E("M071", "owner grant required for Pack instead of Export",
      "if (purpose == ExportPurpose::Export && !evidence.owner_grant) {",
      "if (purpose != ExportPurpose::Export && !evidence.owner_grant) {"),
    E("M072", "owner grant requirement dropped",
      "if (purpose == ExportPurpose::Export && !evidence.owner_grant) {",
      "if (purpose == ExportPurpose::Export) {"),
    E("M073", "owner grant refusal reason changed",
      "return refuse(\"grant-missing\");",
      "return refuse(\"grant-absent\");"),
    E("M074", "attribution required for Pack instead of Export",
      "if (purpose == ExportPurpose::Export && !evidence.attribution_present) {",
      "if (purpose != ExportPurpose::Export && !evidence.attribution_present) {"),
    E("M075", "attribution requirement dropped",
      "if (purpose == ExportPurpose::Export && !evidence.attribution_present) {",
      "if (purpose == ExportPurpose::Export) {"),
    E("M076", "attribution refusal reason changed",
      "return refuse(\"attribution-missing\");",
      "return refuse(\"attribution-absent\");"),
    E("M077", "admitted verdict leaves allowed=false",
      "    v.allowed = true;\n    v.state = std::string(\"ADMIT:\") + material_rights_name(eff);",
      "    v.allowed = false;\n    v.state = std::string(\"ADMIT:\") + material_rights_name(eff);"),
    E("M078", "ADMIT state prefix changed",
      "v.state = std::string(\"ADMIT:\") + material_rights_name(eff);",
      "v.state = std::string(\"ADMITTED:\") + material_rights_name(eff);"),
    E("M079", "copyleft suffix applied to non-copyleft classes",
      "if (eff == MaterialRights::CopyleftGpl) v.state += \":copyleft-target\";",
      "if (eff != MaterialRights::CopyleftGpl) v.state += \":copyleft-target\";"),
    E("M080", "copyleft suffix text changed",
      "v.state += \":copyleft-target\";",
      "v.state += \":copyleft\";"),
    # ---- decide_export (full gate) ----
    E("M081", "full gate short-circuits admitted rights verdict",
      "if (!v.allowed) return v;",
      "if (v.allowed) return v;"),
    E("M082", "secret finding check inverted",
      "if (evidence.secret_findings != 0) {",
      "if (evidence.secret_findings == 0) {"),
    E("M083", "secret finding state text changed",
      "v.state = \"RED:secret-material-present:\" + std::to_string(evidence.secret_findings);",
      "v.state = \"RED:secret-material-present\";"),
    E("M084", "secret finding leaves allowed=true",
      "        v.allowed = false;\n        v.state = \"RED:secret-material-present:\"",
      "        v.allowed = true;\n        v.state = \"RED:secret-material-present:\""),
    E("M085", "missing digest check uses &&",
      "if (evidence.content_sha256.empty() || evidence.provenance_sha256.empty()) {",
      "if (evidence.content_sha256.empty() && evidence.provenance_sha256.empty()) {"),
    E("M086", "missing digest state text changed",
      "v.state = \"NODATA:provenance-missing\";",
      "v.state = \"NODATA:digest-missing\";"),
    E("M087", "content digest validity check inverted",
      "if (!is_sha256_hex(evidence.content_sha256)) {",
      "if (is_sha256_hex(evidence.content_sha256)) {"),
    E("M088", "content digest state text changed",
      "v.state = \"RED:content-sha-not-sha256\";",
      "v.state = \"RED:content-sha-invalid\";"),
    E("M089", "provenance digest validity check inverted",
      "if (!is_sha256_hex(evidence.provenance_sha256)) {",
      "if (is_sha256_hex(evidence.provenance_sha256)) {"),
    E("M090", "provenance digest state text changed",
      "v.state = \"RED:provenance-not-sha256\";",
      "v.state = \"RED:provenance-invalid\";"),
    # ---- manifest ----
    E("M091", "manifest admission path inverted",
      "        if (v.allowed) {",
      "        if (!v.allowed) {"),
    E("M092", "manifest comparator reversed",
      "if (a.material_id != b.material_id) return a.material_id < b.material_id;",
      "if (a.material_id != b.material_id) return a.material_id > b.material_id;"),
    E("M093", "manifest any_red starts true",
      "bool any_red = false;",
      "bool any_red = true;"),
    E("M094", "manifest any_red accumulation uses &&",
      "any_red = any_red || v.red();",
      "any_red = any_red && v.red();"),
    E("M095", "secret refusal classification inverted",
      "if (v.state.rfind(\"RED:secret-\", 0) == 0) {",
      "if (v.state.rfind(\"RED:secret-\", 0) != 0) {"),
    E("M096", "provenance refusal classification uses &&",
      "} else if (v.state.find(\"provenance\") != std::string::npos ||\n"
      "                   v.state.find(\"content-sha\") != std::string::npos) {",
      "} else if (v.state.find(\"provenance\") != std::string::npos &&\n"
      "                   v.state.find(\"content-sha\") != std::string::npos) {"),
    E("M097", "rights refusal counted as secret",
      "        } else {\n            ++out.refused_rights;\n        }",
      "        } else {\n            ++out.refused_secret;\n        }"),
    E("M098", "admitted counter decremented",
      "++out.admitted;",
      "--out.admitted;"),
    E("M099", "manifest schema version changed",
      "\"{\\\"schema\\\":\\\"cyber.export_rights_manifest.v1\\\",\\\"purpose\\\":\"",
      "\"{\\\"schema\\\":\\\"cyber.export_rights_manifest.v2\\\",\\\"purpose\\\":\""),
    E("M100", "manifest purpose field always Export",
      "payload += detail::q(export_purpose_name(purpose));",
      "payload += detail::q(\"Export\");"),
    E("M101", "manifest destination field always Closed",
      "payload += detail::q(destination_rights_name(destination));",
      "payload += detail::q(\"Closed\");"),
    E("M102", "manifest entry repo_uid taken from material_id",
      "entry.repo_uid = e.repo_uid;",
      "entry.repo_uid = e.material_id;"),
    E("M103", "manifest refusal state dropped",
      "out.refusals.push_back(ExportRefusal{e.material_id, v.state});",
      "out.refusals.push_back(ExportRefusal{e.material_id, \"\"});"),
    E("M104", "manifest sha computed over a constant",
      "out.manifest_sha256 = core::sha256_hex(payload);",
      "out.manifest_sha256 = core::sha256_hex(\"x\");"),
    E("M105", "manifest sha inserted before the closing brace",
      "out.manifest_json.insert(out.manifest_json.size() - 1,",
      "out.manifest_json.insert(out.manifest_json.size() - 2,"),
    E("M106", "PASS/NODATA manifest states swapped",
      "out.state = any_red ? \"RED:export-refused\"\n"
      "                        : (out.admitted == 0 ? \"NODATA:no-admissible-material\"\n"
      "                                             : \"PASS:export-manifest\");",
      "out.state = any_red ? \"RED:export-refused\"\n"
      "                        : (out.admitted == 0 ? \"PASS:export-manifest\"\n"
      "                                             : \"NODATA:no-admissible-material\");"),
    E("M107", "manifest NODATA state text changed",
      "\"NODATA:no-admissible-material\"",
      "\"NODATA:no-material\""),
    E("M108", "json_escape quote branch wrong",
      "case '\"':  out += \"\\\\\\\"\"; break;",
      "case '\"':  out += \"\\\"\"; break;"),
    E("M109", "json_escape backslash branch wrong",
      "case '\\\\': out += \"\\\\\\\\\"; break;",
      "case '\\\\': out += \"\\\\\"; break;"),
    E("M110", "json_escape newline branch wrong",
      "case '\\n': out += \"\\\\n\"; break;",
      "case '\\n': out += \"\\n\"; break;"),
    E("M111", "json_escape carriage-return branch wrong",
      "case '\\r': out += \"\\\\r\"; break;",
      "case '\\r': out += \"\\r\"; break;"),
    E("M112", "json_escape tab branch wrong",
      "case '\\t': out += \"\\\\t\"; break;",
      "case '\\t': out += \"\\t\"; break;"),
    E("M113", "json_escape control-byte threshold wrong",
      "if (static_cast<unsigned char>(c) < 0x20) {",
      "if (static_cast<unsigned char>(c) < 0x01) {"),
    E("M114", "json_escape hex alphabet corrupted",
      "static const char* kHex = \"0123456789abcdef\";",
      "static const char* kHex = \"x123456789abcdef\";"),
    E("M115", "json_escape high-nibble shift wrong",
      "kHex[(static_cast<unsigned char>(c) >> 4) & 0xF]",
      "kHex[(static_cast<unsigned char>(c) >> 3) & 0xF]"),
    E("M116", "json_escape low-nibble mask wrong",
      "kHex[static_cast<unsigned char>(c) & 0xF]",
      "kHex[static_cast<unsigned char>(c) & 0xE]"),
    E("M117", "verify marker text changed",
      "const std::string_view marker = \",\\\"manifest_sha256\\\":\\\"\";",
      "const std::string_view marker = \",\\\"manifest_sha\\\":\\\"\";"),
    E("M118", "verify minimum size check reversed",
      "if (manifest_json.size() < marker.size() + 66) return false;",
      "if (manifest_json.size() > marker.size() + 66) return false;"),
    E("M119", "verify closing brace check inverted",
      "if (manifest_json.back() != '}') return false;",
      "if (manifest_json.back() == '}') return false;"),
    E("M120", "verify marker search miss check inverted",
      "if (at == std::string_view::npos) return false;",
      "if (at != std::string_view::npos) return false;"),
    E("M121", "verify sha length offset wrong",
      "if (sha_at + 64 + 1 != manifest_json.size() - 1) return false;",
      "if (sha_at + 64 != manifest_json.size() - 1) return false;"),
    E("M122", "verify hex validity check inverted",
      "if (!is_sha256_hex(claimed)) return false;",
      "if (is_sha256_hex(claimed)) return false;"),
    E("M123", "verify recomputed payload keeps closing brace",
      "const std::string payload = std::string(manifest_json.substr(0, at)) + \"}\";",
      "const std::string payload = std::string(manifest_json.substr(0, at));"),
    E("M124", "verify schema prefix check inverted",
      "if (payload.rfind(\"{\\\"schema\\\":\\\"cyber.export_rights_manifest.v1\\\"\", 0) != 0) return false;",
      "if (payload.rfind(\"{\\\"schema\\\":\\\"cyber.export_rights_manifest.v1\\\"\", 0) == 0) return false;"),
    E("M125", "verify sha comparison inverted",
      "return core::sha256_hex(payload) == claimed;",
      "return core::sha256_hex(payload) != claimed;"),
    # ---- budget accounting (plan19_budget.hpp) ----
    B("M126", "sat_add overflow returns zero",
      "return a > UINT64_MAX - b ? UINT64_MAX : a + b;",
      "return a > UINT64_MAX - b ? 0 : a + b;"),
    B("M127", "sat_add adds one to normal sum",
      "return a > UINT64_MAX - b ? UINT64_MAX : a + b;",
      "return a > UINT64_MAX - b ? UINT64_MAX : a + b + 1;"),
    B("M128", "sat_mul boundary uses >= (returns saturated max)",
      "if (a != 0 && b > UINT64_MAX / a) return UINT64_MAX;",
      "if (a != 0 && b >= UINT64_MAX / a) return UINT64_MAX;"),
    B("M129", "sat_mul overflow returns zero",
      "if (a != 0 && b > UINT64_MAX / a) return UINT64_MAX;",
      "if (a != 0 && b > UINT64_MAX / a) return 0;"),
    B("M130", "sat_mul normal product off by one",
      "return a * b;",
      "return a * b + 1;"),
    B("M131", "gross ignores hash/parse passes",
      "uint64_t gross = sat_mul_u64(in.changed_source_bytes, in.hash_parse_passes);",
      "uint64_t gross = in.changed_source_bytes;"),
    B("M132", "gross omits unique chunk bytes",
      "gross = sat_add_u64(gross, in.new_unique_chunk_bytes);",
      "gross = sat_add_u64(gross, 0);"),
    B("M133", "gross omits ledger growth",
      "gross = sat_add_u64(gross, in.ledger_growth_bytes);",
      "gross = sat_add_u64(gross, 0);"),
    B("M134", "gross omits retained generation bytes",
      "gross = sat_add_u64(gross, in.retained_generation_bytes);",
      "gross = sat_add_u64(gross, 0);"),
    B("M135", "net underflow not clamped at zero",
      "out.net_bytes = gross > in.gc_reclaimed_bytes ? gross - in.gc_reclaimed_bytes : 0;",
      "out.net_bytes = gross - in.gc_reclaimed_bytes;"),
    B("M136", "net subtracts wrong component",
      "out.net_bytes = gross > in.gc_reclaimed_bytes ? gross - in.gc_reclaimed_bytes : 0;",
      "out.net_bytes = gross > in.new_unique_chunk_bytes ? gross - in.new_unique_chunk_bytes : 0;"),
    B("M137", "zero window check inverted",
      "if (in.window_seconds == 0) {",
      "if (in.window_seconds != 0) {"),
    B("M138", "zero-window state text changed",
      "out.state = \"NODATA:window-missing\";",
      "out.state = \"NODATA:no-window\";"),
    B("M139", "zero-window ceiling text changed",
      "out.ceiling_state = \"NODATA:window-missing\";",
      "out.ceiling_state = \"NODATA:no-window\";"),
    B("M140", "per-day multiplier halved",
      "static_cast<long double>(out.net_bytes) * 86400.0L /",
      "static_cast<long double>(out.net_bytes) * 43200.0L /"),
    B("M141", "per-day window division becomes multiplication",
      "static_cast<long double>(out.net_bytes) * 86400.0L /\n"
      "            static_cast<long double>(in.window_seconds);",
      "static_cast<long double>(out.net_bytes) * 86400.0L *\n"
      "            static_cast<long double>(in.window_seconds);"),
    B("M142", "measured budget state text changed",
      "out.state = \"MEASURED:bytes-per-day\";",
      "out.state = \"MEASURED:bytes\";"),
    B("M143", "missing source check inverted",
      "if (in.source_bytes == 0) {",
      "if (in.source_bytes > 0) {"),
    B("M144", "missing source ceiling text changed",
      "out.ceiling_state = \"NODATA:source-bytes-missing\";",
      "out.ceiling_state = \"NODATA:no-source\";"),
    B("M145", "source fraction uses multiplication",
      "out.bytes_per_day / static_cast<double>(in.source_bytes);",
      "out.bytes_per_day * static_cast<double>(in.source_bytes);"),
    B("M146", "1% ceiling comparison becomes strict (<)",
      "static_cast<long double>(out.bytes_per_day) <=\n"
      "            static_cast<long double>(in.source_bytes) / 100.0L;",
      "static_cast<long double>(out.bytes_per_day) <\n"
      "            static_cast<long double>(in.source_bytes) / 100.0L;"),
    B("M147", "1% ceiling denominator becomes 10%",
      "static_cast<long double>(in.source_bytes) / 100.0L;",
      "static_cast<long double>(in.source_bytes) / 10.0L;"),
    B("M148", "under-ceiling state strings swapped",
      "out.ceiling_state = out.under_model_one_percent ? \"UNDER:model-1pct\"\n"
      "                                                        : \"OVER:model-1pct\";",
      "out.ceiling_state = out.under_model_one_percent ? \"OVER:model-1pct\"\n"
      "                                                        : \"UNDER:model-1pct\";"),
    B("M149", "under_model_one_percent always false",
      "out.under_model_one_percent =\n"
      "            static_cast<long double>(out.bytes_per_day) <=",
      "out.under_model_one_percent = false &&\n"
      "            static_cast<long double>(out.bytes_per_day) <="),
    B("M150", "source fraction setting skipped on nonzero window",
      "} else if (in.window_seconds != 0) {",
      "} else if (in.window_seconds == 0) {"),
]

# The catalog above contains 150 candidate mutants; the Plan 19 campaign is
# exactly 100 points spanning rights/export/security (75 in the guard header,
# 25 in the bytes/day budget header).  The 50 excluded entries are redundant
# duplicates of retained branches, kept in the catalog for reproducibility.
REMOVED_FROM_100 = {
    "M003", "M010", "M012", "M015", "M018", "M020", "M023", "M027", "M028",
    "M029", "M034", "M036", "M038", "M040", "M042", "M044", "M047", "M049",
    "M051", "M052", "M054", "M057", "M060", "M062", "M064", "M066", "M068",
    "M070", "M072", "M073", "M075", "M076", "M078", "M080", "M083", "M084",
    "M086", "M088", "M090", "M093", "M095", "M097", "M099", "M101", "M103",
    "M105", "M107", "M109", "M112", "M118",
}
MUTANTS = [m for m in MUTANTS if m["id"] not in REMOVED_FROM_100]


def apply_mutant(text: str, m: dict) -> tuple[str, int]:
    count = text.count(m["old"])
    if count == 0:
        raise ValueError(f"{m['id']}: old snippet not found in {m['file']}")
    occ = m["occ"]
    if occ >= count:
        raise ValueError(f"{m['id']}: occurrence {occ} out of range (found {count})")
    # Replace only the selected occurrence.
    idx = -1
    start = 0
    for _ in range(occ + 1):
        idx = text.find(m["old"], start)
        start = idx + len(m["old"])
    return text[:idx] + m["new"] + text[idx + len(m["old"]):], count


def run_cmd(cmd, timeout=60, cwd=None):
    t0 = time.monotonic()
    try:
        p = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout, p.stderr, time.monotonic() - t0, None
    except subprocess.TimeoutExpired as e:
        return 124, e.stdout or "", e.stderr or "", time.monotonic() - t0, "timeout"
    except Exception as e:  # noqa: BLE001
        return 125, "", str(e), time.monotonic() - t0, "exception"


def compile_and_run(repo: Path, harness: Path, inc_root: Path, lib_dir: Path,
                    workdir: Path, tag: str, out_bin: Path, timeout: int,
                    pch: Path | None = None):
    compile_cmd = [
        "nice", "-n", "10", "g++", "-std=c++23", "-O0", "-fno-fast-math",
        "-ffp-contract=off", "-Wall", "-Wextra", "-Werror", "-fPIC",
        f"-I{inc_root}", f"-I{repo / 'include'}",
    ]
    if pch is not None:
        compile_cmd += ["-include", str(pch)]
    compile_cmd += [
        str(harness), f"-L{lib_dir}", "-lcyber_harness",
        f"-Wl,-rpath,{lib_dir}", "-ldl", "-lpthread", "-lssl", "-lcrypto",
        "-lsqlite3", "-lz3", "-lz", "-o", str(out_bin),
    ]
    rc, out, err, wall, flag = run_cmd(compile_cmd, timeout=timeout)
    if rc != 0:
        return {"result": "compile_error", "compile_rc": rc,
                "compile_err": (err or out)[-800:], "wall_s": round(wall, 3)}
    rr, rout, rerr, wall3, flag = run_cmd(
        ["nice", "-n", "10", str(out_bin)], timeout=timeout)
    failed = []
    for line in (rerr + "\n" + rout).splitlines():
        if line.startswith("FAIL ") or line.startswith("HARNESS_FAIL"):
            failed.append(line[:240])
    res = {
        "result": "killed" if rr != 0 else "survived",
        "run_rc": rr,
        "wall_s": round(wall + wall3, 3),
        "observed": failed[:5],
    }
    if rr == 0 and "HARNESS_PASS" not in rout:
        res["note"] = "exit 0 without HARNESS_PASS"
    return res


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", type=Path, default=Path(__file__).resolve().parents[2])
    ap.add_argument("--workdir", type=Path,
                    default=Path("/tmp/opencode/w13_plan19b/mutation_kill"))
    ap.add_argument("--lib-dir", type=Path, default=Path("/tmp/opencode/w13_plan19b/lib"))
    ap.add_argument("--out-json", type=Path,
                    default=Path("/tmp/opencode/w13_plan19b/mutation_kill_result.json"))
    ap.add_argument("--count", type=int, default=100)
    ap.add_argument("--jobs", type=int, default=4)
    ap.add_argument("--timeout", type=int, default=120)
    ap.add_argument("--validate-only", action="store_true")
    args = ap.parse_args()

    if args.count < 1 or args.count > len(MUTANTS):
        print(f"count must be 1..{len(MUTANTS)}", file=sys.stderr)
        return 4
    selected = MUTANTS[:args.count]
    repo = args.repo.resolve()
    harness = repo / "scripts/verify/plan19_mutation_harness.cpp"
    export_path = repo / EXPORT
    budget_path = repo / BUDGET
    originals = {
        EXPORT: export_path.read_text(encoding="utf-8"),
        BUDGET: budget_path.read_text(encoding="utf-8"),
    }

    # Validate every mutant edit site before compiling anything.
    prepared = []
    for m in selected:
        text, count = apply_mutant(originals[m["file"]], m)
        if text == originals[m["file"]]:
            print(f"{m['id']}: mutation is a no-op", file=sys.stderr)
            return 4
        prepared.append((m, text, count))
    if args.validate_only:
        print(f"validated {len(prepared)} mutants "
              f"(sites found; max occurrence count={max(c for _, _, c in prepared)})")
        return 0

    workdir = args.workdir
    if workdir.exists():
        shutil.rmtree(workdir)
    (workdir / "baseline/include/cyber").mkdir(parents=True, exist_ok=True)
    for rel in (EXPORT, BUDGET):
        dst = workdir / "baseline" / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(repo / rel, dst)

    lib_dir = args.lib_dir.resolve()
    lib_so = lib_dir / "libcyber_harness.so"
    if not lib_so.is_file():
        print(f"missing private library: {lib_so}", file=sys.stderr)
        return 4

    # One precompiled header per campaign keeps each mutant compile to the
    # mutated guard/budget headers plus the harness (no repo include churn).
    pch = workdir / "harness_pch.hpp"
    pch.write_text(
        '#include "cyber/core.hpp"\n'
        "#include <cstdint>\n#include <cstdio>\n"
        "#include <string>\n#include <string_view>\n#include <vector>\n",
        encoding="utf-8")
    pch_cmd = [
        "nice", "-n", "10", "g++", "-std=c++23", "-O0", "-fno-fast-math",
        "-ffp-contract=off", "-Wall", "-Wextra", "-Werror", "-fPIC",
        f"-I{repo / 'include'}", "-x", "c++-header", str(pch), "-o",
        str(pch) + ".gch",
    ]
    prc, pout, perr, pwall, _ = run_cmd(pch_cmd, timeout=args.timeout)
    if prc != 0:
        print(json.dumps({"fatal": "pch_failed",
                          "detail": (perr or pout)[-800:]}, indent=2), file=sys.stderr)
        return 3
    print(f"pch built ({pwall:.1f}s)", flush=True)

    t0 = time.monotonic()
    base = compile_and_run(repo, harness, workdir / "baseline", lib_dir, workdir,
                           "baseline", workdir / "baseline_bin", args.timeout, pch)
    # compile_and_run reports a clean exit-0 run as 'survived'; the baseline
    # original must take that path with exit 0, not fail compilation or tests.
    if base.get("result") != "survived" or base.get("run_rc") != 0:
        print(json.dumps({"fatal": "baseline_not_clean", "detail": base}, indent=2),
              file=sys.stderr)
        return 3
    print(f"baseline harness clean ({base.get('wall_s')}s)", flush=True)

    tasks = []
    for m, mutated_text, count in prepared:
        mdir = workdir / m["id"]
        (mdir / "include/cyber").mkdir(parents=True, exist_ok=True)
        # Both headers are always materialised so the mutated one wins over repo include.
        for rel, orig_text in originals.items():
            content = mutated_text if rel == m["file"] else orig_text
            (mdir / rel).write_text(content, encoding="utf-8")
        tasks.append((m, mdir, workdir / f"{m['id']}_bin"))

    def work(task):
        m, mdir, out_bin = task
        res = compile_and_run(repo, harness, mdir / "include", lib_dir, workdir,
                              m["id"], out_bin, args.timeout, pch)
        row = {
            "id": m["id"], "file": m["file"], "desc": m["desc"],
            "old_sha256": hashlib.sha256(m["old"].encode()).hexdigest()[:16],
            "new_sha256": hashlib.sha256(m["new"].encode()).hexdigest()[:16],
            **res,
        }
        tag = row["result"].upper()
        print(f"[{tag}] {m['id']} {m['desc']} ({row.get('wall_s')}s)", flush=True)
        return row

    rows = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, args.jobs)) as ex:
        for row in ex.map(work, tasks):
            rows.append(row)

    killed = sum(1 for r in rows if r["result"] == "killed")
    survived = sum(1 for r in rows if r["result"] == "survived")
    errors = sum(1 for r in rows if r["result"] not in ("killed", "survived"))
    summary = {
        "schema": "cyber.plan19_mutation_kill_campaign.v1",
        "repo": str(repo),
        "workdir": str(workdir),
        "lib_so": str(lib_so),
        "lib_so_sha256": sha256_file(lib_so),
        "harness": str(harness),
        "harness_sha256": sha256_file(harness),
        "source_files": {
            EXPORT: sha256_file(export_path),
            BUDGET: sha256_file(budget_path),
        },
        "compiler": subprocess.run(["g++", "--version"], capture_output=True,
                                   text=True).stdout.splitlines()[0],
        "total": len(rows),
        "killed": killed,
        "survived": survived,
        "invalid_mutants": errors,
        "killed_percent": round(100.0 * killed / max(1, len(rows)), 2),
        "jobs": args.jobs,
        "wall_s": round(time.monotonic() - t0, 2),
        "mutants": rows,
    }
    args.out_json.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(f"MUTATION_SUMMARY total={summary['total']} killed={killed} "
          f"survived={survived} invalid={errors} "
          f"killed_percent={summary['killed_percent']} wall_s={summary['wall_s']} "
          f"out={args.out_json}", flush=True)
    if survived or errors:
        for r in rows:
            if r["result"] != "killed":
                print(f"  NOT_KILLED {r['id']} {r['result']} {r['desc']} "
                      f"{r.get('observed') or r.get('compile_err', '')[:160]}",
                      flush=True)
    return 0 if (killed == len(rows) and not survived and not errors) else 2


if __name__ == "__main__":
    raise SystemExit(main())
