// tests/fixtures/dummy_nist_p256_tu.cpp - CW_30_34 violating fixture.
//
// A translation unit that calls NIST P-256 primitives. It is never linked into
// the harness: test_r19_elf_gate compiles it in scratch and scans the object
// with the same nm/readelf oracles it uses on the shipped ELF artifacts. The
// gate must refuse it with RED:R19-disallowed-crypto-symbol (EC_GROUP_ /
// NIST_P256 are on the R19 deny list). The matching SHA-256-only control lives
// in the test (it must pass).
extern "C" int EC_GROUP_new_by_curve_name(int nid);
extern "C" int NIST_P256_sign(const unsigned char* digest, unsigned char* out);

int dummy_nist_p256_call(const unsigned char* digest, unsigned char* out) {
    const int group = EC_GROUP_new_by_curve_name(415); // NID_X9_62_prime256v1
    if (group == 0) return -1;
    return NIST_P256_sign(digest, out);
}
