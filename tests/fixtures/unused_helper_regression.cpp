// tests/fixtures/unused_helper_regression.cpp - CW_30_31 violating fixture.
//
// A production helper that no shipped entrypoint reaches. Copied into a
// fixture tree's src/ as unused.cpp, it must raise unreachable_prod_symbols by
// one, mark its module built-only, and make the entropy ratchet refuse the
// merge with RED:unreachable-symbol-regression. Wiring a caller for g() is the
// matching control: built_only_module_count drops back to zero.
int g(int y) {
    return y * 2 + 1;
}
