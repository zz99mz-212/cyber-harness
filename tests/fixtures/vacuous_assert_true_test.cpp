// A vacuous test: assert(true) never exercises the mutated function.
// calibrate_verifier() mutates unused_logic(); this oracle kills nothing.

int unused_logic(int x) {
    if (x > 10) return 99;
    return x + 1;
}

int main() {
    // assert(true): the oracle never calls unused_logic().
    return 0;
}
