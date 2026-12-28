/*
 * Probe-source pins for the VER-09 contract registry (CW_30_40).
 *
 * Each entry is the SHA-256 Merkle composite over (path, sha256(bytes)) of one
 * registered probe's source artifact set, as computed by
 * fingerprint_probe() in contract_registry.cpp.  A probe whose measured
 * fingerprint differs from its pin is RED:contracts:stale-artifact: the source
 * it was validated against changed, so its claim must be re-validated.
 *
 * This file is included once, inside the anonymous namespace of
 * contract_registry.cpp.  It is deliberately separate from the registry so
 * that re-pinning never changes contract_registry.cpp's own fingerprint.
 *
 * Regenerate after an intentional source change:
 *   ./build/cyber contracts verify --require-fresh-sha --json
 * then replace each STALE entry's pin with its measured= value.
 *
 * REFRESH RECEIPT - 2026-12-17, lane W21-CONTRACTPINS.
 * The verifier measured 59 FRESH / 31 STALE.  Each of the 31 STALE entries was
 * traced to a source artifact edited after the pin was taken (the build's own
 * .d graph names it), the edit was confirmed intentional, and the pin was
 * replaced by the verifier's measured= value - never the reverse.  No pin was
 * refreshed blind and no contract was edited to match a pin.  Refreshed ids,
 * grouped by the post-pin edit that made them stale:
 *   CW_30_06/07, CW_30_19/24/38, CW_31_04/14/17
 *       include/cyber/{lmstudio,subq_client}.hpp
 *   CW_30_03            src/surfaces/cyberd.cpp
 *   CW_30_10/15         src/control/meta_orchestrator.cpp
 *   CW_30_21            src/control/target_oracle.cpp
 *   CW_30_25            tests/test_self_upgrade.cpp
 *   CW_30_26/40         src/surfaces/cyber_cli.cpp (+ shared headers)
 *   CW_30_28            src/surfaces/cyber_mcp.cpp, tests/test_mcp_and_chat.cpp
 *   CW_31_20            src/adapter/workspace_index.cpp
 *   CW_31_21..32        tests/test_p31_frontier_all.cpp
 *   CW_31_33            include/cyber/iso_benchmark.hpp, src/metrology/iso_benchmark.cpp
 *   CW_31_50            src/metrology/certify_v2.cpp
 * The other 59 pins were FRESH and are untouched.  Post-refresh verifier:
 * passed=90 fresh=90 stale=0.
 *
 * SECOND SNAPSHOT (same day): a concurrent lane kept editing shared headers
 * and the shared build graph, so a later audit measured 10 STALE again:
 *   CW_30_06/07, CW_30_19/20/24/26/38/40, CW_31_14/17
 * Those were re-pinned from the same verifier measured= output at the new
 * snapshot.  A pin is only valid for the source state it was measured against:
 * the lane that next edits one of these artifacts must refresh its pin.
 */
#ifndef CYBER_METROLOGY_CONTRACT_REGISTRY_PINS_INC
#define CYBER_METROLOGY_CONTRACT_REGISTRY_PINS_INC

struct ProbeSourcePin {
    const char* id;
    const char* sha256;
};

static constexpr ProbeSourcePin kProbeSourcePins[] = {
    {"CW_30_01", "92116132fc53954f2387011925869da34a227d201e96600d115bf43ead720512"},
    {"CW_30_02", "92116132fc53954f2387011925869da34a227d201e96600d115bf43ead720512"},
    {"CW_30_03", "07a7da4ff6650de9e6ed786632ea56cdc9802ce074c60493e54585c439b6cb2a"},
    {"CW_30_04", "fa0942250d0351638161d87eca57f8e05fd28c65183e5016d37cd1676dd7441f"},
    {"CW_30_05", "c3695d08d34858cebe5a7db1022c75c64de18e7c552b00b7277b8e029cf1fb2c"},
    {"CW_30_06", "0d93a8fc5c95c6c3d68877182bd02e4b78cbaf0bb56916abb58433df99a85e16"},
    {"CW_30_07", "0d93a8fc5c95c6c3d68877182bd02e4b78cbaf0bb56916abb58433df99a85e16"},
    {"CW_30_08", "647767eca60df1588e49cadf9501d83ed7e7deef472c44b9a122028395479045"},
    {"CW_30_09", "7998ca0ea4b1b86b108b49b683d2c7f4e3ac525eee760f4add826706cac48733"},
    {"CW_30_10", "5844f9403ea4a638873ff4543a71b9e3f63ae3a41f514f4e9011e8500d7ea5f7"},
    {"CW_30_11", "9938ee7f2be2e72b462db016807ea3f2f66e971d4457f51987bd33f171af1a7a"},
    {"CW_30_12", "e08d9bd63bd939005d5459ff449d439cf8f9af3ac4ec92b685383465bc121eac"},
    {"CW_30_13", "39b524c1b99da937e4ca8e42f1324fef543e517563e0f8f40d2922274de10c3b"},
    {"CW_30_14", "21a621bec561bf774fc45e47a5174f60683b0c9d1453442f2d8c94630690a90e"},
    {"CW_30_15", "aafc2dee817bfeb254a5c5aca6e9ced440f356551d687400d9b37a4f08cd91b8"},
    {"CW_30_16", "d126cbeb2f43ac8dcfee5bd7af93e292cb6340cc02cf9cbe8a48a7747a05a978"},
    {"CW_30_17", "eaa7a3042c0e2d1d644a96f162928c86997cec4f7a2121c578264738f4cd317f"},
    {"CW_30_18", "8c7382ed8a26db8b0583803bdf2c9564765f2fd7e2689df9590a1306a9a0fb62"},
    {"CW_30_19", "1e399d823f9651bce68191209197efea86c66c4423a9bc5ab94d1c61de259a13"},
    {"CW_30_20", "c283316b6519418982519f5f7cc38a3f871a6834087c48974d12375198d1d0dc"},
    {"CW_30_21", "12ec761ee628ffd79f67ec6a3f716ba57f7ad81b66adf3eb4df6ab29a54ea2b0"},
    {"CW_30_22", "b4ca92d02092a62e4adb02e707864347e1b694cba209e432a3c03736102c92d4"},
    {"CW_30_23", "f5c65b87c45486f85990b9029cfff3a095e4069f6141e3afb2bc9a4985e6be25"},
    {"CW_30_24", "c79d0ba6bbe619df56e2999dbb4a2c4a9d99d4ddb7d51892954fa2a71f98fd34"},
    {"CW_30_25", "28d53fa73814290a9cc8cac6b0b8128ccaf0c5d580f3b632fd4bdc499892ae9b"},
    {"CW_30_26", "0d18be4af088478c42f9943c720b4f89b20ec5356be609036de116c8bbe2da4b"},
    {"CW_30_27", "b89e8adbf5b72ae4294b0b1436ef96f069702d3dc06cb1139ba90ee6646c3c7c"},
    {"CW_30_28", "0bd87abb075a6ff8c45652c66b67a73fa5c16db81b23997cefa1f4da4ebadb29"},
    {"CW_30_29", "e57254a5cac6a60aa5399a2499c189718842e1dd4defa5926386f3065ae000c6"},
    {"CW_30_30", "c7513ebe20857dee8ee5ab40824cb9a183f5169c71d1c70603ffb6619b85cbd1"},
    {"CW_30_31", "26ee758554889444a5f29dfa6f568b1b7731fbbaf4263dd664ef617c70b51781"},
    {"CW_30_32", "b9aa853712829786568d510993b9101ff5acfd3647cbda9f00d159879ca9ed0f"},
    {"CW_30_33", "9b9abb1868859e0fa9eff5901566a6f6c0af7dd49d24d6655713550c22233ed1"},
    {"CW_30_34", "695ec9720e0a14df9d12844de7790790dd69d9e2eb616e55055a063d4417e63b"},
    {"CW_30_35", "6a90ac764bed5f138fc1ef2ac767c7e8ae637ac2d09fe322487a15d6873c49bc"},
    {"CW_30_36", "3a6018eff661ed9558fd5083e3051617b878d47ad32c56feb7616e5628765654"},
    {"CW_30_37", "69725d6a7b275d222335aa3712e587a03f7af74cc754120ba733c3112d0b2514"},
    {"CW_30_38", "d2f05aac4d3947edb28c57b5573ea4896ca67dd33be5444c0a5b49d59308ccef"},
    {"CW_30_39", "2e2d7f60283f7635fcdb95ebf12bba390d31d56374cf3b0c7a5dbc07a7efa29c"},
    {"CW_30_40", "538d748d82e974e1e0e5fe5a291a9cb3b196b8629151dc0a9ad8db847d51832b"},
    {"CW_31_01", "cad56b066e32a3c37143c7cd62c945f14cd9b16d60f11642b8b2710c438df7e0"},
    {"CW_31_02", "0729467f5c252d6d4705354f29235a5a312f9c07b6d013f8a806d3f2ee4172e2"},
    {"CW_31_03", "9283b3069ba652a18fe6de7c5394b64ceea0d2fa488f545bffe79182400f48dd"},
    {"CW_31_04", "ccf09ceb334bd187095e7f4fe575aa71ea84070066e40021f73f015d6886c566"},
    {"CW_31_05", "cca9f5543889bc4df7acc90924a8a7845d0440a23a9036fffd929a71f716e59c"},
    {"CW_31_06", "5b54d49be62590a3f9098139eaae525d95bdb9aa454a22100659742bc7ba1ecc"},
    {"CW_31_07", "053f00d0a49864ef6a121ec8fe5695e547e19fbf8cae9507842de6cf70f8537c"},
    {"CW_31_08", "601e08cf3a4436dbff81360bb614c832ae45a7a77aed15faad8e2b2e846144ad"},
    {"CW_31_09", "c2564f82a053ebc6476eab2f1cbd452050f2f420b58f7e051c4732f2dc15de5b"},
    {"CW_31_10", "96c85b8b344c6c3f58e77cd10cb08a6c4946dc4d33e27e4030369bc8bdaf73ce"},
    {"CW_31_11", "a63249355a7a6f5a83c0ce5ab3e96e358fd96a5f09eb5455e48eee6b5e429f0c"},
    {"CW_31_12", "009a14f6dd8412d771ed03e72267c917887c07e2e595c6915880720c46c2ea2e"},
    {"CW_31_13", "ac699d673947a79769475e5c36d8bbe3ec6b690d60e1c72236bd55924b99b969"},
    {"CW_31_14", "7c8288fe5b0807bee056b522745d6ac21b77fd1ab47696bd7d28752af12e1682"},
    {"CW_31_15", "cc22f8817594eb450129a102c342e812045731bdbfd4b54859ccb6e25317b322"},
    {"CW_31_16", "bb63197f2b3225f0bf10ebac569da4c74d264f89d793ce38161725ecca69cc11"},
    {"CW_31_17", "8e6b59d208904875491fe64ac2aac13d3e4b5382e45c51eff4c688cd2a913c6c"},
    {"CW_31_18", "e5f30cba93a8ce387689c376ccd54f19d24eddb0f8b3cba9c274b2e1af2d1b5f"},
    {"CW_31_19", "e30bb36116725a39500ae3c1ab098a5737feaa5f78cee9722418159186a442a0"},
    {"CW_31_20", "faf82c76f2435b2343523cb0de711c434795f0665442cb29e4f737feb0da48c2"},
    {"CW_31_21", "1a1485f178f4796a9d85325cf611f92b1fbf06a6c84aa1d042f3caed0d8eae14"},
    {"CW_31_22", "298b4e76c7bc6b55d950af1fe376ec23c4a5a348279ced79bb267d0bf22c77cd"},
    {"CW_31_23", "aa1891c5c3c3cb9ab24be9e9f719c70fce78c1d10ba155f1c9a1c055e2487fcb"},
    {"CW_31_24", "8eb927dee6ec734c36b3cfd910c2781492682ad12120fe390a5d2194b6b71460"},
    {"CW_31_25", "5b9208a77fe8b32daf71b2100ee1ff1417a5f53ba43f8b32cedab9861e487b05"},
    {"CW_31_26", "b2b84194fd1802d442c235636d96d3eae5c18322acc129465118f68627eaffc3"},
    {"CW_31_27", "71eb3355cc949906aee679bda224543ee8b9f2a2bfe7857d69737f55d42b17c8"},
    {"CW_31_28", "85e4688d18d2067be5d6cfa11185d02eea26a4e7b24bccd18544b9313d331f25"},
    {"CW_31_29", "d93d22612aef40d7a0669953aa78027e07535226f8de4519527d4bdc44bbe881"},
    {"CW_31_30", "d83dcf649a6f66cc25cea29030faad63b016c7e3927c4a35ba05b5d38557d215"},
    {"CW_31_31", "8fce74d4337592602cf338b9fb303bc60a48b044b4e6ca9eebd285599fb328e5"},
    {"CW_31_32", "96da04a02e214ef141d71fe76c940c34e1c3b4cef07b68337cd6724c47f11bd4"},
    {"CW_31_33", "44c759f7959fed90a890778bfa4dd6a0d6eb43bd365a1f54251db12f2906972b"},
    {"CW_31_34", "8ce993cf024b263a6d9199dfff40689ac10f591434b94aaec1be5f001d0eb8b4"},
    {"CW_31_35", "333652e933a83076f5e52296dc51ee1329a0da46d432ee439913bc933aca482f"},
    {"CW_31_36", "2f1c637f5ef0f32e0f07d89f67295d58730334064b3772439ce40a286281560d"},
    {"CW_31_37", "76d139e843de1decaefd6f1731c7058eb8a80bc37b7df0c0b18f3dcef22ef525"},
    {"CW_31_38", "1a4c0ed6b932633971fe8af951475f7c07cb4a544eb97ca6aa4b41e7a134e54c"},
    {"CW_31_39", "63820c2a09d59ec0ccdcbf1d5345f9017c7afe408b4a910a2558bfc316a00cf1"},
    {"CW_31_40", "63820c2a09d59ec0ccdcbf1d5345f9017c7afe408b4a910a2558bfc316a00cf1"},
    {"CW_31_41", "63820c2a09d59ec0ccdcbf1d5345f9017c7afe408b4a910a2558bfc316a00cf1"},
    {"CW_31_42", "3dd89ac2042c0ec9606792e9320c9ce4d17c91a54f54877234eb4829e57d6028"},
    {"CW_31_43", "bb3a7a722cd25cd0702efef3998d4e869ede0132aa3c456a9a615b7790fb4401"},
    {"CW_31_44", "0c218a41216ccc76936a63d000bcba883beefd01e8286cc4c45b40e2cf43d463"},
    {"CW_31_45", "374fb9069de7a3127707ac3c63126ab25da9593d8e0f4bfe84b0c0f28f66c2ea"},
    {"CW_31_46", "6b57caf1665c0ae885e3bf49b83ea46dd058b315d1f40ef93d23739cc1978eec"},
    {"CW_31_47", "0d04beba8d81aa336e303bc2f5df58fbab7ede4b1f88a0e1858eaa14e45e0019"},
    {"CW_31_48", "94edfdb73c6cb9569907f1849c23f9b3ddc702a52701e9320ad1111266ea7463"},
    {"CW_31_49", "94edfdb73c6cb9569907f1849c23f9b3ddc702a52701e9320ad1111266ea7463"},
    {"CW_31_50", "de294519538ee1be5fcc33a0d043becf633e37f77b8edfd8068f638f110ffacc"},
};

#endif // CYBER_METROLOGY_CONTRACT_REGISTRY_PINS_INC
