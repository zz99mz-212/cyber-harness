#include <memory>
#include <vector>

#include "cyberui/core/layout.hpp"
#include "cyberui/core/scene.hpp"
#include "cyberui/core/types.hpp"
#include "test_util.hpp"

using namespace cyberui;

namespace {

std::unique_ptr<SceneNode> node(const char* label) {
    auto n = std::make_unique<SceneNode>(label);
    return n;
}

}  // namespace

void run() {
    // --- row/column flow with padding, margin and gap ---------------------
    auto root = node("root");
    root->width = SceneNode::Dim::px(800);
    root->height = SceneNode::Dim::px(600);
    root->padding = Insets{10};
    root->gap = 5;
    root->direction = SceneNode::Direction::Column;

    auto a = node("a");
    a->direction = SceneNode::Direction::Row;
    a->width = SceneNode::Dim::percent(0.5f);
    a->height = SceneNode::Dim::px(100);
    a->margin = Insets{5};
    a->padding = Insets{4};
    a->gap = 2;
    auto l1 = node("l1");
    l1->width = SceneNode::Dim::px(40);
    l1->height = SceneNode::Dim::px(30);
    auto l2 = node("l2");
    l2->width = SceneNode::Dim::px(60);
    l2->height = SceneNode::Dim::px(30);
    a->add_child(std::move(l1));
    a->add_child(std::move(l2));

    auto b = node("b");
    b->direction = SceneNode::Direction::Column;
    b->height = SceneNode::Dim::px(50);
    b->min_width = 30;
    b->max_width = 120;
    auto wide = node("wide");
    wide->width = SceneNode::Dim::px(200);
    wide->height = SceneNode::Dim::px(10);
    b->add_child(std::move(wide));

    root->add_child(std::move(a));
    root->add_child(std::move(b));

    Layout::solve(*root, Rect{0, 0, 800, 600});

    SceneNode* A = root->find_by_label("a");
    SceneNode* B = root->find_by_label("b");
    SceneNode* L1 = root->find_by_label("l1");
    SceneNode* L2 = root->find_by_label("l2");
    CHECK(A && B && L1 && L2);

    // Root content = 780x580 at (10,10). A: 50% of 780 = 390.
    CHECK_NEAR(A->frame.x, 15.0, 1e-4);
    CHECK_NEAR(A->frame.y, 15.0, 1e-4);
    CHECK_NEAR(A->frame.w, 390.0, 1e-4);
    CHECK_NEAR(A->frame.h, 100.0, 1e-4);

    // A content = frame inset by padding 4 at (19,19) size 382x92.
    CHECK_NEAR(L1->frame.x, 19.0, 1e-4);
    CHECK_NEAR(L1->frame.y, 19.0, 1e-4);
    CHECK_NEAR(L2->frame.x, 61.0, 1e-4);  // 19 + 40 + gap 2

    // B is clamped by max_width to 120; stacked after A's margin box + gap.
    CHECK_NEAR(B->frame.w, 120.0, 1e-4);
    CHECK_NEAR(B->frame.y, 125.0, 1e-4);

    // Invariant: A's children live inside A's content box.
    CHECK(A->content.contains({L1->frame.x + 1, L1->frame.y + 1}));
    CHECK(A->content.contains({L2->frame.x + 1, L2->frame.y + 1}));

    // --- percent height and min clamp ------------------------------------
    auto root2 = node("root2");
    root2->width = SceneNode::Dim::px(400);
    root2->height = SceneNode::Dim::px(200);
    auto half = node("half");
    half->width = SceneNode::Dim::percent(0.25f);
    half->height = SceneNode::Dim::percent(0.5f);
    auto tiny = node("tiny");
    tiny->min_width = 80;
    tiny->width = SceneNode::Dim::px(10);
    tiny->height = SceneNode::Dim::px(10);
    half->add_child(std::move(tiny));
    root2->add_child(std::move(half));
    Layout::solve(*root2, Rect{0, 0, 400, 200});
    CHECK_NEAR(root2->find_by_label("half")->frame.w, 100.0, 1e-4);
    CHECK_NEAR(root2->find_by_label("half")->frame.h, 100.0, 1e-4);
    // half has no padding: tiny is clamped to min_width 80 inside 100.
    CHECK_NEAR(root2->find_by_label("tiny")->frame.w, 80.0, 1e-4);

    // --- determinism / idempotence ---------------------------------------
    std::vector<Rect> first;
    root->visit([&first](SceneNode& n) { first.push_back(n.frame); });
    Layout::solve(*root, Rect{0, 0, 800, 600});
    std::vector<Rect> second;
    root->visit([&second](SceneNode& n) { second.push_back(n.frame); });
    CHECK(first.size() == second.size());
    bool same = first.size() == second.size();
    for (std::size_t i = 0; i < first.size() && same; ++i) same = first[i] == second[i];
    CHECK(same);

    // --- dirty tracking ---------------------------------------------------
    CHECK(!root->subtree_has_dirty(Dirty::Layout));
    A->mark_dirty(Dirty::Paint);
    CHECK(root->subtree_has_dirty(Dirty::Paint));
    CHECK(!root->subtree_has_dirty(Dirty::Layout));
    A->width = SceneNode::Dim::px(10);
    A->mark_dirty(Dirty::Layout);
    CHECK(root->subtree_has_dirty(Dirty::Layout));
    Layout::solve(*root, Rect{0, 0, 800, 600});
    CHECK(!root->subtree_has_dirty(Dirty::Layout));
}
TEST_MAIN()
