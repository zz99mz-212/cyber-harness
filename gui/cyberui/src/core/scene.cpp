#include "cyberui/core/scene.hpp"

#include <algorithm>

namespace cyberui {

SceneNode& SceneNode::add_child(std::unique_ptr<SceneNode> child) {
    child->parent_ = this;
    children_.push_back(std::move(child));
    mark_dirty(Dirty::Layout);
    return *children_.back();
}

std::unique_ptr<SceneNode> SceneNode::take_child(SceneNode* child) {
    auto it = std::find_if(children_.begin(), children_.end(),
                           [child](const std::unique_ptr<SceneNode>& c) { return c.get() == child; });
    if (it == children_.end()) return nullptr;
    std::unique_ptr<SceneNode> out = std::move(*it);
    children_.erase(it);
    out->parent_ = nullptr;
    mark_dirty(Dirty::Layout);
    return out;
}

void SceneNode::mark_dirty(Dirty d) {
    if (d == Dirty::None) return;
    const std::uint8_t next = static_cast<std::uint8_t>(dirty_) | static_cast<std::uint8_t>(d);
    dirty_ = static_cast<Dirty>(next);
    if (parent_) parent_->mark_dirty(d);
}

bool SceneNode::subtree_has_dirty(Dirty at_least) const {
    const auto mask = static_cast<std::uint8_t>(at_least);
    if ((static_cast<std::uint8_t>(dirty_) & mask) != 0) return true;
    for (const auto& c : children_)
        if (c->subtree_has_dirty(at_least)) return true;
    return false;
}

SceneNode* SceneNode::find_by_label(const std::string& label) {
    if (label_ == label) return this;
    for (auto& c : children_) {
        if (SceneNode* found = c->find_by_label(label)) return found;
    }
    return nullptr;
}

void SceneNode::visit(const std::function<void(SceneNode&)>& fn) {
    fn(*this);
    for (auto& c : children_) c->visit(fn);
}

}  // namespace cyberui
