// cyberui - deterministic offscreen backend (used by tests and the demo).
#pragma once

#include <deque>

#include "cyberui/backends/backend.hpp"

namespace cyberui {

class OffscreenWindow : public Window {
public:
    explicit OffscreenWindow(const WindowDesc& desc);

    Size size() const override;
    void present(const Surface& surface) override;
    std::vector<Event> poll_events() override;
    void set_title(const std::string& title) override;
    void close() override;
    bool closed() const override { return closed_; }

    const Surface& last_frame() const { return frame_; }
    int present_count() const { return present_count_; }

    // Tests push synthetic events that poll_events() returns in order.
    void push_event(Event e) { queue_.push_back(std::move(e)); }

private:
    Surface frame_;
    std::deque<Event> queue_;
    std::string title_;
    bool closed_ = false;
    int present_count_ = 0;
};

class OffscreenBackend : public Backend {
public:
    BackendStatus status() const override;
    std::unique_ptr<Window> open(const WindowDesc& desc) override;
};

}  // namespace cyberui
