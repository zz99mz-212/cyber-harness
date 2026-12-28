#include "cyberui/backends/offscreen.hpp"

namespace cyberui {

OffscreenWindow::OffscreenWindow(const WindowDesc& desc)
    : frame_(desc.width, desc.height), title_(desc.title) {
    frame_.clear(Color{0, 0, 0, 255});
}

Size OffscreenWindow::size() const {
    return {static_cast<f32>(frame_.width()), static_cast<f32>(frame_.height())};
}

void OffscreenWindow::present(const Surface& surface) {
    if (surface.width() != frame_.width() || surface.height() != frame_.height())
        frame_.resize(surface.width(), surface.height());
    for (int y = 0; y < surface.height(); ++y)
        for (int x = 0; x < surface.width() * 4; ++x) frame_.row(y)[x] = surface.row(y)[x];
    ++present_count_;
}

std::vector<Event> OffscreenWindow::poll_events() {
    std::vector<Event> out;
    out.reserve(queue_.size());
    while (!queue_.empty()) {
        out.push_back(std::move(queue_.front()));
        queue_.pop_front();
    }
    return out;
}

void OffscreenWindow::set_title(const std::string& title) { title_ = title; }

void OffscreenWindow::close() { closed_ = true; }

BackendStatus OffscreenBackend::status() const {
    return {BackendKind::Offscreen, true, "ok:deterministic-cpu"};
}

std::unique_ptr<Window> OffscreenBackend::open(const WindowDesc& desc) {
    return std::make_unique<OffscreenWindow>(desc);
}

}  // namespace cyberui
