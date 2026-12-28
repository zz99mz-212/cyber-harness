// cyberui - span kernels (scalar oracle + AVX2) with runtime dispatch.
#pragma once

#include <cstdint>

namespace cyberui {

// All spans operate on premultiplied RGBA8888. `n` is the pixel count.
// The AVX2 and scalar implementations must produce bit-identical output; the
// parity test enforces this over randomised inputs.

// dst = src (premultiplied) over dst, per pixel.
void blend_span_scalar(std::uint8_t* dst, const std::uint8_t* src, int n);
void blend_span_avx2(std::uint8_t* dst, const std::uint8_t* src, int n);
void blend_span(std::uint8_t* dst, const std::uint8_t* src, int n);

// dst = color over dst, where `coverage` (0..255) modulates color alpha.
// `color` is premultiplied RGBA.
void fill_span_scalar(std::uint8_t* dst, std::uint32_t color, const std::uint8_t* coverage, int n);
void fill_span_avx2(std::uint8_t* dst, std::uint32_t color, const std::uint8_t* coverage, int n);
void fill_span(std::uint8_t* dst, std::uint32_t color, const std::uint8_t* coverage, int n);

// dst *= (1 - coverage/255) for every channel (used to punch holes / shadow).
void erase_span_scalar(std::uint8_t* dst, const std::uint8_t* coverage, int n);
void erase_span_avx2(std::uint8_t* dst, const std::uint8_t* coverage, int n);
void erase_span(std::uint8_t* dst, const std::uint8_t* coverage, int n);

// True when the CPU supports AVX2 and the AVX2 kernels are used.
bool avx2_available();

}  // namespace cyberui
