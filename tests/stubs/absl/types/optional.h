#ifndef TESTS_STUBS_ABSL_TYPES_OPTIONAL_H
#define TESTS_STUBS_ABSL_TYPES_OPTIONAL_H

#include <optional>

namespace absl {

template <typename T>
using optional = std::optional<T>;

inline constexpr std::nullopt_t nullopt = std::nullopt;

} // namespace absl

#endif
