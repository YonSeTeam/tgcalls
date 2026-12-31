#ifndef TESTS_STUBS_ABSL_TYPES_VARIANT_H
#define TESTS_STUBS_ABSL_TYPES_VARIANT_H

#include <variant>

namespace absl {

template <typename... Ts>
using variant = std::variant<Ts...>;

} // namespace absl

#endif
