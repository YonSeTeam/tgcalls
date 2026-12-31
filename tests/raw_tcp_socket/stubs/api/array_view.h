#ifndef TESTS_RAW_TCP_SOCKET_STUBS_API_ARRAY_VIEW_H_
#define TESTS_RAW_TCP_SOCKET_STUBS_API_ARRAY_VIEW_H_

#include <cassert>
#include <cstddef>
#include <cstdint>
#include <vector>

namespace rtc {

template <typename T>
class ArrayView {
 public:
  ArrayView() : data_(nullptr), size_(0) {}
  ArrayView(T* data, size_t size) : data_(data), size_(size) {}
  template <typename U>
  ArrayView(const std::vector<U>& vec) : data_(vec.data()), size_(vec.size()) {}

  T* data() const { return data_; }
  size_t size() const { return size_; }
  bool empty() const { return size_ == 0; }

  ArrayView<T> subview(size_t offset, size_t size) const {
    assert(offset <= size_);
    assert(size <= size_ - offset);
    return ArrayView<T>(data_ + offset, size);
  }

 private:
  T* data_;
  size_t size_;
};

}  // namespace rtc

#endif  // TESTS_RAW_TCP_SOCKET_STUBS_API_ARRAY_VIEW_H_
