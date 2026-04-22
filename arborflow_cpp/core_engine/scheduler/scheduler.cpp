#include "scheduler.hpp"

/*
 * scheduler.cpp — ArborFlow Priority Scheduler (Max Heap)
 * --------------------------------------------------------
 * Array-based max heap. Higher priority packets bubble to the top.
 * heapify_up and heapify_down maintain the heap property.
 */

namespace ArborFlow {

void Scheduler::swap(std::size_t a, std::size_t b) {
    Packet tmp = heap_[a];
    heap_[a]   = heap_[b];
    heap_[b]   = tmp;
}

void Scheduler::heapifyUp(std::size_t index) {
    while (index > 0) {
        std::size_t parent = (index - 1) / 2;
        if (heap_[index].priority > heap_[parent].priority) {
            swap(index, parent);
            index = parent;
        } else {
            break;
        }
    }
}

void Scheduler::heapifyDown(std::size_t index) {
    while (true) {
        std::size_t left    = 2 * index + 1;
        std::size_t right   = 2 * index + 2;
        std::size_t largest = index;

        if (left < size_ && heap_[left].priority > heap_[largest].priority)
            largest = left;

        if (right < size_ && heap_[right].priority > heap_[largest].priority)
            largest = right;

        if (largest == index) break;

        swap(index, largest);
        index = largest;
    }
}

bool Scheduler::insert(const Packet& p) {
    if (size_ >= MAX_CAPACITY) return false;

    heap_[size_] = p;
    heapifyUp(size_);
    size_++;
    return true;
}

bool Scheduler::extract(Packet& p) {
    if (size_ == 0) return false;

    p          = heap_[0];
    heap_[0]   = heap_[size_ - 1];
    size_--;

    if (size_ > 0) heapifyDown(0);
    return true;
}

std::optional<Packet> Scheduler::peek() const {
    if (size_ == 0) return std::nullopt;
    return heap_[0];
}

} // namespace ArborFlow
