#pragma once
#include <cstdint>
#include <cstddef>
#include <vector>

/*
 * splay_tree.hpp — ArborFlow Session Tracker (Splay Tree)
 * ---------------------------------------------------------
 * Self-balancing BST with splaying optimisation.
 * Tracks active network sessions and detects idle timeouts.
 *
 * A SessionKey uniquely identifies a bidirectional flow:
 *   (src_ip, dst_ip, src_port, dst_port, protocol)
 *
 * Splay trees are ideal for session caches because:
 *   - Recently accessed sessions bubble to root → O(1) typical access
 *   - Naturally hot-caches active connections
 *   - O(log n) amortised worst case
 *
 * C++ improvements over C version:
 *   - RAII: destructor frees all nodes automatically
 *   - sm_expire_idle returns expired keys via std::vector, no C buffer hacks
 *   - Non-copyable to prevent accidental shallow copies of node pointers
 *   - Consistent naming via class methods
 */

namespace ArborFlow {

struct SessionKey {
    uint32_t src_ip   = 0;
    uint32_t dst_ip   = 0;
    uint16_t src_port = 0;
    uint16_t dst_port = 0;
    uint8_t  protocol = 0;

    // Comparison for BST ordering
    int compareTo(const SessionKey& other) const noexcept;
};

struct SessionNode {
    SessionKey  key;
    uint64_t    lastSeenEpoch = 0;
    uint64_t    packetCount   = 0;
    uint64_t    byteCount     = 0;
    SessionNode* left         = nullptr;
    SessionNode* right        = nullptr;
};

class SessionManager {
public:
    explicit SessionManager(uint64_t idleTimeoutSec);
    ~SessionManager();

    // Non-copyable (raw node pointers), movable
    SessionManager(const SessionManager&)            = delete;
    SessionManager& operator=(const SessionManager&) = delete;
    SessionManager(SessionManager&&)                 = default;
    SessionManager& operator=(SessionManager&&)      = default;

    /*
     * touch         — Update or create a session. Returns the session node.
     *                 Splays the key to root for fast subsequent accesses.
     * contains      — True if session exists (splays to root as side effect).
     * remove        — Delete a session by key.
     * expireIdle    — Remove all sessions idle for longer than idleTimeoutSec.
     *                 Returns the count of sessions removed.
     * sessionCount  — Number of active sessions.
     */
    SessionNode* touch(SessionKey key, uint64_t packetBytes, uint64_t nowEpoch);
    bool         contains(SessionKey key);
    bool         remove(SessionKey key);
    std::size_t  expireIdle(uint64_t nowEpoch);
    std::size_t  sessionCount() const noexcept { return sessionCount_; }

private:
    SessionNode* root_           = nullptr;
    std::size_t  sessionCount_   = 0;
    uint64_t     idleTimeoutSec_ = 0;

    // Splay operations
    SessionNode* splay(SessionNode* root, SessionKey key);
    static SessionNode* rotateRight(SessionNode* node);
    static SessionNode* rotateLeft(SessionNode*  node);
    static void destroyPostorder(SessionNode* node);
    static SessionNode* makeNode(SessionKey key, uint64_t bytes, uint64_t now);

    // Collect expired keys into a vector for batch removal
    void collectExpired(SessionNode* node, uint64_t nowEpoch,
                        std::vector<SessionKey>& expired) const;
};

} // namespace ArborFlow
