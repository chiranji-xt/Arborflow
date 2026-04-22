#include "../include/splay_tree.hpp"
#include <cstring>

/*
 * splay_tree.cpp — ArborFlow Session Tracker (Splay Tree)
 * --------------------------------------------------------
 * Top-down splay implementation using a header sentinel node.
 * The key insight: splaying moves the target node to root,
 * making recently-accessed sessions O(1) on next access.
 */

namespace ArborFlow {

// ------------------------------------------------------------------ //
//  SessionKey comparison                                              //
// ------------------------------------------------------------------ //

int SessionKey::compareTo(const SessionKey& o) const noexcept {
    if (src_ip   != o.src_ip)   return src_ip   < o.src_ip   ? -1 : 1;
    if (dst_ip   != o.dst_ip)   return dst_ip   < o.dst_ip   ? -1 : 1;
    if (src_port != o.src_port) return src_port < o.src_port ? -1 : 1;
    if (dst_port != o.dst_port) return dst_port < o.dst_port ? -1 : 1;
    if (protocol != o.protocol) return protocol < o.protocol ? -1 : 1;
    return 0;
}

// ------------------------------------------------------------------ //
//  Static helpers                                                     //
// ------------------------------------------------------------------ //

SessionNode* SessionManager::makeNode(SessionKey key, uint64_t bytes, uint64_t now) {
    SessionNode* n  = new (std::nothrow) SessionNode();
    if (!n) return nullptr;
    n->key            = key;
    n->packetCount    = 1;
    n->byteCount      = bytes;
    n->lastSeenEpoch  = now;
    return n;
}

SessionNode* SessionManager::rotateRight(SessionNode* node) {
    SessionNode* pivot = node->left;
    node->left         = pivot->right;
    pivot->right       = node;
    return pivot;
}

SessionNode* SessionManager::rotateLeft(SessionNode* node) {
    SessionNode* pivot = node->right;
    node->right        = pivot->left;
    pivot->left        = node;
    return pivot;
}

void SessionManager::destroyPostorder(SessionNode* node) {
    if (!node) return;
    destroyPostorder(node->left);
    destroyPostorder(node->right);
    delete node;
}

// ------------------------------------------------------------------ //
//  Top-down splay                                                     //
// ------------------------------------------------------------------ //

SessionNode* SessionManager::splay(SessionNode* root, SessionKey key) {
    if (!root) return nullptr;

    // Sentinel node: its left/right subtrees will form the assembled tree
    SessionNode  header;
    header = SessionNode{};
    SessionNode* leftMax  = &header; // right end of left assembled tree
    SessionNode* rightMin = &header; // left end of right assembled tree

    while (true) {
        int cmp = key.compareTo(root->key);

        if (cmp < 0) {
            if (!root->left) break;
            if (key.compareTo(root->left->key) < 0) {
                // Zig-zig: rotate right before linking
                root = rotateRight(root);
                if (!root->left) break;
            }
            // Link root into right tree
            rightMin->left = root;
            rightMin       = root;
            root           = root->left;

        } else if (cmp > 0) {
            if (!root->right) break;
            if (key.compareTo(root->right->key) > 0) {
                // Zig-zig: rotate left before linking
                root = rotateLeft(root);
                if (!root->right) break;
            }
            // Link root into left tree
            leftMax->right = root;
            leftMax        = root;
            root           = root->right;

        } else {
            break; // Found
        }
    }

    // Assemble the three parts
    leftMax->right  = root->left;
    rightMin->left  = root->right;
    root->left      = header.right;
    root->right     = header.left;

    return root;
}

// ------------------------------------------------------------------ //
//  SessionManager public API                                          //
// ------------------------------------------------------------------ //

SessionManager::SessionManager(uint64_t idleTimeoutSec)
    : idleTimeoutSec_(idleTimeoutSec) {}

SessionManager::~SessionManager() {
    destroyPostorder(root_);
}

SessionNode* SessionManager::touch(SessionKey key, uint64_t packetBytes, uint64_t nowEpoch) {
    if (!root_) {
        root_ = makeNode(key, packetBytes, nowEpoch);
        if (root_) sessionCount_ = 1;
        return root_;
    }

    root_ = splay(root_, key);
    int cmp = key.compareTo(root_->key);

    if (cmp == 0) {
        // Session exists — update stats
        root_->packetCount++;
        root_->byteCount      += packetBytes;
        root_->lastSeenEpoch   = nowEpoch;
        return root_;
    }

    // New session — insert at root
    SessionNode* node = makeNode(key, packetBytes, nowEpoch);
    if (!node) return nullptr;

    if (cmp < 0) {
        node->left  = root_->left;
        node->right = root_;
        root_->left = nullptr;
    } else {
        node->right  = root_->right;
        node->left   = root_;
        root_->right = nullptr;
    }

    root_ = node;
    sessionCount_++;
    return root_;
}

bool SessionManager::contains(SessionKey key) {
    if (!root_) return false;
    root_ = splay(root_, key);
    return key.compareTo(root_->key) == 0;
}

bool SessionManager::remove(SessionKey key) {
    if (!root_) return false;

    root_ = splay(root_, key);
    if (key.compareTo(root_->key) != 0) return false;

    SessionNode* toDelete = root_;

    if (!root_->left) {
        root_ = root_->right;
    } else {
        // Splay max of left subtree, then attach right
        root_        = splay(root_->left, key);
        root_->right = toDelete->right;
    }

    delete toDelete;
    if (sessionCount_ > 0) sessionCount_--;
    return true;
}

void SessionManager::collectExpired(SessionNode* node, uint64_t nowEpoch,
                                    std::vector<SessionKey>& expired) const {
    if (!node) return;
    collectExpired(node->left,  nowEpoch, expired);
    if (nowEpoch >= node->lastSeenEpoch) {
        uint64_t age = nowEpoch - node->lastSeenEpoch;
        if (age > idleTimeoutSec_) expired.push_back(node->key);
    }
    collectExpired(node->right, nowEpoch, expired);
}

std::size_t SessionManager::expireIdle(uint64_t nowEpoch) {
    if (!root_) return 0;

    std::vector<SessionKey> expired;
    collectExpired(root_, nowEpoch, expired);

    std::size_t removed = 0;
    for (const auto& k : expired)
        removed += remove(k) ? 1 : 0;

    return removed;
}

} // namespace ArborFlow
