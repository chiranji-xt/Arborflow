#include "../include/ml_bridge.hpp"
#include "../include/gatekeeper.hpp"
#include <cstdio>
#include <cstring>
#include <unistd.h>
#include <sys/wait.h>

namespace ArborFlow {

MLBridge::MLBridge(const std::string& pythonScript)
    : pythonScript_(pythonScript) {}

MLBridge::~MLBridge() {
    if (running_) stop();
}

bool MLBridge::start() {
    if (pipe(pipeToChild_) != 0 || pipe(pipeFromChild_) != 0) {
        std::fprintf(stderr, "[MLBridge] Failed to create pipes\n");
        return false;
    }

    childPid_ = fork();
    if (childPid_ < 0) {
        std::fprintf(stderr, "[MLBridge] fork() failed\n");
        return false;
    }

    if (childPid_ == 0) {
        // Child process — set up stdin/stdout and exec Python
        dup2(pipeToChild_[0],   STDIN_FILENO);
        dup2(pipeFromChild_[1], STDOUT_FILENO);

        close(pipeToChild_[1]);
        close(pipeFromChild_[0]);

        execlp("python3", "python3", pythonScript_.c_str(), nullptr);
        std::fprintf(stderr, "[MLBridge] exec python3 failed\n");
        _exit(1);
    }

    // Parent process
    close(pipeToChild_[0]);
    close(pipeFromChild_[1]);

    writeEnd_ = fdopen(pipeToChild_[1],   "w");
    readEnd_  = fdopen(pipeFromChild_[0], "r");

    if (!writeEnd_ || !readEnd_) {
        std::fprintf(stderr, "[MLBridge] fdopen failed\n");
        return false;
    }

    running_ = true;
    std::printf("[MLBridge] Python ML subprocess started (PID %d)\n", childPid_);
    return true;
}

bool MLBridge::scoreFlow(const std::string& csvLine, Gatekeeper& gatekeeper) {
    if (!running_) return false;

    // Send flow CSV to Python
    std::fprintf(writeEnd_, "%s\n", csvLine.c_str());
    std::fflush(writeEnd_);

    // Read verdict from Python: "DROP <ip_as_uint32>" or "PASS"
    char response[128] = {};
    if (!std::fgets(response, sizeof(response), readEnd_)) return false;

    if (std::strncmp(response, "DROP", 4) == 0) {
        uint32_t ip = 0;
        std::sscanf(response + 5, "%u", &ip);
        gatekeeper.watchlistAdd(ip);
        std::printf("[MLBridge] ML flagged IP %u — added to watchlist\n", ip);
        return true;
    }

    return false; // PASS
}

void MLBridge::stop() {
    if (!running_) return;
    running_ = false;

    if (writeEnd_) { std::fclose(writeEnd_); writeEnd_ = nullptr; }
    if (readEnd_)  { std::fclose(readEnd_);  readEnd_  = nullptr; }

    if (childPid_ > 0) {
        waitpid(childPid_, nullptr, 0);
        childPid_ = -1;
    }

    std::printf("[MLBridge] Python ML subprocess stopped\n");
}

} // namespace ArborFlow