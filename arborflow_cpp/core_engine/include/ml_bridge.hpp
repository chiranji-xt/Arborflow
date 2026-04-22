#pragma once
#include <cstdint>
#include <string>

namespace ArborFlow {

class Gatekeeper; // forward declaration

class MLBridge {
public:
    // pythonScript = path to integrated_firewall.py
    explicit MLBridge(const std::string& pythonScript);
    ~MLBridge();

    // Non-copyable
    MLBridge(const MLBridge&)            = delete;
    MLBridge& operator=(const MLBridge&) = delete;

    // Start the Python subprocess
    bool start();

    // Send a flow CSV line to Python for scoring.
    // If Python responds DROP, adds IP to gatekeeper watchlist.
    // Returns true if the flow was flagged as malicious.
    bool scoreFlow(const std::string& csvLine, Gatekeeper& gatekeeper);

    // Stop the Python subprocess
    void stop();

    bool isRunning() const noexcept { return running_; }

private:
    std::string pythonScript_;
    int         pipeToChild_[2]   = {-1, -1}; // C++ writes here
    int         pipeFromChild_[2] = {-1, -1}; // C++ reads here
    pid_t       childPid_         = -1;
    bool        running_          = false;

    FILE*       writeEnd_  = nullptr;
    FILE*       readEnd_   = nullptr;
};

} // namespace ArborFlow