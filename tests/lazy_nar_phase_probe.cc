#include "nix/main/shared.hh"
#include "nix/util/file-descriptor.hh"
#include "nix/util/file-system.hh"
#include "nix/util/hash.hh"
#include "nix/util/nar-accessor.hh"
#include "nix/util/serialise.hh"

#include <chrono>
#include <filesystem>
#include <fcntl.h>
#include <iomanip>
#include <iostream>
#include <string>

namespace {
using Clock = std::chrono::steady_clock;

double elapsed(Clock::time_point start)
{
    return std::chrono::duration<double>(Clock::now() - start).count();
}
}

int main(int argc, char ** argv)
{
    using namespace nix;
    try {
        if (argc < 3 || argc > 4)
            throw Error("usage: strata-lazy-nar-phase-probe BACKING_NAR EXPECTED_SRI [TRIALS]");
        unsigned long trials = 5;
        if (argc == 4) {
            size_t consumed;
            trials = std::stoul(argv[3], &consumed);
            if (consumed != std::string(argv[3]).size() || trials < 1 || trials > 20)
                throw Error("TRIALS must be between 1 and 20");
        }
        // Match native archive defaults without reading ambient Nix configuration.
        initNix(false);
        auto expected = Hash::parseSRI(argv[2]);
        if (expected.algo != HashAlgorithm::SHA256)
            throw Error("expected a SHA-256 source NAR identity");
        std::filesystem::path path(argv[1]);
        auto size = std::filesystem::file_size(path);
        std::cout << std::setprecision(12)
                  << "{\"nar_size\":" << size << ",\"trials\":[";
        for (unsigned long trial = 0; trial < trials; ++trial) {
            auto started = Clock::now();
            AutoCloseFD fd(open(path.c_str(), O_RDONLY | O_CLOEXEC));
            if (!fd)
                throw SysError("opening source NAR");
            auto openSeconds = elapsed(started);
            FdSource source(fd.get());
            started = Clock::now();
            auto listing = parseNarListing(source);
            try {
                char trailing;
                source(&trailing, 1);
                throw Error("source NAR has trailing bytes");
            } catch (EndOfFile &) {
            }
            auto parseSeconds = elapsed(started);
            started = Clock::now();
            auto accessor = makeLazyNarAccessor(std::move(listing), seekableGetNarBytes(path));
            auto constructSeconds = elapsed(started);
            started = Clock::now();
            auto treeHash = accessor->hashPath(CanonPath::root);
            auto hashSeconds = elapsed(started);
            if (treeHash != expected)
                throw Error("reconstructed tree does not match expected native NAR hash");
            started = Clock::now();
            auto rawHash = hashFile(HashAlgorithm::SHA256, path);
            auto rawSeconds = elapsed(started);
            if (rawHash != expected)
                throw Error("backing bytes do not match expected native NAR hash");
            if (trial)
                std::cout << ',';
            std::cout << "{\"trial\":" << trial
                      << ",\"open_seconds\":" << openSeconds
                      << ",\"parse_listing_seconds\":" << parseSeconds
                      << ",\"construct_accessor_seconds\":" << constructSeconds
                      << ",\"canonical_hash_seconds\":" << hashSeconds
                      << ",\"raw_hash_seconds\":" << rawSeconds
                      << ",\"verified_narHash\":\"" << treeHash.to_string(HashFormat::SRI, true)
                      << "\"}";
        }
        std::cout << "]}\n";
        return 0;
    } catch (const std::exception & error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
