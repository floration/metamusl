// dns.h - look up host names without ever stalling your game loop.
//
// WHAT THIS IS
//
//   The usual way to turn "example.com" into an IP address is getaddrinfo(). It blocks: it does
//   not return until an answer arrives, which can take many seconds on a bad network. In a game
//   that is a frozen screen. The usual workaround is to call it on another thread.
//
//   This library needs no extra thread. You start a lookup, call dns_pump() once per frame, and
//   check whether the answer has arrived yet.
//
// TYPICAL USE
//
//   dns_init();
//   DnsHandle lookup = dns_start("example.com");
//
//   // Then, once per frame:
//   dns_pump();
//
//   DnsAddr addresses[8];
//   int address_count;
//   DnsStatus status = dns_result(lookup, addresses, 8, &address_count);
//   if (status != DnsStatus::Pending) {
//       // Finished. Use the addresses if status is Ok, otherwise report the problem.
//       dns_release(lookup);
//   }
//
//   // Or, on a loading screen or in a command line tool, where waiting is fine:
//   while (dns_result(lookup) == DnsStatus::Pending) dns_wait(-1);
//
// RULES
//
//   * Every successful dns_start() needs a matching dns_release(), or its slot stays in use.
//   * Call everything from one thread, or put your own lock around it. There are no locks inside.
//
// BUILDING
//
//   Compile dns.cpp along with your project, as C++17 or later. Windows also needs ws2_32.lib,
//   which MSVC links automatically. Linux and macOS need nothing extra.
//
// How it works inside, and why, is explained at the top of dns.cpp.
#pragma once

#include <stdint.h>

// The library uses fixed size storage, so these are hard limits. Raise them if you need to.
// DNS_MAX_REQUESTS can't go above 64, because Windows can't wait on more than 64 things at once.
constexpr int DNS_MAX_REQUESTS = 64; // lookups alive at once, until they are released
constexpr int DNS_MAX_ADDRS = 32;    // addresses remembered per lookup, any more are dropped
constexpr int DNS_DEFAULT_TIMEOUT_MS = 10000;

// Which kind of address you want. Any asks for both kinds at the same time.
enum class DnsFamily : uint8_t { Any, IPv4, IPv6 };

enum class DnsStatus : uint8_t {
    Invalid,  // the handle was never valid, or has already been released
    Pending,  // still working on it
    Ok,       // finished, with at least one address
    NotFound, // the name doesn't exist, or has no address of the kind you asked for
    TimedOut, // nobody answered in time
    Failed,   // no usable DNS server, no network, or every server reported an error
};

// Identifies one lookup. Handles are never confused with each other: once released, an old handle
// reports Invalid, even if its slot has since been reused for a different lookup.
struct DnsHandle {
    uint32_t value = 0; // 0 means "no lookup"
    explicit operator bool() const { return value != 0; }
};

// One IP address. To connect to it, copy the bytes into a sockaddr_in or sockaddr_in6.
struct DnsAddr {
    DnsFamily family;  // IPv4 or IPv6, never Any
    uint8_t bytes[16]; // in network byte order, exactly as sockaddr wants. IPv4 uses the first 4.
    uint32_t scope_id; // goes in sin6_scope_id. Only matters for link-local IPv6, otherwise 0.
};

// You don't normally need this. It lets the tests point the Linux version at a fake DNS server.
// Windows and macOS ignore it, because there the operating system does the lookups.
struct DnsConfig {
    const char *resolv_conf_path = nullptr; // null means /etc/resolv.conf
    const char *hosts_path = nullptr;       // null means /etc/hosts
    uint16_t port = 0;                      // 0 means 53, the standard DNS port
};

// Call once before anything else. Returns false if networking is unavailable.
bool dns_init(const DnsConfig *config = nullptr);

// Cancels all lookups and frees everything. Every handle becomes Invalid.
// On Windows this can take up to a second if cancelled lookups are slow to stop.
void dns_shutdown();

// Starts a lookup and returns straight away.
//
// Returns an empty handle (which tests as false) if the name is malformed, or if
// DNS_MAX_REQUESTS lookups are already alive.
//
// host can also be an IP address such as "127.0.0.1" or "::1", which finishes immediately, so you
// can pass along whatever the player typed. Names must be ASCII: convert international names to
// punycode ("xn--...") first. timeout_ms <= 0 means DNS_DEFAULT_TIMEOUT_MS.
DnsHandle dns_start(const char *host, DnsFamily family = DnsFamily::Any, int timeout_ms = 0);

// Moves every lookup along. Call it once per frame. It never waits for the network.
void dns_pump();

// Sleeps until any lookup finishes, or until timeout_ms has passed. A negative timeout means as
// long as it takes. Returns true if a lookup finished. Returns false right away if nothing is
// pending. This is a real sleep that uses no CPU, and it pumps for you.
bool dns_wait(int timeout_ms);

// Checks on a lookup. If it is Ok, copies up to max_addresses addresses, best one first, and
// stores the number copied in *address_count. Can be called any number of times until release.
DnsStatus dns_result(DnsHandle handle, DnsAddr *addresses = nullptr, int max_addresses = 0,
                     int *address_count = nullptr);

// Finishes with a lookup so that its slot can be reused. Also how you cancel one early.
void dns_release(DnsHandle handle);
