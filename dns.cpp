// dns.cpp - see dns.h for how to use the library. This comment explains how it works and why.
//
// THE BIG DECISION: THREE BACKENDS
//
//   How a computer looks up names is a system setting, and more complicated than it sounds: VPNs,
//   company networks and parental controls all hook into it. So the best approach is to ask the
//   operating system, provided it offers a way to ask that doesn't block:
//
//     Windows  GetAddrInfoExW, which signals an event when it's done.
//     macOS    DNSServiceGetAddrInfo, which gives us a socket that becomes readable when it's done.
//     Linux    has no good equivalent. getaddrinfo() blocks, and glibc's getaddrinfo_a() secretly
//              starts threads. So on Linux we speak the DNS protocol ourselves.
//
//   The Linux code was not extracted from musl, although that was the original idea. musl's
//   resolver is one function that loops until it has an answer. Turning that inside out, so it can
//   stop and resume between frames, means rewriting nearly all of it anyway.
//
// HOW A LOOKUP FLOWS THROUGH THE CODE
//
//   dns_start()  claims a slot in g_requests and calls backend_start().
//   dns_pump()   calls backend_pump() for each pending request, which checks for news without
//                waiting, then enforces the deadline.
//   finish()     is where every request ends up, whether it worked or not.
//   dns_wait()   is a loop of "pump, then sleep until something could have changed".
//
//   Each platform implements the same small set of backend_* functions, declared under "What each
//   backend provides". Everything above that line and the public API at the bottom is shared.
//
// CHOICES THAT MIGHT LOOK ODD
//
//   * Fixed size arrays instead of dynamic containers. There is no STL here by design, 64 lookups
//     is plenty for a game, and a fixed limit can't leak or grow without bound.
//   * No caching. The operating system or router almost always has a cache already, and getting
//     expiry wrong causes baffling bugs.
//   * No "search domains" (where looking up "fileserver" tries "fileserver.mycompany.com" too).
//     Games connect to full names. The Linux version doesn't do it.
//   * Linux ignores NSS plugins (/etc/nsswitch.conf). Using them means loading glibc's blocking
//     plugins, which is exactly what we're avoiding. In practice this mostly means that ".local"
//     names only work if the system's own DNS server handles them, as systemd-resolved can.

#include "dns.h"

#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#   define DNS_WINDOWS 1
#   ifndef WIN32_LEAN_AND_MEAN
#       define WIN32_LEAN_AND_MEAN
#   endif
#   ifndef NOMINMAX
#       define NOMINMAX
#   endif
#   if !defined(_WIN32_WINNT) || _WIN32_WINNT < 0x0602
#       undef _WIN32_WINNT
#       define _WIN32_WINNT 0x0602 // Windows 8, the first version with GetAddrInfoExCancel
#   endif
#   include <winsock2.h> // has to come before windows.h
#   include <ws2tcpip.h>
#   include <windows.h>
#   ifdef _MSC_VER
#       pragma comment(lib, "ws2_32.lib")
#   endif
#   ifdef __MINGW32__
        // MinGW's library contains these two functions, but its headers may not declare them.
        extern "C" {
        WINSOCK_API_LINKAGE INT WSAAPI GetAddrInfoExCancel(LPHANDLE);
        WINSOCK_API_LINKAGE INT WSAAPI GetAddrInfoExOverlappedResult(LPOVERLAPPED);
        }
#   endif
#else
#   include <arpa/inet.h>
#   include <errno.h>
#   include <fcntl.h>
#   include <net/if.h>
#   include <netinet/in.h>
#   include <poll.h>
#   include <sys/socket.h>
#   include <sys/stat.h>
#   include <time.h>
#   include <unistd.h>
#   if defined(__APPLE__)
#       define DNS_APPLE 1
#       include <dns_sd.h>
#   else
#       define DNS_LINUX 1
#       include <sys/random.h>
#   endif
#endif

// Everything in this anonymous namespace is private to this file, so none of these short names
// can clash with names in your game.
namespace {

// The longest name DNS allows, written as text without a trailing dot.
constexpr int MAX_HOST_LENGTH = 253;

template <typename T>
constexpr T min_of(T a, T b) {
    return a < b ? a : b;
}

// =================================================================================================
// What each backend remembers about a request
// =================================================================================================

#if DNS_WINDOWS

struct WindowsLookup; // defined in the Windows section

struct BackendState {
    WindowsLookup *lookup; // null when nothing is in progress
};

#elif DNS_APPLE

struct BackendState {
    DNSServiceRef service; // our connection to the system's DNS service, null when closed
    bool waiting_for_ipv4;
    bool waiting_for_ipv6;
    bool more_coming; // the system said it has more results queued up for us right now
    bool error;
};

#else // Linux

constexpr int MAX_SERVERS = 3; // glibc and musl also only use the first three in resolv.conf

// DNS packets don't store names as text. Each part between the dots (a "label") is stored as a
// length byte followed by its characters, and a zero byte ends the name. So "example.com" becomes
// 7 e x a m p l e 3 c o m 0. The comments below call this "wire format".
constexpr int MAX_WIRE_NAME_LENGTH = 255;

struct Server {
    sockaddr_storage address; // big enough for either IPv4 or IPv6
    socklen_t address_length;
};

// One question ("what are the IPv4 addresses of example.com?") and our progress in getting it
// answered. We ask over UDP, trying each server in turn. If an answer is too big for UDP, the
// server says so and we ask again over TCP.
//
// This struct is what makes the resolver non-blocking. A blocking resolver keeps all of this in
// local variables while it sits in a loop. We keep it here, so we can return to the game after
// every step and pick up where we left off on the next frame.
struct Query {
    bool active; // false once answered or given up on
    bool failed; // only meaningful once inactive: true if we gave up
    bool has_partial_answer; // we got some addresses from an answer that was cut short

    // Whether to include the EDNS extension, which tells the server we accept bigger UDP packets.
    // Turned off if a server is too old to understand it.
    bool use_edns;

    uint16_t record_type; // RECORD_A for IPv4 or RECORD_AAAA for IPv6
    uint16_t id;          // random number that the server copies into its answer

    uint8_t current_server; // the one we asked most recently
    uint8_t next_server;    // the one to ask next

    // One bit per server that gave a definite error, so we don't ask it again. Servers that merely
    // stayed silent aren't included, since packets get lost and they may answer next time.
    uint8_t broken_servers;

    int times_sent;
    uint64_t retry_at; // when to give up on current_server and move on

    // One socket per server, -1 if not open. They stay open after we move on to another server, so
    // that a slow answer to an earlier attempt is still accepted.
    int udp_sockets[MAX_SERVERS];

    // The TCP connection, only used when an answer doesn't fit in UDP. A TCP stream can deliver any
    // number of bytes at a time, so we have to count how far along we are in each direction.
    int tcp_socket; // -1 when there is no connection
    int tcp_server;
    int tcp_bytes_sent;
    int tcp_bytes_received;       // including the two length bytes
    uint8_t tcp_length_prefix[2]; // over TCP, every DNS message is preceded by its length
    uint8_t *tcp_message;         // allocated once we know the length
};

struct BackendState {
    Query queries[2]; // one for IPv4 and one for IPv6, or just one of them
    int query_count;

    // A copy of the server list. If the network changes and the list is reloaded halfway through a
    // lookup, the server numbers stored in each Query must keep meaning the same servers.
    Server servers[MAX_SERVERS];
    int server_count;

    uint8_t wire_name[MAX_WIRE_NAME_LENGTH];
    int wire_name_length;
};

#endif

// =================================================================================================
// State shared by all platforms
// =================================================================================================

struct Request {
    bool in_use;
    DnsStatus status;
    DnsFamily family;    // what the caller asked for
    uint32_t generation; // how often this slot has been used, see make_handle()
    uint64_t deadline;   // in now_ms() time
    char host[MAX_HOST_LENGTH + 1]; // lower case, no trailing dot
    DnsAddr addresses[DNS_MAX_ADDRS];
    int address_count;
    BackendState backend;
};

Request g_requests[DNS_MAX_REQUESTS];
bool g_initialised;

// Goes up by one whenever a request finishes. dns_wait() watches it to know when to return.
uint32_t g_finished_count;

// =================================================================================================
// What each backend provides
// =================================================================================================

bool backend_init(const DnsConfig &config);
void backend_shutdown();

// Begins a lookup. Can call finish() straight away, for example if there is no network.
void backend_start(Request &request, uint64_t now);

// Checks for progress without waiting. Calls finish() if the lookup is over.
void backend_pump(Request &request, uint64_t now);

// Stops work and frees resources. Must be harmless if called again.
void backend_cancel(Request &request);

// Called on every pump, for chores that don't belong to any one request.
void backend_housekeeping();

// Sleeps until any pending request might have news, or for max_ms. Negative means no limit.
void backend_sleep(uint64_t now, int64_t max_ms);

// Puts the addresses most likely to work first.
void backend_sort_addresses(Request &request);

// Milliseconds on a clock that only goes forwards. The normal clock is no good for timeouts,
// because it jumps when the user or the network corrects the time.
uint64_t now_ms();

// =================================================================================================
// Helpers shared by all platforms
// =================================================================================================

// Every request ends here. status is the outcome to report if there are no addresses. If there are
// any at all the lookup counts as a success, even if, say, the IPv6 half of it timed out.
void finish(Request &request, DnsStatus status) {
    backend_cancel(request);
    if (request.address_count > 0) {
        status = DnsStatus::Ok;
        backend_sort_addresses(request);
    }
    request.status = status;
    g_finished_count++;
}

#if !DNS_WINDOWS
// IPv4 and IPv6 addresses are separate questions with separate answers. Once one has been
// answered, this is how much longer we wait for the other. Without a limit, a network that
// silently drops IPv6 questions would make every lookup take the full timeout, even though a
// perfectly good IPv4 address arrived in the first few milliseconds.
constexpr int OTHER_FAMILY_GRACE_MS = 500;

// Call when one address family has been answered. Shortens the wait for the other one. Windows
// doesn't need this, because it only reports back once it has finished with both.
void start_grace_period(Request &request, uint64_t now) {
    request.deadline = min_of(request.deadline, now + OTHER_FAMILY_GRACE_MS);
}
#endif

// Ignores duplicates and addresses of a kind the caller didn't ask for.
void add_address(Request &request, const DnsAddr &address) {
    if (request.family != DnsFamily::Any && request.family != address.family) return;

    for (int i = 0; i < request.address_count; i++) {
        const DnsAddr &existing = request.addresses[i];
        if (existing.family == address.family && existing.scope_id == address.scope_id &&
            memcmp(existing.bytes, address.bytes, sizeof(address.bytes)) == 0) {
            return;
        }
    }

    if (request.address_count < DNS_MAX_ADDRS) {
        request.addresses[request.address_count++] = address;
    }
}

// Unused bytes are always zero, which is what lets add_address() compare all 16.
DnsAddr make_address(DnsFamily family, const void *bytes, uint32_t scope_id = 0) {
    DnsAddr address = {};
    address.family = family;
    memcpy(address.bytes, bytes, family == DnsFamily::IPv4 ? 4 : 16);
    address.scope_id = scope_id;
    return address;
}

#if !DNS_LINUX
// Windows and macOS hand us addresses in the form the sockets API uses.
void add_socket_address(Request &request, const sockaddr *address) {
    if (address->sa_family == AF_INET) {
        const sockaddr_in *ipv4 = (const sockaddr_in *)address;
        add_address(request, make_address(DnsFamily::IPv4, &ipv4->sin_addr));
    } else if (address->sa_family == AF_INET6) {
        const sockaddr_in6 *ipv6 = (const sockaddr_in6 *)address;
        add_address(request, make_address(DnsFamily::IPv6, &ipv6->sin6_addr,
                                          (uint32_t)ipv6->sin6_scope_id));
    }
}
#endif

// Recognises text that is already an IP address, such as "10.0.0.1" or "::1".
bool parse_ip_address(const char *text, DnsAddr *address) {
    uint8_t bytes[16];
    if (inet_pton(AF_INET, text, bytes) == 1) {
        *address = make_address(DnsFamily::IPv4, bytes);
        return true;
    }
    if (inet_pton(AF_INET6, text, bytes) == 1) {
        *address = make_address(DnsFamily::IPv6, bytes);
        return true;
    }
    return false;
}

// Like tolower(), but not affected by the user's language settings.
char to_lower(char c) {
    return c >= 'A' && c <= 'Z' ? (char)(c - 'A' + 'a') : c;
}

// Checks that a name could exist in DNS, and converts it to one standard form: lower case, without
// the optional trailing dot. After this, the rest of the code can compare names byte for byte and
// can rely on every label being 1 to 63 characters long. Returns false if the name is malformed.
bool normalise_host(const char *host, char normalised[MAX_HOST_LENGTH + 1]) {
    int length = 0;
    int label_length = 0;

    for (; *host; host++) {
        char c = to_lower(*host);
        if (c == '.') {
            if (label_length == 0) return false; // starts with a dot, or has two in a row
            if (host[1] == 0) break;             // a single trailing dot is allowed
            label_length = 0;
        } else {
            // Underscores aren't allowed in host names strictly speaking, but people use them.
            bool allowed = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_';
            label_length++;
            if (!allowed || label_length > 63) return false;
        }
        if (length == MAX_HOST_LENGTH) return false;
        normalised[length++] = c;
    }

    normalised[length] = 0;
    return length > 0;
}

// True for "localhost" and anything ending in ".localhost".
bool is_localhost(const char *host) {
    constexpr const char *SUFFIX = ".localhost";
    size_t host_length = strlen(host);
    size_t suffix_length = strlen(SUFFIX);
    if (strcmp(host, "localhost") == 0) return true;
    return host_length > suffix_length && strcmp(host + host_length - suffix_length, SUFFIX) == 0;
}

// A handle is a slot number in the low 8 bits, with the slot's generation above it. The generation
// goes up each time a slot is reused, so a stale handle no longer matches and is caught, rather
// than silently referring to somebody else's lookup.
static_assert(DNS_MAX_REQUESTS <= 256, "the slot number has to fit in 8 bits");
constexpr uint32_t MAX_GENERATION = 0xffffff;

DnsHandle make_handle(const Request &request) {
    uint32_t slot = (uint32_t)(&request - g_requests);
    DnsHandle handle;
    handle.value = request.generation << 8 | slot;
    return handle;
}

// Returns null if the handle is empty or stale.
Request *find_request(DnsHandle handle) {
    uint32_t slot = handle.value & 0xff;
    uint32_t generation = handle.value >> 8;
    if (!handle || slot >= (uint32_t)DNS_MAX_REQUESTS) return nullptr;
    Request &request = g_requests[slot];
    return request.in_use && request.generation == generation ? &request : nullptr;
}

// =================================================================================================
// WINDOWS
//
// GetAddrInfoExW is the asynchronous version of getaddrinfo(). We give it an event, it returns
// immediately, and the event is signalled when the answer is ready. Windows may use threads of its
// own behind the scenes, but that's its business and we never see them.
// =================================================================================================
#if DNS_WINDOWS

static_assert(DNS_MAX_REQUESTS <= MAXIMUM_WAIT_OBJECTS, "we wait on one event per request");

// The most time dns_shutdown() will spend waiting for cancelled lookups, in total.
constexpr DWORD SHUTDOWN_WAIT_MS = 1000;

// Everything Windows needs for one lookup. It keeps pointers to this and writes to it until the
// lookup is over, and cancelling only *asks* it to stop. So this memory can't be part of the
// Request, which may be reused right after a cancel, and can't be freed until the event fires.
// Waiting for that would block the game, so cancelled lookups go on a list and
// backend_housekeeping() frees each one once Windows has let go of it.
struct WindowsLookup {
    OVERLAPPED overlapped; // holds the event that signals completion
    HANDLE cancel_handle;
    ADDRINFOEXW hints;
    PADDRINFOEXW results;
    wchar_t host[MAX_HOST_LENGTH + 1];
    WindowsLookup *next_cancelled;
};

WindowsLookup *g_cancelled_lookups; // linked list

uint64_t now_ms() {
    return GetTickCount64();
}

bool is_signalled(HANDLE event) {
    return WaitForSingleObject(event, 0) == WAIT_OBJECT_0; // a timeout of 0 means just look
}

void free_lookup(WindowsLookup *lookup) {
    if (lookup->results) FreeAddrInfoExW(lookup->results);
    if (lookup->overlapped.hEvent) CloseHandle(lookup->overlapped.hEvent);
    free(lookup);
}

bool backend_init(const DnsConfig &) {
    WSADATA unused;
    return WSAStartup(MAKEWORD(2, 2), &unused) == 0;
}

void backend_shutdown() {
    uint64_t give_up_at = now_ms() + SHUTDOWN_WAIT_MS;
    while (g_cancelled_lookups) {
        WindowsLookup *lookup = g_cancelled_lookups;
        g_cancelled_lookups = lookup->next_cancelled;

        uint64_t now = now_ms();
        DWORD time_left = now < give_up_at ? (DWORD)(give_up_at - now) : 0;
        // If Windows still hasn't let go, leak the memory. Freeing memory that somebody else is
        // about to write to would be far worse.
        if (WaitForSingleObject(lookup->overlapped.hEvent, time_left) == WAIT_OBJECT_0) {
            free_lookup(lookup);
        }
    }
    WSACleanup();
}

// Frees cancelled lookups that Windows has finished with.
void backend_housekeeping() {
    // link points at whichever pointer leads to the current item, either the head of the list or
    // the previous item's next_cancelled. That way removing an item needs no special cases.
    WindowsLookup **link = &g_cancelled_lookups;
    while (*link) {
        WindowsLookup *lookup = *link;
        if (is_signalled(lookup->overlapped.hEvent)) {
            *link = lookup->next_cancelled;
            free_lookup(lookup);
        } else {
            link = &lookup->next_cancelled;
        }
    }
}

// Called when Windows is done with a lookup. error is NO_ERROR or a Windows error code.
void complete_lookup(Request &request, int error) {
    WindowsLookup *lookup = request.backend.lookup;
    request.backend.lookup = nullptr; // so that finish() doesn't try to cancel it

    if (error == NO_ERROR) {
        for (PADDRINFOEXW result = lookup->results; result; result = result->ai_next) {
            add_socket_address(request, result->ai_addr);
        }
    }
    free_lookup(lookup);

    bool lookup_worked = error == NO_ERROR || error == WSAHOST_NOT_FOUND || error == WSANO_DATA;
    finish(request, lookup_worked ? DnsStatus::NotFound : DnsStatus::Failed);
}

void backend_start(Request &request, uint64_t) {
    WindowsLookup *lookup = (WindowsLookup *)calloc(1, sizeof(WindowsLookup));
    if (!lookup) {
        finish(request, DnsStatus::Failed);
        return;
    }
    request.backend.lookup = lookup;

    // Manual reset, so the event stays signalled however often we look at it.
    lookup->overlapped.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!lookup->overlapped.hEvent) {
        complete_lookup(request, WSA_NOT_ENOUGH_MEMORY);
        return;
    }

    // The name is plain ASCII by now, so widening each character is a correct conversion.
    for (int i = 0; request.host[i]; i++) lookup->host[i] = (wchar_t)request.host[i];

    switch (request.family) {
        case DnsFamily::Any:  lookup->hints.ai_family = AF_UNSPEC; break;
        case DnsFamily::IPv4: lookup->hints.ai_family = AF_INET;   break;
        case DnsFamily::IPv6: lookup->hints.ai_family = AF_INET6;  break;
    }
    // Without this, Windows lists every address once per socket type.
    lookup->hints.ai_socktype = SOCK_STREAM;

    int error = GetAddrInfoExW(lookup->host, nullptr, NS_DNS, nullptr, &lookup->hints,
                               &lookup->results, nullptr, &lookup->overlapped, nullptr,
                               &lookup->cancel_handle);

    // WSA_IO_PENDING is the normal case, meaning it's working on it. Anything else means it's
    // already over, for better or worse, and the event won't be signalled.
    if (error != WSA_IO_PENDING) complete_lookup(request, error);
}

void backend_pump(Request &request, uint64_t) {
    WindowsLookup *lookup = request.backend.lookup;
    if (is_signalled(lookup->overlapped.hEvent)) {
        complete_lookup(request, GetAddrInfoExOverlappedResult(&lookup->overlapped));
    }
}

void backend_cancel(Request &request) {
    WindowsLookup *lookup = request.backend.lookup;
    if (!lookup) return;
    request.backend.lookup = nullptr;

    GetAddrInfoExCancel(&lookup->cancel_handle);
    lookup->next_cancelled = g_cancelled_lookups;
    g_cancelled_lookups = lookup;
}

void backend_sort_addresses(Request &) {
    // Windows has already put them in the best order.
}

void backend_sleep(uint64_t now, int64_t max_ms) {
    HANDLE events[DNS_MAX_REQUESTS];
    DWORD event_count = 0;

    for (Request &request : g_requests) {
        if (!request.in_use || request.status != DnsStatus::Pending) continue;
        events[event_count++] = request.backend.lookup->overlapped.hEvent;

        int64_t time_left = request.deadline > now ? (int64_t)(request.deadline - now) : 0;
        if (max_ms < 0 || time_left < max_ms) max_ms = time_left;
    }

    if (event_count == 0) return;
    DWORD result = WaitForMultipleObjects(event_count, events, FALSE, (DWORD)max_ms);
    if (result == WAIT_FAILED) Sleep(1); // should never happen, but if it does, don't spin
}

#else // not Windows

// =================================================================================================
// SHARED BY MACOS AND LINUX
//
// Both wait on sockets, so both can sleep with poll().
// =================================================================================================

uint64_t now_ms() {
    timespec time;
    clock_gettime(CLOCK_MONOTONIC, &time);
    return (uint64_t)time.tv_sec * 1000 + (uint64_t)time.tv_nsec / 1000000;
}

// Checks whether this computer has any way to reach an IPv6 address. "Connecting" a UDP socket
// sends nothing. It only makes the kernel look up a route, and that's all we want to know.
bool has_ipv6_route(const DnsAddr &address) {
    sockaddr_in6 target = {};
    target.sin6_family = AF_INET6;
    target.sin6_port = htons(53); // any port will do
    target.sin6_scope_id = address.scope_id;
    memcpy(&target.sin6_addr, address.bytes, 16);

    int test_socket = socket(AF_INET6, SOCK_DGRAM, 0);
    if (test_socket < 0) return false;
    bool reachable = connect(test_socket, (const sockaddr *)&target, sizeof(target)) == 0;
    close(test_socket);
    return reachable;
}

// Puts IPv6 first if this computer can use it, otherwise IPv4 first. A lot of code only ever tries
// the first address, and would break on an IPv4-only network if that happened to be IPv6.
//
// The official rules (RFC 6724) are far more elaborate, but this is the part that matters here.
// Within each family we keep the server's order, since servers use it to spread their load.
void backend_sort_addresses(Request &request) {
    const DnsAddr *first_ipv6 = nullptr;
    int ipv6_count = 0;
    for (int i = 0; i < request.address_count; i++) {
        if (request.addresses[i].family != DnsFamily::IPv6) continue;
        if (!first_ipv6) first_ipv6 = &request.addresses[i];
        ipv6_count++;
    }
    bool is_mixture = ipv6_count > 0 && ipv6_count < request.address_count;
    if (!is_mixture) return;

    DnsFamily preferred = has_ipv6_route(*first_ipv6) ? DnsFamily::IPv6 : DnsFamily::IPv4;

    // Copy the preferred family first, then the rest.
    DnsAddr sorted[DNS_MAX_ADDRS];
    int sorted_count = 0;
    for (int i = 0; i < request.address_count; i++) {
        if (request.addresses[i].family == preferred) sorted[sorted_count++] = request.addresses[i];
    }
    for (int i = 0; i < request.address_count; i++) {
        if (request.addresses[i].family != preferred) sorted[sorted_count++] = request.addresses[i];
    }
    memcpy(request.addresses, sorted, sizeof(DnsAddr) * (size_t)sorted_count);
}

#if DNS_APPLE
constexpr int MAX_POLL_SOCKETS = DNS_MAX_REQUESTS;
#else
// Two queries per request, each with a UDP socket per server and one TCP socket.
constexpr int MAX_POLL_SOCKETS = DNS_MAX_REQUESTS * 2 * (MAX_SERVERS + 1);
#endif

// The sockets to watch while sleeping.
struct PollList {
    pollfd entries[MAX_POLL_SOCKETS];
    int count;

    void add(int socket, short events) {
        entries[count].fd = socket;
        entries[count].events = events;
        entries[count].revents = 0;
        count++;
    }
};

// Adds the sockets this request is waiting on. Returns the time at which it needs a pump even if
// those sockets stay quiet, for example to retry.
uint64_t collect_sockets(const Request &request, PollList &list);

void backend_sleep(uint64_t now, int64_t max_ms) {
    static PollList list; // static because it's a few kilobytes, which is a lot of stack
    list.count = 0;

    for (Request &request : g_requests) {
        if (!request.in_use || request.status != DnsStatus::Pending) continue;
        uint64_t wake_at = min_of(request.deadline, collect_sockets(request, list));
        int64_t time_left = wake_at > now ? (int64_t)(wake_at - now) : 0;
        if (max_ms < 0 || time_left < max_ms) max_ms = time_left;
    }

    // poll() sleeps until one of the sockets has news. We don't check which one it was, because
    // the pump that follows looks at all of them anyway.
    poll(list.entries, (nfds_t)list.count, (int)min_of(max_ms, (int64_t)INT32_MAX));
}

// =================================================================================================
// MACOS
//
// macOS has a background service, mDNSResponder, that does all name lookups. We talk to it over a
// local socket using Apple's dns_sd API. It does the network work, so our calls only cost a quick
// message to another process on the same computer.
// =================================================================================================
#if DNS_APPLE

bool backend_init(const DnsConfig &) { return true; }
void backend_shutdown() {}
void backend_housekeeping() {}

// The system calls this from inside DNSServiceProcessResult(), once per address found. It also
// calls it once for each family that turned out to have no addresses, and then the error says so
// while address still tells us which family it's about.
void DNSSD_API on_address_result(DNSServiceRef, DNSServiceFlags flags, uint32_t,
                                 DNSServiceErrorType error, const char *, const sockaddr *address,
                                 uint32_t, void *context) {
    Request &request = *(Request *)context;
    BackendState &backend = request.backend;
    backend.more_coming = (flags & kDNSServiceFlagsMoreComing) != 0;

    bool found = error == kDNSServiceErr_NoError;
    bool does_not_exist = error == kDNSServiceErr_NoSuchRecord || error == kDNSServiceErr_NoSuchName;
    if (!found && !does_not_exist) {
        backend.error = true;
        return;
    }
    if (!address) return;

    // Without the Add flag, this is news that an address has gone away.
    if (found && (flags & kDNSServiceFlagsAdd)) add_socket_address(request, address);
    if (address->sa_family == AF_INET) backend.waiting_for_ipv4 = false;
    if (address->sa_family == AF_INET6) backend.waiting_for_ipv6 = false;
}

void backend_start(Request &request, uint64_t) {
    BackendState &backend = request.backend;
    backend.waiting_for_ipv4 = request.family != DnsFamily::IPv6;
    backend.waiting_for_ipv6 = request.family != DnsFamily::IPv4;

    DNSServiceProtocol protocols = 0;
    if (backend.waiting_for_ipv4) protocols |= kDNSServiceProtocol_IPv4;
    if (backend.waiting_for_ipv6) protocols |= kDNSServiceProtocol_IPv6;

    // This API was designed for watching a network over time, so by default it says nothing about
    // names that don't exist, in case they appear later. ReturnIntermediates makes it tell us, so
    // that a mistyped name fails quickly instead of timing out.
    DNSServiceErrorType error =
        DNSServiceGetAddrInfo(&backend.service, kDNSServiceFlagsReturnIntermediates, 0, protocols,
                              request.host, on_address_result, &request);
    if (error != kDNSServiceErr_NoError) {
        backend.service = nullptr;
        finish(request, DnsStatus::Failed);
    }
}

void backend_pump(Request &request, uint64_t now) {
    BackendState &backend = request.backend;
    bool had_addresses = request.address_count > 0;

    // DNSServiceProcessResult() blocks if there is nothing to read, so always check first. The
    // limit makes sure that a flood of results can't hold up the frame.
    constexpr int MAX_RESULTS_PER_PUMP = 16;
    for (int i = 0; i < MAX_RESULTS_PER_PUMP; i++) {
        pollfd readable = {DNSServiceRefSockFD(backend.service), POLLIN, 0};
        if (poll(&readable, 1, 0) <= 0) break;

        if (DNSServiceProcessResult(backend.service) != kDNSServiceErr_NoError) backend.error = true;
        if (backend.error) {
            finish(request, DnsStatus::Failed);
            return;
        }
    }

    bool have_both_answers = !backend.waiting_for_ipv4 && !backend.waiting_for_ipv6;
    if (have_both_answers && !backend.more_coming) {
        finish(request, DnsStatus::NotFound); // becomes Ok if there are any addresses
        return;
    }
    if (!had_addresses && request.address_count > 0) start_grace_period(request, now);
}

void backend_cancel(Request &request) {
    if (request.backend.service) DNSServiceRefDeallocate(request.backend.service);
    request.backend.service = nullptr;
}

uint64_t collect_sockets(const Request &request, PollList &list) {
    list.add(DNSServiceRefSockFD(request.backend.service), POLLIN);
    return request.deadline;
}

#else
// =================================================================================================
// LINUX
//
// Our own DNS client. In outline:
//
//   1. Read /etc/resolv.conf to find out which DNS servers to use. On systems with
//      systemd-resolved it lists 127.0.0.53, a server on this very computer. That needs no special
//      treatment, because it speaks ordinary DNS.
//   2. Check /etc/hosts. If the name is in there, we're done.
//   3. Otherwise send two UDP packets, one asking for IPv4 addresses and one for IPv6.
//   4. On each pump, see what has arrived. No answer after a while: ask the next server. Answer too
//      big for UDP: ask again over TCP.
//
// Anybody can send a UDP packet pretending to be the DNS server, so everything that arrives is
// treated as hostile until proven otherwise. The section on reading replies has the details.
// =================================================================================================

// Numbers that the DNS standard assigns to the kinds of record we care about.
constexpr uint16_t RECORD_A = 1;     // an IPv4 address
constexpr uint16_t RECORD_CNAME = 5; // "this name is an alias for that one"
constexpr uint16_t RECORD_AAAA = 28; // an IPv6 address
constexpr uint16_t RECORD_OPT = 41;  // not really a record, this is how EDNS adds its settings
constexpr uint16_t CLASS_INTERNET = 1;

// Error codes that servers put in their replies.
constexpr int ERROR_NONE = 0;
constexpr int ERROR_FORMAT = 1;       // "I don't understand the question"
constexpr int ERROR_NO_SUCH_NAME = 3; // also known as NXDOMAIN

constexpr int HEADER_SIZE = 12;      // every DNS message starts with this much
constexpr int QUESTION_TAIL_SIZE = 4; // the type and class that follow the name in a question
constexpr int EDNS_SIZE = 11;

constexpr int MAX_QUERY_SIZE = HEADER_SIZE + MAX_WIRE_NAME_LENGTH + QUESTION_TAIL_SIZE + EDNS_SIZE;

// The biggest UDP reply we ask for. 1232 bytes is the widely agreed value that gets through nearly
// every network in one piece. Bigger packets get split up, and the pieces are often lost.
constexpr int EDNS_UDP_SIZE = 1232;

// Each family gets half the space, so that lots of IPv4 addresses can't crowd out the IPv6 ones.
constexpr int MAX_ADDRESSES_PER_REPLY = DNS_MAX_ADDRS / 2;

// Limits that stop malicious replies from sending us round in circles. Real ones come nowhere near.
constexpr int MAX_ALIASES = 16;
constexpr int MAX_NAME_JUMPS = 64;

// How long to wait before trying the next server. Doubles, then doubles again, each time we've been
// through the whole list, to go easy on servers that are struggling.
constexpr int FIRST_RETRY_MS = 1000;
constexpr int MAX_RETRY_DOUBLINGS = 2;
constexpr int TCP_TIMEOUT_MS = 3000;

// If somebody floods us with packets, handle this many per socket and leave the rest for the next
// frame. This is part of the promise that dns_pump() is quick.
constexpr int MAX_READS_PER_PUMP = 16;

constexpr size_t MAX_CONFIG_FILE_SIZE = 16 * 1024 * 1024; // some ad blocking hosts files are huge

// -------------------------------------------------------------------------------------------------
// Linux: reading and writing DNS messages
//
// A message has a 12 byte header, then the question, then the answers. The header is six 16-bit
// numbers: the id, some flags, and the number of questions, answers, authority records and
// additional records. All numbers have their most significant byte first.
// -------------------------------------------------------------------------------------------------

uint16_t read_u16(const uint8_t *from) {
    return (uint16_t)(from[0] << 8 | from[1]);
}

// Returns a pointer to just after the number, so that calls can be chained.
uint8_t *write_u16(uint8_t *to, int value) {
    to[0] = (uint8_t)(value >> 8);
    to[1] = (uint8_t)value;
    return to + 2;
}

// Converts "example.com" to wire format. The name has been through normalise_host(), so it's known
// to fit and there is nothing left to check. Returns the length.
int encode_name(const char *host, uint8_t wire_name[MAX_WIRE_NAME_LENGTH]) {
    int length = 0;
    while (*host) {
        const char *dot = strchr(host, '.');
        size_t label_length = dot ? (size_t)(dot - host) : strlen(host);

        wire_name[length++] = (uint8_t)label_length;
        memcpy(wire_name + length, host, label_length);
        length += (int)label_length;

        host += label_length;
        if (*host == '.') host++;
    }
    wire_name[length++] = 0;
    return length;
}

// Reads a name from a message, starting at *position, into simple lower case wire format. Moves
// *position to just after the name. Returns its length, or 0 if it's malformed.
//
// To save space, a name in a message can end with a pointer saying "continue reading at byte N",
// where that part of the name appeared before. This is the classic source of security holes in DNS
// code, because a malicious pointer can lead outside the message or round in circles. So we check
// every read against the end of the message, only allow pointers that go backwards, and limit both
// the number of jumps and the length of the result.
int read_name(const uint8_t *message, int message_length, int *position,
              uint8_t wire_name[MAX_WIRE_NAME_LENGTH]) {
    int read_at = *position;
    int length = 0;
    int jumps = 0;
    int end_of_name = -1; // where the name ended before the first jump, -1 if we haven't jumped

    for (;;) {
        if (read_at >= message_length) return 0;
        int first_byte = message[read_at];
        int kind = first_byte & 0xc0; // the top two bits tell labels and pointers apart

        if (kind == 0xc0) { // a pointer: the other 14 bits are where to continue
            if (read_at + 1 >= message_length) return 0;
            if (++jumps > MAX_NAME_JUMPS) return 0;
            if (end_of_name < 0) end_of_name = read_at + 2;
            int target = (first_byte & 0x3f) << 8 | message[read_at + 1];
            if (target >= read_at) return 0;
            read_at = target;
        } else if (kind != 0) { // not used by the standard
            return 0;
        } else if (first_byte == 0) { // the end of the name
            wire_name[length++] = 0;
            *position = end_of_name >= 0 ? end_of_name : read_at + 1;
            return length;
        } else { // a label
            int label_length = first_byte;
            const uint8_t *label = message + read_at + 1;
            if (read_at + 1 + label_length > message_length) return 0;
            // Leave room for the length byte before the label and the zero that ends the name.
            if (length + 1 + label_length + 1 > MAX_WIRE_NAME_LENGTH) return 0;

            wire_name[length++] = (uint8_t)label_length;
            for (int i = 0; i < label_length; i++) {
                wire_name[length++] = (uint8_t)to_lower((char)label[i]);
            }
            read_at += 1 + label_length;
        }
    }
}

bool same_name(const uint8_t *a, int a_length, const uint8_t *b, int b_length) {
    return a_length == b_length && memcmp(a, b, (size_t)a_length) == 0;
}

// One entry in the answer section, such as "example.com has the IPv4 address 10.0.0.1".
struct Record {
    uint8_t name[MAX_WIRE_NAME_LENGTH];
    int name_length;
    uint16_t type;
    uint16_t record_class;
    int data_position; // where in the message the actual content is
    int data_length;
};

// Reads the record at *position and moves *position to the next one. Returns false if malformed.
bool read_record(const uint8_t *message, int message_length, int *position, Record *record) {
    record->name_length = read_name(message, message_length, position, record->name);
    if (record->name_length == 0) return false;

    // After the name: type (2 bytes), class (2), time to live (4), length of the data (2).
    constexpr int FIXED_PART_SIZE = 10;
    if (*position + FIXED_PART_SIZE > message_length) return false;
    const uint8_t *fixed_part = message + *position;
    record->type = read_u16(fixed_part);
    record->record_class = read_u16(fixed_part + 2);
    // Time to live is for caches, and we don't have one.
    record->data_length = read_u16(fixed_part + 8);
    record->data_position = *position + FIXED_PART_SIZE;

    if (record->data_position + record->data_length > message_length) return false;
    *position = record->data_position + record->data_length;
    return true;
}

enum class Reply {
    NotOurs,     // doesn't match our question: a stray packet, or a forgery
    ServerError, // the server can't help, or sent nonsense
    FormatError, // the server didn't understand us, probably because of EDNS
    Truncated,   // there is more, but it didn't fit in the packet
    NoSuchName,
    Answer,      // a proper answer. If it has no addresses, the name exists but has none.
};

// Makes sense of a message that claims to be the answer to our question. For Answer and Truncated,
// the addresses it contained are stored in addresses.
//
// To forge a reply, an attacker who can't see our traffic has to guess the random id and also the
// random port number the kernel picked for our socket. We insist that the question is repeated
// correctly too, and we only believe records about the name we asked for.
Reply parse_reply(const uint8_t *message, int message_length, uint16_t expected_id,
                  const uint8_t *asked_name, int asked_name_length, uint16_t asked_type,
                  DnsAddr addresses[MAX_ADDRESSES_PER_REPLY], int *address_count) {
    *address_count = 0;

    // ---- The header ----
    if (message_length < HEADER_SIZE) return Reply::NotOurs;
    if (read_u16(message) != expected_id) return Reply::NotOurs;

    int flags = read_u16(message + 2);
    bool is_reply = (flags & 0x8000) != 0;
    int operation = flags >> 11 & 15; // 0 is an ordinary lookup
    bool truncated = (flags & 0x0200) != 0;
    int error = flags & 15;
    int question_count = read_u16(message + 4);
    int answer_count = read_u16(message + 6);
    if (!is_reply || operation != 0) return Reply::NotOurs;

    // Servers that choke on EDNS don't always manage to repeat the question.
    if (question_count == 0 && error == ERROR_FORMAT) return Reply::FormatError;
    if (question_count != 1) return Reply::NotOurs;

    // ---- The question, which must be the one we asked ----
    uint8_t name[MAX_WIRE_NAME_LENGTH];
    int position = HEADER_SIZE;
    int name_length = read_name(message, message_length, &position, name);
    if (!same_name(name, name_length, asked_name, asked_name_length)) return Reply::NotOurs;
    if (position + QUESTION_TAIL_SIZE > message_length) return Reply::NotOurs;
    if (read_u16(message + position) != asked_type) return Reply::NotOurs;
    if (read_u16(message + position + 2) != CLASS_INTERNET) return Reply::NotOurs;
    position += QUESTION_TAIL_SIZE;

    // Now we know the reply is meant for us, so we can believe what it says about errors.
    if (error == ERROR_FORMAT) return Reply::FormatError;
    if (error == ERROR_NO_SUCH_NAME) return Reply::NoSuchName;
    if (error != ERROR_NONE) return Reply::ServerError;

    // ---- First time through the answers: follow the aliases ----
    //
    // Names are often aliases. "www.example.com" may be an alias for "example.cdn.net", and it's
    // that name which has the addresses. Aliases can lead to further aliases. We follow them, and
    // afterwards name holds the one to look for. They normally come in order, so one pass finds
    // them all, but nothing guarantees that, so keep going until a pass finds nothing new.
    int first_answer = position;
    Record record;
    int aliases_followed = 0;
    bool found_alias = true;
    while (found_alias) {
        found_alias = false;
        position = first_answer;
        for (int i = 0; i < answer_count; i++) {
            if (!read_record(message, message_length, &position, &record)) {
                if (truncated) break; // no surprise that the last record is cut off
                return Reply::ServerError;
            }
            if (record.type != RECORD_CNAME || record.record_class != CLASS_INTERNET) continue;
            if (!same_name(record.name, record.name_length, name, name_length)) continue;

            if (++aliases_followed > MAX_ALIASES) return Reply::ServerError; // going in circles
            int target_position = record.data_position;
            int end_of_record = record.data_position + record.data_length;
            name_length = read_name(message, end_of_record, &target_position, name);
            if (name_length == 0) return Reply::ServerError;
            found_alias = true;
        }
    }

    // ---- Second time through the answers: collect the addresses ----
    DnsFamily family = asked_type == RECORD_A ? DnsFamily::IPv4 : DnsFamily::IPv6;
    int address_size = asked_type == RECORD_A ? 4 : 16;
    position = first_answer;
    for (int i = 0; i < answer_count && *address_count < MAX_ADDRESSES_PER_REPLY; i++) {
        if (!read_record(message, message_length, &position, &record)) break;
        if (record.type != asked_type || record.record_class != CLASS_INTERNET) continue;
        if (record.data_length != address_size) continue;
        if (!same_name(record.name, record.name_length, name, name_length)) continue;
        addresses[(*address_count)++] = make_address(family, message + record.data_position);
    }
    return truncated ? Reply::Truncated : Reply::Answer;
}

int query_message_size(const Request &request, const Query &query) {
    return HEADER_SIZE + request.backend.wire_name_length + QUESTION_TAIL_SIZE +
           (query.use_edns ? EDNS_SIZE : 0);
}

// Writes the message that asks our question. Returns its length, always query_message_size().
int build_query_message(const Request &request, const Query &query, uint8_t message[MAX_QUERY_SIZE]) {
    uint8_t *to = message;

    // The header.
    to = write_u16(to, query.id);
    to = write_u16(to, 0x0100); // the "recursion desired" flag: find the full answer for us
    to = write_u16(to, 1);      // one question
    to = write_u16(to, 0);      // no answers
    to = write_u16(to, 0);      // no authority records
    to = write_u16(to, query.use_edns ? 1 : 0); // additional records

    // The question.
    memcpy(to, request.backend.wire_name, (size_t)request.backend.wire_name_length);
    to += request.backend.wire_name_length;
    to = write_u16(to, query.record_type);
    to = write_u16(to, CLASS_INTERNET);

    // EDNS is disguised as a record, so that it fits into the original message format. Some fields
    // are used for something other than their usual meaning.
    if (query.use_edns) {
        *to++ = 0; // an empty name
        to = write_u16(to, RECORD_OPT);
        to = write_u16(to, EDNS_UDP_SIZE); // where the class would normally be
        to = write_u16(to, 0); // the time to live, 4 bytes, here holds flags and version
        to = write_u16(to, 0);
        to = write_u16(to, 0); // no data
    }
    return (int)(to - message);
}

// Picks an id for a query. It has to be unpredictable, see parse_reply().
uint16_t random_query_id() {
    uint16_t id;
    if (getrandom(&id, sizeof(id), GRND_NONBLOCK) == (ssize_t)sizeof(id)) return id;

    // This only happens in the first moments after booting, before the kernel has collected enough
    // randomness. Waiting for it could block, so scramble the clock instead. It's weaker, but the
    // random port number still protects us.
    static uint64_t state;
    timespec time;
    clock_gettime(CLOCK_MONOTONIC, &time);
    state ^= (uint64_t)time.tv_nsec ^ (uint64_t)getpid() << 32;
    state = state * 0x9e3779b97f4a7c15u + 1; // a multiplier that mixes the bits well
    return (uint16_t)(state >> 48);
}

// -------------------------------------------------------------------------------------------------
// Linux: /etc/resolv.conf and /etc/hosts
//
// Both are read into memory and only read again when they change. Changes matter: joining a
// different Wi-Fi network rewrites resolv.conf, and a game can be running for hours.
//
// Reading a file is technically blocking, but these are small, local and practically always in the
// kernel's file cache, so it's not the kind of blocking that causes trouble.
// -------------------------------------------------------------------------------------------------

struct ConfigFile {
    char path[256];
    char *text;          // the contents, ending in a zero byte. Null if it couldn't be read.
    struct stat details; // size, modification time and so on, to notice changes
};

ConfigFile g_resolv_conf;
ConfigFile g_hosts;

Server g_servers[MAX_SERVERS]; // from resolv.conf
int g_server_count;

uint16_t g_port;
uint64_t g_config_checked_at;

bool is_same_version(const struct stat &a, const struct stat &b) {
    return a.st_ino == b.st_ino && a.st_dev == b.st_dev && a.st_size == b.st_size &&
           a.st_mtim.tv_sec == b.st_mtim.tv_sec && a.st_mtim.tv_nsec == b.st_mtim.tv_nsec;
}

// Loads the file again if it has changed. Returns true if it had.
bool reload_if_changed(ConfigFile &file) {
    struct stat details = {};
    bool exists = stat(file.path, &details) == 0;
    if (!exists) details = {}; // all zeros stands for "missing"
    if (is_same_version(details, file.details)) return false;

    file.details = details;
    free(file.text);
    file.text = nullptr;
    if (!exists || !S_ISREG(details.st_mode)) return true;

    int descriptor = open(file.path, O_RDONLY | O_CLOEXEC);
    if (descriptor < 0) return true;

    size_t size = min_of((size_t)details.st_size, MAX_CONFIG_FILE_SIZE);
    size_t bytes_read = 0;
    file.text = (char *)malloc(size + 1);
    while (file.text && bytes_read < size) {
        ssize_t result = read(descriptor, file.text + bytes_read, size - bytes_read);
        if (result < 0 && errno == EINTR) continue; // interrupted by a signal, try again
        if (result <= 0) break;
        bytes_read += (size_t)result;
    }
    close(descriptor);
    if (file.text) file.text[bytes_read] = 0;
    return true;
}

// Copies the next word on the current line into word, and moves *text past it. Returns false at the
// end of the line or at a comment. A word that's too long gets cut off, which is fine because then
// it can't match anything valid.
template <int WORD_SIZE>
bool read_word(const char **text, char (&word)[WORD_SIZE]) {
    const char *from = *text;
    while (*from == ' ' || *from == '\t' || *from == '\r') from++;

    int length = 0;
    while (*from && !strchr(" \t\r\n#", *from)) {
        if (length < WORD_SIZE - 1) word[length++] = *from;
        from++;
    }
    word[length] = 0;
    *text = from;
    return length > 0;
}

// Returns null if there are no more lines.
const char *next_line(const char *text) {
    const char *line_end = strchr(text, '\n');
    return line_end ? line_end + 1 : nullptr;
}

// Turns the address of a DNS server into something we can connect to. IPv6 addresses can have a
// network interface at the end, as in "fe80::1%eth0", because link-local addresses mean nothing
// without one. Home routers really do announce themselves like that.
bool parse_server(char *text, Server *server) {
    memset(server, 0, sizeof(*server));
    sockaddr_in *ipv4 = (sockaddr_in *)&server->address;
    sockaddr_in6 *ipv6 = (sockaddr_in6 *)&server->address;

    char *interface_name = strchr(text, '%');
    if (interface_name) *interface_name++ = 0; // split the text in two

    if (inet_pton(AF_INET, text, &ipv4->sin_addr) == 1) {
        ipv4->sin_family = AF_INET;
        ipv4->sin_port = htons(g_port);
        server->address_length = sizeof(*ipv4);
        return true;
    }
    if (inet_pton(AF_INET6, text, &ipv6->sin6_addr) == 1) {
        ipv6->sin6_family = AF_INET6;
        ipv6->sin6_port = htons(g_port);
        if (interface_name) {
            ipv6->sin6_scope_id = if_nametoindex(interface_name);
            if (ipv6->sin6_scope_id == 0) { // it can also be given as a number
                ipv6->sin6_scope_id = (uint32_t)strtoul(interface_name, nullptr, 10);
            }
        }
        server->address_length = sizeof(*ipv6);
        return true;
    }
    return false;
}

// Collects the "nameserver 1.2.3.4" lines and ignores the rest.
void parse_resolv_conf() {
    g_server_count = 0;
    const char *line = g_resolv_conf.text;
    while (line && g_server_count < MAX_SERVERS) {
        const char *text = line;
        char word[128];
        if (read_word(&text, word) && strcmp(word, "nameserver") == 0 && read_word(&text, word)) {
            if (parse_server(word, &g_servers[g_server_count])) g_server_count++;
        }
        line = next_line(line);
    }

    // With no servers listed, the convention is to try one on this computer.
    if (g_server_count == 0) {
        char this_computer[] = "127.0.0.1";
        parse_server(this_computer, &g_servers[0]);
        g_server_count = 1;
    }
}

// Looks for changes to the files, at most once per second.
void refresh_config(uint64_t now) {
    bool checked_before = g_config_checked_at != 0;
    if (checked_before && now - g_config_checked_at < 1000) return;
    g_config_checked_at = now;
    if (reload_if_changed(g_resolv_conf)) parse_resolv_conf();
    reload_if_changed(g_hosts);
}

// Looks for the name in /etc/hosts, where each line is an address followed by one or more names.
// Returns true if the name is listed at all. That includes when it's listed with only the other
// kind of address, because the file is meant to override DNS.
bool find_in_hosts_file(Request &request) {
    bool found = false;
    for (const char *line = g_hosts.text; line; line = next_line(line)) {
        const char *text = line;
        char address_text[64];
        char name[MAX_HOST_LENGTH + 2]; // one extra, so names that are too long can't match
        if (!read_word(&text, address_text)) continue;

        while (read_word(&text, name)) {
            for (char *c = name; *c; c++) *c = to_lower(*c);
            if (strcmp(name, request.host) != 0) continue;

            DnsAddr address;
            if (parse_ip_address(address_text, &address)) {
                add_address(request, address);
                found = true;
            }
            break; // no need to look at the rest of this line
        }
    }
    return found;
}

// -------------------------------------------------------------------------------------------------
// Linux: sending questions and handling what comes back
//
// All sockets are non-blocking. If an operation would have to wait, it fails with EAGAIN instead,
// and we try again on the next pump.
// -------------------------------------------------------------------------------------------------

void close_socket(int *socket_to_close) {
    if (*socket_to_close >= 0) close(*socket_to_close);
    *socket_to_close = -1;
}

void close_tcp(Query &query) {
    close_socket(&query.tcp_socket);
    free(query.tcp_message);
    query.tcp_message = nullptr;
}

void end_query(Query &query, bool failed) {
    for (int &udp_socket : query.udp_sockets) close_socket(&udp_socket);
    close_tcp(query);
    query.active = false;
    query.failed = failed;
}

// Opens a non-blocking socket connected to a server. type is SOCK_DGRAM for UDP or SOCK_STREAM for
// TCP. Returns -1 on failure.
//
// UDP doesn't really have connections, but calling connect() on a UDP socket is useful anyway. The
// kernel then discards packets from any other address, and tells us if the server is unreachable,
// so we can move on immediately instead of waiting for the retry timer.
int open_socket(const Server &server, int type) {
    int new_socket = socket(server.address.ss_family, type | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (new_socket < 0) return -1;

    int result = connect(new_socket, (const sockaddr *)&server.address, server.address_length);
    // EINPROGRESS is normal for TCP: the connection is being made in the background.
    if (result == 0 || errno == EINPROGRESS) return new_socket;

    close(new_socket);
    return -1;
}

// Tells "nothing to do right now, try again later" apart from real errors.
bool is_temporary(int error) {
    return error == EAGAIN || error == EWOULDBLOCK || error == EINTR;
}

bool send_over_udp(const Request &request, Query &query, int server) {
    int &udp_socket = query.udp_sockets[server];
    if (udp_socket < 0) udp_socket = open_socket(request.backend.servers[server], SOCK_DGRAM);
    if (udp_socket < 0) return false;

    uint8_t message[MAX_QUERY_SIZE];
    int length = build_query_message(request, query, message);
    if (send(udp_socket, message, (size_t)length, MSG_NOSIGNAL) == length) return true;

    // If it couldn't be sent right now, pretend it was and got lost. The retry timer already deals
    // with lost packets.
    return is_temporary(errno);
}

void mark_server_broken(Query &query, int server) {
    query.broken_servers |= (uint8_t)(1 << server);
    close_socket(&query.udp_sockets[server]);
}

// Sends the question to the next server that isn't known to be broken, going back to the first
// after the last. Gives up if there are none left.
void ask_next_server(Request &request, Query &query, uint64_t now) {
    int server_count = request.backend.server_count;
    close_tcp(query);

    for (int attempt = 0; attempt < server_count; attempt++) {
        int server = query.next_server;
        query.next_server = (uint8_t)((server + 1) % server_count);

        bool is_broken = (query.broken_servers >> server & 1) != 0;
        if (is_broken) continue;

        if (send_over_udp(request, query, server)) {
            int rounds_completed = query.times_sent / server_count;
            int doublings = min_of(rounds_completed, MAX_RETRY_DOUBLINGS);
            query.current_server = (uint8_t)server;
            query.retry_at = now + (uint64_t)(FIRST_RETRY_MS << doublings);
            query.times_sent++;
            return;
        }
        mark_server_broken(query, server);
    }

    // If we got part of an answer earlier, that's better than nothing.
    end_query(query, !query.has_partial_answer);
}

// Call when a server gave a definite error, as opposed to just being slow.
void handle_server_failure(Request &request, Query &query, int server, uint64_t now) {
    mark_server_broken(query, server);

    bool tcp_in_progress = query.tcp_socket >= 0;
    if (tcp_in_progress) {
        // Bad news from some other server doesn't matter while a TCP exchange is going well.
        if (query.tcp_server == server) ask_next_server(request, query, now);
    } else {
        // Likewise if it's one we had already moved on from.
        if (query.current_server == server) ask_next_server(request, query, now);
    }
}

void start_tcp(Request &request, Query &query, int server, uint64_t now) {
    query.tcp_socket = open_socket(request.backend.servers[server], SOCK_STREAM);
    query.tcp_server = server;
    query.tcp_bytes_sent = 0;
    query.tcp_bytes_received = 0;
    query.retry_at = now + TCP_TIMEOUT_MS;

    if (query.tcp_socket < 0) {
        query.current_server = (uint8_t)server; // so that the failure makes us move on
        handle_server_failure(request, query, server, now);
    }
}

// Decides what to do about a message that has arrived.
void handle_reply(Request &request, Query &query, int server, bool came_over_tcp,
                  const uint8_t *message, int message_length, uint64_t now) {
    DnsAddr addresses[MAX_ADDRESSES_PER_REPLY];
    int address_count;
    Reply reply = parse_reply(message, message_length, query.id, request.backend.wire_name,
                              request.backend.wire_name_length, query.record_type, addresses,
                              &address_count);

    switch (reply) {
        case Reply::NotOurs:
            // Over UDP, ignore it and keep listening. The real answer may still come, and giving up
            // here would let anyone sabotage lookups by sending us junk. Over TCP nothing else is
            // going to come, so the server must be broken.
            if (came_over_tcp) handle_server_failure(request, query, server, now);
            break;

        case Reply::ServerError:
            handle_server_failure(request, query, server, now);
            break;

        case Reply::FormatError:
            if (query.use_edns) {
                // Probably an old server that doesn't know EDNS. Ask it again without.
                query.use_edns = false;
                query.next_server = (uint8_t)server;
                ask_next_server(request, query, now);
            } else {
                handle_server_failure(request, query, server, now);
            }
            break;

        case Reply::Truncated:
            if (came_over_tcp) { // makes no sense, TCP has no such size limit
                handle_server_failure(request, query, server, now);
                break;
            }
            if (query.tcp_socket >= 0) break; // already on it
            // Keep the addresses that did fit. Some networks block DNS over TCP, and then these
            // are all we're going to get.
            for (int i = 0; i < address_count; i++) add_address(request, addresses[i]);
            if (address_count > 0) query.has_partial_answer = true;
            start_tcp(request, query, server, now);
            break;

        case Reply::NoSuchName:
            end_query(query, false);
            break;

        case Reply::Answer:
            for (int i = 0; i < address_count; i++) add_address(request, addresses[i]);
            end_query(query, false);
            if (address_count > 0) start_grace_period(request, now);
            break;
    }
}

// Handles all the packets waiting on one UDP socket, up to a limit.
void pump_udp(Request &request, Query &query, int server, uint64_t now) {
    for (int i = 0; i < MAX_READS_PER_PUMP; i++) {
        // Handling a reply can end the query or close this socket, so check every time round.
        int udp_socket = query.udp_sockets[server];
        if (!query.active || udp_socket < 0) return;

        uint8_t message[4096]; // comfortably more than the size we asked for
        ssize_t length = recv(udp_socket, message, sizeof(message), 0);
        if (length >= 0) {
            handle_reply(request, query, server, false, message, (int)length, now);
        } else if (errno == EINTR) {
            continue;
        } else if (is_temporary(errno)) {
            return; // nothing more to read
        } else {
            // Usually "connection refused": there is no DNS server at that address.
            handle_server_failure(request, query, server, now);
        }
    }
}

// Sends as much of the question as the connection will take. Returns true once all of it is sent.
bool send_over_tcp(Request &request, Query &query, uint64_t now) {
    // Building the message again each time is cheap, and saves having to store it.
    uint8_t message[2 + MAX_QUERY_SIZE];
    int length = build_query_message(request, query, message + 2);
    write_u16(message, length);
    int total = 2 + length;

    while (query.tcp_bytes_sent < total) {
        ssize_t sent = send(query.tcp_socket, message + query.tcp_bytes_sent,
                            (size_t)(total - query.tcp_bytes_sent), MSG_NOSIGNAL);
        if (sent > 0) {
            query.tcp_bytes_sent += (int)sent;
            continue;
        }
        // While the connection is still being made, sending fails with a temporary error. So this
        // takes care of waiting for the connection as well.
        bool try_later = sent < 0 && (is_temporary(errno) || errno == ENOTCONN);
        if (!try_later) handle_server_failure(request, query, query.tcp_server, now);
        return false;
    }
    return true;
}

// Reads what has arrived so far. The reply is two bytes of length, then that many bytes of message,
// and it can arrive in pieces of any size.
void receive_over_tcp(Request &request, Query &query, uint64_t now) {
    for (int i = 0; i < MAX_READS_PER_PUMP; i++) {
        bool reading_length = query.tcp_bytes_received < 2;
        uint8_t *destination;
        int bytes_wanted;

        if (reading_length) {
            destination = query.tcp_length_prefix + query.tcp_bytes_received;
            bytes_wanted = 2 - query.tcp_bytes_received;
        } else {
            int message_length = read_u16(query.tcp_length_prefix);
            if (!query.tcp_message && message_length >= HEADER_SIZE) {
                query.tcp_message = (uint8_t *)malloc((size_t)message_length);
            }
            if (!query.tcp_message) { // too short to be real, or out of memory
                handle_server_failure(request, query, query.tcp_server, now);
                return;
            }
            int message_received = query.tcp_bytes_received - 2;
            destination = query.tcp_message + message_received;
            bytes_wanted = message_length - message_received;
        }

        ssize_t received = recv(query.tcp_socket, destination, (size_t)bytes_wanted, 0);
        if (received < 0 && is_temporary(errno)) return; // the rest hasn't arrived yet
        if (received <= 0) { // an error, or the server hung up before finishing
            handle_server_failure(request, query, query.tcp_server, now);
            return;
        }
        query.tcp_bytes_received += (int)received;

        bool message_complete = !reading_length && received == bytes_wanted;
        if (message_complete) {
            // Take the message away from the query first, because handling the reply closes the
            // connection, and that would free the message while it's still being read.
            uint8_t *message = query.tcp_message;
            query.tcp_message = nullptr;
            handle_reply(request, query, query.tcp_server, true, message,
                         read_u16(query.tcp_length_prefix), now);
            free(message);
            return;
        }
    }
}

// -------------------------------------------------------------------------------------------------
// Linux: the backend functions
// -------------------------------------------------------------------------------------------------

bool backend_init(const DnsConfig &config) {
    const char *resolv_conf = config.resolv_conf_path ? config.resolv_conf_path : "/etc/resolv.conf";
    const char *hosts = config.hosts_path ? config.hosts_path : "/etc/hosts";
    if (strlen(resolv_conf) >= sizeof(g_resolv_conf.path)) return false;
    if (strlen(hosts) >= sizeof(g_hosts.path)) return false;
    strcpy(g_resolv_conf.path, resolv_conf);
    strcpy(g_hosts.path, hosts);

    g_port = config.port ? config.port : 53;
    g_config_checked_at = 0;
    refresh_config(now_ms());
    // A missing file doesn't count as changed, so this makes sure we have a default server.
    parse_resolv_conf();
    return true;
}

void backend_shutdown() {
    free(g_resolv_conf.text);
    free(g_hosts.text);
    g_resolv_conf = {};
    g_hosts = {};
}

void backend_housekeeping() {}

void backend_start(Request &request, uint64_t now) {
    BackendState &backend = request.backend;
    refresh_config(now);

    if (find_in_hosts_file(request)) {
        finish(request, DnsStatus::NotFound); // becomes Ok if there are any addresses
        return;
    }

    backend.wire_name_length = encode_name(request.host, backend.wire_name);
    memcpy(backend.servers, g_servers, sizeof(g_servers));
    backend.server_count = g_server_count;

    // The protocol has no way to ask for both kinds of address at once, so that takes two queries.
    // They run side by side, so it's no slower than one.
    uint16_t record_types[2];
    if (request.family != DnsFamily::IPv6) record_types[backend.query_count++] = RECORD_A;
    if (request.family != DnsFamily::IPv4) record_types[backend.query_count++] = RECORD_AAAA;

    for (int i = 0; i < backend.query_count; i++) {
        Query &query = backend.queries[i]; // everything not set here is already zero
        query.active = true;
        query.use_edns = true;
        query.record_type = record_types[i];
        query.id = random_query_id();
        query.tcp_socket = -1;
        for (int &udp_socket : query.udp_sockets) udp_socket = -1;
        ask_next_server(request, query, now);
    }
}

void backend_pump(Request &request, uint64_t now) {
    BackendState &backend = request.backend;
    bool any_active = false;
    bool any_failed = false;

    for (int i = 0; i < backend.query_count; i++) {
        Query &query = backend.queries[i];

        // Read first and look at the clock second. If the game froze for a few seconds, the answer
        // is probably sitting there already, and it would be silly to call that a timeout.
        for (int server = 0; server < backend.server_count; server++) {
            pump_udp(request, query, server, now);
        }
        if (query.active && query.tcp_socket >= 0) {
            if (send_over_tcp(request, query, now)) receive_over_tcp(request, query, now);
        }

        if (query.active && now >= query.retry_at) {
            if (query.tcp_socket >= 0) {
                handle_server_failure(request, query, query.tcp_server, now);
            } else {
                ask_next_server(request, query, now);
            }
        }

        any_active |= query.active;
        any_failed |= query.failed;
    }

    // Only say that the name wasn't found if we're sure. If either question went unanswered, we're
    // not. (Either status becomes Ok if there are any addresses.)
    if (!any_active) finish(request, any_failed ? DnsStatus::Failed : DnsStatus::NotFound);
}

void backend_cancel(Request &request) {
    for (int i = 0; i < request.backend.query_count; i++) {
        Query &query = request.backend.queries[i];
        if (query.active) end_query(query, true);
    }
}

uint64_t collect_sockets(const Request &request, PollList &list) {
    uint64_t wake_at = request.deadline;
    for (int i = 0; i < request.backend.query_count; i++) {
        const Query &query = request.backend.queries[i];
        if (!query.active) continue;
        wake_at = min_of(wake_at, query.retry_at);

        for (int udp_socket : query.udp_sockets) {
            if (udp_socket >= 0) list.add(udp_socket, POLLIN);
        }
        if (query.tcp_socket >= 0) {
            // Wait until we can send if we're still sending, otherwise until there's something to
            // read. Asking for both would wake us constantly, as a socket can nearly always send.
            bool still_sending = query.tcp_bytes_sent < 2 + query_message_size(request, query);
            list.add(query.tcp_socket, still_sending ? POLLOUT : POLLIN);
        }
    }
    return wake_at;
}

#endif // Linux
#endif // not Windows

// =================================================================================================
// Shared by dns_pump() and dns_wait()
// =================================================================================================

// Moves every request along. Returns true if any are still pending.
bool pump_all_requests() {
    bool any_pending = false;
    uint64_t now = now_ms();
    backend_housekeeping();

    for (Request &request : g_requests) {
        if (!request.in_use || request.status != DnsStatus::Pending) continue;

        // As in the Linux backend, look for an answer before checking the deadline.
        backend_pump(request, now);
        if (request.status == DnsStatus::Pending && now >= request.deadline) {
            finish(request, DnsStatus::TimedOut);
        }
        if (request.status == DnsStatus::Pending) any_pending = true;
    }
    return any_pending;
}

} // namespace

// =================================================================================================
// The public functions, described in dns.h
// =================================================================================================

bool dns_init(const DnsConfig *config) {
    if (!g_initialised) g_initialised = backend_init(config ? *config : DnsConfig());
    return g_initialised;
}

void dns_shutdown() {
    if (!g_initialised) return;
    for (Request &request : g_requests) {
        if (request.in_use && request.status == DnsStatus::Pending) backend_cancel(request);
        // The generation is left alone, so that old handles stay invalid after another dns_init().
        request.in_use = false;
    }
    backend_shutdown();
    g_initialised = false;
}

DnsHandle dns_start(const char *host, DnsFamily family, int timeout_ms) {
    if (!g_initialised || !host) return {};

    DnsAddr ip_address;
    bool is_ip_address = parse_ip_address(host, &ip_address);
    char normalised_host[MAX_HOST_LENGTH + 1] = {};
    if (!is_ip_address && !normalise_host(host, normalised_host)) return {};

    // Find a free slot.
    int slot = 0;
    while (slot < DNS_MAX_REQUESTS && g_requests[slot].in_use) slot++;
    if (slot == DNS_MAX_REQUESTS) return {};
    Request &request = g_requests[slot];

    // Generations start at 1, so that a real handle is never 0.
    uint32_t generation = request.generation < MAX_GENERATION ? request.generation + 1 : 1;
    uint64_t now = now_ms();
    if (timeout_ms <= 0) timeout_ms = DNS_DEFAULT_TIMEOUT_MS;

    memset((void *)&request, 0, sizeof(request));
    request.in_use = true;
    request.status = DnsStatus::Pending;
    request.family = family;
    request.generation = generation;
    request.deadline = now + (uint64_t)timeout_ms;
    memcpy(request.host, normalised_host, sizeof(request.host));

    // NotFound below is what to report if the address is of a kind the caller didn't ask for.
    if (is_ip_address) {
        add_address(request, ip_address);
        finish(request, DnsStatus::NotFound);
    } else if (is_localhost(request.host)) {
        // The standard (RFC 6761) says that localhost always means this computer and must never be
        // looked up. Otherwise a hostile DNS server could redirect it elsewhere.
        const uint8_t ipv4_loopback[4] = {127, 0, 0, 1};
        const uint8_t ipv6_loopback[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
        add_address(request, make_address(DnsFamily::IPv4, ipv4_loopback));
        add_address(request, make_address(DnsFamily::IPv6, ipv6_loopback));
        finish(request, DnsStatus::NotFound);
    } else {
        backend_start(request, now);
    }
    return make_handle(request);
}

void dns_pump() {
    if (g_initialised) pump_all_requests();
}

bool dns_wait(int timeout_ms) {
    if (!g_initialised) return false;
    uint32_t finished_before = g_finished_count;
    uint64_t started_at = now_ms();

    for (;;) {
        bool any_pending = pump_all_requests();
        if (g_finished_count != finished_before) return true;
        if (!any_pending) return false; // nothing to wait for

        uint64_t now = now_ms();
        int64_t time_left = -1; // no limit
        if (timeout_ms >= 0) {
            time_left = (int64_t)timeout_ms - (int64_t)(now - started_at);
            if (time_left <= 0) return false;
        }
        backend_sleep(now, time_left);
    }
}

DnsStatus dns_result(DnsHandle handle, DnsAddr *addresses, int max_addresses, int *address_count) {
    if (address_count) *address_count = 0;
    Request *request = find_request(handle);
    if (!request) return DnsStatus::Invalid;

    if (request->status == DnsStatus::Ok && addresses && max_addresses > 0) {
        int count = min_of(max_addresses, request->address_count);
        memcpy(addresses, request->addresses, sizeof(DnsAddr) * (size_t)count);
        if (address_count) *address_count = count;
    }
    return request->status;
}

void dns_release(DnsHandle handle) {
    Request *request = find_request(handle);
    if (!request) return;
    if (request->status == DnsStatus::Pending) backend_cancel(*request);
    request->in_use = false;
}
