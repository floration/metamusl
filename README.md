# metamusl

DNS lookups for game engines: start one, call a pump function every frame, and pick up the answer
when it arrives. It never blocks and it starts no threads.

It's one `.cpp` and one `.h`, in C++17, with no STL, no Boost and no dependencies beyond the
operating system.

```cpp
#include "dns.h"

dns_init();
DnsHandle lookup = dns_start("example.com");

// Every frame:
dns_pump();

DnsAddr addresses[8];
int count;
DnsStatus status = dns_result(lookup, addresses, 8, &count);
if (status != DnsStatus::Pending) {
    // Finished. If status is DnsStatus::Ok, use the addresses.
    dns_release(lookup);
}
```

On a loading screen or in a command line tool, where waiting is fine, `dns_wait()` sleeps until
something finishes. It's a real sleep, not a loop that burns CPU:

```cpp
while (dns_result(lookup) == DnsStatus::Pending) dns_wait(-1);
```

## Adding it to a project

Copy in `dns.h` and `dns.cpp` and compile them with everything else. Windows needs 8 or later, and
`ws2_32.lib`, which MSVC should link automatically. Linux and macOS need no extra libraries.

| Function | What it does |
|---|---|
| `dns_init` / `dns_shutdown` | Set up, and cancel everything and clean up |
| `dns_start` | Start a lookup, with an optional address family and timeout (10 seconds by default) |
| `dns_pump` | Move all lookups along. Call once per frame |
| `dns_wait` | Sleep until a lookup finishes or a time limit passes |
| `dns_result` | Check on a lookup and copy out its addresses |
| `dns_release` | Free a lookup's slot, cancelling it if it's still running |

Call everything from one thread, or put your own lock around it. `dns.h` documents the details.

## Where's the musl?

There isn't any. The idea began as "pull musl's DNS resolver out into its own library", which is
where the name comes from, but no musl code is in here.

musl's resolver is a function that loops until it has an answer, with all of its progress held in
local variables. To pump it once per frame, that progress has to live somewhere that survives
between calls, so the loop has to be turned inside out. That is nearly all of the resolver. What
would have been left to reuse is building packets and unpacking names, which isn't much code.

## How it works

Name lookup is a system setting. VPNs, company networks and parental controls all hook into it, so
the best thing to do is ask the operating system, if it has a way of asking that doesn't block.

| Platform | How it looks up names |
|---|---|
| Windows | `GetAddrInfoExW`, which signals an event when it's done |
| macOS | `DNSServiceGetAddrInfo`, which provides a socket to watch |
| Linux | Its own DNS client, because `getaddrinfo` blocks and `getaddrinfo_a` uses threads |

Windows and macOS may use threads or a background service of their own. The library doesn't create
any in your process itself.

### The Linux client

1. Read `/etc/resolv.conf` to find the DNS servers, and reload it when it changes. systemd-resolved
   needs no special treatment: it's listed there as an ordinary server at `127.0.0.53`.
2. Check `/etc/hosts`.
3. Send two UDP questions side by side, one for IPv4 and one for IPv6. Once one has produced an
   address, the other gets half a second more, so a network that drops IPv6 questions doesn't slow
   down every lookup.
4. If a server doesn't answer within a second, ask the next. Later rounds wait longer. If it reports
   an error or can't be reached, move on immediately.
5. If the answer is too big for UDP, ask again over TCP, without blocking there either.

Anyone can send a UDP packet claiming to be the DNS server, so replies aren't trusted. Each question
has a random id, the reply has to match both the id and the question, and records about other names
are ignored. Every read is bounds-checked, and compressed names can't send the parser in circles.

The comments in `dns.cpp` explain the reasoning in more depth, starting with an overview at the top.

## Testing

The tests are for Linux. `fake_dns.py` is a DNS server that misbehaves on request: it loses packets,
forges them, cuts them short, floods the client and hangs halfway through.

```sh
g++ -std=c++17 -g -O1 -fsanitize=address,undefined test_dns.cpp -o test_dns
python3 fake_dns.py 5353 &
./test_dns 5353
kill %1
```

The tests also feed 3 million randomly damaged replies to the parser.

| Platform | Status |
|---|---|
| Linux | All tests pass with the address and undefined behaviour sanitizers on |
| Windows | Lookups, 64 at once, timeouts and cancelling worked under Wine, built with MinGW headers. **Not yet tried on real Windows or with MSVC** |
| macOS | Compiles and links against Apple's `dns_sd.h`. **Never been run** |

In the Linux tests the slowest `dns_pump()` took 0.2 to 0.3 ms, including while being flooded with
junk packets, and sleeping in `dns_wait()` for 900 ms used 0.06 ms of CPU time.

## Limitations

- At most 64 lookups at once and 32 addresses each. Both are constants in `dns.h`, but 64 lookups is
  also the most that Windows can wait on.
- No caching. The system or the router usually has a cache already.
- On Linux, no search domains and no NSS plugins. `.local` names only work if the system's DNS server
  handles them.
- No DNSSEC, DNS over HTTPS or DNS over TLS in the Linux client.
- Names must be ASCII. Convert international names to punycode first.
- On Windows, `dns_shutdown()` can take up to a second if cancelled lookups are slow to stop.
