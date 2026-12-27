// Tests for the Linux version of the library.
//
//   g++ -std=c++17 -g -O1 -fsanitize=address,undefined test_dns.cpp -o test_dns
//   python3 fake_dns.py 5353 &
//   ./test_dns 5353
//
// There are two parts. The fuzz test throws millions of damaged packets at the code that reads
// replies. The rest looks up names on fake_dns.py, a server that misbehaves in a different way
// depending on the name. The -fsanitize options make the program stop if it ever touches memory it
// shouldn't, and report memory leaks at the end.

// Including the .cpp instead of the header gives the fuzz test access to the private functions.
#include "dns.cpp"

#include <dirent.h>
#include <stdio.h>
#include <time.h>

#include <initializer_list>

static int g_failure_count;
static int g_server_port;
static double g_slowest_pump_ms;

// Reports a failure and carries on, so that one run shows everything that's wrong.
#define CHECK(condition)                                                    \
    do {                                                                    \
        if (!(condition)) {                                                 \
            printf("FAIL %s:%d  %s\n", __FILE__, __LINE__, #condition);     \
            g_failure_count++;                                              \
        }                                                                   \
    } while (0)

static double read_clock_ms(clockid_t clock) {
    timespec time;
    clock_gettime(clock, &time);
    return (double)time.tv_sec * 1e3 + (double)time.tv_nsec / 1e6;
}

static double wall_ms() { return read_clock_ms(CLOCK_MONOTONIC); }
static double cpu_ms() { return read_clock_ms(CLOCK_PROCESS_CPUTIME_ID); }

// Used to check that no sockets are left open.
static int count_open_files() {
    int count = 0;
    DIR *directory = opendir("/proc/self/fd");
    while (readdir(directory)) count++;
    closedir(directory);
    return count;
}

static void write_file(const char *path, const char *text) {
    FILE *file = fopen(path, "w");
    fputs(text, file);
    fclose(file);
}

// Restarts the library with the given resolv.conf.
static void restart_with(const char *resolv_conf) {
    dns_shutdown();
    write_file("/tmp/dns_test_resolv", resolv_conf);
    DnsConfig config;
    config.resolv_conf_path = "/tmp/dns_test_resolv";
    config.hosts_path = "/tmp/dns_test_hosts";
    config.port = (uint16_t)g_server_port;
    CHECK(dns_init(&config));
}

struct LookupResult {
    DnsStatus status;
    DnsAddr addresses[DNS_MAX_ADDRS];
    int count;
    double ms; // how long it took

    // The fake server's addresses only differ in their last byte.
    bool has(DnsFamily family, int last_byte) const {
        int last = family == DnsFamily::IPv4 ? 3 : 15;
        for (int i = 0; i < count; i++) {
            if (addresses[i].family == family && addresses[i].bytes[last] == last_byte) return true;
        }
        return false;
    }
};

// Does one lookup from start to finish. Every other call uses dns_wait() instead of a frame loop,
// so that both get tested.
static LookupResult look_up(const char *host, DnsFamily family = DnsFamily::Any, int timeout_ms = 5000) {
    static bool use_wait;
    use_wait = !use_wait;

    LookupResult result = {};
    double started_at = wall_ms();
    DnsHandle handle = dns_start(host, family, timeout_ms);
    for (;;) {
        result.status = dns_result(handle, result.addresses, DNS_MAX_ADDRS, &result.count);
        if (result.status != DnsStatus::Pending) break;

        if (use_wait) {
            dns_wait(-1);
        } else {
            double pump_started_at = wall_ms();
            dns_pump();
            double pump_ms = wall_ms() - pump_started_at;
            if (pump_ms > g_slowest_pump_ms) g_slowest_pump_ms = pump_ms;
            usleep(1000); // the rest of a very short frame
        }
    }
    dns_release(handle);
    result.ms = wall_ms() - started_at;

    const char *status_names[] = {"Invalid", "Pending", "Ok", "NotFound", "TimedOut", "Failed"};
    printf("  %-16.16s %-8s %2d addresses %6.0f ms (%s)\n", host, status_names[(int)result.status],
           result.count, result.ms, use_wait ? "wait" : "pump");
    return result;
}

// A small random number generator (xorshift). It always produces the same sequence, so any failure
// can be reproduced.
static uint32_t next_random() {
    static uint32_t state = 12345;
    state ^= state << 13;
    state ^= state >> 17;
    state ^= state << 5;
    return state;
}

static int random_below(int limit) { return (int)(next_random() % (uint32_t)limit); }

// Writes the part of a record between its name and its data.
static uint8_t *write_record_header(uint8_t *to, int type, int data_length) {
    to = write_u16(to, type);
    to = write_u16(to, CLASS_INTERNET);
    to = write_u16(to, 0); // time to live, 4 bytes
    to = write_u16(to, 60);
    return write_u16(to, data_length);
}

// Builds one valid reply with two aliases, damages it at random in millions of ways, and checks that
// reading it never goes wrong. Starting from a valid reply matters: completely random bytes would be
// rejected at the first check and never reach the interesting code.
static void test_damaged_replies(int iterations) {
    uint8_t name[MAX_WIRE_NAME_LENGTH];
    int name_length = encode_name("cname.example.test", name);

    // Header and question.
    uint8_t valid[512];
    uint8_t *to = valid;
    for (int value : {0x1234, 0x8180, 1, 3, 0, 0}) to = write_u16(to, value);
    memcpy(to, name, (size_t)name_length);
    to += name_length;
    to = write_u16(to, RECORD_A);
    to = write_u16(to, CLASS_INTERNET);

    // cname.example.test is an alias for x.example.test, which is an alias for y.example.test.
    // Names are compressed. 0xc000 marks a pointer, byte 12 is the full name in the question, and
    // byte 18 is where "example.test" starts within it.
    int previous_name = 12;
    for (char first_label : {'x', 'y'}) {
        to = write_u16(to, 0xc000 | previous_name);
        to = write_record_header(to, RECORD_CNAME, 4);
        previous_name = (int)(to - valid);
        *to++ = 1;
        *to++ = (uint8_t)first_label;
        to = write_u16(to, 0xc000 | 18);
    }

    // y.example.test has the address 10.0.0.1.
    to = write_u16(to, 0xc000 | previous_name);
    to = write_record_header(to, RECORD_A, 4);
    for (int byte : {10, 0, 0, 1}) *to++ = (uint8_t)byte;
    int valid_length = (int)(to - valid);

    DnsAddr addresses[MAX_ADDRESSES_PER_REPLY];
    int count;
    Reply reply = parse_reply(valid, valid_length, 0x1234, name, name_length, RECORD_A, addresses, &count);
    CHECK(reply == Reply::Answer && count == 1);

    int outcomes[6] = {};
    int answers_start = HEADER_SIZE + name_length + QUESTION_TAIL_SIZE;
    for (int i = 0; i < iterations; i++) {
        // Cut a quarter of them short.
        int length = random_below(4) ? valid_length : random_below(valid_length + 1);

        // Allocating exactly the right size means the sanitizer notices reading even one byte too far.
        uint8_t *message = (uint8_t *)malloc(length ? (size_t)length : 1);
        memcpy(message, valid, (size_t)length);

        // Damage up to five bytes, mostly in the answers since that's the complicated part.
        int damage_count = length > answers_start ? random_below(6) : 0;
        for (int d = 0; d < damage_count; d++) {
            bool in_answers = random_below(8) != 0;
            int position = in_answers ? answers_start + random_below(length - answers_start)
                                      : random_below(length);
            switch (random_below(4)) {
                case 0: message[position] = 0xc0; break; // turn it into a pointer
                case 1: message[position] ^= (uint8_t)(1 << random_below(8)); break; // flip a bit
                case 2: message[position] = 0xff; break; // the biggest possible value
                case 3: message[position] = (uint8_t)next_random(); break;
            }
        }

        reply = parse_reply(message, length, 0x1234, name, name_length, RECORD_A, addresses, &count);
        outcomes[(int)reply]++;
        CHECK(count >= 0 && count <= MAX_ADDRESSES_PER_REPLY);
        free(message);
    }
    printf("%d damaged replies: %d ignored, %d rejected, %d still readable\n", iterations,
           outcomes[(int)Reply::NotOurs], outcomes[(int)Reply::ServerError],
           outcomes[(int)Reply::Answer]);
}

int main(int argc, char **argv) {
    g_server_port = argc > 1 ? atoi(argv[1]) : 5353;
    constexpr DnsFamily IPv4 = DnsFamily::IPv4;
    constexpr DnsFamily IPv6 = DnsFamily::IPv6;
    constexpr DnsFamily Any = DnsFamily::Any;
    constexpr DnsStatus Ok = DnsStatus::Ok;
    constexpr DnsStatus NotFound = DnsStatus::NotFound;
    constexpr DnsStatus Failed = DnsStatus::Failed;
    constexpr DnsStatus TimedOut = DnsStatus::TimedOut;
    LookupResult r;

    test_damaged_replies(3000000);

    write_file("/tmp/dns_test_hosts",
               "# comment\n"
               "10.1.1.1 Box.test alias.test # another comment\n"
               "::5 box.test\n"
               "bad line\n"
               "10.9.9.9 last.test"); // no newline at the end, on purpose
    int open_files_before = count_open_files();

    puts("ordinary answers");
    restart_with("# comment\nsearch foo\nnameserver 127.0.0.1\n");
    r = look_up("ok.test");
    CHECK(r.status == Ok && r.count == 2 && r.has(IPv4, 1) && r.has(IPv6, 1) && r.ms < 200);
    r = look_up("OK.Test.");
    CHECK(r.status == Ok && r.count == 2);
    r = look_up("ok.test", IPv4);
    CHECK(r.count == 1 && r.has(IPv4, 1));
    r = look_up("ok.test", IPv6);
    CHECK(r.count == 1 && r.has(IPv6, 1));
    r = look_up("nx.test");
    CHECK(r.status == NotFound);
    r = look_up("nodata.test");
    CHECK(r.status == NotFound);
    r = look_up("v4only.test");
    CHECK(r.status == Ok && r.count == 1);
    r = look_up("v4only.test", IPv6);
    CHECK(r.status == NotFound);

    puts("lost packets and errors");
    r = look_up("servfail.test");
    CHECK(r.status == Failed && r.ms < 200);
    r = look_up("v6fail.test"); // one family failing must not spoil the other
    CHECK(r.status == Ok && r.count == 1);
    r = look_up("v6hang.test"); // waits for the grace period, not the whole timeout
    CHECK(r.status == Ok && r.count == 1 && r.ms < 800);
    r = look_up("drop1.test"); // answered on the second attempt, after about a second
    CHECK(r.status == Ok && r.ms > 900 && r.ms < 1700);
    r = look_up("silent.test", Any, 700);
    CHECK(r.status == TimedOut && r.ms > 650 && r.ms < 900);
    r = look_up("noedns.test");
    CHECK(r.status == Ok && r.count == 2 && r.ms < 200);

    puts("attacks and malformed replies");
    r = look_up("spoof.test");
    CHECK(r.status == Ok && !r.has(IPv4, 66) && !r.has(IPv6, 66));
    r = look_up("unrelated.test");
    CHECK(r.status == Ok && r.count == 2 && !r.has(IPv4, 66) && !r.has(IPv6, 66));
    r = look_up("flood.test");
    CHECK(r.status == Ok);
    r = look_up("cname.test");
    CHECK(r.status == Ok && r.count == 2);
    r = look_up("cnameloop.test");
    CHECK(r.status == Failed);
    r = look_up("ptrloop.test");
    CHECK(r.status == Failed);
    r = look_up("cutoff.test");
    CHECK(r.status == Failed);

    puts("answers too big for UDP");
    r = look_up("tc.test");
    CHECK(r.status == Ok && r.count == 22 && r.ms < 300);
    r = look_up("tc.test", IPv4);
    CHECK(r.count == 11);
    for (int i = 0; i < 2; i++) { // twice, to test both pumping and waiting
        r = look_up("tcdribble.test");
        CHECK(r.status == Ok && r.count == 22);
    }
    // When TCP doesn't work, we should still get the address that did fit in UDP.
    r = look_up("tcblocked.test");
    CHECK(r.status == Ok && r.has(IPv4, 7));
    r = look_up("tcbadlen.test");
    CHECK(r.status == Ok && r.has(IPv4, 7));
    r = look_up("tchang.test");
    CHECK(r.status == Ok && r.has(IPv4, 7) && r.ms < 3500);

    puts("names that don't need a DNS server");
    r = look_up("127.0.0.9");
    CHECK(r.status == Ok && r.count == 1 && r.has(IPv4, 9));
    r = look_up("::1");
    CHECK(r.status == Ok && r.has(IPv6, 1));
    r = look_up("::1", IPv4);
    CHECK(r.status == NotFound);
    r = look_up("localhost");
    CHECK(r.status == Ok && r.count == 2);
    r = look_up("BOX.test"); // from here on, names in the hosts file
    CHECK(r.status == Ok && r.count == 2 && r.has(IPv6, 5));
    r = look_up("alias.test");
    CHECK(r.count == 1 && r.has(IPv4, 1));
    r = look_up("alias.test", IPv6);
    CHECK(r.status == NotFound);
    r = look_up("last.test");
    CHECK(r.has(IPv4, 9));

    puts("malformed names");
    char long_name[300];
    memset(long_name, 'a', sizeof(long_name));
    for (int i = 63; i < 253; i += 64) long_name[i] = '.';
    long_name[253] = 0; // 253 characters is the longest name allowed. The server ignores it.
    r = look_up(long_name, Any, 100);
    CHECK(r.status == TimedOut);
    long_name[253] = 'a'; // 254 is too long
    long_name[254] = 0;
    CHECK(!dns_start(long_name));
    long_name[63] = 'a'; // a single label of 64 characters is also too long
    long_name[64] = 0;
    CHECK(!dns_start(long_name));
    for (const char *bad : {"", ".", "a..b", ".a", "a b", "a\\.b", "h\xc3\xa9.test", "a/b"}) {
        CHECK(!dns_start(bad));
    }

    puts("more than one server");
    restart_with("nameserver 127.0.0.2\nnameserver 127.0.0.1\n"); // the first is switched off
    r = look_up("ok.test");
    CHECK(r.status == Ok && r.count == 2 && r.ms < 200);
    restart_with("nameserver 127.0.0.3\nnameserver 127.0.0.1\n"); // the first never answers
    r = look_up("ok.test");
    CHECK(r.status == Ok && r.count == 2 && r.ms > 900 && r.ms < 1300);
    restart_with("nameserver 127.0.0.2\n");
    r = look_up("ok.test");
    CHECK(r.status == Failed && r.ms < 200);

    puts("resolv.conf changes while running");
    write_file("/tmp/dns_test_resolv", "nameserver 127.0.0.1\n# changed\n");
    usleep(1100000); // the library checks once per second
    r = look_up("ok.test");
    CHECK(r.status == Ok);

    puts("many lookups at once");
    restart_with("nameserver 127.0.0.1\n");
    DnsHandle handles[DNS_MAX_REQUESTS];
    for (DnsHandle &handle : handles) {
        handle = dns_start("slow.test"); // answered after 300 ms
        CHECK(handle);
    }
    CHECK(!dns_start("ok.test")); // all slots are taken
    CHECK(!dns_wait(50));         // too soon for any of them to have finished
    int ok_count = 0;
    for (DnsHandle handle : handles) {
        while (dns_result(handle) == DnsStatus::Pending) dns_wait(-1);
        if (dns_result(handle) == Ok) ok_count++;
    }
    CHECK(ok_count == DNS_MAX_REQUESTS);
    for (DnsHandle handle : handles) {
        dns_release(handle);
        CHECK(dns_result(handle) == DnsStatus::Invalid);
    }

    puts("handles, waiting and cancelling");
    DnsHandle handle = dns_start("silent.test"); // reuses the first slot
    CHECK(dns_result(handles[0]) == DnsStatus::Invalid);
    CHECK(dns_result(handle) == DnsStatus::Pending);
    double cpu_before = cpu_ms();
    dns_wait(900);
    double cpu_used = cpu_ms() - cpu_before;
    printf("  sleeping for 900 ms used %.2f ms of CPU time\n", cpu_used);
    CHECK(cpu_used < 20); // a loop that spins would use about 900
    dns_release(handle);  // cancels it
    CHECK(!dns_wait(-1)); // with nothing pending, this must not hang

    puts("the game freezes for longer than the timeout");
    handle = dns_start("ok.test", Any, 200);
    usleep(400000);
    dns_pump();
    CHECK(dns_result(handle) == Ok); // the answer had arrived, so it should count

    puts("shutting down in the middle of a lookup");
    dns_release(handle);
    handle = dns_start("silent.test");
    dns_shutdown();
    CHECK(dns_result(handle) == DnsStatus::Invalid);
    CHECK(!dns_start("ok.test"));
    CHECK(count_open_files() == open_files_before);

    printf("slowest dns_pump(): %.3f ms\n", g_slowest_pump_ms);
    printf("%s, %d failures\n", g_failure_count ? "FAILED" : "PASSED", g_failure_count);
    return g_failure_count != 0;
}
