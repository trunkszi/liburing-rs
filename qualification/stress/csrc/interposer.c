/*
 * Counts and fails the system calls an io_uring runtime depends on, in an unmodified program.
 *
 * liburing and the C++ runtime issue inline syscall instructions, so symbol interposition never
 * sees them. A seccomp filter traps the calls instead, and the SIGSYS handler forwards, counts or
 * fails each one. Without QUAL_INJECT_OP and QUAL_SYSCALL_COUNT_FILE the library does nothing.
 *
 *   QUAL_INJECT_OP            io_uring_setup, io_uring_enter, io_uring_register, mmap or fcntl
 *   QUAL_INJECT_AT            fail the Nth matching call, counted from 1 (default 1)
 *   QUAL_INJECT_ERRNO         errno the failed call reports, 1 to 4095 (required with an op)
 *   QUAL_INJECT_HIT_FILE      holds "hits=<N>" from the start; 0 means that no call has failed yet
 *   QUAL_INJECT_MMAP_FD_ONLY  1 leaves mappings without a file descriptor uncounted and unfailed
 *   QUAL_SYSCALL_COUNT_FILE   receives the per-call totals as JSON at exit and is empty until then
 *
 * Load the library into the measured program itself, never into a launcher such as taskset: the
 * filter survives execve and the handler does not, so the next program dies at its first mmap.
 * The program must not block SIGSYS around these calls; the kernel kills it if it does.
 * Forked children share the counters, and only the process that loaded the library writes totals.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <ucontext.h>
#include <unistd.h>

#if !defined(__linux__) || !defined(__x86_64__) || defined(__ILP32__)
#error "the interposer supports Linux x86-64 only"
#endif

#define EXPORT __attribute__((visibility("default")))
#define CONFIG_ERROR 125

/* glibc does not define the si_code of a seccomp trap. */
#ifndef SYS_SECCOMP
#define SYS_SECCOMP 1
#endif

enum { OP_SETUP, OP_ENTER, OP_REGISTER, OP_MMAP, OP_FCNTL, OP_COUNT };

static const struct {
    const char *name;
    int number;
} operations[OP_COUNT] = {
    [OP_SETUP] = {"io_uring_setup", 425},
    [OP_ENTER] = {"io_uring_enter", 426},
    [OP_REGISTER] = {"io_uring_register", 427},
    [OP_MMAP] = {"mmap", SYS_mmap},
    [OP_FCNTL] = {"fcntl", SYS_fcntl},
};

struct shared_counters {
    uint64_t calls[OP_COUNT];
    uint64_t matches;
    uint64_t hits;
    int window_active;
};

static struct {
    struct shared_counters *shared;
    const char *hit_path;
    const char *count_path;
    uint64_t inject_at;
    long inject_errno;
    int inject_op;
    int fd_mappings_only;
    pid_t owner;
} state = {.inject_op = -1};

/*
 * The filter lets calls through only when they return to qual_forward_return, so the handler can
 * re-issue a trapped call without trapping again.
 */
long qual_forward_syscall(long number, long a, long b, long c, long d, long e, long f)
    __attribute__((visibility("hidden")));
extern const char qual_forward_return[] __attribute__((visibility("hidden")));

__asm__(".text\n"
        ".p2align 4\n"
        ".globl qual_forward_syscall\n"
        ".hidden qual_forward_syscall\n"
        ".type qual_forward_syscall, @function\n"
        "qual_forward_syscall:\n"
        "    .cfi_startproc\n"
        "    movq %rdi, %rax\n"
        "    movq %rsi, %rdi\n"
        "    movq %rdx, %rsi\n"
        "    movq %rcx, %rdx\n"
        "    movq %r8, %r10\n"
        "    movq %r9, %r8\n"
        "    movq 8(%rsp), %r9\n"
        "    syscall\n"
        ".globl qual_forward_return\n"
        ".hidden qual_forward_return\n"
        "qual_forward_return:\n"
        "    ret\n"
        "    .cfi_endproc\n"
        ".size qual_forward_syscall, . - qual_forward_syscall\n");

static size_t append_text(char *out, size_t used, const char *text)
{
    size_t length = strlen(text);

    memcpy(out + used, text, length);
    return used + length;
}

static size_t append_number(char *out, size_t used, uint64_t value)
{
    char digits[20];
    size_t count = 0;

    do {
        digits[count++] = (char)('0' + value % 10);
        value /= 10;
    } while (value != 0);
    while (count != 0)
        out[used++] = digits[--count];
    return used;
}

/* Also runs inside the signal handler: raw calls only, so errno and libc locks stay untouched. */
static int replace_file(const char *path, const char *text, size_t length)
{
    long fd = qual_forward_syscall(SYS_openat, AT_FDCWD, (long)path,
                                   O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644, 0, 0);
    size_t written = 0;

    if (fd < 0)
        return 0;
    while (written < length) {
        long count = qual_forward_syscall(SYS_write, fd, (long)(text + written),
                                          (long)(length - written), 0, 0, 0);

        if (count == -EINTR)
            continue;
        if (count <= 0)
            break;
        written += (size_t)count;
    }
    qual_forward_syscall(SYS_close, fd, 0, 0, 0, 0, 0);
    return written == length;
}

static int write_hits(uint64_t hits)
{
    char text[32];
    size_t used = append_text(text, 0, "hits=");

    used = append_number(text, used, hits);
    used = append_text(text, used, "\n");
    return replace_file(state.hit_path, text, used);
}

static int write_counts(void)
{
    char text[256];
    size_t used = append_text(text, 0, "{");

    for (int op = 0; op < OP_COUNT; op++) {
        used = append_text(text, used, op == 0 ? "\"" : ", \"");
        used = append_text(text, used, operations[op].name);
        used = append_text(text, used, "\": ");
        used = append_number(text, used,
                             __atomic_load_n(&state.shared->calls[op], __ATOMIC_RELAXED));
    }
    used = append_text(text, used, "}\n");
    return replace_file(state.count_path, text, used);
}

static int find_operation(int number)
{
    for (int op = 0; op < OP_COUNT; op++) {
        if (operations[op].number == number)
            return op;
    }
    return -1;
}

static int is_observed(int op, const greg_t *registers)
{
    return op != OP_MMAP || !state.fd_mappings_only ||
           ((registers[REG_R10] & MAP_ANONYMOUS) == 0 && (int)registers[REG_R8] >= 0);
}

/* Returns whether this call is the one to fail. */
static int observe(int op)
{
    struct shared_counters *shared = state.shared;

    if (__atomic_load_n(&shared->window_active, __ATOMIC_ACQUIRE))
        __atomic_fetch_add(&shared->calls[op], 1, __ATOMIC_RELAXED);
    if (op != state.inject_op ||
        __atomic_add_fetch(&shared->matches, 1, __ATOMIC_RELAXED) != state.inject_at)
        return 0;

    /* Written now as well as at exit: the injected failure may abort the program. */
    uint64_t hits = __atomic_add_fetch(&shared->hits, 1, __ATOMIC_RELAXED);

    if (state.hit_path != NULL)
        write_hits(hits);
    return 1;
}

static void handle_trap(int signal_number, siginfo_t *info, void *context)
{
    greg_t *registers = ((ucontext_t *)context)->uc_mcontext.gregs;
    int op = info->si_code == SYS_SECCOMP ? find_operation(info->si_syscall) : -1;

    if (op < 0) {
        /* Another filter or a plain kill(2) raised it, so the default action applies. */
        signal(signal_number, SIG_DFL);
        raise(signal_number);
        return;
    }
    if (is_observed(op, registers) && observe(op)) {
        registers[REG_RAX] = -state.inject_errno;
        return;
    }
    registers[REG_RAX] = qual_forward_syscall(
        info->si_syscall, (long)registers[REG_RDI], (long)registers[REG_RSI],
        (long)registers[REG_RDX], (long)registers[REG_R10], (long)registers[REG_R8],
        (long)registers[REG_R9]);
}

static int install_filter(void)
{
    enum { HEAD = 3, TAIL = 6, LENGTH = HEAD + OP_COUNT + 1 + TAIL };
    uint64_t resume = (uint64_t)(uintptr_t)qual_forward_return;
    struct sock_filter code[LENGTH];
    size_t used = 0;

    code[used++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                                                offsetof(struct seccomp_data, arch));
    code[used++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 0,
                                                1 + OP_COUNT);
    code[used++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                                                offsetof(struct seccomp_data, nr));
    for (int op = 0; op < OP_COUNT; op++)
        code[used++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K,
                                                    (uint32_t)operations[op].number,
                                                    (uint8_t)(OP_COUNT - op), 0);
    code[used++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
    code[used++] = (struct sock_filter)BPF_STMT(
        BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, instruction_pointer));
    code[used++] =
        (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)resume, 0, 3);
    code[used++] = (struct sock_filter)BPF_STMT(
        BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, instruction_pointer) + 4);
    code[used++] =
        (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)(resume >> 32), 0, 1);
    code[used++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
    code[used++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP);

    struct sock_fprog program = {.len = (unsigned short)used, .filter = code};

    return prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0 &&
           syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC, &program) == 0;
}

static const char *setting(const char *name)
{
    const char *value = getenv(name);

    return value != NULL && *value != '\0' ? value : NULL;
}

/* A run that silently ignored its configuration would look like a passed fault test. */
static __attribute__((noreturn)) void reject(const char *reason)
{
    static const char prefix[] = "qual_interposer: ";
    ssize_t ignored = write(STDERR_FILENO, prefix, sizeof(prefix) - 1);

    ignored = write(STDERR_FILENO, reason, strlen(reason));
    ignored = write(STDERR_FILENO, "\n", 1);
    (void)ignored;
    _exit(CONFIG_ERROR);
}

static uint64_t number_setting(const char *text, uint64_t maximum, const char *reason)
{
    char *end = NULL;

    errno = 0;
    unsigned long long value = strtoull(text, &end, 10);

    if (errno != 0 || *text < '0' || *text > '9' || *end != '\0' || value == 0 || value > maximum)
        reject(reason);
    return value;
}

static void read_injection(const char *name)
{
    const char *at = setting("QUAL_INJECT_AT");
    const char *error = setting("QUAL_INJECT_ERRNO");

    for (int op = 0; op < OP_COUNT; op++) {
        if (strcmp(operations[op].name, name) == 0)
            state.inject_op = op;
    }
    if (state.inject_op < 0)
        reject("QUAL_INJECT_OP names no supported system call");
    if (error == NULL)
        reject("QUAL_INJECT_ERRNO is required with QUAL_INJECT_OP");
    state.inject_errno =
        (long)number_setting(error, 4095, "QUAL_INJECT_ERRNO must be between 1 and 4095");
    state.inject_at =
        at == NULL ? 1 : number_setting(at, UINT64_MAX, "QUAL_INJECT_AT must be positive");
}

/*
 * A program that ends without running destructors never writes its results. Files left by an
 * earlier run would then pass for them. An empty count file is not JSON, so nobody can mistake it
 * for zero calls.
 */
static void discard_old_results(void)
{
    if (state.hit_path != NULL && !write_hits(0))
        reject("cannot reset QUAL_INJECT_HIT_FILE");
    if (state.count_path != NULL && !replace_file(state.count_path, "", 0))
        reject("cannot reset QUAL_SYSCALL_COUNT_FILE");
}

static __attribute__((constructor)) void start(void)
{
    const char *inject = setting("QUAL_INJECT_OP");
    const char *fd_only = setting("QUAL_INJECT_MMAP_FD_ONLY");

    state.count_path = setting("QUAL_SYSCALL_COUNT_FILE");
    if (inject == NULL && state.count_path == NULL)
        return;
    state.hit_path = setting("QUAL_INJECT_HIT_FILE");
    discard_old_results();
    if (inject != NULL)
        read_injection(inject);
    if (fd_only != NULL && strcmp(fd_only, "0") != 0 && strcmp(fd_only, "1") != 0)
        reject("QUAL_INJECT_MMAP_FD_ONLY must be 0 or 1");
    state.fd_mappings_only = fd_only != NULL && *fd_only == '1';

    void *page = mmap(NULL, sizeof(*state.shared), PROT_READ | PROT_WRITE,
                      MAP_SHARED | MAP_ANONYMOUS, -1, 0);

    if (page == MAP_FAILED)
        reject("cannot allocate the shared counters");
    state.shared = page;
    state.shared->window_active = 1;
    state.owner = getpid();

    /*
     * SA_NODEFER: another handler may interrupt this one and trap in turn, and a trap while SIGSYS
     * is blocked is fatal. The thread's own stack is used because alternate stacks are often too
     * small for nested AVX-512 signal frames.
     */
    struct sigaction action = {.sa_flags = SA_SIGINFO | SA_NODEFER};

    action.sa_sigaction = handle_trap;
    sigemptyset(&action.sa_mask);
    if (sigaction(SIGSYS, &action, NULL) != 0)
        reject("cannot install the SIGSYS handler");
    if (!install_filter())
        reject("cannot install the seccomp filter");
}

static __attribute__((destructor)) void finish(void)
{
    if (state.shared == NULL || state.owner != getpid())
        return;
    if (state.hit_path != NULL &&
        !write_hits(__atomic_load_n(&state.shared->hits, __ATOMIC_RELAXED)))
        reject("cannot write QUAL_INJECT_HIT_FILE");
    if (state.count_path != NULL && !write_counts())
        reject("cannot write QUAL_SYSCALL_COUNT_FILE");
}

/* Counting is active from the start; a window excludes setup and teardown. Injection ignores it. */
EXPORT void qual_interposer_set_window(int active)
{
    if (state.shared != NULL)
        __atomic_store_n(&state.shared->window_active, active != 0, __ATOMIC_RELEASE);
}

EXPORT void qual_interposer_reset_counts(void)
{
    if (state.shared == NULL)
        return;
    for (int op = 0; op < OP_COUNT; op++)
        __atomic_store_n(&state.shared->calls[op], 0, __ATOMIC_RELAXED);
}
