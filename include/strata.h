#ifndef STRATA_H
#define STRATA_H
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
/* Native Nix settings; all pointers remain valid for the synchronous call.
 * ca_file is Nix ssl-cert-file; zero timeout seconds means no deadline. */
typedef struct {
    const char *netrc_file;
    const char *ca_file;
    uint64_t connect_timeout;
    uint64_t stalled_download_timeout;
} strata_transport_settings;
typedef int (*strata_sink)(void *, const unsigned char *, size_t);
/* Return 0 success, 1 missing object, -1 other error. Sink returns zero on success.
 * Cache keys are <storehash>.narinfo, nar/<sha256hex>-<decimal-size>.nar,
 * or native nar/<52-character-Nix32-SHA256>.nar[.zst|.xz]. NAR writes precede metadata.
 * Output strings belong to Rust; free each with strata_free. Calls are synchronous unless marked async.
 * All input/output pointers must remain valid for the call. */
/* On success, owns and returns the already verified, rewound NAR file descriptor.
 * The caller closes it exactly once. On failure *fd is -1; no file is transferred. */
int strata_source_get_fd(const char *, const strata_transport_settings *settings, int *fd, char **resolved_digest, char **error);
int strata_cache_get(const char *, const strata_transport_settings *settings, const char *, strata_sink, void *, char **error);
/* Read session owns the runtime and policy-scoped read client.
 * Free only after all calls have returned. Free drains accepted metadata reads.
 * If the last owner is released by a completion, the runner exits after delivery. */
typedef struct strata_cache_read_session strata_cache_read_session;
strata_cache_read_session *strata_cache_read_session_new(void);
int strata_session_source_get_fd(const strata_cache_read_session *, const char *, const strata_transport_settings *, int *, char **, char **);
void strata_cache_read_session_free(strata_cache_read_session *);
int strata_cache_read_session_get(const strata_cache_read_session *, const char *, const strata_transport_settings *, const char *, strata_sink, void *, char **);
/* Native NAR recovery settings, copied during strata_nar_open. */
typedef struct {
    uint32_t attempts;
    uint32_t delay_ms;
    uint32_t rate_limited_delay_ms;
    uint32_t max_delay_ms;
    uint8_t jitter;
    uint8_t determinate;
} strata_nar_recovery_settings;
/* Native reads share the SDK retry settings. The non-throwing interrupt
 * check remains valid for the session lifetime. */
strata_cache_read_session *strata_native_session_new(int (*interrupted)(void), strata_nar_recovery_settings, uint8_t suppress,
    uint32_t download_kib, const char *agent_suffix);
/* Null when enabled. Free the returned cause with strata_free. */
char *strata_session_disabled(const strata_cache_read_session *);
/* Native narFromPath only. On success the caller owns *stream and must free
 * it even on abandonment. Reads are exclusive. A successful zero-byte read
 * is the ONLY verified end. Keep the NAR incomplete until then. */
typedef struct strata_nar_stream strata_nar_stream;
int strata_nar_open(const strata_cache_read_session *, const char *, const strata_transport_settings *,
    const strata_nar_recovery_settings *, const char *, uint64_t file_size, strata_nar_stream **stream, char **error);
int strata_nar_read(strata_nar_stream *, unsigned char *, size_t capacity, size_t *count, char **error);
void strata_nar_free(strata_nar_stream *);
int strata_cache_read_session_has(const strata_cache_read_session *, const char *, const strata_transport_settings *, const char *, char **);
/* Async narinfo only. Inputs are copied before return. Ownership of context
 * passes on entry, including on rejection. The non-null, non-throwing callback
 * runs exactly once, possibly inline or on another thread. Result bytes and
 * error text are borrowed only for that callback (0 success, 1 missing, -1 error). */
typedef void (*strata_metadata_done)(void *, int, const char *, size_t, const char *);
typedef strata_metadata_done strata_narinfo_done;
void strata_cache_read_session_narinfo(const strata_cache_read_session *, const char *,
    const strata_transport_settings *, const char *, size_t connections,
    strata_narinfo_done done, void *context);
/* Async native build-trace-v2 realisation read. Same ownership and result
 * contract as narinfo, using the same session driver and in-flight limit. */
void strata_cache_read_session_realisation(const strata_cache_read_session *, const char *,
    const strata_transport_settings *, const char *, size_t connections,
    strata_metadata_done done, void *context);
/* Cancel synchronous transfers, pending metadata and NAR streams on a Nix interrupt. The session must remain live. */
void strata_cache_read_session_interrupt(const strata_cache_read_session *);
/* Read source returns 0 with bytes read, 0 bytes for EOF, -1 on failure. */
typedef int (*strata_read_source)(void *, unsigned char *, size_t, size_t *);
int strata_session_cache_put(const strata_cache_read_session *, const char *, const strata_transport_settings *, const char *, strata_read_source, void *, size_t, char **);
int strata_cache_put(const char *, const strata_transport_settings *settings, const char *, strata_read_source, void *, size_t size_hint, char **error);
int strata_cache_has(const char *, const strata_transport_settings *settings, const char *, char **error);
void strata_free(char *);
#ifdef __cplusplus
}
#endif
#endif
