#ifndef STRATA_H
#define STRATA_H
#include <stddef.h>
#ifdef __cplusplus
extern "C" {
#endif
typedef int (*strata_sink)(void *, const unsigned char *, size_t);
/* Return 0 success, 1 missing object, -1 other error. Sink returns zero on success.
 * Cache keys are <storehash>.narinfo, nar/<sha256hex>-<decimal-size>.nar,
 * or native nar/<52-character-Nix32-SHA256>.nar[.zst|.xz]. NAR writes precede metadata.
 * Output strings belong to Rust; free each with strata_free. Calls are synchronous.
 * All input/output pointers must remain valid for the call. */
int strata_source_get(const char *, const char *netrc_file, strata_sink, void *, char **resolved_digest, char **error);
int strata_cache_get(const char *, const char *netrc_file, const char *, strata_sink, void *, char **error);
/* Read source returns 0 with bytes read, 0 bytes for EOF, -1 on failure. */
typedef int (*strata_read_source)(void *, unsigned char *, size_t, size_t *);
int strata_cache_put(const char *, const char *netrc_file, const char *, strata_read_source, void *, size_t size_hint, char **error);
int strata_cache_has(const char *, const char *netrc_file, const char *, char **error);
void strata_free(char *);
#ifdef __cplusplus
}
#endif
#endif
