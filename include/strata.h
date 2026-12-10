#ifndef STRATA_H
#define STRATA_H
#include <stddef.h>
#ifdef __cplusplus
extern "C" {
#endif
typedef int (*strata_sink)(void *, const unsigned char *, size_t);
/* Return 0 success, 1 missing object, -1 other error. Sink returns zero on success.
 * Cache keys are <storehash>.narinfo or nar/<sha256hex>-<decimal-size>.nar.
 * Output strings belong to Rust; free each with strata_free. Calls are synchronous.
 * All input/output pointers must remain valid for the call. */
int strata_source_get(const char *, strata_sink, void *, char **resolved_digest, char **error);
int strata_cache_get(const char *, const char *, strata_sink, void *, char **error);
void strata_free(char *);
#ifdef __cplusplus
}
#endif
#endif
