# Native bridge

Build the three plugin translation units against the headers from the same
transport package as `libstrata.a`. Cargo compiles the C++ glue once. The
[Cargo generator](https://cxx.rs/build/cargo.html) and the Rust runtime are
both pinned to 1.0.199. Do not compile a second copy of the generated glue.

## Migration

This revision breaks the previously installed C session and stream ABI.
Rebuild native consumers against `strata/src/bridge.rs.h`. All checked calls
are declared in `src/bridge.rs` under the C++ namespace `strata`. The generated
symbols are private implementation details of a matched build.

| Removed C symbols | Generated C++ interface |
| --- | --- |
| `strata_native_session_new`, `strata_cache_read_session_new`, `strata_cache_read_session_free` | `native_session` with explicit policy, then scoped destruction of the Rust box |
| `strata_session_disabled`, `strata_cache_read_session_interrupt` | `disabled`, `interrupt` |
| `strata_session_source_get_fd` | `fetch_source` |
| `strata_cache_read_session_has`, `strata_cache_read_session_get`, `strata_session_cache_put` | `cache_has`, `cache_get`, `cache_put` |
| `strata_cache_read_session_narinfo`, `strata_cache_read_session_realisation` | `submit_narinfo`, `submit_realisation` |
| `strata_nar_open`, `strata_nar_read`, `strata_nar_free` | `nar_open`, `nar_read`, then scoped destruction of the stream box |

The five standalone C operations remain in `strata.h`. Only
`strata_cache_get` and `strata_cache_put` still take raw callback contexts.
Their caller owns the context for the synchronous call. Neither callback may
throw or retain a buffer. Release returned strings with `strata_free`.
`strata_source_get_fd` transfers a descriptor only on success.
`strata_cache_has` retains its existing status convention.

The plugin snapshots registry helper mappings from the account's nix.conf at
startup. `configure_helpers` copies those mappings into a new session before it
is shared. Helper responses stay in Rust. Store options, flake configuration
and the standalone C transport settings cannot provide a helper executable.

## Lifetimes

[CXX cannot pass a C++ function pointer into Rust through rust::Fn](https://cxx.rs/binding/fn.html).
The plugin implements the ordinary methods in `include/callbacks.hh`.
Input, output and interrupt objects stay on the native stack. Only the
completion moves into Rust. It owns the callback and keeps its store alive.
The submission keeps a second store reference until it returns.

Queued jobs own their inputs. The completion guard takes the unique owner
once, including on rejection, cancellation or shutdown. Delivery can be
inline or on the existing driver thread outside Tokio. Copy any result bytes
before returning. The last callback may release the store on that thread.
The runner must never join itself. The only C++ type marked Send is the
exclusive completion. No C++ callback is marked Sync.

Status 0 means success, 1 means missing and −1 means failure. Adopt a
successful verified source descriptor immediately. Drop an abandoned NAR
stream to abort its producer. Only a successful zero-byte read verifies
producer completion. Keep the final NAR bytes behind the existing native
decoder and framing checks.
