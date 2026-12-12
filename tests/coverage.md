# Strata test coverage

| Suite | What is shared or omitted | What still runs independently |
| --- | --- | --- |
| Rust CLI and artifacts | The noninteractive login test already parses the full successful command. One helper checks embedded manifest round trips. | Help and version have distinct outcomes. Source, cache, side files and multi-signature metadata keep their own inputs. Rejection, embedding limits and legacy bytes remain separate. |
| nix-unit | Drop the Strata alias comparison with itself. Share the two SDK names. | Compare default and transport against Strata, each runtime and plugin SDK against its pinned input, and each check against its plugin. Keep platform and tool checks. |
| Linux functional | Keep the producer and consumer separate for both SDKs. | An untrusted client uses the daemon with builders disabled. Separate accounts, signed closure and CA admission, native side files and offline checks exercise different boundaries. |
| Registry | Reuse the native source digest and trusted key configuration. Push and pull grants already require a nonempty grant list. | HTTP Basic and private-CA HTTPS Bearer each fetch the source and admit signed content into a fresh store. Basic also checks cold, warm, expired and other-repository metadata. |
| Portable | Share the signed copy and verification commands. | Keep platform identity, three source codecs, optional metadata import, and three cache codecs across checked, native and legacy routes. Verify those nine consumers again after shutdown. |
| Source smoke | Keep timing in receipts only. Each route already checks the producer path, NAR hash and size, and Git revision. | Upstream uses its default. Determinate runs lazy trees off and on in separate stores and compares full evaluations and Git NAR hashes. Keep exact bytes, lock replay and offline evaluation. |
| Performance | Keep all measurements and meter tests separate. | Three source routes and two package routes each have cold and warm trials. The meter checks framing and reconnects, bodyless reuse and truncated responses. |
