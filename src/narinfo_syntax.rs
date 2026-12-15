//! Shared Deriver, Sig and CA syntax from the pinned native NarInfo readers.
//! Signature trust and experimental feature availability remain native decisions.
use anyhow::{Context, Result, bail, ensure};

// Validate before lines() can discard a carriage return or hide a missing LF.
pub(crate) fn framed_lines(text: &str) -> Result<std::str::Lines<'_>> {
    ensure!(
        text.ends_with('\n'),
        "native narinfo requires a final newline"
    );
    ensure!(
        !text.contains(['\0', '\r']),
        "invalid native narinfo framing"
    );
    Ok(text.lines())
}

pub(crate) fn receipt_fields(text: &str) -> Result<std::collections::BTreeMap<&str, &str>> {
    Ok(receipt(text)?.fields)
}

pub(crate) struct Receipt<'a> {
    pub fields: std::collections::BTreeMap<&'a str, &'a str>,
    ca: Option<ContentAddress<'a>>,
}

impl Receipt<'_> {
    pub fn matches_ca(&self, expected: &str) -> bool {
        self.fields.get("CA").copied().unwrap_or("") == expected
            || self.ca.as_ref().is_some_and(|ca| ca.matches(expected))
    }
}

pub(crate) fn receipt(text: &str) -> Result<Receipt<'_>> {
    let fields = crate::fields_with_signatures(text, |_, signature| {
        let (name, bytes) = signature
            .split_once(':')
            .context("invalid native signature")?;
        ensure!(
            !name.is_empty() && base64_size(bytes)? > 0,
            "invalid native signature"
        );
        Ok(())
    })?;
    if let Some(deriver) = fields.get("Deriver")
        && *deriver != "unknown-deriver"
    {
        crate::native_store_path_hash(deriver).context("invalid native Deriver")?;
    }
    for field in ["NarSize", "FileSize"] {
        if let Some(size) = fields.get(field) {
            ensure!(
                !size.is_empty() && size.bytes().all(|b| b.is_ascii_digit()),
                "invalid native {field}"
            );
        }
    }
    let ca = fields
        .get("CA")
        .filter(|s| !s.is_empty())
        .map(|value| content_address(value))
        .transpose()?;
    Ok(Receipt { fields, ca })
}

// Only checked directory import promises unconditional vendor syntax checks.
pub(crate) fn import_fields(text: &str) -> Result<std::collections::BTreeMap<&str, &str>> {
    let fields = receipt_fields(text)?;
    if let Some(value) = fields.get("Provenance") {
        provenance(&serde_json::from_str(value)?).context("invalid native Provenance")?;
    }
    Ok(fields)
}

// Determinate accepts unknown provenance types and interprets known ones
// through the factories registered by its store, fetcher and evaluator.
fn provenance(mut item: &serde_json::Value) -> Result<()> {
    loop {
        let string = |field: &str| item[field].as_str().context("expected string field");
        match string("type")? {
            "build" => {
                crate::native_store_path_hash(string("drv")?)?;
                string("output")?;
                string("system")?;
                ensure!(
                    item["buildHost"].is_null() || item["buildHost"].is_string(),
                    "invalid build host"
                );
                if !item["tags"].is_null() {
                    for (key, value) in item["tags"].as_object().context("invalid tags")? {
                        ensure!(
                            key.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
                                && key
                                    .bytes()
                                    .all(|c| c.is_ascii_alphanumeric() || b"_+-".contains(&c))
                                && value.is_string(),
                            "invalid build tag"
                        );
                    }
                }
            }
            "copied" => {
                string("from")?;
            }
            "subpath" => {
                string("subpath")?;
            }
            "derivation" => {
                item.get("meta").context("missing derivation metadata")?;
            }
            "flake" => {
                string("flakeOutput")?;
                ensure!(
                    item.get("pure").is_none_or(|v| v.is_boolean()),
                    "invalid flake purity"
                );
            }
            "fetchurl" => {
                string("url")?;
                return Ok(());
            }
            "tree" => {
                item.get("attrs").context("missing tree attributes")?;
                return Ok(());
            }
            _ => return Ok(()),
        }
        if item["next"].is_null() {
            return Ok(());
        }
        item = &item["next"];
    }
}

// Hex and Nix32 are subsets of the base64 alphabet. Two symbols before
// padding establish at least one byte without imposing an algorithm or size.
pub(crate) fn has_hash_data(hash: &str) -> bool {
    let payload = hash
        .split_once(':')
        .or_else(|| hash.split_once('-'))
        .map_or(hash, |(_, value)| value);
    matches!(payload.get(..2).map(base64_size), Some(Ok(1)))
}

// Native base64 accepts missing padding and stops at the first '='. Signature
// length and verification belong to Nix's configured trusted public keys.
fn base64_size(value: &str) -> Result<usize> {
    let encoded = value.split('=').next().unwrap_or_default();
    ensure!(
        encoded
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+/".contains(&b)),
        "invalid native base64"
    );
    Ok(encoded.len() * 6 / 8)
}

pub(crate) fn native_base64(value: &str) -> Result<Vec<u8>> {
    decode_base64(value, base64_size(value)?)
}

fn decode_base64(value: &str, size: usize) -> Result<Vec<u8>> {
    use base64::{
        Engine, alphabet,
        engine::{GeneralPurpose, general_purpose::NO_PAD},
    };
    // Both SDKs emit only complete bytes and stop at the first padding byte.
    let engine = GeneralPurpose::new(
        &alphabet::STANDARD,
        NO_PAD.with_decode_allow_trailing_bits(true),
    );
    Ok(engine.decode(&value[..(size * 8).div_ceil(6)])?)
}

struct ContentAddress<'a> {
    prefix: &'a str,
    hash: &'a str,
    bytes: usize,
}

fn content_address(value: &str) -> Result<ContentAddress<'_>> {
    let rest = if let Some(rest) = value.strip_prefix("text:") {
        rest
    } else if let Some(rest) = value.strip_prefix("fixed:") {
        rest.strip_prefix("r:")
            .or_else(|| rest.strip_prefix("git:"))
            .unwrap_or(rest)
    } else {
        bail!("invalid native content address method");
    };
    let (algorithm, encoded) = rest
        .split_once(':')
        .context("invalid native content address hash")?;
    let bytes: usize = match algorithm {
        "md5" => 16,
        "sha1" => 20,
        "sha256" | "blake3" => 32,
        "sha512" => 64,
        _ => bail!("invalid native content address hash algorithm"),
    };
    if encoded.len() == bytes * 2 {
        ensure!(
            encoded.bytes().all(|b| b.is_ascii_hexdigit()),
            "invalid native hexadecimal hash"
        );
    } else if encoded.len() == (bytes * 8).div_ceil(5) {
        const ALPHABET: &[u8] = b"0123456789abcdfghijklmnpqrsvwxyz";
        ensure!(
            encoded.bytes().all(|b| ALPHABET.contains(&b)),
            "invalid native Nix32 hash"
        );
        let remainder = bytes * 8 % 5;
        if remainder != 0 {
            let first = ALPHABET
                .iter()
                .position(|b| *b == encoded.as_bytes()[0])
                .unwrap();
            ensure!(
                first < 1 << remainder,
                "native Nix32 hash exceeds hash size"
            );
        }
    } else {
        ensure!(
            encoded.len() == bytes.div_ceil(3) * 4 && base64_size(encoded)? == bytes,
            "invalid native content address hash length"
        );
    }
    Ok(ContentAddress {
        prefix: &value[..value.len() - encoded.len()],
        hash: encoded,
        bytes,
    })
}

// Both SDKs retain the method and algorithm and serialize the hash as Nix32.
impl ContentAddress<'_> {
    fn matches(&self, other: &str) -> bool {
        let Ok(other) = content_address(other) else {
            return false;
        };
        self.prefix == other.prefix
            && matches!((self.canonical_hash(), other.canonical_hash()), (Ok(a), Ok(b)) if a == b)
    }

    fn canonical_hash(&self) -> Result<std::borrow::Cow<'_, str>> {
        if self.hash.len() == (self.bytes * 8).div_ceil(5) {
            return Ok(self.hash.into());
        }
        let decoded = if self.hash.len() == self.bytes * 2 {
            (0..self.bytes)
                .map(|i| u8::from_str_radix(&self.hash[2 * i..2 * i + 2], 16))
                .collect::<Result<Vec<_>, _>>()?
        } else {
            decode_base64(self.hash, self.bytes)?
        };
        Ok(crate::nix_base32(&decoded).into())
    }
}

pub(crate) fn same_content_address(left: &str, right: &str) -> bool {
    left == right || content_address(left).is_ok_and(|ca| ca.matches(right))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn receipt_keeps_extension_values_opaque_and_uses_the_first_colon() {
        let fields =
            receipt_fields("Provenance: vendor: value\nSig: a:b25l\nSig: b:dHdv\n").unwrap();
        assert_eq!(fields["Provenance"], "vendor: value");
        assert!(!fields.contains_key("Sig"));
        assert!(import_fields("Provenance: vendor: value\n").is_err());
        assert!(receipt_fields("Extension:value: detail\n").is_err());
    }

    #[test]
    fn native_optional_metadata_syntax() {
        let path = "00000000000000000000000000000000-source.drv";
        let hash = "0".repeat(52);
        let text = format!(
            "Deriver: {path}\nSig: first:b25l\nSig: second:dHdv\nCA: fixed:r:sha256:{hash}\n"
        );
        import_fields(&text).unwrap();
        import_fields("Deriver: unknown-deriver\nCA: \n").unwrap();
        for invalid in [
            "Provenance: {}\n",
            "Deriver: missing\n",
            "Sig: missing\n",
            "Sig: :b25l\n",
            "Sig: key:\n",
            "CA: fixed:r:sha256:missing\n",
            "Deriver: unknown-deriver",
        ] {
            assert!(import_fields(invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn content_address_encodings_and_methods() {
        for method in ["text", "fixed", "fixed:r", "fixed:git"] {
            for (algorithm, bytes) in [
                ("md5", 16usize),
                ("sha1", 20),
                ("sha256", 32),
                ("sha512", 64),
                ("blake3", 32),
            ] {
                for hash in [
                    "0".repeat(bytes * 2),
                    "0".repeat((bytes * 8).div_ceil(5)),
                    {
                        use base64::{Engine, engine::general_purpose::STANDARD};
                        STANDARD.encode(vec![0; bytes])
                    },
                ] {
                    content_address(&format!("{method}:{algorithm}:{hash}")).unwrap();
                }
            }
        }
        assert!(content_address(&format!("fixed:sha256:z{}", "0".repeat(51))).is_err());
    }
}
