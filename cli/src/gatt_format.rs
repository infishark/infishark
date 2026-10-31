//! GATT byte input and human views. Wire values and JSON keep their original hex.

use clap::ValueEnum;
use infishark::hex;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
pub(crate) enum WriteFormat {
    #[default]
    Hex,
    Ascii,
}

impl WriteFormat {
    pub(crate) fn parse(self, value: &str) -> anyhow::Result<Vec<u8>> {
        match self {
            Self::Hex => hex::decode(value).map_err(|error| {
                anyhow::anyhow!("{error}; for literal ASCII text, use --format ascii")
            }),
            Self::Ascii if value.is_ascii() => Ok(value.as_bytes().to_vec()),
            Self::Ascii => anyhow::bail!(
                "ASCII input contains non-ASCII characters; use --format hex for arbitrary bytes"
            ),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
pub(crate) enum ValueFormat {
    #[default]
    Hex,
    HexSpaced,
    Ascii,
    Bits,
    Auto,
}

impl ValueFormat {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Hex => "hex",
            Self::HexSpaced => "hex-spaced",
            Self::Ascii => "ascii",
            Self::Bits => "bits",
            Self::Auto => "auto",
        }
    }

    pub(crate) fn render(self, bytes: &[u8]) -> String {
        match self {
            Self::Hex => hex::encode(bytes),
            Self::HexSpaced => spaced_hex(bytes),
            Self::Bits => bytes
                .iter()
                .map(|b| format!("{b:08b}"))
                .collect::<Vec<_>>()
                .join(" "),
            Self::Ascii if readable(bytes) || bytes.is_empty() => quoted_ascii(bytes),
            Self::Ascii => format!("{}  {}", spaced_hex(bytes), quoted_ascii(bytes)),
            Self::Auto if readable(bytes) => {
                format!("{}  {}", spaced_hex(bytes), quoted_ascii(bytes))
            }
            Self::Auto => spaced_hex(bytes),
        }
    }

    pub(crate) fn render_hex(self, value: &str) -> String {
        // Preserve the device's original spelling in the default notification view.
        if self == Self::Hex {
            return value.to_string();
        }
        match hex::decode(value) {
            Ok(bytes) => self.render(&bytes),
            Err(_) => format!("{} [invalid hex]", value.escape_debug()),
        }
    }
}

fn readable(bytes: &[u8]) -> bool {
    !bytes.is_empty()
        && bytes
            .iter()
            .all(|b| matches!(b, 0x20..=0x7e | b'\t' | b'\r' | b'\n'))
}

fn spaced_hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(" ")
}

fn quoted_ascii(bytes: &[u8]) -> String {
    let mut text = String::from("\"");
    for &b in bytes {
        match b {
            b'"' => text.push_str("\\\""),
            b'\\' => text.push_str("\\\\"),
            b'\n' => text.push_str("\\n"),
            b'\r' => text.push_str("\\r"),
            b'\t' => text.push_str("\\t"),
            0x20..=0x7e => text.push(char::from(b)),
            _ => {
                use std::fmt::Write;
                let _ = write!(text, "\\x{b:02X}");
            }
        }
    }
    text.push('"');
    text
}

#[cfg(test)]
mod tests {
    use super::ValueFormat::*;

    #[test]
    fn renders_each_view_without_losing_bytes() {
        assert_eq!(Hex.render(b"flag"), "666C6167");
        assert_eq!(HexSpaced.render(b"flag"), "66 6C 61 67");
        assert_eq!(Ascii.render(b"flag"), "\"flag\"");
        assert_eq!(Bits.render(&[0, 0x81, 0xff]), "00000000 10000001 11111111");
        assert_eq!(Auto.render(b"flag"), "66 6C 61 67  \"flag\"");
        assert_eq!(Auto.render(&[0, 0xff]), "00 FF");
        assert_eq!(Ascii.render(&[b'A', 0, 0xff]), "41 00 FF  \"A\\x00\\xFF\"");
    }

    #[test]
    fn text_is_quoted_and_cannot_insert_terminal_controls_or_extra_lines() {
        assert_eq!(Ascii.render(b"\"\\\t\r\n"), "\"\\\"\\\\\\t\\r\\n\"");
        assert_eq!(Auto.render(b"\x1b[31m"), "1B 5B 33 31 6D");
        assert_eq!(Auto.render("caf\u{e9}".as_bytes()), "63 61 66 C3 A9");
        let all: Vec<u8> = (0..=255).collect();
        let text = Ascii.render(&all);
        assert!(!text.contains(['\n', '\r', '\t', '\x1b']));
        assert!(text.contains("\\x7F"));
        assert!(text.contains("\\xFF"));
        assert_eq!(Ascii.render(&[]), "\"\"");
        assert_eq!(Auto.render(&[]), "");
    }

    #[test]
    fn preserves_default_notification_hex_and_handles_malformed_values() {
        assert_eq!(Hex.render_hex("a1"), "a1");
        assert_eq!(Ascii.render_hex("41 ff"), "41 FF  \"A\\xFF\"");
        assert_eq!(Auto.render_hex("4\nZ"), "4\\nZ [invalid hex]");
    }
}
