//! The images a user avatar may be.

/// The largest avatar image an upload may store, in bytes.
pub const MAX_AVATAR_BYTES: usize = 2 * 1024 * 1024;

/// The request body limit of an avatar upload: the largest image and its multipart framing.
pub const MAX_AVATAR_UPLOAD_BYTES: usize = MAX_AVATAR_BYTES + 64 * 1024;

pub const AVATAR_NOT_AN_IMAGE: &str = "Avatar must be a PNG, JPEG, GIF or WebP image";

pub const AVATAR_TOO_LARGE: &str = "Avatar must be 2 MiB or smaller";

/// The extension an avatar of `bytes` is stored and served under, judged by the signature the
/// image starts with: `png`, `jpg`, `gif` or `webp`. Anything else, SVG and HTML included, is
/// `None`, whatever type the upload claimed.
pub fn image_extension(bytes: &[u8]) -> Option<&'static str> {
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some("png")
    } else if bytes.starts_with(b"\xff\xd8\xff") {
        Some("jpg")
    } else if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        Some("gif")
    } else if bytes.len() >= 12 && bytes.starts_with(b"RIFF") && &bytes[8..12] == b"WEBP" {
        Some("webp")
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_image_is_known_by_its_signature() {
        for (bytes, extension) in [
            (&b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR"[..], "png"),
            (&b"\xff\xd8\xff\xe0\0\x10JFIF"[..], "jpg"),
            (&b"GIF87a\x01\0\x01\0"[..], "gif"),
            (&b"GIF89a\x01\0\x01\0"[..], "gif"),
            (&b"RIFF\x24\0\0\0WEBPVP8 "[..], "webp"),
        ] {
            assert_eq!(image_extension(bytes), Some(extension), "{bytes:?}");
        }
    }

    #[test]
    fn anything_else_is_not_an_avatar_image() {
        for bytes in [
            &b"<svg xmlns=\"http://www.w3.org/2000/svg\"><circle r=\"1\"/></svg>"[..],
            &b"<?xml version=\"1.0\"?><svg xmlns=\"http://www.w3.org/2000/svg\"/>"[..],
            &b"\xef\xbb\xbf<svg/>"[..],
            &b"<!DOCTYPE html><html><body>x</body></html>"[..],
            &b"<html><body>x</body></html>"[..],
            &b"BM\x36\0\0\0\0\0\0\0"[..],
            &b"RIFF\x24\0\0\0WAVEfmt "[..],
            &b"RIFF\x24\0\0\0WEB"[..],
            &b"\x89PNG\r\n"[..],
            &b"%PDF-1.7"[..],
            &b""[..],
        ] {
            assert_eq!(image_extension(bytes), None, "{bytes:?}");
        }
    }
}
