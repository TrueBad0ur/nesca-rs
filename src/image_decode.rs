//! Bounded image decoding for untrusted remote previews and camera frames.

use image::{DynamicImage, ImageFormat, ImageReader, Limits};
use std::io::Cursor;

pub const MAX_IMAGE_WIDTH: u32 = 4096;
pub const MAX_IMAGE_HEIGHT: u32 = 4096;
pub const MAX_IMAGE_ALLOC: u64 = 64 * 1024 * 1024;

fn limits() -> Limits {
    let mut limits = Limits::default();
    limits.max_image_width = Some(MAX_IMAGE_WIDTH);
    limits.max_image_height = Some(MAX_IMAGE_HEIGHT);
    limits.max_alloc = Some(MAX_IMAGE_ALLOC);
    limits
}

/// Decodes a JPEG/PNG image after enforcing dimension and allocation limits.
/// `format` is `None` when the format should be guessed from the bytes.
pub fn decode_image_limited(data: &[u8], format: Option<ImageFormat>) -> Result<DynamicImage, String> {
    let cursor = Cursor::new(data);
    let mut reader = match format {
        Some(format) => ImageReader::with_format(cursor, format),
        None => ImageReader::new(cursor)
            .with_guessed_format()
            .map_err(|e| format!("cannot guess image format: {e}"))?,
    };
    reader.limits(limits());
    reader.decode().map_err(|e| format!("image decode failed: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use image::RgbaImage;

    fn encode_png(width: u32, height: u32) -> Vec<u8> {
        let img = DynamicImage::ImageRgba8(RgbaImage::from_pixel(
            width,
            height,
            image::Rgba([1, 2, 3, 4]),
        ));
        let mut cursor = Cursor::new(Vec::new());
        img.write_to(&mut cursor, ImageFormat::Png).unwrap();
        cursor.into_inner()
    }

    #[test]
    fn accepts_small_image_and_rejects_oversized_dimensions() {
        let small = encode_png(8, 8);
        let decoded = decode_image_limited(&small, Some(ImageFormat::Png)).unwrap();
        assert_eq!(decoded.width(), 8);
        assert_eq!(decoded.height(), 8);

        let wide = encode_png(MAX_IMAGE_WIDTH + 1, 1);
        assert!(decode_image_limited(&wide, Some(ImageFormat::Png)).is_err());
    }
}
