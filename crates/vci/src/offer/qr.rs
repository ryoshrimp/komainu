use qrcode::render::svg;
use qrcode::{EcLevel, QrCode};

use super::OfferUri;

/// Why [`qr_svg`] failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum QrError {
    /// The URI does not fit in a QR code of the largest version (40) with error correction M.
    /// Use a by reference URI.
    #[error("the URI does not fit in a QR code")]
    TooLong,
}

/// Draws `uri` as a QR code in SVG: error correction M, modules of 4 px, a quiet zone of 4
/// modules, black on white. The string starts with `<svg` (no XML declaration), so it can go into
/// HTML as it is.
///
/// # Errors
///
/// [`QrError::TooLong`] when the URI does not fit. The other errors of the `qrcode` crate cannot
/// happen with an automatic version and byte mode; if one did, it is reported as `TooLong` too.
pub fn qr_svg(uri: &OfferUri) -> Result<String, QrError> {
    let code = QrCode::with_error_correction_level(uri.as_str(), EcLevel::M)
        .map_err(|_| QrError::TooLong)?;
    let image = code
        .render::<svg::Color>()
        .module_dimensions(4, 4)
        .quiet_zone(true)
        .dark_color(svg::Color("#000000"))
        .light_color(svg::Color("#ffffff"))
        .build();
    // The renderer starts with an XML declaration.
    let start = image.find("<svg").ok_or(QrError::TooLong)?;
    Ok(image[start..].to_owned())
}
