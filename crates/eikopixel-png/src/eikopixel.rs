//! `eikopixel` projection for the Eikogram PNG model: the decoded RGBA-8
//! surface and the libpng-faithful RGBA-8 encoder.

use crate::{encode_rgba8, surface as png_surface, Png};
use eikopixel::{FromSurface, LossReport, Surface, ToSurface};

impl ToSurface for Png {
    fn to_surface(&self) -> Result<Surface, LossReport> {
        let decoded = png_surface::surface(self)
            .map_err(|error| LossReport::single(format!("PNG pixel decode failed: {error}")))?;
        Surface::from_rgba8(decoded.width, decoded.height, decoded.rgba)
    }
}

impl FromSurface for Png {
    fn from_surface(surface: &Surface) -> Result<Self, LossReport> {
        let pixels = surface.rgba8_pixels()?;
        let bytes = encode_rgba8(surface.width, surface.height, pixels)
            .map_err(|error| LossReport::single(format!("PNG encode failed: {error}")))?;
        Png::decode(&bytes).map_err(|error| {
            LossReport::single(format!("PNG encode produced an invalid stream: {error}"))
        })
    }
}
