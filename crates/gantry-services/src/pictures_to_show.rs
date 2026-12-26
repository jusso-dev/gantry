//! The pictures in a file, for somebody who has to decide about it. Text can be in a picture, and a
//! picture can be what should not leave.
//!
//! Each is opened here and drawn again from its pixels, so what a browser gets is never the file that
//! somebody sent.

use std::collections::HashSet;
use std::io::{Cursor, Read};
use std::time::{Duration, Instant};

use gantry_identify::open_zip_validated;
use image::codecs::gif::GifDecoder;
use image::codecs::jpeg::JpegEncoder;
use image::codecs::png::PngDecoder;
use image::codecs::webp::WebPDecoder;
use image::{AnimationDecoder, DynamicImage, ImageDecoder, ImageFormat, ImageReader};
use sha2::{Digest, Sha256};

use crate::cdr::{extract_mime_parts, PictureFormat};
use crate::data_uri::data_uris;
use crate::drawings::read_drawing;
use crate::embedded::rtf_objects;
use crate::ole2_text::read_ole2;
use crate::outlook::{self, Content, Message};
use crate::pdf_strips::strips;
use crate::pdf_text::pdf_shown_text;
use crate::picture_text::{
    decode_limits, joined_strips, pdf_picture, picture_format, stored_pictures, tiff_pages,
    MIN_HEIGHT, MIN_WIDTH,
};

/// The longer side of a picture that is shown. A page of A4 can be read at that size.
const LONGEST_SIDE: u32 = 1_600;
/// Bytes of all pictures that are shown.
const MOST_BYTES: usize = 12 << 20;
/// An uncompressed picture without loss above this is stored as a photo.
const LARGE: usize = 200_000;
const MOST_UNPACKED: usize = 256 << 20;
const MOST_FRAMES: usize = 4;
const MOST_PIXELS: u64 = 60_000_000;
const MOST_NESTED: usize = 4;
const TIME: Duration = Duration::from_secs(20);

/// A picture that was drawn again, as a PNG or JPEG file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PictureToShow {
    /// Where it was: the name of the file, and of the part of it.
    pub place: String,
    pub kind: &'static str,
    pub file: Vec<u8>,
}

/// Collects pictures from one file after another.
#[derive(Debug)]
pub struct PicturesToShow {
    pub pictures: Vec<PictureToShow>,
    /// Places with a picture that is not shown, because it cannot be opened, or there are too many.
    pub missing: Vec<String>,
    most: usize,
    known: HashSet<[u8; 32]>,
    bytes: usize,
    unpacked: usize,
    until: Instant,
}

impl PicturesToShow {
    pub fn new(most: usize) -> Self {
        Self {
            pictures: Vec::new(),
            missing: Vec::new(),
            most,
            known: HashSet::new(),
            bytes: 0,
            unpacked: 0,
            until: Instant::now() + TIME,
        }
    }

    /// Add what is in this file, which is called `place`. Files in archives are not looked for.
    pub fn add_from(&mut self, file: &[u8], place: &str) {
        self.look_in(file, place, 0);
    }

    fn miss(&mut self, place: &str) {
        if !self.missing.iter().any(|known| known == place) {
            self.missing.push(place.to_string());
        }
    }

    fn add(&mut self, picture: &DynamicImage, place: &str) {
        let (width, height) = (picture.width(), picture.height());
        if width.max(height) < MIN_WIDTH || width.min(height) < MIN_HEIGHT {
            return;
        }
        let is_full = self.pictures.len() >= self.most || self.bytes >= MOST_BYTES;
        if is_full || Instant::now() > self.until {
            return self.miss(place);
        }
        let Some((kind, file)) = drawn_again(picture) else {
            return self.miss(place);
        };
        // A letterhead is on every page.
        if self.known.insert(Sha256::digest(&file).into()) {
            self.bytes += file.len();
            self.pictures.push(PictureToShow {
                place: place.to_string(),
                kind,
                file,
            });
        }
    }

    /// Whether this was a picture.
    fn add_file(&mut self, file: &[u8], place: &str) -> bool {
        let Some(format) = picture_format(file, place) else {
            let Some(drawing) = read_drawing(file) else {
                return false;
            };
            // The lines of the drawing itself are not drawn.
            self.miss(place);
            for picture in &drawing.pictures {
                self.add_file(picture, place);
            }
            return true;
        };
        if self.pictures.len() >= self.most || Instant::now() > self.until {
            self.miss(place);
            return true;
        }
        let (pictures, is_complete) = opened(file, format);
        for picture in &pictures {
            self.add(picture, place);
        }
        if !is_complete {
            self.miss(place);
        }
        true
    }

    fn look_in(&mut self, file: &[u8], place: &str, nested: usize) {
        self.unpacked = self.unpacked.saturating_add(file.len());
        if self.unpacked > MOST_UNPACKED || nested > MOST_NESTED {
            return self.miss(place);
        }
        if self.add_file(file, place) {
            return;
        }
        let within =
            |inner: &str| format!("{place}, {}", inner.rsplit('/').next().unwrap_or(inner));
        if file.starts_with(b"%PDF-") {
            self.look_in_pdf(file, place);
        } else if file.starts_with(b"PK\x03\x04") {
            self.look_in_document(file, &within, place);
        } else if let Some(message) = self.message(file) {
            self.look_in_message(&message, place, nested);
        } else if let Some(Ok(streams)) = read_ole2(file, MOST_UNPACKED) {
            for stream in streams {
                self.add_file(&stream.bytes, &within(&stream.path));
            }
        } else if let Some(Ok(files)) = rtf_objects(file) {
            for inner in files {
                self.look_in(&inner.bytes, &within(&inner.name), nested + 1);
            }
        } else if crate::cdr::looks_like_eml(file) {
            for part in extract_mime_parts(file).unwrap_or_default() {
                self.look_in(&part.bytes, &within(&part.name), nested + 1);
            }
        } else if !file.contains(&0) {
            let text = String::from_utf8_lossy(file);
            for inner in data_uris(&text, MOST_UNPACKED).unwrap_or_default() {
                self.add_file(&inner, place);
            }
        }
    }

    fn message(&self, file: &[u8]) -> Option<Message> {
        let is_message = outlook::is_message(file);
        is_message.then(|| outlook::read(file, MOST_UNPACKED).ok())?
    }

    fn look_in_message(&mut self, message: &Message, place: &str, nested: usize) {
        for attachment in &message.attachments {
            let place = format!("{place}, {}", attachment.name);
            match &attachment.content {
                Content::File(file) => self.look_in(file, &place, nested + 1),
                Content::Message(message) if nested < MOST_NESTED => {
                    self.look_in_message(message, &place, nested + 1);
                }
                _ => {}
            }
        }
    }

    fn look_in_pdf(&mut self, file: &[u8], place: &str) {
        let Some(doc) = lopdf::Document::load_mem(file).ok() else {
            return self.miss(place);
        };
        let inline = pdf_shown_text(&doc, MOST_UNPACKED).inline_pictures;
        let mut joined = HashSet::new();
        for page in strips(&doc) {
            if let Some(picture) = joined_strips(&doc, &page) {
                self.add(&DynamicImage::ImageLuma8(picture), place);
                joined.extend(page);
            }
        }
        let stored = stored_pictures(&doc).filter(|(id, _)| !joined.contains(id));
        let stored: Vec<_> = stored.map(|(_, stream)| stream).collect();
        for stream in stored.into_iter().chain(&inline.pictures) {
            if self.pictures.len() >= self.most || Instant::now() > self.until {
                return self.miss(place);
            }
            match pdf_picture(&doc, stream, false) {
                Ok(Some((picture, missing))) => {
                    self.add(&DynamicImage::ImageLuma8(picture), place);
                    if missing.is_some() {
                        self.miss(place);
                    }
                }
                Ok(None) => {}
                Err(_) => self.miss(place),
            }
        }
        if inline.unread {
            self.miss(place);
        }
    }

    fn look_in_document(&mut self, file: &[u8], within: &dyn Fn(&str) -> String, place: &str) {
        let Ok(mut zip) = open_zip_validated(file) else {
            return self.miss(place);
        };
        let names = zip.file_names().filter_map(Result::ok);
        let is_picture = |name: &&str| name.contains("/media/") || name.starts_with("Pictures/");
        let mut names: Vec<String> = names
            .map(|name| name.to_string())
            .filter(|name| is_picture(&name.as_str()) && !name.ends_with('/'))
            .collect();
        names.sort_by_key(|name| (name.len(), name.clone()));
        for name in names {
            let left = MOST_UNPACKED.saturating_sub(self.unpacked) as u64;
            let mut content = Vec::new();
            let read = zip.by_name(&name).ok().filter(|entry| entry.size() <= left);
            let read = read.and_then(|entry| entry.take(left).read_to_end(&mut content).ok());
            self.unpacked += content.len();
            if read.is_none() || !self.add_file(&content, &within(&name)) {
                self.miss(&within(&name));
            }
        }
    }
}

/// The picture as a new file, small enough to look at.
fn drawn_again(picture: &DynamicImage) -> Option<(&'static str, Vec<u8>)> {
    let is_large = picture.width().max(picture.height()) > LONGEST_SIDE;
    let picture = match is_large {
        true => &picture.thumbnail(LONGEST_SIDE, LONGEST_SIDE),
        false => picture,
    };
    let picture = match (picture.color().has_alpha(), picture.color().has_color()) {
        (true, _) => DynamicImage::ImageRgba8(picture.to_rgba8()),
        (false, true) => DynamicImage::ImageRgb8(picture.to_rgb8()),
        (false, false) => DynamicImage::ImageLuma8(picture.to_luma8()),
    };
    let mut png = Cursor::new(Vec::new());
    picture.write_to(&mut png, ImageFormat::Png).ok()?;
    let png = png.into_inner();
    if png.len() <= LARGE || picture.color().has_alpha() {
        return Some(("image/png", png));
    }
    let mut jpeg = Vec::new();
    let encoder = JpegEncoder::new_with_quality(&mut jpeg, 82);
    picture.write_with_encoder(encoder).ok()?;
    Some(("image/jpeg", jpeg))
}

/// What can be seen in a picture file: its pages, or the first pictures of an animation. And whether
/// that is all.
fn opened(file: &[u8], format: PictureFormat) -> (Vec<DynamicImage>, bool) {
    if format == PictureFormat::Tiff {
        let (starts, mut is_complete) = tiff_pages(file);
        let (mut file, mut pages) = (file.to_vec(), Vec::new());
        for start in starts {
            file[4..8].copy_from_slice(&start);
            let page = still(&file, format);
            is_complete &= page.is_some();
            pages.extend(page);
        }
        return (pages, is_complete);
    }
    // This also checks the size, which the decoders of animations do not.
    let Some(first) = still(file, format) else {
        return (Vec::new(), false);
    };
    let cursor = Cursor::new(file);
    let animation = match format {
        PictureFormat::Gif => GifDecoder::new(cursor).ok().map(frames),
        PictureFormat::Png => PngDecoder::with_limits(cursor, decode_limits())
            .ok()
            .filter(|png| png.is_apng().unwrap_or(false))
            .and_then(|png| png.apng().ok().map(frames)),
        PictureFormat::WebP => WebPDecoder::new(cursor)
            .ok()
            .filter(WebPDecoder::has_animation)
            .map(frames),
        _ => return (vec![first], true),
    };
    match animation {
        Some((pictures, is_complete)) if !pictures.is_empty() => (pictures, is_complete),
        Some(_) => (vec![first], false),
        None => (vec![first], true),
    }
}

fn still(file: &[u8], format: PictureFormat) -> Option<DynamicImage> {
    let mut reader = ImageReader::with_format(Cursor::new(file), format.image_crate_format());
    reader.limits(decode_limits());
    let (width, height) = reader.into_decoder().ok()?.dimensions();
    if u64::from(width) * u64::from(height) > MOST_PIXELS {
        return None;
    }
    let mut reader = ImageReader::with_format(Cursor::new(file), format.image_crate_format());
    reader.limits(decode_limits());
    reader.decode().ok()
}

fn frames<'a>(animation: impl AnimationDecoder<'a>) -> (Vec<DynamicImage>, bool) {
    let mut pictures = Vec::new();
    for frame in animation.into_frames() {
        match frame {
            Ok(frame) if pictures.len() < MOST_FRAMES => {
                pictures.push(DynamicImage::ImageRgba8(frame.into_buffer()));
            }
            _ => return (pictures, false),
        }
    }
    (pictures, true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use image::{Rgba, RgbaImage};

    fn picture(width: u32, height: u32, format: ImageFormat, shade: u8) -> Vec<u8> {
        let pixels = RgbaImage::from_pixel(width, height, Rgba([shade, 20, 30, 255]));
        let mut out = Cursor::new(Vec::new());
        let pixels = DynamicImage::ImageRgba8(pixels);
        let pixels = match format {
            ImageFormat::Jpeg => pixels.to_rgb8().into(),
            _ => pixels,
        };
        pixels.write_to(&mut out, format).unwrap();
        out.into_inner()
    }

    fn zip(files: &[(&str, &[u8])]) -> Vec<u8> {
        use std::io::Write;
        let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
        for (name, content) in files {
            let options = zip::write::SimpleFileOptions::default();
            zip.start_file(*name, options).unwrap();
            zip.write_all(content).unwrap();
        }
        zip.finish().unwrap().into_inner()
    }

    fn shown(file: &[u8], name: &str) -> PicturesToShow {
        let mut all = PicturesToShow::new(3);
        all.add_from(file, name);
        all
    }

    #[test]
    fn a_picture_is_drawn_again_and_nothing_else_of_its_file_is_kept() {
        let mut file = picture(300, 200, ImageFormat::Png, 9);
        file.extend(b"<script>alert(1)</script>");
        let all = shown(&file, "map.png");
        assert_eq!((all.pictures.len(), all.missing.len()), (1, 0));
        let new = &all.pictures[0];
        assert_eq!((new.place.as_str(), new.kind), ("map.png", "image/png"));
        assert!(!new.file.windows(7).any(|w| w == b"<script"));
        let again = image::load_from_memory(&new.file).unwrap();
        assert_eq!((again.width(), again.height()), (300, 200));
    }

    #[test]
    fn a_large_picture_becomes_smaller() {
        let all = shown(&picture(4_000, 1_000, ImageFormat::Jpeg, 9), "wide.jpg");
        let new = image::load_from_memory(&all.pictures[0].file).unwrap();
        assert_eq!((new.width(), new.height()), (1_600, 400));
    }

    #[test]
    fn pictures_in_documents_and_mail_are_found() {
        let (one, two) = (
            picture(90, 90, ImageFormat::Png, 1),
            picture(90, 90, ImageFormat::Jpeg, 200),
        );
        let document = zip(&[
            ("word/document.xml", b"<w:document/>"),
            ("word/media/image2.jpeg", &two),
            ("word/media/image1.png", &one),
            // The same one again, and one that cannot be shown.
            ("word/media/image3.png", &one),
            ("word/media/image4.svg", b"<svg/>"),
        ]);
        let all = shown(&document, "plan.docx");
        let places: Vec<&str> = all.pictures.iter().map(|p| p.place.as_str()).collect();
        assert_eq!(places, ["plan.docx, image1.png", "plan.docx, image2.jpeg"]);
        assert_eq!(all.missing, ["plan.docx, image4.svg"]);

        use base64::Engine as _;
        let encoded = base64::engine::general_purpose::STANDARD.encode(&one);
        let mail = format!("From: a@agency.example\r\nTo: b@agency.example\r\nSubject: Map\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"x\"\r\n\r\n--x\r\nContent-Type: text/plain\r\n\r\nHere it is\r\n--x\r\nContent-Type: image/png; name=\"map.png\"\r\nContent-Disposition: attachment; filename=\"map.png\"\r\nContent-Transfer-Encoding: base64\r\n\r\n{encoded}\r\n--x--\r\n");
        let all = shown(mail.as_bytes(), "mail.eml");
        assert_eq!(all.pictures[0].place, "mail.eml, map.png");
    }

    #[test]
    fn what_is_too_much_or_broken_is_said() {
        let pictures: Vec<Vec<u8>> = (0..5)
            .map(|n| picture(60, 60, ImageFormat::Png, n * 40))
            .collect();
        let names: Vec<String> = (0..5).map(|n| format!("ppt/media/image{n}.png")).collect();
        let files: Vec<(&str, &[u8])> = names
            .iter()
            .zip(&pictures)
            .map(|(name, file)| (name.as_str(), file.as_slice()))
            .collect();
        let all = shown(&zip(&files), "talk.pptx");
        assert_eq!((all.pictures.len(), all.missing.len()), (3, 2));

        let whole = picture(60, 60, ImageFormat::Png, 9);
        let all = shown(&whole[..whole.len() / 2], "half.png");
        assert_eq!((all.pictures.len(), all.missing.len()), (0, 1));
        // A letter is not a picture.
        let all = shown(b"Dear all", "letter.txt");
        assert_eq!((all.pictures.len(), all.missing.len()), (0, 0));
    }
}
