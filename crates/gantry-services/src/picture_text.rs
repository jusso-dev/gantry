//! Reads the text in pictures and scanned pages, so that a marking or a card number in a scan is
//! checked like any other.
//!
//! It is off until [`enable`] is given the folder that holds the two models. It reads English
//! letters, and it makes mistakes: a clean result means that nothing was seen, not that nothing is
//! there. What could not be read at all is reported in [`PictureText::unread`].

use std::cell::Cell;
use std::collections::{HashMap, VecDeque};
use std::io::Cursor;
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use anyhow::{anyhow, Context, Result};
use image::{DynamicImage, GrayImage, ImageReader, Limits, Luma};
use lopdf::{Dictionary, Document, Object};
use ocrs::{ImageSource, OcrEngine, OcrEngineParams};
use regex::Regex;
use sha2::{Digest, Sha256};

use crate::cdr::{detect_picture_format, PictureFormat};

pub const DETECTION_MODEL: &str = "text-detection.onnx";
pub const RECOGNITION_MODEL: &str = "text-recognition.onnx";

/// Longest side of a picture when it is read. An A4 page at 300 dots per inch is 3508 high.
const MAX_SIDE: u32 = 3508;
/// Smaller than this, letters are enlarged first, because the models miss them otherwise.
const MIN_SIDE: u32 = 1400;
const MAX_PIXELS: u64 = 120_000_000;
const MAX_DECODE_BYTES: u64 = 512 * 1024 * 1024;
/// Too small to hold a word that anyone could read.
const MIN_WIDTH: u32 = 24;
const MIN_HEIGHT: u32 = 8;
const MAX_TIFF_PAGES: usize = 200;
/// Results kept, because the marking and DLP checks each read the same file.
const KEEP_RESULTS: usize = 256;

/// The words found in one or more pictures.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PictureText {
    pub text: String,
    /// Why some of it could not be read.
    pub unread: Option<String>,
}

impl PictureText {
    fn unread(reason: impl Into<String>) -> Self {
        Self {
            text: String::new(),
            unread: Some(reason.into()),
        }
    }

    fn add(&mut self, other: Self) {
        self.text.push_str(&other.text);
        self.text.push('\n');
        if self.unread.is_none() {
            self.unread = other.unread;
        }
    }
}

struct Reader {
    engine: OcrEngine,
    time_per_file: Duration,
    recent: Mutex<Recent>,
}

#[derive(Default)]
struct Recent {
    results: HashMap<[u8; 32], Arc<PictureText>>,
    order: VecDeque<[u8; 32]>,
}

static READER: OnceLock<Reader> = OnceLock::new();

/// Load the models in `folder` and read pictures from now on, for at most `time_per_file` each file.
pub fn enable(folder: &Path, time_per_file: Duration) -> Result<()> {
    let load = |name: &str| {
        let path = folder.join(name);
        rten::Model::load_file(&path)
            .map_err(|e| anyhow!("{e}"))
            .with_context(|| format!("could not load {}", path.display()))
    };
    let engine = OcrEngine::new(OcrEngineParams {
        detection_model: Some(load(DETECTION_MODEL)?),
        recognition_model: Some(load(RECOGNITION_MODEL)?),
        ..OcrEngineParams::default()
    })
    .map_err(|e| anyhow!("could not start text recognition: {e}"))?;
    let _ = READER.set(Reader {
        engine,
        time_per_file,
        recent: Mutex::default(),
    });
    Ok(())
}

pub fn is_enabled() -> bool {
    READER.get().is_some()
}

thread_local! {
    static DEADLINE: Cell<Option<Instant>> = const { Cell::new(None) };
}

/// Shares one time limit between all the pictures in a file, for as long as it is held.
pub struct FileTimer {
    is_outermost: bool,
}

impl FileTimer {
    #[must_use]
    pub fn start() -> Self {
        Self::at_most(Duration::MAX)
    }

    /// For a caller that has somebody waiting, who will give up after a while.
    #[must_use]
    pub fn at_most(limit: Duration) -> Self {
        let is_outermost = DEADLINE.get().is_none();
        if let (true, Some(reader)) = (is_outermost, READER.get()) {
            DEADLINE.set(Some(Instant::now() + reader.time_per_file.min(limit)));
        }
        Self { is_outermost }
    }
}

impl Drop for FileTimer {
    fn drop(&mut self) {
        if self.is_outermost {
            DEADLINE.set(None);
        }
    }
}

fn out_of_time() -> bool {
    DEADLINE.get().is_some_and(|at| Instant::now() >= at)
}

const OUT_OF_TIME: &str = "it has more pictures than could be read in the time allowed";

/// Read a picture file. Returns `None` if this is off, or if `bytes` is not a kind of picture that
/// can be read.
pub fn read_picture(bytes: &[u8]) -> Option<PictureText> {
    let reader = READER.get()?;
    let (format, _) = detect_picture_format(bytes, "")?;
    let _timer = FileTimer::start();
    Some(reader.cached(bytes, || {
        if matches!(format, PictureFormat::Tiff) {
            return reader.read_tiff(bytes);
        }
        match decode(bytes, format) {
            Ok(picture) => reader.read(&picture),
            Err(reason) => PictureText::unread(reason),
        }
    }))
}

/// Read every picture in a PDF, which is all there is in a scanned one. Returns `None` if this is
/// off or there are no pictures.
pub fn read_pdf_pictures(doc: &Document) -> Option<PictureText> {
    let reader = READER.get()?;
    let _timer = FileTimer::start();
    let mut all: Option<PictureText> = None;
    for object in doc.objects.values() {
        let Object::Stream(stream) = object else {
            continue;
        };
        let is_picture = stream
            .dict
            .get(b"Subtype")
            .and_then(Object::as_name)
            .is_ok_and(|name| name == b"Image");
        if !is_picture {
            continue;
        }
        let found = reader.cached(&stream_key(stream), || match pdf_picture(doc, stream) {
            Ok(Some(picture)) => reader.read(&picture),
            Ok(None) => PictureText::default(),
            Err(reason) => PictureText::unread(reason),
        });
        all.get_or_insert_with(PictureText::default).add(found);
    }
    all
}

/// The same bytes can be a different picture under a different description.
fn stream_key(stream: &lopdf::Stream) -> Vec<u8> {
    let mut key = format!("{:?}", stream.dict).into_bytes();
    key.extend_from_slice(&stream.content);
    key
}

impl Reader {
    fn cached(&self, key: &[u8], read: impl FnOnce() -> PictureText) -> PictureText {
        let key: [u8; 32] = Sha256::digest(key).into();
        let recent = || self.recent.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(found) = recent().results.get(&key).cloned() {
            return (*found).clone();
        }
        if out_of_time() {
            return PictureText::unread(OUT_OF_TIME);
        }
        let found = read();
        // A picture that ran out of time may be read in full when it is not behind others.
        if found.unread.as_deref() != Some(OUT_OF_TIME) {
            let mut recent = recent();
            if recent
                .results
                .insert(key, Arc::new(found.clone()))
                .is_none()
            {
                recent.order.push_back(key);
            }
            if recent.order.len() > KEEP_RESULTS {
                if let Some(oldest) = recent.order.pop_front() {
                    recent.results.remove(&oldest);
                }
            }
        }
        found
    }

    fn read_tiff(&self, bytes: &[u8]) -> PictureText {
        let mut all = PictureText::default();
        let (pages, complete) = tiff_pages(bytes);
        if !complete {
            all.unread = Some("its pages could not all be found".to_string());
        }
        for page in pages {
            if out_of_time() {
                all.add(PictureText::unread(OUT_OF_TIME));
                break;
            }
            all.add(match decode(&page, PictureFormat::Tiff) {
                Ok(picture) => self.read(&picture),
                Err(reason) => PictureText::unread(reason),
            });
        }
        all
    }

    /// Read a picture, turning it if it does not make sense the way up it is.
    fn read(&self, picture: &GrayImage) -> PictureText {
        let (width, height) = picture.dimensions();
        if width.max(height) < MIN_WIDTH || width.min(height) < MIN_HEIGHT {
            return PictureText::default();
        }
        let picture = resized(picture);
        let mut all = PictureText::default();
        for quarter_turns in [0, 1, 3, 2] {
            if out_of_time() {
                all.unread = Some(OUT_OF_TIME.to_string());
                break;
            }
            let turned = match quarter_turns {
                0 => None,
                1 => Some(image::imageops::rotate90(&*picture)),
                2 => Some(image::imageops::rotate180(&*picture)),
                _ => Some(image::imageops::rotate270(&*picture)),
            };
            match self.read_upright(turned.as_ref().unwrap_or(&picture)) {
                // There is nothing that looks like writing, whichever way up it is.
                Ok(None) => break,
                Ok(Some(text)) => {
                    let is_english = reads_as_english(&text);
                    all.text.push_str(&with_likely_markings(text));
                    all.text.push('\n');
                    if is_english {
                        break;
                    }
                }
                Err(reason) => {
                    all.unread = Some(reason);
                    break;
                }
            }
        }
        all
    }

    fn read_upright(&self, picture: &GrayImage) -> Result<Option<String>, String> {
        let failed = |e: &dyn std::fmt::Display| format!("text recognition failed: {e}");
        let source = ImageSource::from_bytes(picture.as_raw(), picture.dimensions())
            .map_err(|e| failed(&e))?;
        let input = self.engine.prepare_input(source).map_err(|e| failed(&e))?;
        let words = self.engine.detect_words(&input).map_err(|e| failed(&e))?;
        if words.is_empty() {
            return Ok(None);
        }
        let lines = self.engine.find_text_lines(&input, &words);
        let lines = self
            .engine
            .recognize_text(&input, &lines)
            .map_err(|e| failed(&e))?;
        let text: Vec<String> = lines
            .into_iter()
            .flatten()
            .map(|line| line.to_string())
            .collect();
        Ok(Some(text.join("\n")))
    }
}

fn resized(picture: &GrayImage) -> std::borrow::Cow<'_, GrayImage> {
    let (width, height) = picture.dimensions();
    let longest = width.max(height);
    let target = longest.clamp(MIN_SIDE, MAX_SIDE).min(longest * 3);
    if target == longest {
        return std::borrow::Cow::Borrowed(picture);
    }
    let scaled = |side: u32| {
        let side = u64::from(side) * u64::from(target) / u64::from(longest);
        u32::try_from(side).unwrap_or(MAX_SIDE).max(1)
    };
    std::borrow::Cow::Owned(image::imageops::resize(
        picture,
        scaled(width),
        scaled(height),
        image::imageops::FilterType::Triangle,
    ))
}

/// Text read sideways or upside down is a jumble in which common words do not turn up. Words of two
/// letters do, by chance.
fn reads_as_english(text: &str) -> bool {
    const COMMON: &[&str] = &[
        "the", "and", "for", "that", "this", "with", "you", "are", "from", "was", "not", "will",
        "have", "has", "which", "but", "all", "any", "can", "our", "your", "been", "their", "may",
        "must", "page",
    ];
    let mut seen: Vec<&str> = Vec::new();
    for word in text.split(|c: char| !c.is_ascii_alphabetic()) {
        if let Some(common) = COMMON.iter().find(|c| c.eq_ignore_ascii_case(word)) {
            if !seen.contains(common) {
                seen.push(common);
            }
        }
    }
    seen.len() >= 3
}

/// The models often drop spaces and misread punctuation, which separate the parts of a marking.
/// This adds each marking on a line of its own, as it was probably written.
fn with_likely_markings(mut text: String) -> String {
    static MARKINGS: OnceLock<[(Regex, &str); 5]> = OnceLock::new();
    let markings = MARKINGS.get_or_init(|| {
        [
            (r"\bTLP[\s.:;,]{0,3}(AMBER)\W{0,2}STRICT\b", "TLP:AMBER+STRICT"),
            (r"\bTLP[\s.:;,]{0,3}(RED|AMBER|GREEN|CLEAR)\b", "TLP:$1"),
            (r"\bTOP\W{0,2}SECRET", "TOP SECRET"),
            (
                r"\bOFFICIAL\W{0,3}(?:SENSITIVE|Sensitive)",
                "OFFICIAL: Sensitive",
            ),
            // The slashes in `SECRET//REL TO` are often read as a letter.
            (
                r"(SECRET|PROTECTED|OFFICIAL|SENSITIVE|Sensitive)[I|l/\\]{1,3}\s?(REL|CABINET|NATIONAL|AUSTEO|AGAO|LEGAL|PERSONAL)",
                "$1 $2 TO",
            ),
        ]
        .map(|(pattern, written)| (Regex::new(pattern).expect("marking regex"), written))
    });
    let mut likely = String::new();
    for (pattern, written) in markings {
        for found in pattern.captures_iter(&text) {
            likely.push('\n');
            found.expand(written, &mut likely);
        }
    }
    text.push_str(&likely);
    text
}

/// Decode a picture to shades of grey, with anything see-through placed on a contrasting colour.
fn decode(bytes: &[u8], format: PictureFormat) -> Result<GrayImage, String> {
    let mut reader = ImageReader::with_format(Cursor::new(bytes), format.image_crate_format());
    let mut limits = Limits::default();
    limits.max_alloc = Some(MAX_DECODE_BYTES);
    reader.limits(limits);
    let picture = reader
        .decode()
        .map_err(|e| format!("a picture could not be opened: {e}"))?;
    if u64::from(picture.width()) * u64::from(picture.height()) > MAX_PIXELS {
        return Err("a picture is too large to read".to_string());
    }
    Ok(to_grey(picture))
}

fn to_grey(picture: DynamicImage) -> GrayImage {
    if !picture.color().has_alpha() {
        return picture.into_luma8();
    }
    let picture = picture.into_luma_alpha8();
    let (mut total, mut weight) = (0u64, 0u64);
    for pixel in picture.pixels() {
        total += u64::from(pixel.0[0]) * u64::from(pixel.0[1]);
        weight += u64::from(pixel.0[1]);
    }
    let is_mostly_light = weight > 0 && total / weight > 170;
    let behind = if is_mostly_light { 0u32 } else { 255 };
    GrayImage::from_fn(picture.width(), picture.height(), |x, y| {
        let [shade, alpha] = picture.get_pixel(x, y).0.map(u32::from);
        Luma([((shade * alpha + behind * (255 - alpha)) / 255) as u8])
    })
}

/// Split a TIFF into files that each start at one of its pages, because the decoder only reads the
/// first. Also returns whether the last page was reached.
fn tiff_pages(bytes: &[u8]) -> (Vec<Vec<u8>>, bool) {
    let big_endian = bytes.starts_with(b"MM");
    let u16_at = |at: usize| {
        let raw = bytes.get(at..at + 2)?.try_into().ok()?;
        Some(if big_endian {
            u16::from_be_bytes(raw)
        } else {
            u16::from_le_bytes(raw)
        })
    };
    let u32_at = |at: usize| {
        let raw = bytes.get(at..at + 4)?.try_into().ok()?;
        Some(if big_endian {
            u32::from_be_bytes(raw)
        } else {
            u32::from_le_bytes(raw)
        })
    };
    let mut starts: Vec<u32> = Vec::new();
    let mut next = u32_at(4);
    while let Some(start) = next.filter(|start| *start != 0) {
        if starts.len() >= MAX_TIFF_PAGES || starts.contains(&start) {
            next = None;
            break;
        }
        starts.push(start);
        let at = start as usize;
        next = u16_at(at).and_then(|entries| u32_at(at + 2 + usize::from(entries) * 12));
    }
    let pages = starts
        .into_iter()
        .map(|start| {
            let mut page = bytes.to_vec();
            page[4..8].copy_from_slice(&if big_endian {
                start.to_be_bytes()
            } else {
                start.to_le_bytes()
            });
            page
        })
        .collect();
    (pages, next == Some(0))
}

/// Decode a picture in a PDF. Returns `None` if it is too small to hold any writing.
fn pdf_picture(doc: &Document, stream: &lopdf::Stream) -> Result<Option<GrayImage>, String> {
    let dict = &stream.dict;
    let number = |dict: &Dictionary, long: &[u8], short: &[u8]| {
        pdf_value(doc, dict, long)
            .or_else(|| pdf_value(doc, dict, short))
            .and_then(|value| value.as_i64().ok())
    };
    let side = |long, short| {
        number(dict, long, short)
            .and_then(|n| u32::try_from(n).ok())
            .ok_or("a picture in the PDF does not give its size")
    };
    let (width, height) = (side(b"Width", b"W")?, side(b"Height", b"H")?);
    if width.max(height) < MIN_WIDTH || width.min(height) < MIN_HEIGHT {
        return Ok(None);
    }
    if u64::from(width) * u64::from(height) > MAX_PIXELS {
        return Err("a picture in the PDF is too large to read".to_string());
    }

    let mut filters: Vec<Vec<u8>> = match pdf_value(doc, dict, b"Filter") {
        Some(Object::Name(name)) => vec![name.clone()],
        Some(Object::Array(names)) => names
            .iter()
            .filter_map(|name| name.as_name().ok().map(<[u8]>::to_vec))
            .collect(),
        _ => Vec::new(),
    };
    let codec = filters
        .last()
        .filter(|f| {
            matches!(
                f.as_slice(),
                b"DCTDecode" | b"DCT" | b"CCITTFaxDecode" | b"CCF" | b"JBIG2Decode" | b"JPXDecode"
            )
        })
        .cloned();
    let params = match pdf_value(doc, dict, b"DecodeParms").or_else(|| pdf_value(doc, dict, b"DP"))
    {
        Some(Object::Array(all)) => all.last().and_then(|last| match last {
            Object::Reference(id) => doc.get_dictionary(*id).ok(),
            other => other.as_dict().ok(),
        }),
        Some(other) => other.as_dict().ok(),
        None => None,
    };
    let data = if codec.is_some() {
        filters.pop();
        if filters.is_empty() {
            stream.content.clone()
        } else {
            let mut inner = Dictionary::new();
            let names = filters.into_iter().map(Object::Name).collect();
            inner.set("Filter", Object::Array(names));
            lopdf::Stream::new(inner, stream.content.clone())
                .decompressed_content()
                .map_err(|e| format!("a picture in the PDF could not be unpacked: {e}"))?
        }
    } else if filters.is_empty() {
        stream.content.clone()
    } else {
        stream
            .decompressed_content()
            .map_err(|e| format!("a picture in the PDF could not be unpacked: {e}"))?
    };

    let picture =
        match codec.as_deref() {
            Some(b"DCTDecode" | b"DCT") => decode(&data, PictureFormat::Jpeg)?,
            Some(b"CCITTFaxDecode" | b"CCF") => {
                let k = params.and_then(|p| number(p, b"K", b"K")).unwrap_or(0);
                let columns = params
                    .and_then(|p| number(p, b"Columns", b"Columns"))
                    .unwrap_or(1728);
                fax_picture(&data, k, columns, height)?
            }
            Some(_) => return Err(
                "a scan in the PDF uses a format that Gantry does not open (JBIG2 or JPEG 2000)"
                    .to_string(),
            ),
            None => raw_pdf_picture(doc, dict, &data, width, height)?,
        };
    Ok(Some(picture))
}

/// Look up `key`, following a reference to another object.
fn pdf_value<'a>(doc: &'a Document, dict: &'a Dictionary, key: &[u8]) -> Option<&'a Object> {
    match dict.get(key).ok()? {
        Object::Reference(id) => doc.get_object(*id).ok(),
        value => Some(value),
    }
}

fn fax_picture(data: &[u8], k: i64, columns: i64, height: u32) -> Result<GrayImage, String> {
    let width = u16::try_from(columns)
        .ok()
        .filter(|width| *width > 0)
        .ok_or("a fax page in the PDF has an unusual width")?;
    let mut pixels: Vec<u8> = Vec::new();
    let max_pixels = usize::from(width) * height as usize;
    let mut add_line = |line: &[u16]| {
        if pixels.len() < max_pixels {
            pixels.extend(fax::decoder::pels(line, width).map(|color| match color {
                fax::Color::Black => 0u8,
                fax::Color::White => 255,
            }));
        }
    };
    if k < 0 {
        let lines = u16::try_from(height).ok();
        // It returns nothing for a damaged end, but the lines before that are good.
        let _ = fax::decoder::decode_g4(data.iter().copied(), width, lines, &mut add_line);
    } else {
        let _ = fax::decoder::decode_g3(data.iter().copied(), &mut add_line);
    }
    let lines = pixels.len() / usize::from(width);
    // Allow for a few lines lost at the end of a page.
    if lines == 0 || lines * 20 < height as usize * 19 {
        return Err("a fax page in the PDF could not be read to the end".to_string());
    }
    pixels.truncate(lines * usize::from(width));
    GrayImage::from_raw(u32::from(width), lines as u32, pixels)
        .ok_or_else(|| "a fax page in the PDF could not be read".to_string())
}

/// Pictures that are stored as plain pixels, in the colour spaces that scanners and Office use.
fn raw_pdf_picture(
    doc: &Document,
    dict: &Dictionary,
    data: &[u8],
    width: u32,
    height: u32,
) -> Result<GrayImage, String> {
    let is_mask = pdf_value(doc, dict, b"ImageMask")
        .or_else(|| pdf_value(doc, dict, b"IM"))
        .is_some_and(|v| matches!(v, Object::Boolean(true)));
    let bits = if is_mask {
        1
    } else {
        pdf_value(doc, dict, b"BitsPerComponent")
            .or_else(|| pdf_value(doc, dict, b"BPC"))
            .and_then(|v| v.as_i64().ok())
            .unwrap_or(8)
    };
    let space = pdf_value(doc, dict, b"ColorSpace").or_else(|| pdf_value(doc, dict, b"CS"));
    let palette = space.and_then(|space| indexed_shades(doc, space));
    let channels = if is_mask || palette.is_some() {
        1
    } else {
        space
            .and_then(|space| channels_of(doc, space, 0))
            .unwrap_or(1)
    };
    let inverted = pdf_value(doc, dict, b"Decode")
        .or_else(|| pdf_value(doc, dict, b"D"))
        .and_then(|v| v.as_array().ok())
        .and_then(|range| range.first())
        .and_then(|first| first.as_float().ok())
        .is_some_and(|first| first > 0.5);

    if !matches!(bits, 1 | 2 | 4 | 8 | 16) {
        return Err("a picture in the PDF has an unusual number of colours".to_string());
    }
    let bits = bits as usize;
    let (columns, rows) = (width as usize, height as usize);
    let row_bytes = (columns * channels * bits).div_ceil(8);
    if data.len() < row_bytes * rows.saturating_sub(1) + 1 {
        return Err("a picture in the PDF is cut short".to_string());
    }
    let sample = |row: usize, index: usize| -> u32 {
        let at_bit = index * bits;
        let at = row * row_bytes + at_bit / 8;
        let byte = u32::from(data.get(at).copied().unwrap_or(0));
        if bits >= 8 {
            // The first byte of a 16-bit value is close enough.
            u32::from(
                data.get(row * row_bytes + index * bits / 8)
                    .copied()
                    .unwrap_or(0),
            )
        } else {
            (byte >> (8 - bits - at_bit % 8)) & ((1 << bits) - 1)
        }
    };
    let full = if bits >= 8 { 255 } else { (1u32 << bits) - 1 };
    Ok(GrayImage::from_fn(width, height, |x, y| {
        let (x, y) = (x as usize, y as usize);
        let first = x * channels;
        if let Some(palette) = &palette {
            let shade = palette.get(sample(y, first) as usize).copied();
            return Luma([shade.unwrap_or(255)]);
        }
        let part = |n: usize| sample(y, first + n) * 255 / full;
        let shade = match channels {
            3 => (part(0) * 299 + part(1) * 587 + part(2) * 114) / 1000,
            4 => {
                let ink = (part(0) * 299 + part(1) * 587 + part(2) * 114) / 1000 + part(3);
                255 - ink.min(255)
            }
            _ => part(0),
        };
        let shade = shade.min(255) as u8;
        Luma([if inverted { 255 - shade } else { shade }])
    }))
}

fn channels_of(doc: &Document, space: &Object, depth: usize) -> Option<usize> {
    let space = match space {
        Object::Reference(id) => doc.get_object(*id).ok()?,
        other => other,
    };
    match space {
        Object::Name(name) => match name.as_slice() {
            b"DeviceRGB" | b"RGB" | b"CalRGB" | b"Lab" => Some(3),
            b"DeviceCMYK" | b"CMYK" => Some(4),
            _ => Some(1),
        },
        Object::Array(parts) if depth < 4 => match parts.first()?.as_name().ok()? {
            b"ICCBased" => {
                let profile = match parts.get(1)? {
                    Object::Reference(id) => doc.get_object(*id).ok()?,
                    other => other,
                };
                let count = profile.as_stream().ok()?.dict.get(b"N").ok()?;
                usize::try_from(count.as_i64().ok()?).ok()
            }
            b"DeviceN" => Some(parts.get(1)?.as_array().ok()?.len()),
            _ => channels_of(doc, parts.first()?, depth + 1),
        },
        _ => None,
    }
}

/// The brightness of each colour in a palette, if `space` is one.
fn indexed_shades(doc: &Document, space: &Object) -> Option<Vec<u8>> {
    let parts = space.as_array().ok()?;
    if !matches!(parts.first()?.as_name().ok()?, b"Indexed" | b"I") {
        return None;
    }
    let channels = channels_of(doc, parts.get(1)?, 0)?;
    let table = match parts.get(3)? {
        Object::Reference(id) => doc.get_object(*id).ok()?,
        other => other,
    };
    let table = match table {
        Object::String(bytes, _) => bytes.clone(),
        Object::Stream(stream) => stream
            .decompressed_content()
            .unwrap_or_else(|_| stream.content.clone()),
        _ => return None,
    };
    Some(
        table
            .chunks_exact(channels.max(1))
            .map(|c| match *c {
                [r, g, b] => {
                    ((u32::from(r) * 299 + u32::from(g) * 587 + u32::from(b) * 114) / 1000) as u8
                }
                [c, m, y, k] => 255 - c.max(m).max(y).max(k),
                [shade] => shade,
                _ => 128,
            })
            .collect(),
    )
}
