//! Opening pictures to look for text in them: files, and the many ways a PDF can store one.
#![no_main]
use std::sync::Once;
use std::time::Duration;

use gantry_services::picture_text::{
    enable_without_models, read_pdf_pictures, read_picture, InlinePictures,
};
use libfuzzer_sys::fuzz_target;
use lopdf::{dictionary, Dictionary, Document, Object, Stream};

fuzz_target!(|data: &[u8]| {
    gantry_fuzz::let_qr_library_panic();
    static START: Once = Once::new();
    START.call_once(|| enable_without_models(Duration::from_secs(5)));
    let Some((&[kind, a, b, c, d, e], rest)) = data.split_first_chunk::<6>() else {
        return;
    };
    if kind % 3 == 0 {
        let name = if a % 8 == 0 { "a.tga" } else { "a.bin" };
        let _ = read_picture(&data[2..], name);
        return;
    }
    let _ = read_pdf(kind, [a, b, c, d, e], rest);
});

fn read_pdf(kind: u8, [a, b, c, d, e]: [u8; 5], data: &[u8]) -> Option<()> {
    let mut doc = Document::with_version("1.7");
    let name = |n: &str| Object::Name(n.as_bytes().to_vec());
    let pick = |choice: u8, from: &[&str]| from[usize::from(choice) % from.len()].to_string();

    let palette = doc.add_object(Stream::new(
        Dictionary::new(),
        data.iter().copied().take(300).collect(),
    ));
    let profile = doc.add_object(Stream::new(
        dictionary! { "N" => i64::from(d as i8) },
        Vec::new(),
    ));
    let space = match c % 8 {
        0 => name("DeviceGray"),
        1 => name("DeviceRGB"),
        2 => name("DeviceCMYK"),
        3 => vec![
            name("Indexed"),
            name("DeviceRGB"),
            i64::from(d).into(),
            palette.into(),
        ]
        .into(),
        4 => vec![name("ICCBased"), profile.into()].into(),
        5 => vec![
            name("DeviceN"),
            Object::Array(vec![name("x"); usize::from(d)]),
            name("DeviceRGB"),
        ]
        .into(),
        6 => vec![name("Separation"), name("Ink"), name("DeviceGray")].into(),
        _ => name("PageOwnName"),
    };
    let filter = pick(
        c >> 3,
        &[
            "None",
            "FlateDecode",
            "DCTDecode",
            "CCITTFaxDecode",
            "LZWDecode",
            "RunLengthDecode",
            "ASCII85Decode",
            "JBIG2Decode",
        ],
    );
    let mut dict = dictionary! {
        "Subtype" => "Image",
        "Width" => i64::from(a) * 3, "Height" => i64::from(b) * 3,
        "BitsPerComponent" => [1, 2, 4, 8, 16, 3, 0, -1][usize::from(d % 8)],
        "ColorSpace" => space,
        "Decode" => vec![i64::from(e % 2).into(), 1.into()],
        "ImageMask" => e % 5 == 0,
        "DecodeParms" => dictionary! {
            "K" => i64::from(e % 3) - 1, "Columns" => i64::from(a) * 3,
            "Predictor" => i64::from(e % 16), "Colors" => i64::from(e % 5), "BitsPerComponent" => 8,
        },
    };
    if filter != "None" {
        let filters = match e % 4 {
            0 => vec![name("FlateDecode"), name(&filter)],
            1 => vec![name("ASCII85Decode"), name(&filter)],
            _ => vec![name(&filter)],
        };
        dict.set("Filter", filters);
    }
    let picture = Stream::new(dict, data.to_vec());
    let mut inline = InlinePictures::default();
    if kind % 3 == 1 {
        doc.add_object(picture);
    } else {
        inline.pictures.push(picture);
    }
    read_pdf_pictures(&doc, &inline).map(drop)
}
