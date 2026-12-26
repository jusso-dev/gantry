#!/bin/bash
# Makes the recordings and pictures in this folder, with ffmpeg, heif-enc (libheif), and exiftool.
cd "$(dirname "$0")" || exit 1
film="-f lavfi -i testsrc2=size=64x48:rate=10:duration=0.6"
tone="-f lavfi -i sine=440:duration=0.6"
make() { ffmpeg -hide_banner -loglevel error -y "$@"; }
printf '1\n00:00:00,000 --> 00:00:00,500\nMeet at the north gate\n' > words.srt
make $film $tone -i words.srt -map 0 -map 1 -map 2 -c:v libx264 -pix_fmt yuv420p -c:a aac -b:a 32k -c:s mov_text \
  -metadata title="Site visit" -metadata artist="Alex Example" -metadata location="-35.2809+149.1300/" \
  -metadata creation_time=2026-01-12T06:00:00Z camera.mp4
make $film -c:v libx265 -x265-params log-level=error -tag:v hvc1 -pix_fmt yuv420p -timecode 01:00:00:00 \
  -metadata com.apple.quicktime.location.ISO6709="-35.2809+149.1300+580/" -metadata com.apple.quicktime.make=Apple \
  -movflags use_metadata_tags phone.mov
make $film $tone -c:v libx264 -pix_fmt yuv420p -c:a aac -b:a 32k -movflags frag_keyframe+empty_moov+default_base_moof \
  -frag_duration 200000 fragments.mp4
make $tone -c:a aac -b:a 32k -metadata title="Interview" -metadata artist="Alex Example" memo.m4a
make $tone -c:a libmp3lame -b:a 32k -metadata title="Interview" -metadata artist="Alex Example" -id3v2_version 3 \
  -write_id3v1 1 song.mp3
make -f lavfi -i sine=440:duration=0.1:sample_rate=8000 -metadata title="Dictation" -metadata artist="Alex Example" voice.wav
make -f lavfi -i testsrc2=size=64x64 -frames:v 1 picture.png
heif-enc -q 40 picture.png -o photo.heic > /dev/null
heif-enc -A -q 40 picture.png -o photo.avif > /dev/null
exiftool -q -overwrite_original -GPSLatitude=35.2809 -GPSLatitudeRef=S -GPSLongitude=149.13 -GPSLongitudeRef=E \
  -Make=Apple -Artist="Alex Example" photo.heic photo.avif
rm words.srt picture.png
# deck.pptx and deck.odp are a slide with camera.mp4 on it, saved by LibreOffice.
