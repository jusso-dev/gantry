# Video, sound, and pictures of phones

A video of a phone says where it was made, when, and with which phone. It can also hold more than it shows: subtitles, a track with places, the seconds that somebody cut away, or files that were hidden in it. Gantry writes such files again with nothing but their pictures and sound.

Nothing is compressed again. Every picture and every sound stays as it is, so a file keeps its quality.

## What is cleaned

| Files | Formats inside |
| --- | --- |
| MP4, MOV, M4A, M4V, 3GP, also in fragments, as screen recorders write them | H.264, H.265, AV1, VP8, VP9, MPEG-4, ProRes, MJPEG; AAC, MP3, AC-3, Opus, FLAC, ALAC, AMR, and sound without compression |
| HEIC and AVIF pictures | H.265, AV1, H.264, and JPEG, also in tiles |
| MP3 | |
| WAV | PCM, floating point, A-law, µ-law, ADPCM, GSM |

The same goes for recordings in PowerPoint, Word, and OpenDocument files, in EPUB books, in archives, and in mails. One that cannot be cleaned is left out of a document or a book, and the rest of it can still be released.

AVI, Matroska, WebM, Ogg, and FLAC files, encrypted recordings, and formats that are not in the table cannot be cleaned. A transfer with one is held like any other file that Gantry does not know.

## What does not get through

- **Notes** on the place, the time, the device, the author, the title, and the program. That includes the Exif data of HEIC and AVIF pictures.
- **Other tracks:** subtitles, chapters, places for each moment, and time codes.
- **Other pictures** in a HEIC file, such as a small one from before the last change, depth maps, and the second picture for bright screens. The colours of a profile are replaced by their numbers.
- **Notes inside the video.** H.264 and H.265 have room for messages between the pictures. Encoders write their settings there, some cameras more, and nobody sees it.
- **Data that no index names,** wherever it is in the file.
- **Tracks that are in another file.** A player would open that one.

If an index points outside the recording, or two parts are in the same place, the file is blocked.

## What stays

- **What the pictures show, and what the sound says.** Gantry does not look at a video or listen to it. A transfer policy can ask a person to approve them.
- **What was cut away.** Many phones and editors only note where a video starts and ends, and what part of a picture is shown. The rest is still in the file. Gantry says so with `MEDIA-CUT`, and leaves it. Export the recording again to get rid of it.
- **The data for the decoder.** Gantry checks how it is divided, and does not decode it. A fault in a player that a damaged picture sets off is not fixed by this. AV1 and VP9 can have notes between the pictures too, and those stay.

## Large recordings

A video of a minute can have 100 MB, which is the most that Gantry takes unless [`--max-file-mib`](reference/CONFIGURATION.md) allows more, up to 2 GB. The YARA rules look at all of it, and the marking check at everything that is not a picture or a sound. The virus scanners that you connected get the whole file, and have their own limits.

## Settings

Under **Video, sound, and phone pictures** in [Policies](reference/console/policies.md):

| Rule | default | strict | permissive |
| --- | --- | --- | --- |
| Notes on recordings (`media.metadata`) | Take out | Take out | Take out |
| Other tracks (`media.other_tracks`) | Take out | Take out | Take out |

With `Allow`, the notes or tracks stay as they are, and nobody has checked them.

## Findings

| Code | Meaning |
| --- | --- |
| `MEDIA-METADATA` | Notes were taken out. It says which kinds. |
| `MEDIA-TRACKS` | Other tracks or pictures were taken out. |
| `MEDIA-HIDDEN` | Data that no player shows was taken out. 4 KB or more that no index names score as suspicious. |
| `MEDIA-EXTERNAL` | A track is in another file. |
| `MEDIA-CUT` | Something was cut or cropped away, and is still in the file. |
| `MEDIA-MALFORMED` | The file is damaged, or of a kind that cannot be cleaned. In a document, only the recording is left out. |
| `MEDIA-REBUILT` | The file was written again. |
