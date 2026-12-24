# Text recognition models

Gantry uses these to read the text in pictures and scanned pages. Set `GANTRY_OCR_MODELS` to this
folder, or leave it unset to turn the feature off. The container image includes them.

| File | SHA-256 |
|---|---|
| `text-detection.onnx` | `a917b23dbd9524b465df7e922641b3ff2981623df4ded5a0234004ef2fee7cfe` |
| `text-recognition.onnx` | `86c145c2edb96c8caed5b1ebb8f44d706408922211451c309c625157dd6061c5` |

They are kept here, rather than downloaded during a build, so that Gantry can be built without the
internet and always with the same models.

## Licence

These two files are **not** covered by Gantry's Apache 2.0 licence. They are the
[Ocrs models](https://github.com/robertknight/ocrs-models) by Robert Knight, unmodified, downloaded on
24 December 2026 from `https://ocrs-models.s3-accelerate.amazonaws.com`. They were trained on
[HierText](https://github.com/google-research-datasets/hiertext) by Google Research, and are licensed
under [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/).
