# AI models

A model from the internet can be a program. PyTorch saves models as Python *pickles*, and whoever opens one runs what is in it: a model that works as promised can also open a shell. That is how attackers reach the people who work with AI, and closed networks that take in models.

Gantry reads models without running them, says what they are and what they can do, and turns those that can run code into those that cannot.

## What is checked

| Format | Files | What Gantry looks for | After CDR |
| --- | --- | --- | --- |
| PyTorch | `.pt`, `.pth`, `.ckpt`, `.bin` | Everything that the pickle imports and calls | Converted to safetensors |
| Python pickle | `.pkl`, `.pickle`, `.joblib` | The same | Converted if there are arrays of numbers in it, otherwise blocked |
| safetensors | `.safetensors` | Whether the list of tensors describes every byte of the file | Written again |
| GGUF | `.gguf` | The same, and what its chat templates do | Written again, without bad templates |
| ONNX | `.onnx` | Files outside of its folder, and operations that run Python | Written again, with only the parts that the standard has |
| NumPy | `.npy`, `.npz` | Objects of Python in an array | Written again. Arrays of objects are blocked. |
| Keras | `.keras`, `.h5` | Layers with code in them, and classes that do not come with Keras | Blocked if there are any. Otherwise not changed, and reported as a type that CDR does not support. |
| TensorFlow | `saved_model.pb` | Operations that use files or run Python | The same |
| TorchScript | `.pt` | It is a program | Blocked |

Models are recognised by what is in them, whatever they are called. In archives, each is checked and converted by itself.

Next to a model there are often `config.json`, `tokenizer_config.json`, and `chat_template.jinja`. Gantry says if they ask for Python files that come with the model, and checks the chat templates in them.

## What Gantry says

The analysis has a table **What This Model Is**: the format, the name, the licence, who made it and from what, and how many parameters it has, as far as the file says.

| Finding | Score | Meaning |
| --- | --- | --- |
| `MDL-1` AI Model That Runs Code | 1000 | Opening it runs commands, opens files, or talks to the network |
| `MDL-2` AI Model That Can Run Code | 300 | It needs code that is not known to be harmless, or does something that Gantry does not follow |
| `MDL-3` AI Model with a Manipulated Template | 500 | Its chat template waits for words that people write, or tells the model to ignore its instructions |
| `MDL-4` Damaged AI Model | 100 | It has something in it that nothing describes, or programs disagree about what is in it |

`MDL-1` and `MDL-2` name what would be called, and with which words, such as `posix.system("curl … | sh")`.

Only what is known to hold nothing but data is harmless: about a hundred classes and functions of Python, PyTorch, and NumPy. Everything else counts as unknown, so a new trick does not need a new rule. A whole model that somebody saved with `torch.save(model)` is `MDL-2`, because it needs their code. One that was saved with `torch.save(model.state_dict())` has no finding.

## Converting to safetensors

CDR finds the weights in a pickle without making any of its objects, and writes them as [safetensors](https://github.com/huggingface/safetensors), a list of tensors that cannot hold code. The names are those that `model.state_dict()` has:

- Of a file with `state_dict`, `model_state_dict`, or `model` in it, that part gets the plain names. Everything next to it, such as the state of the optimiser, keeps its name before it.
- Of a whole model, the weights are taken out of its layers.
- Numbers and words next to the weights, such as the epoch, become notes in the new file.

Load it with `safetensors.torch.load_file("model.safetensors")`, then `model.load_state_dict(...)`.

A file that has tensors of kinds that safetensors does not have (sparse and quantised ones) is blocked, and the report says why.

## What the policy decides

Under **AI Models** in [Policies](reference/console/policies.md):

| Setting | `default` | `strict` | `permissive` |
| --- | --- | --- | --- |
| Models That Can Run Code (`model.pickles`) | Convert | Block | Convert |
| Manipulated Chat Templates (`model.chat_templates`) | Take out | Block | Take out |
| Notes in Models (`model.metadata`) | Keep | Take out | Keep |

## Large models

Gantry takes files up to 100 MB through its pages, API, and gateways, and up to 2 GB with [`--max-file-mib`](reference/CONFIGURATION.md). Check larger ones where they are, for example on the computer that writes the disk for a closed network. Only what is needed is read, so it takes a moment for any size:

```bash
gantry --check-model /models            # a file, or every model in a folder
gantry --convert-model /models/net.pt   # writes /models/net.safetensors
```

`--check-model` exits with `0` if it has no warnings, and with `2` if it has. `--convert-model` needs as much memory as the largest tensor, and refuses to replace a file.

## What it cannot tell

- Whether a model does what it says. Weights can be trained to answer wrongly when they see a certain word, and nothing in the file shows that.
- Whether the program that opens a model has a mistake that a file can use.
- What is in the numbers. They can carry a message, or a stolen file.
- Compressed parts of HDF5 files are not read.
