# Files from USB drives

**Drives** in the console is for the computer where somebody brings a USB drive, a memory card, or a disc from outside. Gantry checks every file on it by the rules for transfers, cleans the files, and copies those that were released to another drive. The drive that came from outside goes no further.

## What you need

- Chrome or Edge, and a Gantry address that starts with `https`. Other browsers do not let a page read a folder and write to another. Nothing else has to be installed.
- A [transfer policy](reference/console/transfers.md) for such files. It says what is held for a reviewer, and how high files may be marked. One of its own, such as `removable-media`, keeps them apart from other transfers.
- An empty drive for the files that are released.

If the Gatekeeper profile says `Quarantine` for threats, a reviewer can release the cleaned copy of a file that is held for its score, such as a document without its macros. With `Block`, only an administrator can release it, as it was sent.

## Check a drive

1. Say what is written on the drive or where it is from, and why the files are needed. Choose the policy and the markings.
2. **Choose the drive**, and allow the browser to read it. Nothing is written to it.
3. **Check**. Each file becomes a transfer. The list says what became of it:

| Result | Meaning |
| --- | --- |
| Released | It can be copied. |
| Waits for a reviewer | Somebody else has to release it. Come back to the import to copy it then. |
| Rejected | It does not leave. |
| Left out | The file is empty, or has a name that Windows or macOS give to files of their own, such as `System Volume Information`. |
| Not checked | It could not be read or sent, it is larger than Gantry accepts, or somebody stopped. |

If the drive was taken out, or you were signed out, put it back in and click **Go on with this drive**. Only the files that are left are checked. Gantry signs people out after some time without a click or a key, also while a drive is checked, so stay nearby or set `GANTRY_SESSION_IDLE_MINUTES` to suit the computer.

## Copy the files to another drive

Click **Copy … to another drive**, and choose the empty one. Files keep their folders. A name that Windows does not allow is changed, and a file that became another kind gets the extension that fits: `plan.docm` is `plan.docx`.

Gantry reads each copy back and compares it, and never replaces a file. A computer can answer from its memory instead of the drive, so check the drive again where it is used.

## Check a drive on another computer

Gantry puts a signed list on the drive each time it copies files, in a folder such as `_gantry/di-47e275f92cae4d4b 20261226-020647`:

| File | What it is |
| --- | --- |
| `SHA256SUMS` | The hash of each file, as `sha256sum` writes it |
| `SHA256SUMS.sig` | The Ed25519 signature of that list |
| `import.json` | The import, its label and marking, and the transfer of each file. It does not say who brought the drive, from where, or why. |

First get the public key of your Gantry, once and over a way that you trust, not from the drive:

```bash
curl -sS -H "X-API-Key: $GANTRY_API_KEY" https://gantry.example/api/v4/drive/public-key | jq -r .api_response.public_key_pem > gantry.pem
```

**With the Gantry program**, without a server or a network:

```bash
gantry --check-drive /media/office-02 --public-key gantry.pem
```

It exits with `0` if every file is as Gantry released it, and with `2` if a file was changed, added, or taken away, or if there is no list with a valid signature. Folders that Windows and macOS add to every drive are named, and not checked.

**With standard tools**, from the top folder of the drive (OpenSSL 3 or later):

```bash
list="_gantry/di-47e275f92cae4d4b 20261226-020647"
openssl pkeyutl -verify -pubin -inkey gantry.pem -rawin -in "$list/SHA256SUMS" -sigfile "$list/SHA256SUMS.sig"
sha256sum -c "$list/SHA256SUMS"
```

This finds changed and missing files. It does not find files that somebody added.

## The record

Gantry keeps who brought which drive, when and why, from where to where the files went, and what became of each. The people who can review and audit transfers see all imports, others see their own. The audit log has `drive.start` and `drive.list`, and the usual entries for each transfer. The Australian [guidelines for data transfers](https://www.cyber.gov.au/ism/2026-12/guidelines-for-data-transfers) ask for such a record.

## What this does not do

- **A browser sees files, and nothing else.** It does not see hidden partitions, boot sectors, deleted files, or alternate data streams. None of them is copied to the other drive.
- **It cannot protect the computer itself.** A device that looks like a drive can act as a keyboard or a network card. Use a computer for this alone, without rights to install anything, turn off automatic opening of drives, and allow only storage devices on its ports.
- **It does not lock the first drive.** The browser only reads from it. A write blocker makes sure that nothing else on the computer writes to it.
- **It does not wipe drives.** Do that before a drive is used again.
