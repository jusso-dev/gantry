# Scanning Files Where They Are Stored

Gantry can go through an S3 bucket or an Azure container, and find

- **malware**, with the same engines that check files before a release, and
- **data spills**: files whose protective marking is higher than the store may hold, such as a SECRET document in a bucket for OFFICIAL.

It writes the verdict on each file as a tag, so that a policy of the bucket can keep people from files that are not clean. It can also move or delete what should not be there. Files stay in your storage; Gantry reads each one, scans it in memory, and keeps only what it found out.

- [Set up Amazon S3](#set-up-amazon-s3)
- [Set up Azure Blob Storage](#set-up-azure-blob-storage)
- [Add the store in Gantry](#add-the-store-in-gantry)
- [The tags, and what to do with them](#the-tags-and-what-to-do-with-them)
- [What happens to bad files](#what-happens-to-bad-files)
- [What is scanned, and when](#what-is-scanned-and-when)
- [Limits](#limits)

## Set up Amazon S3

Give the server, container, or pod that Gantry runs on a role with this policy. Replace `BUCKET`.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ListFiles",
      "Effect": "Allow",
      "Action": "s3:ListBucket",
      "Resource": "arn:aws:s3:::BUCKET"
    },
    {
      "Sid": "ReadFilesAndWriteVerdicts",
      "Effect": "Allow",
      "Action": [
        "s3:GetObject",
        "s3:GetObjectVersion",
        "s3:GetObjectTagging",
        "s3:GetObjectVersionTagging",
        "s3:PutObjectTagging",
        "s3:PutObjectVersionTagging"
      ],
      "Resource": "arn:aws:s3:::BUCKET/*"
    },
    {
      "Sid": "OnlyToMoveOrDeleteFiles",
      "Effect": "Allow",
      "Action": ["s3:DeleteObject", "s3:PutObject"],
      "Resource": "arn:aws:s3:::BUCKET/*"
    }
  ]
}
```

- Leave out the last statement if Gantry only reports. To only move files, `s3:PutObject` can be limited to `arn:aws:s3:::BUCKET/gantry-quarantine/*`.
- For a bucket with a KMS key, add `kms:Decrypt`, and `kms:GenerateDataKey` to move files.
- Gantry finds the role of an ECS task, of an EKS pod (Pod Identity), and of an EC2 instance by itself. A container on EC2 reaches the metadata service only if the instance has a **metadata response hop limit** of 2.
- Without a role, use an access key: put the secret in an environment variable of Gantry that starts with `GANTRY_MFT_`, and enter the name of the variable and the access key ID in the console. S3-compatible services such as MinIO need this. The keys of a role are only ever used with Amazon S3.

## Set up Azure Blob Storage

Give the managed identity of the server or container the role **Storage Blob Data Owner** on the container. Azure lets no smaller built-in role write index tags. If Gantry is not to write tags, **Storage Blob Data Reader** is enough to report, and **Storage Blob Data Contributor** to move or delete.

```bash
az role assignment create --assignee "<principal ID of the identity>" \
  --role "Storage Blob Data Owner" \
  --scope "$(az storage account show --name ACCOUNT --query id --output tsv)/blobServices/default/containers/CONTAINER"
```

- Without a managed identity, put a key of the storage account or a SAS token in a `GANTRY_MFT_*` variable. A SAS token needs the permissions `rlt`, and `cwd` to move and delete files.
- Accounts with a hierarchical namespace (Data Lake Storage Gen2) have no index tags. Files there are scanned, and each entry says that the tag could not be written. Turn off **Write the verdict on each file** for them.
- The token of a managed identity is only sent to addresses of Azure Blob Storage.

## Add the store in Gantry

Open **Storage** and click **Add store** (administrators only).

1. Choose the kind, and enter the bucket and region, or the container and the address of the account.
2. Under **Signing in**, keep the role or managed identity of the server, or name the variable with the secret.
3. Choose the **Highest marking allowed**. A file that is marked higher counts as a data spill.
4. Click **Test connection**. Gantry lists the files, and looks at the first one and its tags. If the cloud refuses something, the message has its reason, such as `AccessDenied`.
5. Decide what happens to bad files. Start with **Leave it, and report it**, and look at what is found before you let Gantry move or delete files.
6. Save, and click **Scan now**. If you chose an interval, the first scan starts by itself within a minute.

The API does the same; see [Storage scans](reference/API_REFERENCE.md#storage-scans).

## The tags, and what to do with them

| Tag | Value |
| :--- | :--- |
| `gantry-verdict` | `clean`, `suspicious`, `malicious`, `spill`, or `not-scanned` |
| `gantry-scanned` | When, such as `2026-12-25T10:22:38Z` |

Other tags stay as they are. Both clouds allow ten on a file; if there is no room for two more, Gantry leaves the file untagged and says so.

It does not work the other way round: in both clouds, somebody who writes tags on a file replaces all that it has, and the verdict is gone. The file can then not be read by others until it is scanned again (**Rescan everything**). So set other tags when a file is uploaded, not later.

A new file, or a new version of one, has no tag until it is scanned. So let people read only what is tagged `clean`, and nothing is read before Gantry has seen it.

**Nobody else may write these tags,** or whoever uploads malware can also call it clean.

### In a bucket policy

Replace `BUCKET`, `ACCOUNT`, and `GANTRY-ROLE`. Test it on a bucket without real users first: a `Deny` also applies to administrators.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ReadOnlyWhatIsClean",
      "Effect": "Deny",
      "Principal": "*",
      "Action": ["s3:GetObject", "s3:GetObjectVersion"],
      "Resource": "arn:aws:s3:::BUCKET/*",
      "Condition": {
        "StringNotEquals": { "s3:ExistingObjectTag/gantry-verdict": "clean" },
        "ArnNotEquals": { "aws:PrincipalArn": "arn:aws:iam::ACCOUNT:role/GANTRY-ROLE" }
      }
    },
    {
      "Sid": "OnlyGantryWritesVerdicts",
      "Effect": "Deny",
      "Principal": "*",
      "Action": [
        "s3:PutObject",
        "s3:PutObjectTagging",
        "s3:PutObjectVersionTagging"
      ],
      "Resource": "arn:aws:s3:::BUCKET/*",
      "Condition": {
        "ForAnyValue:StringLike": { "s3:RequestObjectTagKeys": "gantry-*" },
        "ArnNotEquals": { "aws:PrincipalArn": "arn:aws:iam::ACCOUNT:role/GANTRY-ROLE" }
      }
    }
  ]
}
```

### In Azure

Add this condition to the role assignments of the people and applications that read the container. It has to be on every assignment that lets them read. None of them should be **Storage Blob Data Owner**, because that role can write tags.

```text
(
 (
  !(ActionMatches{'Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read'} AND NOT SubOperationMatches{'Blob.List'})
 )
 OR
 (
  @Resource[Microsoft.Storage/storageAccounts/blobServices/containers/blobs/tags:gantry-verdict<$key_case_sensitive$>] StringEquals 'clean'
 )
)
```

## What happens to bad files

| | Malware | Data spill |
| :--- | :--- | :--- |
| **Leave it, and report it** | yes | yes |
| **Move it to quarantine** | yes | yes |
| **Delete it** | yes | no |
| Copy in Gantry | as a submission, with an alert | none, because that would be another spill |

- **Quarantine** is a folder in the same store, `gantry-quarantine` unless you choose another. The file goes to `gantry-quarantine/<time>/<its name>`. Nothing in there is scanned. Keep everybody else out of that folder; the bucket policy above already keeps them from reading what is in it.
- **Deleting** needs a copy in Gantry. If there is none, because the copy could not be stored or the file is also a spill, it is moved to quarantine.
- Gantry moves and deletes exactly the content that it scanned. A file that was replaced in the meantime stays, gets no tag, and is scanned by the next run.
- In a bucket with versions, S3 keeps the deleted version. Remove it yourself, or with a lifecycle rule.
- Each finding is in the audit log as `storage.finding`, and goes to the SIEM. The SIEM gets the SHA-256 and the name of the store, but not the name of the file.
- For a spill, the console shows where the file is and what marking it has, but only to people with clearance for that marking. Others see how many files are hidden from them. Follow your agency's incident process, and see [Removing a file that should not be here](ADMIN_GUIDE.md#3-removing-a-file-that-should-not-be-here-data-spill) if copies got into Gantry another way.

## What is scanned, and when

- **New and changed files,** each time the interval is over. A file counts as changed if its ETag or time did.
- **Unchanged files** after 30 days, unless you choose otherwise, because more malware is known by then. **Rescan everything** does it now.
- If you change the highest marking allowed, all files are looked at again. If you change what happens to bad files, those that were found before are too.
- A run that is interrupted, for example by a restart, goes on where it was. One that somebody stopped waits until somebody resumes it.
- Archives, emails, and documents are opened, and what is in them is checked too. Markings are read as they are for transfers, with the Purview labels that your transfer policies map.
- Cloud lookups such as VirusTotal are not used, because they would send something about every file outside.

**Not scanned** means that Gantry cannot vouch for a file: it is larger than the limit (100 MiB, unless [`--max-file-mib`](reference/CONFIGURATION.md) says otherwise), locked with a password, could not be read, or an engine did not answer. The entry says why. If the cause was not the file, the next run tries again.

## Limits

- One run reads up to four files of a store at the same time, and files of all stores together up to 128 MiB. Plan for roughly the time that it takes to download the store once.
- The clouds charge for requests and for traffic that leaves a region. Each new file takes about five requests with tags. Run Gantry in the same region, and in AWS use a gateway endpoint for S3.
- Files show up when the interval is over, not at the moment of the upload. The policies above keep people from reading them until then.
- Object names with `.` or `..` between slashes are not read, because such an address can lead to another file. They are listed as not scanned.
