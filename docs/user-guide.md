# User guide

This guide covers the desktop and local browser interfaces. See [Getting started](getting-started.md) for your first
vault. ForeverSafe is in user acceptance testing and is **not independently audited**; use test data and keep
independent copies of important information.

## What to keep safe

| What | Why it matters |
|---|---|
| Current vault file (`.fsv`) | Contains the encrypted contents and recovery information. Back it up after changes. |
| Owner key file | Together with its passphrase, opens your vault for everyday use. |
| Owner passphrase | Protects your owner key file. It cannot be reset. |
| Contact key files and their passphrases | Each contact keeps their own; needed only if you use recovery. |

Keep the vault file, key file and passphrase secure. A vault file alone should not reveal its contents, but anyone
with the owner key file **and** passphrase can open it. Without contacts, losing the owner key file or passphrase
means permanent loss. With contacts, recovery still requires a vault file and the required number of contacts.
There is no service that can restore missing files or reset passphrases.

## Items

Open a vault and select **Add item**. Choose **Password**, **Note** or **Document**, give it a name and save it.
Select an item's name to view it; its actions menu offers **Replace**, **Rename**, **Remove** and **Move**. Documents can be
downloaded from their detail view. Copying a secret may leave it on your clipboard until replaced.

Items are grouped in compartments. Select a compartment to filter its items or add an item to it. Use **New
compartment** and **Rename compartment** to organise them, and **Move** to move an item to another compartment.
Item names are identifiers for convenience, not uniqueness constraints. Local v1/v2 and compatible item-layout
clients may show duplicate names within a compartment; clients that support duplicates warn before use. Always
select the item by its compartment and item ID when duplicates exist.

### Private compartments and compartment keys

When creating or selecting a compartment, an owner can mark it Private. Private compartments keep item names,
values, kinds, MIME types, counts and timestamps inside a separate padded encrypted record. The owner can manage
the compartment normally, while a compartment key is limited to that compartment.

To generate a compartment key, open **Manage private keys** for the selected private compartment. Create a long
passphrase, download the compartment key file, and preserve both. Confirm the displayed combined public-key
fingerprint with the recipient through a trusted channel before enrollment. Send the updated vault file and keep
the private key file and passphrase secret.

Unlock a private compartment with **Private compartment key file**, the compartment ID and the key-slot number.
The scoped interface displays only that compartment and offers item viewing and editing; it does not expose owner
material, recovery contacts, slots or other compartments.

Removing an enrolled key requires the owner and rotates the private record DEK. Remaining keys and the owner keep
access. The removed key cannot open the new record, but old vault files, previously downloaded items and any DEK or
plaintext already recovered remain usable. Revocation does not revoke copies or compensate for key loss. Keep the
vault file and key enrollment changes distributed offline; importing competing copies can require manual resolution.

When a compartment's policy history grows large or old retired keys are folded into a checkpoint, older event history
may no longer be served. The vault still verifies the checkpoint, current recipient set and later events, but a client
whose saved head predates the checkpoint cannot prove fork ancestry across the dropped region. Root and header chains
both keep their sequence numbers when compacted.

On the first browser or desktop unlock of an older vault, its existing items are placed in `personal` and the
upgraded vault is saved automatically. If saving fails, use the unsaved-change controls before locking. Back up
the upgraded file. Older versions of the app cannot open the new content; an old backup can still be restored,
but it will not include later changes and will be migrated again. open-compartment names and values are encrypted with the main vault key. A compartment marked Private uses a
separate compartment DEK and encrypted record. Private item names, values and timestamps are not stored as plaintext.

Use **Lock** when finished. Removing an item changes the current vault, but older vault backups and any downloaded
copies may still contain it. Save a fresh backup after each change.

## Signed vault history

When unlocked with the owner key, choose **View audit history** in the Vault section. It shows the current root
chain's event sequence, event type and writer-recorded time, newest first. The clock is not independently verified.
Unsaved changes can appear; check the save warning and back up the vault.

New open-compartment changes show item and compartment names and the action, without item values. Those names are
retained inside encrypted vault content, including after an item is removed or renamed. Older events may say
**Details not recorded**; their missing details cannot be recovered. The first detailed change upgrades the encrypted
content format, so older app versions cannot open the updated vault. Existing backups are unchanged.

The root history does not identify individual people or cover private-compartment item activity. It is not an
enterprise operator activity log. Private-compartment key holders cannot view this owner history. A previously saved
vault file can have an older history.

## Backups and moving a vault

Vaults are kept in the current browser or desktop WebView profile. Storage can be cleared, the device can fail, and
the request for persistent storage may not be granted. A persistent-storage indication is not a backup.

- Use **Download vault file** when prompted after a change, or **Export vault file** from the vault's menu on
  **Vaults**. Confirm that the file exists in your chosen location. Browser downloads may not report whether a file
  was actually saved.
- Back up the owner key file separately and keep the passphrase available to you. If you opted to store the key in
  the profile, the vault menu lets you download it or **Forget stored key file**. Forgetting it removes only that
  local copy.
- To move or restore a vault, choose **Import vault file** on the destination's **Vaults** page, then open it with
  the matching owner key file and passphrase. The device-local vault name may differ.
- Keep at least one backup from before an upgrade or hosted migration. Older app versions can reject a newer
  item-layout vault, and a copy of an old version cannot contain later edits or removals.
- A backup with history is an owner-only archive. It preserves earlier item versions but is not a hosted import:
  hosted import creates fresh vault and compartment identities and imports only the latest live items.
- Shared-compartment history and local-only drafts are not merged automatically. Before moving data to the hosted
  service, compare the last successful backup and stop if two copies contain conflicting edits.
- Hosted import reports a private item whose sealed body exceeds the 2 MiB item ceiling. Keep that item in the
  local vault or remove it from the hosted migration; it is not silently split or uploaded.
- If the app says a change was not saved locally, use **Try saving again** or **Download the vault file** before
  locking or leaving. Verify the download; otherwise the change may be lost.
- If importing reports an older or different history, stop and compare your backups before accepting it. An older
  file may omit later changes. A new device cannot independently know which copy is newest.

## Recovery contacts

Contacts are optional and do not need your owner key or passphrase. If you enable recovery, choose at least two
different people and a threshold: for example, **2 of 3** means any two can help recover the vault, while one alone
cannot. Anyone with the vault file and enough cooperating contacts can recover it, so choose people you trust.

### Prepare a contact

Each contact opens ForeverSafe and visits **Recovery contacts → Contacts and keys**:

1. Choose a long, unique contact passphrase and generate a key.
2. Download and safely back up the contact key file and passphrase. The app does not store that key for them.
3. Send the **public key** to the vault owner. Keep the private key file and passphrase private.
4. Compare the displayed public-key fingerprint with the owner over a separately established trusted channel,
   such as a phone call. This protects against someone substituting a key.

Recovery contacts require a ForeverSafe ML-KEM-768 public key. SSH keys generated by `ssh-keygen` are not compatible.
As an alternative to the app, a contact with the ForeverSafe CLI can run:

```sh
fs keygen -o contact.key
```

Keep `contact.key` and its passphrase private and backed up; send the contents of `contact.pub` to the owner and
compare the fingerprint printed by the command over a separate trusted channel. See [Quick starts](quick-starts.md)
for building the CLI.

### Set up or add contacts

When creating a vault, select **Use recovery contacts**, enter each contact's name and public key, and select the
threshold. Confirm every displayed fingerprint with its contact over a trusted channel.

To add contacts later, unlock the vault and choose **Add a contact** in **Recovery circle**. Initial setup on a
vault with no contacts requires two contacts together; check both fingerprints before confirming. For an existing
circle, add the new contact and review the threshold. Download and back up the updated vault file, and give the
contacts the updated file so they have the current shares. A later recovery request and its replies must match the
same vault file and share set.

Adding a contact reissues shares but **does not revoke old shares**. People with an older vault file and enough
matching old shares can still recover that older copy. The desktop interface currently has no contact-removal or
rotation control; see the [security overview](security.md#changing-contacts-and-rotation).

## Recover a vault

Recovery is possible only if contacts were configured in the vault file you have, and enough of them can use their
own key files and passphrases. It does not need your old owner key or its passphrase.

1. Open **Recover a vault**. Choose the vault file, set a passphrase for a one-time recovery key and select
   **Create recovery request**.
2. Download both the one-time key file and the request file. Keep the one-time key and its passphrase private until
   recovery is complete; the page does not store them. Send each contact the request file and the **same vault
   file**. Read the displayed request fingerprint to them over a separately established trusted channel.
3. Collect the share files from at least the required number of contacts. On **Recover a vault**, choose the same
   vault, request and one-time key files, enter the one-time key passphrase, and select all the share files at once.
   Choose a new owner passphrase and select **Recover vault**.
4. Download and verify both the **new owner key file** and the **recovered vault file**. Keep the new passphrase
   safe. The old owner key does not open the recovered file, though old vault copies remain usable with their old
   keys. Once recovery succeeds and the new files are safe, delete the one-time key file.

If recovery fails, check that the files belong to the same request and vault version and that enough contacts have
responded. Do not discard older backups or your one-time key while troubleshooting.

### Help someone recover

1. Obtain the vault file and recovery request from the person you agreed to help. Open **Help someone recover** and
   select those files, your contact key file and your contact passphrase. Select **Open my share**.
2. Check the vault and policy details. Independently contact the owner through a trusted channel and ask them to read
   the request fingerprint. Compare it to the displayed fingerprint and type it only if they match and you are
   satisfied the request is genuine. Do not rely on the same message that carried the request.
3. Select **Release my share**, download the share file and return it to the requester. Do not send your contact
   key file or passphrase. If anything is suspicious, select **Do not release**.

Requests are not automatically authenticated. Fingerprint checking depends on your independently verifying who
you are speaking to; the application cannot do this for you.

## Troubleshooting

- **The vault is missing:** check the correct browser or desktop profile, then import your latest `.fsv` backup.
- **The key or passphrase fails:** check that you selected the matching owner key and entered the exact passphrase.
  Different input methods may encode visually identical characters differently. If necessary, use your configured
  recovery contacts.
- **Cryptography is unavailable or an integrity warning appears:** do not enter a passphrase; check **Status** and
  obtain a trusted, intact app build.
- **A contact cannot open a share:** check that they have their own contact key and the same vault file used for the
  request. Contact changes issue a new share set; older files cannot be mixed with the new request.

For technical details and limitations, see [Security and architecture](security.md).
