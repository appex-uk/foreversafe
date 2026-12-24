# Getting started

ForeverSafe keeps encrypted passwords, notes and documents in a vault on your device. You unlock your vault with
an **owner key file and its passphrase**. You can optionally nominate trusted recovery contacts as a backup.

> **Before you begin:** ForeverSafe is in user acceptance testing and has not been independently security audited.
> Use test data while evaluating it. Keep independent copies of important information.

## Open the app

Use the desktop build supplied for your computer:

- **macOS:** open the supplied ForeverSafe app.
- **Windows:** run the supplied Windows x64 executable on a 64-bit Intel or AMD PC. It requires Microsoft Edge
  WebView2 Runtime; if missing, the app may offer to download and install it. An internet connection may be needed.

These are UAT builds, not signed production installers or a published release. Your operating system may warn that a
build is unsigned. Obtain it through a source you trust and follow your organisation's security policy. Production
releases must provide platform signing and published verification hashes as described in
[Release and update security](release-security.md).

The desktop app does not need a separate application server. A local browser version is also available for developers;
see [Development](../README.md#development). Your desktop app and browser have separate local storage: use a vault
file to move a vault between them.

## Create your first vault

1. Select **Create vault**, enter a name, and choose a long, unique owner passphrase of at least 12 characters.
   The name is a label on this device, not part of the vault file.
2. Leave **Use recovery contacts** unchecked for now, or configure them as described in the
   [user guide](user-guide.md#recovery-contacts). You can add them later.
3. Optionally select **Keep the owner key file in this browser**. It is protected by your passphrase, but someone who
   copies the device's profile may obtain both the vault and key file and attempt to guess that passphrase. An
   independent key-file backup is still essential.
4. Select **Create vault**. Select **Download owner key file** and **Download vault file**, and verify that both files
   were actually saved. Store backup copies safely, preferably in separate locations. Keep the passphrase safe too.
5. Select **Open the vault**, then **Add item** to try adding a password, note or document. Download a fresh vault
   backup when prompted after changes.

**Without recovery contacts, losing either the owner key file or its passphrase makes the vault permanently
inaccessible.** There is no password reset service. If recovery contacts are configured, recovery instead requires
the vault file and enough of those contacts.

## Open it again

On **Vaults**, select **Open**. If your owner key is stored in this browser, it is selected automatically; choose
**Choose another key file** to use a different file. Otherwise, choose your owner key file. Enter its passphrase.
To use a backup on another device or after local data was cleared, choose **Import vault file** first.

Local browser or WebView storage can be cleared or lost, even when persistent storage is requested. Keep a current
`.fsv` vault backup and the matching owner key file and passphrase somewhere safe. The
[user guide](user-guide.md#backups-and-moving-a-vault) explains what to do when a save fails or an older copy is
detected.
