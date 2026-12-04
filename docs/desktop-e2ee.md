# Desktop E2EE and local key management

The Avalonia desktop host uses `LocalSyncthingEngine` to spawn a **bundled**
Syncthing binary. It is packaged with the application, not downloaded during
runtime, and no separate Syncthing install is required.

The local client:
1. Launches Syncthing on a random localhost GUI port, with a random API key.
2. Generates a native Syncthing identity under the user's application profile.
3. Asks the signed-in control plane to register only its public Device ID.
4. Marks the remote server as **untrusted**, using Syncthing-native folder
   encryption and a 32-byte random password generated on the device.
5. Keeps the folder password in the signed-in account's local profile
   `~/.local/share/GettingThingsMarkdown/accounts/<account UUID without hyphens>/keys/`
   on Linux, created with Unix permissions `0600`. The backend never receives it.
   The native home is also account-scoped. Restart the application to switch accounts.
   Generate a key only for a genuinely new folder; export to paper or an independent
   password manager and paste from that backup to confirm before pairing. For existing
   data import the original key; never generate a replacement. Old unscoped preview
   keys are not silently migrated. Keep the old profile and use its original recovery
   secret to recover test data. Session-local confirmation is not proof of offline
   storage, and a complete Git-backed encrypted vault/PDF is still required.
6. Sends changes to a server `Receive Encrypted` folder.

**Limitations and release blockers**:
- The local secret is only filesystem-permission protected. It is not yet
  integrated with the OS keyring, an audited KDF, or a securely implemented
  multi-device recovery process. The UI offers explicit generation, recovery-code
  export and re-entry confirmation, or import into a clean profile. This is not
  the full encrypted vault and does not verify that a key belongs to remote data.
- `./dev.sh preview` explicitly enables local kind forwarding. The client
  starts kubectl against the fixed `kind-gtm` context and authenticated
  account namespace, selects a loopback-only dynamic port, and stops it
  on exit. Only the exact loopback development API is accepted. Ordinary
  desktop/production mode does not start kubectl; for manual development
  use `./dev.sh expose-sync ACCOUNT_UUID 22000`. This is not production networking.
- macOS, Windows and mobile bundling, native engine bridges and iOS lifecycle
  remain untested.
- Confirm two-way interoperability and ciphertext-only server content before
  using sensitive files.

## Manual Git history restore (desktop only)

The authenticated desktop can list up to 20 recent Git revisions, select one,
choose a *new* output directory, download encrypted objects via the account
API and run the bundled `syncthing decrypt` locally with the recovery secret
in the process environment (`FOLDER_PASSWORD`, not command arguments).
The backend cannot decrypt the blobs. Restore never overwrites a synchronized
source folder; it creates `GTMD-restored-<sha>-<random>` under the chosen parent.
The current implementation is intentionally capped at 4096 ciphertext blobs,
128 MiB total transfer and 16 MiB JSON per individual blob. Large archives and
LFS-backed revisions require a streaming-LFS restore path and are not yet
supported. This is a bounded Markdown-history recovery path, not full 1TiB
restore support. Restore now checks Git blob hashes and refuses duplicate file paths; cancelled
native decrypt is stopped before cleanup. The disposable OwnerPreviewSmoke
CI harness calls the actual desktop engine, account API and Markdown workspace,
verifies two Git revisions and restores both in a clean account profile.
New CI pending; the Avalonia browse/restore UI is not exercised by this harness.

Desktop preview navigation: Account, Sync, Notes, History and Mail tabs. Pairing opens the selected workspace. New note saves never replace an existing file; editing checks the opened text before rename and refuses externally changed files. Reopen or save under a different name. The check is not a filesystem-wide transaction. Window close waits for the current operation to finish and stops the embedded daemon; forced process termination is not a recovery guarantee.
