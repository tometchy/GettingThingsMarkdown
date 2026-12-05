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
   For a genuinely new tenant generate an independent recovery code, export to
   paper or an independently recoverable online password manager, and paste
   it back. A real authenticated unwrap and acknowledgment from both Git
   replicas are required before pairing. Existing vaults must use the original
   recovery code. Old unscoped preview keys are not silently migrated. Preserve
   old profiles and test data separately. Confirmation does not prove offline
   storage. The development vault does not yet include mail keys or key rotation.
6. Sends changes to a server `Receive Encrypted` folder.

**Limitations and release blockers**:
- The local secret is only filesystem-permission protected. It is not yet
  integrated with the OS keyring. Development vault v1 uses independent random
  256-bit recovery, vault and folder keys, HKDF-SHA256 and AES-256-GCM bound
  to the account UUID. The server receives only a fixed-size encrypted envelope
  in gtm-vault/vault.enc. It is create-once; exact retry may finish replication.
  PDF export, mail key generations, device cryptographic authorization, production
  fencing/anti-rollback and OS keyring remain open. No real data in preview.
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
CI 47364263756 (head 0e517f5c) 7/7, real native history restore passed.
A separate X11/Avalonia routed-control scenario now covers registration, clipboard,
wrong-code gate, pairing, editor/preview, fresh login and history restore. Native
bundle/window startup passed on real x64/ARM64 runners. CI 47500509636
(10/10 PASS) also passed the full actual GUI scenario on both Docker-kind
and rootless Podman-kind on x64; full ARM64 E2E and physical owner acceptance
remain unverified.
System folder chooser and actual owner hardware/rootless environment are not tested by this harness.

Desktop preview navigation: Account, Sync, Notes, History and Mail tabs. Pairing opens the selected workspace. New note saves never replace an existing file; editing checks the opened text before rename and refuses externally changed files. Reopen or save under a different name. The check is not a filesystem-wide transaction. Window close waits for the current operation to finish and stops the embedded daemon; forced process termination is not a recovery guarantee.
