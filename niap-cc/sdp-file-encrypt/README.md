# Android SDP File Encryption Demo

## 1. Project Overview

This project provides an Android file encryption core library (`encryption-lib`) alongside a demonstration application (`locked-device-demo`). It is designed to demonstrate and compare different file encryption strategies, focusing on compliance with the **NIAP Mobile Device Fundamentals Protection Profile (MDF PP) Version 3.3**. Note that while the project is structured as a generic library, implementations of manual or unsafe patterns (such as `RawKeyProvider`) are kept for demonstration and educational purposes.

The primary goal is to compare distinct `EncryptionProvider` implementations:
- **`RawHybridKeyProvider`**: The **NIAP-compliant** reference implementation. It uses raw JCA primitives to strictly control key memory lifecycles (zeroization) and supports secure lock-state operations.
- **`HybridKeyProvider`**: A standard implementation using **Google Tink's Hybrid Encryption** (ECIES). While it is theoretically capable of meeting most requirements, strict memory zeroization (`FCS_CKM_EXT.4`) depends entirely on the Tink library's internals. Therefore, a completely compliant implementation is not provided.
- **`RawKeyProvider`**: A manual implementation using raw Android JCA APIs. It was an earlier candidate, but due to the difficulty of satisfying the strict NIAP requirements, a complete implementation is not provided.

## 2. Security Architecture & Compliance

This library is designed to meet the strict security requirements of the **NIAP Mobile Device Fundamentals Protection Profile (MDF PP) Version 3.3**.

### Key Implementation: `RawHybridKeyProvider`
Unlike standard high-level wrappers, our `RawHybridKeyProvider` uses raw JCA primitives to ensure full control over the key lifecycle, specifically addressing memory zeroization requirements.

* **Algorithm**: Envelope encryption with AES-256-GCM. The DEK is wrapped by a KEK that is established in one of two ways:
    * **Device locked / before first unlock**: ECDH P-521 against a cached public key + HKDF-SHA512 with a random per-file salt (envelope `0x02`).
    * **Device unlocked** (default mode `SYMMETRIC_AFTER_UNLOCK`): the DEK is wrapped with AES-256-GCM by an `UnlockedDeviceRequired` AES-256 key inside Android Keystore (envelope `0x03`). The DEK passes through keystore2 and the KeyMint HAL, so leftovers in those OS processes are possible until the OS zeroizes them.
    * Optional mode `ECDH_ONLY`: every file uses envelope `0x02`, also while unlocked, and nothing is re-wrapped. Keystore never receives a DEK, but the symmetric re-encryption of FDP_DAR_EXT.2.4 is not performed.
* **Compliance Features**:
    * **FCS_CKM_EXT.4 (Key Destruction)**: Explicitly zeroes out (overwrites) plain-text DEKs, KEKs and shared secrets in volatile memory immediately after use via `finally` blocks. As a workaround for missing zeroization in keystore2 / the KeyMint HAL, each Keystore operation that returns secret material is followed by dummy operations that overwrite the leftover response buffers. Standard high-level libraries often rely on Garbage Collection, which is insufficient for PP compliance.
    * **FDP_DAR_EXT.2 (Locked State Operation / Data at Rest)**: Fully and correctly implemented. Supports encryption even when the device is locked (AFU/BFU) by leveraging a cached public key configuration, while keeping the private key securely hardware-backed in the TEE. It also includes `FDP_DAR_EXT.2.4` re-wrapping: after unlock, files written while locked are moved to the symmetric envelope by a directory sweep, or automatically when the file is first read (`rewrapOnRead`, enabled by default).
    * **FCS_CKM_EXT.2 (Key Generation)**: Uses `SecureRandom` for generating ephemeral Data Encryption Keys (DEKs).
    * **FCS_STG_EXT.2 (Key Storage)**: Implements Envelope Encryption where DEKs are wrapped by a TEE-backed Key Encryption Key (KEK).

## 3. Key Components

### `EncryptionProvider` Implementations

#### `RawHybridKeyProvider` (Compliant)
- **Strategy**: A robust two-tier envelope encryption designed for Common Criteria evaluation.
- **Long-term keys** (both in `AndroidKeyStore`): an `EC` P-521 key pair for key agreement (`unlockedDeviceRequired`, default `true`) and an AES-256-GCM wrapping key (always `unlockedDeviceRequired`; not created in `ECDH_ONLY`). Each key policy (see below) has its own pair of keys, because Keystore key attributes cannot change after creation.
- **KEK (Key-Encrypting Key)**: for `0x02`, a per-file 256-bit key derived from the ECDH shared secret with HKDF-SHA512 and a random salt; for `0x03`, the AES-256 key inside Keystore.
- **Envelope identifiers** (first byte after the `EHBR` header): bits 5-0 identify the algorithm suite and bits 7-6 the key policy.
    - Suite `0x02`: asymmetric ECDH (locked writes; every write in `ECDH_ONLY`). Suite `0x03`: symmetric Keystore AES-GCM (unlocked writes and re-wrapped files).
    - Policy `00`: `UnlockedDeviceRequired` (bytes `0x02`, `0x03`; all files written before key policies existed). Policy `01`: user authentication (bytes `0x42`, `0x43`).
    - Policy `10` is reserved, and policy `11` and suite `0x3F` are reserved as extension markers. These values, unused suites, and layouts of earlier development versions are rejected. The whole byte is authenticated (part of the AAD of the DEK wrap), so changing the policy bits makes the file unreadable.
    - **Key identifier** (8 bytes after the format byte, also part of the AAD of the DEK wrap): derived from the recipient public key for the asymmetric envelope, and a random identifier stored when the AES key is created for the symmetric envelope. When a file cannot be decrypted because its key no longer exists on the device (deleted, or created again under the same alias), reads throw `ProtectedDataKeyLostException` and sweeps count the file in `SweepResult.unrecoverable`, without Keystore operations for the asymmetric envelope. A modified file whose key still exists is reported as a decryption failure, not as a lost key. The identifier cannot be authenticated without the key, so apps should ask the user before deleting such files.
- **Key policy** (`EncryptionManager(keyPolicy = ...)`, FIA_UAU_EXT.1):
    - `RawHybridKeyPolicy.UnlockedDeviceRequired` (default): the keys can be used only while the device is unlocked.
    - `RawHybridKeyPolicy.UserAuthentication(timeoutSeconds)`: in addition, the keys can be used only within `timeoutSeconds` after the user authenticated with the device credential or a strong biometric (unlocking the device counts). Needs a secure lock screen.
    - Writing never needs the authentication: without it, data is written in the asymmetric envelope (`0x42`) and re-wrapped to `0x43` later.
    - Files of the other policy stay readable and are moved to the configured policy by the next re-wrap (sweep or read). Both policies' conditions apply during that move.
    - Reading data whose key cannot be used now throws `ProtectedDataUnavailableException` with the reason `LOCKED` (retry after unlock) or `AUTHENTICATION_REQUIRED` (let the user authenticate, for example with `BiometricPrompt` allowing the device credential, then retry). Sweeps report such files in `SweepResult.deferred`, and stop when the configured key cannot be used now.
- **DEK (Data-Encapsulating Key)**: An ephemeral `AES-256-GCM` key generated via `SecureRandom` for each file.
- **Content**: AES-256-GCM over 64 KiB segments (STREAM construction). The nonce of each segment is a 7-byte random prefix from the envelope header, the segment index, and a last-segment flag, so reordered, removed, truncated, or appended segments are detected. The stream APIs therefore use constant memory, and each segment is verified before its plaintext is returned. Files written before segmented content (one GCM operation over the whole file) are rejected.
- **Lock-State Behavior**:
    - **Encryption**: Supported in locked state. Uses a pre-shared/cached Public Key to wrap the ephemeral DEK without accessing the Keystore.
    - **Decryption**: Fails securely when locked (`ProtectedDataUnavailableException`, reason `LOCKED`). Requires the device to be unlocked (and, with the user-authentication policy, a recent authentication) to use the private key in the TEE for unwrapping.
- **Memory Safety**: Implements explicit zeroization of sensitive byte arrays immediately after use.

#### `HybridKeyProvider` (Tink Standard)
- **Strategy**: Two-tier envelope encryption using the **Google Tink** library.
- **KEK**: An `AES` key stored in the `AndroidKeyStore`.
- **DEK**: A Tink-managed ECIES keyset.
- **Note**: This implementation demonstrates the standard usage of Tink's Hybrid primitives. While secure for general use, it abstracts memory management, making it difficult to prove strict compliance with NIAP's volatile memory zeroization requirements (`FCS_CKM_EXT.4`). Since explicit zeroization would require modifying Tink itself, a fully compliant implementation is not provided.

#### `RawKeyProvider` (JCA Adapter)
- **Strategy**: A manual implementation wrapping standard Android JCA APIs (`Cipher`, `AndroidKeyStore`) into the Tink `Aead` interface.
- **Algorithm**: `AES/GCM/NoPadding`.
- **Behavior**: Generates software-backed keys and imports them into the Keystore.
- **Purpose**: Demonstrates how to adapt raw platform APIs to a common interface without using the full Tink library features. It was an earlier candidate for the final implementation, but structural challenges in meeting strict compliance requirements mean a complete, NIAP-compliant version is not provided.

### Core Library (`encryption-lib`)
- Contains all core encryption logic, including the `EncryptionManager` (the facade API) and the various `EncryptionProvider` implementations. 
- Some providers, like `RawKeyProvider`, represent specific historic or anti-pattern strategies and are deliberately retained to serve as test cases and comparative examples.

### Current Limitations
- **Android 12 (API 31) or later** (`minSdk = 31`): `RAW_HYBRID` uses Android Keystore key agreement (`KeyProperties.PURPOSE_AGREE_KEY`).
- **Size of one file**: the stream APIs (`encryptToFileStream`, `decryptFromFileStream`) process the content segment by segment with constant memory (measured on a Pixel 8: a heap peak of at most 6 MB for files of 8 to 64 MB, against about 3 times the file size before). The in-memory APIs (`encryptToFile`, `decryptFromFile`) hold the whole file in memory. A write through `encryptToFile` larger than `maxBufferedPlaintextBytes` (an `EncryptionManager` parameter; default 1/16 of the app's Java heap limit and at least 4 MB, which is 16 MB with the common 256 MB limit) throws `ProtectedDataTooLargeException` and leaves no file, instead of running the app out of memory. Use the stream APIs for large files, including data received while the device is locked. If a stream write fails, the partial file cannot be decrypted and should be deleted (`encryptFile` uses a temporary file for this).
- **User-authentication key policy**: only timeout-based authentication (at least 1 second) is supported, not authentication for every operation, so that sweeps can process many files after one authentication. The timeout is fixed when the keys are created. `ECDH_ONLY` never re-wraps, so it does not move files between policies.
- **Secure lock screen (PIN, pattern, or password)**: what happens when there is none, and when it is removed or set again. Measured on a Pixel 8 with Android 17; the Android 12 to 14 behavior is from the platform documentation of `setUnlockedDeviceRequired`. Biometrics also need a PIN, pattern, or password, so "no secure lock screen" means no biometrics either. The NIAP evaluated configuration always has a password.

  | Key policy | No secure lock screen | Lock screen removed | Lock screen set again |
  |---|---|---|---|
  | `UnlockedDeviceRequired` (default), Android 15 and higher | Works. The device is never considered locked, so files are always readable while the device runs (only file-based encryption protects them) and new files use the symmetric envelope. | Keys are kept; all files stay readable. | Keys are kept; the unlocked-only protection applies again without new keys. |
  | `UnlockedDeviceRequired`, Android 12 to 14 | The keys cannot be created (the `EncryptionManager` constructor throws), because of platform bugs fixed in Android 15. | Android deletes the keys: all files become unreadable. | New keys are created; earlier files stay unreadable. |
  | `UserAuthentication` (all versions) | The keys cannot be created: the constructor throws (`InvalidAlgorithmParameterException`, "Secure lock screen must be enabled to create keys requiring user authentication"). | Android deletes the keys of this policy: its files become unreadable. | New keys are created and new files use them; files of the deleted keys stay unreadable. |

  A file whose key was deleted, or created again, throws `ProtectedDataKeyLostException` and counts as `unrecoverable` in sweeps (not as `failed` or `remaining`). The library never encrypts to the cached public key of a deleted key pair: a write while locked first creates the key pair again, or fails if that is not possible now (the user-authentication policy without a secure lock screen), so that no new file is written that can never be decrypted.
- **Re-wrap cost**: re-wrapping a file written while locked takes about one second, because of the Keystore residue workaround (the re-wrap itself streams the file and needs little memory). `sweepAndRewrapDirectory(dir, maxDurationMs)` processes a large backlog over several sweeps, and files opened in between are re-wrapped on read. `pendingRewrap(dir)` reports the files that are left, for example as a quota for data received while locked.
- **Memory residue in OS components**: the workaround for keystore2 and the KeyMint HAL overwrites leftover buffers but cannot guarantee that none remain; a complete fix needs changes in the OS. Copies that the platform makes in the app's Java heap (inside the Keystore JCA provider) are released by an explicit garbage collection that the library runs about one second after each key operation.

### Demo Application (`locked-device-demo`)
- Contains a `MainActivity` that provides a UI to run encryption/decryption tests for each provider, both in unlocked and locked states, and to display the results.
- Includes a `DeviceAdminReceiver` required to programmatically lock the screen for the "Lock & Test" feature. The user must grant Device Administrator permissions to the app for this functionality to work.

## 4. How to Build and Run

1. Clone the repository.
2. Open the project in a recent version of Android Studio.
3. Build and run the app on an emulator or a physical device.
4. Use the buttons on the screen to test each encryption provider.
5. To use the "Lock & Test" feature, you may need to grant Device Administrator permissions to the app via the device's settings.

## 5. Security Verification Procedure (Direct Boot & Authentication)

This section describes how to verify the application's compliance with **FDP_DAR_EXT.2** (Encryption in Locked State) and **FIA_UAU_EXT.1** (Authentication for Decryption) using the included Test Harness.

### Prerequisites
* Android Device running Android 8.0+ (Pixel device recommended).
* Screen Lock (PIN/Pattern/Password) **MUST** be set up.
* ADB tool installed and authorized.

### Verification Steps

**Step 1: Install and Initialize**
1.  Install the application (`app-debug.apk`) on the target device.
2.  Launch the app once and ensure the screen is unlocked to allow initial key generation.
3.  Force stop the app to clear memory state:
    ```bash
    adb shell am force-stop com.android.niapsec
    ```

**Step 2: Reboot into "Before First Unlock" (BFU) State**
1.  Reboot the device using ADB or the power button.
    ```bash
    adb reboot
    ```
2.  **CRITICAL:** When the device boots up, **DO NOT enter your PIN/Password**.
    * The device must remain in the "Locked" state.
    * Verify the state using:
      ```bash
      adb shell dumpsys activity | grep "mUserUnlocked"
      ```
      *Expected Output:* `mUserUnlocked=false`

**Step 3: Execute the Test Harness**
Trigger the diagnostic receiver via ADB. This component is marked as `directBootAware` and will run even when the user is locked.

1.  Start log monitoring in a terminal:
    ```bash
    adb logcat -c
    adb logcat -s DirectBootTest
    ```

2.  In a separate terminal, send the test broadcast:
    ```bash
    adb shell am broadcast -a com.android.niapsec.ACTION_TEST_CRYPTO -n com.android.niapsec/.demo.DirectBootTestReceiver
    ```

**Step 4: Verify Pass/Fail Criteria (Log Analysis)**

Check the log output for the following verification points:

#### A. Environment Validation
* `User State: LOCKED (BFU State)` -> **MUST** be Locked.
* `Storage Context: Device Protected (DE)` -> **MUST** use DE storage.

#### B. RawHybridKeyProvider (JCA Implementation)
* `[RawHybrid_JCA] Attempting Encryption...`
* `[RawHybrid_JCA] SUCCESS: Encryption completed.` -> **PASS (FDP_DAR_EXT.2 Satisfied)**
    * *Rationale:* Public Key was successfully retrieved from DE storage and used for encryption.
* `[RawHybrid_JCA] Attempting Decryption...`
* `[RawHybrid_JCA] SUCCESS: Decryption failed as expected during lock.` -> **PASS (FIA_UAU_EXT.1 Satisfied)**
    * *Rationale:* Access to the Private Key (Android Keystore) was correctly blocked by the OS because the user is not authenticated.

#### C. HybridKeyProvider (Tink Implementation)
* `[Hybrid_Tink] Attempting Encryption...`
* `[Hybrid_Tink] SUCCESS: Encryption completed.` -> **PASS (FDP_DAR_EXT.2 Satisfied)**
* `[Hybrid_Tink] Attempting Decryption...`
* `[Hybrid_Tink] SUCCESS: Decryption failed as expected during lock.` -> **PASS (FIA_UAU_EXT.1 Satisfied)**

---

### Step 5: Verify "After First Unlock" (AFU) Behavior (Optional)
1.  Unlock the screen (enter PIN).
2.  Run the broadcast command again:
    ```bash
    adb shell am broadcast -a com.android.niapsec.ACTION_TEST_CRYPTO -n com.android.niapsec/.demo.DirectBootTestReceiver
    ```
3.  Verify logs:
    * `User State: UNLOCKED (AFU State)`
    * `SUCCESS: Decryption succeeded and data matches.` -> **PASS** (Normal operation restored).


## 6. Testing Guide

### 1. Symmetric Encrypt → Symmetric Decrypt

Verifies normal encryption and decryption when the device is unlocked.

1. Tap **Test File**
2. Tap **Check Status** — file should show `Symmetric 0x03`
3. Tap the file entry to decrypt and verify the plaintext

### 2. Asymmetric Encrypt → Sweep → Symmetric Decrypt

Verifies that files encrypted while locked are re-wrapped to symmetric after unlock.

1. Tap **Lock & Test** (device will lock and encrypt with asymmetric key)
2. Unlock the device and return to the app
3. Tap **Check Status** — file should show `Symmetric 0x03` (sweep ran automatically on unlock)
4. Tap the file entry to decrypt and verify the plaintext

### 3. Asymmetric Encrypt → Asymmetric Decrypt (Sweep Disabled)

Verifies that asymmetric-encrypted files remain unchanged and can still be decrypted without sweep.

1. Open the 3-dot menu in the top bar
2. Uncheck **Enable DAR_EXT.2.4 sweep**
3. Tap **Lock & Test** (device will lock and encrypt with asymmetric key)
4. Unlock the device and return to the app
5. Tap **Check Status** — file should show `Asymmetric 0x02` (sweep is disabled; in this demo, re-wrap on read is disabled together with the sweep)
6. Tap the file entry to decrypt and verify the plaintext


## 7. License

Copyright 2026 The Android Open Source Project

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.