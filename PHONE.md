# Approve a single field from Android

A Mac process requests a configured alias. You check the request on your phone and approve it with a strong biometric, or deny it. Only the original local connection can receive the field. The request expires after **90 seconds**, including the Connect lookup. A failed lookup consumes the approval.

**Expiry limits access through this gate.** A password, key or token from 1Password keeps its original lifetime. The recipient can copy or retain it. To enforce short-lived credentials beyond the gate, use a provider that issues expiring credentials.

## Before you start

- Use Android 12 or later with an enrolled strong biometric and hardware-backed [Android Keystore](https://developer.android.com/privacy-and-security/keystore) support. Use a phone and APK you trust. The app checks the key and hardware authentication locally. The Mac does not verify remote hardware attestation.
- Reserve a private IPv4 address for the Mac on your home network. Connect the phone to the same subnet, with Wi-Fi client isolation off. Keep both clocks synchronised. Allow TCP 9443 from that subnet only. Never forward the port or expose it through a proxy, tunnel or relay.
- Run the gate and [1Password Connect](https://developer.1password.com/docs/connect/get-started/) under trusted service accounts separate from the requesting agent. Give Connect read-only access to the smallest suitable vault. Protect the gate executable, service environment, policy, state, Connect data, container control socket and their parent directories against changes or access by the agent. A user with control of the service, access to the Connect token or another route into the vault can bypass approval. A same-user setup is suitable for testing only.
- Disable any legacy Telegram gate, old daemon or independent 1Password access available to the agent for these items. This command has no Telegram handler, session, approval window, cache, SSH agent or MCP endpoint. Use its CLI directly.
- Configure [Connect TLS](https://developer.1password.com/docs/connect/server-configuration/) with a private key and full certificate chain via `OP_TLS_KEY_FILE` and `OP_TLS_CERT_FILE`. Bind the published HTTPS port to loopback only. The certificate must include the loopback IP as a subject alternative name and chain to a CA trusted by the gate account. The gate accepts a literal loopback IP and explicit port, ignores HTTP proxies and refuses redirects. For a trusted local test with a dummy Connect server only, use `http://127.0.0.1:8080` with `serve -allow-http-loopback`. Another process could otherwise take over that port and steal the Connect token.

## Build and install

Use the [phone release](https://github.com/HighKo/secret-gate/releases/tag/phone-v0.1.0) or build from this checkout. Run `go build -o phone-gate ./cmd/phone-gate` with the Go toolchain from `go.mod`. Install the binary in a trusted location on the Mac. Install the APK on the phone after verifying its source and signature.

To build your own APK, set `JAVA_HOME` to JDK 17 or later and `ANDROID_HOME` to an Android SDK containing platform 35 and Build Tools 36.0.0. Use a private APK signing keystore and retain it for updates. This is separate from the approval key created on the phone.

```sh
export APK_KEYSTORE="$HOME/.android/phone-gate-release.p12"
# First build only, if you need a signing keystore
keytool -genkeypair -storetype PKCS12 -keystore "$APK_KEYSTORE" \
  -alias approver -keyalg RSA -keysize 3072 -validity 3650 -dname "CN=Secret Gate"
android/build-apk.sh
adb install -r android/build/secret-gate-approver.apk
```

## Pair once at home

1. On the Mac, as the gate account, run `phone-gate pair -home 192.168.1.23/24`. Substitute your actual interface IP and prefix, including the host portion. The listener runs for two minutes and refuses to overwrite a pairing.
2. Open **Secret Gate** on the phone. Allow precise location while using the app and turn on Location. Android uses this permission for the access point’s [BSSID](https://developer.android.com/reference/android/net/wifi/WifiInfo#getBSSID()). The app keeps that identifier on the phone and does not request GPS coordinates.
3. Enter the Mac IP and the 32 hexadecimal characters from the trusted terminal. This pins the first 128 bits of the gate certificate’s SHA-256 digest. Leave the app open. When prompted on the Mac, enter the 12 characters shown on the phone to confirm the public key and polling credential. Abort unexpected pairing attempts.
4. The gate stores its TLS private key, certificate, home network, phone public key and a hash of the polling credential in `~/.config/phone-gate/pair.json` (0600 in a 0700 directory). The app keeps the gate pin, address, access point identifier and polling credential in private preferences with backup disabled. That credential permits viewing metadata and denying requests. Approval requires a separate P-256 signature from the phone’s non-exportable key. Vault values, vault password and Connect token never go to the app.

## Serve an allowlist

Keep `policy.json` in the gate account’s private state directory. Each alias maps to exactly one vault ID, item ID and field ID from [Connect](https://developer.1password.com/docs/connect/api-reference/). Replace the example IDs. Titles and field labels are never searched.

```json
{
  "deploy-staging": {
    "vault": "replaceWithVaultID",
    "item": "replaceWithItemID",
    "field": "password"
  }
}
```

For separate users, have an administrator prepare a directory such as `/var/run/phone-gate` owned by the gate account, group `gateclients`, mode 0750. Both accounts should belong to that group. Only the gate account should control the directory. Provide `OP_CONNECT_TOKEN` through the gate service’s protected environment. Keep it out of shell history and the agent’s environment.

```sh
export OP_CONNECT_HOST=https://127.0.0.1:8443
phone-gate serve -policy "$HOME/.config/phone-gate/policy.json" \
  -socket /var/run/phone-gate/gate.sock -group gateclients
```

The shared socket is mode 0660. Without `-group` it is mode 0600. For a same-account test, omit both `-group` and `-socket` and use the default socket in the state directory. Use the same `-state DIR` for pairing and serving if you change the default.

## Make a request

Run as the requesting user. Put flags before the alias. This example checks that a value arrived without printing it.

```sh
phone-gate exec -socket /var/run/phone-gate/gate.sock \
  -reason 'Validate staging access' -env DEPLOY_TOKEN deploy-staging \
  sh -c 'test -n "$DEPLOY_TOKEN"'
```

Open the app or tap **Check requests**. There is no background polling or push service. Compare the 12-character request reference on the Mac with the phone. Check the alias, field, vault and item IDs and the requester-supplied reason. Select **Approve once** and complete the biometric prompt, or **Deny**. Reasons use 1–160 printable ASCII characters. Never put secrets in them.

- `exec` passes the field as an environment variable to the requested program. Its descendants can inherit it. The program and reason are under the requester’s control. This approval authorizes release of the field and does not constrain how it is used.
- `phone-gate get -socket /var/run/phone-gate/gate.sock -reason 'Use staging API' deploy-staging` writes the raw value to standard output without a newline. Only use this with a trusted consumer. Avoid terminals, transcripts and agent logs.
- Only one request can be pending. Each signature covers a protocol label, gate pin, random 256-bit request ID, expiry, alias, vault, item, field and reason. The gate retrieves the full item from Connect only after validating the signature. It checks the returned vault and item IDs and releases exactly one nonempty field matching the approved ID. A disconnected request, denial, timeout, failure or restart requires a fresh request.

## Home Wi-Fi and recovery

The gate listens on the paired private IPv4 address and checks the actual peer subnet. The app binds each HTTPS exchange to active, directly connected Wi-Fi. It refuses VPNs, cellular, a hidden access point identifier, a different access point or the wrong TLS certificate. Mesh roaming and band switching can change the BSSID. Return to the paired access point or pair again. These checks reduce accidental use elsewhere. They cannot prove physical presence against spoofed access points, bridged networks or compromised devices.

To revoke access, stop the service. Remove the affected alias and restart to apply a policy change. If the phone is lost, the paired IP changes, the two-year gate certificate expires or the biometric key is invalidated, retire the old state and pair into a fresh private directory using `-state`. On the phone, **Forget this Mac** deletes the signing key. Never restart a retired pairing. Rotate any credentials already disclosed if needed.

## Verification

Run `go test -race ./cmd/phone-gate` and `go vet ./cmd/phone-gate`. For a device check, use a disposable Connect item. Verify that cancelling the biometric prompt, denying the request, leaving Wi-Fi, timing out and requesting a second field all prevent reuse. Then approve one request and check the receiving program’s exit code. An emulator or a software test key cannot demonstrate real hardware biometric protection.
