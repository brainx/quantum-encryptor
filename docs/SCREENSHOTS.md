# Application Screenshots

These screenshots were captured from the local web app with the native cryptographic backend, sample files and disposable demonstration key pairs. The browser checks use the real API. All fingerprints shown here belong to demonstration keys.

## Custom Web Encrypt Workflow

The demonstration expected fingerprint matches the selected public key. Both the interface and backend reject a mismatch before encryption. In real use, obtain the expected value through an independently authenticated channel. Equality identifies the same key; it does not certify the recipient's identity.

![Custom web encrypt workflow with an expected recipient fingerprint matching the public key](screenshots/custom-web-encrypt-workflow.png)

## Multiple recipients

Choose **Add recipient** or select several public keys together. Each person can open the same encrypted file using their own private key. The browser check encrypts the sample on the mobile layout and verifies that both recipients independently recover the original bytes.

<a href="screenshots/custom-web-multiple-recipients.png"><img src="screenshots/custom-web-multiple-recipients.png" width="70%" alt="Desktop view with two recipient keys and matching fingerprints"></a>
<a href="screenshots/custom-web-multiple-recipients-mobile.png"><img src="screenshots/custom-web-multiple-recipients-mobile.png" width="26%" alt="Mobile view of the same two recipient keys"></a>

## Large-file Encryption Result

A real completed encryption job retains its result for an explicit download. The native browser check also decrypts it and compares the recovered bytes with the sample input.

![Completed large-file encryption with an explicit download and temporary-file cleanup](screenshots/custom-web-large-file-result.png)

## Custom Web Mobile Inspect

![Custom web mobile key inspection workflow](screenshots/custom-web-mobile-inspect.png)

## Refreshing the Images

Build and start the app using the [README setup instructions](../README.md), with native encryption available. In a second terminal run:

```bash
npm run ui-native -- --screenshots
```

This runs the native workflow checks and refreshes the desktop and mobile images. It also captures batch verification results. Captured pages undergo automated accessibility and horizontal-overflow checks. Private keys and sample payloads live in an automatically cleaned temporary directory. No private PEM or password appears in the images. Set `UI_SCREENSHOT_DIR` to capture in a different folder. `UI_NATIVE_URL` selects another local app URL. If the installed Playwright browser is unavailable, `UI_BROWSER_EXECUTABLE` can select an existing compatible Chromium executable.
