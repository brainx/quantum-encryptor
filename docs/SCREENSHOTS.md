# Application Screenshots

These screenshots were captured from the local web app with the native cryptographic backend, sample files and disposable demonstration key pairs. The browser checks use the real API. All fingerprints shown here belong to demonstration keys.

## Custom Web Encrypt Workflow

In **Encrypt → Single**, the expected fingerprint matches the selected public key. Obtain the expected value from the owner over a separate trusted channel. Both the interface and backend reject a mismatch before encryption. Choose **Review encryption** to check the output name and full recipient fingerprint, then **Encrypt file** to start.

![Custom web encrypt workflow with an expected recipient fingerprint matching the public key](screenshots/custom-web-encrypt-workflow.png)

## Multiple recipients

Choose **Add recipient** or select several public keys together. You can also use **Address book** to [choose verified people or groups](../README.md#recipient-address-book) in this tab. The browser check encrypts the sample on the mobile layout and verifies that both recipients independently recover the original bytes.

<a href="screenshots/custom-web-multiple-recipients.png"><img src="screenshots/custom-web-multiple-recipients.png" width="70%" alt="Desktop view with two recipient keys and matching fingerprints"></a>
<a href="screenshots/custom-web-multiple-recipients-mobile.png"><img src="screenshots/custom-web-multiple-recipients-mobile.png" width="26%" alt="Mobile view of the same two recipient keys"></a>

## Group selection and review

These two keys were checked against the public fingerprints of the generated demo pairs. The review shows the full fingerprints and the output name before the file is encrypted.

<a href="screenshots/custom-web-address-book.png"><img src="screenshots/custom-web-address-book.png" width="70%" alt="Two verified group members selected from the address book"></a>
<a href="screenshots/custom-web-mobile-review.png"><img src="screenshots/custom-web-mobile-review.png" width="26%" alt="Final mobile review of both public key fingerprints"></a>

## Batch verification

A failed file appears alongside the successful results. The report contains filenames and public fingerprints.

<a href="screenshots/custom-web-batch-verification.png"><img src="screenshots/custom-web-batch-verification.png" width="70%" alt="Batch results with two authenticated files and one failure"></a>
<a href="screenshots/custom-web-mobile-batch-verification.png"><img src="screenshots/custom-web-mobile-batch-verification.png" width="26%" alt="Mobile batch results and report download"></a>

## Large-file Encryption Result

After **Encrypt → Large file** finishes, choose **Download result** before the job expires. The native browser check also decrypts the result and compares the recovered bytes with the sample input.

![Completed large-file encryption with an explicit download and temporary-file cleanup](screenshots/custom-web-large-file-result.png)

## Custom Web Mobile Inspect

Open the navigation menu and choose **My keys → Inspect key**. Select a public PEM and expand **Technical details** to see its full fingerprint and other key metadata.

![Custom web mobile key inspection workflow](screenshots/custom-web-mobile-inspect.png)

## Refreshing the Images

Build and start the app using the [README setup instructions](../README.md), with native encryption available. In a second terminal run:

```bash
npm run ui-native -- --screenshots
```

This runs the native workflow checks and refreshes the desktop and mobile images. It also captures batch verification results. Captured pages undergo automated accessibility and horizontal-overflow checks. Private keys and sample payloads live in an automatically cleaned temporary directory. No private PEM or password appears in the images. Set `UI_SCREENSHOT_DIR` to capture in a different folder. `UI_NATIVE_URL` selects another local app URL. If the installed Playwright browser is unavailable, `UI_BROWSER_EXECUTABLE` can select an existing compatible Chromium executable.
