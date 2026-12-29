# Android app for Play Store

This folder holds the Android build settings. The Android app wraps your web app
with a Trusted Web Activity (TWA). A TWA opens your real website inside the app
without a browser address bar. Your web app code does not change.

- App ID: `com.aegisguard.app`
- Website: `https://aegis-guard-sjfn.onrender.com`
- Target Android API: 36 (Android 16)
- Push: the app uses your existing Firebase web push. No new push code is needed.

## What you need on your PC

1. Java JDK 17 or newer. Check: `java -version`.
2. Android SDK with platform 36 and build tools 36. `npx @bubblewrap/cli` can
   download these for you.
3. The web app must be online. Play checks that the app opens.

## Step 1: Build the .aab file (one command)

Open cmd.exe. Run these lines one by one:

```bat
cd "C:\Users\k manoj\OneDrive\Desktop\github deploy AP\android"
.\build-aab.cmd YOUR_PASSWORD
```

`YOUR_PASSWORD` is the password you want for your signing key. Write it down.
The first run makes the key file `android.keystore` when it does not exist.
Then it builds the bundle and signs it.

Put the `.` before the file name. Windows can block a file in the current folder
without it.

Result: `android\app\build\outputs\bundle\release\app-release.aab`

That one file is what you upload to Play Console.

Keep these three safe:

- `android.keystore`
- the password
- the `.aab` file you uploaded

## Step 2: The long way (if the script fails)

Run this once. Keep the file and the password safe. You cannot change the upload
key later without a reset request.

```bat
keytool -genkeypair -v -keystore "C:\Users\k manoj\OneDrive\Desktop\github deploy AP\android\android.keystore" -alias android -keyalg RSA -keysize 2048 -validity 10000 -storepass YOUR_PASSWORD -keypass YOUR_PASSWORD -dname "CN=Aegis Guard, OU=Mobile, O=Aegis Guard, L=Chennai, ST=Tamil Nadu, C=IN"
```

### Build with Bubblewrap

```bat
cd "C:\Users\k manoj\OneDrive\Desktop\github deploy AP\android"
npx @bubblewrap/cli build -k "C:\Users\k manoj\OneDrive\Desktop\github deploy AP\android\android.keystore" --alias android -p YOUR_PASSWORD --skipPwaValidation
```

The file is `android\app-release-bundle.aab`. Upload this file to Play Console.

The first build asks two questions:

- **"Do you want Bubblewrap to install the JDK?"** Answer **Y** and press Enter.
  It downloads about 180 MB one time.
- **"Do you have the Android SDK installed?"** Answer **Y** and give the path
  `C:\Users\k manoj\AppData\Local\Android\Sdk`. Your PC already has it.

Later builds ask nothing.

Note: Bubblewrap 1.24 has a bug on Windows in its last step. It reports
`gradlew.bat is not recognized`. If you see that, use `build-aab.cmd` instead.
The Android project is already generated, so you do not need Bubblewrap again.

## Step 3: Get the app signing fingerprint

Play re-signs your app. The fingerprint of the Play key is not your key.

1. Open Play Console, then your app, then **Test and release > App integrity**.
2. Copy the **SHA-256 certificate fingerprint** of the **App signing key**.
3. Open `public\.well-known\assetlinks.json` and replace
   `REPLACE_WITH_PLAY_APP_SIGNING_SHA256` with that value.
4. Push the change and deploy.
5. Check `https://aegis-guard-sjfn.onrender.com/.well-known/assetlinks.json` in
   a browser. You must see your fingerprint.

Do this before you install the app from Play. Without it, the app shows the
browser address bar.

## Step 4: Increase the version for each new upload

Open `android\twa-manifest.json` and add 1 to `appVersionCode`. Change
`appVersionName` too, for example `1.0.1`. Then build again.

## Notes about calls and notifications

- A TWA runs inside Chrome on the phone. Camera, microphone and notifications
  use the Chrome permission prompts. Accept them in the app.
- Firebase web push already rings a locked phone when Chrome is allowed to run in
  the background. Tell testers to allow notifications for Aegis Guard and to turn
  off battery limits for Chrome.
- The free Render server sleeps. The first open can take about 50 seconds. Play
  testers may report this as a broken app. Use the paid Render plan before you
  start the 14-day test.
