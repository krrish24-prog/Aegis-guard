@echo off
setlocal
rem Build the Play Store file (app bundle) for Aegis Guard.
rem Run from cmd.exe:  build-aab.cmd YOUR_KEYSTORE_PASSWORD

if "%~1"=="" (
  echo Usage: build-aab.cmd YOUR_KEYSTORE_PASSWORD
  echo Give the password of android.keystore. A new key is made if the file is missing.
  exit /b 1
)
set "PW=%~1"
set "ROOT=%~dp0"
set "JDK=%USERPROFILE%\.bubblewrap\jdk\rt\jdk-17.0.21.1+2"
set "SDK=%LOCALAPPDATA%\Android\Sdk"
set "SDKFWD=%SDK:\=/%"

if not exist "%JDK%\bin\java.exe" (
  echo JDK 17 not found at "%JDK%".
  echo Run: npx @bubblewrap/cli build
  echo Answer Yes to the JDK question one time. Then run this file again.
  exit /b 1
)
if not exist "%SDK%\platform-tools" (
  echo Android SDK not found at "%SDK%".
  exit /b 1
)

set "JAVA_HOME=%JDK%"
set "ANDROID_HOME=%SDK%"

echo sdk.dir=%SDKFWD%/Android/Sdk> "%ROOT%local.properties"

if not exist "%ROOT%android.keystore" (
  echo Making a new signing key. Keep android.keystore and the password safe.
  "%JDK%\bin\keytool.exe" -genkeypair -keystore "%ROOT%android.keystore" -alias android -keyalg RSA -keysize 2048 -validity 10000 -storepass %PW% -keypass %PW% -dname "CN=Aegis Guard, O=Aegis Guard, C=IN"
  if errorlevel 1 exit /b 1
)

cd /d "%ROOT%"
call "%ROOT%gradlew.bat" bundleRelease
if errorlevel 1 exit /b 1

"%JDK%\bin\jarsigner.exe" -keystore android.keystore -storepass %PW% -keypass %PW% -sigalg SHA256withRSA -digestalg SHA-256 app\build\outputs\bundle\release\app-release.aab android
if errorlevel 1 exit /b 1

echo.
echo Done. Upload this file to Play Console:
echo %ROOT%app\build\outputs\bundle\release\app-release.aab
endlocal
