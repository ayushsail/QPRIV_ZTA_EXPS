@echo off
setlocal enabledelayedexpansion

rem Build a minimal liboqs containing the standardized ML-KEM and ML-DSA
rem parameter sets used by QPriv-ZTA. Run from a normal PowerShell/cmd shell;
rem this script initialises the Visual Studio 2019 x64 developer environment.

set "REPO=%~dp0.."
for %%I in ("%REPO%") do set "REPO=%%~fI"

set "VCVARS=C:\Program Files (x86)\Microsoft Visual Studio\2019\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
if not exist "%VCVARS%" (
  echo ERROR: vcvars64.bat not found at "%VCVARS%"
  exit /b 1
)

call "%VCVARS%"
if errorlevel 1 exit /b 1

set "PATH=%REPO%\.venv\Scripts;%PATH%"
set "LIBOQS_SRC=%REPO%\vendor\liboqs"
set "LIBOQS_BUILD=%REPO%\vendor\liboqs-build"
set "LIBOQS_INSTALL=%REPO%\vendor\liboqs-install"

if not exist "%LIBOQS_SRC%\CMakeLists.txt" (
  echo ERROR: liboqs source not found at "%LIBOQS_SRC%"
  exit /b 1
)

cmake -S "%LIBOQS_SRC%" -B "%LIBOQS_BUILD%" -G Ninja ^
  -DCMAKE_BUILD_TYPE=Release ^
  -DCMAKE_INSTALL_PREFIX="%LIBOQS_INSTALL%" ^
  -DBUILD_SHARED_LIBS=ON ^
  -DOQS_BUILD_ONLY_LIB=ON ^
  -DOQS_USE_OPENSSL=OFF ^
  -DOQS_MINIMAL_BUILD="KEM_ml_kem_512;KEM_ml_kem_768;KEM_ml_kem_1024;SIG_ml_dsa_44;SIG_ml_dsa_65;SIG_ml_dsa_87"
if errorlevel 1 exit /b 1

cmake --build "%LIBOQS_BUILD%" --target install --parallel
if errorlevel 1 exit /b 1

echo.
echo liboqs installed to "%LIBOQS_INSTALL%"
dir /b "%LIBOQS_INSTALL%\bin"
exit /b 0
