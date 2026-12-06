# Add the locally built liboqs shared library to this PowerShell session.
# The Python package also configures this automatically; this script is useful
# when running the oqs bindings directly.
$repo = Split-Path -Parent $PSScriptRoot
$env:OQS_INSTALL_PATH = Join-Path $repo "vendor\liboqs-install"
$env:PATH = "$env:OQS_INSTALL_PATH\bin;$env:PATH"
Write-Host "OQS_INSTALL_PATH=$env:OQS_INSTALL_PATH"
Write-Host "Activate the virtual environment with: $repo\.venv\Scripts\Activate.ps1"
