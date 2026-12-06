param(
    [string]$Target = "tests/member2"
)

if (-not (Get-Command uv -ErrorAction SilentlyContinue)) {
    $env:Path = "C:\Users\nived\.local\bin;$env:Path"
}

uv run pytest $Target -v
exit $LASTEXITCODE
