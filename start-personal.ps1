# Sobe a VulnPlatform para uso pessoal em http://localhost:8080 (Windows / PowerShell).
# Na primeira execução cria .env.personal com senhas aleatórias e mostra a chave de administrador.
# Se o PowerShell bloquear o script: powershell -ExecutionPolicy Bypass -File .\start-personal.ps1
$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot

docker info *> $null
if ($LASTEXITCODE -ne 0) {
    Write-Error 'Docker não está rodando. Abra o Docker Desktop e tente de novo.'
    exit 1
}

function New-Secret([int]$length) {
    $chars = [char[]]'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789'
    $bytes = [byte[]]::new($length)
    [System.Security.Cryptography.RandomNumberGenerator]::Fill($bytes)
    -join ($bytes | ForEach-Object { $chars[$_ % $chars.Length] })
}

$envFile = '.env.personal'
if (-not (Test-Path $envFile)) {
    @(
        "POSTGRES_PASSWORD=$(New-Secret 32)"
        "API_DB_PASSWORD=$(New-Secret 32)"
        "WORKER_DB_PASSWORD=$(New-Secret 32)"
        "JWT_SIGNING_KEY=$(New-Secret 64)"
        "ADMIN_KEY=$(New-Secret 32)"
        '# Opcional, acelera muito a primeira carga: https://nvd.nist.gov/developers/request-an-api-key'
        'NVD_API_KEY='
        'NVD_FULL_LOAD=true'
        'PORT=8080'
    ) | Set-Content -Encoding ascii $envFile
    Write-Host "Criado $envFile (guarde-o; contém as senhas)."
}

docker compose -f docker-compose.personal.yml --env-file $envFile up -d --build
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$values = @{}
Get-Content $envFile | Where-Object { $_ -match '^[A-Z_]+=' } | ForEach-Object {
    $name, $value = $_ -split '=', 2
    $values[$name] = $value
}
$port = if ($values['PORT']) { $values['PORT'] } else { '8080' }

Write-Host ''
Write-Host 'Pronto:'
Write-Host "  Catálogo público:  http://localhost:$port/"
Write-Host "  Administração:     http://localhost:$port/admin.html"
Write-Host "  Chave de admin:    $($values['ADMIN_KEY'])"
Write-Host ''
Write-Host "Acompanhe a primeira carga do NVD: docker compose -f docker-compose.personal.yml --env-file $envFile logs -f worker-cve"
