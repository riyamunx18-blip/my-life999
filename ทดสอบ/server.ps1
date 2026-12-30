$ErrorActionPreference = 'Stop'
$Root = $PSScriptRoot
$UsersFile = Join-Path $Root 'users.json'
$TodosFile = Join-Path $Root 'todos.json'
$SessionCookie = 'todo_session'
$Sessions = @{}
$Listener = [System.Net.HttpListener]::new()
$Listener.Prefixes.Add('http://127.0.0.1:5501/')

function Read-JsonFile([string]$Path, [object]$Default) {
    if (-not (Test-Path -LiteralPath $Path)) { return $Default }
    try { return (Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json) }
    catch { return $Default }
}

function Write-JsonFile([string]$Path, [object]$Value) {
    $temp = "$Path.tmp"
    $Value | ConvertTo-Json -Depth 20 | Set-Content -LiteralPath $temp -Encoding UTF8
    Move-Item -LiteralPath $temp -Destination $Path -Force
}

function Password-Hash([string]$Password, [byte[]]$Salt) {
    $derive = [System.Security.Cryptography.Rfc2898DeriveBytes]::new(
        [Text.Encoding]::UTF8.GetBytes($Password), $Salt, 200000,
        [System.Security.Cryptography.HashAlgorithmName]::SHA256
    )
    try { return [Convert]::ToBase64String($derive.GetBytes(32)) }
    finally { $derive.Dispose() }
}

function Constant-Time-Equals([byte[]]$Left, [byte[]]$Right) {
    if ($Left.Length -ne $Right.Length) { return $false }
    $difference = 0
    for ($i = 0; $i -lt $Left.Length; $i++) {
        $difference = $difference -bor ($Left[$i] -bxor $Right[$i])
    }
    return $difference -eq 0
}

function Random-Bytes([int]$Count) {
    $bytes = [byte[]]::new($Count)
    $rng = New-Object -TypeName System.Security.Cryptography.RNGCryptoServiceProvider
    try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
    return $bytes
}

function Ensure-DevUser {
    $users = Read-JsonFile $UsersFile @{}
    if ($null -eq $users.dev) {
        $password = [Environment]::GetEnvironmentVariable('DEV_PASSWORD')
        if ([string]::IsNullOrWhiteSpace($password) -or $password.Length -lt 8) {
            throw 'ต้องตั้ง DEV_PASSWORD อย่างน้อย 8 ตัวอักษร'
        }
        $salt = Random-Bytes 16
        $users = [ordered]@{
            dev = [ordered]@{
                role = 'DEV'
                salt = [Convert]::ToBase64String($salt)
                hash = Password-Hash $password $salt
            }
        }
        Write-JsonFile $UsersFile ([pscustomobject]$users)
    }
}

function Get-Body([System.Net.HttpListenerRequest]$Request) {
    $reader = [IO.StreamReader]::new($Request.InputStream, $Request.ContentEncoding)
    try { return ($reader.ReadToEnd() | ConvertFrom-Json) }
    finally { $reader.Dispose() }
}

function Send-Json([System.Net.HttpListenerResponse]$Response, [int]$Status, [object]$Value) {
    $Response.StatusCode = $Status
    $Response.ContentType = 'application/json; charset=utf-8'
    $Response.Headers['Cache-Control'] = 'no-store'
    $bytes = [Text.Encoding]::UTF8.GetBytes(($Value | ConvertTo-Json -Depth 20 -Compress))
    $Response.ContentLength64 = $bytes.Length
    $Response.OutputStream.Write($bytes, 0, $bytes.Length)
    $Response.Close()
}

function Send-File([System.Net.HttpListenerResponse]$Response, [string]$Name) {
    $path = Join-Path $Root $Name
    $bytes = [IO.File]::ReadAllBytes($path)
    $Response.StatusCode = 200
    $Response.ContentType = 'text/html; charset=utf-8'
    $Response.Headers['Cache-Control'] = 'no-store'
    $Response.ContentLength64 = $bytes.Length
    $Response.OutputStream.Write($bytes, 0, $bytes.Length)
    $Response.Close()
}

function Get-Session([System.Net.HttpListenerRequest]$Request) {
    $cookie = $Request.Headers['Cookie']
    if (-not $cookie) { return $null }
    foreach ($part in $cookie.Split(';')) {
        $pair = $part.Trim().Split('=', 2)
        if ($pair.Count -eq 2 -and $pair[0] -eq $SessionCookie) {
            return $Sessions[$pair[1]]
        }
    }
    return $null
}

function Redirect([System.Net.HttpListenerResponse]$Response, [string]$Location) {
    $Response.StatusCode = 302
    $Response.Redirect($Location)
}

Ensure-DevUser
$Listener.Start()
Write-Host 'Todo server running at http://127.0.0.1:5501/'

try {
    while ($Listener.IsListening) {
        $context = $Listener.GetContext()
        $request = $context.Request
        $response = $context.Response
        try {
            $path = $request.Url.AbsolutePath
            $session = Get-Session $request

            if ($request.HttpMethod -eq 'GET' -and $path -eq '/') {
                Redirect $response ($(if ($session) {'/app'} else {'/login'}))
                continue
            }
            if ($request.HttpMethod -eq 'GET' -and $path -eq '/login') {
                Send-File $response 'login.html'
                continue
            }
            if ($request.HttpMethod -eq 'GET' -and $path -eq '/register') {
                Send-File $response 'register.html'
                continue
            }
            if ($request.HttpMethod -eq 'GET' -and $path -eq '/app') {
                if (-not $session) { Redirect $response '/login'; continue }
                Send-File $response 'app.html'
                continue
            }
            if ($request.HttpMethod -eq 'GET' -and $path -eq '/api/me') {
                if (-not $session) { Send-Json $response 401 @{error='Authentication required'}; continue }
                Send-Json $response 200 @{username=$session.username;role=$session.role}
                continue
            }
            if ($request.HttpMethod -eq 'GET' -and $path -eq '/api/todos') {
                if (-not $session) { Send-Json $response 401 @{error='Authentication required'}; continue }
                $data = Read-JsonFile $TodosFile @{}
                $todos = if ($session.role -eq 'ADMIN') { $data } else { $data."$($session.username)" }
                if ($null -eq $todos) { $todos = @{} }
                Send-Json $response 200 $todos
                continue
            }
            if ($request.HttpMethod -eq 'POST' -and $path -eq '/api/register') {
                $body = Get-Body $request
                $username = ([string]$body.username).Trim()
                $password = [string]$body.password
                $confirm = [string]$body.confirm
                if ($username.Length -lt 3 -or $username.Length -gt 30 -or $username -notmatch '^[A-Za-z0-9_]+$') {
                    Send-Json $response 400 @{error='Username must be 3-30 characters using letters, numbers, or underscore'}; continue
                }
                if ($password.Length -lt 8) {
                    Send-Json $response 400 @{error='Password must contain at least 8 characters'}; continue
                }
                if ($password -cne $confirm) {
                    Send-Json $response 400 @{error='Password confirmation does not match'}; continue
                }
                $users = Read-JsonFile $UsersFile @{}
                if ($users."$username") {
                    Send-Json $response 409 @{error='Username is already in use'}; continue
                }
                $salt = Random-Bytes 16
                $users | Add-Member -NotePropertyName $username -NotePropertyValue ([ordered]@{
                    role='USER'
                    salt=[Convert]::ToBase64String($salt)
                    hash=Password-Hash $password $salt
                }) -Force
                Write-JsonFile $UsersFile $users
                Send-Json $response 201 @{ok=$true}
                continue
            }
            if ($request.HttpMethod -eq 'POST' -and $path -eq '/api/login') {
                $body = Get-Body $request
                $users = Read-JsonFile $UsersFile @{}
                $record = $users."$($body.username)"
                $valid = $false
                if ($record) {
                    $salt = [Convert]::FromBase64String([string]$record.salt)
                    $candidate = Password-Hash ([string]$body.password) $salt
                    $valid = Constant-Time-Equals `
                        ([Text.Encoding]::UTF8.GetBytes($candidate)) `
                        ([Text.Encoding]::UTF8.GetBytes([string]$record.hash))
                }
                if (-not $valid) { Send-Json $response 401 @{error='Invalid username or password'}; continue }
                $token = [Convert]::ToBase64String((Random-Bytes 32))
                $Sessions[$token] = @{username=[string]$body.username;role=[string]$record.role}
                $expires = (Get-Date).AddDays(1).ToUniversalTime().ToString('R')
                $response.Headers.Add('Set-Cookie', "$SessionCookie=$token; HttpOnly; SameSite=Strict; Path=/; Expires=$expires")
                Send-Json $response 200 @{ok=$true}
                continue
            }
            if ($request.HttpMethod -eq 'POST' -and $path -eq '/api/logout') {
                $cookie = $request.Headers['Cookie']
                if ($cookie) {
                    foreach ($part in $cookie.Split(';')) {
                        $pair = $part.Trim().Split('=', 2)
                        if ($pair.Count -eq 2 -and $pair[0] -eq $SessionCookie) { $Sessions.Remove($pair[1]) }
                    }
                }
                $response.Headers.Add('Set-Cookie', "$SessionCookie=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0")
                Send-Json $response 200 @{ok=$true}
                continue
            }
            if ($request.HttpMethod -eq 'PUT' -and $path -eq '/api/todos') {
                if (-not $session) { Send-Json $response 401 @{error='Authentication required'}; continue }
                $body = Get-Body $request
                if ($session.role -eq 'ADMIN') {
                    Send-Json $response 403 @{error='Admin view is read-only'}
                    continue
                }
                $data = Read-JsonFile $TodosFile @{}
                $data | Add-Member -NotePropertyName $session.username -NotePropertyValue $body -Force
                Write-JsonFile $TodosFile $data
                Send-Json $response 200 @{ok=$true}
                continue
            }
            Send-Json $response 404 @{error='Not found'}
        }
        catch {
            Write-Host $_
            try { Send-Json $response 500 @{error='Internal server error'} } catch {}
        }
    }
}
finally {
    $Listener.Stop()
    $Listener.Close()
}
